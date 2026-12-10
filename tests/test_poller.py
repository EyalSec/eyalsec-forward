"""The poller against a fake EyalSec API built from the API reference."""

from __future__ import annotations

import json
import logging
from datetime import timedelta
from typing import List, Sequence

import eyalsec
import pytest

from eyalsec_forward.config import Settings
from eyalsec_forward.delivery import PermanentError, RetryableError, RetryPolicy
from eyalsec_forward.events import SecurityEvent
from eyalsec_forward.forwarder import Forwarder
from eyalsec_forward.poller import Poller
from eyalsec_forward.redact import Secret
from eyalsec_forward.sinks import Sink
from eyalsec_forward.state import State

from .conftest import API_KEY, api_row


class MemorySink(Sink):
    type = "memory"

    def __init__(self, name: str = "memory", fail: Sequence[Exception] = ()) -> None:
        self.name = name
        self.batches: List[List[SecurityEvent]] = []
        self.fail = list(fail)
        self.max_batch = 100

    @property
    def ids(self) -> List[int]:
        return [e.id for batch in self.batches for e in batch]

    def render(self, events):
        return [{"events": [e.to_dict() for e in events]}]

    def send(self, events):
        if self.fail:
            raise self.fail.pop(0)
        self.batches.append(list(events))


def no_sleep(_):
    pass


def make(api, sinks, tmp_path, clock, **settings):
    s = Settings(api_key=Secret(API_KEY), url=api.url, state_file=str(tmp_path / "state.json"), **settings)
    client = eyalsec.EyalSec(API_KEY, base_url=api.url, max_retries=0)
    state = State.load(s.state_file)
    fwd = Forwarder(
        sinks, state, retry=RetryPolicy(attempts=3, sleep=no_sleep), batch_size=s.batch_size, overlap=s.overlap
    )
    return Poller(client, s, fwd, clock=clock)


def test_first_run_starts_from_now_and_forwards_only_new_events(api, tmp_path, clock):
    api.add(api_row(1, "2026-07-05T11:00:00Z"))  # before the forwarder started
    sink = MemorySink()
    poller = make(api, [sink], tmp_path, clock)
    assert poller.poll_once().ok
    assert sink.ids == []

    api.add(api_row(2, "2026-07-05T13:00:05Z"), api_row(3, "2026-07-05T13:00:07Z"))
    clock.now += timedelta(seconds=30)
    result = poller.poll_once()
    assert result.ok and sink.ids == [2, 3]  # oldest first

    clock.now += timedelta(seconds=30)
    poller.poll_once()
    assert sink.ids == [2, 3], "an event is forwarded once"


def test_the_query_uses_the_documented_body_and_the_api_key_header(api, tmp_path, clock):
    poller = make(api, [MemorySink()], tmp_path, clock, view="python", min_severity="high", machine="web-01")
    poller.poll_once()
    body = api.queries[0]
    assert body == {
        "from": "2026-07-05T12:55:00Z",  # the start, minus the 300 s overlap
        "bucket": "live",
        "view": "python",
        "machine": "web-01",
        "severity": ["critical", "high"],
    }
    assert api.requests[0].headers["x-api-key"] == API_KEY


def test_paging_follows_the_cursor_past_an_empty_page(api, tmp_path, clock):
    api.page_size = 2
    api.empty_first_page = True
    for i in range(1, 6):
        api.add(api_row(i, f"2026-07-05T13:00:0{i}Z"))
    sink = MemorySink()
    poller = make(api, [sink], tmp_path, clock)
    clock.now += timedelta(seconds=60)
    assert poller.poll_once().ok
    assert sink.ids == [1, 2, 3, 4, 5]
    cursors = [q.get("cursor", "") for q in api.queries]
    assert cursors == ["", "o0", "o2", "o4"]


def test_detail_is_fetched_once_per_new_event(api, tmp_path, clock):
    api.add(api_row(7, "2026-07-05T13:00:05Z"))
    sink = MemorySink()
    poller = make(api, [sink], tmp_path, clock)
    clock.now += timedelta(seconds=30)
    poller.poll_once()
    poller.poll_once()
    assert api.detail_calls == ["/api/event/7"]
    ev = sink.batches[0][0]
    assert ev.sink_code.startswith("/srv/app/db.py:40") and ev.run_uid


def test_detail_off_makes_no_detail_call(api, tmp_path, clock):
    api.add(api_row(7, "2026-07-05T13:00:05Z"))
    sink = MemorySink()
    poller = make(api, [sink], tmp_path, clock, detail=False)
    clock.now += timedelta(seconds=30)
    poller.poll_once()
    assert api.detail_calls == [] and sink.ids == [7] and sink.batches[0][0].trace == ""


def test_a_failing_sink_keeps_its_cursor_and_does_not_hold_back_the_others(api, tmp_path, clock):
    api.add(api_row(1, "2026-07-05T13:00:05Z"), api_row(2, "2026-07-05T13:00:06Z"))
    good = MemorySink("good")
    bad = MemorySink("bad", fail=[RetryableError("down")] * 3)  # all three attempts
    poller = make(api, [good, bad], tmp_path, clock)
    clock.now += timedelta(seconds=30)
    result = poller.poll_once()
    assert not result.ok and result.failed == ["bad"]
    assert good.ids == [1, 2] and bad.ids == []

    clock.now += timedelta(seconds=30)
    result = poller.poll_once()
    assert result.ok
    assert good.ids == [1, 2], "the healthy sink gets no duplicate"
    assert bad.ids == [1, 2], "the failed sink gets what it missed"


def test_a_retryable_failure_is_retried_within_the_cycle(api, tmp_path, clock):
    api.add(api_row(1, "2026-07-05T13:00:05Z"))
    sink = MemorySink(fail=[RetryableError("503"), RetryableError("503")])
    poller = make(api, [sink], tmp_path, clock)
    clock.now += timedelta(seconds=30)
    assert poller.poll_once().ok and sink.ids == [1]


def test_a_permanent_failure_is_not_retried_but_is_offered_again_next_cycle(api, tmp_path, clock):
    api.add(api_row(1, "2026-07-05T13:00:05Z"))
    sink = MemorySink(fail=[PermanentError("401")])
    poller = make(api, [sink], tmp_path, clock)
    clock.now += timedelta(seconds=30)
    assert not poller.poll_once().ok and sink.ids == []
    assert poller.poll_once().ok and sink.ids == [1]


def test_the_cursor_survives_a_restart(api, tmp_path, clock):
    api.add(api_row(1, "2026-07-05T13:00:05Z"))
    first = MemorySink()
    poller = make(api, [first], tmp_path, clock)
    clock.now += timedelta(seconds=30)
    poller.poll_once()
    assert first.ids == [1]

    saved = json.loads((tmp_path / "state.json").read_text())
    assert saved["version"] == 1
    assert saved["sinks"]["memory"]["watermark"] == "2026-07-05T13:00:05Z"
    assert saved["sinks"]["memory"]["seen"] == {"1": "2026-07-05T13:00:05Z"}

    # A new process: events that arrived while it was down are forwarded,
    # the one already delivered is not.
    api.add(api_row(2, "2026-07-05T13:10:00Z"))
    clock.now += timedelta(hours=1)
    second = MemorySink()
    make(api, [second], tmp_path, clock).poll_once()
    assert second.ids == [2]


def test_a_crash_before_the_cursor_is_saved_sends_the_batch_again(api, tmp_path, clock):
    """At-least-once: delivered but not recorded means delivered twice, never lost."""
    api.add(api_row(1, "2026-07-05T13:00:05Z"))
    sink = MemorySink()
    poller = make(api, [sink], tmp_path, clock)
    clock.now += timedelta(seconds=30)
    poller.poll_once()  # creates the state file with the starting watermark
    api.add(api_row(2, "2026-07-05T13:00:40Z"))

    def crash():
        raise KeyboardInterrupt

    poller.forwarder.state.save = crash
    clock.now += timedelta(seconds=30)
    with pytest.raises(KeyboardInterrupt):
        poller.poll_once()
    assert sink.ids == [1, 2]

    again = MemorySink()
    make(api, [again], tmp_path, clock).poll_once()
    assert again.ids == [2]


def test_events_sharing_one_instant_are_all_forwarded(api, tmp_path, clock):
    sink = MemorySink()
    poller = make(api, [sink], tmp_path, clock)
    api.add(api_row(1, "2026-07-05T13:00:05Z"))
    clock.now += timedelta(seconds=30)
    poller.poll_once()
    api.add(api_row(2, "2026-07-05T13:00:05Z"))  # same instant, stored a moment later
    clock.now += timedelta(seconds=30)
    poller.poll_once()
    assert sink.ids == [1, 2]


def test_since_backfills_in_windows_oldest_first(api, tmp_path, clock):
    api.add(
        api_row(1, "2026-07-01T08:00:00Z"),
        api_row(2, "2026-07-02T09:00:00Z"),
        api_row(3, "2026-07-04T10:00:00Z"),
        api_row(4, "2026-06-20T10:00:00Z"),  # before since
    )
    sink = MemorySink()
    poller = make(api, [sink], tmp_path, clock, since="2026-07-01")
    assert poller.poll_once().ok
    assert sink.ids == [1, 2, 3]
    windows = [(q["from"], q.get("to")) for q in api.queries]
    assert windows[0] == ("2026-06-30T23:55:00Z", "2026-07-01T23:55:00Z")
    assert windows[-1][1] is None, "the last window is open ended"
    assert len(windows) == 5


def test_batches_respect_batch_size(api, tmp_path, clock):
    for i in range(1, 6):
        api.add(api_row(i, f"2026-07-05T13:00:0{i}Z"))
    sink = MemorySink()
    poller = make(api, [sink], tmp_path, clock, batch_size=2)
    clock.now += timedelta(seconds=30)
    poller.poll_once()
    assert [len(b) for b in sink.batches] == [2, 2, 1]


def test_an_api_failure_fails_the_cycle_and_loses_nothing(api, tmp_path, clock):
    api.add(api_row(1, "2026-07-05T13:00:05Z"))
    sink = MemorySink()
    poller = make(api, [sink], tmp_path, clock)
    api.fail_next = [(500, {"Content-Type": "application/json"}, b'{"error":"boom"}')]
    clock.now += timedelta(seconds=30)
    result = poller.poll_once()
    assert not result.ok and "InternalServerError" in result.error and sink.ids == []
    assert poller.poll_once().ok and sink.ids == [1]


def test_a_wrong_key_is_reported_without_printing_it(api, tmp_path, clock, caplog):
    s = Settings(api_key=Secret("es2_WRONGKEY0000000000000000"), url=api.url, state_file=str(tmp_path / "s.json"))
    client = eyalsec.EyalSec("es2_WRONGKEY0000000000000000", base_url=api.url, max_retries=0)
    poller = Poller(client, s, Forwarder([MemorySink()], State(None)), clock=clock)
    with caplog.at_level(logging.DEBUG):
        result = poller.poll_once()
    assert "AuthenticationError" in result.error
    assert "es2_WRONGKEY" not in caplog.text and "es2_WRONGKEY" not in result.error


def test_dry_run_sends_nothing_and_saves_nothing(api, tmp_path, clock):
    import io

    api.add(api_row(1, "2026-07-05T13:00:05Z"))
    sink = MemorySink()
    s = Settings(api_key=Secret(API_KEY), url=api.url, state_file=str(tmp_path / "state.json"))
    client = eyalsec.EyalSec(API_KEY, base_url=api.url, max_retries=0)
    out = io.StringIO()
    fwd = Forwarder([sink], State(None), dry_run=True, out=out)
    poller = Poller(client, s, fwd, clock=clock)
    clock.now += timedelta(seconds=30)
    assert poller.poll_once().ok
    assert sink.batches == [] and not (tmp_path / "state.json").exists()
    line = json.loads(out.getvalue())
    assert line["sink"] == "memory" and line["events"] == 1
    assert line["request"]["events"][0]["id"] == 1
