from datetime import datetime, timezone

from eyalsec_forward.events import (
    add_detail,
    format_time,
    from_api_row,
    from_forwarded,
    parse_time,
    severities_from,
)

from .conftest import DETAIL, api_row


def test_api_row_is_read_by_position():
    ev = from_api_row(api_row(12345, "2026-07-05T12:00:00Z"), base_url="https://eyalsec.com")
    assert ev.id == 12345 and ev.key == "12345"
    assert ev.created_at == datetime(2026, 7, 5, 12, 0, tzinfo=timezone.utc)
    assert (ev.where, ev.str_repr, ev.count, ev.machine_name) == ("os system", "'id'", 1, "web-01")
    assert (ev.severity, ev.agent_kind, ev.product) == ("high", "python", "es-python")
    assert ev.impact == [{"label": "command injection", "sev": "critical"}]
    assert ev.labels == ["triage"]
    assert (ev.taint_source, ev.exploit) == ("socket", "unproven")
    assert ev.message == "es-python high: os system from socket on web-01"


def test_a_row_with_extra_values_and_a_short_row_both_parse():
    longer = api_row(1, "2026-07-05T12:00:00Z") + ["future field"]
    assert from_api_row(longer).id == 1
    short = api_row(2, "2026-07-05T12:00:00Z")[:8]
    ev = from_api_row(short)
    assert ev.id == 2 and ev.exploit == "" and ev.impact == []


def test_detail_fills_the_large_fields_and_the_code_location(event):
    assert event.trace.startswith("Traceback")
    assert event.run_uid == "9f2c1d4ab8e0472c93ad5f6178be20c4"
    assert event.cmdline == "es-python app.py --port 8080 --token [masked]"
    # The path:line header of sink_code wins over the trace.
    assert event.code_location() == ("/srv/app/db.py", 40, "")


def test_code_location_falls_back_to_the_innermost_trace_frame():
    ev = from_api_row(api_row(1, "2026-07-05T12:00:00Z"))
    add_detail(ev, {**DETAIL, "sink_code": ""})
    assert ev.code_location() == ("/srv/app/db.py", 40, "run")
    assert from_api_row(api_row(2, "2026-07-05T12:00:00Z")).code_location() == ("", None, "")


def test_to_dict_uses_the_event_forwarding_field_names(event):
    d = event.to_dict()
    assert d["time"] == "2026-07-05T12:00:00Z"
    assert d["id"] == 12345
    assert (d["vendor"], d["product"], d["agent_kind"]) == ("EyalSec", "es-python", "python")
    assert (d["machine"], d["sink"], d["source"], d["value"], d["count"]) == (
        "web-01",
        "os system",
        "socket",
        "'id'",
        1,
    )
    assert d["impact_tags"] == [{"label": "command injection", "sev": "critical"}]
    assert "event_key" not in d and "test" not in d and "suppressed" not in d


def test_forwarded_event_from_the_documented_push_shape():
    pushed = {
        "time": "2026-10-19T09:12:03Z",
        "event_key": "5f0c7a1e9b2d4c3a8e6f1b0d2c4a6e8f",
        "vendor": "EyalSec",
        "product": "es-python",
        "agent_kind": "python",
        "severity": "high",
        "message": "es-python high: os.system from http-param on web-1",
        "machine": "web-1",
        "sink": "os.system",
        "source": "http-param",
        "value": "ping -c1 8.8.8.8; id",
        "count": 3,
        "origin": "http-param:host",
        "trace": 'File "/srv/app/views.py", line 42, in ping',
        "impact_tags": [{"label": "rce", "sev": "critical"}],
    }
    ev = from_forwarded(pushed)
    assert ev.key == ev.event_key == "5f0c7a1e9b2d4c3a8e6f1b0d2c4a6e8f"
    assert ev.message == pushed["message"]
    assert ev.code_location() == ("/srv/app/views.py", 42, "ping")
    out = ev.to_dict()
    for name in ("time", "event_key", "vendor", "product", "agent_kind", "severity", "message", "machine",
                 "sink", "source", "value", "count", "origin", "trace", "impact_tags"):  # fmt: skip
        assert out[name] == pushed[name], name


def test_the_event_uuid_is_stable_and_per_event(event):
    again = from_api_row(api_row(12345, "2026-07-05T12:00:00Z"), base_url="https://eyalsec.com")
    other = from_api_row(api_row(12346, "2026-07-05T12:00:00Z"), base_url="https://eyalsec.com")
    assert event.uuid == again.uuid and len(event.uuid) == 32
    assert event.uuid != other.uuid


def test_times_round_trip_including_nanoseconds():
    t = parse_time("2026-07-05T12:00:00.123456789Z")
    assert t.microsecond == 123456
    assert format_time(t) == "2026-07-05T12:00:00.123456Z"
    assert format_time(parse_time("2026-07-05T14:00:00+02:00")) == "2026-07-05T12:00:00Z"
    assert parse_time("") is None and parse_time("nonsense") is None


def test_severities_from_a_minimum():
    assert severities_from("medium") == ["critical", "high", "medium"]
    assert severities_from("critical") == ["critical"]
