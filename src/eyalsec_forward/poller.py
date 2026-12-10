"""Reading new events from the EyalSec events API.

Only documented behaviour is used (https://eyalsec.com/docs/api-events):

* ``POST /api/get_all_events_with_count/`` with ``from`` and ``to`` bounds on
  the event time, following ``next_cursor`` until it comes back empty, since a
  short or even an empty page is not the last page;
* ``GET /api/event/{id}`` for the stack trace and the other large fields.

A read-only API key is enough: both calls are reads.
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional

from .config import Settings, since_time
from .events import SecurityEvent, add_detail, format_time, from_api_row, severities_from
from .forwarder import Forwarder

log = logging.getLogger("eyalsec_forward.poller")


@dataclass
class PollResult:
    fetched: int = 0
    delivered: Dict[str, int] = field(default_factory=dict)
    failed: List[str] = field(default_factory=list)
    error: str = ""

    @property
    def ok(self) -> bool:
        return not self.failed and not self.error


class Poller:
    """Polls the events API and hands what is new to each sink."""

    def __init__(
        self,
        client: Any,
        settings: Settings,
        forwarder: Forwarder,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        self.client = client
        self.settings = settings
        self.forwarder = forwarder
        self.clock = clock
        self.started = since_time(settings.since) or clock()
        self._detailed: Dict[str, bool] = {}

    # ------------------------------------------------------------------ reading

    def fetch(self, start: datetime, end: Optional[datetime]) -> List[SecurityEvent]:
        """Every event first seen from ``start`` (to ``end``), oldest first."""
        s = self.settings
        filters: Dict[str, Any] = {"from_date": format_time(start), "bucket": s.bucket}
        if end is not None:
            filters["to_date"] = format_time(end)
        if s.view:
            filters["view"] = s.view
        if s.machine:
            filters["machine"] = s.machine
        if s.min_severity != "info":
            filters["severity"] = severities_from(s.min_severity)
        events: Dict[str, SecurityEvent] = {}
        for row in self.client.iter_events(**filters):
            event = from_api_row(row.raw, base_url=getattr(self.client, "base_url", ""))
            if event is not None:
                events[event.key] = event
        return sorted(events.values(), key=lambda e: (e.created_at, e.id or 0))

    def enrich(self, events: List[SecurityEvent]) -> None:
        """Add the large fields, once per event."""
        if not self.settings.detail:
            return
        from eyalsec import NotFoundError

        for event in events:
            if event.id is None or self._detailed.get(event.key):
                continue
            try:
                detail = self.client.get_event(event.id)
            except NotFoundError:
                log.debug("event %s is gone; sending it without its detail", event.key)
            else:
                add_detail(event, detail.raw)
            self._detailed[event.key] = True

    # ------------------------------------------------------------------ one cycle

    def poll_once(self) -> PollResult:
        from eyalsec import EyalSecError

        result = PollResult()
        try:
            self._poll(result)
        except EyalSecError as exc:
            result.error = f"{type(exc).__name__}: {exc}"
            log.error("could not read events from EyalSec: %s", result.error)
        self._detailed.clear()
        return result

    def _poll(self, result: PollResult) -> None:
        fwd = self.forwarder
        overlap = fwd.overlap
        window = timedelta(seconds=self.settings.window)
        now = self.clock()
        cursors = {s.name: fwd.state.cursor(s.name, self.started) for s in fwd.sinks}
        if not cursors:
            return
        start = min(c.watermark for c in cursors.values()) - overlap
        failed: List[str] = []
        while True:
            end = start + window
            last = end >= now
            events = self.fetch(start, None if last else end)
            result.fetched += len(events)
            for sink in fwd.sinks:
                if sink.name in failed:
                    continue
                cursor = cursors[sink.name]
                floor = cursor.watermark - overlap
                pending = [e for e in events if e.created_at >= floor and cursor.wants(e)]
                self.enrich(pending)
                if fwd.try_send(sink, pending, cursor):
                    result.delivered[sink.name] = result.delivered.get(sink.name, 0) + len(pending)
                    if not last and not fwd.dry_run:
                        cursor.advance(end, overlap)
                        fwd.state.save()
                else:
                    failed.append(sink.name)
            if last:
                break
            start = end
        result.failed = failed
        if not fwd.dry_run:
            fwd.state.save()

    # ------------------------------------------------------------------ forever

    def run(self, stop: Optional[threading.Event] = None) -> None:
        stop = stop or threading.Event()
        log.info(
            "polling EyalSec every %.0fs for events of severity %s and above; sinks: %s",
            self.settings.poll_interval,
            self.settings.min_severity,
            ", ".join(s.name for s in self.forwarder.sinks),
        )
        while not stop.is_set():
            self.poll_once()
            stop.wait(self.settings.poll_interval)
