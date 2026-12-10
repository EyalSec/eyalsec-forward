"""The persisted cursor: what each sink has already been sent.

The events API lists events by ``created_at`` and filters with ``from``, so
the cursor is a time, the watermark, kept per sink. Because several events
can share one instant, and an event can be stored a little after its
``created_at``, each poll looks back ``overlap`` seconds before the watermark
and the state also remembers the keys already delivered inside that window.
That is what makes delivery at-least-once without sending the overlap twice.
"""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timedelta
from typing import Dict, Iterable, Optional

from .events import SecurityEvent, format_time, parse_time

STATE_VERSION = 1


class SinkCursor:
    """The watermark and the recently delivered keys of one sink."""

    def __init__(self, watermark: datetime, seen: Optional[Dict[str, datetime]] = None) -> None:
        self.watermark = watermark
        self.seen: Dict[str, datetime] = dict(seen or {})

    def wants(self, event: SecurityEvent) -> bool:
        return event.key not in self.seen

    def mark(self, events: Iterable[SecurityEvent], overlap: timedelta) -> None:
        """Record a delivered batch and drop keys that fell out of the window."""
        for event in events:
            self.seen[event.key] = event.created_at
            if event.created_at > self.watermark:
                self.watermark = event.created_at
        self.prune(overlap)

    def advance(self, to: datetime, overlap: timedelta) -> None:
        """Move the watermark forward over a window that held nothing new."""
        if to > self.watermark:
            self.watermark = to
            self.prune(overlap)

    def prune(self, overlap: timedelta) -> None:
        floor = self.watermark - overlap - timedelta(seconds=1)
        self.seen = {k: t for k, t in self.seen.items() if t >= floor}


class State:
    """All sink cursors, saved as one small JSON file (mode 0600)."""

    def __init__(self, path: Optional[str]) -> None:
        self.path = os.path.expanduser(path) if path else None
        self.sinks: Dict[str, SinkCursor] = {}

    @classmethod
    def load(cls, path: Optional[str]) -> State:
        state = cls(path)
        if not state.path or not os.path.exists(state.path):
            return state
        with open(state.path, encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict) or data.get("version") != STATE_VERSION:
            raise ValueError(f"{state.path}: not an eyalsec-forward state file of version {STATE_VERSION}")
        for name, raw in (data.get("sinks") or {}).items():
            watermark = parse_time(raw.get("watermark"))
            if watermark is None:
                continue
            seen = {}
            for key, when in (raw.get("seen") or {}).items():
                parsed = parse_time(when)
                if parsed is not None:
                    seen[str(key)] = parsed
            state.sinks[name] = SinkCursor(watermark, seen)
        return state

    def cursor(self, sink: str, start: datetime) -> SinkCursor:
        """The cursor of ``sink``, created at ``start`` on its first run."""
        if sink not in self.sinks:
            self.sinks[sink] = SinkCursor(start)
        return self.sinks[sink]

    def to_dict(self) -> dict:
        return {
            "version": STATE_VERSION,
            "sinks": {
                name: {
                    "watermark": format_time(c.watermark),
                    "seen": {k: format_time(t) for k, t in sorted(c.seen.items())},
                }
                for name, c in sorted(self.sinks.items())
            },
        }

    def save(self) -> None:
        """Write atomically, so a crash never leaves half a file."""
        if not self.path:
            return
        folder = os.path.dirname(self.path) or "."
        os.makedirs(folder, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".eyalsec-forward-", dir=folder)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(self.to_dict(), fh, indent=1, sort_keys=True)
                fh.flush()
                os.fsync(fh.fileno())
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
