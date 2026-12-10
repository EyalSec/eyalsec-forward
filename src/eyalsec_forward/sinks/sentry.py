"""Sentry: one issue-forming event per finding, sent with the official SDK.

The sink builds a Sentry event (message, level, tags, fingerprint) and hands
it to ``sentry_sdk.Client.capture_event``. It uses its own client, so it does
not touch a Sentry setup the host program may have.

* ``event_id`` is derived from the EyalSec event, so a batch that is sent
  twice is stored once.
* ``fingerprint`` is ``["eyalsec", <event id>]``: every finding is its own
  issue, and it never merges with your application's errors.
* ``level`` comes from the severity: critical is ``fatal``, high ``error``,
  medium ``warning``, low and info ``info``.
"""

from __future__ import annotations

import threading
from typing import Any, Dict, List, Sequence

import sentry_sdk
import sentry_sdk.consts

from .. import __version__
from ..config import Options
from ..delivery import PermanentError, RetryableError
from ..events import SecurityEvent
from . import Request, Sink

LEVEL = {"info": "info", "low": "info", "medium": "warning", "high": "error", "critical": "fatal"}


class SentrySink(Sink):
    type = "sentry"
    max_batch = 50

    def __init__(self, name: str, options: Options) -> None:
        super().__init__(name, options)
        self.dsn = options.secret("dsn", env=("SENTRY_DSN",), required=True)
        self.environment = options.str("environment", "", env=("SENTRY_ENVIRONMENT",))
        self.flush_timeout = options.float("timeout", 15.0)
        kwargs: Dict[str, Any] = {
            "dsn": self.dsn.reveal(),
            "default_integrations": False,
            "auto_enabling_integrations": False,
            "max_breadcrumbs": 0,
            "attach_stacktrace": False,
            "include_local_variables": False,
            "send_client_reports": False,
            "auto_session_tracking": False,
            "shutdown_timeout": self.flush_timeout,
        }
        if self.environment:
            kwargs["environment"] = self.environment
        # Options come and go between SDK major versions; pass the ones this one has.
        known = getattr(sentry_sdk.consts, "DEFAULT_OPTIONS", None)
        if known:
            kwargs = {k: v for k, v in kwargs.items() if k in known}
        self._client = sentry_sdk.Client(**kwargs)
        self._lost = 0
        self._lock = threading.Lock()
        transport = getattr(self._client, "transport", None)
        if transport is not None and hasattr(transport, "record_lost_event"):
            original = transport.record_lost_event

            def record_lost_event(*args: Any, **kw: Any) -> Any:
                with self._lock:
                    self._lost += 1
                return original(*args, **kw)

            transport.record_lost_event = record_lost_event  # type: ignore[method-assign]

    def event(self, event: SecurityEvent) -> Dict[str, Any]:
        path, line, function = event.code_location()
        tags = {
            "eyalsec.product": event.product,
            "eyalsec.severity": event.severity,
            "eyalsec.sink": event.where,
            "eyalsec.source": event.source,
            "eyalsec.machine": event.machine_name,
            "eyalsec.exploit": event.exploit,
            "eyalsec.impact": ", ".join(event.impact_labels),
        }
        out: Dict[str, Any] = {
            "event_id": event.uuid,
            "timestamp": event.timestamp,
            "platform": "python",
            "level": LEVEL.get(event.severity, "info"),
            "logger": "eyalsec." + event.product,
            "message": event.message,
            "server_name": event.machine_name,
            "fingerprint": ["eyalsec", event.key],
            "tags": {k: v[:200] for k, v in tags.items() if v},
            "contexts": {"eyalsec": event.to_dict()},
            "sdk": {"name": "eyalsec-forward", "version": __version__},
        }
        if path:
            out["culprit"] = f"{path}:{line}" + (f" in {function}" if function else "")
        return {k: v for k, v in out.items() if v not in ("", None)}

    def render(self, events: Sequence[SecurityEvent]) -> List[Request]:
        return [{"method": "capture_event", "event": self.event(e)} for e in events]

    def send(self, events: Sequence[SecurityEvent]) -> None:
        with self._lock:
            self._lost = 0
        for event in events:
            if self._client.capture_event(self.event(event)) is None:
                raise PermanentError(f"{self.name}: the Sentry SDK did not take the event (check the DSN)")
        self._client.flush(timeout=self.flush_timeout)
        with self._lock:
            lost = self._lost
        if lost:
            raise RetryableError(f"{self.name}: Sentry did not accept {lost} of {len(events)} events")

    def close(self) -> None:
        try:
            self._client.close(timeout=self.flush_timeout)
        except Exception:  # pragma: no cover - nothing useful to do at exit
            pass
