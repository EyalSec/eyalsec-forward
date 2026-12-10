"""Datadog: the Logs HTTP intake (v2) and, optionally, the Events API (v1).

Logs: ``POST https://http-intake.logs.<site>/api/v2/logs`` with a
``DD-API-KEY`` header and a JSON array of log objects. Datadog's documented
limits are 1000 logs and 5 MB per request, and it answers 202.
https://docs.datadoghq.com/api/latest/logs/#send-logs

Events (``events = true``): ``POST https://api.<site>/api/v1/events``, one
request per event, so that a finding can also drive an event monitor.
https://docs.datadoghq.com/api/latest/events/#post-an-event
"""

from __future__ import annotations

import gzip
import json
from typing import Any, Dict, List, Sequence

from ..config import Options
from ..delivery import http_client, post
from ..events import SecurityEvent
from . import Request, Sink

#: Datadog's reserved ``status`` attribute, from the EyalSec severity.
STATUS = {"info": "info", "low": "notice", "medium": "warning", "high": "error", "critical": "critical"}
#: ``alert_type`` of the Events API (error, warning, info, success ...).
ALERT_TYPE = {"info": "info", "low": "info", "medium": "warning", "high": "error", "critical": "error"}

MAX_BYTES = 4_500_000  # under the documented 5 MB per request


def tag_value(text: str) -> str:
    """A value that is safe inside a ``key:value`` tag."""
    return "".join(c if (c.isalnum() or c in "_-./:") else "_" for c in (text or "").strip().lower())[:200]


class DatadogSink(Sink):
    type = "datadog"
    max_batch = 500

    def __init__(self, name: str, options: Options) -> None:
        super().__init__(name, options)
        self.api_key = options.secret("api_key", env=("DD_API_KEY", "DATADOG_API_KEY"), required=True)
        self.site = options.str("site", "datadoghq.com", env=("DD_SITE",))
        self.logs_url = options.str("logs_url") or f"https://http-intake.logs.{self.site}/api/v2/logs"
        self.events_url = options.str("events_url") or f"https://api.{self.site}/api/v1/events"
        self.service = options.str("service", "", env=("DD_SERVICE",))
        self.source = options.str("source")  # ddsource; the product name when empty
        self.tags = options.list("tags", env=("DD_TAGS",))
        self.logs = options.bool("logs", True)
        self.events = options.bool("events", False)
        self.compress = options.bool("gzip", True)
        self._http = http_client(options.float("timeout", 15.0))

    # ------------------------------------------------------------------ logs

    def _tags(self, event: SecurityEvent) -> List[str]:
        tags = [f"severity:{event.severity}", f"product:{tag_value(event.product)}"]
        if event.where:
            tags.append(f"sink:{tag_value(event.where)}")
        if event.source:
            tags.append(f"taint_source:{tag_value(event.source)}")
        if event.exploit:
            tags.append(f"exploit:{tag_value(event.exploit)}")
        tags.extend(f"impact:{tag_value(label)}" for label in event.impact_labels)
        return tags + list(self.tags)

    def log(self, event: SecurityEvent) -> Dict[str, Any]:
        """One entry of the logs array: the documented fields, then ours."""
        entry: Dict[str, Any] = {
            "ddsource": self.source or event.product,
            "ddtags": ",".join(self._tags(event)),
            "hostname": event.machine_name,
            "message": event.message,
            "service": self.service or event.product,
            "status": STATUS.get(event.severity, "info"),
            "timestamp": int(event.timestamp * 1000),
            "eyalsec": event.to_dict(),
        }
        return {k: v for k, v in entry.items() if v != ""}

    def _log_requests(self, events: Sequence[SecurityEvent]) -> List[List[Dict[str, Any]]]:
        """Split so that no request passes Datadog's size limit."""
        batches: List[List[Dict[str, Any]]] = []
        current: List[Dict[str, Any]] = []
        size = 2
        for entry in (self.log(e) for e in events):
            length = len(json.dumps(entry, separators=(",", ":"), ensure_ascii=False).encode()) + 1
            if current and (size + length > MAX_BYTES or len(current) >= 1000):
                batches.append(current)
                current, size = [], 2
            current.append(entry)
            size += length
        if current:
            batches.append(current)
        return batches

    # ------------------------------------------------------------------ events

    def event(self, event: SecurityEvent) -> Dict[str, Any]:
        text = event.message
        if event.str_repr:
            text += "\nValue: " + event.str_repr[:1500]
        if event.trace:
            text += "\n" + event.trace[-1500:]
        body: Dict[str, Any] = {
            "title": event.message[:500],
            "text": text[:4000],
            "alert_type": ALERT_TYPE.get(event.severity, "info"),
            "priority": "normal" if event.severity in ("critical", "high", "medium") else "low",
            "aggregation_key": ("eyalsec-" + event.key)[:100],
            "date_happened": int(event.timestamp),
            "host": event.machine_name,
            "source_type_name": self.source or event.product,
            "tags": self._tags(event),
        }
        return {k: v for k, v in body.items() if v != ""}

    # ------------------------------------------------------------------ sink

    def render(self, events: Sequence[SecurityEvent]) -> List[Request]:
        out: List[Request] = []
        if self.logs:
            for batch in self._log_requests(events):
                out.append({"method": "POST", "url": self.logs_url, "headers": self._headers(), "json": batch})
        if self.events:
            for event in events:
                out.append(
                    {"method": "POST", "url": self.events_url, "headers": self._headers(), "json": self.event(event)}
                )
        return out

    def _headers(self) -> Dict[str, str]:
        return {"DD-API-KEY": self.api_key.reveal(), "Content-Type": "application/json"}

    def send(self, events: Sequence[SecurityEvent]) -> None:
        if self.logs:
            for batch in self._log_requests(events):
                body = json.dumps(batch, separators=(",", ":"), ensure_ascii=False).encode()
                headers = self._headers()
                if self.compress:
                    body = gzip.compress(body)
                    headers["Content-Encoding"] = "gzip"
                post(self._http, self.logs_url, content=body, headers=headers, what=f"{self.name} logs")
        if self.events:
            for event in events:
                body = json.dumps(self.event(event), separators=(",", ":"), ensure_ascii=False).encode()
                post(self._http, self.events_url, content=body, headers=self._headers(), what=f"{self.name} events")

    def close(self) -> None:
        self._http.close()
