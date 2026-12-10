"""Splunk HTTP Event Collector (HEC), JSON event endpoint.

``POST <url>/services/collector/event`` with ``Authorization: Splunk <token>``
and one JSON envelope per event, concatenated in the body. The envelope keys
are the HEC ones: ``time`` (epoch seconds), ``host``, ``source``,
``sourcetype``, ``index`` and ``event``.
https://docs.splunk.com/Documentation/Splunk/latest/Data/FormateventsforHTTPEventCollector

The defaults (``source`` ``eyalsec``, ``sourcetype`` ``eyalsec:event``) are the
ones EyalSec event forwarding uses for its own Splunk HEC format, so both
paths land in the same sourcetype.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Sequence

from ..config import Options
from ..delivery import http_client, post
from ..events import SecurityEvent
from . import Request, Sink


class SplunkSink(Sink):
    type = "splunk"
    max_batch = 500

    def __init__(self, name: str, options: Options) -> None:
        super().__init__(name, options)
        url = options.str("url", env=("SPLUNK_HEC_URL",), required=True).rstrip("/")
        if not url.endswith("/services/collector/event"):
            url = url.split("/services/collector")[0] + "/services/collector/event"
        self.url = url
        self.token = options.secret("token", env=("SPLUNK_HEC_TOKEN",), required=True)
        self.index = options.str("index")
        self.source = options.str("source", "eyalsec")
        self.sourcetype = options.str("sourcetype", "eyalsec:event")
        verify: Any = options.bool("verify_tls", True)
        ca_file = options.str("ca_file")
        self._http = http_client(options.float("timeout", 15.0), verify=ca_file or verify)

    def envelope(self, event: SecurityEvent) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "time": round(event.timestamp, 3),
            "host": event.machine_name,
            "source": self.source,
            "sourcetype": self.sourcetype,
            "index": self.index,
            "event": event.to_dict(),
        }
        return {k: v for k, v in out.items() if v != ""}

    def body(self, events: Sequence[SecurityEvent]) -> bytes:
        lines = (json.dumps(self.envelope(e), separators=(",", ":"), ensure_ascii=False) for e in events)
        return "\n".join(lines).encode()

    def _headers(self) -> Dict[str, str]:
        return {"Authorization": "Splunk " + self.token.reveal(), "Content-Type": "application/json"}

    def render(self, events: Sequence[SecurityEvent]) -> List[Request]:
        return [
            {
                "method": "POST",
                "url": self.url,
                "headers": self._headers(),
                "json_lines": [self.envelope(e) for e in events],
            }
        ]

    def send(self, events: Sequence[SecurityEvent]) -> None:
        post(self._http, self.url, content=self.body(events), headers=self._headers(), what=self.name)

    def close(self) -> None:
        self._http.close()
