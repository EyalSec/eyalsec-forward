"""A generic webhook: the events as JSON in an HTTPS POST.

The body is a JSON array of events (``format = "json"``) or one event per
line (``format = "ndjson"``), in the shape of
:meth:`eyalsec_forward.events.SecurityEvent.to_dict`.

With ``signing_secret`` set, each request is signed the way EyalSec event
forwarding signs its own: ``X-EyalSec-Signature: sha256=<hex HMAC-SHA256 of
the body>``, so a receiver written for one checks the other unchanged.
https://eyalsec.com/docs/event-forwarding#signature
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Dict, List, Sequence

from ..config import ConfigError, Options
from ..delivery import http_client, post
from ..events import SecurityEvent
from ..redact import register
from . import Request, Sink

SIGNATURE_HEADER = "X-EyalSec-Signature"


def sign(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


class WebhookSink(Sink):
    type = "webhook"
    max_batch = 500

    def __init__(self, name: str, options: Options) -> None:
        super().__init__(name, options)
        self.url = options.secret("url", env=("WEBHOOK_URL",), required=True)
        self.format = options.str("format", "json")
        if self.format not in ("json", "ndjson"):
            raise ConfigError(f"sinks.{name}.format: expected json or ndjson, got {self.format!r}")
        self.headers = options.table("headers")
        for value in self.headers.values():
            register(value)
        self.signing_secret = options.secret("signing_secret")
        self._http = http_client(options.float("timeout", 15.0))

    def body(self, events: Sequence[SecurityEvent]) -> bytes:
        rows = [e.to_dict() for e in events]
        if self.format == "ndjson":
            return "\n".join(json.dumps(r, separators=(",", ":"), ensure_ascii=False) for r in rows).encode()
        return json.dumps(rows, separators=(",", ":"), ensure_ascii=False).encode()

    def _headers(self, body: bytes, count: int) -> Dict[str, str]:
        headers = {
            "Content-Type": "application/x-ndjson" if self.format == "ndjson" else "application/json",
            "X-EyalSec-Event-Count": str(count),
            "X-EyalSec-Timestamp": str(int(time.time())),
        }
        headers.update(self.headers)
        if self.signing_secret:
            headers[SIGNATURE_HEADER] = sign(self.signing_secret.reveal(), body)
        return headers

    def render(self, events: Sequence[SecurityEvent]) -> List[Request]:
        body = self.body(events)
        return [
            {
                "method": "POST",
                "url": "***",
                "headers": {
                    k: ("***" if k in self.headers else v) for k, v in self._headers(body, len(events)).items()
                },
                "json": [e.to_dict() for e in events],
            }
        ]

    def send(self, events: Sequence[SecurityEvent]) -> None:
        body = self.body(events)
        post(self._http, self.url.reveal(), content=body, headers=self._headers(body, len(events)), what=self.name)

    def close(self) -> None:
        self._http.close()
