"""Receiving events pushed by EyalSec event forwarding.

EyalSec can push events to an HTTPS address as they arrive
(https://eyalsec.com/docs/event-forwarding). ``eyalsec-forward receive`` is
such an address: it checks the ``X-EyalSec-Signature`` of every request,
reads the batch (``json``, ``ndjson`` or ``splunk_hec`` format) and hands it
to the same sinks the poller uses.

It answers 2xx only when every sink accepted the batch. Any other answer makes
EyalSec send the batch again, with the same ``X-EyalSec-Delivery`` id, and the
receiver then skips the sinks that already have it.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import ssl
import threading
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Set, Tuple

from .events import SecurityEvent, from_forwarded
from .forwarder import Forwarder
from .redact import Secret

log = logging.getLogger("eyalsec_forward.receiver")

SIGNATURE_HEADER = "X-EyalSec-Signature"
DELIVERY_HEADER = "X-EyalSec-Delivery"
MAX_BODY = 2 * 1024 * 1024  # a batch stays under about 900 KB


def signature(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def verify(secret: str, body: bytes, header: Optional[str]) -> bool:
    """Check the signature over the raw body, in constant time."""
    return hmac.compare_digest(signature(secret, body), (header or "").strip())


def parse_batch(body: bytes) -> List[SecurityEvent]:
    """Read a pushed batch in any of the three documented formats."""
    text = body.decode("utf-8").strip()
    if not text:
        return []
    objects: List[Any]
    if text.startswith("["):
        objects = json.loads(text)
    else:
        objects = [json.loads(line) for line in text.splitlines() if line.strip()]
    events = []
    for obj in objects:
        if isinstance(obj, dict) and isinstance(obj.get("event"), dict) and "sourcetype" in obj:
            obj = obj["event"]  # a Splunk HEC envelope
        if isinstance(obj, dict):
            event = from_forwarded(obj)
            if event is not None:
                events.append(event)
    return events


class Receiver:
    """The HTTP endpoint. :meth:`handle` is the whole logic, without sockets."""

    def __init__(self, forwarder: Forwarder, signing_secret: Secret, path: str = "/", remember: int = 2048) -> None:
        self.forwarder = forwarder
        self.secret = signing_secret
        self.path = path or "/"
        self._lock = threading.Lock()
        self._done: OrderedDict[str, Set[str]] = OrderedDict()
        self._remember = remember

    def handle(self, method: str, path: str, headers: Dict[str, str], body: bytes) -> Tuple[int, Dict[str, Any]]:
        if method == "GET" and path == "/healthz":
            return 200, {"ok": True}
        if method != "POST":
            return 405, {"error": "send a POST"}
        if path.split("?")[0].rstrip("/") != self.path.rstrip("/"):
            return 404, {"error": "not found"}
        if not verify(self.secret.reveal(), body, headers.get(SIGNATURE_HEADER.lower())):
            return 401, {"error": "bad signature"}
        try:
            events = parse_batch(body)
        except (ValueError, UnicodeDecodeError):
            return 400, {"error": "the body is not JSON events"}
        delivery = headers.get(DELIVERY_HEADER.lower(), "")
        with self._lock:
            done = self._done.setdefault(delivery, set()) if delivery else set()
            failed = []
            for sink in self.forwarder.sinks:
                if sink.name in done:
                    continue
                if self.forwarder.try_send(sink, events):
                    done.add(sink.name)
                else:
                    failed.append(sink.name)
            while len(self._done) > self._remember:
                self._done.popitem(last=False)
        if failed:
            return 503, {"error": "not delivered to: " + ", ".join(failed)}
        return 200, {"ok": True, "events": len(events)}


def serve(
    receiver: Receiver,
    host: str = "127.0.0.1",
    port: int = 8080,
    tls_cert: str = "",
    tls_key: str = "",
) -> ThreadingHTTPServer:
    """Build the server. The caller runs ``serve_forever`` and ``shutdown``."""

    class Handler(BaseHTTPRequestHandler):
        server_version = "eyalsec-forward"
        sys_version = ""

        def _answer(self, status: int, payload: Dict[str, Any]) -> None:
            data = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _run(self, method: str) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                self._answer(413, {"error": "body too large"})
                return
            body = self.rfile.read(length) if length else b""
            headers = {k.lower(): v for k, v in self.headers.items()}
            status, payload = receiver.handle(method, self.path, headers, body)
            self._answer(status, payload)

        def do_POST(self) -> None:  # noqa: N802 - the name http.server calls
            self._run("POST")

        def do_GET(self) -> None:  # noqa: N802
            self._run("GET")

        def log_message(self, format: str, *args: Any) -> None:
            log.debug("%s %s", self.address_string(), format % args)

    server = ThreadingHTTPServer((host, port), Handler)
    if tls_cert:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(tls_cert, tls_key or None)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    return server
