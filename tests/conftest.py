"""Local fakes: an HTTP server that records requests, and an EyalSec API.

No test talks to a real service. The fake EyalSec API answers in the shapes
of the API reference (https://eyalsec.com/docs/api-events); the sink tests
assert the bytes a destination would receive.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, List, Optional, Tuple

import pytest

from eyalsec_forward.events import SecurityEvent, parse_time

API_KEY = "es2_TESTKEYdoNotUse000000000000000000000000"


class Recorded:
    def __init__(self, method: str, path: str, headers: Dict[str, str], body: bytes) -> None:
        self.method = method
        self.path = path
        self.headers = headers  # lower-cased names
        self.body = body

    def json(self) -> Any:
        return json.loads(self.body)


Answer = Tuple[int, Dict[str, str], bytes]


class FakeHTTP:
    """Records every request and answers from a queue, then with ``default``."""

    def __init__(self) -> None:
        self.requests: List[Recorded] = []
        self.answers: List[Answer] = []
        self.default: Answer = (200, {"Content-Type": "application/json"}, b"{}")
        self.route: Optional[Callable[[Recorded], Optional[Answer]]] = None
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                rec = Recorded(self.command, self.path, {k.lower(): v for k, v in self.headers.items()}, body)
                fake.requests.append(rec)
                answer = fake.route(rec) if fake.route else None
                if answer is None:
                    answer = fake.answers.pop(0) if fake.answers else fake.default
                status, headers, payload = answer
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_GET = do_POST = do_PUT = _handle  # noqa: N815

            def log_message(self, *args: Any) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def http():
    fake = FakeHTTP()
    yield fake
    fake.close()


def api_row(
    event_id: int,
    created_at: str,
    where: str = "os system",
    severity: str = "high",
    machine: str = "web-01",
    value: str = "'id'",
    count: int = 1,
    kind: str = "python",
    taint_source: str = "socket",
    exploit: str = "unproven",
) -> List[Any]:
    """One event row, the 18 values of the API reference, in order."""
    return [
        created_at, where, value, count, machine, severity, kind, event_id,
        "", "", False, "This value was not sanitized.",
        [{"label": "command injection", "sev": "critical"}],
        [{"id": 1, "name": "triage", "color": "amber"}], False, "", taint_source, exploit,
    ]  # fmt: skip


DETAIL = {
    "trace": 'Traceback (most recent call last):\n  File "/srv/app/handler.py", line 12, in handle\n'
    '    run(q)\n  File "/srv/app/db.py", line 40, in run\n    cur.execute(sql)',
    "source": "",
    "origin": "socket:10.0.0.7",
    "repr_created": "<str 'id'>",
    "source_code": "/srv/app/handler.py:12\n  11    q = request.args['q']\n> 12    run(q)",
    "sink_code": "/srv/app/db.py:40\n> 40    cur.execute(sql)",
    "detail": "",
    "comment": "",
    "extension": {"id": "", "name": "", "version": "", "label": ""},
    "runs": [
        {
            "run_uid": "9f2c1d4ab8e0472c93ad5f6178be20c4",
            "cmdline": "es-python app.py --port 8080 --token [masked]",
            "env": "",
            "count": 12,
            "first_seen": "2026-09-17T08:12:03Z",
            "last_seen": "2026-09-17T09:40:51Z",
        }
    ],
}


class FakeEyalSec(FakeHTTP):
    """The events query and the event detail, as the API reference gives them."""

    def __init__(self, page_size: int = 2) -> None:
        super().__init__()
        self.rows: List[List[Any]] = []
        self.page_size = page_size
        self.empty_first_page = False
        self.fail_next: List[Answer] = []
        self.route = self._route

    def add(self, *rows: List[Any]) -> None:
        self.rows.extend(rows)

    @property
    def queries(self) -> List[Dict[str, Any]]:
        return [r.json() for r in self.requests if r.path == "/api/get_all_events_with_count/"]

    @property
    def detail_calls(self) -> List[str]:
        return [r.path for r in self.requests if r.path.startswith("/api/event/")]

    def _route(self, rec: Recorded) -> Optional[Answer]:
        js = {"Content-Type": "application/json"}
        if rec.headers.get("x-api-key") != API_KEY:
            return 401, js, b'{"error":"invalid or expired API key"}'
        if self.fail_next:
            return self.fail_next.pop(0)
        if rec.method == "POST" and rec.path == "/api/get_all_events_with_count/":
            return 200, js, json.dumps(self._query(rec.json())).encode()
        if rec.method == "GET" and rec.path.startswith("/api/event/"):
            event_id = int(rec.path.rsplit("/", 1)[1])
            if not any(r[7] == event_id for r in self.rows):
                return 404, js, b'{"error":"not found"}'
            return 200, js, json.dumps(DETAIL).encode()
        return 404, js, b'{"error":"not found"}'

    def _query(self, body: Dict[str, Any]) -> Dict[str, Any]:
        rows = sorted(self.rows, key=lambda r: (parse_time(r[0]), r[7]), reverse=True)
        if body.get("from"):
            rows = [r for r in rows if parse_time(r[0]) >= parse_time(_bound(body["from"]))]
        if body.get("to"):
            rows = [r for r in rows if parse_time(r[0]) <= parse_time(_bound(body["to"]))]
        if body.get("severity"):
            rows = [r for r in rows if r[5] in body["severity"]]
        if body.get("view"):
            rows = [r for r in rows if r[6] == body["view"]]
        if body.get("machine"):
            rows = [r for r in rows if r[4] == body["machine"]]
        cursor = body.get("cursor") or ""
        if self.empty_first_page and not cursor:
            # "A short page is not the last page": nothing here, more further back.
            return self._page([], "o0", exhausted=False)
        offset = int(cursor[1:]) if cursor else 0
        page = rows[offset : offset + self.page_size]
        more = offset + self.page_size < len(rows)
        return self._page(page, f"o{offset + self.page_size}" if more else "", exhausted=not more)

    @staticmethod
    def _page(rows: List[List[Any]], next_cursor: str, exhausted: bool) -> Dict[str, Any]:
        return {
            "events": rows,
            "next_cursor": next_cursor,
            "scanned": len(rows),
            "exhausted": exhausted,
            "oldest_examined": rows[-1][0] if rows else "",
            "event_limit": -1,
            "event_limit_monthly": False,
        }


def _bound(text: str) -> str:
    return text + "T00:00:00Z" if len(text) == 10 else text


@pytest.fixture
def api():
    fake = FakeEyalSec()
    yield fake
    fake.close()


@pytest.fixture
def event() -> SecurityEvent:
    """A complete event, as the poller builds one from a row and its detail."""
    from eyalsec_forward.events import add_detail, from_api_row

    ev = from_api_row(api_row(12345, "2026-07-05T12:00:00Z"), base_url="https://eyalsec.com")
    assert ev is not None
    return add_detail(ev, DETAIL)


@pytest.fixture
def clock():
    class Clock:
        now = datetime(2026, 7, 5, 13, 0, 0, tzinfo=timezone.utc)

        def __call__(self) -> datetime:
            return self.now

    return Clock()


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    """No test reads the developer's own keys or endpoints."""
    import os

    for name in list(os.environ):
        if name.startswith(
            ("EYALSEC_", "DD_", "DATADOG_", "SENTRY_", "SPLUNK_", "ELASTIC", "OTEL_", "SYSLOG_", "WEBHOOK_")
        ):
            monkeypatch.delenv(name, raising=False)
