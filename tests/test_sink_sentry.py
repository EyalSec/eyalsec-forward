"""The Sentry sink: the official SDK pointed at a local fake of the
envelope endpoint (``POST /api/<project>/envelope/``)."""

from __future__ import annotations

import gzip
import json

import pytest

pytest.importorskip("sentry_sdk")

from eyalsec_forward.delivery import RetryableError  # noqa: E402
from eyalsec_forward.sinks import build  # noqa: E402


def envelope_items(req):
    body = req.body
    encoding = req.headers.get("content-encoding", "")
    if encoding == "gzip":
        body = gzip.decompress(body)
    elif encoding == "br":
        import brotli

        body = brotli.decompress(body)
    lines = body.split(b"\n")
    header = json.loads(lines[0])
    items = []
    i = 1
    while i + 1 < len(lines):
        if not lines[i].strip():
            i += 1
            continue
        items.append((json.loads(lines[i]), json.loads(lines[i + 1])))
        i += 2
    return header, items


def dsn(http) -> str:
    return http.url.replace("http://", "http://publickey123456@") + "/42"


def test_sentry_event_per_finding(http, event):
    sink = build("sentry", {"dsn": dsn(http), "environment": "prod"}, {})
    sink.send([event])
    sink.close()

    (req,) = [r for r in http.requests if r.path.startswith("/api/42/envelope")]
    assert req.method == "POST"
    assert "sentry_key=publickey123456" in req.headers["x-sentry-auth"]
    header, items = envelope_items(req)
    assert header["event_id"] == event.uuid
    ((item_header, payload),) = [i for i in items if i[0]["type"] == "event"]
    assert payload["event_id"] == event.uuid
    assert payload["level"] == "error"
    assert payload["message"] == "es-python high: os system from socket on web-01"
    assert payload["fingerprint"] == ["eyalsec", "12345"]
    assert payload["server_name"] == "web-01"
    assert payload["logger"] == "eyalsec.es-python"
    assert payload["environment"] == "prod"
    assert payload["culprit"] == "/srv/app/db.py:40"
    assert payload["timestamp"] == 1783252800.0
    assert payload["tags"] == {
        "eyalsec.product": "es-python",
        "eyalsec.severity": "high",
        "eyalsec.sink": "os system",
        "eyalsec.source": "socket",
        "eyalsec.machine": "web-01",
        "eyalsec.exploit": "unproven",
        "eyalsec.impact": "command injection",
    }
    assert payload["contexts"]["eyalsec"]["id"] == 12345
    assert payload["contexts"]["eyalsec"]["sink_code"].startswith("/srv/app/db.py:40")


def test_sentry_level_per_severity(http, event):
    sink = build("sentry", {"dsn": dsn(http)}, {})
    levels = {}
    for sev in ("info", "low", "medium", "high", "critical"):
        event.severity = sev
        levels[sev] = sink.event(event)["level"]
    sink.close()
    assert levels == {"info": "info", "low": "info", "medium": "warning", "high": "error", "critical": "fatal"}


def test_a_send_that_sentry_does_not_accept_fails_the_batch(http, event):
    http.default = (500, {}, b"")
    sink = build("sentry", {"dsn": dsn(http), "timeout": 5}, {})
    with pytest.raises(RetryableError, match="did not accept 1 of 1"):
        sink.send([event])
    http.default = (200, {"Content-Type": "application/json"}, b"{}")
    sink.send([event])  # the same event id again: Sentry stores a repeat once
    sink.close()


def test_the_dsn_is_never_rendered(http, event):
    sink = build("sentry", {"dsn": dsn(http)}, {})
    assert "publickey123456" not in json.dumps(sink.render([event])) and "publickey123456" not in repr(sink.dsn)
    sink.close()
