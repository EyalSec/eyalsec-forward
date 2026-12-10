"""Datadog, Splunk, Elasticsearch and webhook sinks against a local fake.

Each test asserts the request a destination would receive: path, headers and
the exact body. The expected shapes come from the vendors' public API docs
(linked in each sink module); no vendor account is involved.
"""

from __future__ import annotations

import gzip
import hashlib
import hmac
import json

import pytest

from eyalsec_forward.delivery import PermanentError, RetryableError
from eyalsec_forward.events import from_api_row
from eyalsec_forward.sinks import build

from .conftest import api_row

EVENT_JSON = {
    "time": "2026-07-05T12:00:00Z",
    "id": 12345,
    "vendor": "EyalSec",
    "product": "es-python",
    "agent_kind": "python",
    "severity": "high",
    "message": "es-python high: os system from socket on web-01",
    "machine": "web-01",
    "sink": "os system",
    "source": "socket",
    "value": "'id'",
    "count": 1,
    "exploit": "unproven",
    "origin": "socket:10.0.0.7",
    "repr_created": "<str 'id'>",
    "trace": 'Traceback (most recent call last):\n  File "/srv/app/handler.py", line 12, in handle\n'
    '    run(q)\n  File "/srv/app/db.py", line 40, in run\n    cur.execute(sql)',
    "source_code": "/srv/app/handler.py:12\n  11    q = request.args['q']\n> 12    run(q)",
    "sink_code": "/srv/app/db.py:40\n> 40    cur.execute(sql)",
    "run_uid": "9f2c1d4ab8e0472c93ad5f6178be20c4",
    "cmdline": "es-python app.py --port 8080 --token [masked]",
    "sanitize_reason": "This value was not sanitized.",
    "impact_tags": [{"label": "command injection", "sev": "critical"}],
    "labels": ["triage"],
}


def test_the_event_json_every_sink_embeds(event):
    assert event.to_dict() == EVENT_JSON


# --------------------------------------------------------------------------- datadog


def test_datadog_logs_v2_wire_format(http, event):
    http.default = (202, {"Content-Type": "application/json"}, b"{}")
    sink = build(
        "datadog", {"api_key": "dd-api-key-1234", "logs_url": http.url + "/api/v2/logs", "tags": ["env:prod"]}, {}
    )
    sink.send([event])
    (req,) = http.requests
    assert (req.method, req.path) == ("POST", "/api/v2/logs")
    assert req.headers["dd-api-key"] == "dd-api-key-1234"
    assert req.headers["content-type"] == "application/json"
    assert req.headers["content-encoding"] == "gzip"
    assert json.loads(gzip.decompress(req.body)) == [
        {
            "ddsource": "es-python",
            "ddtags": "severity:high,product:es-python,sink:os_system,taint_source:socket,exploit:unproven,"
            "impact:command_injection,env:prod",
            "hostname": "web-01",
            "message": "es-python high: os system from socket on web-01",
            "service": "es-python",
            "status": "error",
            "timestamp": 1783252800000,
            "eyalsec": EVENT_JSON,
        }
    ]


def test_datadog_default_urls_follow_the_site():
    sink = build("datadog", {"api_key": "dd-api-key-1234", "site": "us5.datadoghq.com"}, {})
    assert sink.logs_url == "https://http-intake.logs.us5.datadoghq.com/api/v2/logs"
    assert sink.events_url == "https://api.us5.datadoghq.com/api/v1/events"


def test_datadog_uncompressed_and_events_api(http, event):
    http.default = (202, {"Content-Type": "application/json"}, b'{"status":"ok"}')
    sink = build(
        "datadog",
        {"api_key": "dd-api-key-1234", "logs_url": http.url + "/api/v2/logs", "events_url": http.url + "/api/v1/events",
         "events": True, "gzip": False},
        {},
    )  # fmt: skip
    sink.send([event])
    logs, ev = http.requests
    assert "content-encoding" not in logs.headers and logs.json()[0]["ddsource"] == "es-python"
    assert (ev.method, ev.path, ev.headers["dd-api-key"]) == ("POST", "/api/v1/events", "dd-api-key-1234")
    body = ev.json()
    assert body["title"] == "es-python high: os system from socket on web-01"
    assert body["text"].startswith("es-python high: os system from socket on web-01\nValue: 'id'\n")
    assert len(body["text"]) <= 4000
    del body["text"]
    assert body == {
        "title": "es-python high: os system from socket on web-01",
        "alert_type": "error",
        "priority": "normal",
        "aggregation_key": "eyalsec-12345",
        "date_happened": 1783252800,
        "host": "web-01",
        "source_type_name": "es-python",
        "tags": ["severity:high", "product:es-python", "sink:os_system", "taint_source:socket", "exploit:unproven",
                 "impact:command_injection"],
    }  # fmt: skip


def test_datadog_status_per_severity(event):
    sink = build("datadog", {"api_key": "dd-api-key-1234"}, {})
    seen = {}
    for sev in ("info", "low", "medium", "high", "critical"):
        event.severity = sev
        seen[sev] = (sink.log(event)["status"], sink.event(event)["alert_type"])
    assert seen == {
        "info": ("info", "info"),
        "low": ("notice", "info"),
        "medium": ("warning", "warning"),
        "high": ("error", "error"),
        "critical": ("critical", "error"),
    }


def test_datadog_splits_requests_at_1000_logs(event):
    sink = build("datadog", {"api_key": "dd-api-key-1234"}, {})
    assert [len(b) for b in sink._log_requests([event] * 2500)] == [1000, 1000, 500]


def test_datadog_errors(http, event):
    sink = build("datadog", {"api_key": "dd-api-key-1234", "logs_url": http.url + "/api/v2/logs"}, {})
    http.answers = [(403, {}, b'{"errors":["Forbidden"]}')]
    with pytest.raises(PermanentError) as err:
        sink.send([event])
    assert "dd-api-key-1234" not in str(err.value)
    http.answers = [(429, {"Retry-After": "3"}, b"")]
    with pytest.raises(RetryableError) as err:
        sink.send([event])
    assert err.value.retry_after == 3.0


# --------------------------------------------------------------------------- splunk


def test_splunk_hec_wire_format(http, event):
    http.default = (200, {"Content-Type": "application/json"}, b'{"text":"Success","code":0}')
    other = from_api_row(api_row(12346, "2026-07-05T12:00:01.500Z", machine="web-02", severity="critical"))
    sink = build("splunk", {"url": http.url, "token": "hec-token-1234", "index": "security"}, {})
    sink.send([event, other])
    (req,) = http.requests
    assert (req.method, req.path) == ("POST", "/services/collector/event")
    assert req.headers["authorization"] == "Splunk hec-token-1234"
    first, second = [json.loads(line) for line in req.body.decode().split("\n")]
    assert first == {
        "time": 1783252800.0,
        "host": "web-01",
        "source": "eyalsec",
        "sourcetype": "eyalsec:event",
        "index": "security",
        "event": EVENT_JSON,
    }
    assert (second["time"], second["host"], second["event"]["severity"]) == (1783252801.5, "web-02", "critical")


def test_splunk_url_forms_and_errors(http, event):
    for given in (http.url, http.url + "/", http.url + "/services/collector", http.url + "/services/collector/event"):
        assert (
            build("splunk", {"url": given, "token": "hec-token-1234"}, {}).url == http.url + "/services/collector/event"
        )
    sink = build("splunk", {"url": http.url, "token": "hec-token-1234"}, {})
    http.answers = [(403, {}, b'{"text":"Invalid token","code":4}')]
    with pytest.raises(PermanentError, match="HTTP 403"):
        sink.send([event])
    http.answers = [(503, {}, b'{"text":"Server is busy","code":9}')]
    with pytest.raises(RetryableError, match="HTTP 503"):
        sink.send([event])
    assert "index" not in sink.envelope(event)


# --------------------------------------------------------------------------- elastic


def test_elastic_bulk_wire_format_and_ecs_document(http, event):
    http.default = (200, {"Content-Type": "application/json"},
                    b'{"errors":false,"items":[{"create":{"status":201}}]}')  # fmt: skip
    sink = build("elastic", {"url": http.url, "api_key": "ZXM6a2V5MTIzNDU2"}, {})
    sink.send([event])
    (req,) = http.requests
    assert (req.method, req.path) == ("POST", "/_bulk")
    assert req.headers["authorization"] == "ApiKey ZXM6a2V5MTIzNDU2"
    assert req.headers["content-type"] == "application/x-ndjson"
    assert req.body.endswith(b"\n")
    action, doc = [json.loads(line) for line in req.body.decode().splitlines()]
    assert action == {"create": {"_index": "logs-eyalsec.events-default", "_id": event.uuid}}
    eyalsec = dict(EVENT_JSON, sink_file="/srv/app/db.py", sink_line=40)
    for moved in ("time", "message", "vendor", "severity"):
        del eyalsec[moved]
    assert doc == {
        "@timestamp": "2026-07-05T12:00:00Z",
        "ecs": {"version": "8.17.0"},
        "data_stream": {"type": "logs", "dataset": "eyalsec.events", "namespace": "default"},
        "message": "es-python high: os system from socket on web-01",
        "event": {
            "kind": "alert",
            "category": ["intrusion_detection"],
            "type": ["info"],
            "module": "eyalsec",
            "dataset": "eyalsec.events",
            "provider": "es-python",
            "id": "12345",
            "action": "os system",
            "severity": 4,
            "reason": "This value was not sanitized.",
        },
        "log": {"level": "high"},
        "host": {"name": "web-01"},
        "observer": {"vendor": "EyalSec", "product": "es-python"},
        "rule": {"name": "os system"},
        "vulnerability": {"scanner": {"vendor": "EyalSec"}, "severity": "high", "category": ["command injection"]},
        "process": {"command_line": "es-python app.py --port 8080 --token [masked]"},
        "related": {"hosts": ["web-01"]},
        "tags": ["eyalsec", "es-python"],
        "eyalsec": eyalsec,
    }


def test_elastic_basic_auth_index_and_pipeline(http, event):
    http.default = (200, {"Content-Type": "application/json"}, b'{"errors":false,"items":[]}')
    sink = build("elastic", {"url": http.url + "/", "username": "elastic", "password": "pw-123456",
                             "index": "eyalsec", "pipeline": "geo"}, {})  # fmt: skip
    sink.send([event])
    (req,) = http.requests
    assert req.path == "/_bulk?pipeline=geo"
    assert req.headers["authorization"] == "Basic ZWxhc3RpYzpwdy0xMjM0NTY="
    assert json.loads(req.body.decode().splitlines()[0]) == {"create": {"_index": "eyalsec", "_id": event.uuid}}


def test_elastic_reads_the_per_document_results(http, event):
    sink = build("elastic", {"url": http.url, "api_key": "ZXM6a2V5MTIzNDU2"}, {})
    js = {"Content-Type": "application/json"}
    # Already stored (a repeat of an earlier batch): delivered.
    http.answers = [
        (
            200,
            js,
            b'{"errors":true,"items":[{"create":{"status":409,"error":{"type":"version_conflict_engine_exception"}}}]}',
        )
    ]
    sink.send([event])
    http.answers = [
        (
            200,
            js,
            b'{"errors":true,"items":[{"create":{"status":429,"error":{"type":"es_rejected_execution_exception","reason":"queue full"}}}]}',
        )
    ]
    with pytest.raises(RetryableError, match="429 es_rejected_execution_exception"):
        sink.send([event])
    http.answers = [
        (
            200,
            js,
            b'{"errors":true,"items":[{"create":{"status":400,"error":{"type":"mapper_parsing_exception","reason":"bad field"}}}]}',
        )
    ]
    with pytest.raises(PermanentError, match="400 mapper_parsing_exception"):
        sink.send([event])
    http.answers = [(401, js, b'{"error":{"type":"security_exception"}}')]
    with pytest.raises(PermanentError, match="HTTP 401"):
        sink.send([event])


def test_elastic_needs_credentials():
    from eyalsec_forward.config import ConfigError

    with pytest.raises(ConfigError, match="api_key"):
        build("elastic", {"url": "https://es.example.com:9200"}, {})


# --------------------------------------------------------------------------- webhook


def test_webhook_json_signed_like_eyalsec_event_forwarding(http, event):
    sink = build(
        "webhook",
        {
            "url": http.url + "/hook",
            "signing_secret": "esfwd_test_secret",
            "headers": {"Authorization": "Bearer tok-123456"},
        },
        {},
    )
    sink.send([event])
    (req,) = http.requests
    assert (req.method, req.path) == ("POST", "/hook")
    assert req.headers["content-type"] == "application/json"
    assert req.headers["authorization"] == "Bearer tok-123456"
    assert req.headers["x-eyalsec-event-count"] == "1"
    assert req.headers["user-agent"].startswith("eyalsec-forward/")
    assert req.json() == [EVENT_JSON]
    expected = "sha256=" + hmac.new(b"esfwd_test_secret", req.body, hashlib.sha256).hexdigest()
    assert req.headers["x-eyalsec-signature"] == expected


def test_webhook_ndjson_and_no_signature_by_default(http, event):
    sink = build("webhook", {"url": http.url + "/hook", "format": "ndjson"}, {})
    sink.send([event, event])
    (req,) = http.requests
    assert req.headers["content-type"] == "application/x-ndjson"
    assert "x-eyalsec-signature" not in req.headers
    assert [json.loads(line) for line in req.body.decode().split("\n")] == [EVENT_JSON, EVENT_JSON]


def test_webhook_dry_run_shows_neither_the_url_nor_the_headers_it_was_given(event):
    sink = build(
        "webhook", {"url": "https://hooks.example.com/T0/B0/secretpath", "headers": {"X-Token": "tok-999999"}}, {}
    )
    text = json.dumps(sink.render([event]))
    assert "secretpath" not in text and "tok-999999" not in text
