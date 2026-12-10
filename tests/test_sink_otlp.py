"""The OTLP sink against a local OTLP/HTTP endpoint.

The fake endpoint decodes the request with the protobuf classes of
``opentelemetry-proto``, the same message a Collector receives on
``/v1/logs``.
"""

from __future__ import annotations

import gzip

import pytest

pytest.importorskip("opentelemetry.sdk")

from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest  # noqa: E402

from eyalsec_forward.delivery import RetryableError  # noqa: E402
from eyalsec_forward.events import from_api_row  # noqa: E402
from eyalsec_forward.sinks import build  # noqa: E402

from .conftest import api_row  # noqa: E402


def decode(req) -> ExportLogsServiceRequest:
    body = req.body
    if req.headers.get("content-encoding") == "gzip":
        body = gzip.decompress(body)
    message = ExportLogsServiceRequest()
    message.ParseFromString(body)
    return message


def value(any_value):
    kind = any_value.WhichOneof("value")
    if kind == "array_value":
        return [value(v) for v in any_value.array_value.values]
    return getattr(any_value, kind)


def attrs(pairs):
    return {kv.key: value(kv.value) for kv in pairs}


def test_otlp_http_wire_format(http, event):
    http.default = (200, {"Content-Type": "application/x-protobuf"}, b"")
    sink = build("otlp", {"endpoint": http.url + "/v1/logs", "headers": {"Authorization": "Bearer otlp-token-1"}}, {})
    sink.send([event])
    sink.close()

    (req,) = http.requests
    assert (req.method, req.path) == ("POST", "/v1/logs")
    assert req.headers["content-type"] == "application/x-protobuf"
    assert req.headers["authorization"] == "Bearer otlp-token-1"

    message = decode(req)
    (resource_logs,) = message.resource_logs
    resource = attrs(resource_logs.resource.attributes)
    assert resource["service.name"] == "es-python"
    assert resource["host.name"] == "web-01"

    (scope_logs,) = resource_logs.scope_logs
    assert scope_logs.scope.name == "eyalsec-forward"
    (record,) = scope_logs.log_records
    assert record.time_unix_nano == 1783252800 * 10**9
    assert record.observed_time_unix_nano > 0
    assert record.severity_text == "high"
    assert record.severity_number == 17  # SEVERITY_NUMBER_ERROR
    assert record.body.string_value == "es-python high: os system from socket on web-01"
    assert record.event_name == "eyalsec.security_event"
    assert attrs(record.attributes) == {
        "event.name": "eyalsec.security_event",
        "code.file.path": "/srv/app/db.py",
        "code.line.number": 40,
        "code.stacktrace": event.trace,
        "process.command_line": "es-python app.py --port 8080 --token [masked]",
        "eyalsec.event.id": 12345,
        "eyalsec.product": "es-python",
        "eyalsec.agent_kind": "python",
        "eyalsec.severity": "high",
        "eyalsec.machine": "web-01",
        "eyalsec.sink": "os system",
        "eyalsec.source": "socket",
        "eyalsec.value": "'id'",
        "eyalsec.count": 1,
        "eyalsec.exploit": "unproven",
        "eyalsec.impact": ["command injection"],
        "eyalsec.labels": ["triage"],
        "eyalsec.origin": "socket:10.0.0.7",
        "eyalsec.repr_created": "<str 'id'>",
        "eyalsec.source_code": event.source_code,
        "eyalsec.sink_code": event.sink_code,
        "eyalsec.run_uid": "9f2c1d4ab8e0472c93ad5f6178be20c4",
        "eyalsec.sanitize_reason": "This value was not sanitized.",
    }


def test_one_request_carries_the_batch_grouped_by_machine(http, event):
    http.default = (200, {}, b"")
    other = from_api_row(api_row(2, "2026-07-05T12:00:02Z", machine="web-02", severity="critical"))
    third = from_api_row(api_row(3, "2026-07-05T12:00:03Z", machine="web-01", severity="info"))
    sink = build("otlp", {"endpoint": http.url + "/v1/logs", "service_name": "shop",
                          "resource_attributes": {"deployment.environment.name": "prod"}}, {})  # fmt: skip
    sink.send([event, other, third])
    sink.close()
    (req,) = http.requests
    by_host = {}
    for rl in decode(req).resource_logs:
        res = attrs(rl.resource.attributes)
        assert res["service.name"] == "shop" and res["deployment.environment.name"] == "prod"
        by_host[res["host.name"]] = [
            (r.severity_text, r.severity_number) for sl in rl.scope_logs for r in sl.log_records
        ]
    assert by_host == {"web-01": [("high", 17), ("info", 9)], "web-02": [("critical", 21)]}


def test_a_refusing_endpoint_fails_the_batch(http, event):
    http.default = (400, {}, b"bad request")
    sink = build("otlp", {"endpoint": http.url + "/v1/logs", "timeout": 2}, {})
    with pytest.raises(RetryableError, match="did not accept"):
        sink.send([event])
    sink.close()
    # Nothing is kept from the failed batch: the next one is sent on its own.
    http.requests.clear()
    http.default = (200, {}, b"")
    sink = build("otlp", {"endpoint": http.url + "/v1/logs"}, {})
    sink.send([event])
    sink.close()
    assert len(decode(http.requests[0]).resource_logs[0].scope_logs[0].log_records) == 1


def test_the_endpoint_can_come_from_the_standard_otel_variable(http, event, monkeypatch):
    http.default = (200, {}, b"")
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", http.url + "/custom/v1/logs")
    sink = build("otlp", {}, {})
    sink.send([event])
    sink.close()
    assert http.requests[0].path == "/custom/v1/logs"
