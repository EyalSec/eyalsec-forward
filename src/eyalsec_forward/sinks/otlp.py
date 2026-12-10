"""OpenTelemetry Logs over OTLP/HTTP.

Each event is one LogRecord, built with the official ``opentelemetry-sdk`` and
sent by the official ``opentelemetry-exporter-otlp-proto-http`` exporter to an
OTLP/HTTP logs endpoint (``/v1/logs``, protobuf): an OpenTelemetry Collector,
Grafana Loki, Grafana Alloy, or any backend that accepts OTLP.

Attribute names follow the OpenTelemetry semantic conventions where one exists
(``service.name`` and ``host.name`` on the resource; ``code.file.path``,
``code.line.number``, ``code.function.name``, ``code.stacktrace``,
``process.command_line`` and ``event.name`` on the record). Everything
specific to EyalSec is under ``eyalsec.``.
"""

from __future__ import annotations

import logging
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:  # opentelemetry-sdk 1.46 and later
    from opentelemetry.exporter.otlp.proto.http.log_exporter import OTLPLogExporter
    from opentelemetry.logs import SeverityNumber
    from opentelemetry.sdk.logs import LoggerProvider, LogRecordProcessor
    from opentelemetry.sdk.logs.export import LogRecordExportResult
except ImportError:  # opentelemetry-sdk 1.41 to 1.45
    from opentelemetry._logs import SeverityNumber  # type: ignore[no-redef]
    from opentelemetry.exporter.otlp.proto.http._log_exporter import OTLPLogExporter  # type: ignore[no-redef]
    from opentelemetry.sdk._logs import LoggerProvider, LogRecordProcessor  # type: ignore[no-redef]
    from opentelemetry.sdk._logs.export import LogRecordExportResult  # type: ignore[no-redef]

from opentelemetry.sdk.resources import Resource

from .. import __version__
from ..config import Options
from ..delivery import RetryableError
from ..events import SecurityEvent
from ..redact import register
from . import Request, Sink

log = logging.getLogger("eyalsec_forward.sinks.otlp")

EVENT_NAME = "eyalsec.security_event"
SCOPE_NAME = "eyalsec-forward"

SEVERITY_NUMBER = {
    "info": SeverityNumber.INFO,
    "low": SeverityNumber.INFO2,
    "medium": SeverityNumber.WARN,
    "high": SeverityNumber.ERROR,
    "critical": SeverityNumber.FATAL,
}


def record_attributes(event: SecurityEvent) -> Dict[str, Any]:
    """The LogRecord attributes of one event. Empty values are left out."""
    path, line, function = event.code_location()
    attrs: Dict[str, Any] = {
        "event.name": EVENT_NAME,
        "code.file.path": path,
        "code.line.number": line,
        "code.function.name": function,
        "code.stacktrace": event.trace,
        "process.command_line": event.cmdline,
        "eyalsec.event.id": event.id,
        "eyalsec.event.key": event.event_key,
        "eyalsec.product": event.product,
        "eyalsec.agent_kind": event.agent_kind,
        "eyalsec.severity": event.severity,
        "eyalsec.machine": event.machine_name,
        "eyalsec.sink": event.where,
        "eyalsec.source": event.source,
        "eyalsec.value": event.str_repr,
        "eyalsec.count": event.count,
        "eyalsec.context": event.context,
        "eyalsec.exploit": event.exploit,
        "eyalsec.impact": event.impact_labels,
        "eyalsec.labels": list(event.labels),
        "eyalsec.origin": event.origin,
        "eyalsec.repr_created": event.repr_created,
        "eyalsec.source_code": event.source_code,
        "eyalsec.sink_code": event.sink_code,
        "eyalsec.run_uid": event.run_uid,
        "eyalsec.extension": event.extension,
        "eyalsec.sanitize_reason": event.sanitize_reason,
        "eyalsec.suppressed": event.suppressed,
        "eyalsec.test": event.test,
    }
    return {k: v for k, v in attrs.items() if v not in ("", None, [], False)}


class _Collector(LogRecordProcessor):  # type: ignore[misc]
    """Keeps the records the SDK builds, so one request can carry a batch."""

    def __init__(self) -> None:
        self.records: List[Any] = []

    def on_emit(self, log_record: Any) -> None:
        self.records.append(log_record)

    emit = on_emit  # the method's name before opentelemetry-sdk 1.35

    # The SDK's signatures differ between versions, so both take anything.
    def shutdown(self, *args: Any, **kwargs: Any) -> None:
        self.records = []

    def force_flush(self, *args: Any, **kwargs: Any) -> bool:
        return True


class OTLPSink(Sink):
    type = "otlp"
    max_batch = 500

    def __init__(self, name: str, options: Options) -> None:
        super().__init__(name, options)
        # Left empty, the exporter reads OTEL_EXPORTER_OTLP_LOGS_ENDPOINT, then
        # OTEL_EXPORTER_OTLP_ENDPOINT, then http://localhost:4318/v1/logs.
        self.endpoint = options.str("endpoint")
        self.headers = options.table("headers")
        for secret in self.headers.values():
            register(secret)
        self.timeout = options.float("timeout", 10.0)
        self.service_name = options.str("service_name")
        self.resource_attributes = options.table("resource_attributes")
        compression = options.str("compression")
        kwargs: Dict[str, Any] = {"timeout": self.timeout}
        if self.endpoint:
            kwargs["endpoint"] = self.endpoint
        if self.headers:
            kwargs["headers"] = dict(self.headers)
        if compression:
            from opentelemetry.exporter.otlp.proto.http import Compression

            kwargs["compression"] = Compression(compression.lower())
        self._exporter = OTLPLogExporter(**kwargs)
        self._collector = _Collector()
        self._providers: Dict[Tuple[str, str], Any] = {}

    # The resource says who the telemetry is about: the product is the service
    # and the machine that reported the event is the host.
    def _logger(self, event: SecurityEvent) -> Any:
        key = (event.product, event.machine_name)
        if key not in self._providers:
            attributes: Dict[str, Any] = {"service.name": self.service_name or event.product}
            if event.machine_name:
                attributes["host.name"] = event.machine_name
            attributes.update(self.resource_attributes)
            provider = LoggerProvider(resource=Resource(attributes))
            provider.add_log_record_processor(self._collector)
            self._providers[key] = provider
        return self._providers[key].get_logger(SCOPE_NAME, __version__)

    def _records(self, events: Sequence[SecurityEvent], observed_ns: Optional[int] = None) -> List[Any]:
        self._collector.records = []
        observed = observed_ns if observed_ns is not None else time.time_ns()
        for event in events:
            self._logger(event).emit(
                timestamp=int(event.timestamp * 1_000_000) * 1000,
                observed_timestamp=observed,
                severity_number=SEVERITY_NUMBER.get(event.severity, SeverityNumber.UNSPECIFIED),
                severity_text=event.severity,
                body=event.message,
                attributes=record_attributes(event),
                event_name=EVENT_NAME,
            )
        records, self._collector.records = self._collector.records, []
        return records

    def render(self, events: Sequence[SecurityEvent]) -> List[Request]:
        out = []
        for event in events:
            out.append(
                {
                    "resource": {
                        "service.name": self.service_name or event.product,
                        "host.name": event.machine_name,
                        **self.resource_attributes,
                    },
                    "time": event.time,
                    "severity_text": event.severity,
                    "severity_number": int(SEVERITY_NUMBER.get(event.severity, SeverityNumber.UNSPECIFIED).value),
                    "event_name": EVENT_NAME,
                    "body": event.message,
                    "attributes": record_attributes(event),
                }
            )
        return [
            {"method": "POST", "url": self.endpoint or "(from OTEL_EXPORTER_OTLP_* or the default)", "log_records": out}
        ]

    def send(self, events: Sequence[SecurityEvent]) -> None:
        records = self._records(events)
        result = self._exporter.export(records)
        if result is not LogRecordExportResult.SUCCESS:
            # The exporter has already retried inside its own timeout and does
            # not say why it gave up, so the batch is offered again later.
            raise RetryableError(f"{self.name}: the OTLP endpoint did not accept the batch")

    def close(self) -> None:
        try:
            self._exporter.shutdown()
        except Exception:  # pragma: no cover - nothing useful to do at exit
            pass
