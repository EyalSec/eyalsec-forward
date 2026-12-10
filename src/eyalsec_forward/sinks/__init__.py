"""Sinks: where events are forwarded to.

A sink does two things. :meth:`Sink.render` turns a batch of events into the
exact requests it would send, with no side effect, which is what ``--dry-run``
prints and what the tests assert. :meth:`Sink.send` delivers a batch and
raises :class:`~eyalsec_forward.delivery.DeliveryError` when the destination
did not accept it.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence

from ..config import ConfigError, Options
from ..events import SecurityEvent

Request = Dict[str, Any]


class Sink:
    """Base class. A subclass sets ``type`` and implements render and send."""

    type = ""
    #: The most events one request to this destination may carry.
    max_batch = 100

    def __init__(self, name: str, options: Options) -> None:
        self.name = name

    def render(self, events: Sequence[SecurityEvent]) -> List[Request]:
        raise NotImplementedError

    def send(self, events: Sequence[SecurityEvent]) -> None:
        raise NotImplementedError

    def close(self) -> None:
        """Release connections. Called once at exit."""


def _load(kind: str) -> Callable[..., Sink]:
    if kind == "otlp":
        from .otlp import OTLPSink

        return OTLPSink
    if kind == "datadog":
        from .datadog import DatadogSink

        return DatadogSink
    if kind == "sentry":
        from .sentry import SentrySink

        return SentrySink
    if kind == "splunk":
        from .splunk import SplunkSink

        return SplunkSink
    if kind == "elastic":
        from .elastic import ElasticSink

        return ElasticSink
    if kind == "syslog":
        from .syslog import SyslogSink

        return SyslogSink
    if kind == "webhook":
        from .webhook import WebhookSink

        return WebhookSink
    raise ConfigError(f"unknown sink type {kind!r}; expected one of {', '.join(SINK_TYPES)}")


SINK_TYPES = ("otlp", "datadog", "sentry", "splunk", "elastic", "syslog", "webhook")


def build(name: str, table: Optional[Mapping[str, Any]] = None, env: Optional[Mapping[str, str]] = None) -> Sink:
    """Create the sink called ``name``. Its type is ``table["type"]``, and
    defaults to its name, so ``[sinks.splunk]`` is a Splunk sink and
    ``[sinks.soc]`` with ``type = "splunk"`` is another one."""
    table = dict(table or {})
    kind = str(table.get("type") or name).lower()
    options = Options(name, table, env)
    try:
        sink = _load(kind)(name, options)
    except ImportError as exc:
        raise ConfigError(
            f"sinks.{name}: the {kind} sink needs an extra package ({exc.name}). "
            f'Install it with: pip install "eyalsec-forward[{kind}]"'
        ) from None
    options.finish()
    return sink


def build_all(tables: Mapping[str, Mapping[str, Any]], env: Optional[Mapping[str, str]] = None) -> List[Sink]:
    if not tables:
        raise ConfigError(
            "no sink is configured. Add a [sinks.<name>] table to the config file, "
            f"or set EYALSEC_FORWARD_SINKS to a list from: {', '.join(SINK_TYPES)}"
        )
    return [build(name, table, env) for name, table in tables.items()]


__all__ = ["Sink", "Request", "SINK_TYPES", "build", "build_all"]
