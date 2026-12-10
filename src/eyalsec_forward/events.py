"""The one event shape every sink reads.

An event reaches the forwarder in one of two documented shapes:

* a row of ``POST /api/get_all_events_with_count/`` (an array read by
  position), optionally completed by ``GET /api/event/{id}``:
  https://eyalsec.com/docs/api-events
* an object pushed by EyalSec event forwarding:
  https://eyalsec.com/docs/event-forwarding

Both are turned into :class:`SecurityEvent`. Its attributes follow the events
API (``where``, ``str_repr``, ``machine_name``, ``taint_source`` ...), and
:meth:`SecurityEvent.to_dict` writes the JSON that sinks send.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

SEVERITIES: Tuple[str, ...] = ("info", "low", "medium", "high", "critical")

#: The events list each product reports to, by its documented ``view`` name.
PRODUCTS: Dict[str, str] = {"python": "es-python", "browser": "es-chromium"}

#: Index of ``exploit`` in the event row (the row is append-only).
_EXPLOIT_INDEX = 17

_FRACTION = re.compile(r"\.(\d+)")
_TRACE_FRAME = re.compile(r'File "([^"]+)", line (\d+)(?:, in ([^\n]+))?')
_CODE_HEADER = re.compile(r"^\s*(.+?):(\d+)\s*$")

_NAMESPACE = uuid.UUID("5a0a0c5e-7b53-5f0e-9f39-2f9f1c1f7a11")


def parse_time(value: Any) -> Optional[datetime]:
    """Parse an RFC 3339 time into an aware UTC ``datetime`` (or ``None``)."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    text = _FRACTION.sub(lambda m: "." + m.group(1)[:6].ljust(6, "0"), text, count=1)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def format_time(value: datetime) -> str:
    """RFC 3339 in UTC with a ``Z``, microseconds only when there are some."""
    value = value.astimezone(timezone.utc)
    text = value.strftime("%Y-%m-%dT%H:%M:%S")
    if value.microsecond:
        text += f".{value.microsecond:06d}"
    return text + "Z"


def severity_rank(severity: str) -> int:
    """0 for ``info`` up to 4 for ``critical``; -1 for anything else."""
    try:
        return SEVERITIES.index((severity or "").lower())
    except ValueError:
        return -1


def severities_from(minimum: str) -> List[str]:
    """Every severity at or above ``minimum``, worst first."""
    rank = severity_rank(minimum)
    if rank < 0:
        raise ValueError(f"unknown severity {minimum!r}; expected one of {', '.join(SEVERITIES)}")
    return list(reversed(SEVERITIES[rank:]))


@dataclass
class SecurityEvent:
    """One EyalSec event, ready to be rendered for a sink."""

    key: str
    created_at: datetime
    where: str
    severity: str
    machine_name: str = ""
    agent_kind: str = ""
    str_repr: str = ""
    count: int = 1
    id: Optional[int] = None
    event_key: str = ""
    source_label: str = ""
    taint_source: str = ""
    context: str = ""
    suppressed: bool = False
    sanitize_reason: str = ""
    impact: List[Dict[str, str]] = field(default_factory=list)
    labels: List[str] = field(default_factory=list)
    extension: str = ""
    exploit: str = ""
    # The large fields, from GET /api/event/{id} or from a pushed event.
    trace: str = ""
    origin: str = ""
    repr_created: str = ""
    source_code: str = ""
    sink_code: str = ""
    detail: str = ""
    rule_source: str = ""
    run_uid: str = ""
    cmdline: str = ""
    test: bool = False
    base_url: str = ""

    # ------------------------------------------------------------------ derived

    @property
    def product(self) -> str:
        return PRODUCTS.get(self.agent_kind, "eyalsec")

    @property
    def source(self) -> str:
        """Where the data came from: the taint source, else the source label."""
        return self.taint_source or self.source_label

    @property
    def message(self) -> str:
        """One readable line, in the form EyalSec event forwarding uses."""
        text = f"{self.product} {self.severity}: {self.where}"
        if self.source:
            text += f" from {self.source}"
        if self.machine_name:
            text += f" on {self.machine_name}"
        return text

    @property
    def impact_labels(self) -> List[str]:
        return [i["label"] for i in self.impact if i.get("label")]

    @property
    def timestamp(self) -> float:
        return self.created_at.timestamp()

    @property
    def time(self) -> str:
        return format_time(self.created_at)

    @property
    def uuid(self) -> str:
        """A stable 32-hex id for this event, the same on every delivery."""
        return uuid.uuid5(_NAMESPACE, f"{self.base_url}|{self.key}").hex

    def code_location(self) -> Tuple[str, Optional[int], str]:
        """``(file, line, function)`` of the operation, when the event says.

        Read from the ``path:line`` header of ``sink_code``, else from the
        innermost frame of the stack trace. Empty when neither is present.
        """
        if self.sink_code:
            head = self.sink_code.splitlines()[0] if self.sink_code.splitlines() else ""
            m = _CODE_HEADER.match(head)
            if m:
                return m.group(1), int(m.group(2)), ""
        frames = _TRACE_FRAME.findall(self.trace or "")
        if frames:
            path, line, func = frames[-1]
            return path, int(line), func.strip()
        return "", None, ""

    def to_dict(self) -> Dict[str, Any]:
        """The event as one JSON object, with empty fields left out.

        The field names are those of EyalSec event forwarding
        (https://eyalsec.com/docs/event-forwarding#what): ``time``,
        ``severity``, ``machine``, ``sink``, ``source``, ``value``, ``count``,
        ``trace`` and so on, so a search or a parser written for one works on
        the other. Fields only the events API has are added under their API
        names: ``id``, ``exploit``, ``labels``, ``source_code``, ``sink_code``,
        ``run_uid`` and ``cmdline``.
        """
        out: Dict[str, Any] = {
            "time": self.time,
            "id": self.id,
            "event_key": self.event_key,
            "vendor": "EyalSec",
            "product": self.product,
            "agent_kind": self.agent_kind,
            "severity": self.severity,
            "message": self.message,
            "machine": self.machine_name,
            "sink": self.where,
            "source": self.source,
            "value": self.str_repr,
            "count": self.count,
            "context": self.context,
            "exploit": self.exploit,
            "origin": self.origin,
            "repr_created": self.repr_created,
            "trace": self.trace,
            "source_code": self.source_code,
            "sink_code": self.sink_code,
            "detail": self.detail,
            "run_uid": self.run_uid,
            "cmdline": self.cmdline,
            "extension": self.extension,
            "suppressed": self.suppressed,
            "sanitize_reason": self.sanitize_reason,
            "impact_tags": self.impact,
            "labels": self.labels,
            "test": self.test,
        }
        return {k: v for k, v in out.items() if v not in ("", None, [], False) or k == "count"}


# --------------------------------------------------------------------------- builders


def _text(value: Any) -> str:
    return "" if value is None else str(value)


def _int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return int(value)
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _impact(value: Any) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    if isinstance(value, (list, tuple)):
        for item in value:
            if isinstance(item, Mapping) and item.get("label"):
                out.append({"label": _text(item.get("label")), "sev": _text(item.get("sev"))})
    return out


def from_api_row(row: Sequence[Any], base_url: str = "") -> Optional[SecurityEvent]:
    """Build an event from one row of the events query, read by position."""
    row = list(row)

    def at(i: int) -> Any:
        return row[i] if i < len(row) else None

    created = parse_time(at(0))
    if created is None or at(7) is None:
        return None
    labels = [_text(x.get("name")) for x in (at(13) or []) if isinstance(x, Mapping) and x.get("name")]
    event_id = _int(at(7))
    return SecurityEvent(
        key=str(event_id),
        id=event_id,
        created_at=created,
        where=_text(at(1)),
        str_repr=_text(at(2)),
        count=_int(at(3), 1),
        machine_name=_text(at(4)),
        severity=_text(at(5)).lower(),
        agent_kind=_text(at(6)),
        source_label=_text(at(8)),
        context=_text(at(9)),
        suppressed=bool(at(10)),
        sanitize_reason=_text(at(11)),
        impact=_impact(at(12)),
        labels=labels,
        extension=_text(at(15)),
        taint_source=_text(at(16)),
        exploit=_text(at(_EXPLOIT_INDEX)),
        base_url=base_url,
    )


def add_detail(event: SecurityEvent, detail: Mapping[str, Any]) -> SecurityEvent:
    """Fill the large fields from the answer of ``GET /api/event/{id}``."""
    event.trace = _text(detail.get("trace"))
    event.origin = _text(detail.get("origin"))
    event.repr_created = _text(detail.get("repr_created"))
    event.source_code = _text(detail.get("source_code"))
    event.sink_code = _text(detail.get("sink_code"))
    event.detail = _text(detail.get("detail"))
    event.rule_source = _text(detail.get("rule_source"))
    runs = detail.get("runs")
    if isinstance(runs, (list, tuple)) and runs and isinstance(runs[0], Mapping):
        event.run_uid = _text(runs[0].get("run_uid"))
        event.cmdline = _text(runs[0].get("cmdline"))
    exploit = detail.get("exploit")
    if isinstance(exploit, Mapping) and exploit.get("state") and not event.exploit:
        event.exploit = _text(exploit.get("state"))
    return event


def from_forwarded(obj: Mapping[str, Any], base_url: str = "") -> Optional[SecurityEvent]:
    """Build an event from one object pushed by EyalSec event forwarding."""
    created = parse_time(obj.get("time")) or datetime.now(timezone.utc)
    key = _text(obj.get("event_key"))
    if not key and not obj.get("sink"):
        return None
    return SecurityEvent(
        key=key or uuid.uuid4().hex,
        event_key=key,
        created_at=created,
        where=_text(obj.get("sink")),
        str_repr=_text(obj.get("value")),
        count=_int(obj.get("count"), 1),
        machine_name=_text(obj.get("machine")),
        severity=_text(obj.get("severity")).lower(),
        agent_kind=_text(obj.get("agent_kind")),
        taint_source=_text(obj.get("source")),
        context=_text(obj.get("context")),
        sanitize_reason=_text(obj.get("sanitize_reason")),
        impact=_impact(obj.get("impact_tags")),
        trace=_text(obj.get("trace")),
        origin=_text(obj.get("origin")),
        repr_created=_text(obj.get("repr_created")),
        test=bool(obj.get("test")),
        base_url=base_url,
    )


def sample_event(base_url: str = "https://eyalsec.com") -> SecurityEvent:
    """A made-up event, marked ``test``, for ``eyalsec-forward test``."""
    return SecurityEvent(
        key="test-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S"),
        created_at=datetime.now(timezone.utc).replace(microsecond=0),
        where="os system",
        str_repr="'ping -c1 8.8.8.8; id'",
        count=1,
        machine_name="eyalsec-forward-test",
        severity="high",
        agent_kind="python",
        taint_source="socket",
        impact=[{"label": "command injection", "sev": "critical"}],
        exploit="unproven",
        trace='File "/srv/app/views.py", line 42, in ping',
        test=True,
        base_url=base_url,
    )
