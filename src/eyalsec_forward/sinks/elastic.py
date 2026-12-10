"""Elasticsearch: the ``_bulk`` API, documents in Elastic Common Schema (ECS).

``POST <url>/_bulk`` with ``Content-Type: application/x-ndjson``: a ``create``
action line and a document line per event. The default target is the data
stream ``logs-eyalsec.events-default``.
https://www.elastic.co/docs/api/doc/elasticsearch/operation/operation-bulk

Each document carries ``_id``, derived from the EyalSec event, so a batch that
is sent twice is stored once: Elasticsearch answers 409 for the repeat and the
sink counts that as delivered.

ECS fields are used only where ECS defines one for the value: ``@timestamp``,
``message``, ``event.*`` (``kind`` is ``alert``), ``host.name``,
``observer.vendor`` and ``observer.product``, ``rule.name``, ``log.level``,
``vulnerability.scanner.vendor``, ``vulnerability.severity`` and
``vulnerability.category``, ``process.command_line``, ``related.hosts`` and
``tags``. Everything else is under ``eyalsec.``.
https://www.elastic.co/docs/reference/ecs/ecs-field-reference
"""

from __future__ import annotations

import base64
import json
from typing import Any, Dict, List, Sequence, Tuple

from ..config import ConfigError, Options
from ..delivery import PermanentError, RetryableError, http_client, post
from ..events import SecurityEvent, format_time
from . import Request, Sink

ECS_VERSION = "8.17.0"

#: ``event.severity`` is numeric in ECS. 1 is info, 5 is critical.
SEVERITY_NUMBER = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

_RETRY_ITEM_STATUS = frozenset({408, 429, 500, 502, 503, 504})


def document(event: SecurityEvent, dataset: str = "eyalsec.events", namespace: str = "default") -> Dict[str, Any]:
    """One event as an ECS document."""
    path, line, function = event.code_location()
    eyalsec = event.to_dict()
    for moved in ("time", "message", "vendor", "severity"):
        eyalsec.pop(moved, None)
    if path:
        eyalsec["sink_file"] = path
        eyalsec["sink_line"] = line
        if function:
            eyalsec["sink_function"] = function
    doc: Dict[str, Any] = {
        "@timestamp": format_time(event.created_at),
        "ecs": {"version": ECS_VERSION},
        "data_stream": {"type": "logs", "dataset": dataset, "namespace": namespace},
        "message": event.message,
        "event": {
            "kind": "alert",
            "category": ["intrusion_detection"],
            "type": ["info"],
            "module": "eyalsec",
            "dataset": dataset,
            "provider": event.product,
            "id": event.key,
            "action": event.where,
            "severity": SEVERITY_NUMBER.get(event.severity, 0),
            "reason": event.sanitize_reason,
        },
        "log": {"level": event.severity},
        "host": {"name": event.machine_name},
        "observer": {"vendor": "EyalSec", "product": event.product},
        "rule": {"name": event.where},
        "vulnerability": {
            "scanner": {"vendor": "EyalSec"},
            "severity": event.severity,
            "category": event.impact_labels,
        },
        "process": {"command_line": event.cmdline},
        "related": {"hosts": [event.machine_name] if event.machine_name else []},
        "tags": ["eyalsec", event.product] + (["test"] if event.test else []),
        "eyalsec": eyalsec,
    }
    return _prune(doc)


def _prune(value: Any) -> Any:
    """Drop empty strings, lists and objects, at any depth."""
    if isinstance(value, dict):
        out = {k: _prune(v) for k, v in value.items()}
        return {k: v for k, v in out.items() if v not in ("", None, [], {})}
    return value


class ElasticSink(Sink):
    type = "elastic"
    max_batch = 500

    def __init__(self, name: str, options: Options) -> None:
        super().__init__(name, options)
        self.url = options.str("url", env=("ELASTICSEARCH_URL", "ELASTIC_URL"), required=True).rstrip("/")
        self.api_key = options.secret("api_key", env=("ELASTICSEARCH_API_KEY", "ELASTIC_API_KEY"))
        self.username = options.str("username", env=("ELASTICSEARCH_USERNAME",))
        self.password = options.secret("password", env=("ELASTICSEARCH_PASSWORD",))
        self.dataset = options.str("dataset", "eyalsec.events")
        self.namespace = options.str("namespace", "default")
        self.index = options.str("index") or f"logs-{self.dataset}-{self.namespace}"
        self.pipeline = options.str("pipeline")
        if not self.api_key and not (self.username and self.password):
            raise ConfigError(f"sinks.{name}: set api_key (or ELASTICSEARCH_API_KEY), or username and password")
        verify: Any = options.bool("verify_tls", True)
        ca_file = options.str("ca_file")
        self._http = http_client(options.float("timeout", 30.0), verify=ca_file or verify)

    @property
    def bulk_url(self) -> str:
        url = f"{self.url}/_bulk"
        return url + (f"?pipeline={self.pipeline}" if self.pipeline else "")

    def _headers(self) -> Dict[str, str]:
        if self.api_key:
            auth = "ApiKey " + self.api_key.reveal()
        else:
            pair = f"{self.username}:{self.password.reveal()}".encode()
            auth = "Basic " + base64.b64encode(pair).decode()
        return {"Authorization": auth, "Content-Type": "application/x-ndjson"}

    def lines(self, events: Sequence[SecurityEvent]) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for event in events:
            out.append({"create": {"_index": self.index, "_id": event.uuid}})
            out.append(document(event, self.dataset, self.namespace))
        return out

    def render(self, events: Sequence[SecurityEvent]) -> List[Request]:
        return [{"method": "POST", "url": self.bulk_url, "headers": self._headers(), "json_lines": self.lines(events)}]

    def send(self, events: Sequence[SecurityEvent]) -> None:
        body = "".join(json.dumps(x, separators=(",", ":"), ensure_ascii=False) + "\n" for x in self.lines(events))
        resp = post(self._http, self.bulk_url, content=body.encode(), headers=self._headers(), what=self.name)
        retry, refused = self._failures(resp)
        if refused:
            raise PermanentError(f"{self.name}: Elasticsearch refused {len(refused)} documents: {refused[0]}")
        if retry:
            raise RetryableError(f"{self.name}: Elasticsearch asked to retry {len(retry)} documents: {retry[0]}")

    @staticmethod
    def _failures(resp: Any) -> Tuple[List[str], List[str]]:
        """Read the per-document results. A 409 means it is already stored."""
        try:
            answer = resp.json()
        except ValueError:
            raise RetryableError("the _bulk answer was not JSON") from None
        retry: List[str] = []
        refused: List[str] = []
        if not isinstance(answer, dict) or not answer.get("errors"):
            return retry, refused
        for item in answer.get("items") or []:
            result = next(iter(item.values()), {}) if isinstance(item, dict) else {}
            status = int(result.get("status") or 0)
            if 200 <= status < 300 or status == 409:
                continue
            error = result.get("error") or {}
            reason = f"HTTP {status} {error.get('type', '')}: {str(error.get('reason', ''))[:160]}".strip()
            (retry if status in _RETRY_ITEM_STATUS else refused).append(reason)
        return retry, refused

    def close(self) -> None:
        self._http.close()
