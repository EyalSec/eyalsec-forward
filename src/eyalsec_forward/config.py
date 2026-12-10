"""Configuration from a TOML file and from environment variables.

Everything can be set either way. The environment wins over the file, so a
container can take the file from an image and the secrets from its runtime.

File::

    [eyalsec]
    min_severity = "medium"

    [sinks.splunk]
    url = "https://splunk.example.com:8088"
    token = "env:SPLUNK_HEC_TOKEN"      # or "file:/run/secrets/hec"

Environment::

    EYALSEC_API_KEY=es2_...                 the EyalSec API key (never in the file)
    EYALSEC_FORWARD_SINKS=splunk,otlp       sinks to run when there is no file
    EYALSEC_FORWARD_MIN_SEVERITY=high       any [eyalsec] setting
    EYALSEC_FORWARD_SPLUNK_URL=https://...  any sink setting, as <SINK>_<SETTING>
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from .events import SEVERITIES, parse_time, severity_rank
from .redact import Secret

if sys.version_info >= (3, 11):
    import tomllib as _toml
else:  # pragma: no cover - exercised on 3.9 and 3.10 in CI
    import tomli as _toml

ENV_PREFIX = "EYALSEC_FORWARD_"
DEFAULT_STATE_FILE = "~/.local/state/eyalsec-forward/state.json"


class ConfigError(Exception):
    """The configuration cannot be used. The message says what to change."""


def _env_name(*parts: str) -> str:
    return ENV_PREFIX + "_".join(p.upper().replace("-", "_").replace(".", "_") for p in parts)


def resolve_reference(value: Any, env: Mapping[str, str], what: str) -> Any:
    """Turn ``env:NAME`` and ``file:/path`` into the value they point at."""
    if not isinstance(value, str):
        return value
    if value.startswith("env:"):
        name = value[4:].strip()
        if name not in env:
            raise ConfigError(f"{what}: the environment variable {name} is not set")
        return env[name]
    if value.startswith("file:"):
        path = os.path.expanduser(value[5:].strip())
        try:
            with open(path, encoding="utf-8") as fh:
                return fh.read().strip()
        except OSError as exc:
            raise ConfigError(f"{what}: cannot read {path}: {exc.strerror}") from None
    return value


def _as_bool(value: Any, what: str) -> bool:
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "on"):
        return True
    if text in ("0", "false", "no", "off", ""):
        return False
    raise ConfigError(f"{what}: expected true or false, got {value!r}")


class Options:
    """The settings of one sink, read by name with types and defaults.

    A setting is looked up in ``EYALSEC_FORWARD_<SINK>_<SETTING>``, then in the
    sink's TOML table, then in the vendor's own environment variable when the
    sink names one (``DD_API_KEY``, ``SENTRY_DSN`` ...). A setting nobody read
    is reported as a mistake, so a typo does not pass silently.
    """

    def __init__(
        self, name: str, table: Optional[Mapping[str, Any]] = None, env: Optional[Mapping[str, str]] = None
    ) -> None:
        self.name = name
        self._table = dict(table or {})
        self._env = os.environ if env is None else env
        self._used = {"type"}

    def _raw(self, key: str, fallback_env: Sequence[str]) -> Tuple[Any, str]:
        self._used.add(key)
        what = f"sinks.{self.name}.{key}"
        own = _env_name(self.name, key)
        if self._env.get(own, "") != "":
            return resolve_reference(self._env[own], self._env, own), own
        if key in self._table:
            return resolve_reference(self._table[key], self._env, what), what
        for name in fallback_env:
            if self._env.get(name, "") != "":
                return self._env[name], name
        return None, what

    def str(self, key: str, default: Optional[str] = None, env: Sequence[str] = (), required: bool = False) -> str:
        value, what = self._raw(key, env)
        if value is None or value == "":
            if required:
                hint = f" (or set {' or '.join(env)})" if env else ""
                raise ConfigError(f"sinks.{self.name}.{key} is required{hint}")
            return default or ""
        if isinstance(value, (dict, list)):
            raise ConfigError(f"{what}: expected text")
        return str(value)

    def secret(self, key: str, env: Sequence[str] = (), required: bool = False) -> Secret:
        return Secret(self.str(key, env=env, required=required))

    def bool(self, key: str, default: bool = False, env: Sequence[str] = ()) -> bool:
        value, what = self._raw(key, env)
        return default if value is None else _as_bool(value, what)

    def int(self, key: str, default: int, env: Sequence[str] = ()) -> int:
        value, what = self._raw(key, env)
        if value is None or value == "":
            return default
        try:
            return int(value)
        except (TypeError, ValueError):
            raise ConfigError(f"{what}: expected a whole number, got {value!r}") from None

    def float(self, key: str, default: float, env: Sequence[str] = ()) -> float:
        value, what = self._raw(key, env)
        if value is None or value == "":
            return default
        try:
            return float(value)
        except (TypeError, ValueError):
            raise ConfigError(f"{what}: expected a number, got {value!r}") from None

    def list(self, key: str, default: Sequence[str] = (), env: Sequence[str] = ()) -> List[str]:
        value, what = self._raw(key, env)
        if value is None or value == "":
            return list(default)
        if isinstance(value, str):
            return [p.strip() for p in value.split(",") if p.strip()]
        if isinstance(value, (list, tuple)):
            return [str(v) for v in value]
        raise ConfigError(f"{what}: expected a list")

    def table(self, key: str, env: Sequence[str] = ()) -> Dict[str, str]:
        """A table of text, such as headers. From the environment it is
        ``Name=value,Other=value``. Every value may be an ``env:`` reference
        and is treated as a secret."""
        value, what = self._raw(key, env)
        if value is None or value == "":
            return {}
        if isinstance(value, str):
            out = {}
            for part in value.split(","):
                if "=" not in part:
                    raise ConfigError(f"{what}: expected Name=value pairs separated by commas")
                k, v = part.split("=", 1)
                out[k.strip()] = v.strip()
            value = out
        if not isinstance(value, Mapping):
            raise ConfigError(f"{what}: expected a table")
        return {str(k): str(resolve_reference(v, self._env, f"{what}.{k}")) for k, v in value.items()}

    def finish(self) -> None:
        unknown = sorted(set(self._table) - self._used)
        if unknown:
            raise ConfigError(f"sinks.{self.name}: unknown setting {', '.join(unknown)}")


@dataclass
class Settings:
    """The ``[eyalsec]`` table: what to read from EyalSec, and how often."""

    url: str = ""
    api_key: Secret = field(default_factory=lambda: Secret(""))
    view: str = ""
    bucket: str = "live"
    min_severity: str = "medium"
    machine: str = ""
    detail: bool = True
    poll_interval: float = 30.0
    overlap: float = 300.0
    window: float = 86400.0
    since: str = ""
    state_file: str = DEFAULT_STATE_FILE
    batch_size: int = 100
    attempts: int = 5
    timeout: float = 30.0

    def validate(self) -> None:
        if severity_rank(self.min_severity) < 0:
            raise ConfigError(
                f"eyalsec.min_severity: expected one of {', '.join(SEVERITIES)}, got {self.min_severity!r}"
            )
        if self.bucket not in ("live", "suppressed", "all"):
            raise ConfigError(f"eyalsec.bucket: expected live, suppressed or all, got {self.bucket!r}")
        if self.since and self.since != "now" and parse_time(_since_text(self.since)) is None:
            raise ConfigError(
                f"eyalsec.since: expected a date (YYYY-MM-DD), an RFC 3339 time or 'now', got {self.since!r}"
            )
        if self.poll_interval < 1:
            raise ConfigError("eyalsec.poll_interval: must be at least 1 second")
        if not 1 <= self.batch_size <= 1000:
            raise ConfigError("eyalsec.batch_size: must be between 1 and 1000")
        if self.overlap < 0 or self.window < 60:
            raise ConfigError("eyalsec.overlap must not be negative and eyalsec.window must be at least 60 seconds")


def _since_text(value: str) -> str:
    value = value.strip()
    return value + "T00:00:00Z" if len(value) == 10 else value


def since_time(value: str) -> Any:
    """The ``since`` setting as a time, or ``None`` for 'start from now'."""
    if not value or value == "now":
        return None
    return parse_time(_since_text(value))


@dataclass
class Config:
    settings: Settings
    sinks: Dict[str, Dict[str, Any]]
    receive: Dict[str, Any] = field(default_factory=dict)
    path: str = ""


_SETTING_TYPES = {
    "url": str, "view": str, "bucket": str, "min_severity": str, "machine": str, "since": str, "state_file": str,
    "detail": bool, "poll_interval": float, "overlap": float, "window": float, "timeout": float,
    "batch_size": int, "attempts": int,
}  # fmt: skip


def _convert(kind: type, value: Any, what: str) -> Any:
    if kind is bool:
        return _as_bool(value, what)
    try:
        return kind(value)
    except (TypeError, ValueError):
        raise ConfigError(f"{what}: expected {'a number' if kind in (int, float) else 'text'}, got {value!r}") from None


def load(path: Optional[str] = None, env: Optional[Mapping[str, str]] = None) -> Config:
    """Read the configuration. ``path`` defaults to ``EYALSEC_FORWARD_CONFIG``."""
    env = os.environ if env is None else env
    path = path or env.get(ENV_PREFIX + "CONFIG", "")
    data: Dict[str, Any] = {}
    if path:
        try:
            with open(os.path.expanduser(path), "rb") as fh:
                data = _toml.load(fh)
        except OSError as exc:
            raise ConfigError(f"cannot read {path}: {exc.strerror}") from None
        except _toml.TOMLDecodeError as exc:
            raise ConfigError(f"{path}: {exc}") from None

    unknown = sorted(set(data) - {"eyalsec", "sinks", "receive"})
    if unknown:
        raise ConfigError(f"unknown table {', '.join(unknown)}; expected eyalsec, sinks or receive")

    table = dict(data.get("eyalsec") or {})
    if "api_key" in table and not str(table["api_key"]).startswith(("env:", "file:")):
        raise ConfigError(
            "eyalsec.api_key must not hold the key itself. Set EYALSEC_API_KEY, "
            'or point at it with "env:NAME" or "file:/path".'
        )
    settings = Settings()
    key_ref = table.pop("api_key", None)
    unknown = sorted(set(table) - set(_SETTING_TYPES))
    if unknown:
        raise ConfigError(f"eyalsec: unknown setting {', '.join(unknown)}")
    for name, kind in _SETTING_TYPES.items():
        own = _env_name(name)
        if env.get(own, "") != "":
            setattr(settings, name, _convert(kind, env[own], own))
        elif name in table:
            setattr(settings, name, _convert(kind, table[name], f"eyalsec.{name}"))
    if not settings.url:
        settings.url = env.get("EYALSEC_URL", "")
    key = env.get("EYALSEC_API_KEY", "")
    if not key and key_ref:
        key = str(resolve_reference(key_ref, env, "eyalsec.api_key"))
    settings.api_key = Secret(key.strip())
    settings.validate()

    sinks: Dict[str, Dict[str, Any]] = {}
    for name, raw in (data.get("sinks") or {}).items():
        if not isinstance(raw, Mapping):
            raise ConfigError(f"sinks.{name}: expected a table")
        sinks[str(name)] = dict(raw)
    for name in [p.strip() for p in env.get(ENV_PREFIX + "SINKS", "").split(",") if p.strip()]:
        sinks.setdefault(name, {})

    receive = dict(data.get("receive") or {})
    return Config(settings=settings, sinks=sinks, receive=receive, path=path or "")
