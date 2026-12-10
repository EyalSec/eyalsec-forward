"""Keeping secrets out of logs and out of ``repr``.

Every secret the forwarder reads (the EyalSec API key, sink tokens, DSNs,
signing secrets) is wrapped in :class:`Secret` and registered here. The log
filter replaces any registered value that still reaches a log line, for
example inside an exception message raised by an HTTP library.
"""

from __future__ import annotations

import logging
import threading
from typing import Iterable, Set
from urllib.parse import parse_qsl, urlsplit

MASK = "***"

_lock = threading.Lock()
_values: Set[str] = set()


def register(value: str) -> None:
    """Remember ``value`` so that it is masked wherever it would be logged.

    The parts that are secret on their own are remembered too: the token of
    ``Bearer <token>``, and the password and query values of a URL. A
    destination that echoes only the token in an error is then masked as well.
    """
    value = (value or "").strip()
    parts = {value}
    parts.update(p for p in value.split() if len(p) >= 8)
    if "://" in value:
        try:
            url = urlsplit(value)
            parts.update(v for _, v in parse_qsl(url.query) if len(v) >= 8)
            for piece in (url.password, url.username):
                if piece and len(piece) >= 8:
                    parts.add(piece)
        except ValueError:
            pass
    with _lock:
        _values.update(p for p in parts if len(p) >= 4)


def scrub(text: str) -> str:
    """Return ``text`` with every registered secret replaced by ``***``."""
    if not text:
        return text
    with _lock:
        values = sorted(_values, key=len, reverse=True)
    for value in values:
        if value in text:
            text = text.replace(value, MASK)
    return text


def registered() -> Iterable[str]:
    with _lock:
        return tuple(_values)


class Secret:
    """A string that prints as ``***``. Call :meth:`reveal` to use it."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        self._value = value or ""
        register(self._value)

    def reveal(self) -> str:
        return self._value

    def __bool__(self) -> bool:
        return bool(self._value)

    def __repr__(self) -> str:
        return "Secret(***)" if self._value else "Secret()"

    __str__ = __repr__

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Secret) and other._value == self._value

    def __hash__(self) -> int:
        return hash(self._value)


class RedactingFilter(logging.Filter):
    """Mask registered secrets in every record that passes a handler."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # a broken format string must not lose the record
            message = str(record.msg)
        record.msg = scrub(message)
        record.args = None
        if record.exc_info and record.exc_info[1] is not None and not record.exc_text:
            record.exc_text = scrub(logging.Formatter().formatException(record.exc_info))
            record.exc_info = None
        elif record.exc_text:
            record.exc_text = scrub(record.exc_text)
        return True


def setup_logging(verbosity: int = 0) -> None:
    """Log to stderr, with secrets masked. Called once by the CLI."""
    level = logging.WARNING if verbosity < 0 else logging.INFO if verbosity == 0 else logging.DEBUG
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    handler.addFilter(RedactingFilter())
    root = logging.getLogger()
    for old in list(root.handlers):
        root.removeHandler(old)
    root.addHandler(handler)
    root.setLevel(level)
    # These libraries log full request URLs at INFO. A URL can carry a token.
    for noisy in ("httpx", "httpcore", "urllib3", "requests", "opentelemetry", "sentry_sdk"):
        logging.getLogger(noisy).setLevel(logging.WARNING if verbosity < 2 else logging.DEBUG)
