"""Delivery errors, HTTP helpers and retry with backoff."""

from __future__ import annotations

import logging
import random
import time
from email.utils import parsedate_to_datetime
from typing import Any, Callable, Dict, Mapping, Optional, TypeVar

import httpx

from . import __version__
from .redact import scrub

log = logging.getLogger("eyalsec_forward.delivery")

T = TypeVar("T")

USER_AGENT = f"eyalsec-forward/{__version__}"

#: Answers worth another try: the destination may accept the same batch later.
RETRYABLE_STATUS = frozenset({408, 425, 429, 500, 502, 503, 504})


class DeliveryError(Exception):
    """A batch was not accepted. ``retryable`` says whether to try again."""

    def __init__(self, message: str, *, retryable: bool, retry_after: Optional[float] = None) -> None:
        super().__init__(scrub(message))
        self.retryable = retryable
        self.retry_after = retry_after


class RetryableError(DeliveryError):
    def __init__(self, message: str, retry_after: Optional[float] = None) -> None:
        super().__init__(message, retryable=True, retry_after=retry_after)


class PermanentError(DeliveryError):
    def __init__(self, message: str) -> None:
        super().__init__(message, retryable=False)


class RetryPolicy:
    """Exponential backoff with jitter: about 1, 2, 4, 8 ... seconds."""

    def __init__(
        self,
        attempts: int = 5,
        base: float = 1.0,
        cap: float = 30.0,
        sleep: Callable[[float], None] = time.sleep,
        rand: Callable[[], float] = random.random,
    ) -> None:
        self.attempts = max(1, int(attempts))
        self.base = float(base)
        self.cap = float(cap)
        self.sleep = sleep
        self.rand = rand

    def wait(self, attempt: int, retry_after: Optional[float] = None) -> float:
        """Seconds to wait after failed attempt number ``attempt`` (1-based)."""
        if retry_after is not None:
            return max(0.0, min(float(retry_after), 60.0))
        delay = min(self.base * (2 ** (attempt - 1)), self.cap)
        return delay + delay * 0.25 * self.rand()

    def run(self, what: str, fn: Callable[[], T]) -> T:
        """Call ``fn`` until it returns, a permanent error, or attempts run out."""
        attempt = 0
        while True:
            attempt += 1
            try:
                return fn()
            except DeliveryError as exc:
                if not exc.retryable or attempt >= self.attempts:
                    raise
                delay = self.wait(attempt, exc.retry_after)
                log.warning(
                    "%s: attempt %d of %d failed (%s); retrying in %.1fs", what, attempt, self.attempts, exc, delay
                )
                self.sleep(delay)


def parse_retry_after(value: Optional[str]) -> Optional[float]:
    if not value:
        return None
    try:
        return max(0.0, float(value.strip()))
    except ValueError:
        pass
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when is None:
        return None
    return max(0.0, when.timestamp() - time.time())


def http_client(timeout: float = 15.0, verify: Any = True) -> httpx.Client:
    return httpx.Client(
        timeout=timeout,
        verify=verify,
        follow_redirects=False,
        headers={"User-Agent": USER_AGENT},
    )


def post(
    client: httpx.Client,
    url: str,
    *,
    content: bytes,
    headers: Mapping[str, str],
    what: str,
    ok: Callable[[int], bool] = lambda status: 200 <= status < 300,
) -> httpx.Response:
    """POST once and sort the answer into success, retryable or permanent.

    Error messages name the status and never the URL or a header, because
    either can hold a token.
    """
    try:
        resp = client.post(url, content=content, headers=dict(headers))
    except httpx.TimeoutException as exc:
        raise RetryableError(f"{what}: the destination did not answer in time ({type(exc).__name__})") from None
    except httpx.TransportError as exc:
        raise RetryableError(f"{what}: could not reach the destination ({type(exc).__name__})") from None
    if ok(resp.status_code):
        return resp
    detail = _short_body(resp)
    message = f"{what}: the destination answered HTTP {resp.status_code}{detail}"
    if resp.status_code in RETRYABLE_STATUS:
        raise RetryableError(message, parse_retry_after(resp.headers.get("retry-after")))
    raise PermanentError(message)


def _short_body(resp: httpx.Response) -> str:
    try:
        text = resp.text.strip()
    except Exception:
        return ""
    if not text or text.startswith("<"):
        return ""
    return ": " + scrub(text[:200])


def describe(request: Mapping[str, Any]) -> Dict[str, Any]:
    """A request as ``--dry-run`` prints it: no credentials, body as text."""
    out = dict(request)
    headers = {k: ("***" if k.lower() in _SECRET_HEADERS else v) for k, v in dict(out.get("headers") or {}).items()}
    if headers:
        out["headers"] = headers
    return out


_SECRET_HEADERS = frozenset(
    {"authorization", "dd-api-key", "x-api-key", "x-sentry-auth", "x-webhook-access-key", "x-functions-key"}
)
