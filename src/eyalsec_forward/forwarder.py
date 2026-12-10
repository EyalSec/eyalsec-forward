"""Delivering events to sinks, and remembering what each one has."""

from __future__ import annotations

import json
import logging
import sys
from datetime import timedelta
from typing import IO, List, Optional, Sequence

from .delivery import DeliveryError, RetryPolicy, describe
from .events import SecurityEvent
from .sinks import Sink
from .state import SinkCursor, State

log = logging.getLogger("eyalsec_forward")


class Forwarder:
    """Sends batches to one sink at a time, with retries.

    The cursor of a sink moves only after the sink accepted a batch, and it is
    saved right then. A crash between the two sends that batch again on the
    next start: delivery is at-least-once, never at-most-once.
    """

    def __init__(
        self,
        sinks: Sequence[Sink],
        state: Optional[State] = None,
        *,
        retry: Optional[RetryPolicy] = None,
        batch_size: int = 100,
        overlap: float = 300.0,
        dry_run: bool = False,
        out: Optional[IO[str]] = None,
    ) -> None:
        self.sinks = list(sinks)
        self.state = state if state is not None else State(None)
        self.retry = retry or RetryPolicy()
        self.batch_size = batch_size
        self.overlap = timedelta(seconds=overlap)
        self.dry_run = dry_run
        self.out = out

    def _print(self, sink: Sink, batch: Sequence[SecurityEvent]) -> None:
        out = self.out or sys.stdout
        for request in sink.render(batch):
            line = {"sink": sink.name, "type": sink.type, "events": len(batch), "request": describe(request)}
            out.write(json.dumps(line, ensure_ascii=False, default=str) + "\n")
        out.flush()

    def send(self, sink: Sink, events: Sequence[SecurityEvent], cursor: Optional[SinkCursor] = None) -> int:
        """Deliver ``events`` to ``sink`` in batches, oldest first.

        Returns how many were delivered. Raises :class:`DeliveryError` at the
        first batch the sink did not accept; the batches before it stay
        delivered and recorded.
        """
        size = max(1, min(self.batch_size, sink.max_batch))
        sent = 0
        for i in range(0, len(events), size):
            batch = list(events[i : i + size])
            if self.dry_run:
                self._print(sink, batch)
            else:
                self.retry.run(sink.name, lambda b=batch: sink.send(b))  # type: ignore[misc]
                if cursor is not None:
                    cursor.mark(batch, self.overlap)
                    self.state.save()
            sent += len(batch)
        return sent

    def try_send(self, sink: Sink, events: Sequence[SecurityEvent], cursor: Optional[SinkCursor] = None) -> bool:
        """Like :meth:`send`, but logs a failure and returns ``False``."""
        if not events:
            return True
        try:
            sent = self.send(sink, events, cursor)
        except DeliveryError as exc:
            log.error("%s: not delivered, will be sent again: %s", sink.name, exc)
            return False
        log.info("%s: %s %d events", sink.name, "would send" if self.dry_run else "delivered", sent)
        return True

    def close(self) -> None:
        for sink in self.sinks:
            try:
                sink.close()
            except Exception:  # pragma: no cover - closing must not mask the real exit
                log.debug("%s: error while closing", sink.name, exc_info=True)


def names(sinks: Sequence[Sink]) -> List[str]:
    return [s.name for s in sinks]
