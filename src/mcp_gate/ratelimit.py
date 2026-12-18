"""Sliding window rate limiter. In memory, per gate process.

The gate runs on one asyncio event loop. `reserve` checks and records with no await in
between, so two concurrent calls cannot both see the last free slot.
"""

from __future__ import annotations

import time
from collections import defaultdict, deque
from collections.abc import Callable

from .policy import RateLimit


class RateLimiter:
    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def would_allow(self, key: str, limit: RateLimit) -> bool:
        """True if one more call fits the limit. Records nothing."""
        now = self._clock()
        hits = self._hits[key]
        while hits and now - hits[0] >= limit.per_seconds:
            hits.popleft()
        return len(hits) < limit.calls

    def record(self, key: str) -> None:
        self._hits[key].append(self._clock())

    def reserve(self, limits: list[tuple[str, RateLimit]]) -> str | None:
        """Take one slot in every limit, or none of them. Returns the first full key, else None."""
        for key, limit in limits:
            if not self.would_allow(key, limit):
                return key
        for key, _limit in limits:
            self.record(key)
        return None

    def release(self, key: str) -> None:
        """Give back the most recent slot (used when the call never left the gate)."""
        if self._hits[key]:
            self._hits[key].pop()

    def allow(self, key: str, limit: RateLimit) -> bool:
        """Check and record in one step.

        A refused call is not recorded, so a blocked agent does not extend its own wait.
        """
        return self.reserve([(key, limit)]) is None
