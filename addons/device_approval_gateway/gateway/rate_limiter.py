"""Sliding-window per-IP rate limiter for traffic, unauthenticated probes, and enrollments."""

from __future__ import annotations

from collections import OrderedDict, deque
import time


class SlidingWindowRateLimiter:
    """Memory-bounded sliding-window rate limiter keyed by client IP."""

    def __init__(self, *, limit: int, window_seconds: float, max_keys: int = 10_000) -> None:
        self._limit = max(1, int(limit))
        self._window = float(window_seconds)
        self._max_keys = max_keys
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()

    def allow(self, key: str, *, now: float | None = None) -> tuple[bool, int]:
        """Record hit if under limit. Returns (allowed, retry_after_seconds)."""
        current = time.monotonic() if now is None else now
        cutoff = current - self._window

        bucket = self._buckets.get(key)
        if bucket is not None:
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            self._buckets.move_to_end(key)
        else:
            bucket = deque()
            self._buckets[key] = bucket
            while len(self._buckets) > self._max_keys:
                self._buckets.popitem(last=False)

        if len(bucket) >= self._limit:
            retry_after = max(1, int(self._window - (current - bucket[0])) + 1)
            return False, retry_after

        bucket.append(current)
        return True, 0
