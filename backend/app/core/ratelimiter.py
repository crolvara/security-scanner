"""Tiny in-memory per-client rate limiter.

Prevents the scanner from being abused as a free DoS proxy. In-memory is fine
for a single-process deployment; move to Redis if you scale horizontally.
"""
from __future__ import annotations

import time
from collections import defaultdict, deque

from app.config import get_settings


class RateLimiter:
    def __init__(self) -> None:
        s = get_settings()
        self._max = s.api_rate_limit_max
        self._window = s.api_rate_limit_window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._last_sweep = 0.0

    def _sweep(self, now: float) -> None:
        """Drop keys with no recent hits so rotating IPs can't grow the map
        unboundedly. Runs at most once per window."""
        if now - self._last_sweep < self._window:
            return
        self._last_sweep = now
        stale = [k for k, dq in self._hits.items() if not dq or now - dq[-1] > self._window]
        for k in stale:
            del self._hits[k]

    def check(self, client_key: str) -> tuple[bool, int]:
        """Returns (allowed, seconds_until_reset)."""
        now = time.monotonic()
        self._sweep(now)
        q = self._hits[client_key]
        while q and now - q[0] > self._window:
            q.popleft()
        if len(q) >= self._max:
            retry_after = int(self._window - (now - q[0])) + 1
            return False, retry_after
        q.append(now)
        return True, 0


rate_limiter = RateLimiter()
