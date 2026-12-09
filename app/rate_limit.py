"""Fixed-window in-memory rate limiter.

Two dimensions are tracked:
- per-IP: blunts credential stuffing spread across many accounts from one source
- per-account: blunts brute force against a single account from many sources

In-memory storage is fine for a single-process deployment; a multi-instance
deployment would move these counters to Redis (see SECURITY.md).
"""

import threading
import time

from .config import settings


class RateLimiter:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counts: dict[str, tuple[int, float]] = {}  # key -> (count, window_start)

    def _hit(self, key: str, limit: int) -> bool:
        """Record one hit for `key`. Returns True if the hit is allowed."""
        now = time.monotonic()
        with self._lock:
            count, start = self._counts.get(key, (0, now))
            if now - start >= settings.rate_limit_window_seconds:
                count, start = 0, now
            count += 1
            self._counts[key] = (count, start)
            return count <= limit

    def allow_ip(self, ip: str) -> bool:
        return self._hit(f"ip:{ip}", settings.rate_limit_per_ip)

    def allow_account(self, email: str) -> bool:
        return self._hit(f"acct:{email.lower()}", settings.rate_limit_per_account)

    def reset(self) -> None:
        with self._lock:
            self._counts.clear()


rate_limiter = RateLimiter()
