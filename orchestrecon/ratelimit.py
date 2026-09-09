"""Token-bucket rate limiting: one global bucket + one bucket per host, plus a
per-host circuit breaker for repeated failures.
"""

from __future__ import annotations

import threading
import time


class _Bucket:
    def __init__(self, rate: float, burst: float | None = None):
        self.rate = max(rate, 0.01)
        self.capacity = burst if burst is not None else max(self.rate, 1.0)
        self.tokens = self.capacity
        self.updated = time.monotonic()
        self.lock = threading.Lock()

    def acquire(self, stop: threading.Event | None = None) -> None:
        while True:
            with self.lock:
                now = time.monotonic()
                self.tokens = min(self.capacity, self.tokens + (now - self.updated) * self.rate)
                self.updated = now
                if self.tokens >= 1.0:
                    self.tokens -= 1.0
                    return
                wait = (1.0 - self.tokens) / self.rate
            if stop is not None and stop.wait(timeout=min(wait, 0.25)):
                return
            elif stop is None:
                time.sleep(min(wait, 0.25))


class RateLimiter:
    def __init__(self, global_rps: float, per_host_rps: float,
                 breaker_threshold: int = 6, stop: threading.Event | None = None):
        self.global_bucket = _Bucket(global_rps)
        self.per_host_rps = per_host_rps
        self.host_buckets: dict[str, _Bucket] = {}
        self.failures: dict[str, int] = {}
        self.breaker_threshold = breaker_threshold
        self.lock = threading.Lock()
        self.stop = stop

    def _host_bucket(self, host: str) -> _Bucket:
        with self.lock:
            if host not in self.host_buckets:
                self.host_buckets[host] = _Bucket(self.per_host_rps)
            return self.host_buckets[host]

    def acquire(self, host: str) -> None:
        self.global_bucket.acquire(self.stop)
        self._host_bucket(host).acquire(self.stop)

    # ---- circuit breaker ------------------------------------------
    def is_open(self, host: str) -> bool:
        return self.failures.get(host, 0) >= self.breaker_threshold

    def record_success(self, host: str) -> None:
        with self.lock:
            self.failures[host] = 0

    def record_failure(self, host: str) -> bool:
        """Return True if the breaker just tripped."""
        with self.lock:
            self.failures[host] = self.failures.get(host, 0) + 1
            return self.failures[host] == self.breaker_threshold
