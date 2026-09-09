"""Shared HTTP client: every request is scope-checked, rate-limited and retried.

Blind vuln checks and recon stages that talk HTTP go through ``HttpClient`` so
politeness and scope are enforced in exactly one place.
"""

from __future__ import annotations

import threading
import time

import requests

from .ratelimit import RateLimiter
from .scope import ScopeError, ScopeGuard, host_of

DEFAULT_UA = "OrchestRecon/3.0 (+authorized-testing)"


class HttpClient:
    def __init__(self, scope: ScopeGuard, limiter: RateLimiter, *, timeout: int = 15,
                 retries: int = 2, verify_tls: bool = False,
                 stop: threading.Event | None = None):
        self.scope = scope
        self.limiter = limiter
        self.timeout = timeout
        self.retries = retries
        self.verify_tls = verify_tls
        self.stop = stop or threading.Event()
        self._local = threading.local()

    @property
    def session(self) -> requests.Session:
        s = getattr(self._local, "session", None)
        if s is None:
            s = requests.Session()
            s.headers["User-Agent"] = DEFAULT_UA
            self._local.session = s
        return s

    def request(self, method: str, url: str, *, allow_redirects: bool = False, **kw):
        self.scope.check(url)
        host = host_of(url)
        if self.limiter.is_open(host):
            raise ScopeError(f"circuit breaker open for {host}")

        kw.setdefault("timeout", self.timeout)
        kw.setdefault("verify", self.verify_tls)
        kw["allow_redirects"] = False  # we follow manually so we can re-check scope

        last_exc: Exception | None = None
        for attempt in range(self.retries + 1):
            if self.stop.is_set():
                raise ScopeError("interrupted")
            self.limiter.acquire(host)
            try:
                resp = self.session.request(method, url, **kw)
            except requests.RequestException as e:
                last_exc = e
                if self.limiter.record_failure(host):
                    raise ScopeError(f"circuit breaker tripped for {host}") from e
                time.sleep(min(2 ** attempt, 5))
                continue

            self.limiter.record_success(host)
            if resp.status_code in (429, 503) and attempt < self.retries:
                time.sleep(min(2 ** attempt, 5))
                continue

            if allow_redirects and resp.is_redirect:
                loc = resp.headers.get("Location", "")
                nxt = requests.compat.urljoin(url, loc)
                try:
                    self.scope.check(nxt)
                except ScopeError:
                    return resp  # stop at the redirect; caller sees 3xx + Location
                return self.request(method, nxt, allow_redirects=True, **kw)
            return resp

        raise last_exc or RuntimeError("request failed")

    def get(self, url: str, **kw):
        return self.request("GET", url, **kw)

    def post(self, url: str, **kw):
        return self.request("POST", url, **kw)
