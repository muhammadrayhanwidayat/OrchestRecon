"""Scope enforcement.

A ScopeGuard decides whether a hostname / IP may be contacted. Every outbound
request (including redirect targets) is checked here.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import re
from urllib.parse import urlparse

_PRIVATE_NETS = [
    ipaddress.ip_network(n) for n in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
        "127.0.0.0/8", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10",
    )
]


def host_of(url_or_host: str) -> str:
    s = (url_or_host or "").strip()
    if "://" in s:
        s = urlparse(s).netloc
    s = s.split("@")[-1]
    if s.startswith("["):  # ipv6 literal
        return s[1:].split("]")[0]
    return s.split(":")[0].lower()


def apex_of(host: str) -> str:
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


class ScopeError(Exception):
    pass


class ScopeGuard:
    def __init__(self, include: list[str], exclude: list[str] | None = None,
                 allow_private: bool = False):
        self.include = [p.strip().lower() for p in include if p.strip()]
        self.exclude = [p.strip().lower() for p in (exclude or []) if p.strip()]
        self.allow_private = allow_private
        if not self.include:
            raise ScopeError("scope has no include patterns")

    @classmethod
    def from_target(cls, target: str, allow_private: bool = False) -> ScopeGuard:
        t = target.strip().lower()
        apex = apex_of(host_of(t) or t)
        return cls([apex, f"*.{apex}"], allow_private=allow_private)

    def _match(self, host: str, patterns: list[str]) -> bool:
        for pat in patterns:
            if host == pat or fnmatch.fnmatch(host, pat):
                return True
            # bare apex also covers its subdomains
            if not pat.startswith("*.") and (host == pat or host.endswith("." + pat)):
                return True
        return False

    def _is_private(self, host: str) -> bool:
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return host in ("localhost",)
        return any(ip in net for net in _PRIVATE_NETS)

    def allows(self, url_or_host: str) -> bool:
        host = host_of(url_or_host)
        if not host:
            return False
        if self._match(host, self.exclude):
            return False
        if self._is_private(host) and not self.allow_private:
            return False
        return self._match(host, self.include)

    def check(self, url_or_host: str) -> None:
        if not self.allows(url_or_host):
            raise ScopeError(f"out of scope: {host_of(url_or_host)}")

    def digest(self) -> str:
        import hashlib
        blob = ";".join(sorted(self.include)) + "|" + ";".join(sorted(self.exclude))
        return "sha256:" + hashlib.sha256(blob.encode()).hexdigest()[:16]

    def describe(self) -> str:
        s = ", ".join(self.include)
        if self.exclude:
            s += f"  (excluding: {', '.join(self.exclude)})"
        if self.allow_private:
            s += "  [private IPs allowed]"
        return s


def parse_scope_spec(spec: str) -> tuple[list[str], list[str]]:
    """'a.com,*.a.com,!staging.a.com' -> (include, exclude). Also accepts a file path."""
    import os
    include, exclude = [], []
    tokens: list[str] = []
    if os.path.isfile(spec):
        tokens = [ln.strip() for ln in open(spec) if ln.strip() and not ln.startswith("#")]
    else:
        tokens = [t.strip() for t in re.split(r"[,\s]+", spec) if t.strip()]
    for tok in tokens:
        (exclude if tok.startswith("!") else include).append(tok.lstrip("!"))
    return include, exclude
