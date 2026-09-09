"""Check ABC + shared injection / baseline helpers."""

from __future__ import annotations

import statistics
import time
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from ...context import Context
from ...findings import Finding
from ...scope import host_of


@dataclass
class Target:
    """A single injectable location."""
    url: str                      # base URL (no query for param targets)
    method: str = "GET"
    param: str = ""               # "" means URL/header-level target
    part: str = "query"           # query | body | header | path | cookie
    example: str = ""
    base_params: dict = field(default_factory=dict)

    @property
    def host(self) -> str:
        return host_of(self.url)


class CheckBudget:
    def __init__(self, limit: int):
        self.limit = limit
        self.used = 0

    def take(self, n: int = 1) -> bool:
        if self.used + n > self.limit:
            return False
        self.used += n
        return True

    @property
    def exhausted(self) -> bool:
        return self.used >= self.limit


class Check:
    id: str = ""
    name: str = ""
    category: str = ""
    owasp: str = ""
    cwe: int = 0
    source_skill: str = ""
    payload_categories: tuple[str, ...] = ()      # data/payloads/<x>.json to load
    parts: tuple[str, ...] = ("query",)           # which Target.part values this check handles

    def applicable(self, target: Target, ctx: Context) -> bool:
        return target.part in self.parts

    def probe(self, target: Target, ctx: Context, budget: CheckBudget) -> list[Finding]:
        raise NotImplementedError

    def exploit(self, target: Target, ctx: Context, budget: CheckBudget) -> list[Finding]:
        return []

    # ---- helpers ----------------------------------------------
    def finding(self, target: Target, *, name: str, severity: str, confidence: str,
                evidence: dict, payload: str = "", remediation: str = "", url: str = "") -> Finding:
        return Finding(
            name=name, severity=severity, confidence=confidence, category=self.category,
            host=target.host, url=url or target.url,
            location={"param": target.param, "method": target.method, "part": target.part},
            owasp=self.owasp, cwe=self.cwe, evidence=evidence, payload=payload,
            remediation=remediation, source_skill=self.source_skill, mode="probe",
            stage="web_vuln",
        )

    def payloads(self, ctx: Context, *, aggressive: bool = False) -> list[dict]:
        out: list[dict] = []
        for cat in self.payload_categories:
            for e in ctx.data.payloads(cat):
                if e.get("mode", "probe") == "probe" or aggressive:
                    out.append(e)
        return out


# --------------------------------------------------------------------------- #
def build_url(target: Target, payload: str, *, replace: bool = True) -> str:
    """Return target.url with target.param set to payload in the query string."""
    parts = urlparse(target.url)
    q = dict(parse_qsl(parts.query, keep_blank_values=True))
    q.update({k: v for k, v in target.base_params.items() if k not in q})
    if target.param:
        q[target.param] = payload if replace else (target.example + payload)
    new = parts._replace(query=urlencode(q, doseq=True))
    return urlunparse(new)


class Baseline:
    """Cheap per-URL baseline: status, body length, median latency, body sample."""

    def __init__(self):
        self._cache: dict[str, dict] = {}

    def get(self, ctx: Context, target: Target, budget: CheckBudget) -> dict | None:
        key = target.url + "|" + target.param
        if key in self._cache:
            return self._cache[key]
        if not budget.take(2):
            return None
        times, sample = [], ""
        status = length = 0
        for _ in range(2):
            try:
                r = ctx.http.get(build_url(target, target.example or "1"))
            except Exception:  # noqa: BLE001
                return None
            times.append(r.elapsed.total_seconds())
            status, length, sample = r.status_code, len(r.content), r.text[:4000]
        bl = {"status": status, "length": length,
              "time": statistics.median(times), "sample": sample}
        self._cache[key] = bl
        return bl


def timed_get(ctx: Context, url: str, budget: CheckBudget):
    if not budget.take():
        return None, 0.0
    t0 = time.monotonic()
    try:
        r = ctx.http.get(url)
    except Exception:  # noqa: BLE001 - scope / network / breaker
        return None, time.monotonic() - t0
    return r, r.elapsed.total_seconds()
