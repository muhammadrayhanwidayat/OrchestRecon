"""Web cache poisoning probe: unkeyed header reflection with a unique cache-buster
so a real shared cache key is never poisoned.
"""

from __future__ import annotations

import random

from ....context import Context
from ....findings import Finding
from ..base import Check, CheckBudget, Target


class CachePoisoningCheck(Check):
    id = "web-cache-poisoning"
    name = "Web cache poisoning"
    category = "cache_poisoning"
    owasp = "A05:2021"
    cwe = 444
    source_skill = "performing-web-cache-poisoning-attack"
    parts = ("header",)

    def _headers(self, ctx: Context) -> list[str]:
        hs = []
        for e in ctx.data.payloads("cache_poisoning"):
            name = e["payload"].split(":", 1)[0].strip()
            if name and name not in hs:
                hs.append(name)
        return hs or ["X-Forwarded-Host", "X-Forwarded-Scheme", "X-Host", "X-Original-URL"]

    def probe(self, target: Target, ctx: Context, budget: CheckBudget) -> list[Finding]:
        marker = f"orzrcache{random.randint(10000, 99999)}"
        for hname in self._headers(ctx)[:8]:
            if not budget.take(2):
                break
            buster = f"?cb={marker}"
            url = target.url + buster
            try:
                r1 = ctx.http.get(url, headers={hname: f"{marker}.example"})
                r2 = ctx.http.get(url)   # clean follow-up on the same buster key
            except Exception:  # noqa: BLE001
                continue
            reflected = marker in r1.text
            cached = "hit" in (r2.headers.get("X-Cache", "") + r2.headers.get("CF-Cache-Status", "")).lower()
            if reflected and marker in r2.text:
                return [self.finding(
                    target, name=f"Web cache poisoning via {hname}", severity="high",
                    confidence="firm", payload=f"{hname}: {marker}.example",
                    evidence={"header": hname, "reflected_and_cached": True,
                              "x_cache": r2.headers.get("X-Cache", "")},
                    remediation="Add the header to the cache key or strip it at the edge.",
                    url=url,
                )]
            if reflected:
                return [self.finding(
                    target, name=f"Unkeyed header {hname} reflected (cache-poisoning candidate)",
                    severity="low", confidence="tentative", payload=f"{hname}: {marker}.example",
                    evidence={"header": hname, "cached_response": cached}, url=url,
                )]
        return []
