"""Host header injection: reflection of a spoofed Host / X-Forwarded-Host."""

from __future__ import annotations

import random

from ....context import Context
from ....findings import Finding
from ..base import Check, CheckBudget, Target


class HostHeaderCheck(Check):
    id = "web-host-header"
    name = "Host header injection"
    category = "host_header"
    owasp = "A05:2021"
    cwe = 644
    source_skill = "testing-for-host-header-injection"
    parts = ("header",)

    def probe(self, target: Target, ctx: Context, budget: CheckBudget) -> list[Finding]:
        marker = f"orzr{random.randint(1000, 9999)}.example"
        headers_to_try = list(ctx.data.wordlist("host_headers")) or [
            "X-Forwarded-Host", "X-Host", "X-Forwarded-Server", "X-HTTP-Host-Override"]
        for hname in ["Host", *headers_to_try][:6]:
            if not budget.take():
                break
            try:
                r = ctx.http.get(target.url, headers={hname: marker})
            except Exception:  # noqa: BLE001
                continue
            if marker in r.text or marker in r.headers.get("Location", ""):
                where = "Location header" if marker in r.headers.get("Location", "") else "response body"
                return [self.finding(
                    target, name=f"Host header injection via {hname}", severity="medium",
                    confidence="firm", payload=f"{hname}: {marker}",
                    evidence={"header": hname, "reflected_in": where},
                    remediation="Derive absolute URLs from a fixed configured host, not the request Host.",
                )]
        return []
