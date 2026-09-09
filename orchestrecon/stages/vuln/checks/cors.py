"""CORS misconfiguration: Origin reflection / null / trusted-suffix bypass."""

from __future__ import annotations

from ....context import Context
from ....findings import Finding
from ..base import Check, CheckBudget, Target


class CorsCheck(Check):
    id = "web-cors"
    name = "CORS misconfiguration"
    category = "cors"
    owasp = "A05:2021"
    cwe = 942
    source_skill = "testing-cors-misconfiguration"
    parts = ("header",)   # runs once per live host, not per param

    def probe(self, target: Target, ctx: Context, budget: CheckBudget) -> list[Finding]:
        origins = [
            ("https://orchestrecon-evil.example", "reflected-arbitrary-origin"),
            ("null", "null-origin"),
            (f"https://evil.{target.host}", "trusted-suffix"),
            (f"https://{target.host}.evil.example", "prefix-match"),
        ]
        for origin, kind in origins:
            if not budget.take():
                break
            try:
                r = ctx.http.get(target.url, headers={"Origin": origin})
            except Exception:  # noqa: BLE001
                continue
            acao = r.headers.get("Access-Control-Allow-Origin", "")
            acac = r.headers.get("Access-Control-Allow-Credentials", "").lower()
            if acao == origin or (acao == "*" and acac == "true"):
                sev = "high" if acac == "true" else "medium"
                return [self.finding(
                    target, name=f"CORS misconfiguration ({kind})", severity=sev,
                    confidence="firm", payload=f"Origin: {origin}",
                    evidence={"acao": acao, "acac": acac or "-", "kind": kind},
                    remediation="Reflect only an allow-list of origins; never combine ACAO:* with credentials.",
                )]
        return []
