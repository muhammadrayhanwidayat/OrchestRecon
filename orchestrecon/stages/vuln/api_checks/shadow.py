"""Shadow / undocumented API endpoints: fuzz vs the OpenAPI-documented set."""

from __future__ import annotations

from urllib.parse import urljoin, urlparse

from ....context import Context
from ....findings import Finding
from ..api_base import ApiCheck
from ..base import CheckBudget
from ..openapi import ApiSurface

_VERSION_TOKENS = ["v1", "v2", "v3", "v4", "beta", "internal", "admin", "private", "test"]


class ShadowEndpointCheck(ApiCheck):
    id = "api-shadow-endpoints"
    name = "Undocumented / shadow API endpoints"
    category = "shadow-endpoint"
    owasp = "API9:2023"
    cwe = 1059
    source_skill = "detecting-shadow-api-endpoints"

    def probe(self, surface: ApiSurface, ctx: Context, budget: CheckBudget) -> list[Finding]:
        base = surface.base_url
        if not base:
            return []
        documented = surface.documented_paths
        words = list(ctx.data.wordlist("api_endpoints")) or [
            "users", "user", "admin", "accounts", "orders", "config", "settings",
            "debug", "health", "metrics", "internal", "keys", "tokens", "export",
            "backup", "swagger.json", "openapi.json", ".env", "actuator"]
        admin_words = list(ctx.data.wordlist("admin_endpoints"))

        findings: list[Finding] = []
        hits: list[str] = []
        for w in (words + admin_words + _VERSION_TOKENS)[:120]:
            if budget.exhausted:
                break
            path = "/" + w.strip("/")
            url = urljoin(base.rstrip("/") + "/", path.lstrip("/"))
            if not ctx.scope.allows(url) or not budget.take():
                continue
            try:
                r = ctx.http.get(url)
            except Exception:  # noqa: BLE001
                continue
            if r.status_code in (200, 201, 204, 401, 403) and urlparse(url).path not in documented:
                hits.append(f"{r.status_code} {path}")
                sev = "medium" if r.status_code in (200, 201) and w in (admin_words + ["internal", "debug", ".env", "actuator"]) else "info"
                findings.append(Finding(
                    name=f"Undocumented endpoint ({r.status_code}): {path}",
                    severity=sev, category=self.category, host=surface.base_url, url=url,
                    confidence="firm", owasp=self.owasp, cwe=self.cwe,
                    evidence={"status": r.status_code, "documented": False},
                    source_skill=self.source_skill, stage="api_vuln",
                    remediation="Inventory every route; retire or authenticate undocumented ones.",
                ))
        return findings
