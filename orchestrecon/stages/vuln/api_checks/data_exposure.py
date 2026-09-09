"""Mass assignment (self-object only in probe) and excessive data exposure."""

from __future__ import annotations

import re

from ....context import Context
from ....findings import Finding
from ..api_base import ApiCheck, auth_header, tokens
from ..base import CheckBudget
from ..openapi import ApiSurface

_PRIV_FIELDS = ["role", "is_admin", "isAdmin", "admin", "verified", "is_verified",
                "email_verified", "permissions", "scopes", "balance", "credit", "premium"]
_PII = re.compile(r'"(email|ssn|social_security|phone|password|passwd|password_hash|'
                  r'card_number|cvv|token|api_key|secret|address|dob|birth)"\s*:', re.I)


class MassAssignmentCheck(ApiCheck):
    id = "api-mass-assignment"
    name = "Mass assignment"
    category = "mass-assignment"
    owasp = "API3:2023"
    cwe = 915
    source_skill = "exploiting-mass-assignment-in-rest-apis"

    def applicable(self, surface: ApiSurface, ctx: Context) -> bool:
        a, _ = tokens(ctx)
        return bool(a and any(e.method in ("PATCH", "PUT") for e in surface.endpoints))

    def probe(self, surface: ApiSurface, ctx: Context, budget: CheckBudget) -> list[Finding]:
        a, _ = tokens(ctx)
        findings = []
        # find a GET + matching PATCH/PUT on the same path (the operator's own object)
        writable = [e for e in surface.endpoints if e.method in ("PATCH", "PUT")]
        for we in writable[:10]:
            if budget.exhausted or not budget.take(2):
                break
            get_url = we.url
            try:
                cur = ctx.http.get(get_url, headers=auth_header(a))
                if cur.status_code != 200:
                    continue
                body = {f: (True if f in ("is_admin", "isAdmin", "admin", "verified") else "orchestrecon")
                        for f in _PRIV_FIELDS[:4]}
                ctx.http.request("PATCH", we.url, headers=auth_header(a), json=body)
                after = ctx.http.get(get_url, headers=auth_header(a))
            except Exception:  # noqa: BLE001
                continue
            reflected = [f for f in body if f'"{f}"' in after.text and f'"{f}"' not in cur.text]
            if reflected:
                findings.append(Finding(
                    name=f"Mass assignment — server accepted privileged field(s): {', '.join(reflected)}",
                    severity="high", category=self.category, host=surface.base_url, url=we.url,
                    confidence="tentative", owasp=self.owasp, cwe=self.cwe,
                    location={"method": we.method, "part": "body"},
                    evidence={"accepted_fields": reflected},
                    remediation="Bind request bodies to an explicit allow-list (DTO), not the model.",
                    source_skill=self.source_skill, stage="api_vuln"))
        return findings


class ExcessiveDataCheck(ApiCheck):
    id = "api-excessive-data"
    name = "Excessive data exposure"
    category = "excessive-data"
    owasp = "API3:2023"
    cwe = 213
    source_skill = "exploiting-excessive-data-exposure-in-api"

    def probe(self, surface: ApiSurface, ctx: Context, budget: CheckBudget) -> list[Finding]:
        a, _ = tokens(ctx)
        findings = []
        get_eps = [e for e in surface.endpoints if e.method == "GET"]
        for e in get_eps[:20]:
            if budget.exhausted or not budget.take():
                break
            try:
                r = ctx.http.get(e.url, headers=auth_header(a))
            except Exception:  # noqa: BLE001
                continue
            if r.status_code != 200 or "json" not in r.headers.get("Content-Type", ""):
                continue
            pii = sorted({m.group(1).lower() for m in _PII.finditer(r.text[:20000])})
            if len(pii) >= 2:
                findings.append(Finding(
                    name=f"API response exposes sensitive fields: {', '.join(pii)}",
                    severity="medium", category=self.category, host=surface.base_url, url=e.url,
                    confidence="tentative", owasp=self.owasp, cwe=self.cwe,
                    evidence={"fields": pii},
                    remediation="Return only fields the client needs; filter server-side, not in the UI.",
                    source_skill=self.source_skill, stage="api_vuln"))
        return findings
