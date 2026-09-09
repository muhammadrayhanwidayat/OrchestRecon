"""BOLA (object-level) and BFLA (function-level) authorization checks.

Non-destructive: GET only in probe mode. Cross-tenant writes are aggressive.
"""

from __future__ import annotations

import re

from ....context import Context
from ....findings import Finding
from ..api_base import ApiCheck, auth_header, tokens
from ..base import CheckBudget
from ..openapi import ApiSurface

_ID_IN_PATH = re.compile(r"/(\d{1,10})(?=/|$)")


class BOLACheck(ApiCheck):
    id = "api-bola"
    name = "Broken Object Level Authorization (BOLA/IDOR)"
    category = "bola"
    owasp = "API1:2023"
    cwe = 639
    source_skill = "testing-api-for-broken-object-level-authorization"

    def applicable(self, surface: ApiSurface, ctx: Context) -> bool:
        a, _ = tokens(ctx)
        return bool(a and surface.base_url)

    def probe(self, surface: ApiSurface, ctx: Context, budget: CheckBudget) -> list[Finding]:
        a, b = tokens(ctx)
        findings: list[Finding] = []
        get_eps = [e for e in surface.endpoints if e.method == "GET" and _ID_IN_PATH.search(e.path)]
        # fall back to any numeric-id URL seen during crawl
        crawl_urls = [u for u in (ctx.assets.get("urls") or []) if _ID_IN_PATH.search(u)][:20]

        candidates = [(e.url, e.path) for e in get_eps][:20] + [(u, u) for u in crawl_urls]
        for url, label in candidates:
            if budget.exhausted or not ctx.scope.allows(url):
                break
            if not budget.take(3):
                break
            try:
                mine = ctx.http.get(url, headers=auth_header(a))
                m = _ID_IN_PATH.search(url)
                other_id = str(int(m.group(1)) + 1)
                swapped = _ID_IN_PATH.sub("/" + other_id, url, count=1)
                with_b = ctx.http.get(swapped, headers=auth_header(b)) if b else None
                no_auth = ctx.http.get(swapped)
            except Exception:  # noqa: BLE001
                continue
            if mine.status_code != 200:
                continue
            for tag, resp in (("no-auth", no_auth), ("other-user", with_b)):
                if resp is None:
                    continue
                if resp.status_code == 200 and len(resp.content) > 40 and \
                        _similar(mine.text, resp.text):
                    findings.append(Finding(
                        name=f"BOLA — {tag} can read another object at {label}",
                        severity="high", category=self.category, host=surface.base_url,
                        url=swapped, confidence="tentative" if tag == "other-user" else "firm",
                        owasp=self.owasp, cwe=self.cwe,
                        location={"method": "GET", "part": "path"},
                        evidence={"accessed_as": tag, "status": resp.status_code},
                        remediation="Enforce per-object ownership checks on every request.",
                        source_skill=self.source_skill, stage="api_vuln",
                    ))
                    break
        return findings


class BFLACheck(ApiCheck):
    id = "api-bfla"
    name = "Broken Function Level Authorization"
    category = "bfla"
    owasp = "API5:2023"
    cwe = 285
    source_skill = "exploiting-broken-function-level-authorization"

    def applicable(self, surface: ApiSurface, ctx: Context) -> bool:
        a, b = tokens(ctx)
        return bool(b and any("admin" in e.path.lower() or "internal" in e.path.lower()
                              for e in surface.endpoints))

    def probe(self, surface: ApiSurface, ctx: Context, budget: CheckBudget) -> list[Finding]:
        _, b = tokens(ctx)
        findings = []
        admin_eps = [e for e in surface.endpoints
                     if e.method == "GET" and ("admin" in e.path.lower() or "internal" in e.path.lower())]
        for e in admin_eps[:15]:
            if budget.exhausted or not budget.take():
                break
            try:
                r = ctx.http.get(e.url, headers=auth_header(b))
            except Exception:  # noqa: BLE001
                continue
            if r.status_code in (200, 201):
                findings.append(Finding(
                    name=f"BFLA — low-priv token reaches admin function {e.path}",
                    severity="high", category=self.category, host=surface.base_url, url=e.url,
                    confidence="tentative", owasp=self.owasp, cwe=self.cwe,
                    location={"method": "GET", "part": "path"},
                    evidence={"status": r.status_code},
                    remediation="Check the caller's role on every privileged function.",
                    source_skill=self.source_skill, stage="api_vuln",
                ))
        return findings


    def exploit(self, surface: ApiSurface, ctx: Context, budget: CheckBudget) -> list[Finding]:
        """--bola-write: attempt a cross-tenant PATCH on a neighbouring object id."""
        a, b = tokens(ctx)
        if not (a and b):
            return []
        findings = []
        write_eps = [e for e in surface.endpoints
                     if e.method in ("PATCH", "PUT") and _ID_IN_PATH.search(e.path)]
        for e in write_eps[:8]:
            if budget.exhausted or not budget.take(2):
                break
            m = _ID_IN_PATH.search(e.url)
            other = _ID_IN_PATH.sub("/" + str(int(m.group(1)) + 1), e.url, count=1)
            if not ctx.scope.allows(other):
                continue
            try:
                before = ctx.http.get(other, headers=auth_header(a))
                w = ctx.http.request(e.method, other, headers=auth_header(b),
                                     json={"orchestrecon_marker": "x"})
                after = ctx.http.get(other, headers=auth_header(a))
            except Exception:  # noqa: BLE001
                continue
            if w.status_code in (200, 204) and after.text != before.text:
                findings.append(Finding(
                    name=f"BOLA write — token B modified another user's object at {e.path}",
                    severity="critical", category=self.category, host=surface.base_url, url=other,
                    confidence="confirmed", owasp=self.owasp, cwe=self.cwe,
                    location={"method": e.method, "part": "path"},
                    evidence={"write_status": w.status_code, "object_changed": True},
                    remediation="Enforce per-object ownership on writes.",
                    source_skill=self.source_skill, stage="api_vuln"))
        return findings


def _similar(a: str, b: str) -> bool:
    """Rough structural similarity: both JSON-ish with overlapping keys."""
    ka = set(re.findall(r'"(\w+)"\s*:', a))
    kb = set(re.findall(r'"(\w+)"\s*:', b))
    if not ka or not kb:
        return abs(len(a) - len(b)) < max(len(a), len(b)) * 0.25
    return len(ka & kb) / len(ka | kb) > 0.5
