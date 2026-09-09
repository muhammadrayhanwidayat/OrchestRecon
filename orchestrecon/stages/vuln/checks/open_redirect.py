"""Open redirect: param set to an off-origin URL, follow one hop."""

from __future__ import annotations

from urllib.parse import urlparse

from ....context import Context
from ....findings import Finding
from ..base import Check, CheckBudget, Target, build_url

_MARKER_HOST = "orchestrecon-oob.example"


class OpenRedirectCheck(Check):
    id = "web-open-redirect"
    name = "Open redirect"
    category = "open_redirect"
    owasp = "A01:2021"
    cwe = 601
    source_skill = "testing-for-open-redirect-vulnerabilities"
    payload_categories = ("open_redirect",)
    parts = ("query",)

    def applicable(self, target: Target, ctx: Context) -> bool:
        if target.part != "query":
            return False
        params = set(ctx.data.wordlist("redirect_params")) or {
            "url", "redirect", "redirect_uri", "next", "return", "returnto", "goto", "dest", "continue"}
        v = (target.example or "").lower()
        return target.param.lower() in params or v.startswith(("http", "/", "//"))

    def probe(self, target: Target, ctx: Context, budget: CheckBudget) -> list[Finding]:
        candidates = [f"https://{_MARKER_HOST}/", f"//{_MARKER_HOST}/", f"https:/{_MARKER_HOST}"]
        for e in ctx.data.payloads("open_redirect"):
            candidates.append(ctx.data.substitute(e["payload"], target=target.host))
        for payload in candidates[:8]:
            if not budget.take():
                break
            try:
                r = ctx.http.get(build_url(target, payload))
            except Exception:  # noqa: BLE001
                continue
            loc = r.headers.get("Location", "")
            if r.status_code in (301, 302, 303, 307, 308) and loc:
                lh = urlparse(loc if "://" in loc else "http://" + loc.lstrip("/")).netloc.lower()
                if _MARKER_HOST in lh or (lh and lh != target.host and payload.split("/")[-1] in loc):
                    sev = "medium" if _MARKER_HOST in lh else "low"
                    return [self.finding(
                        target, name="Open redirect", severity=sev,
                        confidence="firm" if _MARKER_HOST in lh else "tentative", payload=payload,
                        evidence={"status": r.status_code, "location": loc[:200]},
                        remediation="Allow-list redirect destinations; never redirect to a raw user value.",
                    )]
        return []
