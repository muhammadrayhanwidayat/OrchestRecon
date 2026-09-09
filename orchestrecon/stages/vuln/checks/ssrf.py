"""SSRF: OOB callback + IMDS/loopback response-diff. No credential retrieval in probe."""

from __future__ import annotations

from ....context import Context
from ....findings import Finding
from ..base import Baseline, Check, CheckBudget, Target, build_url, timed_get

_URLISH = {"url", "uri", "u", "link", "href", "src", "dest", "destination", "redirect",
           "redirect_uri", "return", "return_url", "next", "target", "rurl", "fetch",
           "file", "path", "domain", "host", "site", "page", "feed", "to", "out",
           "image", "img", "load", "proxy", "callback", "webhook", "endpoint", "api"}


class SSRFCheck(Check):
    id = "web-ssrf"
    name = "Server-Side Request Forgery"
    category = "ssrf"
    owasp = "A10:2021"
    cwe = 918
    source_skill = "performing-ssrf-vulnerability-exploitation"
    payload_categories = ("ssrf",)
    parts = ("query", "body")

    def applicable(self, target: Target, ctx: Context) -> bool:
        if target.part not in self.parts:
            return False
        p = target.param.lower()
        v = (target.example or "").lower()
        return p in _URLISH or v.startswith(("http://", "https://", "//")) or "://" in v

    def probe(self, target: Target, ctx: Context, budget: CheckBudget) -> list[Finding]:
        findings: list[Finding] = []
        base = Baseline().get(ctx, target, budget)
        oob = ctx.assets.get("_oob")

        # 1. OOB callback
        if oob is not None and oob.available:
            token, host = oob.new_token()
            if host:
                timed_get(ctx, build_url(target, f"http://{host}/"), budget)
                hit = oob.poll(token, wait=6) if oob.can_confirm else None
                if hit:
                    return [self.finding(
                        target, name="SSRF confirmed via out-of-band interaction", severity="high",
                        confidence="firm", payload=f"http://{host}/",
                        evidence={"oob_interaction": hit},
                        remediation="Validate/allow-list outbound URLs; block link-local & internal ranges.",
                    )]
                findings.append(self.finding(
                    target, name="Possible blind SSRF (OOB payload accepted, not confirmed)",
                    severity="medium", confidence="tentative", payload=f"http://{host}/",
                    evidence={"note": "supply an interactsh listener to confirm"},
                ))

        # 2. cloud-metadata / loopback response-diff (no secret retrieval)
        for e in self.payloads(ctx):
            if budget.exhausted:
                break
            payload = ctx.data.substitute(e["payload"], target=target.host)
            if e.get("mode") != "probe":
                continue
            r, t = timed_get(ctx, build_url(target, payload), budget)
            if r is None:
                continue
            inds = [i for i in e.get("indicators", []) if i and i in r.text]
            if inds:
                return [self.finding(
                    target, name=f"SSRF — {e.get('technique', 'internal')} reachable", severity="critical",
                    confidence="firm", payload=payload,
                    evidence={"indicators": inds, "status": r.status_code},
                    remediation="Block requests to 169.254.169.254 and internal ranges; use IMDSv2.",
                )]
            if base and r.status_code != base["status"] and abs(len(r.content) - base["length"]) > 100:
                findings.append(self.finding(
                    target, name=f"SSRF — response changes for {e.get('technique', 'internal')} URL",
                    severity="medium", confidence="tentative", payload=payload,
                    evidence={"status": r.status_code, "baseline_status": base["status"]},
                ))
        return findings

    def exploit(self, target: Target, ctx: Context, budget: CheckBudget) -> list[Finding]:
        """--aggressive: internal port sweep, protocol handlers, IMDSv2 credential read."""
        findings: list[Finding] = []
        base = Baseline().get(ctx, target, budget)
        open_ports = []
        for port in ctx.data.scoring("internal_ports").get("ports", [22, 80, 443, 3306, 6379, 8080, 9200]):
            if budget.exhausted:
                break
            r, dt = timed_get(ctx, build_url(target, f"http://127.0.0.1:{port}/"), budget)
            if r is None:
                continue
            if base and (r.status_code != base["status"] or abs(len(r.content) - base["length"]) > 80 or dt > base["time"] + 3):
                open_ports.append(port)
        if open_ports:
            findings.append(self.finding(
                target, name=f"SSRF — internal port sweep: {open_ports}", severity="high",
                confidence="tentative", payload="http://127.0.0.1:<port>/",
                evidence={"responsive_ports": open_ports}, url=target.url,
            ))

        # protocol handlers + IMDSv2 (aggressive-mode payloads)
        for e in self.payloads(ctx, aggressive=True):
            if e.get("mode") != "aggressive" or budget.exhausted:
                continue
            payload = ctx.data.substitute(e["payload"], target=target.host)
            r, _ = timed_get(ctx, build_url(target, payload), budget)
            if r is None:
                continue
            hit = [i for i in e.get("indicators", []) if i and i in r.text]
            if hit:
                findings.append(self.finding(
                    target, name=f"SSRF exploited — {e.get('technique')}", severity="critical",
                    confidence="firm", payload=payload,
                    evidence={"indicators": hit, "response_excerpt": r.text[:300]},
                ))
        return findings
