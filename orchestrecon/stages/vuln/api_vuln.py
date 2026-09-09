"""ApiVulnScanner: discover the API surface, run every applicable API check."""

from __future__ import annotations

import json
from dataclasses import asdict

from colorama import Fore, Style

from ...context import Context
from ...findings import Finding
from ...oob import OOBManager
from .. import Stage, StageOutcome
from .api_checks import API_CHECKS
from .base import CheckBudget
from .gating import armed_techniques, exploit_allowed
from .openapi import discover


class ApiVulnScanner(Stage):
    name = "api_vuln"
    deps = ("livehosts",)

    def run(self, ctx: Context) -> StageOutcome:
        if ctx.dry_run:
            print(f"{Fore.CYAN}[dry-run] api_vuln: would discover the API surface and run "
                  f"{len(API_CHECKS)} checks{Style.RESET_ALL}")
            return StageOutcome("skipped", {"dry_run": True})

        surface = discover(ctx)
        if surface is None or not (surface.base_url or surface.endpoints or surface.graphql_url):
            return StageOutcome("skipped", {"reason": "no API surface found "
                                            "(set stages.api_vuln.base_url / openapi_url)"})

        print(f"{Fore.CYAN}[*] API surface: {len(surface.endpoints)} documented endpoint(s)"
              f"{f' + spec {surface.spec_url}' if surface.spec_url else ''}"
              f"{f' + graphql {surface.graphql_url}' if surface.graphql_url else ''}{Style.RESET_ALL}")

        (ctx.vuln_dir / "api_surface.json").write_text(json.dumps({
            "base_url": surface.base_url, "spec_url": surface.spec_url,
            "graphql_url": surface.graphql_url,
            "endpoints": [asdict(e) for e in surface.endpoints],
        }, indent=2, sort_keys=True))
        ctx.assets["api_surface"] = {"endpoints": len(surface.endpoints),
                                     "spec": surface.spec_url, "graphql": surface.graphql_url}

        oob = OOBManager(ctx.config, ctx.stop)
        ctx.assets["_oob"] = oob
        if ctx.config.get("aggressive", "enabled", default=False):
            print(f"{Fore.RED}[!] AGGRESSIVE MODE — destructive: "
                  f"{', '.join(armed_techniques(ctx.config)) or 'none'}{Style.RESET_ALL}")
        limit = int(ctx.config.get("limits", "request_budget_per_check", default=300))
        findings: list[Finding] = []
        requests_used = 0

        try:
            for cls in API_CHECKS:
                if ctx.stop.is_set():
                    break
                check = cls()
                if not check.applicable(surface, ctx):
                    continue
                b = CheckBudget(limit)
                try:
                    findings.extend(check.probe(surface, ctx, b))
                    if exploit_allowed(ctx.config, check.category):
                        findings.extend(check.exploit(surface, ctx, b))
                except Exception as e:  # noqa: BLE001
                    print(f"{Fore.RED}[✗] {check.id}: {e}{Style.RESET_ALL}")
                requests_used += b.used
        finally:
            oob.close()
            ctx.assets.pop("_oob", None)

        out = ctx.vuln_dir / "api_vuln.json"
        out.write_text(json.dumps([f.to_dict() for f in findings], indent=2, sort_keys=True))
        print(f"{Fore.GREEN}[✓] api_vuln: {len(findings)} finding(s), {requests_used} request(s){Style.RESET_ALL}")
        return StageOutcome("done", {"findings": len(findings), "requests": requests_used,
                                     "endpoints": len(surface.endpoints)},
                            findings=findings,
                            outputs=[ctx.rel(out), ctx.rel(ctx.vuln_dir / "api_surface.json")])

    def rehydrate(self, ctx: Context) -> list:
        f = ctx.vuln_dir / "api_vuln.json"
        if not f.exists():
            return []
        return [Finding(**{k: v for k, v in d.items() if k in Finding.__dataclass_fields__})
                for d in json.loads(f.read_text())]
