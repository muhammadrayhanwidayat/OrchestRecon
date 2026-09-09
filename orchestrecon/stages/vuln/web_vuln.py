"""WebVulnScanner stage: run every applicable web check against discovered
parameters and live hosts. Probe mode only unless --aggressive + a per-check flag.
"""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor

from colorama import Fore, Style

from ...context import Context
from ...findings import Finding
from ...oob import OOBManager
from .. import Stage, StageOutcome
from .base import CheckBudget, Target
from .checks import WEB_CHECKS
from .gating import armed_techniques, exploit_allowed


class WebVulnScanner(Stage):
    name = "web_vuln"
    deps = ("param_discovery",)

    def _targets(self, ctx: Context) -> list[Target]:
        targets: list[Target] = []
        params = ctx.assets.get("params") or {}
        for base_url, plist in params.items():
            if not ctx.scope.allows(base_url):
                continue
            for p in plist:
                targets.append(Target(url=base_url, method="GET", param=p["name"],
                                      part="query", example=p.get("example", "1")))
        # one header-level target per live host root
        for url in (ctx.assets.get("live_hosts") or []):
            if ctx.scope.allows(url):
                targets.append(Target(url=url, method="GET", param="", part="header"))
        return targets

    def run(self, ctx: Context) -> StageOutcome:
        targets = self._targets(ctx)
        if not targets:
            return StageOutcome("skipped", {"reason": "no parameters or live hosts"})
        if ctx.dry_run:
            n_q = sum(1 for t in targets if t.part == "query")
            print(f"{Fore.CYAN}[dry-run] web_vuln: {len(WEB_CHECKS)} checks over "
                  f"{n_q} param target(s) + {len(targets) - n_q} host(s){Style.RESET_ALL}")
            return StageOutcome("skipped", {"dry_run": True})

        oob = OOBManager(ctx.config, ctx.stop)
        ctx.assets["_oob"] = oob
        if oob.available:
            print(f"{Fore.CYAN}[*] OOB provider: {oob.provider}"
                  f"{' (auto-confirm)' if oob.can_confirm else ''}{Style.RESET_ALL}")

        aggressive = bool(ctx.config.get("aggressive", "enabled", default=False))
        if aggressive:
            armed = armed_techniques(ctx.config)
            print(f"{Fore.RED}[!] AGGRESSIVE MODE — heavier active checks on; "
                  f"destructive: {', '.join(armed) or 'none'}{Style.RESET_ALL}")
        budget_limit = int(ctx.config.get("limits", "request_budget_per_check", default=300))
        checks = [c() for c in WEB_CHECKS]
        budgets = {c.id: CheckBudget(budget_limit) for c in checks}
        findings: list[Finding] = []

        query_targets = [t for t in targets if t.part == "query"]
        header_targets = [t for t in targets if t.part == "header"]

        def run_check_on(check, tlist):
            local: list[Finding] = []
            b = budgets[check.id]
            for t in tlist:
                if ctx.stop.is_set() or b.exhausted:
                    break
                if not check.applicable(t, ctx):
                    continue
                try:
                    local.extend(check.probe(t, ctx, b))
                    if exploit_allowed(ctx.config, check.category):
                        local.extend(check.exploit(t, ctx, b))
                except Exception as e:  # noqa: BLE001 - a check must not kill the stage
                    print(f"{Fore.RED}[✗] {check.id} on {t.url}: {e}{Style.RESET_ALL}")
            return local

        workers = max(1, int(ctx.config.get("limits", "host_concurrency", default=4)))
        try:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                jobs = []
                for c in checks:
                    tl = header_targets if "header" in c.parts and "query" not in c.parts else query_targets
                    jobs.append(pool.submit(run_check_on, c, tl))
                for j in jobs:
                    findings.extend(j.result())
        finally:
            oob.close()
            ctx.assets.pop("_oob", None)

        payload = [f.to_dict() for f in findings]
        out = ctx.vuln_dir / "web_vuln.json"
        out.write_text(json.dumps(payload, indent=2, sort_keys=True))
        summary = {"findings": len(findings),
                   "requests": sum(b.used for b in budgets.values()),
                   "oob": oob.provider}
        print(f"{Fore.GREEN}[✓] web_vuln: {len(findings)} finding(s), "
              f"{summary['requests']} request(s){Style.RESET_ALL}")
        return StageOutcome("done", summary, findings=findings, outputs=[ctx.rel(out)])

    def rehydrate(self, ctx: Context) -> list:
        f = ctx.vuln_dir / "web_vuln.json"
        if not f.exists():
            return []
        return [Finding(**{k: v for k, v in d.items() if k in Finding.__dataclass_fields__})
                for d in json.loads(f.read_text())]
