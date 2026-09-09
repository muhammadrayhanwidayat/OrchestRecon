"""Recon stages for M1 — thin wrappers over the existing modules/ classes,
adapted to the Context / StageOutcome contract, with scope enforcement and
data-driven port scoring.
"""

from __future__ import annotations

import json

from colorama import Fore, Style

from modules.httpx_check import LiveHostChecker
from modules.nuclei_scan import NucleiScanner
from modules.portscan import PortScanner

# the legacy stage implementations still live at repo-root modules/
from modules.subdomain import SubdomainEnumerator

from ..context import Context
from ..scope import host_of
from . import Stage, StageOutcome


class SubdomainStage(Stage):
    name = "subdomain"
    deps = ()

    def run(self, ctx: Context) -> StageOutcome:
        if ctx.dry_run:
            print(f"{Fore.CYAN}[dry-run] would enumerate subdomains of {ctx.target}{Style.RESET_ALL}")
            return StageOutcome("skipped", {"dry_run": True})
        try:
            found = SubdomainEnumerator(ctx.target, ctx.recon_dir).run()
        except Exception as e:  # noqa: BLE001
            return StageOutcome("failed", error=str(e))

        in_scope = sorted({s for s in found if ctx.scope.allows(s)})
        dropped = len(set(found)) - len(in_scope)
        if dropped:
            print(f"{Fore.YELLOW}[!] dropped {dropped} out-of-scope host(s){Style.RESET_ALL}")
        # always include the apex itself
        if ctx.scope.allows(ctx.target) and ctx.target not in in_scope:
            in_scope.append(ctx.target)

        out = ctx.recon_dir / "subdomains.txt"
        out.write_text("\n".join(sorted(in_scope)) + "\n")
        ctx.assets["subdomains"] = in_scope
        ctx.assets["subdomains_count"] = len(in_scope)
        return StageOutcome("done", {"subdomains": len(in_scope), "dropped_out_of_scope": dropped},
                            outputs=[ctx.rel(out)])

    def rehydrate(self, ctx: Context) -> list:
        f = ctx.recon_dir / "subdomains.txt"
        subs = [ln.strip() for ln in f.read_text().splitlines() if ln.strip()] if f.exists() else []
        ctx.assets["subdomains"] = subs
        ctx.assets["subdomains_count"] = len(subs)
        return []


class LiveHostsStage(Stage):
    name = "livehosts"
    deps = ("subdomain",)

    def run(self, ctx: Context) -> StageOutcome:
        subs_file = ctx.recon_dir / "subdomains.txt"
        if not subs_file.exists() or not subs_file.read_text().strip():
            # subdomain enum disabled / found nothing -> probe the target itself
            subs_file.write_text(ctx.target.strip() + "\n")
        if ctx.dry_run:
            print(f"{Fore.CYAN}[dry-run] would probe liveness with httpx{Style.RESET_ALL}")
            return StageOutcome("skipped", {"dry_run": True})

        checker = LiveHostChecker(ctx.recon_dir, cdn=ctx.config.get("stages", "livehosts", "cdn", default=False))
        try:
            live = checker.check(input_file=subs_file)
        except Exception as e:  # noqa: BLE001
            return StageOutcome("failed", error=str(e))

        live = [u for u in live if ctx.scope.allows(u)]
        details = [d for d in checker.load_details() if ctx.scope.allows(d.get("url", ""))]
        (ctx.recon_dir / "alive.txt").write_text("\n".join(live) + "\n")
        ctx.assets["live_hosts"] = live
        ctx.assets["live_count"] = len(live)
        ctx.assets["live_details"] = details
        return StageOutcome("done", {"live_hosts": len(live)},
                            outputs=[ctx.rel(ctx.recon_dir / "alive.txt"),
                                     ctx.rel(ctx.recon_dir / "alive.json")])

    def rehydrate(self, ctx: Context) -> list:
        f = ctx.recon_dir / "alive.txt"
        live = [ln.strip() for ln in f.read_text().splitlines() if ln.strip()] if f.exists() else []
        ctx.assets["live_hosts"] = live
        ctx.assets["live_count"] = len(live)
        ctx.assets["live_details"] = LiveHostChecker(ctx.recon_dir).load_details()
        return []


class PortScanStage(Stage):
    name = "portscan"
    deps = ("livehosts",)

    def run(self, ctx: Context) -> StageOutcome:
        live = ctx.assets.get("live_hosts") or []
        if not live:
            return StageOutcome("skipped", {"reason": "no live hosts"})
        if ctx.dry_run:
            print(f"{Fore.CYAN}[dry-run] would nmap {len(live)} host(s){Style.RESET_ALL}")
            return StageOutcome("skipped", {"dry_run": True})

        try:
            interesting = PortScanner(ctx.recon_dir).scan(live)
        except Exception as e:  # noqa: BLE001
            return StageOutcome("failed", error=str(e))

        weights = ctx.data.scoring("port_risk_weights").get("weights", {})
        default_w = ctx.data.scoring("port_risk_weights").get("default", 3.0)
        scored = {}
        for host, ports in interesting.items():
            scored[host] = [{"port": p, "risk": float(weights.get(str(p), default_w))} for p in ports]
        exposure = {h: round(sum(x["risk"] for x in v), 1) for h, v in scored.items()}

        ports_json = ctx.recon_dir / "ports.json"
        ports_json.write_text(json.dumps({"ports": scored, "exposure_scores": exposure},
                                         indent=2, sort_keys=True))
        ctx.assets["ports"] = scored
        ctx.assets["exposure_scores"] = exposure
        return StageOutcome("done", {"hosts_with_ports": len(scored)},
                            outputs=[ctx.rel(ports_json)])

    def rehydrate(self, ctx: Context) -> list:
        f = ctx.recon_dir / "ports.json"
        if f.exists():
            d = json.loads(f.read_text())
            ctx.assets["ports"] = d.get("ports", {})
            ctx.assets["exposure_scores"] = d.get("exposure_scores", {})
        return []


class NucleiStage(Stage):
    name = "nuclei"
    deps = ("livehosts",)

    def run(self, ctx: Context) -> StageOutcome:
        from ..findings import Finding

        alive = ctx.recon_dir / "alive.txt"
        if not alive.exists() or not alive.read_text().strip():
            return StageOutcome("skipped", {"reason": "no live hosts"})
        if ctx.dry_run:
            print(f"{Fore.CYAN}[dry-run] would run nuclei on alive.txt{Style.RESET_ALL}")
            return StageOutcome("skipped", {"dry_run": True})

        cfg = ctx.config.get("stages", "nuclei", default={})
        scanner = NucleiScanner(
            ctx.vuln_dir,
            templates=cfg.get("templates"),
            severity=",".join(cfg.get("severity", ["low", "medium", "high", "critical"])),
            rate_limit=ctx.config.get("limits", "nuclei_rate", default=150),
        )
        try:
            raw = scanner.scan(alive)
        except Exception as e:  # noqa: BLE001
            return StageOutcome("failed", error=str(e))

        findings = []
        for f in raw:
            findings.append(Finding(
                name=f.get("name", "nuclei finding"),
                severity=f.get("severity", "info"),
                category="nuclei",
                host=host_of(f.get("host", "")) or f.get("host", ""),
                url=f.get("url", ""),
                confidence="firm",
                evidence={"template_id": f.get("template_id"), "matched_at": f.get("matched_at")},
                source_skill="nuclei",
                stage="nuclei",
            ))
        return StageOutcome("done", {"findings": len(findings)}, findings=findings,
                            outputs=[ctx.rel(ctx.vuln_dir / "nuclei_results.json")])

    def rehydrate(self, ctx: Context) -> list:
        from ..findings import Finding
        scanner = NucleiScanner(ctx.vuln_dir)
        out = []
        for f in scanner.parse_results():
            out.append(Finding(
                name=f.get("name", "nuclei finding"), severity=f.get("severity", "info"),
                category="nuclei", host=host_of(f.get("host", "")) or f.get("host", ""),
                url=f.get("url", ""), confidence="firm", source_skill="nuclei", stage="nuclei",
                evidence={"template_id": f.get("template_id")},
            ))
        return out
