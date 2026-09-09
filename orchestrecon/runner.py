"""PipelineRunner: resolve the stage DAG, run levels concurrently, honour
--resume / --only / --skip / --force, keep state.json current, emit the report.
"""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor

from colorama import Fore, Style

from . import __version__
from .context import Context
from .findings import normalise, stats
from .reporting import build_report, write_reports
from .stages import ALL_STAGES, Stage, StageOutcome
from .state import STATUS_DONE, STATUS_FAILED, STATUS_RUNNING, STATUS_SKIPPED, RunState


class RunPlan:
    def __init__(self, only: set[str] | None = None, skip: set[str] | None = None,
                 force: set[str] | None = None, resume: bool = False):
        self.only = only or set()
        self.skip = skip or set()
        self.force = force or set()
        self.resume = resume

    def wants(self, name: str) -> bool:
        if self.only:
            return name in self.only
        return name not in self.skip


def _levels(stages: list[Stage]) -> list[list[Stage]]:
    """Group stages into dependency levels (all deps in earlier levels)."""
    by_name = {s.name: s for s in stages}
    placed: dict[str, int] = {}
    changed = True
    while changed:
        changed = False
        for s in stages:
            if s.name in placed:
                continue
            relevant = [d for d in s.deps if d in by_name]
            if all(d in placed for d in relevant):
                dep_levels = [placed[d] for d in relevant]
                placed[s.name] = (max(dep_levels) + 1) if dep_levels else 0
                changed = True
    depth = max(placed.values(), default=-1)
    return [[s for s in stages if placed.get(s.name) == lvl] for lvl in range(depth + 1)]


class PipelineRunner:
    def __init__(self, ctx: Context, state: RunState, plan: RunPlan, *,
                 stage_classes: list[type[Stage]] | None = None):
        self.ctx = ctx
        self.state = state
        self.plan = plan
        self.stages = [cls() for cls in (stage_classes or ALL_STAGES)]
        self.findings: list = []

    def run(self) -> dict:
        # a dep is "resolved" if it ran (done/skipped) OR was never going to run
        # (disabled, or excluded by --only/--skip) - downstream stages handle
        # missing upstream data gracefully.
        inactive = {s.name for s in self.stages
                    if not self.plan.wants(s.name) or not s.enabled(self.ctx)}
        resolved: set[str] = set(inactive)

        for level in _levels(self.stages):
            runnable = [s for s in level
                        if s.name not in inactive and all(d in resolved for d in s.deps)]
            for s in level:
                if s.name not in inactive and s not in runnable:
                    self.state.mark(s.name, STATUS_SKIPPED, summary={"reason": "upstream failed"})
                    resolved.add(s.name)
            if not runnable:
                continue
            max_workers = min(len(runnable), int(self.ctx.config.get("limits", "host_concurrency", default=4)))
            with ThreadPoolExecutor(max_workers=max(max_workers, 1)) as pool:
                results = list(pool.map(lambda s: (s, self._execute(s)), runnable))
            for s, outcome in results:
                if outcome.status in (STATUS_DONE, STATUS_SKIPPED):
                    resolved.add(s.name)
                self.findings.extend(outcome.findings)

        return self._finalise()

    def _execute(self, stage: Stage) -> StageOutcome:
        name = stage.name
        missing = stage.missing_tools(self.ctx)
        if missing and name not in self.plan.only:
            print(f"{Fore.YELLOW}[~] {name}: skipped (missing {', '.join(missing)}){Style.RESET_ALL}")
            self.state.mark(name, STATUS_SKIPPED, summary={"reason": f"missing tools: {', '.join(missing)}"})
            return StageOutcome(STATUS_SKIPPED, {"reason": "missing tools"})

        upstream = {d: self.state.summary_of(d) for d in stage.deps}
        idig = self.state.input_digest(name, upstream, stage.config_slice(self.ctx))

        if self.plan.resume and name not in self.plan.force and self.state.is_fresh(name, idig):
            print(f"{Fore.BLUE}[=] {name}: fresh, reusing previous run{Style.RESET_ALL}")
            try:
                self.findings.extend(stage.rehydrate(self.ctx))
            except Exception as e:  # noqa: BLE001
                print(f"{Fore.YELLOW}[!] {name}: rehydrate failed ({e}); re-running{Style.RESET_ALL}")
            else:
                return StageOutcome(STATUS_SKIPPED, self.state.summary_of(name))

        started = time.time()
        self.state.mark(name, STATUS_RUNNING, input_digest=idig)
        print(f"\n{Fore.CYAN}{'='*60}\n[stage] {name}\n{'='*60}{Style.RESET_ALL}")
        try:
            outcome = stage.run(self.ctx)
        except Exception as e:  # noqa: BLE001 - stages shouldn't raise, but be safe
            outcome = StageOutcome(STATUS_FAILED, error=str(e))

        status = outcome.status if outcome.status in (STATUS_DONE, STATUS_FAILED, STATUS_SKIPPED) else STATUS_FAILED
        self.state.mark(name, status, input_digest=idig, summary=outcome.summary,
                        outputs=outcome.outputs, error=outcome.error, started=started)
        glyph = {STATUS_DONE: f"{Fore.GREEN}[✓]", STATUS_SKIPPED: f"{Fore.YELLOW}[~]",
                 STATUS_FAILED: f"{Fore.RED}[✗]"}[status]
        print(f"{glyph} {name}: {status} {outcome.summary or ''}{Style.RESET_ALL}")
        return outcome

    # ---- report ---------------------------------------------------
    def _finalise(self) -> dict:
        finding_dicts = normalise(self.findings)
        st = stats(finding_dicts)
        assets = dict(self.ctx.assets)
        assets.pop("live_details", None)  # keep the report lean
        assets["urls_count"] = len(assets.get("urls", []) or [])
        assets["endpoints_count"] = len(assets.get("endpoints", []) or [])
        assets["params_count"] = sum(len(v) for v in (assets.get("params") or {}).values())
        for big in ("urls", "endpoints", "tech", "content"):
            assets.pop(big, None)  # available as recon/*.txt / recon/*.json
        report = build_report(
            self.ctx.target, scope=self.ctx.scope, config=self.ctx.config, state=self.state,
            assets=assets, findings=finding_dicts, stats=st,
            tool_versions=self.ctx.tool_paths, version=__version__,
        )
        formats = self.ctx.config.get("report", "formats", default=["json", "md"])
        html = bool(self.ctx.config.get("report", "html", default=False))
        written = write_reports(report, self.ctx.report_dir, formats, html)
        print(f"\n{Fore.GREEN}[✓] report: {', '.join(written)}{Style.RESET_ALL}")
        return report
