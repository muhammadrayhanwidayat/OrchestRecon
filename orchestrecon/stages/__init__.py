"""Pipeline stages. Each stage: name, deps, a config_slice() for the resume
digest, and run(ctx) -> StageOutcome. Stages never raise.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from ..context import Context


@dataclass
class StageOutcome:
    status: str                       # done | failed | skipped
    summary: dict = field(default_factory=dict)
    outputs: list[str] = field(default_factory=list)
    findings: list = field(default_factory=list)   # list[Finding]
    error: str | None = None


class Stage:
    name: str = ""
    deps: tuple[str, ...] = ()
    requires_tools: tuple[str, ...] = ()   # any missing -> stage auto-skips

    def enabled(self, ctx: Context) -> bool:
        return bool(ctx.config.get("stages", self.name, "enabled", default=True))

    def missing_tools(self, ctx: Context) -> list[str]:
        import shutil
        overrides = ctx.config.get("tools", default={}) or {}
        return [t for t in self.requires_tools
                if not (overrides.get(t) or shutil.which(t))]

    def config_slice(self, ctx: Context) -> str:
        return json.dumps(ctx.config.get("stages", self.name, default={}), sort_keys=True)

    def run(self, ctx: Context) -> StageOutcome:  # pragma: no cover - abstract
        raise NotImplementedError

    def rehydrate(self, ctx: Context) -> list:
        """Re-load this stage's outputs into ctx.assets when it is skipped on
        --resume. Return any findings to re-collect."""
        return []


from .discovery import (  # noqa: E402
    ContentDiscoveryStage,
    CrawlStage,
    JSAnalysisStage,
    ParamDiscoveryStage,
    TakeoverStage,
    TechDetectStage,
)
from .recon import LiveHostsStage, NucleiStage, PortScanStage, SubdomainStage  # noqa: E402
from .vuln.api_vuln import ApiVulnScanner  # noqa: E402
from .vuln.web_vuln import WebVulnScanner  # noqa: E402

RECON_STAGES: list[type[Stage]] = [
    SubdomainStage,
    LiveHostsStage,
    TechDetectStage,
    PortScanStage,
    TakeoverStage,
    CrawlStage,
    ContentDiscoveryStage,
    JSAnalysisStage,
    ParamDiscoveryStage,
]
VULN_STAGES: list[type[Stage]] = [NucleiStage, WebVulnScanner, ApiVulnScanner]
ALL_STAGES: list[type[Stage]] = RECON_STAGES + VULN_STAGES
