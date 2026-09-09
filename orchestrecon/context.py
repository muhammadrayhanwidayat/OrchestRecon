"""Per-target pipeline context shared by every stage."""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from pathlib import Path

from .config import Config
from .data_loader import DataLoader
from .http import HttpClient
from .ratelimit import RateLimiter
from .scope import ScopeGuard


@dataclass
class Context:
    config: Config
    scope: ScopeGuard
    limiter: RateLimiter
    http: HttpClient
    data: DataLoader
    target: str
    out_dir: Path
    assets: dict = field(default_factory=dict)
    stop: threading.Event = field(default_factory=threading.Event)
    dry_run: bool = False
    tool_paths: dict = field(default_factory=dict)

    @property
    def recon_dir(self) -> Path:
        d = self.out_dir / "recon"
        d.mkdir(parents=True, exist_ok=True)
        return d

    @property
    def vuln_dir(self) -> Path:
        d = self.out_dir / "vuln"
        d.mkdir(parents=True, exist_ok=True)
        return d

    @property
    def report_dir(self) -> Path:
        d = self.out_dir / "report"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def rel(self, path: Path) -> str:
        try:
            return str(Path(path).relative_to(self.out_dir))
        except ValueError:
            return str(path)
