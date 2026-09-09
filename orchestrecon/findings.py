"""Finding model + normalisation + dedup."""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field

_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Finding:
    name: str
    severity: str
    category: str
    host: str
    confidence: str = "tentative"          # tentative | firm | confirmed
    url: str = ""
    location: dict = field(default_factory=dict)  # {param, method, part}
    owasp: str = ""
    cwe: int = 0
    evidence: dict = field(default_factory=dict)
    payload: str = ""
    remediation: str = ""
    source_skill: str = ""
    mode: str = "probe"
    stage: str = ""
    scope_verified: bool = True
    id: str = ""
    discovered_at: str = ""

    def __post_init__(self):
        self.severity = (self.severity or "info").lower()
        if not self.discovered_at:
            self.discovered_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    @property
    def sev_rank(self) -> int:
        return _SEV_RANK.get(self.severity, 0)

    def dedup_key(self) -> tuple:
        loc = (self.location.get("param", ""), self.location.get("method", ""), self.location.get("part", ""))
        return (self.category, self.host, loc, self.name)

    def to_dict(self) -> dict:
        return asdict(self)


def normalise(findings: list[Finding], stage: str = "") -> list[dict]:
    """Dedup, assign stable ids, sort most-severe first."""
    by_key: dict[tuple, Finding] = {}
    for f in findings:
        if stage and not f.stage:
            f.stage = stage
        k = f.dedup_key()
        if k not in by_key:
            by_key[k] = f
        else:
            cur = by_key[k]
            if f.sev_rank > cur.sev_rank:
                by_key[k] = f
            cur.evidence.setdefault("also_seen", []).append(f.payload or f.url)
    out = sorted(by_key.values(), key=lambda x: (-x.sev_rank, x.category, x.host))
    counters: dict[str, int] = {}
    result = []
    for f in out:
        counters[f.category] = counters.get(f.category, 0) + 1
        f.id = f"{f.stage or 'vuln'}-{f.category}-{counters[f.category]:04d}"
        result.append(f.to_dict())
    return result


def stats(finding_dicts: list[dict]) -> dict:
    by_sev: dict[str, int] = {}
    by_cat: dict[str, int] = {}
    by_host: dict[str, int] = {}
    for f in finding_dicts:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_cat[f["category"]] = by_cat.get(f["category"], 0) + 1
        by_host[f["host"]] = by_host.get(f["host"], 0) + 1
    return {"total": len(finding_dicts), "by_severity": by_sev,
            "by_category": by_cat, "by_host": by_host}
