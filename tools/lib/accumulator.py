"""Shared collector that both extractors append into."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field


@dataclass
class Accumulator:
    # target stem ("payloads/ssrf") -> list of raw entry dicts
    payloads: dict[str, list[dict]] = field(default_factory=lambda: defaultdict(list))
    # "signatures/db_errors" -> list of dicts
    signatures: dict[str, list[dict]] = field(default_factory=lambda: defaultdict(list))
    # "scoring/port_risk_weights" -> dict
    scoring: dict[str, dict] = field(default_factory=dict)
    # "wordlists/file_params" -> list[str]
    wordlists: dict[str, list[str]] = field(default_factory=lambda: defaultdict(list))
    # methodology sections keyed by domain (recon/web/api)
    methodology: dict[str, list[dict]] = field(default_factory=lambda: defaultdict(list))
    warnings: list[str] = field(default_factory=list)

    def add_payload(self, target: str, entry: dict) -> None:
        self.payloads.setdefault(target, []).append(entry)

    def add_signature(self, target: str, entry: dict) -> None:
        self.signatures.setdefault(target, []).append(entry)

    def set_scoring(self, target: str, data: dict) -> None:
        # merge if seen twice (e.g. two skills contribute weights)
        if target in self.scoring:
            existing = self.scoring[target]
            for k, v in data.items():
                if isinstance(v, dict) and isinstance(existing.get(k), dict):
                    existing[k].update(v)
                else:
                    existing.setdefault(k, v)
        else:
            self.scoring[target] = data

    def add_words(self, target: str, words: list[str]) -> None:
        self.wordlists.setdefault(target, []).extend(words)

    def warn(self, msg: str) -> None:
        self.warnings.append(msg)
