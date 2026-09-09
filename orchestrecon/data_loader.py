"""Load and cache the generated data/ corpus."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path


class DataLoader:
    def __init__(self, data_dir: str | Path):
        self.root = Path(data_dir)

    def _read(self, rel: str) -> dict:
        p = self.root / rel
        if not p.exists():
            return {}
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return {}

    @lru_cache(maxsize=64)
    def payloads(self, category: str, *, mode: str | None = None) -> tuple[dict, ...]:
        entries = self._read(f"payloads/{category}.json").get("entries", [])
        if mode:
            entries = [e for e in entries if e.get("mode", "probe") == mode
                       or (mode == "probe" and e.get("mode") is None)]
        return tuple(entries)

    @lru_cache(maxsize=32)
    def signatures(self, name: str) -> tuple[dict, ...]:
        return tuple(self._read(f"signatures/{name}.json").get("entries", []))

    @lru_cache(maxsize=16)
    def scoring(self, name: str) -> dict:
        return self._read(f"scoring/{name}.json")

    @lru_cache(maxsize=16)
    def wordlist(self, name: str) -> tuple[str, ...]:
        p = self.root / "wordlists" / f"{name}.txt"
        if not p.exists():
            return ()
        return tuple(ln.strip() for ln in p.read_text().splitlines() if ln.strip())

    @lru_cache(maxsize=1)
    def index(self) -> dict:
        return self._read("index.json")

    def digest(self) -> str:
        return self.index().get("digest", "none")

    def available(self) -> bool:
        return (self.root / "index.json").exists()

    def substitute(self, text: str, *, target: str = "", oob_domain: str = "", oob_token: str = "") -> str:
        return (text.replace("{{TARGET}}", target)
                    .replace("{{OOB_DOMAIN}}", oob_domain)
                    .replace("{{OOB_TOKEN}}", oob_token))
