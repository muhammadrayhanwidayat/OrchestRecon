"""Provenance record helpers."""

from __future__ import annotations

import subprocess
from functools import lru_cache
from pathlib import Path


@lru_cache(maxsize=8)
def git_sha(repo: str) -> str:
    try:
        out = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, timeout=10,
        )
        return out.stdout.strip() or "unknown"
    except Exception:
        return "unknown"


def skill_record(skill_name: str, symbol: str, *, skill_dir: Path,
                 file: str = "scripts/agent.py", version: str = "", license_: str = "Apache-2.0") -> dict:
    return {
        "source": "skill",
        "name": skill_name,
        "symbol": symbol,
        "file": file,
        "skill_version": str(version) if version else "",
        "license": license_,
    }


def vault_record(rel_path: str, anchor: str = "") -> dict:
    ref = f"vault:{rel_path}"
    if anchor:
        ref += f"#{anchor}"
    return {"source": "vault", "ref": ref}
