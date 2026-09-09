"""Deterministic JSON output so regenerated data files are byte-identical."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def dumps(obj: Any) -> str:
    """Sorted keys, 2-space indent, LF newlines, trailing newline."""
    return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def dump(obj: Any, path: str | Path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dumps(obj), encoding="utf-8")


def write_lines(lines: list[str], path: str | Path) -> None:
    """Deterministic wordlist file: deduped, sorted, LF, trailing newline."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    uniq = sorted({ln.strip() for ln in lines if ln and ln.strip()})
    path.write_text("\n".join(uniq) + "\n", encoding="utf-8")
