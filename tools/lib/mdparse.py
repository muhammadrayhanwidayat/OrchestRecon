"""Tiny dependency-free Markdown scanner.

Extracts what the extractors need: headings, fenced code blocks (with the
nearest preceding heading as context), GFM table rows, and list items.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class Fence:
    lang: str
    code: str
    heading: str  # nearest preceding heading text
    anchor: str   # slug of that heading


@dataclass
class Section:
    level: int
    title: str
    anchor: str
    bullets: list[str] = field(default_factory=list)
    tables: list[list[list[str]]] = field(default_factory=list)  # list of tables; each = list of rows; each row = cells


def slug(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", text.strip().lower()).strip("-")
    return s[:60]


_HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
_FENCE = re.compile(r"^(```+|~~~+)\s*([A-Za-z0-9_+-]*)\s*$")
_TABLE_ROW = re.compile(r"^\s*\|(.+)\|\s*$")
_TABLE_SEP = re.compile(r"^\s*\|?[\s:|-]+\|?\s*$")
_BULLET = re.compile(r"^\s*(?:[-*+]|\d+\.)\s+(.*)$")


def parse(text: str) -> tuple[list[Fence], list[Section]]:
    fences: list[Fence] = []
    sections: list[Section] = []
    cur_heading, cur_anchor = "", ""
    cur_section: Section | None = None

    lines = text.splitlines()
    i = 0
    pending_table: list[list[str]] = []

    def flush_table():
        nonlocal pending_table
        if cur_section is not None and len(pending_table) >= 1:
            cur_section.tables.append(pending_table)
        pending_table = []

    while i < len(lines):
        line = lines[i]

        m = _HEADING.match(line)
        if m:
            flush_table()
            cur_heading = m.group(2).strip()
            cur_anchor = slug(cur_heading)
            cur_section = Section(level=len(m.group(1)), title=cur_heading, anchor=cur_anchor)
            sections.append(cur_section)
            i += 1
            continue

        m = _FENCE.match(line)
        if m:
            flush_table()
            closer = m.group(1)[0] * 3
            lang = m.group(2).lower()
            buf: list[str] = []
            i += 1
            while i < len(lines) and not lines[i].startswith(closer):
                buf.append(lines[i])
                i += 1
            i += 1  # skip closing fence
            fences.append(Fence(lang=lang, code="\n".join(buf), heading=cur_heading, anchor=cur_anchor))
            continue

        if _TABLE_ROW.match(line):
            if _TABLE_SEP.match(line):
                i += 1
                continue
            cells = [c.strip() for c in _TABLE_ROW.match(line).group(1).split("|")]
            pending_table.append(cells)
            i += 1
            continue
        else:
            flush_table()

        m = _BULLET.match(line)
        if m and cur_section is not None:
            cur_section.bullets.append(m.group(1).strip())

        i += 1

    flush_table()
    return fences, sections


# --- fenced-code classification ------------------------------------------- #
def classify_fence(f: Fence) -> str:
    code = f.code.strip()
    low = code.lower()
    if not code:
        return "empty"
    if low.startswith("sqlmap ") or "\nsqlmap " in low:
        return "sqlmap"
    if low.startswith(("ffuf ", "gobuster ", "feroxbuster ", "dirsearch ")):
        return "fuzz"
    if low.startswith("curl ") or "\ncurl " in low:
        return "curl"
    if low.startswith(("http://", "https://")) and "\n" not in code:
        return "url"
    if any(tok in code for tok in ("{{7*7}}", "${7*7}", "<%= 7*7", "#{7*7}")):
        return "ssti-payload"
    if "__proto__" in code or "constructor[prototype]" in code:
        return "proto-payload"
    if '"$ne"' in code or '"$gt"' in code or '"$where"' in code or "$regex" in code:
        return "nosql-payload"
    if "<!ENTITY" in code or "<!DOCTYPE" in code:
        return "xxe-payload"
    if f.lang in ("bash", "sh", "shell", "console"):
        return "command"
    if f.lang in ("http",):
        return "http-request"
    return f.lang or "text"
