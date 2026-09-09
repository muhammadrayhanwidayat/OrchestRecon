#!/usr/bin/env python3
"""Extract the SAFE subset of the operator's Obsidian vault.

Only the hard-coded SAFE_LIST is ever opened. DENY_LIST paths are refused even
if a glob would match them. Everything is run through the strict "vault"
sanitiser: a live Telegram token hard-fails the build unless --allow-redactions.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib.accumulator import Accumulator  # noqa: E402
from lib.mdparse import classify_fence, parse  # noqa: E402
from lib.provenance import vault_record  # noqa: E402
from lib.sanitize import SanitizeReport, scrub_text  # noqa: E402

DEFAULT_VAULT = "/mnt/c/Users/M S I/Documents/Obsidian Vault"

# Methodology-shaped notes: checklists + command references. Sections extracted.
METHODOLOGY_GLOBS = [
    "my learning/owasp api.md",
    "my learning/owasp top 10 2021.md",
    "my learning/sqlmap.md",
    "my learning/recon - snippet enum web.md",
    "my learning/RedTeaming/initial access/red team recon.md",
]
# Deep-dive technique notes: mined for payload code-fences ONLY (too noisy as
# methodology checklists).
PAYLOAD_GLOBS = [
    "my learning/WEB PENTESTING/**/*.md",
    "pentesterLabPro/API/*.md",
]
# Prose only: automation methodology. No fences (contains the live token), a few
# top sections as methodology.
SAFE_PROSE_ONLY = {"bug hunting/methodologi otomatis.md"}
SAFE_LIST = METHODOLOGY_GLOBS + PAYLOAD_GLOBS

DENY_LIST = {
    "bug hunting/kalsel.md",
    "bug hunting/pabandung.md",
    "penting/deface judol.md",
}
DENY_DIRS = {"pentest project"}

# fence-type -> (category, target stem, kind, per-line validator)
def _v_ssti(ln: str) -> bool:
    return any(t in ln for t in ("{{7*7}}", "${7*7}", "<%= 7*7", "#{7*7}", "{{7*'7'}}", "{{config", "__class__")) and len(ln) <= 200


def _v_proto(ln: str) -> bool:
    return ("__proto__" in ln or "constructor[prototype]" in ln) and 6 <= len(ln) <= 200


def _v_nosql(ln: str) -> bool:
    ln = ln.strip()
    return ln.startswith(("{", "[")) and any(op in ln for op in ('"$ne"', '"$gt"', '"$lt"', '"$regex"', '"$where"', "$ne", "$gt")) and len(ln) <= 200


FENCE_ROUTES = {
    "ssti-payload": ("ssti", "payloads/ssti", "query", _v_ssti),
    "proto-payload": ("prototype_pollution", "payloads/prototype_pollution", "json_body", _v_proto),
    "nosql-payload": ("nosqli", "payloads/nosqli", "json_body", _v_nosql),
}
MAX_FENCE_PAYLOADS_PER_FILE = 8

ID_STOPWORDS = {"dan", "jika", "lalu", "dengan", "untuk", "jalankan", "hasilnya",
                "contoh", "adalah", "pada", "yang", "atau", "tidak", "bisa", "kita",
                "akan", "saja", "tinggal", "ganti", "cara"}

SKIP_SECTION_TITLES = {
    "catatan terkait", "referensi", "reference", "references", "related", "related notes",
    "sumber", "source", "sources", "daftar isi", "table of contents", "toc", "notes",
}
_WIKILINK = re.compile(r"^\s*\[\[[^\]]+\]\]\s*$")
_TAG_LINE = re.compile(r"^\s*(tag|tags)\s*[:：]|^\s*#[\w-]+(\s+#[\w-]+)*\s*$", re.I)


def _useful_bullet(text: str) -> bool:
    t = text.strip()
    if len(t) < 12 or len(t) > 400:
        return False
    if _WIKILINK.match(t) or _TAG_LINE.match(t):
        return False
    if t.startswith(("[[", "![", "> [!")):
        return False
    return True


def detect_lang(text: str) -> str:
    words = re.findall(r"[a-zA-Z]+", text.lower())
    if not words:
        return "en"
    hits = sum(1 for w in words if w in ID_STOPWORDS)
    return "id" if hits else "en"


def _resolve_files(vault: Path, globs: list[str]) -> list[Path]:
    out: list[Path] = []
    for pattern in globs:
        for p in sorted(vault.glob(pattern)):
            rel = p.relative_to(vault).as_posix()
            if rel in DENY_LIST or any(rel.startswith(d + "/") for d in DENY_DIRS):
                continue
            if p.is_file() and p.resolve().is_relative_to(vault.resolve()) and p not in out:
                out.append(p)
    return out


def _methodology_domain(rel_path: str) -> str:
    low = rel_path.lower()
    if "api" in low:
        return "api"
    if "recon" in low or "red team recon" in low:
        return "recon"
    return "web"


def _harvest_methodology(rel: str, sections, acc, report, scrub_kw) -> None:
    domain = _methodology_domain(rel)
    file_slug = re.sub(r"[^a-z0-9]+", "-", Path(rel).stem.lower()).strip("-")[:24]
    kept = 0
    for sec in sections:
        if kept >= 12:
            break
        if sec.title.strip().lower() in SKIP_SECTION_TITLES:
            continue
        checklist = []
        for b in sec.bullets[:15]:
            if not _useful_bullet(b):
                continue
            clean = scrub_text(b, f"vault:{rel}", report, **scrub_kw).strip()
            if not clean:
                continue
            lang = detect_lang(clean)
            checklist.append({
                "text_en": clean if lang == "en" else "",
                "text_id": clean if lang == "id" else "",
                "source": vault_record(rel, sec.anchor),
            })
        if len(checklist) < 2:
            continue
        kept += 1
        title = scrub_text(sec.title, f"vault:{rel}", report, **scrub_kw)
        lang = detect_lang(title)
        acc.methodology.setdefault(domain, []).append({
            "id": f"{domain}-{file_slug}-{sec.anchor}"[:90],
            "title_en": title if lang == "en" else "",
            "title_id": title if lang == "id" else "",
            "checklist": checklist,
            "source": vault_record(rel, sec.anchor),
        })


def _harvest_payload_fences(rel: str, fences, acc, report, scrub_kw) -> None:
    count = 0
    seen: set[str] = set()
    for f in fences:
        route = FENCE_ROUTES.get(classify_fence(f))
        if not route:
            continue
        category, target, payload_kind, validator = route
        for line in f.code.splitlines():
            line = line.strip()
            if not validator(line) or line in seen or count >= MAX_FENCE_PAYLOADS_PER_FILE:
                continue
            seen.add(line)
            count += 1
            acc.add_payload(target, {
                "category": category,
                "payload": scrub_text(line, f"vault:{rel}", report, **scrub_kw),
                "kind": payload_kind,
                "technique": f"vault-{f.anchor}"[:40] if f.anchor else "vault",
                "indicators": [],
                "severity": "medium",
                "confidence": "tentative",
                "mode": "probe",
                "owasp": "",
                "cwe": 0,
                "tags": ["vault"],
                "provenance": [vault_record(rel, f.anchor)],
            })


def extract(vault_path: Path, acc: Accumulator, report: SanitizeReport, *,
            allow_redactions: bool = False) -> None:
    if not vault_path.is_dir():
        acc.warn(f"vault not found, skipping: {vault_path}")
        return

    scrub_kw = dict(profile="vault", allow_redactions=allow_redactions)

    # Pass 1 - methodology-shaped notes -> checklist sections
    for path in _resolve_files(vault_path, METHODOLOGY_GLOBS):
        rel = path.relative_to(vault_path).as_posix()
        raw = path.read_text(encoding="utf-8", errors="replace")
        scrub_text(raw, f"vault:{rel} (prescan)", report, **scrub_kw)
        _, sections = parse(raw)
        _harvest_methodology(rel, sections, acc, report, scrub_kw)

    # Pass 2 - prose-only automation methodology (no fences: holds the token)
    for rel in sorted(SAFE_PROSE_ONLY):
        path = vault_path / rel
        if not path.is_file():
            continue
        raw = path.read_text(encoding="utf-8", errors="replace")
        scrub_text(raw, f"vault:{rel} (prescan)", report, **scrub_kw)
        _, sections = parse(raw)
        _harvest_methodology(rel, sections, acc, report, scrub_kw)

    # Pass 3 - deep-dive technique notes -> payload code-fences only
    for path in _resolve_files(vault_path, PAYLOAD_GLOBS):
        rel = path.relative_to(vault_path).as_posix()
        raw = path.read_text(encoding="utf-8", errors="replace")
        scrub_text(raw, f"vault:{rel} (prescan)", report, **scrub_kw)
        fences, _ = parse(raw)
        _harvest_payload_fences(rel, fences, acc, report, scrub_kw)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--vault", default=os.getenv("ORCHESTRECON_VAULT_PATH", DEFAULT_VAULT))
    ap.add_argument("--allow-redactions", action="store_true")
    args = ap.parse_args()
    _acc = Accumulator()
    _rep = SanitizeReport()
    extract(Path(args.vault), _acc, _rep, allow_redactions=args.allow_redactions)
    from lib.sanitize import finish
    print(f"methodology: { {k: len(v) for k, v in _acc.methodology.items()} }")
    print(f"payloads: { {k: len(v) for k, v in _acc.payloads.items()} }")
    print(f"warnings: {_acc.warnings}")
    print(f"redactions: {len(_rep.events)}")
    for e in _rep.events:
        print("  ", e)
    finish(_rep)
