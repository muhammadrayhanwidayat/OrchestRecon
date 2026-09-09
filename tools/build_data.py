#!/usr/bin/env python3
"""Regenerate data/** and docs/methodology.md from the skills repo + vault.

    python tools/build_data.py                 # write
    python tools/build_data.py --check         # CI: fail if committed files drift
    python tools/build_data.py --only ssrf,sqli
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

import extract_skills  # noqa: E402
import extract_vault  # noqa: E402
from lib.accumulator import Accumulator  # noqa: E402
from lib.canonical_json import dumps, write_lines  # noqa: E402
from lib.merge import make_id, merge_entries  # noqa: E402
from lib.provenance import git_sha  # noqa: E402
from lib.sanitize import HardFail, SanitizeReport, finish  # noqa: E402

SCHEMA_VERSION = 1
SEEDS_DIR = Path(__file__).resolve().parent / "seeds"

_ENTRY_DEFAULTS = {
    "kind": "query", "technique": "generic", "indicators": [], "severity": "medium",
    "confidence": "tentative", "mode": "probe", "owasp": "", "cwe": 0, "tags": [],
}


def load_seeds(acc: Accumulator) -> int:
    """Merge tools/seeds/{payloads,signatures}/*.json into the accumulator."""
    n = 0
    for path in sorted(SEEDS_DIR.glob("payloads/*.json")):
        doc = json.loads(path.read_text(encoding="utf-8"))
        category = doc.get("category") or path.stem
        for raw in doc.get("entries", []):
            entry = {**_ENTRY_DEFAULTS, **raw}
            entry["category"] = raw.get("category", category)
            entry.setdefault("provenance", [{"source": "curated", "ref": f"seeds/{path.name}"}])
            acc.add_payload(f"payloads/{category}", entry)
            n += 1
    for path in sorted(SEEDS_DIR.glob("signatures/*.json")):
        doc = json.loads(path.read_text(encoding="utf-8"))
        for raw in doc.get("entries", []):
            raw.setdefault("provenance", [{"source": "curated", "ref": f"seeds/{path.name}"}])
            acc.add_signature(f"signatures/{path.stem}", raw)
            n += 1
    for path in sorted(SEEDS_DIR.glob("wordlists/*.txt")):
        words = [ln.strip() for ln in path.read_text().splitlines() if ln.strip() and not ln.startswith("#")]
        acc.add_words(f"wordlists/{path.stem}", words)
        n += len(words)
    return n


def build(skills_repo: Path, vault: Path, only: set | None, allow_redactions: bool) -> tuple[dict, SanitizeReport, Accumulator]:
    acc = Accumulator()
    report = SanitizeReport()

    extract_skills.extract(skills_repo, acc, report, only)
    try:
        extract_vault.extract(vault, acc, report, allow_redactions=allow_redactions)
    except FileNotFoundError:
        acc.warn("vault path not found; skills-only build")
    load_seeds(acc)

    # final sweep: sanitise curated seeds too (skill/vault content already scrubbed)
    from lib.sanitize import scrub_obj
    acc.payloads = {k: scrub_obj(v, f"final:{k}", report, profile="skill") for k, v in acc.payloads.items()}

    finish(report)  # raises HardFail on a live credential

    files: dict[str, str] = {}
    seen_ids: set[str] = set()
    generators = [
        f"extract_skills@{git_sha(str(skills_repo))}",
        f"extract_vault@{git_sha(str(ROOT))}",
    ]

    # ---- payload files ---------------------------------------------------
    for stem, raw_entries in sorted(acc.payloads.items()):
        for e in raw_entries:
            e.setdefault("id", make_id(e["category"], e.get("technique", "generic"), e["payload"], seen_ids))
        merged = merge_entries(raw_entries)
        for e in merged:
            if e["id"] not in seen_ids:
                seen_ids.add(e["id"])
        doc = {
            "schema_version": SCHEMA_VERSION,
            "category": merged[0]["category"] if merged else stem.split("/")[-1],
            "generators": generators,
            "entries": merged,
        }
        files[f"data/{stem}.json"] = dumps(doc)

    # ---- signature files ----------------------------------------------------
    for stem, entries in sorted(acc.signatures.items()):
        # dedupe identical dicts, stable sort
        uniq = []
        for e in entries:
            if e not in uniq:
                uniq.append(e)
        uniq.sort(key=lambda d: dumps(d))
        files[f"data/{stem}.json"] = dumps({
            "schema_version": SCHEMA_VERSION, "generators": generators, "entries": uniq,
        })

    # ---- scoring files ----------------------------------------------------
    for stem, data in sorted(acc.scoring.items()):
        files[f"data/{stem}.json"] = dumps({"schema_version": SCHEMA_VERSION, **data})

    # ---- wordlists ------------------------------------------------------
    wordlist_paths: dict[str, list[str]] = {}
    for stem, words in sorted(acc.wordlists.items()):
        wordlist_paths[f"data/{stem}.txt"] = sorted({w.strip() for w in words if w and w.strip()})

    # ---- methodology --------------------------------------------------
    for domain, sections in sorted(acc.methodology.items()):
        sections_sorted = sorted(sections, key=lambda s: s["id"])
        files[f"data/methodology/{domain}.json"] = dumps({
            "schema_version": SCHEMA_VERSION, "domain": domain,
            "generators": generators, "sections": sections_sorted,
        })
    files["docs/methodology.md"] = render_methodology(acc.methodology)

    # ---- index --------------------------------------------------------
    catalog = sorted(list(files) + list(wordlist_paths))
    digest = hashlib.sha256("".join(files[k] for k in sorted(files)).encode()).hexdigest()
    files["data/index.json"] = dumps({
        "schema_version": SCHEMA_VERSION,
        "generators": generators,
        "digest": digest,
        "files": catalog,
        "counts": {
            "payload_files": sum(1 for k in files if k.startswith("data/payloads/")),
            "payload_entries": sum(len(acc.payloads[s]) for s in acc.payloads),
            "signature_files": sum(1 for k in files if k.startswith("data/signatures/")),
            "wordlists": len(wordlist_paths),
            "methodology_sections": sum(len(v) for v in acc.methodology.values()),
        },
        "warnings": sorted(set(acc.warnings)),
        "redactions": len(report.events),
    })

    return {"json": files, "txt": wordlist_paths}, report, acc


def render_methodology(methodology: dict) -> str:
    out = ["# Methodology reference",
           "",
           "_Generated by `tools/build_data.py` from the operator's notes. Bilingual "
           "(Indonesian / English) — do not edit by hand._", ""]
    for domain in ("recon", "web", "api"):
        secs = sorted(methodology.get(domain, []), key=lambda s: s["id"])
        if not secs:
            continue
        out.append(f"## {domain.title()}")
        out.append("")
        for s in secs:
            title = s["title_en"] or s["title_id"] or s["id"]
            out.append(f"### {title}")
            out.append("")
            for c in s["checklist"]:
                txt = c["text_en"] or c["text_id"]
                out.append(f"- {txt}")
            out.append("")
    return "\n".join(out).rstrip() + "\n"


def write_all(bundle: dict) -> None:
    for rel, content in bundle["json"].items():
        p = ROOT / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    for rel, words in bundle["txt"].items():
        write_lines(words, ROOT / rel)


def check_all(bundle: dict) -> int:
    drift = []
    for rel, content in bundle["json"].items():
        p = ROOT / rel
        if not p.exists() or p.read_text(encoding="utf-8") != content:
            drift.append(rel)
    for rel, words in bundle["txt"].items():
        p = ROOT / rel
        want = "\n".join(sorted(set(words))) + "\n"
        if not p.exists() or p.read_text(encoding="utf-8") != want:
            drift.append(rel)
    if drift:
        print("[build_data] OUT OF DATE — run `python tools/build_data.py`:")
        for d in drift:
            print("   ", d)
        return 1
    print("[build_data] data/ is up to date")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--skills-repo", default=str(ROOT.parent / "Anthropic-Cybersecurity-Skills"))
    ap.add_argument("--vault", default=extract_vault.DEFAULT_VAULT)
    ap.add_argument("--only", help="comma list of categories/skills")
    ap.add_argument("--allow-redactions", action="store_true")
    ap.add_argument("--check", action="store_true", help="exit non-zero if committed files differ")
    args = ap.parse_args()

    try:
        bundle, report, acc = build(
            Path(args.skills_repo), Path(args.vault),
            set(args.only.split(",")) if args.only else None,
            args.allow_redactions,
        )
    except HardFail as e:
        print(f"[build_data] HARD FAIL: {e}")
        return 2

    if args.check:
        return check_all(bundle)

    write_all(bundle)
    n_payloads = sum(len(acc.payloads[s]) for s in acc.payloads)
    print(f"[build_data] wrote {len(bundle['json'])} json + {len(bundle['txt'])} wordlists "
          f"({n_payloads} payload entries, {report and len(report.events)} redactions, "
          f"{len(set(acc.warnings))} warnings)")
    if acc.warnings:
        for w in sorted(set(acc.warnings)):
            print("   WARN", w)
    return 0


if __name__ == "__main__":
    sys.exit(main())
