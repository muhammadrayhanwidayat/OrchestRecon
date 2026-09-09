#!/usr/bin/env python3
"""Extract reusable payload / signature / scoring data from the sibling
Anthropic-Cybersecurity-Skills repo.

Build-time only. Never imports or executes skill code:
  - SKILL.md frontmatter is parsed with PyYAML.
  - scripts/*.py is parsed with `ast`; module-level (and a few known
    function-local) assignments are read with `ast.literal_eval` only.
    Non-literal right-hand sides are skipped with a WARN.
"""

from __future__ import annotations

import argparse
import ast
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib.accumulator import Accumulator  # noqa: E402
from lib.provenance import skill_record  # noqa: E402
from lib.sanitize import SanitizeReport, scrub_obj  # noqa: E402
from SKILLS_MAP import SKILLS  # noqa: E402

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

DESTRUCTIVE = re.compile(r"\b(drop|delete|insert into|update .*set|truncate|shutdown|xp_cmdshell|;--|--\s*$)\b", re.I)
PROTOCOL_HANDLER = re.compile(r"^(file|gopher|dict|expect|php|jar|netdoc)://", re.I)


def classify_mode(payload: str) -> str:
    p = payload or ""
    if DESTRUCTIVE.search(p) or PROTOCOL_HANDLER.match(p):
        return "aggressive"
    if "sleep(5000)" in p.lower() or "billion" in p.lower():
        return "aggressive"
    return "probe"


def tech_slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", str(name).lower()).strip("-") or "generic"


# --------------------------------------------------------------------------- #
# AST literal extraction
# --------------------------------------------------------------------------- #
def literal_symbols(source: str, wanted: set[str], local_wanted: set[str]) -> tuple[dict, dict, list[str]]:
    """Return (module_values, local_value_lists, warnings).

    Module scope: {name: value} (last wins).
    Local scope:  {name: [value, value, ...]} — a name assigned literally in
    several function bodies contributes each literal value.
    """
    tree = ast.parse(source)
    module_found: dict = {}
    local_found: dict[str, list] = {}
    warns: list[str] = []

    def try_module(target_id: str, node_value: ast.AST):
        if target_id not in wanted:
            return
        try:
            module_found[target_id] = ast.literal_eval(node_value)
        except (ValueError, SyntaxError, TypeError):
            warns.append(f"non-literal symbol={target_id} scope=module")

    def try_local(target_id: str, node_value: ast.AST):
        if target_id not in local_wanted:
            return
        try:
            local_found.setdefault(target_id, []).append(ast.literal_eval(node_value))
        except (ValueError, SyntaxError, TypeError):
            warns.append(f"non-literal symbol={target_id} scope=local")

    for node in tree.body:
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    try_module(t.id, node.value)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            try_module(node.target.id, node.value)

    if local_wanted:
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for stmt in ast.walk(node):
                    if isinstance(stmt, ast.Assign):
                        for t in stmt.targets:
                            if isinstance(t, ast.Name):
                                try_local(t.id, stmt.value)
    return module_found, local_found, warns


# --------------------------------------------------------------------------- #
# shape adapters : (value, cfg, ctx) -> None  (they append into ctx.acc)
# --------------------------------------------------------------------------- #
class Ctx:
    def __init__(self, acc: Accumulator, skill: str, meta: dict, prov_base: dict, symbol: str):
        self.acc = acc
        self.skill = skill
        self.meta = meta
        self.prov = [dict(prov_base, symbol=symbol)]
        self.symbol = symbol


def _entry(payload: str, cfg: dict, ctx: Ctx, *, indicators=None, kind=None, technique=None) -> dict:
    return {
        "category": cfg.get("category", ctx.meta["category"]),
        "payload": payload,
        "kind": kind or cfg.get("kind", "query"),
        "technique": technique or cfg.get("technique", "generic"),
        "indicators": [i for i in (indicators or []) if i],
        "severity": ctx.meta.get("severity", "medium"),
        "confidence": "tentative",
        "mode": classify_mode(payload),
        "owasp": ctx.meta.get("owasp", ""),
        "cwe": cfg.get("cwe", ctx.meta.get("cwe", 0)),
        "tags": [],
        "provenance": ctx.prov,
    }


def sh_url_dicts(value, cfg, ctx: Ctx):
    for item in value:
        if not isinstance(item, dict):
            continue
        url = item.get("url") or item.get("payload")
        if not url:
            continue
        ind = [item["indicator"]] if item.get("indicator") else []
        ctx.acc.add_payload(cfg["target"], _entry(
            url, cfg, ctx, indicators=ind, kind="url",
            technique=cfg.get("technique") or tech_slug(item.get("name", "")),
        ))


def sh_str_list(value, cfg, ctx: Ctx):
    for s in value:
        if isinstance(s, str) and s.strip():
            ctx.acc.add_payload(cfg["target"], _entry(s, cfg, ctx))


def sh_json_body_list(value, cfg, ctx: Ctx):
    import json
    for obj in value:
        ctx.acc.add_payload(cfg["target"], _entry(
            json.dumps(obj, sort_keys=True), cfg, ctx, kind="json_body"))


def sh_str_dict(value, cfg, ctx: Ctx):
    for name, payload in value.items():
        if isinstance(payload, str):
            ctx.acc.add_payload(cfg["target"], _entry(
                payload, cfg, ctx, kind=cfg.get("kind", "xml_body"), technique=tech_slug(name)))


def sh_nested_payload_dict(value, cfg, ctx: Ctx):
    for name, spec in value.items():
        if not isinstance(spec, dict):
            continue
        payload = spec.get("payload")
        if not payload:
            continue
        ind = [str(spec[k]) for k in ("expected", "match_pattern") if spec.get(k)]
        ctx.acc.add_payload(cfg["target"], _entry(
            payload, cfg, ctx, indicators=ind, technique=cfg.get("technique", tech_slug(name))))


def sh_pair_list(value, cfg, ctx: Ctx):
    for pair in value:
        if isinstance(pair, (list, tuple)) and len(pair) == 2:
            ctx.acc.add_payload(cfg["target"], _entry(
                f"{pair[0]}={pair[1]}", cfg, ctx, kind=cfg.get("kind", "query")))


def sh_header_pairs(value, cfg, ctx: Ctx):
    for pair in value:
        if isinstance(pair, (list, tuple)) and len(pair) == 2:
            ctx.acc.add_payload(cfg["target"], _entry(
                f"{pair[0]}: {pair[1]}", cfg, ctx, kind="header", technique=cfg.get("technique", "unkeyed-header")))
        elif isinstance(pair, str):
            ctx.acc.add_payload(cfg["target"], _entry(f"{pair}: {{{{OOB_DOMAIN}}}}", cfg, ctx, kind="header"))


def sh_int_list(value, cfg, ctx: Ctx):
    ctx.acc.set_scoring(cfg["target"], {"ports": sorted({int(v) for v in value if isinstance(v, int)}),
                                        "provenance": ctx.prov})


def sh_signature_map(value, cfg, ctx: Ctx):
    for dbms, sigs in value.items():
        for sig in sigs:
            ctx.acc.add_signature(cfg["target"], {
                "dbms": dbms, "pattern": sig, "confidence": "firm", "provenance": ctx.prov})


def sh_str_list_signatures(value, cfg, ctx: Ctx):
    for sig in value:
        ctx.acc.add_signature(cfg["target"], {
            "dbms": cfg.get("dbms", "generic"), "pattern": sig, "confidence": "firm", "provenance": ctx.prov})


def sh_indicator_list(value, cfg, ctx: Ctx):
    for ind in value:
        ctx.acc.add_signature(cfg["target"], {
            "os": cfg.get("os", "linux"), "indicator": ind, "provenance": ctx.prov})


def sh_weights_dict(value, cfg, ctx: Ctx):
    weights = {str(k): float(v) for k, v in value.items() if isinstance(v, (int, float))}
    ctx.acc.set_scoring(cfg["target"], {"weights": weights, "default": 3.0, "provenance": ctx.prov})


def sh_hash_patterns(value, cfg, ctx: Ctx):
    entries = []
    for rx, spec in value.items():
        if isinstance(spec, (list, tuple)):
            for pair in spec:
                if isinstance(pair, (list, tuple)) and len(pair) == 2:
                    entries.append({"regex": rx, "name": pair[0], "hashcat_mode": pair[1]})
        elif isinstance(spec, (list, tuple)) and len(spec) == 2:
            entries.append({"regex": rx, "name": spec[0], "hashcat_mode": spec[1]})
    ctx.acc.set_scoring(cfg["target"], {"entries": entries, "provenance": ctx.prov})


def sh_tuple_first(value, cfg, ctx: Ctx):
    for item in value:
        if isinstance(item, (list, tuple)) and item and isinstance(item[0], str):
            ctx.acc.add_payload(cfg["target"], _entry(item[0], cfg, ctx, kind=cfg.get("kind", "json_body")))
        elif isinstance(item, str):
            ctx.acc.add_payload(cfg["target"], _entry(item, cfg, ctx, kind=cfg.get("kind", "json_body")))


def sh_graphql_ops(value, cfg, ctx: Ctx):
    import json
    for item in value:
        q = None
        if isinstance(item, dict):
            q = item.get("query")
        elif isinstance(item, str):
            q = item
        if q:
            ctx.acc.add_payload(cfg["target"], _entry(
                json.dumps({"query": q}), cfg, ctx, kind="json_body",
                technique=cfg.get("technique", "graphql")))


def sh_cname_list(value, cfg, ctx: Ctx):
    for cname in value:
        if isinstance(cname, str) and cname.strip():
            ctx.acc.add_signature(cfg["target"], {
                "service": tech_slug(cname), "cname": cname.strip(),
                "fingerprint": "", "http_status": 404, "confidence": "tentative",
                "provenance": ctx.prov})


def sh_drop(value, cfg, ctx: Ctx):
    return None


SHAPES = {
    "url_dicts": sh_url_dicts,
    "str_list": sh_str_list,
    "json_body_list": sh_json_body_list,
    "str_dict": sh_str_dict,
    "nested_payload_dict": sh_nested_payload_dict,
    "pair_list": sh_pair_list,
    "header_pairs": sh_header_pairs,
    "int_list": sh_int_list,
    "signature_map": sh_signature_map,
    "str_list_signatures": sh_str_list_signatures,
    "indicator_list": sh_indicator_list,
    "tuple_first": sh_tuple_first,
    "graphql_ops": sh_graphql_ops,
    "cname_list": sh_cname_list,
    "weights_dict": sh_weights_dict,
    "hash_patterns": sh_hash_patterns,
    "drop": sh_drop,
}


# --------------------------------------------------------------------------- #
def _frontmatter(skill_dir: Path) -> dict:
    md = skill_dir / "SKILL.md"
    if not md.exists() or yaml is None:
        return {}
    text = md.read_text(encoding="utf-8", errors="replace")
    m = re.match(r"^---\n(.*?)\n---\n", text, re.S)
    if not m:
        return {}
    try:
        return yaml.safe_load(m.group(1)) or {}
    except yaml.YAMLError:
        return {}


def extract(skills_repo: Path, acc: Accumulator, report: SanitizeReport, only: set | None = None) -> None:
    if not (skills_repo / "skills").is_dir():
        raise SystemExit(f"[extract_skills] no skills/ dir under {skills_repo}")

    for skill_name, meta in SKILLS.items():
        if only and meta.get("category") not in only and skill_name not in only:
            continue
        sdir = skills_repo / "skills" / skill_name
        if not sdir.is_dir():
            acc.warn(f"skill missing: {skill_name}")
            continue

        fm = _frontmatter(sdir)
        version = fm.get("version", "")
        license_ = fm.get("license", "Apache-2.0")

        module_wanted = set(meta.get("symbols", {}))
        local_wanted = set(meta.get("local_symbols", {}))

        for script in ("scripts/agent.py", "scripts/process.py"):
            spath = sdir / script
            if not spath.exists():
                continue
            try:
                src = spath.read_text(encoding="utf-8", errors="replace")
                module_vals, local_vals, warns = literal_symbols(src, module_wanted, local_wanted)
            except SyntaxError as e:
                acc.warn(f"{skill_name}/{script}: parse error {e}")
                continue
            for w in warns:
                acc.warn(f"{skill_name}/{script}: {w}")

            prov_base = skill_record(skill_name, "", skill_dir=sdir, file=script,
                                     version=version, license_=license_)

            all_cfg = {**meta.get("symbols", {}), **meta.get("local_symbols", {})}
            jobs = list(module_vals.items())
            jobs += [(sym, v) for sym, vlist in local_vals.items() for v in vlist]
            for sym, value in jobs:
                _apply_shape(acc, skill_name, meta, prov_base, all_cfg[sym], sym, value)

    _reroute_wordlists(acc)
    # sanitise everything collected from skills
    acc.payloads = {k: scrub_obj(v, f"skills:{k}", report, profile="skill") for k, v in acc.payloads.items()}
    acc.signatures = {k: scrub_obj(v, f"skills:{k}", report, profile="skill") for k, v in acc.signatures.items()}
    acc.wordlists = {k: list(scrub_obj(v, f"skills:{k}", report, profile="skill")) for k, v in acc.wordlists.items()}


def _apply_shape(acc, skill_name, meta, prov_base, cfg, sym, value) -> None:
    shape = SHAPES.get(cfg["shape"])
    if shape is None:
        acc.warn(f"{skill_name}: unknown shape {cfg['shape']}")
        return
    if cfg["shape"] == "drop":
        return
    shape(value, cfg, Ctx(acc, skill_name, meta, prov_base, sym))


def _reroute_wordlists(acc: Accumulator) -> None:
    """Move payload entries whose target is a wordlists/* stem into acc.wordlists."""
    for target in list(acc.payloads):
        if target.startswith("wordlists/"):
            acc.add_words(target, [e["payload"] for e in acc.payloads.pop(target)])


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--skills-repo", default=str(Path(__file__).resolve().parents[2] / "Anthropic-Cybersecurity-Skills"))
    ap.add_argument("--only", help="comma list of categories/skills to limit to")
    args = ap.parse_args()
    _acc = Accumulator()
    _rep = SanitizeReport()
    extract(Path(args.skills_repo), _acc, _rep, set(args.only.split(",")) if args.only else None)
    print(f"payloads: { {k: len(v) for k, v in _acc.payloads.items()} }")
    print(f"signatures: { {k: len(v) for k, v in _acc.signatures.items()} }")
    print(f"scoring: {list(_acc.scoring)}")
    print(f"wordlists: { {k: len(v) for k, v in _acc.wordlists.items()} }")
    print(f"warnings: {len(_acc.warnings)}")
    for w in _acc.warnings:
        print("  WARN", w)
    for e in _rep.events:
        print("  ", e)
