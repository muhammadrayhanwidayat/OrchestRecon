"""Report builders: report.json (always), report.md (always), report.html (opt)."""

from __future__ import annotations

import json
import time
from pathlib import Path

SCHEMA_VERSION = 1
_SEV_ORDER = ["critical", "high", "medium", "low", "info"]


def build_report(target: str, *, scope, config, state, assets: dict,
                 findings: list[dict], stats: dict, tool_versions: dict,
                 version: str) -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "target": target,
        "scope": {"include": scope.include, "exclude": scope.exclude,
                  "allow_private": scope.allow_private, "digest": scope.digest()},
        "orchestrecon_version": version,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "config_digest": config.digest(),
        "config_file": config.get("_config_file", default=""),
        "tool_versions": tool_versions,
        "stages": state.stages,
        "assets": assets,
        "findings": findings,
        "stats": stats,
    }


def write_reports(report: dict, out_dir: Path, formats: list[str], html: bool) -> list[str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    if "json" in formats:
        p = out_dir / "report.json"
        p.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
        written.append(str(p))
    if "md" in formats:
        p = out_dir / "report.md"
        p.write_text(_markdown(report), encoding="utf-8")
        written.append(str(p))
    if html:
        p = out_dir / "report.html"
        p.write_text(_html(report), encoding="utf-8")
        written.append(str(p))
    return written


def _markdown(r: dict) -> str:
    st = r["stats"]
    L = [f"# OrchestRecon report — {r['target']}", "",
         f"_{r['generated_at']} · scope `{', '.join(r['scope']['include'])}`_", "",
         "## Summary", "",
         f"- Findings: **{st.get('total', 0)}**"]
    for sev in _SEV_ORDER:
        n = st.get("by_severity", {}).get(sev)
        if n:
            L.append(f"  - {sev}: {n}")
    a = r["assets"]
    L += [f"- Subdomains: {a.get('subdomains_count', 0)} · Live hosts: {a.get('live_count', 0)} · "
          f"Hosts with interesting ports: {len(a.get('ports', {}))}",
          f"- Crawled URLs: {a.get('urls_count', 0)} · JS endpoints: {a.get('endpoints_count', 0)} · "
          f"Parameters: {a.get('params_count', 0)} · Takeover candidates: {len(a.get('takeovers', []))}", ""]

    L += ["## Stages", "", "| stage | status | attempts | duration |", "|---|---|---|---|"]
    for name, rec in r["stages"].items():
        L.append(f"| {name} | {rec.get('status', '?')} | {rec.get('attempts', 0)} | "
                 f"{rec.get('duration_s', '-')}s |")
    L.append("")

    if r["findings"]:
        L += ["## Findings", ""]
        by_sev: dict[str, list] = {}
        for f in r["findings"]:
            by_sev.setdefault(f["severity"], []).append(f)
        for sev in _SEV_ORDER:
            group = by_sev.get(sev, [])
            if not group:
                continue
            L.append(f"### {sev.upper()} ({len(group)})")
            L.append("")
            for f in group:
                L.append(f"#### {f['name']} — `{f['host']}`")
                L.append("")
                L.append(f"- confidence: {f.get('confidence')} · OWASP {f.get('owasp', '-')} · "
                         f"CWE-{f.get('cwe', 0)} · source: {f.get('source_skill', '-')}")
                if f.get("url"):
                    L.append(f"- URL: `{f['url']}`")
                loc = f.get("location", {})
                if loc.get("param"):
                    L.append(f"- parameter: `{loc['param']}` ({loc.get('method', 'GET')} {loc.get('part', '')})")
                ev = f.get("evidence", {})
                if ev.get("indicator"):
                    L.append(f"- indicator: `{ev['indicator']}`")
                if ev.get("timing"):
                    L.append(f"- timing: baseline {ev['timing'].get('baseline_s')}s / test {ev['timing'].get('test_s')}s")
                if f.get("remediation"):
                    L.append(f"- remediation: {f['remediation']}")
                L.append("")
    else:
        L += ["## Findings", "", "_No findings._", ""]

    L += ["---", "", "See `docs/methodology.md` for the technique reference."]
    return "\n".join(L) + "\n"


def _html(r: dict) -> str:
    rows = "".join(
        f"<tr><td>{f['severity']}</td><td>{_esc(f['name'])}</td><td>{_esc(f['host'])}</td>"
        f"<td>{f.get('confidence', '')}</td><td>{f.get('owasp', '')}</td></tr>"
        for f in r["findings"]
    )
    return f"""<!doctype html><meta charset=utf-8><title>OrchestRecon — {_esc(r['target'])}</title>
<style>body{{font:14px system-ui;margin:2rem;max-width:70rem}}table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #ccc;padding:.4rem .6rem;text-align:left}}</style>
<h1>OrchestRecon — {_esc(r['target'])}</h1>
<p>{r['generated_at']} · scope <code>{_esc(', '.join(r['scope']['include']))}</code></p>
<p>Findings: <b>{r['stats'].get('total', 0)}</b></p>
<table><tr><th>Severity</th><th>Name</th><th>Host</th><th>Confidence</th><th>OWASP</th></tr>{rows}</table>
"""


def _esc(s: str) -> str:
    import html as _h
    return _h.escape(str(s))


def write_run_summary(reports: list[dict], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    agg = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "targets": [r["target"] for r in reports],
        "totals": {
            "findings": sum(r["stats"].get("total", 0) for r in reports),
            "critical": sum(r["stats"].get("by_severity", {}).get("critical", 0) for r in reports),
        },
        "per_target": {r["target"]: r["stats"] for r in reports},
    }
    (out_dir / "run_summary.json").write_text(json.dumps(agg, indent=2, sort_keys=True))
    lines = [f"# OrchestRecon run summary — {agg['generated_at']}", "",
             f"{len(reports)} targets · {agg['totals']['findings']} findings · "
             f"{agg['totals']['critical']} critical", ""]
    for r in reports:
        lines.append(f"- **{r['target']}**: {r['stats'].get('total', 0)} findings")
    (out_dir / "run_summary.md").write_text("\n".join(lines) + "\n")
