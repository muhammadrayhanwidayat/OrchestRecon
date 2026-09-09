# `data/` — generated payload & signature corpus

**Do not edit by hand.** Everything here is produced by:

```bash
python tools/build_data.py            # regenerate
python tools/build_data.py --check    # CI gate: fail if committed files drift
```

Sources (build-time only, never read at runtime):

- `../Anthropic-Cybersecurity-Skills` — payload/signature/scoring constants are
  pulled from `scripts/agent.py` / `scripts/process.py` via `ast.literal_eval`
  (never imported, never executed). Mapping: `tools/SKILLS_MAP.py`.
- The operator's Obsidian vault (safe subset only) — methodology checklists and
  a few payload code-fences. See `tools/extract_vault.py` `SAFE_LIST` / `DENY_LIST`.

Every payload entry carries `provenance[]` naming the skill/symbol or vault note
it came from. All content passes the `tools/lib/sanitize.py` redaction pass;
canonical SSRF probe targets (`169.254.169.254`, `metadata.google.internal`,
`127.0.0.1`, …) are explicitly preserved.

## Layout

| Path | Shape |
|---|---|
| `payloads/<cat>.json` | `{schema_version, category, generators, entries[]}` — entry = `{id, payload, kind, technique, indicators[], severity, confidence, mode, owasp, cwe, tags[], provenance[]}` |
| `signatures/db_errors.json` | `{entries: [{dbms, pattern, confidence, provenance}]}` |
| `signatures/traversal_indicators.json` | `{entries: [{os, indicator, provenance}]}` |
| `signatures/takeover_cnames.json` | `{entries: [{service, cname, fingerprint, http_status, confidence, provenance}]}` |
| `signatures/hash_patterns.json` | `{entries: [{regex, name, hashcat_mode}]}` |
| `scoring/port_risk_weights.json` | `{weights: {port: weight}, default}` |
| `scoring/tech_risk.json` | `{weights: {tech: weight}, default}` |
| `wordlists/*.txt` | one entry per line, sorted, deduped |
| `methodology/{recon,web,api}.json` | bilingual `sections[]` with `checklist[]` |
| `index.json` | catalog + digest + counts + warnings/redaction totals |

`mode`: `probe` (non-destructive, the default) or `aggressive` (destructive /
gated behind `--aggressive` + a per-technique flag at runtime).
