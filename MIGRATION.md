# Migration notes

## 2.x → 3.0 (web + API bug-hunting rebuild)

The rebuild is delivered in milestones (see `../../.claude/plans/`). This file
tracks the behaviour changes that affect existing users.

### M0 — safety & hygiene (this milestone)

**Action required — rotate the leaked Telegram token.**
The previous `.env` in this working tree contained a live bot token. It was
also pasted into a personal note. You must:

1. Open BotFather in Telegram → `/revoke` for that bot → copy the new token.
2. Put the new token **only** in `.env` (git-ignored) as `TELEGRAM_BOT_TOKEN`.
   `.env` is never committed; `.env.example` shows the shape.
3. Scrub the old token from any notes it was pasted into
   (`bug hunting/methodologi otomatis.md` in the Obsidian vault).

**Environment variable rename.**
`TELEGRAM_BOT_TOKEN` is now the documented name. `TELEGRAM_TOKEN` still works as
a fallback, so existing `.env` files keep working.

**`.env` is now auto-loaded.** `main.py` calls `load_dotenv()` on startup — you
no longer need to `source .env` first. Requires `python-dotenv`
(`pip install -r requirements.txt`).

**`subfinder` is now a required tool** and is checked by `--skip-validation`'s
validation step.

**New flags.**
- `--scope "example.com,*.example.com"` — restrict which hosts are touched.
  Defaults to the target plus its subdomains. Out-of-scope hosts discovered
  during enumeration are dropped before liveness/scan.
- `--i-am-authorized` — affirm written authorization non-interactively (CI).
  Without it, each target prompts for a typed `yes`. Every run appends to
  `output/<target>/authorization.log`.
- `--recon-only` — stop after liveness detection.

**Nuclei actually runs now.** `NucleiScanner.scan()` previously raised
`TypeError` on every call (swallowed) because `main.py` passed keyword
arguments it did not accept, and it referenced a non-existent
`profiles/cves.yml`. New signature: `scan(targets)` where `targets` is a list
of URLs **or** a path to a file. Output is `-jsonl` and rate-limited.

**httpx output changed.** The stage now writes `alive.json` (raw httpx JSONL)
alongside `alive.txt` (clean URLs only). The old `-sc` "URL [200]" line-parsing
hack is gone.

**Dependency `python-telegram-bot` dropped** from `setup.py` — it was never
used (Telegram is done with plain `requests`).

### M1 — foundations (`orchestrecon/` package)

**`main.py` is now a thin shim** over `orchestrecon.cli:main`. All logic moved
into the `orchestrecon/` package. The `OrchestRecon` console command is unchanged.

**Output layout v2** — `output/<target>/`:
- `recon/` — `subdomains.txt`, `alive.txt`, `alive.json`, `ports.json`, + legacy nmap files
- `vuln/` — `nuclei_results.{json,txt}`
- `report/` — `report.json`, `report.md` (always), `report.html` (opt-in)
- `state.json` — resumable run state · `authorization.log`

**New flags**: `--config`, `--only/--skip/--force <stages>`, `--resume`,
`--dry-run` (sends nothing), `--print-config`, `--rate`, `--concurrency`,
`--scope-from-target`, `--allow-private`, `--aggressive` (+ hidden per-technique
flags, all no-ops until M6). `--skip-nuclei` is now `--skip nuclei` /
`--recon-only`.

**Config file**: `orchestrecon.yml` (copy from `orchestrecon.example.yml`;
git-ignored). Precedence: CLI > env (`ORCHESTRECON_*`, `.env`) > file > defaults.

**Concurrency**: independent stages run in a thread pool; batch mode
(`-l`) runs `limits.domain_concurrency` targets at once. Ctrl-C saves state.

**Resumable**: `--resume` reuses stage results whose inputs (upstream outputs +
config slice + `data/` digest) are unchanged.

**`NucleiScanner` constructor** gained optional `templates` / `severity` /
`rate_limit` kwargs.

New runtime deps: `PyYAML` (config). `pip install -r requirements.txt`.

### M3 — recon expansion

Six new stages (all auto-skip when their external tool is missing):

| Stage | Needs | Output |
|---|---|---|
| `tech_detect` | — (httpx `-td`) | `recon/tech.json`; flags high-risk tech from `data/scoring/tech_risk.json` |
| `takeover` | `dig` (optional) | `recon/takeovers.json`; CNAME vs `data/signatures/takeover_cnames.json` |
| `crawl` | `katana` and/or `gau`/`waybackurls` | `recon/urls.txt` (scope-filtered) |
| `content_discovery` | `ffuf` | `recon/content.json`; set `stages.content_discovery.wordlist` |
| `js_analysis` | — | `recon/js_secrets.json` (redacted), `recon/js_endpoints.txt`; regexes from `data/signatures/secrets.json` |
| `param_discovery` | — | `recon/params.json` |

`httpx` is now invoked with `-td -server -title -cdn`. Disable any stage with
`stages.<name>.enabled: false` or `--skip <name>`.

### M4 — web vuln stage (probe only)

New `web_vuln` stage (deps: `param_discovery`). Runs 11 checks — SSRF, SQLi,
reflected XSS, SSTI, path traversal, prototype pollution, open redirect, CORS,
host-header injection, cache poisoning, XXE — against discovered query
parameters and live-host roots. All non-destructive:

- payloads come from `data/payloads/*.json` (`mode: probe` only)
- every request goes through the scope-checked, rate-limited `HttpClient`
- per-check request budget (`limits.request_budget_per_check`, default 300)
- SQLi never sends `DROP`/`DELETE`; XXE never sends Billion Laughs; cache
  poisoning uses a unique cache-buster; host-header does not trigger resets
- blind SSRF/XXE use OOB (`oob.provider`: `none` → time-based only,
  `interactsh` → auto-confirmed, `domain` → your listener, findings tentative)

Findings land in `vuln/web_vuln.json` and the report. `--recon-only` now skips
`web_vuln` and `nuclei`. Aggressive `exploit()` paths are stubs until M6.

New dev dep: `responses` (test mocks) — already in `requirements-dev.txt`.

### M5 — API vuln stage (probe only)

New `api_vuln` stage (deps: `livehosts`). Discovers the API surface —
`stages.api_vuln.openapi_url`, then common spec paths (`/openapi.json`,
`/swagger.json`, `/v3/api-docs`, …), then a bare surface from live roots +
GraphQL path probe — and runs 10 checks:

`shadow-endpoint` (fuzz vs documented set), `jwt` (alg:none variants +
weak-HS256-secret from `data/wordlists/jwt_secrets`), `bola` / `bfla`
(id-swap / role-swap, GET only in probe), `api-injection` (JSON-body
SQLi/NoSQLi with response-diff + timing), `graphql` (introspection +
depth-limit + batching), `auth-weakness` (unauthenticated sensitive endpoints,
credential-in-URL), `mass-assignment` (privileged fields on **your own**
object), `excessive-data` (PII fields in responses), `rate-limit`.

Config: `stages.api_vuln.{base_url, openapi_url, token_a, token_b}`. Without
`token_a`, auth-dependent checks (BOLA, JWT, mass-assignment) are skipped.
Output: `vuln/api_vuln.json` + `vuln/api_surface.json`. Added to `VULN_STAGES`
(so `--recon-only` skips it). New curated `data/wordlists/{api,admin}_endpoints`.

### M6 — aggressive mode

`exploit()` paths are now implemented and gated by `orchestrecon/stages/vuln/
gating.py`:

- `--aggressive` alone → SSRF internal port sweep + protocol handlers + IMDSv2.
- destructive techniques need `--aggressive` **plus** their own flag:
  `--sqlmap-dump` (SQLi/api-injection → sqlmap `--dbs`), `--ssti-rce` (RCE
  gadgets, runs `id`), `--traversal-deep` (`php://filter`, `/proc/self/*`),
  `--graphql-dos` (60-level nested query), `--bola-write` (cross-tenant PATCH),
  `--prototype-pollution-rce`, `--xxe-oob`.
- a per-technique flag without `--aggressive` is a hard error.
- armed techniques appear in the authorization banner + `authorization.log`.
- `--sqlmap-dump` adds `sqlmap` to the required-tools check.

See `SAFETY.md`. New file `SAFETY.md`.

### M7 — polish

- `setup.py` → **`pyproject.toml`** (v3.0.0, `pip install -e ".[dev]"`).
- `readme.md` → **`README.md`** (rewritten), plus `CONFIG.md` and `SAFETY.md`.
- **`tests/e2e/`** — `docker-compose.yml` (a tiny vulnerable Flask app + OWASP
  Juice Shop + an HTTP echo logger) and `run.sh` / `test_e2e.py`
  (opt-in: `RUN_E2E=1`).
- **`tests/test_pipeline_smoke.py`** — starts the vulnerable app in-process and
  runs the whole pipeline against it in normal CI (marked `slow`; run with
  `pytest -m slow`). Confirms XSS / SQLi / open-redirect / path-traversal /
  BOLA / shadow-endpoint findings end to end.
- **Runner fix**: a disabled or `--skip`ped upstream stage no longer blocks its
  dependents (they run and handle the missing data). `livehosts` falls back to
  probing the target itself when subdomain enum is off.
- Output dirs sanitise `:` in the target (`localhost:8000` → `localhost_8000`).

This completes the 3.0 rebuild. `python -m OrchestRecon` / the `OrchestRecon`
command run the full recon + web/API bug-hunting pipeline.

### M7.1 — e2e validation follow-ups

Found while running the tool against the bundled lab
(`docs/e2e-walkthrough.md`):

- **`httpx -cdn` is now opt-in** (`stages.livehosts.cdn`, default `false`). It
  downloads a CDN-range database on first use and could stall `livehosts` for
  minutes with no output. `httpx` also now runs with `-timeout 10 -retries 1`.
- `tests/e2e/run.sh` and `tests/e2e/test_e2e.py` detect `docker compose` (v2
  plugin) vs the standalone `docker-compose` binary.
- Known gaps recorded (not yet fixed): BOLA/BFLA checks only reason about IDs in
  query parameters, not path-templated routes (`/users/{id}`); exploit-derived
  findings are tagged `mode: "probe"` instead of `"aggressive"`.
