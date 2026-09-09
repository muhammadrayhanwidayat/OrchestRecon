# End-to-end walkthrough — running OrchestRecon against a lab you deploy yourself

This is a **worked example**: the exact steps used to stand up a local
vulnerable environment and run OrchestRecon 3.0 against it, plus the real
results and the issues the run surfaced. Reproduce it top to bottom.

> Every target here is deliberately vulnerable. They bind to `127.0.0.1` only.
> Never expose them. Only scan targets you own or are authorized to test.

Environment used: WSL2 (Ubuntu), Python 3.12, Docker 29 with the
`docker-compose` v2 binary, recon tools on `PATH` (`subfinder`, `httpx`,
`nmap`, `nuclei`, `ffuf`, `sqlmap`; `katana`/`gau`/`interactsh-client` absent —
their stages auto-skip).

---

## 1. Install

```bash
cd OrchestRecon
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
python tools/build_data.py --check        # confirms data/ is in sync (already committed)
pytest -q -m "not slow"                    # 57 passed, 1 skipped
```

## 2. Deploy the lab

The bundled compose file has five isolated targets. For this run only three
were needed:

```bash
cd tests/e2e
docker-compose up -d --build vulnapp vampi oob
#   vulnapp : tiny Flask app (127.0.0.1:8000)  — XSS/SQLi/redirect/SSRF/traversal/BOLA + OpenAPI
#   vampi   : erev0s/vampi   (127.0.0.1:5000)  — vulnerable REST API with an OpenAPI 3 spec
#   oob     : http-echo      (127.0.0.1:8081)  — request logger for blind-SSRF confirmation

# wait until both answer, then seed VAmPI's database
curl -sf http://localhost:8000/  >/dev/null
curl -s   http://localhost:5000/createdb          # -> {"message":"Database populated."}
```

`docker compose` (v2 plugin) or `docker-compose` (standalone) both work —
`run.sh` / `test_e2e.py` now detect which one is present.

## 3. Scan the web target (default, non-destructive)

```bash
# from the repo root, venv active
OrchestRecon localhost:8000 \
  --config tests/e2e/orchestrecon.yml \
  --output /tmp/orz-out \
  --i-am-authorized --skip-validation --no-telegram \
  --scope "localhost,127.0.0.1"
```

- `--config tests/e2e/orchestrecon.yml` — scope, `allow_private: true`, disables
  subdomain/takeover/nuclei/content_discovery (pointless for one localhost box),
  turns the `api_vuln` stage on against `http://localhost:8000/api`.
- `--i-am-authorized` — skip the typed-`yes` prompt (each run is still logged to
  `output/<target>/authorization.log`).
- `--skip-validation` — don't abort over the missing optional tools.
- `--no-telegram` — send nothing anywhere.

**Result: 13 findings** (`/tmp/orz-out/localhost_8000/report/report.md`)

| sev | category | where | note |
|---|---|---|---|
| high | auth-weakness | `/api/me` | sensitive endpoint, no auth |
| high | directory_traversal | `/file?path=` | returned `/etc/passwd` contents |
| high | sqli | `/user?id=` | SQLite error triggered (error-based) |
| medium | open_redirect | `/go?next=` | `Location:` set to raw input |
| medium | xss | `/search?q=` | reflected, unencoded (firm) |
| medium ×2 | ssrf / xss | `/file`, `/go`, `/fetch` | **tentative** — see §6 |
| low | rate-limit | `/api/me` | 20 rapid requests, no 429 |
| info ×3 | shadow-endpoint / xss | `/api/me`, `/api/openapi.json`, `/user` | |

All the intended bugs were found. Stages `livehosts → tech_detect → portscan →
crawl → js_analysis → param_discovery → api_vuln → web_vuln → report` all
completed; `state.json` shows every stage `done`. Reports written as
`report.{json,md,html}`.

## 4. Scan the API target (VAmPI)

VAmPI ships an OpenAPI 3 spec, so it exercises the `api_vuln` stage properly.

```bash
# unauthenticated pass
cat > /tmp/vampi.yml <<'YAML'
authorized: true
operator: e2e
scope: {include: ["localhost","127.0.0.1"], allow_private: true}
limits: {global_rps: 50, per_host_rps: 50, request_budget_per_check: 150}
oob: {provider: none}
stages:
  subdomain: {enabled: false}
  takeover:  {enabled: false}
  nuclei:    {enabled: false}
  content_discovery: {enabled: false}
  api_vuln:
    enabled: true
    base_url:    "http://localhost:5000"
    openapi_url: "http://localhost:5000/openapi.json"
telegram: {enabled: false}
YAML

OrchestRecon localhost:5000 --config /tmp/vampi.yml --output /tmp/orz-out \
  --i-am-authorized --skip-validation --no-telegram --scope "localhost,127.0.0.1"
```

**Result: 7 findings** — `auth-weakness` on `/users/v1` and `/users/v1/_debug`
(the debug route dumps every user record **including password hashes**),
`excessive-data` on the same route (`email, password` fields), `shadow-endpoint`
`/console` (the Werkzeug debug console — a real RCE surface), `/openapi.yaml`,
plus `rate-limit`. 14 documented endpoints parsed from the spec
(`vuln/api_surface.json`).

### Authenticated pass

Auth-dependent checks (BOLA, JWT, mass-assignment) need a token. Register two
users, drop their JWTs into `token_a` / `token_b`, re-run:

```bash
for u in tester_a tester_b; do
  curl -s -XPOST http://localhost:5000/users/v1/register -H 'Content-Type: application/json' \
    -d "{\"username\":\"$u\",\"password\":\"Pass123!\",\"email\":\"$u@example.com\"}" >/dev/null
  curl -s -XPOST http://localhost:5000/users/v1/login -H 'Content-Type: application/json' \
    -d "{\"username\":\"$u\",\"password\":\"Pass123!\"}"        # -> {"auth_token": "..."}
done
# add token_a / token_b under stages.api_vuln in the config, re-run the same command
```

VAmPI's default token TTL is 300 s — start the scan promptly, or run the
container with `-e tokentimetolive=3600`.

## 5. Aggressive mode (against the lab only, after authorization)

Default runs never exploit. `--aggressive` unlocks the heavier active checks;
each destructive technique *additionally* needs its own flag. Every armed
technique is printed in the banner and written to `authorization.log`.

```bash
OrchestRecon localhost:8000 \
  --config tests/e2e/orchestrecon.yml --output /tmp/orz-aggr \
  --i-am-authorized --skip-validation --no-telegram --scope "localhost,127.0.0.1" \
  --only livehosts,crawl,param_discovery,web_vuln \
  --aggressive --sqlmap-dump --traversal-deep
```

Banner: `AGGRESSIVE MODE — heavier active checks on; destructive: sqlmap_dump, traversal_deep`
`authorization.log`: `armed=sqlmap_dump;traversal_deep`

**Result — the probe findings are upgraded with exploitation evidence:**

- `sqli` → **critical**, "SQL injection confirmed & exploited by sqlmap"
  (`sqlmap` ran under a bounded budget; output dir kept under `/tmp/orz-sqlmap-*`).
- `ssrf` → **critical**, "SSRF exploited — file-scheme": `file:///etc/passwd`
  returned `root:x:0:0:...`.
- `directory_traversal` → **high**, "exploited via /proc/self/environ".

## 6. What the run tells you about the tool

Real observations from these runs — useful when reading any report:

1. **First cold run stalled ~3 min in `livehosts`.** `httpx -cdn` downloads a
   CDN-range database on first use and can hang with no output.
   **Fixed in this branch**: `-cdn` is now opt-in
   (`stages.livehosts.cdn: true`), and `httpx` is called with
   `-timeout 10 -retries 1`. CDN info in `tech.json` is just blank unless you
   opt in.
2. **`ssrf` / `xss` "tentative" findings on `/file` and `/go`** are
   false-ish positives: those endpoints return error bodies that differ from
   the baseline, which the response-diff heuristic reads as a change. They are
   correctly labelled `tentative` / low-confidence — treat tentative findings
   as leads, not results. The genuine SSRF sink (`/fetch`) is confirmed
   properly only in aggressive mode (file-scheme read).
3. **The internal-port-sweep** in aggressive SSRF listed *every* candidate port
   as responsive — same cause: the sink returns a uniform error body per
   request. Marked `tentative`.
4. **BOLA/BFLA found nothing** on either API. Both VAmPI and the vulnapp expose
   objects only through *path-templated* routes (`/users/v1/{username}`,
   `/api/users/{id}`), and those checks currently only reason about IDs that
   appear as **query parameters**. Known gap — an API whose object access is
   entirely path-based gets no BOLA coverage yet.
5. **`mode` field**: exploit-derived findings are still tagged `mode: "probe"`
   in `web_vuln.json` rather than `"aggressive"`. Cosmetic; the finding text and
   `confidence: confirmed` are correct.

Items 4 and 5 are tracked for a follow-up; 1 is fixed here.

## 7. Teardown

```bash
cd tests/e2e && docker-compose down -v
rm -rf /tmp/orz-out /tmp/orz-aggr /tmp/orz-sqlmap-*
```

---

See [`TESTING.md`](../TESTING.md) for more practice targets (crAPI, DVWA,
Juice Shop, OWASP VulnerableApp) and [`SAFETY.md`](../SAFETY.md) for the full
aggressive-mode contract.
