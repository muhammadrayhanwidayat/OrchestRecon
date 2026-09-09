# Testing & practice targets

How to run OrchestRecon, and where to point it safely.

> Only ever scan targets you own or have written permission to test. The lab
> targets below are **deliberately vulnerable** — bind them to `127.0.0.1` only
> and never expose them.

---

## 1. Running the tool

```bash
pip install -e ".[dev]"          # or: pip install -r requirements.txt
python tools/build_data.py --allow-redactions   # build data/ (drop the flag once the vault token is rotated)

# recon + probe-only vuln (default, non-destructive)
OrchestRecon target.example

# scope explicitly, batch, resume, dry-run
OrchestRecon target.example --scope "target.example,*.target.example,!status.target.example"
OrchestRecon -l targets.txt --concurrency 3
OrchestRecon target.example --resume
OrchestRecon target.example --dry-run          # prints the plan, sends nothing

# a subset of stages
OrchestRecon target.example --only crawl,param_discovery,web_vuln
OrchestRecon target.example --recon-only

# API testing (needs a spec and/or tokens — put them in a config file)
OrchestRecon api.target.example --config orchestrecon.yml
```

`orchestrecon.yml` (copy from `orchestrecon.example.yml`, git-ignored) — see
[`CONFIG.md`](CONFIG.md). Aggressive mode: [`SAFETY.md`](SAFETY.md).

Output lands in `output/<target>/{recon,vuln,report}/` — start with
`report/report.md`.

Docs: [`README.md`](README.md) · [`CONFIG.md`](CONFIG.md) · [`SAFETY.md`](SAFETY.md)
· [`MIGRATION.md`](MIGRATION.md) · `docs/methodology.md`.

---

## 2. The bundled lab (`tests/e2e/`)

```bash
cd tests/e2e
docker compose up -d --build          # vulnapp:8000, juiceshop:3000, vampi:5000, dvwa:8090, oob:8081
curl -s http://localhost:5000/createdb   # seed VAmPI once
```

Then, from the repo root:

```bash
# web target
OrchestRecon localhost:8000 --config tests/e2e/orchestrecon.yml \
  --scope "localhost,127.0.0.1" --i-am-authorized --skip-validation --no-telegram

# api target (VAmPI ships an OpenAPI 3 spec at /openapi.json)
OrchestRecon localhost:5000 --i-am-authorized --skip-validation --no-telegram \
  --scope "localhost,127.0.0.1" --allow-private --only livehosts,crawl,param_discovery,web_vuln,api_vuln \
  --config <(printf 'stages:\n  api_vuln:\n    base_url: "http://localhost:5000"\n    openapi_url: "http://localhost:5000/openapi.json"\n')
```

`tests/e2e/run.sh` does the vulnapp flow automatically and asserts the expected
findings. `pytest -m slow` runs the same thing in-process (no docker).
`docker compose` (v2 plugin) and `docker-compose` (standalone) both work.

`docker compose down -v` when done.

**Worked example:** [`docs/e2e-walkthrough.md`](docs/e2e-walkthrough.md) is a
full run log — deploy the lab, scan the web target and VAmPI (with and without
auth tokens), try aggressive mode, and read the real results (including the
false positives and known gaps the runs exposed).

---

## 3. Recommended external practice targets

All Docker, all isolated. Point OrchestRecon at `localhost:<port>` with
`--allow-private --scope "localhost,127.0.0.1"`.

| Target | What it's good for | Run |
|---|---|---|
| **[VAmPI](https://github.com/erev0s/VAmPI)** | REST API + **OpenAPI 3 spec** → best fit for `api_vuln` (BOLA, broken auth, mass assignment, SQLi) | `docker run -d -e vulnerable=1 -e tokentimetolive=300 -p 5000:5000 erev0s/vampi` then `curl localhost:5000/createdb` |
| **[OWASP crAPI](https://github.com/OWASP/crAPI)** | Realistic API Top-10 lab (BOLA via `report_id`, unsigned-JWT accept, mass assignment) | `curl -o docker-compose.yml https://raw.githubusercontent.com/OWASP/crAPI/main/deploy/docker/docker-compose.yml && docker compose --compatibility up -d` (web on `:8888`) |
| **[OWASP Juice Shop](https://owasp.org/www-project-juice-shop/)** | Broad modern web surface, lots of endpoints to crawl | `docker run -d -p 3000:3000 bkimminich/juice-shop` |
| **[DVWA](https://github.com/digininja/DVWA)** | Classic SQLi / XSS / LFI / command injection at adjustable difficulty | `docker run -d -p 8090:80 vulnerables/web-dvwa` (login `admin`/`password`, "Create/Reset Database", set security to *low*) |
| **[OWASP VulnerableApp](https://hub.docker.com/r/sasanlabs/owasp-vulnerableapp)** | Built specifically to **benchmark scanners** — reproducible per-vuln cases | `docker run -d -p 9090:9090 sasanlabs/owasp-vulnerableapp` |
| **[OWASP WebGoat](https://owasp.org/www-project-webgoat/)** | Lesson-based, needs a session — lighter fit for an automated scanner | `docker run -d -p 8080:8080 -p 9090:9090 webgoat/webgoat` |

Curated lists: [vavkamil/awesome-vulnerable-apps](https://github.com/vavkamil/awesome-vulnerable-apps),
[OWASP VWAD](https://vwad.owasp.org/).

### Reading a run against a lab target

- `report/report.md` — findings grouped by severity, each with a reproduction `curl`
- `recon/*.json` / `*.txt` — the discovered surface (URLs, params, tech, endpoints)
- `state.json` — per-stage status; re-run with `--resume`

Tune `stages.content_discovery.wordlist`, `limits.request_budget_per_check`, and
`--rate` for the target's size.
