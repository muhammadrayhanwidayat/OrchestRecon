# OrchestRecon

**By leosycthe**

An automated, modular **recon and web/API bug-hunting** pipeline for authorized
security testing. It orchestrates open-source tools (subfinder, httpx, nmap,
katana, ffuf, nuclei, …) for asset discovery, then runs a data-driven set of
non-destructive vulnerability probes against what it finds.

> ⚠️ **FOR AUTHORIZED SECURITY TESTING ONLY.** See [`SAFETY.md`](SAFETY.md).

---

## Pipeline

```
subdomain ─► livehosts ─┬─► tech_detect ─┐
                        ├─► portscan ─────┤ (exposure score)
                        ├─► takeover ─────┤
                        ├─► crawl ────────┼─► param_discovery ─┬─► web_vuln ─┐
                        ├─► content_disc ─┘                    │            ├─► report
                        └─► js_analysis ──(endpoints)──────────┘            │
                                                               api_vuln ───┤
                                                               nuclei ─────┘
```

- **Recon** — passive+active subdomain enum, HTTP liveness + tech/CDN detection,
  nmap with data-driven port-risk scoring, subdomain-takeover checks, crawling
  (katana + gau), content discovery (ffuf), JS secret scanning, parameter
  discovery.
- **web_vuln** — 11 probe-only checks (SSRF, SQLi, reflected XSS, SSTI, path
  traversal, prototype pollution, open redirect, CORS, host-header, cache
  poisoning, XXE) driven by `data/payloads/*.json`.
- **api_vuln** — OpenAPI/Swagger ingestion + 10 checks (shadow endpoints, JWT,
  BOLA/BFLA, JSON-body injection, GraphQL, auth weaknesses, mass assignment,
  excessive data, rate limiting).
- **Reporting** — `report/report.{json,md}` (+ optional HTML), batch
  `run_summary`, and Telegram summaries.

Everything is concurrent, resumable (`--resume`), and scope-enforced.

---

## Install

Requires Python 3.9+ and the external recon binaries on `PATH`.

```bash
git clone <repo> && cd OrchestRecon
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"          # or: pip install -r requirements.txt

# recon tools (Go)
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/lc/gau/v2/cmd/gau@latest
go install github.com/ffuf/ffuf/v2@latest
go install github.com/owasp-amass/amass/v4/...@master
go install github.com/tomnomnom/assetfinder@latest
go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest   # OOB
sudo apt install nmap
```

`OrchestRecon` validates tools on startup: **required** (`subfinder`, `httpx`,
`nmap`, `nuclei`) abort; **recommended** ones just disable their stage.

### Build the payload corpus

```bash
python tools/build_data.py            # mines ../Anthropic-Cybersecurity-Skills + the vault
python tools/build_data.py --check    # CI gate
```

`data/**` is committed; rebuild it after editing `tools/seeds/` or `SKILLS_MAP.py`.

---

## Usage

```bash
OrchestRecon example.com                                   # recon + probe-only vuln
OrchestRecon example.com --scope "example.com,*.example.com,!status.example.com"
OrchestRecon -l targets.txt --concurrency 3                # batch
OrchestRecon example.com --recon-only
OrchestRecon example.com --dry-run                         # print the plan, send nothing
OrchestRecon example.com --resume                          # reuse fresh stage results
OrchestRecon example.com --only crawl,param_discovery,web_vuln

# API testing with credentials
OrchestRecon api.example.com \
  --config orchestrecon.yml            # set stages.api_vuln.{openapi_url,token_a,token_b}

# aggressive (after written authorization) — see SAFETY.md
OrchestRecon example.com --aggressive --sqlmap-dump --traversal-deep
```

Config: copy `orchestrecon.example.yml` → `orchestrecon.yml` (git-ignored).
Precedence: CLI flag > env (`ORCHESTRECON_*`, `.env`) > config file > defaults.
`--print-config` shows the resolved config.

Telegram: set `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` (in `.env`, never
committed).

---

## Output

```
output/<target>/
├── recon/     subdomains.txt  alive.{txt,json}  tech.json  ports.json
│              takeovers.json  urls.txt  content.json  js_secrets.json  params.json
├── vuln/      nuclei_results.json  web_vuln.json  api_vuln.json  api_surface.json
├── report/    report.json  report.md  [report.html]
├── state.json          resumable run state
└── authorization.log   who ran what, when, against which scope
```

See [`docs/PANDUAN.md`](docs/PANDUAN.md) (hands-on usage guide, Indonesian),
[`TESTING.md`](TESTING.md) (how to run it + practice targets to point it at),
[`docs/e2e-walkthrough.md`](docs/e2e-walkthrough.md) (a real worked run),
[`CONFIG.md`](CONFIG.md), [`SAFETY.md`](SAFETY.md), [`MIGRATION.md`](MIGRATION.md),
and `docs/methodology.md`.

---

## Disclaimer

For education and **authorized** penetration testing only. You are responsible
for having written permission before scanning any target.
