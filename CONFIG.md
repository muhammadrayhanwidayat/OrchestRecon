# Configuration

Copy `orchestrecon.example.yml` to `orchestrecon.yml` (git-ignored) and edit.

## Precedence (high → low)

1. Explicit CLI flag (`--rate`, `--scope`, `--output`, `--aggressive`, …)
2. Environment: `ORCHESTRECON_*`, plus `.env` (auto-loaded), plus
   `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID`
3. Config file (`--config PATH`, else `./orchestrecon.yml`, else
   `~/.config/orchestrecon/config.yml`)
4. Built-in defaults (`orchestrecon/config.py`)

`--print-config` prints the fully-resolved config (token redacted).

## Keys

| Key | Meaning |
|---|---|
| `output_dir` / `data_dir` | where runs and the payload corpus live |
| `operator` | recorded in `authorization.log` (defaults to `$USER`) |
| `authorized` | `true` skips the interactive "type yes" prompt |
| `scope.include` / `scope.exclude` | patterns (`a.com`, `*.a.com`), used when `--scope` is absent |
| `scope.allow_private` | permit RFC1918 / loopback targets |
| `limits.global_rps` / `per_host_rps` | rate limits (default 10 / 5) |
| `limits.domain_concurrency` / `host_concurrency` | parallelism (default 2 / 4) |
| `limits.request_budget_per_check` | max requests one vuln check may spend (default 300) |
| `limits.nuclei_rate` / `ffuf_rate` | passed through to those tools |
| `stages.<name>.enabled` | turn a stage off |
| `stages.livehosts.cdn` | `httpx -cdn` CDN/WAF detection — off by default (downloads a CDN-range DB on first use, can stall a cold run) |
| `stages.content_discovery.wordlist` | ffuf wordlist path |
| `stages.nuclei.templates` / `severity` | nuclei selectors |
| `stages.api_vuln.base_url` / `openapi_url` | API root / spec location |
| `stages.api_vuln.token_a` / `token_b` | bearer tokens (enable auth-dependent API checks) |
| `oob.provider` | `none` \| `interactsh` \| `domain` \| `builtin` |
| `oob.domain` | your listener domain when `provider: domain` |
| `aggressive.enabled` + per-technique flags | see `SAFETY.md` |
| `report.formats` / `report.html` | `["json","md"]`, HTML off by default |
| `telegram.enabled` / `min_severity` | notification filter |
| `tools.<name>` | absolute path override for an external binary |

## Environment variables

| Var | Maps to |
|---|---|
| `ORCHESTRECON_OPERATOR` | `operator` |
| `ORCHESTRECON_OUTPUT_DIR` / `_DATA_DIR` | `output_dir` / `data_dir` |
| `ORCHESTRECON_GLOBAL_RPS` / `_PER_HOST_RPS` | `limits.*` |
| `ORCHESTRECON_DOMAIN_CONCURRENCY` / `_HOST_CONCURRENCY` | `limits.*` |
| `ORCHESTRECON_OOB_PROVIDER` / `_OOB_DOMAIN` | `oob.*` |
| `ORCHESTRECON_SKILLS_REPO` / `ORCHESTRECON_VAULT_PATH` | `tools/build_data.py` sources |
| `TELEGRAM_BOT_TOKEN` / `TELEGRAM_TOKEN` (fallback) / `TELEGRAM_CHAT_ID` | `telegram.*` |
