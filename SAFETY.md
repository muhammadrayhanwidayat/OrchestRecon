# Safety model

OrchestRecon sends traffic to targets. Read this before every engagement.

## Authorization is mandatory

- Every target prompts for a typed `yes` unless `--i-am-authorized` /
  `authorized: true`. Each run appends to `output/<target>/authorization.log`
  (timestamp, operator, scope digest, armed techniques).
- **Scope**: `--scope "a.com,*.a.com,!staging.a.com"` (or a file), else
  `scope.include` in the config, else `--scope-from-target` (apex + subdomains).
  Every request — including redirect targets — is re-checked; out-of-scope hosts
  are skipped, not followed.
- RFC1918 / loopback / link-local targets are refused unless `--allow-private`.

## Default mode (no `--aggressive`) is non-destructive

- Recon (`subfinder`, `httpx`, `nmap`, `katana`, `ffuf`, `nuclei`) plus
  **probe-only** vuln checks: payloads from `data/payloads/*.json` marked
  `mode: probe`.
- SQLi never sends `DROP`/`DELETE`/`INSERT`; XXE never sends Billion Laughs;
  cache poisoning uses a unique cache-buster so a shared key is never poisoned;
  host-header checks do not trigger password resets; BOLA is GET-only; mass
  assignment only touches the operator's own object.
- Blind checks (SSRF/XXE) need OOB. With `oob.provider: none` they degrade to
  time-based signals and are reported `confidence: tentative`.

## `--aggressive` and the per-technique flags

`--aggressive` alone unlocks the *heavier active* set: SSRF internal port sweep +
protocol handlers (`file://`, `gopher://`, `dict://`) + IMDSv2 credential read.

Each **destructive** technique needs its own flag **in addition** to
`--aggressive` (a per-technique flag alone is a hard error):

| Flag | Unlocks |
|---|---|
| `--sqlmap-dump` | hands confirmed SQLi URLs to `sqlmap --dbs` (needs `sqlmap`) |
| `--ssti-rce` | engine RCE gadgets (runs `id`) |
| `--prototype-pollution-rce` | prototype-pollution RCE gadgets |
| `--traversal-deep` | `php://filter` source exfil, `/proc/self/*` |
| `--xxe-oob` | parameter-entity blind file exfil |
| `--graphql-dos` | 60-level nested query (latency measurement) |
| `--bola-write` | cross-tenant `PATCH`/`PUT` with `token_b` |
| `--ffuf-aggressive` | wider content-discovery wordlist |

Armed techniques are printed in the authorization banner and recorded in
`authorization.log` and `report.json`.

## Rate limiting

Global 10 req/s, per-host 5 req/s, per-check budget 300 requests, 2 concurrent
domains / 4 concurrent hosts by default. `nuclei -rate-limit 150`,
`ffuf -rate 50`. Backoff on 429/503; a per-host circuit breaker opens after
6 consecutive connection failures. Override in `limits:` / `--rate` /
`--concurrency`.

## `--dry-run`

Prints the resolved config, the stage plan and every external command that
would run, and sends **zero packets**. Use it first on any new target.
