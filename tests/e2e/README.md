# e2e lab

Local, isolated, deliberately-vulnerable targets to exercise the full pipeline.
**Never expose these.** All services bind to `127.0.0.1` only.

| Service | Port | Purpose |
|---|---|---|
| `vulnapp` | 8000 | tiny Flask app: reflected XSS, error-based SQLi, open redirect, SSRF, path traversal, BOLA + an OpenAPI spec |
| `juiceshop` | 3000 | OWASP Juice Shop (broad modern web surface) |
| `vampi` | 5000 | VAmPI — vulnerable REST API with an OpenAPI 3 spec (`curl localhost:5000/createdb` to seed) |
| `dvwa` | 8090 | DVWA — classic SQLi/XSS/LFI (`admin`/`password`, reset DB, security → low) |
| `oob` | 8081 | HTTP echo logger for blind-SSRF confirmation |

See [`../../TESTING.md`](../../TESTING.md) for more practice targets (crAPI,
OWASP VulnerableApp, …) and example commands.

## Run

```bash
tests/e2e/run.sh          # builds the lab, scans localhost:8000, asserts findings
```

Requires Docker + `docker compose`. The script tears the lab down on exit.

## In CI

`test_e2e.py` runs the same flow but is skipped unless `RUN_E2E=1` and Docker is
available, so the default `pytest` run stays fast and network-free.
