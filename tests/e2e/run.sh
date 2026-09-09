#!/usr/bin/env bash
# Bring up the lab, run OrchestRecon against it, assert the expected findings.
set -euo pipefail
cd "$(dirname "$0")"
ROOT="$(cd ../.. && pwd)"

# Compose v2 plugin (`docker compose`) or the standalone binary (`docker-compose`).
if docker compose version >/dev/null 2>&1; then
  DC=(docker compose)
elif command -v docker-compose >/dev/null 2>&1; then
  DC=(docker-compose)
else
  echo "[e2e] need 'docker compose' or 'docker-compose'" >&2; exit 1
fi

echo "[e2e] starting lab..."
"${DC[@]}" up -d --build
trap '"${DC[@]}" down -v' EXIT

echo "[e2e] waiting for targets..."
for i in $(seq 1 60); do
  curl -sf http://localhost:8000/ >/dev/null 2>&1 && break || sleep 2
done

OUT="$(mktemp -d)"
echo "[e2e] scanning (output: $OUT)"
python "$ROOT/main.py" localhost:8000 \
  --config "$ROOT/tests/e2e/orchestrecon.yml" \
  --output "$OUT" --i-am-authorized --skip-validation --no-telegram \
  --scope "localhost,127.0.0.1" || true

REPORT="$OUT/localhost_8000/report/report.json"
echo "[e2e] checking $REPORT"
python - "$REPORT" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
cats = {f["category"] for f in r["findings"]}
print("categories found:", sorted(cats))
expected = {"xss", "sqli", "open_redirect", "directory_traversal"}
missing = expected - cats
assert not missing, f"missing expected findings: {missing}"
assert r["stats"]["total"] >= 6
print("[e2e] PASS —", r["stats"]["total"], "findings")
PY
