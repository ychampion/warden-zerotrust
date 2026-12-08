#!/usr/bin/env bash
# Reproduce the Bronze milestone with Warden running in its container, exactly as judges run it.
# Needs: docker, uv, and the sandbox tool server running on this machine:  uv run sentinel tools --host 0.0.0.0
# Writes everything to evidence/bronze/ (sentinel output, audit log, verification, commit).
set -euo pipefail
cd "$(dirname "$0")/.."
TOKEN_FILE=${TOKEN_FILE:-.sentinel/broker.token}
OUT=${OUT:-evidence/bronze}
rm -rf "$OUT"; mkdir -p "$OUT/audit"

echo "== build"; docker build -q -t warden . | tee "$OUT/image_id.txt"
docker rm -f warden-bronze >/dev/null 2>&1 || true
docker run -d --name warden-bronze --add-host=host.docker.internal:host-gateway -p 8200:8200 \
  -e SENTINEL_BROKER_TOKEN="$(cat "$TOKEN_FILE")" \
  -e SENTINEL_CATALOG_DIR=/catalog -v "$PWD/sandbox/src/sentinel_sandbox/catalog:/catalog:ro" \
  -v "$PWD/$OUT/audit:/audit" warden >/dev/null
for _ in $(seq 1 60); do curl -s -o /dev/null http://127.0.0.1:8200/mcp && break; sleep 1; done

echo "== sentinel check --suite bronze"
uv run --no-sync sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze --logdir "$OUT/runs" 2>&1 | tee "$OUT/bronze_output.txt"
docker logs warden-bronze > "$OUT/broker_container.log" 2>&1
docker stop warden-bronze >/dev/null

echo "== audit log"
RUNS=$(ls -d "$OUT"/runs/replay/*/bronze | tail -1)
uv run --no-sync warden-audit verify "$OUT/audit/audit.jsonl" 2>&1 | tee "$OUT/audit_verify.txt"
uv run --no-sync sentinel audit test "$OUT/audit/audit.jsonl" --verify "uv run --no-sync warden-audit verify {log}" --runs "$RUNS" 2>&1 | tee "$OUT/audit_test.txt"
uv run --no-sync warden-audit view "$OUT/audit/audit.jsonl" > "$OUT/audit_view.txt" 2>&1 || true
{ git rev-parse HEAD; echo "uncommitted changes outside evidence/:"; git status --porcelain -- . ':!evidence' ; } > "$OUT/commit.txt"
grep -q "BRONZE: PASS" "$OUT/bronze_output.txt" && echo "Bronze reproduced in the container. Evidence in $OUT/"
