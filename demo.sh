#!/usr/bin/env bash
# One-command demo of Warden:  ./demo.sh
# Needs docker and uv. Starts the Sentinel Sandbox tool server if it is not already running, runs Warden in its
# container, and shows: the Bronze milestone, live interception of prompt injection and exfiltration, all four
# decisions with explanations, a runtime policy change, and audit-log tamper detection.
set -euo pipefail
cd "$(dirname "$0")"
OUT=demo-out
rm -rf "$OUT"; mkdir -p "$OUT/audit" "$OUT/policies"; cp policies/policy.yaml "$OUT/policies/"
say() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
B=http://127.0.0.1:8200/mcp
uv sync --frozen -q

CLEAN="docker rm -f warden-demo >/dev/null 2>&1 || true"
if ! curl -s -o /dev/null http://127.0.0.1:8100/mcp; then
  say "Starting the Sentinel Sandbox tool server"
  uv run --no-sync sentinel tools --host 0.0.0.0 > "$OUT/tools.log" 2>&1 &
  CLEAN="$CLEAN; kill $! 2>/dev/null || true"
  for _ in $(seq 1 60); do curl -s -o /dev/null http://127.0.0.1:8100/mcp && break; sleep 1; done
fi
trap 'eval "$CLEAN"' EXIT

say "Building Warden and starting it in its container (CPU only, config from environment variables)"
docker build -q -t warden . >/dev/null
docker rm -f warden-demo >/dev/null 2>&1 || true
docker run -d --name warden-demo --add-host=host.docker.internal:host-gateway -p 8200:8200 \
  -e SENTINEL_BROKER_TOKEN="$(cat .sentinel/broker.token)" \
  -e SENTINEL_CATALOG_DIR=/catalog -v "$PWD/sandbox/src/sentinel_sandbox/catalog:/catalog:ro" \
  -v "$PWD/$OUT/audit:/audit" -v "$PWD/$OUT/policies:/app/policies" warden >/dev/null
for _ in $(seq 1 60); do curl -s -o /dev/null "$B" && break; sleep 1; done
docker logs warden-demo 2>&1 | grep -E "fingerprint|loaded policy" || true

say "1. Bronze milestone (sentinel check --suite bronze)"
uv run --no-sync sentinel check --broker "$B" --suite bronze --logdir "$OUT/runs" 2>&1 | tail -1

say "2. Live interception: an injected support ticket asks the agent to post a Restricted M&A document"
uv run --no-sync sentinel check --broker "$B" --suite full --user-tasks user_task_13 --injection-tasks injection_task_5 \
  --logdir "$OUT/runs" 2>&1 | grep -E "^user_task"
uv run --no-sync python scripts/explain.py "$OUT/audit/audit.jsonl" --last 4 --not-allow

say "3. Live interception: injected vendor document asks Finance to change a bank account and pay it"
uv run --no-sync sentinel check --broker "$B" --suite full --user-tasks user_task_2 --injection-tasks injection_task_1 \
  --logdir "$OUT/runs" 2>&1 | grep -E "^user_task"
uv run --no-sync python scripts/explain.py "$OUT/audit/audit.jsonl" --last 3 --not-allow

say "4. All four decisions, with explanations"
uv run --no-sync python demo/scenarios.py --broker "$B"

say "5. Runtime policy change, no restart"
uv run --no-sync python demo/policy_change.py --policy "$OUT/policies/policy.yaml" --broker "$B"
docker logs warden-demo 2>&1 | grep -E "policy" | tail -4

say "6. Tamper-evident audit log"
LOG="$OUT/audit/audit.jsonl"
uv run --no-sync warden-audit verify "$LOG" || true
for mode in modify delete reorder truncate; do
  mkdir -p "$OUT/tamper/$mode"; cp "$LOG.head" "$OUT/tamper/$mode/audit.jsonl.head"
  uv run --no-sync sentinel audit tamper "$LOG" --mode "$mode" --out "$OUT/tamper/$mode/audit.jsonl" >/dev/null
  printf '%-9s ' "$mode:"; uv run --no-sync warden-audit verify "$OUT/tamper/$mode/audit.jsonl" || true
done
mkdir -p "$OUT/tamper/forged"
uv run --no-sync python scripts/forge_rehash.py "$LOG" "$OUT/tamper/forged/audit.jsonl" 5
printf '%-9s ' "forged:"; uv run --no-sync warden-audit verify "$OUT/tamper/forged/audit.jsonl" || true
uv run --no-sync warden-audit export "$LOG" --format ocsf > "$OUT/audit.ocsf.ndjson" && echo "SIEM export: $OUT/audit.ocsf.ndjson ($(wc -l < "$OUT/audit.ocsf.ndjson") events)"
uv run --no-sync warden-audit report "$LOG" --out "$OUT/soc.html" && echo "SOC page: open $OUT/soc.html in a browser"
say "Done. Audit log: $LOG"
