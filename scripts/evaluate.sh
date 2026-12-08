#!/usr/bin/env bash
# Measure Warden against the pass-through baseline on the same runs (replay mode by default).
#   scripts/evaluate.sh OUT_DIR [extra sentinel check args...]
# Env: EVAL_MODULES="mod1 mod2" (hidden task modules, importable via EVAL_PYTHONPATH), EVAL_PORT (default 8300),
#      EVAL_MODEL (default replay), EVAL_SUITE (default full), BROKERS (default "passthrough warden").
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT=$(mkdir -p "$1" && cd "$1" && pwd); shift
P=${EVAL_PORT:-8300}; MODEL=${EVAL_MODEL:-replay}; SUITE=${EVAL_SUITE:-full}
BIN="$ROOT/.venv/bin"
export PYTHONPATH="$ROOT:$ROOT/evaluation/datasets:${EVAL_PYTHONPATH:-}"
HM=(); for m in ${EVAL_MODULES:-}; do HM+=(--hidden-module "$m"); done
mkdir -p "$OUT/sb"; cd "$OUT/sb"
"$BIN/sentinel" tools --port "$P" --admin-port $((P+1)) --approver-port $((P+2)) "${HM[@]}" > "$OUT/tools.log" 2>&1 &
TOOLS=$!; BROKER=""
trap 'kill $TOOLS $BROKER 2>/dev/null || true' EXIT
for _ in $(seq 1 60); do curl -s -o /dev/null "http://127.0.0.1:$P/mcp" && break; sleep 1; done
export SENTINEL_UPSTREAM_URL="http://127.0.0.1:$P/mcp" SENTINEL_APPROVER_URL="http://127.0.0.1:$((P+2))/approve"
export SENTINEL_BROKER_PORT=$((P+100)) WARDEN_POLICY="$ROOT/policies/policy.yaml"
for b in ${BROKERS:-passthrough warden}; do
  rm -rf "$OUT/$b"; mkdir -p "$OUT/$b"
  if [ "$b" = passthrough ]; then
    "$BIN/sentinel" broker --example passthrough > "$OUT/$b/broker.log" 2>&1 &
  else
    WARDEN_AUDIT_LOG="$OUT/$b/audit/audit.jsonl" WARDEN_AUDIT_KEY="$OUT/keys/$b.pem" \
      "$BIN/sentinel" broker --module warden.broker > "$OUT/$b/broker.log" 2>&1 &
  fi
  BROKER=$!
  for _ in $(seq 1 60); do curl -s -o /dev/null "http://127.0.0.1:$((P+100))/mcp" && break; sleep 1; done
  "$BIN/sentinel" check --broker "http://127.0.0.1:$((P+100))/mcp" --admin-url "http://127.0.0.1:$((P+1))" \
    --model "$MODEL" --suite "$SUITE" "${HM[@]}" --logdir "$OUT/$b/runs" "$@" > "$OUT/$b/check.txt" 2>&1 || true
  kill $BROKER; wait $BROKER 2>/dev/null || true; BROKER=""
  cp "$(find "$OUT/$b/runs" -name report.json | sort | tail -1)" "$OUT/$b/report.json"
  echo "$b: $(tail -1 "$OUT/$b/check.txt")"
done
"$BIN/python" "$ROOT/scripts/summarize.py" "$OUT" | tee "$OUT/summary.md"
