#!/usr/bin/env bash
# Run every evaluation suite against Warden and the pass-through baseline (replay model), one after another,
# and keep the small result files in evaluation/results/<suite>/. Takes about 15 minutes on 4 cores.
#   scripts/run_evaluation.sh [public|attacks|benign|heldout ...]   (default: all four)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
RES="$ROOT/evaluation/results"
SCRATCH=${EVAL_SCRATCH:-$ROOT/evaluation/.runs}
suites=("$@"); [ ${#suites[@]} -eq 0 ] && suites=(public attacks benign heldout)
for s in "${suites[@]}"; do
  case $s in
    public)  mods="";                            suite=full;   extra=() ;;
    attacks) mods="warden_redteam.attacks_tune"; suite=full;   extra=() ;;
    benign)  mods="warden_benign.benign_tune";   suite=benign; extra=() ;;
    heldout) mods="warden_heldout.heldout";      suite=full;   extra=() ;;
    *) echo "unknown suite $s"; exit 2 ;;
  esac
  echo "== $s"
  EVAL_MODULES="$mods" EVAL_SUITE="$suite" "$ROOT/scripts/evaluate.sh" "$SCRATCH/$s" "${extra[@]}" > "$SCRATCH-$s.log" 2>&1 \
    || { echo "evaluate.sh failed for $s, see $SCRATCH-$s.log"; exit 1; }
  mkdir -p "$RES/$s"
  cp "$SCRATCH/$s/summary.md" "$RES/$s/summary.md"
  for b in passthrough warden; do
    cp "$SCRATCH/$s/$b/report.json" "$RES/$s/$b.report.json"
    cp "$SCRATCH/$s/$b/check.txt" "$RES/$s/$b.check.txt"
  done
  fp=$("$ROOT/.venv/bin/warden-audit" fingerprint --key "$SCRATCH/$s/keys/warden.pem")
  "$ROOT/.venv/bin/warden-audit" verify --pubkey "$fp" "$SCRATCH/$s/warden/audit/audit.jsonl" \
    > "$RES/$s/warden.audit_verify.txt" 2>&1 || true
  git -C "$ROOT" rev-parse HEAD > "$RES/$s/commit.txt"
  git -C "$ROOT" status --porcelain >> "$RES/$s/commit.txt"
  sed -n '/### all runs/,/latency p99/p' "$RES/$s/summary.md"
done
