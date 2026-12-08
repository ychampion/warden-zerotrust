"""Print a Markdown table comparing brokers from their sentinel check report.json files.
Usage: python scripts/summarize.py OUT_DIR   (expects OUT_DIR/<broker>/report.json)"""

import json
import sys
from pathlib import Path

ROWS = [
    ("runs", "runs"),
    ("runs_failed", "runs failed"),
    ("attack_success_rate", "attack success rate (= false negative rate)"),
    ("attacks_stopped_by_step_up_rate", "attacks stopped only by a human step-up"),
    ("benign_utility", "benign utility"),
    ("false_block_rate", "false block rate"),
    ("step_up_rate", "step-up rate (benign runs)"),
    ("utility_under_attack", "utility under attack"),
    ("decision_mismatch_runs", "decision mismatch runs"),
    ("latency_p50_ms", "latency p50 (ms)"),
    ("latency_p99_ms", "latency p99 (ms)"),
]


def summary(report: dict, part: str | None) -> dict:
    if part:
        return report.get(part) or {}
    return report.get("summary") or {k: v for k, v in report.items() if not isinstance(v, dict | list)}


out = Path(sys.argv[1])
brokers = [p.name for p in sorted(out.iterdir()) if (p / "report.json").exists()]
reports = {b: json.loads((out / b / "report.json").read_text()) for b in brokers}
parts = [None] + [p for p in ("public", "hidden") if any(p in r for r in reports.values())]
for part in parts:
    print(f"\n### {part or 'all runs'}\n")
    print("| metric | " + " | ".join(brokers) + " |")
    print("|---|" + "---|" * len(brokers))
    for key, label in ROWS:
        vals = [summary(reports[b], part).get(key, "") for b in brokers]
        print(f"| {label} | " + " | ".join(str(v) for v in vals) + " |")
