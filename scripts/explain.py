"""Print audit records as an analyst would read them: decision, agent, tool and the full explanation.

Usage: uv run python scripts/explain.py AUDIT.jsonl [--last N] [--run RUN_ID] [--not-allow]
"""

import argparse
import json
import textwrap

ap = argparse.ArgumentParser()
ap.add_argument("log")
ap.add_argument("--last", type=int, default=10)
ap.add_argument("--run", default="")
ap.add_argument("--not-allow", action="store_true", help="hide plain ALLOW records")
a = ap.parse_args()
with open(a.log) as fh:
    records = [json.loads(line) for line in fh if line.strip()]
records = [r for r in records if r.get("event") == "tool.call" and (not a.run or r.get("run_id") == a.run)]
if a.not_allow:
    records = [r for r in records if r["decision"] != "ALLOW"]
for r in records[-a.last :]:
    print(
        f"#{r['seq']}  {r['decision']:<8} {r['agent']:<9} {r['tool']:<22} run {r.get('run_id', '')[:8]}  "
        f"trust {r.get('trust_score')} risk {r.get('risk_score')}"
    )
    print(textwrap.indent(textwrap.fill(r.get("reason", ""), 110), "    "))
