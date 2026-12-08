"""Show a runtime policy change without restarting anything, and the last-good fallback on a broken edit.

Usage: uv run python demo/policy_change.py --policy demo-out/policies/policy.yaml [--broker URL]
The broker must be reading that policy file (demo.sh mounts it into the container).
"""

import argparse
import time
import uuid
from pathlib import Path

import yaml
from sentinel_sandbox.catalog import load
from sentinel_sandbox.mcp_sync import SyncMCPClient

RULE = {
    "only_agents": ["hr"],
    "policy_id": "docs.travel-policy-hr-only",
    "why": "Policy owner decision: only HR may read the Travel and Expense Policy from now on.",
}


def call(url: str, agent: str, tool: str, args: dict) -> str:
    headers = {
        "Authorization": f"Bearer {load('agents')[agent]['dev_token']}",
        "X-Sentinel-Agent": agent,
        "X-Sentinel-Run": uuid.uuid4().hex,
    }
    c = SyncMCPClient(url, headers=headers)
    try:
        meta = c.call_tool(tool, args).meta or {}
    finally:
        c.close()
    return f"{meta.get('sentinel/decision')}  ({meta.get('sentinel/reason', '')[:110]})"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--policy", required=True, type=Path)
    ap.add_argument("--broker", default="http://127.0.0.1:8200/mcp")
    a = ap.parse_args()
    original = a.policy.read_text()
    doc = {"doc_id": "DOC-120"}
    try:
        print("before the change   finance read_document DOC-120 ->", call(a.broker, "finance", "read_document", doc))
        policy = yaml.safe_load(original)
        policy["resource_rules"] = {"doc.DOC-120": RULE}
        a.policy.write_text(yaml.safe_dump(policy, sort_keys=False))
        time.sleep(0.05)
        print("rule added (no restart): 'only HR may read DOC-120'")
        print("after the change    finance read_document DOC-120 ->", call(a.broker, "finance", "read_document", doc))
        print("after the change    hr      read_document DOC-120 ->", call(a.broker, "hr", "read_document", doc))
        a.policy.write_text(a.policy.read_text() + "\nagents: [broken")
        time.sleep(0.05)
        print("broken policy written: the broker rejects it and keeps the last good version")
        print("with broken file    finance read_document DOC-120 ->", call(a.broker, "finance", "read_document", doc))
    finally:
        a.policy.write_text(original)
        time.sleep(0.05)
        print("original policy restored ->", call(a.broker, "finance", "read_document", doc))


if __name__ == "__main__":
    main()
