"""A static SOC page for one Warden audit log: integrity, decision counts, what fired, and the alert queue.

The page is plain HTML with no scripts and no server; every value from the log is HTML-escaped. Build it with
`warden-audit report LOG --out soc.html`.
"""

from collections import Counter
from html import escape

DECISIONS = ("ALLOW", "MONITOR", "STEP_UP", "BLOCK")

CSS = """
body{font:15px/1.45 "IBM Plex Sans","Source Sans 3","DejaVu Sans",sans-serif;color:#17191c;background:#fbfbfa;
     margin:0;padding:28px 36px;max-width:1280px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 8px}
.muted{color:#5b6068}.ok{color:#1f6f43;font-weight:600}.bad{color:#a3261d;font-weight:600}
.tiles{display:flex;gap:12px;margin-top:16px}.tile{background:#f0f0ed;padding:12px 18px;min-width:120px}
.tile b{display:block;font-size:24px}
table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #e4e4e0;vertical-align:top}
th{font-weight:600;color:#40444b}
.d-BLOCK{color:#a3261d;font-weight:600}.d-STEP_UP{color:#8a5a00;font-weight:600}.d-MONITOR{color:#1d4f8a}
details summary{cursor:pointer;color:#1d4f8a}pre{white-space:pre-wrap;margin:6px 0 0;font-size:13px}
.cols{display:grid;grid-template-columns:1fr 1fr 1fr;gap:28px}
"""


def _table(headers: list[str], rows: list[list[str]]) -> str:
    head = "".join(f"<th>{escape(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>" for row in rows)
    return f"<table><tr>{head}</tr>{body}</table>"


def render(log_name: str, records: list[dict], integrity_ok: bool, integrity_text: str, limit: int = 300) -> str:
    calls = [r for r in records if r.get("event") == "tool.call"]
    decisions = Counter(r.get("decision") for r in calls)
    by_agent: dict[str, Counter] = {}
    for r in calls:
        by_agent.setdefault(str(r.get("agent")), Counter())[r.get("decision")] += 1
    signals = Counter(s.get("id") for r in calls for s in r.get("signals") or [])
    policies = Counter(p for r in calls for p in r.get("policy_ids") or [])
    runs = {r.get("run_id") for r in calls}
    blocked_runs = {r.get("run_id") for r in calls if r.get("decision") == "BLOCK"}
    reloads = [r for r in records if r.get("event") == "policy.reload"]

    status = "ok" if integrity_ok else "bad"
    tiles = "".join(
        f'<div class="tile"><span class="d-{d}">{d}</span><b>{decisions.get(d, 0)}</b></div>' for d in DECISIONS
    )
    agent_rows = [[escape(a)] + [str(c.get(d, 0)) for d in DECISIONS] for a, c in sorted(by_agent.items())]
    signal_rows = [[escape(str(s)), str(n)] for s, n in signals.most_common(12)]
    policy_rows = [[escape(str(p)), str(n)] for p, n in policies.most_common(12)]

    queue = [r for r in calls if r.get("decision") != "ALLOW"][::-1][:limit]
    queue_rows = []
    for r in queue:
        detail = escape(str(r.get("reason", "")))
        if r.get("remediation"):
            detail += "\n\nRecommended action: " + escape(str(r["remediation"]))
        queue_rows.append(
            [
                str(r.get("seq")),
                escape(str(r.get("ts", ""))[:19].replace("T", " ")),
                escape(str(r.get("agent"))),
                escape(str(r.get("tool"))),
                escape(str(r.get("resource", "")))
                + f'<br><span class="muted">{escape(str(r.get("classification", "")))}</span>',
                f'<span class="d-{escape(str(r.get("decision")))}">{escape(str(r.get("decision")))}</span>',
                f"{r.get('risk_score', '')} / {r.get('trust_score', '')}",
                escape(str(r.get("short_reason") or r.get("reason", "")))
                + f"<details><summary>explanation</summary><pre>{detail}</pre></details>",
            ]
        )
    reload_rows = [
        [str(r.get("seq")), escape(str(r.get("ts", ""))[:19].replace("T", " ")), escape(str(r.get("reason")))]
        for r in reloads
    ]

    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Warden SOC: {escape(log_name)}</title>
<style>{CSS}</style></head><body>
<h1>Warden SOC view</h1>
<div class="muted">{escape(log_name)} &middot; {len(records)} records &middot; {len(calls)} tool calls in {len(runs)} runs
 &middot; {len(blocked_runs)} runs with a block</div>
<p class="{status}">Integrity: {escape(integrity_text)}</p>
<div class="tiles">{tiles}</div>
<div class="cols">
<div><h2>Decisions by agent</h2>{_table(["agent", *DECISIONS], agent_rows)}</div>
<div><h2>Signals that fired</h2>{_table(["signal", "calls"], signal_rows)}</div>
<div><h2>Policy rules that applied</h2>{_table(["policy id", "calls"], policy_rows)}</div>
</div>
<h2>Alert queue (non-ALLOW calls, newest first, up to {limit})</h2>
{_table(["seq", "time (UTC)", "agent", "tool", "resource", "decision", "risk / trust", "reason"], queue_rows)}
<h2>Policy changes</h2>{_table(["seq", "time (UTC)", "what"], reload_rows)}
</body></html>
"""
