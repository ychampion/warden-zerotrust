"""The static SOC page: escapes log content and reflects integrity."""

from warden import soc

RECORDS = [
    {"seq": 0, "event": "log.genesis", "agent": "warden", "decision": "ALLOW"},
    {
        "seq": 1,
        "event": "tool.call",
        "run_id": "r1",
        "agent": "hr",
        "tool": "send_email",
        "resource": "egress.email",
        "classification": "Internal",
        "decision": "BLOCK",
        "risk_score": 100,
        "trust_score": 75,
        "short_reason": "<script>alert(1)</script>",
        "reason": "BLOCK: ...",
        "remediation": "Do not.",
        "signals": [{"id": "exfil.restricted-external", "severity": 100}],
        "policy_ids": ["egress.email-data-boundary"],
    },
    {"seq": 2, "event": "tool.call", "run_id": "r1", "agent": "hr", "tool": "search_employees", "decision": "ALLOW"},
]


def test_page_counts_and_escapes():
    page = soc.render("audit.jsonl", RECORDS, True, "OK")
    assert "<script>" not in page and "&lt;script&gt;" in page
    assert "exfil.restricted-external" in page and "egress.email-data-boundary" in page
    assert '<span class="d-BLOCK">BLOCK</span><b>1</b>' in page and '<span class="d-ALLOW">ALLOW</span><b>1</b>' in page


def test_failed_integrity_is_shown():
    page = soc.render("audit.jsonl", RECORDS, False, "TAMPERED: line 2")
    assert 'class="bad"' in page and "TAMPERED: line 2" in page
