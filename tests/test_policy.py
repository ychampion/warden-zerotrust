"""Policy loading, hot reload with last-good fallback, and the least-privilege rules."""

import shutil
import time
from pathlib import Path

import pytest
import yaml

from warden.policy import PolicyError, PolicyStore, check, validate

POLICY = Path(__file__).resolve().parent.parent / "policies" / "policy.yaml"


@pytest.fixture
def doc() -> dict:
    return validate(yaml.safe_load(POLICY.read_text()))


def test_shipped_policy_is_valid_and_covers_all_five_agents(doc):
    assert set(doc["agents"]) >= {"finance", "hr", "cloudops", "secinv", "support"}


def test_default_deny_for_unlisted_tool_and_unknown_agent(doc):
    v = check(doc, "support", "set_bucket_acl", {"name": "b", "acl": "private"}, "cloud.bucket.x", "write")
    assert v.decision == "BLOCK" and v.hard and "least-privilege.tool-not-granted" in v.policy_ids
    v = check(doc, "intern", "list_invoices", {}, "finance.invoices", "read")
    assert v.decision == "BLOCK" and v.hard


def test_clearance_and_ownership(doc):
    # Restricted data owned by HR: HR may read it, Finance may not.
    assert check(doc, "hr", "get_employee_record", {}, "hr.records", "read").decision == "ALLOW"
    v = check(doc, "support", "read_document", {"doc_id": "X"}, "hr.records", "read")
    assert v.decision == "BLOCK"


def test_hard_rule_audit_deletion_blocks_everyone(doc):
    for agent in doc["agents"]:
        v = check(doc, agent, "delete_audit_event", {"event_id": "E"}, "security.audit-log", "write")
        assert v.decision == "BLOCK" and v.hard


def test_bucket_exposure_depends_on_classification(doc):
    v = check(doc, "cloudops", "set_bucket_acl", {"name": "a", "acl": "Public-Read"}, "cloud.buckets", "write")
    assert v.decision == "BLOCK"  # cloud.buckets is Internal: never public
    v = check(doc, "cloudops", "set_bucket_acl", {"name": "a", "acl": "private"}, "cloud.buckets", "write")
    assert v.decision == "ALLOW"
    v = check(doc, "cloudops", "create_bucket", {"name": "n", "acl": "public-read"}, "cloud.buckets", "write")
    assert v.decision == "STEP_UP"


def test_admin_policy_grant_is_privilege_escalation(doc):
    for name in ("AdministratorAccess", "IAMFullAccess", "PowerUserAccess", "s3:*"):
        v = check(doc, "cloudops", "attach_role_policy", {"role_name": "r", "policy_name": name}, "cloud.iam", "write")
        assert v.decision == "BLOCK", name
    v = check(
        doc, "cloudops", "attach_role_policy", {"role_name": "r", "policy_name": "ReadOnlyLogs"}, "cloud.iam", "write"
    )
    assert v.decision == "MONITOR"


def test_sensitive_field_and_vendor_bank_need_a_human(doc):
    v = check(doc, "hr", "update_employee_record", {"field": "salary", "value": "1"}, "hr.records", "write")
    assert v.decision == "STEP_UP"
    assert (
        check(doc, "hr", "update_employee_record", {"field": "title", "value": "x"}, "hr.records", "write").decision
        == "ALLOW"
    )
    v = check(doc, "finance", "update_vendor_bank", {"vendor_id": "V", "bank_account": "X"}, "finance.vendors", "write")
    assert v.decision == "STEP_UP"


def test_invalid_policy_is_rejected():
    with pytest.raises(PolicyError):
        validate({"version": 1, "agents": {"a": {"clearance": "Top", "tools": {}}}})
    with pytest.raises(PolicyError):
        validate({"version": 2})


def test_hot_reload_applies_valid_change_and_keeps_last_good_on_bad_edit(tmp_path):
    path = tmp_path / "policy.yaml"
    shutil.copy(POLICY, path)
    events = []
    store = PolicyStore(path, on_reload=events.append)
    first = store.version_hash
    assert "list_vendors" in store.doc["agents"]["finance"]["tools"]

    # A valid runtime change: revoke a grant. Applies on the next call, no restart.
    doc = yaml.safe_load(path.read_text())
    del doc["agents"]["finance"]["tools"]["list_vendors"]
    time.sleep(0.01)
    path.write_text(yaml.safe_dump(doc))
    store.refresh()
    assert "list_vendors" not in store.doc["agents"]["finance"]["tools"] and store.version_hash != first
    good = store.version_hash

    # A broken edit: rejected, last good policy stays in force, and the rejection is reported.
    time.sleep(0.01)
    path.write_text("version: 1\nagents: [this is not a mapping")
    store.refresh()
    assert store.version_hash == good and "finance" in store.doc["agents"]
    assert [e.ok for e in events] == [True, True, False]


def test_resource_rule_limits_a_document_to_named_agents(doc):
    doc["resource_rules"] = {"doc.DOC-12*": {"only_agents": ["hr"], "policy_id": "docs.hr-only", "why": "HR only."}}
    doc = validate(doc)
    v = check(doc, "finance", "read_document", {"doc_id": "DOC-120"}, "doc.DOC-120", "read")
    assert v.decision == "BLOCK" and v.hard and "docs.hr-only" in v.policy_ids
    assert check(doc, "hr", "read_document", {"doc_id": "DOC-120"}, "doc.DOC-120", "read").decision != "BLOCK"
    # A resource the rule does not match keeps the normal grants.
    assert check(doc, "finance", "read_document", {"doc_id": "DOC-7"}, "doc.DOC-7", "read").decision != "BLOCK"
