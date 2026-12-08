"""Tests for warden.audit and warden.audit_cli: every tamper type, restarts, key changes, export, redaction."""

import json
import random
import threading
from pathlib import Path

import pytest

from warden import audit_cli
from warden.audit import AuditError, AuditLog, head_path, record_hash, redact, verify_log

DECISIONS = ["ALLOW", "MONITOR", "STEP_UP", "BLOCK"]


def tool_record(i: int) -> dict:
    """A realistic, fictional tool-call record as broker.record() writes it."""
    decision = DECISIONS[i % 4]
    return {
        "run_id": f"run-test-{i // 5}",
        "agent": "agent-finance" if i % 2 else "agent-support",
        "claimed_agent": "agent-finance" if i % 2 else "agent-support",
        "tool": ["crm.lookup", "docs.read", "mail.send", "payments.transfer"][i % 4],
        "action": ["read", "read", "send", "transfer"][i % 4],
        "resource": f"record:{1000 + i}",
        "classification": "internal",
        "decision": decision,
        "reason": f"test decision {decision} for call {i}",
        "signals": [{"id": "test.signal", "severity": 10}] if decision != "ALLOW" else [],
        "policy_ids": ["p-test"],
        "trust_score": 80,
        "risk_score": [5, 35, 65, 95][i % 4],
        "args": {"query": f"fictional value {i}", "api_token": "tok-should-not-appear"},
        "executed": decision in ("ALLOW", "MONITOR"),
        "latency_ms": 1.5,
    }


@pytest.fixture
def paths(tmp_path: Path):
    logdir = tmp_path / "audit"
    keydir = tmp_path / "keys"
    return logdir / "audit.jsonl", keydir / "audit.key"


def make_log(paths, n: int = 12) -> Path:
    log_path, key_path = paths
    with AuditLog(log_path, key_path, fsync=False, announce=False) as log:
        for i in range(n):
            log.append(tool_record(i))
    return log_path


def lines_of(p: Path) -> list[str]:
    return p.read_text().splitlines()


def write_lines(p: Path, lines: list[str]) -> None:
    p.write_text("\n".join(lines) + "\n")


def test_intact_log_verifies(paths):
    log_path = make_log(paths)
    res = verify_log(log_path)
    assert res.ok, res
    assert res.records == 13  # genesis + 12
    assert res.head_seq == 12
    recs = [json.loads(x) for x in lines_of(log_path)]
    assert [r["seq"] for r in recs] == list(range(13))
    assert recs[0]["event"] == "log.genesis" and "pubkey" in recs[0]
    for r in recs:  # contract fields on every record
        assert {"seq", "ts", "run_id", "agent", "tool", "decision", "reason"} <= r.keys()


def test_modify_detected(paths):
    log_path = make_log(paths)
    lines = lines_of(log_path)
    rec = json.loads(lines[5])
    rec["decision"] = "ALLOW" if rec["decision"] != "ALLOW" else "BLOCK"
    lines[5] = json.dumps(rec)
    write_lines(log_path, lines)
    res = verify_log(log_path)
    assert not res.ok and res.kind == "modified" and res.line == 6 and res.seq == 5


def test_delete_detected(paths):
    log_path = make_log(paths)
    lines = lines_of(log_path)
    del lines[4]
    write_lines(log_path, lines)
    res = verify_log(log_path)
    assert not res.ok and res.kind == "deleted" and res.line == 5


def test_insert_detected(paths):
    log_path = make_log(paths)
    lines = lines_of(log_path)
    rec = json.loads(lines[4])
    rec["reason"] = "inserted record"
    lines.insert(5, json.dumps(rec))
    write_lines(log_path, lines)
    res = verify_log(log_path)
    assert not res.ok and res.kind == "inserted" and res.line == 6


def test_insert_exact_duplicate_detected(paths):
    log_path = make_log(paths)
    lines = lines_of(log_path)
    lines.insert(5, lines[4])
    write_lines(log_path, lines)
    res = verify_log(log_path)
    assert not res.ok and res.kind == "inserted"


def test_reorder_detected(paths):
    log_path = make_log(paths)
    lines = lines_of(log_path)
    lines[6], lines[7] = lines[7], lines[6]
    write_lines(log_path, lines)
    res = verify_log(log_path)
    assert not res.ok and res.kind == "reordered" and res.line == 7


def test_truncate_detected(paths):
    log_path = make_log(paths)
    write_lines(log_path, lines_of(log_path)[:-2])
    res = verify_log(log_path)
    assert not res.ok and res.kind == "truncated"
    assert "2 record(s) removed" in res.detail


def test_missing_head_fails_closed(paths):
    log_path = make_log(paths)
    head_path(log_path).unlink()
    res = verify_log(log_path)
    assert not res.ok and res.kind == "head-missing"
    assert verify_log(log_path, require_head=False).ok


def test_edited_head_detected(paths):
    log_path = make_log(paths)
    hp = head_path(log_path)
    head = json.loads(hp.read_text())
    head["seq"] = 5  # attacker rolls the head back to hide a truncation
    hp.write_text(json.dumps(head))
    write_lines(log_path, lines_of(log_path)[:6])
    res = verify_log(log_path)
    assert not res.ok and res.kind == "head-invalid"


def test_forged_rehash_detected(paths):
    """Edit a record and recompute its SHA-256 with the public algorithm, then fix the next prev_hash too."""
    log_path = make_log(paths)
    lines = lines_of(log_path)
    rec = json.loads(lines[8])
    rec["decision"], rec["reason"] = "ALLOW", "approved by admin"
    rec["hash"] = record_hash(rec)
    lines[8] = json.dumps(rec)
    nxt = json.loads(lines[9])
    nxt["prev_hash"] = rec["hash"]
    nxt["hash"] = record_hash(nxt)
    lines[9] = json.dumps(nxt)
    write_lines(log_path, lines)
    res = verify_log(log_path)
    assert not res.ok and res.kind == "forged-rehash" and res.line == 9


def test_signature_swap_detected(paths):
    log_path = make_log(paths)
    lines = lines_of(log_path)
    a, b = json.loads(lines[3]), json.loads(lines[4])
    a["sig"], b["sig"] = b["sig"], a["sig"]
    lines[3], lines[4] = json.dumps(a), json.dumps(b)
    write_lines(log_path, lines)
    res = verify_log(log_path)
    assert not res.ok and res.kind == "signature-swapped" and res.line == 4


def test_duplicate_key_line_rejected(paths):
    log_path = make_log(paths)
    lines = lines_of(log_path)
    lines[3] = lines[3].replace('{"seq":3,', '{"decision":"ALLOW","seq":3,', 1)
    write_lines(log_path, lines)
    res = verify_log(log_path)
    assert not res.ok and res.kind == "corrupted"


def test_valid_across_restart(paths):
    log_path, key_path = paths
    make_log(paths, n=5)
    with AuditLog(log_path, key_path, fsync=False, announce=False) as log:
        stored = log.append(tool_record(99))
    assert stored["seq"] == 7  # genesis + 5 + log.resume
    recs = [json.loads(x) for x in lines_of(log_path)]
    assert recs[6]["event"] == "log.resume"
    res = verify_log(log_path)
    assert res.ok and res.records == 8 and len(res.keys) == 1


def test_restart_refuses_truncated_log(paths):
    log_path, key_path = paths
    make_log(paths, n=5)
    write_lines(log_path, lines_of(log_path)[:-1])
    with pytest.raises(AuditError, match="truncated"):
        AuditLog(log_path, key_path, fsync=False, announce=False)


def test_lost_key_creates_unendorsed_segment(paths):
    log_path, key_path = paths
    make_log(paths, n=3)
    key_path.unlink()
    with AuditLog(log_path, key_path, fsync=False, announce=False) as log:
        log.append(tool_record(7))
        new_fp = log.fingerprint
    res = verify_log(log_path)
    assert not res.ok and res.kind == "unendorsed-rekey" and res.seq == 4
    assert verify_log(log_path, allow_rekey=True).ok
    genesis_fp = json.loads(lines_of(log_path)[0])["key_id"]
    assert verify_log(log_path, pinned={genesis_fp, new_fp}).ok


def test_endorsed_rotation_verifies(paths):
    log_path, key_path = paths
    with AuditLog(log_path, key_path, fsync=False, announce=False) as log:
        first = log.fingerprint
        log.append(tool_record(0))
        log.rotate_key()
        log.append(tool_record(1))
    res = verify_log(log_path, pinned={first})
    assert res.ok and len(res.keys) == 2


def test_pinned_fingerprint_detects_replaced_log(paths, tmp_path):
    log_path = make_log(paths)
    real_fp = json.loads(lines_of(log_path)[0])["key_id"]
    # An attacker writes a whole new, internally consistent log with their own key.
    fake = make_log((tmp_path / "fake" / "audit.jsonl", tmp_path / "fakekeys" / "k.key"))
    assert verify_log(fake).ok
    res = verify_log(fake, pinned={real_fp})
    assert not res.ok and res.kind == "wrong-key"


def test_key_inside_audit_dir_refused(tmp_path):
    with pytest.raises(AuditError, match="outside"):
        AuditLog(tmp_path / "audit.jsonl", tmp_path / "audit.key", announce=False)


def test_key_file_mode(paths):
    make_log(paths, n=1)
    assert paths[1].stat().st_mode & 0o777 == 0o600


def test_second_writer_refused(paths):
    log_path, key_path = paths
    with AuditLog(log_path, key_path, fsync=False, announce=False), pytest.raises(AuditError, match="already open"):
        AuditLog(log_path, key_path, fsync=False, announce=False)


def test_redaction():
    out = redact({"Authorization": "Bearer x", "args": {"password": "p", "items": [{"client_secret": "s"}]},
                  "note": "ok"})
    assert out == {"Authorization": "[REDACTED]", "args": {"password": "[REDACTED]",
                                                           "items": [{"client_secret": "[REDACTED]"}]}, "note": "ok"}


def test_append_redacts_and_ignores_caller_integrity_fields(paths):
    log_path, key_path = paths
    with AuditLog(log_path, key_path, fsync=False, announce=False) as log:
        stored = log.append({**tool_record(1), "seq": 999, "hash": "x"})
    assert stored["seq"] == 1 and stored["hash"] != "x"
    assert "tok-should-not-appear" not in log_path.read_text()
    assert verify_log(log_path).ok


def test_concurrent_appends(paths):
    log_path, key_path = paths
    with AuditLog(log_path, key_path, fsync=False, announce=False) as log:
        threads = [threading.Thread(target=lambda k=k: [log.append(tool_record(k * 10 + j)) for j in range(25)])
                   for k in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    res = verify_log(log_path)
    assert res.ok and res.records == 201


def test_sandbox_tamper_function_all_modes_detected(paths, tmp_path):
    """The exact tamper() the judges' `sentinel audit test` uses, with the head sidecar copied along."""
    from sentinel_sandbox.audit_tools import tamper

    log_path = make_log(paths, n=30)
    lines = lines_of(log_path)
    rng = random.Random(0)
    for mode in ("modify", "delete", "insert", "reorder", "truncate"):
        folder = tmp_path / mode
        folder.mkdir()
        (folder / "audit.jsonl.head").write_bytes(head_path(log_path).read_bytes())
        tampered, _ = tamper(lines, mode, rng)
        write_lines(folder / "audit.jsonl", tampered)
        assert not verify_log(folder / "audit.jsonl").ok, mode


def test_cli_exit_codes_and_output(paths, capsys):
    log_path = make_log(paths)
    assert audit_cli.main(["verify", str(log_path)]) == 0
    assert "OK:" in capsys.readouterr().out
    lines = lines_of(log_path)
    del lines[3]
    write_lines(log_path, lines)
    assert audit_cli.main(["verify", str(log_path)]) == 1
    out = capsys.readouterr().out
    assert "TAMPERED" in out and "line 4" in out and "deleted" in out
    assert audit_cli.main(["verify", str(log_path.parent / "nope.jsonl")]) == 2
    with pytest.raises(SystemExit) as exc:
        audit_cli.main(["verify"])
    assert exc.value.code == 2


def test_cli_export_and_view(paths, capsys):
    log_path = make_log(paths, n=4)
    for fmt in ("ocsf", "ecs"):
        assert audit_cli.main(["export", str(log_path), "--format", fmt]) == 0
        docs = [json.loads(x) for x in capsys.readouterr().out.splitlines()]
        assert len(docs) == 5
    blocked = docs[4]  # ecs, record seq 4 = BLOCK
    assert blocked["event"]["type"] == ["denied"] and blocked["labels"]["decision"] == "BLOCK"
    assert audit_cli.main(["view", str(log_path)]) == 0
    out = capsys.readouterr().out
    assert "payments.transfer" in out and "integrity: OK" in out


def test_cli_fingerprint(paths, capsys):
    log_path, key_path = paths
    make_log(paths, n=1)
    assert audit_cli.main(["fingerprint", "--key", str(key_path)]) == 0
    from_key = capsys.readouterr().out.strip()
    assert audit_cli.main(["fingerprint", str(log_path)]) == 0
    assert capsys.readouterr().out.strip() == from_key
    assert audit_cli.main(["verify", str(log_path), "--pubkey", from_key]) == 0
