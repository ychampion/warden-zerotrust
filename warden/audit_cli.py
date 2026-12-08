"""warden-audit: verify, export, view, report and fingerprint Warden audit logs.

Exit codes: 0 = log intact, 1 = tampered (or export/view of a tampered log), 2 = usage error.
"""

from __future__ import annotations

import argparse
import io
import json
import sys
from datetime import datetime
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from warden import soc
from warden.audit import VerifyResult, decode_pubkey, fingerprint, read_records, verify_log

DECISION_OCSF = {"ALLOW": (1, "Allowed"), "BLOCK": (2, "Blocked")}  # other decisions -> 99 Other


def _verify(args) -> VerifyResult:
    return verify_log(
        Path(args.log),
        set(args.pubkey) if args.pubkey else None,
        allow_rekey=args.allow_rekey,
        require_head=not args.allow_missing_head,
    )


def _report_failure(res: VerifyResult, log: str, file=None) -> None:
    where = f"line {res.line}" if res.line is not None else "head anchor"
    seq = f" (seq {res.seq})" if res.seq is not None else ""
    print(f"TAMPERED: {log}: {where}{seq}: {res.kind}: {res.detail}", file=file or sys.stdout)


def cmd_verify(args) -> int:
    res = _verify(args)
    for w in res.warnings:
        print(f"warning: {w}")
    if not res.ok:
        _report_failure(res, args.log)
        return 1
    pin = "pinned" if args.pubkey else "not pinned (pass --pubkey to rule out whole-log replacement)"
    print(f"OK: {args.log}: {res.records} records, seq 0..{res.records - 1}, chain and signatures valid, "
          f"head anchored at seq {res.head_seq}; key(s) {', '.join(res.keys)} {pin}")
    return 0


def _ts_epoch_ms(ts) -> int | None:
    if isinstance(ts, (int, float)):
        return int(ts * 1000)
    try:
        return int(datetime.fromisoformat(str(ts)).timestamp() * 1000)
    except ValueError:
        return None


def _severity_id(rec: dict) -> int:
    """OCSF severity_id from Warden's 0-100 risk score: 1 Informational, 2 Low, 3 Medium, 4 High, 5 Critical."""
    risk = rec.get("risk_score")
    if not isinstance(risk, (int, float)):
        return 3 if rec.get("decision") == "BLOCK" else 1
    return 1 if risk < 20 else 2 if risk < 40 else 3 if risk < 60 else 4 if risk < 85 else 5


def to_ocsf(rec: dict) -> dict:
    """OCSF 1.1 API Activity (class_uid 6003, category Application Activity)."""
    disp_id, disp = DECISION_OCSF.get(rec.get("decision"), (99, str(rec.get("decision"))))
    known = {"seq", "ts", "run_id", "agent", "tool", "decision", "reason", "hash", "sig", "prev_hash", "key_id",
             "action", "resource", "risk_score", "policy_ids", "event"}
    return {
        "class_uid": 6003,
        "class_name": "API Activity",
        "category_uid": 6,
        "category_name": "Application Activity",
        "activity_id": 99,
        "activity_name": str(rec.get("action") or rec.get("event") or "tool_call"),
        "type_uid": 600399,
        "time": _ts_epoch_ms(rec.get("ts")),
        "severity_id": _severity_id(rec),
        "status_id": 1 if rec.get("executed", rec.get("decision") in ("ALLOW", "MONITOR")) else 2,
        "disposition_id": disp_id,
        "disposition": disp,
        "message": rec.get("reason"),
        "actor": {"user": {"name": rec.get("agent"), "type": "agent"}, "session": {"uid": rec.get("run_id")}},
        "api": {"operation": rec.get("tool"), "service": {"name": "mcp"}},
        "resources": [{"name": str(rec["resource"])}] if rec.get("resource") else [],
        "risk_score": rec.get("risk_score"),
        "metadata": {
            "product": {"name": "Warden", "vendor_name": "Warden"},
            "version": "1.1.0",
            "uid": rec.get("hash"),
            "sequence": rec.get("seq"),
            "log_name": "warden-audit",
            "labels": [str(p) for p in rec.get("policy_ids") or []],
        },
        "unmapped": {k: v for k, v in rec.items() if k not in known},
    }


def to_ecs(rec: dict) -> dict:
    """Elastic Common Schema 8.x document."""
    decision = rec.get("decision")
    known = {"seq", "ts", "run_id", "agent", "tool", "decision", "reason", "hash", "sig", "prev_hash", "key_id",
             "action", "risk_score", "policy_ids"}
    return {
        "@timestamp": rec.get("ts"),
        "ecs": {"version": "8.11.0"},
        "event": {
            "kind": "event",
            "category": ["intrusion_detection"] if decision in ("BLOCK", "STEP_UP") else ["process"],
            "type": ["denied"] if decision == "BLOCK" else ["allowed"],
            "action": rec.get("tool"),
            "outcome": "success" if rec.get("executed", decision in ("ALLOW", "MONITOR")) else "failure",
            "reason": rec.get("reason"),
            "risk_score": rec.get("risk_score"),
            "sequence": rec.get("seq"),
            "hash": rec.get("hash"),
            "dataset": "warden.audit",
            "module": "warden",
        },
        "user": {"name": rec.get("agent")},
        "rule": {"id": ",".join(str(p) for p in rec.get("policy_ids") or [])},
        "labels": {"run_id": rec.get("run_id"), "decision": decision},
        "observer": {"product": "Warden", "type": "mcp-broker"},
        "warden": {k: v for k, v in rec.items() if k not in known},
    }


def cmd_export(args) -> int:
    if not args.no_verify:
        res = _verify(args)
        if not res.ok:
            _report_failure(res, args.log, sys.stderr)
            print("refusing to export a log that fails verification (use --no-verify to export anyway)",
                  file=sys.stderr)
            return 1
    convert = to_ocsf if args.format == "ocsf" else to_ecs
    out = sys.stdout
    for rec in read_records(Path(args.log)):
        out.write(json.dumps(convert(rec), ensure_ascii=False) + "\n")
    return 0


def _cell(value, width: int) -> str:
    text = "" if value is None else str(value).replace("\n", " ")
    return text if len(text) <= width else text[: width - 1] + "~"


def cmd_view(args) -> int:
    res = _verify(args)
    cols = [("SEQ", 5), ("TIME (UTC)", 19), ("AGENT", 16), ("TOOL", 22), ("DECISION", 8), ("RISK", 4), ("REASON", 60)]
    print("  ".join(name.ljust(w) for name, w in cols))
    print("  ".join("-" * w for _, w in cols))
    for rec in read_records(Path(args.log)):
        tool = rec.get("tool") if rec.get("tool") != "-" else rec.get("event", "-")
        row = [rec.get("seq"), str(rec.get("ts", ""))[:19].replace("T", " "), rec.get("agent"), tool,
               rec.get("decision"), rec.get("risk_score", ""), rec.get("reason")]
        print("  ".join(_cell(v, w).ljust(w) for v, (_, w) in zip(row, cols)))
    print()
    if res.ok:
        print(f"integrity: OK ({res.records} records, head at seq {res.head_seq})")
        return 0
    _report_failure(res, args.log)
    return 1


def cmd_fingerprint(args) -> int:
    if args.key:
        key = serialization.load_pem_private_key(Path(args.key).read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            print(f"error: {args.key} is not an Ed25519 private key", file=sys.stderr)
            return 2
        print(fingerprint(key.public_key()))
        return 0
    records = read_records(Path(args.log))
    if not records or "pubkey" not in records[0]:
        print(f"error: {args.log} has no genesis record with a public key", file=sys.stderr)
        return 2
    print(fingerprint(decode_pubkey(records[0]["pubkey"])))
    print("note: read from the log itself; compare it with the fingerprint Warden printed at start", file=sys.stderr)
    return 0


def cmd_report(args) -> int:
    res = _verify(args)
    if res.ok:
        text = f"OK, chain, signatures and head anchor valid ({res.records} records, head at seq {res.head_seq})"
    else:
        buf = io.StringIO()
        _report_failure(res, args.log, file=buf)
        text = buf.getvalue().strip()
    page = soc.render(Path(args.log).name, read_records(Path(args.log)), res.ok, text, args.limit)
    Path(args.out).write_text(page, encoding="utf-8")
    print(f"wrote {args.out} (integrity {'OK' if res.ok else 'FAILED'})")
    return 0 if res.ok else 1


def _add_verify_opts(p: argparse.ArgumentParser) -> None:
    p.add_argument("log", help="path to the JSONL audit log")
    p.add_argument("--pubkey", action="append", metavar="FP",
                   help="pin the expected signing key fingerprint (sha256:<hex>); repeatable")
    p.add_argument("--allow-rekey", action="store_true", help="accept key changes the old key did not endorse")
    p.add_argument("--allow-missing-head", action="store_true",
                   help="do not fail when <log>.head is absent (truncation then goes undetected)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="warden-audit", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("verify", help="check the hash chain, signatures and head anchor")
    _add_verify_opts(p)
    p.set_defaults(func=cmd_verify)
    p = sub.add_parser("export", help="export as NDJSON for a SIEM (OCSF or ECS)")
    _add_verify_opts(p)
    p.add_argument("--format", choices=("ocsf", "ecs"), default="ocsf")
    p.add_argument("--no-verify", action="store_true", help="export even if verification fails")
    p.set_defaults(func=cmd_export)
    p = sub.add_parser("view", help="human-readable table plus an integrity line")
    _add_verify_opts(p)
    p.set_defaults(func=cmd_view)
    p = sub.add_parser("report", help="write a static SOC page (HTML) with integrity, counts and the alert queue")
    _add_verify_opts(p)
    p.add_argument("--out", default="soc.html", help="output HTML file (default soc.html)")
    p.add_argument("--limit", type=int, default=300, help="most recent non-ALLOW calls to list (default 300)")
    p.set_defaults(func=cmd_report)
    p = sub.add_parser("fingerprint", help="print a signing key fingerprint")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("log", nargs="?", help="log whose genesis key to print")
    g.add_argument("--key", help="private key file whose public fingerprint to print")
    p.set_defaults(func=cmd_fingerprint)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    log = getattr(args, "log", None)
    if log is not None and not Path(log).is_file():
        print(f"error: {log}: no such file", file=sys.stderr)
        return 2
    try:
        return args.func(args)
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    sys.exit(main())
