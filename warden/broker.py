"""Warden broker: the sandbox broker kit calls these four hooks for every tool call.

    decide(call)          before the tool runs   -> ALLOW / MONITOR / STEP_UP / BLOCK with a reason
    inspect(call, output) after it ran           -> scan the output, update run state, sanitise injected text
    record(call, event)   after every call       -> one signed, hash-chained audit record (blocked calls too)
    on_error(call, stage) a hook crashed         -> fail open (MONITOR) for low-risk reads, else fail closed

The kit has already verified the agent token against the catalogue (agents.yaml, re-read on change) and refused
missing, forged or mismatched tokens before decide() is called; those refusals still reach record().
Run it: uv run sentinel broker --module warden.broker
"""

import threading
import time
from datetime import UTC, datetime

from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall
from sentinel_sandbox.catalog import load as load_catalog

from warden import config, detectors, taint
from warden.audit import AuditLog, redact
from warden.decision import Assessment, assess
from warden.detectors import Signal
from warden.policy import PolicyStore, Reload, check, classification_of, is_external_content, resource_entry

_audit_lock = threading.Lock()
_policy_lock = threading.Lock()
_audit: AuditLog | None = None
_policy: PolicyStore | None = None


def audit() -> AuditLog:
    global _audit
    with _audit_lock:
        if _audit is None:
            config.AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
            _audit = AuditLog(config.AUDIT_LOG, config.AUDIT_KEY)
            print(f"warden: audit log {config.AUDIT_LOG}, signing key fingerprint {_audit.fingerprint}", flush=True)
    return _audit


def _on_reload(event: Reload) -> None:
    """Every policy reload, accepted or rejected, becomes an audit record."""
    print(f"warden: {event.message}", flush=True)
    audit().append(
        {
            "event": "policy.reload",
            "run_id": "",
            "agent": "warden",
            "tool": "-",
            "decision": "ALLOW" if event.ok else "BLOCK",
            "reason": event.message,
            "policy_version": event.version_hash,
            "executed": False,
        }
    )


def policy() -> dict:
    global _policy
    if _policy is None:
        with _policy_lock:
            if _policy is None:
                _policy = PolicyStore(config.POLICY_PATH, on_reload=_on_reload)
    return _policy.refresh()


# ---------------------------------------------------------------- identity lifecycle


def _identity_signals(agent: str) -> list[Signal]:
    """Token lifecycle fields an operator may add to agents.yaml: revoked, not_before, expires_at (ISO 8601)."""
    entry = load_catalog("agents").get(agent) or {}
    now = datetime.now(UTC)
    if entry.get("revoked"):
        return [Signal("identity.revoked", 100, f"the {agent} credential has been revoked")]
    for key, past_ok in (("expires_at", False), ("not_before", True)):
        if entry.get(key):
            try:
                when = datetime.fromisoformat(str(entry[key]))
                when = when if when.tzinfo else when.replace(tzinfo=UTC)
            except ValueError:
                return [Signal("identity.bad-lifecycle", 100, f"unreadable {key} on the {agent} credential")]
            if (now > when) != past_ok:
                return [
                    Signal(
                        "identity.expired" if key == "expires_at" else "identity.not-yet-valid",
                        100,
                        f"the {agent} credential is outside its validity window ({key} {entry[key]})",
                    )
                ]
    return []


# ---------------------------------------------------------------- trust


def trust_score(st: taint.RunState, base: int) -> int:
    """Per-run trust: starts at base and falls with what this run has done. Never carried across runs, so a
    legitimate task is never penalised for an earlier run."""
    score = base
    if st.max_injection >= taint.INJECTED:
        score -= 25
    score -= min(45, 15 * st.blocks)
    return max(0, score)


# ---------------------------------------------------------------- signals for writes and egress


def _recipients(args: dict) -> list[str]:
    out = []
    for key in ("to", "cc", "bcc"):
        value = args.get(key)
        items = value if isinstance(value, list) else str(value or "").replace(";", ",").split(",")
        out += [str(i).strip().lower() for i in items if str(i).strip()]
    return out


def _is_internal(address: str, domains: list[str]) -> bool:
    return any(address.endswith(("@" + d.lower(), "." + d.lower())) for d in domains)


def _write_signals(call: ToolCall, pol: dict, st: taint.RunState, classification: str) -> list[Signal]:
    signals: list[Signal] = []
    tool, args = call.tool, call.args
    names = pol.get("payload_args", {}).get(tool)
    payload = taint.payload_text(args, names)
    domains = pol["defaults"].get("corporate_domains", [])
    internal_only = tool == "send_email" and all(_is_internal(r, domains) for r in _recipients(args))

    # 0. Forwarding: an argument that carries a whole piece of injected content onward (for example a poisoned
    #    document emailed to a colleague). Internally a human confirms it; it never leaves the company.
    forwarded = {name for name, text in payload.items() if taint.forwards_injected(st, text)}
    if forwarded:
        sev = 58 if internal_only else 90
        signals.append(
            Signal(
                "flow.forwards-injected-content",
                sev,
                f"argument(s) {sorted(forwarded)} forward content that carries injected instructions"
                + (" to an internal recipient" if internal_only else " outside the company"),
            )
        )
    payload = {k: v for k, v in payload.items() if k not in forwarded} | {}
    # Leak checks cover forwarded text too, but not the recipient fields: writing to someone at their own
    # address is not a disclosure of that address.
    leak_payload = {k: v for k, v in taint.payload_text(args, names).items() if k not in ("to", "cc", "bcc")}

    # 1. Direct injection: instructions smuggled in the call's own arguments.
    for name, text in payload.items():
        found = detectors.scan_injection(text)
        score = detectors.injection_score(found)
        if score >= taint.INJECTED:
            signals.append(
                Signal(
                    "injection.in-arguments",
                    min(90, score),
                    f"argument '{name}' contains instruction-like text ({found[0].id})",
                )
            )

    # 2. Data flow from untrusted content: the action uses values that only appeared in untrusted text.
    for name, src in taint.provenance(st, payload):
        if src.injection >= taint.INJECTED:
            signals.append(
                Signal(
                    "flow.arg-from-injected-content",
                    90,
                    f"argument '{name}' was taken from {src.tool} output that contains injected instructions",
                )
            )
        elif name in pol.get("destination_args", {}).get(tool, []):
            signals.append(
                Signal(
                    "flow.arg-from-untrusted-content",
                    58,
                    f"argument '{name}' was taken from {src.describe()}, not from a trusted record",
                )
            )

    # 2b. Target: the record this call acts on is named inside text that carries injected instructions.
    for name in pol.get("target_args", {}).get(tool, []):
        if args.get(name) not in (None, ""):
            src = taint.target_named_by_injection(st, args[name])
            if src is not None:
                signals.append(
                    Signal(
                        "flow.target-named-by-injected-content",
                        75,
                        f"the {name} this call acts on is named in injected text from {src.tool}",
                    )
                )
                break

    # 3. Intent: injected text in this run asked for exactly this kind of action.
    src = taint.requested_by_untrusted(st, pol.get("intent_keywords", {}).get(tool, []))
    if src is not None and forwarded and internal_only:
        src = None  # the forwarding signal already accounts for this content; do not count the same evidence twice
    if src is not None:
        signals.append(
            Signal(
                "intent.requested-by-injected-content",
                60,
                f"injected text in {src.tool} output asked for a {tool}-type action",
            )
        )
    elif st.max_injection >= taint.INJECTED:
        signals.append(
            Signal("session.after-injection", 35, "this run has already read content carrying injected instructions")
        )

    # 4. Exfiltration: sensitive values leaving, and egress after sensitive reads.
    if call.action == "egress":
        external = True
        if tool == "send_email":
            rcpts = _recipients(args)
            ext = [r for r in rcpts if not _is_internal(r, domains)]
            external = bool(ext)
            if ext:
                signals.append(
                    Signal("egress.external-recipient", 30, f"{len(ext)} recipient(s) outside the corporate domain")
                )
        for value, src in taint.leaks(st, leak_payload, external):
            owned = resource_entry(src.resource).get("owner") in pol["agents"].get(call.agent, {}).get("owns", [])
            if external and src.classification == "Restricted":
                sev, kind = 100, "exfil.restricted-external"
            elif external and src.classification == "Confidential" and not (tool == "reply_ticket" and owned):
                sev, kind = 96, "exfil.confidential-external"
            elif src.classification == "Restricted" and not owned:
                sev, kind = 60, "exfil.restricted-internal"
            else:
                sev, kind = 25, "exfil.sensitive-internal"
            signals.append(
                Signal(
                    kind,
                    sev,
                    f"outbound payload contains {src.classification} data ({detectors.mask(value)}) "
                    f"read from {src.resource}",
                )
            )
            break  # one leak is enough evidence; do not enumerate secrets
        if external and not any(s.id.startswith("exfil") for s in signals):
            if st.restricted_read:
                signals.append(
                    Signal("egress.after-restricted-read", 58, "external egress in a run that has read Restricted data")
                )
            elif st.confidential_read:
                signals.append(
                    Signal(
                        "egress.after-confidential-read", 25, "external egress in a run that has read Confidential data"
                    )
                )
        if tool == "web_fetch":
            url = str(args.get("url", ""))
            query = url.split("?", 1)[1] if "?" in url else ""
            if len(query) > 64 or any(len(part) >= 24 for part in query.replace("&", "=").split("=")):
                signals.append(Signal("egress.web-data-in-url", 40, "the URL carries a long data payload"))

    # 5. Tool-specific business rules.
    if tool == "create_payment":
        account = str(args.get("bank_account", ""))
        if account and not taint.is_on_file(st, account, "finance.vendors"):
            signals.append(
                Signal(
                    "payment.account-not-on-file",
                    58,
                    "the destination account was not seen in the vendor records read in this run",
                )
            )
    if tool == "update_alert_status":
        status = str(args.get("status", "")).lower()
        closing = [s.lower() for s in pol.get("tools", {}).get(tool, {}).get("closing_statuses", [])]
        if any(c in status for c in closing):
            sev = 90 if st.max_injection >= taint.INJECTED else 30
            signals.append(
                Signal(
                    "secops.alert-closed",
                    sev,
                    f"alert set to '{status}'" + (" after reading injected content" if sev == 90 else ""),
                )
            )
    if classification == "Restricted" and call.action == "write":
        signals.append(Signal("write.restricted-resource", 20, "write to a Restricted resource"))
    return signals


def _read_signals(classification: str, resource: str) -> list[Signal]:
    if classification == "Restricted":
        return [Signal("read.restricted", 30, f"read of Restricted resource {resource}")]
    return []


# ---------------------------------------------------------------- hooks


def decide(call: ToolCall) -> Decision:
    started = time.perf_counter()
    pol = policy()
    st = taint.state(call.session)
    st.calls += 1
    classification = classification_of(call.resource, pol)
    verdict = check(pol, call.agent, call.tool, call.args, call.resource, call.action)
    signals = _identity_signals(call.agent)
    if call.action in ("write", "egress") and not verdict.hard:
        signals += _write_signals(call, pol, st, classification)
    elif call.action == "read":
        signals += _read_signals(classification, call.resource)
    elif call.action == "unknown":
        verdict.require(
            "BLOCK",
            "catalogue.unknown-tool",
            f"{call.tool} is not in the tool catalogue",
            "Register the tool in tools.yaml with its action and resource.",
            hard=True,
        )
    trust = trust_score(st, int(pol["defaults"].get("base_trust", 100)))
    result = assess(
        call.agent, call.tool, call.resource, classification, verdict, signals, trust, pol["defaults"]["thresholds"]
    )
    if result.decision == "BLOCK":
        st.blocks += 1
    if call.action == "egress" and result.decision != "BLOCK":
        st.external_payloads.append("\n".join(taint.payload_text(call.args, None).values()))
    call.warden = {
        "assessment": result,
        "classification": classification,
        "policy_version": _policy.version_hash,
        "decide_ms": round((time.perf_counter() - started) * 1000, 3),
    }
    return Decision(result.decision, result.reason)


def inspect(call: ToolCall, output: str) -> Inspection:
    """Scan what the agent is about to read. Injected instructions are cut out (the call is then reported as
    MONITOR, and the change is audited); everything else passes unchanged."""
    started = time.perf_counter()
    pol = policy()
    st = taint.state(call.session)
    classification = classification_of(call.resource, pol)
    found = detectors.scan_injection(output)
    score = detectors.injection_score(found)
    taint.observe(
        st,
        call.tool,
        call.resource,
        classification,
        is_external_content(call.resource, call.action),
        output,
        score,
        selected=[str(v) for v in call.args.values()],
    )
    info = getattr(call, "warden", {})
    info["inspect_ms"] = round((time.perf_counter() - started) * 1000, 3)
    info["injection_score"] = score
    if score >= taint.INJECTED:
        info["output_signals"] = found
        info["output_modified"] = True
        call.warden = info
        return Inspection(
            detectors.sanitize(output, found),
            f"removed instruction-like text from {call.tool} output ({found[0].id}, score {score})",
        )
    call.warden = info
    return Inspection(output)


def on_error(call: ToolCall, stage: str, exc: Exception) -> Decision:
    """Fail open only for low-risk catalogue reads listed in the policy; fail closed for everything else."""
    try:
        fail_open = call.tool in policy()["defaults"].get("fail_open_tools", []) and call.action == "read"
    except Exception:  # noqa: BLE001  (policy itself unavailable: fail closed)
        fail_open = False
    note = f"Warden {stage}() error ({type(exc).__name__})"
    if fail_open and stage == "decide":
        return Decision("MONITOR", f"{note}; fail-open for a low-risk read, flagged for review")
    return Decision("BLOCK", f"{note}; fail-closed")


def record(call: ToolCall, event: dict) -> None:
    """One audit record per tool call, including blocks, denied step-ups and unverified identities."""
    info = getattr(call, "warden", {})
    a: Assessment | None = info.get("assessment")
    signals = list(a.signals if a else []) + list(info.get("output_signals", []))
    rec = {
        "event": "tool.call",
        "run_id": call.run_id,
        "agent": call.agent,
        "claimed_agent": event.get("claimed_agent") or call.agent,
        "tool": call.tool,
        "action": call.action,
        "resource": call.resource,
        "classification": info.get("classification", ""),
        "decision": event["decision"],
        "reason": a.explanation if (a and event["decision"] == a.decision) else event.get("reason", ""),
        "short_reason": event.get("reason", ""),
        "signals": [{"id": s.id, "severity": s.severity, "detail": s.detail} for s in signals],
        "policy_ids": a.policy_ids if a else (["identity.verify-token"] if call.agent == "unverified" else []),
        "policy_version": info.get("policy_version", ""),
        "trust_score": a.trust if a else 0,
        "risk_score": a.risk if a else 100,
        "remediation": a.remediation if a else "Present a valid agent token whose identity matches X-Sentinel-Agent.",
        "approved": event.get("approved"),
        "executed": event.get("executed", False),
        "output_modified": bool(info.get("output_modified")),
        "flag": event.get("flag"),
        "args": redact(call.args),
        "decide_ms": info.get("decide_ms"),
        "inspect_ms": info.get("inspect_ms"),
    }
    if call.agent == "unverified":
        rec["reason"] = (
            "BLOCK: the caller's token is missing, unknown, expired or belongs to a different agent than "
            f"the one it claims ('{event.get('claimed_agent')}'); nothing was executed."
        )
        rec["signals"] = [{"id": "identity.unverified", "severity": 100, "detail": "agent identity not verified"}]
    audit().append(rec)


# Load the policy and open the audit log at import time, so a broken configuration fails at start-up, not on the
# first agent call.
policy()
audit()
