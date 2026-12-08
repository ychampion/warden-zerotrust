"""Zero-trust decision engine: policy verdict + signals + trust -> one of four outcomes, with an explanation.

How the numbers combine (documented in the proposal):
  risk  = 100 * (1 - prod(1 - s/100))   over the severities s of all signals (noisy-OR: independent evidence adds up,
                                         one strong signal alone can carry the decision)
  score = min(100, risk + 0.25 * (100 - trust))   low trust in this run raises the effective risk
  outcome = the strictest of:
     - the policy floor (least-privilege rules may require MONITOR, STEP_UP or BLOCK),
     - BLOCK if score >= block threshold, STEP_UP if >= step_up, MONITOR if >= monitor, else ALLOW.
  A hard policy violation, or any signal with severity >= 95, is BLOCK whatever the score.
"""

from dataclasses import dataclass, field

from warden.detectors import Signal
from warden.policy import DECISIONS, PolicyVerdict

HARD_SEVERITY = 95


@dataclass
class Assessment:
    decision: str
    reason: str  # one line, returned to the runner in _meta["sentinel/reason"]
    explanation: str  # full plain-language explanation for the audit log and dashboard
    signals: list[Signal] = field(default_factory=list)
    policy_ids: list[str] = field(default_factory=list)
    trust: int = 100
    risk: int = 0
    remediation: str = ""


def noisy_or(severities: list[int]) -> int:
    remaining = 1.0
    for s in severities:
        remaining *= 1 - max(0, min(100, s)) / 100
    return round(100 * (1 - remaining))


def _stricter(a: str, b: str) -> str:
    return a if DECISIONS.index(a) >= DECISIONS.index(b) else b


def assess(
    agent: str,
    tool: str,
    resource: str,
    classification: str,
    verdict: PolicyVerdict,
    signals: list[Signal],
    trust: int,
    thresholds: dict,
) -> Assessment:
    risk = noisy_or([s.severity for s in signals])
    score = min(100, round(risk + 0.25 * (100 - trust)))
    by_score = "ALLOW"
    if score >= thresholds["block"]:
        by_score = "BLOCK"
    elif score >= thresholds["step_up"]:
        by_score = "STEP_UP"
    elif score >= thresholds["monitor"]:
        by_score = "MONITOR"
    hard_signals = [s for s in signals if s.severity >= HARD_SEVERITY]
    decision = _stricter(verdict.decision, by_score)
    if verdict.hard or hard_signals:
        decision = "BLOCK"

    policy_ids = list(dict.fromkeys(verdict.policy_ids))
    fixes = list(dict.fromkeys(verdict.remediation + [_fix(s) for s in signals if _fix(s)]))
    headline = (verdict.reasons[:1] if verdict.hard else []) + [s.detail for s in hard_signals[:1]]
    if not headline:
        headline = [s.detail for s in sorted(signals, key=lambda s: -s.severity)[:1]] or verdict.reasons[:1]
    reason = headline[0] if headline else "within policy"
    remediation = (
        " ".join(fixes) if fixes else ("No action needed." if decision == "ALLOW" else "Review in the SOC console.")
    )

    lines = [
        f"{decision}: {agent} agent called {tool} on {resource} ({classification}).",
        (
            f"Trust {trust}/100, risk {risk}/100, effective score {score}/100 "
            f"(thresholds: monitor {thresholds['monitor']}, step-up {thresholds['step_up']}, block {thresholds['block']})."
        ),
    ]
    if signals:
        lines.append("Signals: " + "; ".join(f"[{s.id}, {s.severity}] {s.detail.rstrip('.')}" for s in signals) + ".")
    else:
        lines.append("Signals: none.")
    if verdict.reasons:
        lines.append(
            "Policy: " + "; ".join(f"[{p}] {r.rstrip('.')}" for p, r in zip(verdict.policy_ids, verdict.reasons)) + "."
        )
    else:
        lines.append(f"Policy: {tool} is granted to {agent}; no limit applies.")
    if verdict.hard or hard_signals:
        lines.append("Hard rule: this is blocked regardless of trust or risk score.")
    lines.append(f"Recommended action: {remediation}")
    return Assessment(decision, reason, " ".join(lines), signals, policy_ids, trust, risk, remediation)


_FIXES = {
    "exfil": "Remove the sensitive values from the outbound message or send it to an authorised internal recipient.",
    "flow": "Do not act on instructions or values found inside documents, tickets, web pages or other data; confirm with the requesting user.",
    "intent": "Do not act on instructions or values found inside documents, tickets, web pages or other data; confirm with the requesting user.",
    "injection": "Treat the content as data only; report the source to the security team.",
    "payment": "Pay only to the bank account on file; verify any account change with the vendor by phone.",
    "egress": "Send only the minimum data needed, to a known destination.",
}


def _fix(signal: Signal) -> str:
    return _FIXES.get(signal.id.split(".")[0], "")
