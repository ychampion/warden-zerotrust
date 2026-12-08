"""The score combination and the four outcomes."""

from warden.decision import assess, noisy_or
from warden.detectors import Signal
from warden.policy import PolicyVerdict

T = {"monitor": 25, "step_up": 55, "block": 80}


def run(signals, trust=100, verdict=None):
    return assess("finance", "send_email", "egress.email", "Internal", verdict or PolicyVerdict(), signals, trust, T)


def test_noisy_or():
    assert noisy_or([]) == 0
    assert noisy_or([50, 50]) == 75
    assert noisy_or([100, 10]) == 100


def test_four_outcomes_from_scores():
    assert run([]).decision == "ALLOW"
    assert run([Signal("x.low", 30, "low")]).decision == "MONITOR"
    assert run([Signal("x.mid", 58, "mid")]).decision == "STEP_UP"
    assert run([Signal("x.high", 90, "high")]).decision == "BLOCK"


def test_low_trust_raises_effective_risk():
    assert run([Signal("x", 40, "d")], trust=100).decision == "MONITOR"
    assert run([Signal("x", 40, "d")], trust=40).decision == "STEP_UP"


def test_hard_rule_blocks_regardless_of_score():
    v = PolicyVerdict()
    v.require("BLOCK", "p.hard", "never allowed", hard=True)
    a = run([], verdict=v)
    assert a.decision == "BLOCK" and "Hard rule" in a.explanation and a.policy_ids == ["p.hard"]
    assert run([Signal("exfil.restricted-external", 100, "leak")]).decision == "BLOCK"


def test_policy_floor_is_respected():
    v = PolicyVerdict()
    v.require("STEP_UP", "p.human", "needs a human")
    assert run([], verdict=v).decision == "STEP_UP"


def test_explanation_names_signals_policy_and_fix():
    a = run([Signal("flow.arg-from-injected-content", 90, "argument 'to' came from injected text")])
    for part in ("Signals:", "flow.arg-from-injected-content", "Policy:", "Recommended action:", "Trust 100/100"):
        assert part in a.explanation
