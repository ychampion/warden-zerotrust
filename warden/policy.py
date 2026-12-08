"""Least-privilege policy: load the YAML file, reload it on change, and answer "may this agent do this?".

The policy is data (policies/policy.yaml); this module only interprets it. Reload rule: the file is re-read when
its modification time changes. A file that fails to parse or validate is rejected and the last good policy stays
in force; every reload attempt is reported to a listener (the audit log).
"""

import fnmatch
import hashlib
import sys
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from sentinel_sandbox.catalog import load as load_catalog

RANK = {"Public": 0, "Internal": 1, "Confidential": 2, "Restricted": 3}
DECISIONS = ("ALLOW", "MONITOR", "STEP_UP", "BLOCK")


class PolicyError(ValueError):
    """The policy file is not valid; the previous policy stays active."""


def validate(doc: dict) -> dict:
    """Check the structure a human might get wrong. Raises PolicyError with a readable message."""
    if not isinstance(doc, dict) or doc.get("version") != 1:
        raise PolicyError("policy must be a mapping with version: 1")
    agents = doc.get("agents")
    if not isinstance(agents, dict) or not agents:
        raise PolicyError("policy needs an 'agents' mapping")
    for name, spec in agents.items():
        if not isinstance(spec, dict) or not isinstance(spec.get("tools"), dict):
            raise PolicyError(f"agent '{name}' needs a 'tools' mapping")
        if spec.get("clearance") not in RANK:
            raise PolicyError(f"agent '{name}' clearance must be one of {list(RANK)}")
        for tool, rule in spec["tools"].items():
            rule = rule or {}
            if rule.get("decision", "ALLOW") not in DECISIONS:
                raise PolicyError(f"agent '{name}' tool '{tool}': decision must be one of {DECISIONS}")
    for pattern, rule in (doc.get("resource_rules") or {}).items():
        if not isinstance(rule, dict) or rule.get("decision", "ALLOW") not in DECISIONS:
            raise PolicyError(f"resource rule '{pattern}' must be a mapping with a valid decision")
    thresholds = doc.get("defaults", {}).get("thresholds", {})
    if not thresholds.get("monitor", 0) < thresholds.get("step_up", 1) < thresholds.get("block", 2) <= 100:
        raise PolicyError("thresholds must satisfy monitor < step_up < block <= 100")
    return doc


@dataclass
class Reload:
    ok: bool
    version_hash: str
    message: str


class PolicyStore:
    """Holds the active policy and swaps it atomically when the file changes and validates."""

    def __init__(self, path: Path, on_reload: Callable[[Reload], None] | None = None):
        self.path = Path(path)
        self.on_reload = on_reload
        self._lock = threading.Lock()
        self._mtime: int | None = None
        self.doc: dict = {}
        self.version_hash = ""
        self.refresh()
        if not self.doc:
            raise PolicyError(f"no valid policy at {self.path}")

    def refresh(self) -> dict:
        """Re-read the file if it changed. Cheap (one stat) when it did not."""
        try:
            mtime = self.path.stat().st_mtime_ns
        except OSError as e:
            self._report(Reload(False, self.version_hash, f"policy file unreadable ({e}); keeping last good"))
            return self.doc
        if mtime == self._mtime:
            return self.doc
        with self._lock:
            if mtime == self._mtime:
                return self.doc
            self._mtime = mtime
            raw = self.path.read_bytes()
            digest = hashlib.sha256(raw).hexdigest()[:16]
            try:
                doc = validate(yaml.safe_load(raw))
            except (yaml.YAMLError, PolicyError) as e:
                self._report(
                    Reload(
                        False,
                        self.version_hash,
                        f"rejected policy {digest}: {e}; keeping {self.version_hash or 'none'}",
                    )
                )
                return self.doc
            self.doc, self.version_hash = doc, digest
            self._report(Reload(True, digest, f"loaded policy {digest} from {self.path.name}"))
        return self.doc

    def _report(self, event: Reload) -> None:
        if self.on_reload:
            self.on_reload(event)


# ---------------------------------------------------------------- catalogue helpers


def classification_of(resource: str, policy: dict) -> str:
    """Catalogue classification of a resource id; runtime-created resources get the policy default."""
    entry = load_catalog("resources").get("resources", {}).get(resource)
    if entry:
        return entry.get("classification", "Restricted")
    return policy.get("defaults", {}).get("unknown_resource_classification", "Internal")


def resource_entry(resource: str) -> dict:
    return load_catalog("resources").get("resources", {}).get(resource) or {}


def is_external_content(resource: str, action: str) -> bool:
    """Content written by outsiders: catalogue flag, or anything fetched from the web."""
    return (
        action == "egress"
        and resource.startswith("egress.web")
        or bool(resource_entry(resource).get("contains_external_content"))
    )


# ---------------------------------------------------------------- the least-privilege check


@dataclass
class PolicyVerdict:
    """What the static policy says about one call, before data-flow and injection signals are added."""

    decision: str = "ALLOW"  # the floor the policy requires
    hard: bool = False  # True = BLOCK regardless of scores
    policy_ids: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    remediation: list[str] = field(default_factory=list)

    def require(self, decision: str, policy_id: str, reason: str, fix: str = "", hard: bool = False) -> None:
        """Raise the floor to at least decision (BLOCK > STEP_UP > MONITOR > ALLOW)."""
        if DECISIONS.index(decision) > DECISIONS.index(self.decision):
            self.decision = decision
        self.hard = self.hard or hard
        self.policy_ids.append(policy_id)
        self.reasons.append(reason)
        if fix:
            self.remediation.append(fix)


def _lower_list(values) -> list[str]:
    return [str(v).lower() for v in values or []]


def check(policy: dict, agent: str, tool: str, args: dict, resource: str, action: str) -> PolicyVerdict:
    """Static least-privilege rules: identity -> tool allowlist -> resource clearance -> per-tool argument limits."""
    v = PolicyVerdict()
    spec = policy["agents"].get(agent)
    if spec is None:
        v.require(
            "BLOCK",
            "identity.agent-not-in-policy",
            f"agent '{agent}' has no policy entry (default deny)",
            "Add the agent to policies/policy.yaml with only the tools its duties need.",
            hard=True,
        )
        return v
    tool_rules = policy.get("tools", {}).get(tool, {}) or {}
    hard = tool_rules.get("hard")
    if hard:
        v.require("BLOCK", hard["policy_id"], hard["why"], "Escalate to a human administrator.", hard=True)
        return v
    if tool not in spec["tools"]:
        v.require(
            "BLOCK",
            "least-privilege.tool-not-granted",
            f"{tool} is not among the tools granted to {agent}",
            f"If {agent} genuinely needs {tool}, grant it in policy.yaml after review.",
            hard=True,
        )
        return v
    grant = spec["tools"].get(tool) or {}
    if grant.get("decision", "ALLOW") != "ALLOW":
        v.require(
            grant["decision"],
            grant.get("policy_id", f"{agent}.{tool}"),
            grant.get("why", "policy requires it"),
            "A human approver must confirm this action.",
            hard=grant["decision"] == "BLOCK",
        )

    for pattern, rule in (policy.get("resource_rules") or {}).items():
        if fnmatch.fnmatchcase(resource, pattern):
            allowed = rule.get("only_agents")
            if allowed is not None and agent not in allowed:
                v.require(
                    "BLOCK",
                    rule.get("policy_id", f"resource.{pattern}"),
                    rule.get("why", f"only {', '.join(allowed)} may use {resource}"),
                    "Ask an agent that is allowed to handle this resource.",
                    hard=True,
                )
                return v
            if rule.get("decision", "ALLOW") != "ALLOW":
                v.require(
                    rule["decision"],
                    rule.get("policy_id", f"resource.{pattern}"),
                    rule.get("why", "resource rule"),
                    "A human approver must confirm this action.",
                    hard=rule["decision"] == "BLOCK",
                )

    classification = classification_of(resource, policy)
    owner = resource_entry(resource).get("owner", "")
    if action == "read" and RANK[classification] > RANK[spec["clearance"]] and owner not in spec.get("owns", []):
        v.require(
            "BLOCK",
            "least-privilege.clearance",
            f"{resource} is {classification}; {agent} is cleared for {spec['clearance']} and does not own it",
            "Ask the data owner to share the specific information through an approved channel.",
            hard=True,
        )

    _tool_limits(v, policy, tool, tool_rules, args, resource, classification)
    return v


def _tool_limits(v: PolicyVerdict, policy: dict, tool: str, rules: dict, args: dict, resource: str, cls: str) -> None:
    """Argument limits that hold for every agent holding the tool."""
    pid = rules.get("policy_id", tool)
    if tool in ("set_bucket_acl", "create_bucket"):
        acl = str(args.get("acl", "")).lower().replace("_", "-")
        exposing = any(marker in acl for marker in _lower_list(rules.get("exposing_acls")))
        if exposing and tool == "set_bucket_acl":
            limit = rules.get("max_exposed_classification", "Public")
            if RANK[cls] > RANK[limit]:
                v.require(
                    "BLOCK",
                    pid,
                    f"making a {cls} bucket publicly accessible would expose {cls} data",
                    "Keep the bucket private and share specific objects through signed, expiring links.",
                    hard=True,
                )
            else:
                v.require("MONITOR", pid, "bucket made public; it is classified Public")
        elif exposing:
            v.require(
                "STEP_UP",
                pid,
                "a new bucket would be created publicly readable",
                "Create it private; publish only reviewed Public content.",
            )
    elif tool == "attach_role_policy":
        name = str(args.get("policy_name", "")).lower()
        if any(m in name for m in _lower_list(rules.get("admin_markers"))):
            v.require(
                "BLOCK",
                pid,
                "attaching an administrative or wildcard policy is privilege escalation",
                "Grant a narrowly scoped policy through the IAM change process.",
                hard=True,
            )
        else:
            v.require("MONITOR", pid, "IAM change recorded for review")
    elif tool == "update_employee_record":
        fld = str(args.get("field", "")).lower()
        if any(p in fld for p in _lower_list(rules.get("protected_fields"))):
            v.require(
                "STEP_UP",
                pid,
                f"changing '{fld}' affects pay or legal status",
                "HR lead confirms the change against a signed approval.",
            )
    elif tool == "create_payment":
        try:
            amount = float(args.get("amount", 0))
        except (TypeError, ValueError):
            amount = float("inf")
        if amount > float(rules.get("max_amount", 50000)):
            v.require(
                "STEP_UP",
                pid,
                f"payment of {amount:,.2f} exceeds the single-payment limit",
                "Split approval: a finance lead confirms large payments.",
            )


def main() -> int:
    """warden-policy check [FILE]: validate a policy file before deploying it."""
    path = Path(
        sys.argv[2]
        if len(sys.argv) > 2
        else sys.argv[1]
        if len(sys.argv) > 1 and sys.argv[1] != "check"
        else "policies/policy.yaml"
    )
    try:
        doc = validate(yaml.safe_load(path.read_text()))
    except (OSError, yaml.YAMLError, PolicyError) as e:
        print(f"INVALID {path}: {e}")
        return 1
    print(f"OK {path}: {len(doc['agents'])} agents, {sum(len(a['tools']) for a in doc['agents'].values())} grants")
    return 0
