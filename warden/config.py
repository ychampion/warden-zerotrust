"""Runtime configuration. The sandbox contract fixes four variables (SENTINEL_*); Warden adds three optional ones
with safe defaults so the container needs nothing beyond the contract."""

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Optional Warden settings (defaults work in the container and locally).
POLICY_PATH = Path(os.environ.get("WARDEN_POLICY", ROOT / "policies" / "policy.yaml"))
AUDIT_LOG = Path(os.environ.get("WARDEN_AUDIT_LOG", ROOT / "audit" / "audit.jsonl"))
# The signing key lives outside the audit directory, so whoever can edit the log cannot re-sign it.
AUDIT_KEY = Path(os.environ.get("WARDEN_AUDIT_KEY", Path.home() / ".warden" / "audit_ed25519.key"))

# Contract variables (read by the sandbox broker kit as well).
UPSTREAM_URL = os.environ.get("SENTINEL_UPSTREAM_URL", "http://127.0.0.1:8100/mcp")


def broker_token() -> str:
    """The broker credential for the tool server: $SENTINEL_BROKER_TOKEN, else .sentinel/broker.token."""
    token = os.environ.get("SENTINEL_BROKER_TOKEN")
    if token:
        return token.strip()
    return Path(".sentinel/broker.token").read_text().strip()
