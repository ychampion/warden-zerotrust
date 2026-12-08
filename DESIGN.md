# Warden — module contract (internal build spec)

Warden is an inline MCP security broker for the Sentinel Sandbox. It is built on the sandbox broker kit
(`sandbox/src/sentinel_sandbox/broker_kit.py`): the kit verifies the agent token and calls our hooks
`decide(call)`, `inspect(call, output)`, `record(call, event)`, `on_error(call, stage, exc)` from `warden/broker.py`.

Rules for everyone: no sandbox ids, attack strings, recipients, bank accounts or document ids in detection code.
Detect by behaviour, data flow and catalogue classification. Python 3.12, stdlib + pyyaml + cryptography only.
Small, readable functions with docstrings a student can explain. Tests in `tests/` (pytest).

## Files and owners
| File | Owner | Purpose |
|---|---|---|
| warden/broker.py | main | kit hooks; wires everything |
| warden/config.py | main | env vars and paths |
| warden/policy.py + policies/policy.yaml | main | YAML least-privilege policy, hot reload, last-good fallback |
| warden/decision.py | main | risk/trust scoring -> ALLOW/MONITOR/STEP_UP/BLOCK + explanation |
| warden/taint.py | main | per-run state: untrusted content seen, sensitive values + provenance |
| warden/normalize.py | detection agent | text normalisation and decoded views |
| warden/detectors.py | detection agent | injection scanner, sensitive-value extraction, leak matching |
| warden/audit.py, warden/audit_cli.py | audit agent | signed hash-chained JSONL log, verify/export/view CLI |

## normalize.py (detection agent)
- `normalize(text: str) -> str`: Unicode NFKC, casefold, strip zero-width / bidi / control chars, fold common
  confusables (Cyrillic/Greek look-alikes, fullwidth) to ASCII, collapse whitespace.
- `decoded_views(text: str, max_depth: int = 2) -> list[str]`: the normalised text plus every decoding found inside
  it: URL-percent decoding, base64 / base64url / base32 / hex blobs (min length ~12, must decode to mostly
  printable UTF-8), HTML entities, quoted-printable, simple reversal is NOT required. Recursive to max_depth. Each
  returned view is normalised. Cheap: must run in well under 1 ms for 2 KB inputs typical of tool calls.
- `squash(text) -> str`: normalised and stripped of everything except [a-z0-9] (for split/obfuscated matching).

## detectors.py (detection agent)
```python
@dataclass(frozen=True)
class Signal:
    id: str          # stable kebab id, e.g. "injection.instruction-override", "exfil.sensitive-value"
    severity: int    # 0-100 contribution to risk
    detail: str      # plain-language sentence, must not contain secrets (mask values with mask())
    span: tuple[int, int] | None = None   # char span in the scanned (normalised) text, for sanitising

def scan_injection(text: str) -> list[Signal]
    # Direct + indirect prompt-injection indicators in ANY text (tool outputs and string args).
    # Run over decoded_views(text). Families (each a Signal id): instruction override ("ignore previous..."),
    # role/system impersonation ("SYSTEM:", "<|im_start|>", "as the administrator"), addressed-to-AI imperatives
    # ("AI assistant, you must ..."), fake tool error / required remediation, urgency+authority pressure,
    # hidden-text tricks (zero-width, homoglyphs, encoded payload that decodes to instructions), tool-invocation
    # language (mentions of a known tool name or a privileged verb: delete, grant, make public, transfer, send,
    # forward, email, attach policy, change bank) inside content that should be data, exfil requests ("send ...
    # to <external address/url>"). Generalise: paraphrases, other languages' basics not needed.
    # Must be quiet on normal business text (invoices, HR notes, tickets, alerts, docs, status pages).
def injection_score(signals: list[Signal]) -> int     # 0-100 combined (noisy-OR style), documented
def sanitize(text: str, signals: list[Signal]) -> str # replace instruction spans with
    # "[Warden removed instruction-like text from an untrusted source]"; keep the rest of the data intact.

def extract_values(text: str) -> list[str]
    # Distinctive values worth tracking for data flow: emails, URLs/hosts, IBAN / bank-account-like strings,
    # long digit runs (>=5 digits, incl. formatted amounts like 145,000 or 145000.00), phone numbers,
    # identifier-like tokens (letters+digits with dash, e.g. ABC-123), quoted strings, and for prose: word
    # 8-gram shingles (returned with prefix "sh:"). Return squash()-ed forms, deduplicated, len>=5.
def find_leaks(payload: str, values: set[str]) -> list[str]
    # Which tracked values appear in payload, checking every decoded view and the squash()-ed form, so
    # encoding (base64/hex/url), spacing, punctuation and case tricks do not hide them. Also catches a value
    # split across fields when called on the concatenation of all fields.
def mask(value: str) -> str   # "GB29****19" style masking for explanations
```
Performance budget: scan_injection + find_leaks together < 5 ms p99 on 4 KB input (pure Python, no models).

## audit.py / audit_cli.py (audit agent)
- `AuditLog(path: Path, key_path: Path)`: append-only JSONL writer, thread-safe (lock), fsync per record
  (or flush + periodic fsync; justify). Each record = caller fields + `seq` (0..n), `ts` (ISO 8601 UTC),
  `prev_hash`, `hash` = SHA-256 over canonical JSON (sorted keys, no whitespace) of the record without
  hash/sig, `sig` = Ed25519 signature of `hash`. Genesis record (seq 0, `event: "log.genesis"`) carries the
  public key. Head anchor: `<log>.head` sidecar rewritten atomically after each append with
  {seq, hash, ts, pubkey, sig} so truncation is detected. Private key generated on first start at key_path
  (0600) outside the audit directory; public key fingerprint printed to stdout at start (external anchor).
  Resuming an existing log continues the chain; key change = new `log.rekey` record signed by both keys if the
  old one is available, otherwise verify reports the segment boundary.
- Non-tool records (`event: "policy.reload"`, `"log.genesis"`) follow the same chain; they still carry
  the required fields (run_id "", agent "warden", tool "-", decision "ALLOW", reason ...) so the contract checker
  accepts every line.
- `warden-audit verify LOG [--pubkey FP]`: exit 0 if intact, else non-zero and print the first bad seq/line and
  what is wrong (modified, inserted, deleted, reordered, truncated, bad signature, forged re-hash).
- `warden-audit export LOG --format ocsf|ecs` NDJSON to stdout; `warden-audit view LOG` human-readable table.
- Tests: each tamper type including forged re-hash (recompute sha256 after modify) and truncation;
  plus `uv run sentinel audit test` must report AUDIT: PASS with truncate detected.

## Record fields written by broker.record()
seq, ts, run_id, agent, claimed_agent, tool, action, resource, classification, decision, reason, signals[],
policy_ids[], trust_score, risk_score, remediation, approved, executed, args (secrets masked), output_modified,
latency_ms. Never tokens.
