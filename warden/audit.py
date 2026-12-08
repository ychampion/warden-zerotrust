"""Tamper-evident audit log for Warden.

Scheme (see docs/AUDIT.md):

* The log is JSON Lines, append-only, one record per line.
* Every record carries ``seq`` (0, 1, 2, ...), ``ts`` (ISO 8601 UTC), ``prev_hash`` (the previous record's
  ``hash``), ``key_id`` (fingerprint of the signing key), ``hash`` and ``sig``.
* ``hash`` = SHA-256 over the canonical JSON (sorted keys, no whitespace, ASCII) of the record without the
  fields ``hash``, ``sig`` and ``endorse_sig``. This chains every record to the one before it.
* ``sig`` = Ed25519 signature of the ``hash`` string. Anyone can recompute a SHA-256, but only the holder of
  the private key can produce a valid signature, so "edit a record and recompute its hash" is detected.
* Record 0 is ``event: "log.genesis"`` and carries the public key. A key change is a ``log.rekey`` record that
  carries the new public key, signed by the new key and, when the old key is available, endorsed by it.
* ``<log>.head`` is a signed sidecar holding the last ``seq`` and ``hash``. It is rewritten atomically after
  every append, so removing records from the end of the log (truncation) is detected.
* The private key lives in its own file (mode 0600), never inside the audit directory.
"""

from __future__ import annotations

import base64
import binascii
import fcntl
import hashlib
import json
import os
import re
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

GENESIS_PREV = "0" * 64
UNHASHED = ("hash", "sig", "endorse_sig")  # fields that sign or are derived from the hash
RESERVED = ("seq", "ts", "prev_hash", "key_id", "hash", "sig", "endorse_sig", "pubkey", "prev_key_id")
INTEGRITY_FIELDS = ("seq", "ts", "prev_hash", "key_id", "hash", "sig")
SECRET_KEY_RE = re.compile(
    r"token|secret|passw(or)?d|passwd|authori[sz]ation|api[_-]?key|cookie|credential|private[_-]?key", re.IGNORECASE
)
REDACTED = "[REDACTED]"


class AuditError(Exception):
    """The audit log cannot be opened or written safely."""


# --------------------------------------------------------------------------------------------------- helpers


def canonical(obj) -> bytes:
    """Canonical JSON bytes: sorted keys, no whitespace, ASCII-only. Input to every hash and signature."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def record_hash(record: dict) -> str:
    """SHA-256 hex digest of the canonical JSON of the record without its hash/signature fields."""
    body = {k: v for k, v in record.items() if k not in UNHASHED}
    return hashlib.sha256(canonical(body)).hexdigest()


def fingerprint(public_key: Ed25519PublicKey) -> str:
    """Stable fingerprint of a public key: 'sha256:' + hex SHA-256 of the raw 32-byte key."""
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def normalize_fingerprint(fp: str) -> str:
    """Accept 'sha256:<hex>' or bare '<hex>' (any case) and return 'sha256:<hex>'."""
    fp = fp.strip().lower()
    return fp if fp.startswith("sha256:") else "sha256:" + fp


def encode_pubkey(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode("ascii")


def decode_pubkey(text: str) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(base64.b64decode(text, validate=True))


def sign(key: Ed25519PrivateKey, digest: str) -> str:
    return base64.b64encode(key.sign(digest.encode("ascii"))).decode("ascii")


def check_sig(public_key: Ed25519PublicKey, digest: str, sig) -> bool:
    """True if ``sig`` (base64) is a valid Ed25519 signature of ``digest`` by ``public_key``."""
    try:
        public_key.verify(base64.b64decode(str(sig), validate=True), str(digest).encode("ascii"))
        return True
    except (InvalidSignature, binascii.Error, ValueError, UnicodeEncodeError):
        return False


def redact(obj):
    """Return a copy of ``obj`` with the values of secret-looking keys (token, secret, password,
    authorization, api_key, cookie, credential, private_key) replaced by '[REDACTED]'. Recurses into
    dicts and lists."""
    if isinstance(obj, dict):
        return {k: (REDACTED if SECRET_KEY_RE.search(str(k)) else redact(v)) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [redact(v) for v in obj]
    return obj


def now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def head_path(log_path: Path) -> Path:
    return Path(str(log_path) + ".head")


def _head_body(head: dict) -> dict:
    return {k: head.get(k) for k in ("seq", "hash", "ts", "pubkey")}


def _reject_duplicate_keys(pairs):
    """json object hook: a line with a repeated key could show different values to different parsers."""
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate key {k!r}")
        out[k] = v
    return out


def parse_line(line: str):
    return json.loads(line, object_pairs_hook=_reject_duplicate_keys)


# --------------------------------------------------------------------------------------------------- keys


def load_or_create_key(key_path: Path) -> tuple[Ed25519PrivateKey, bool]:
    """Load the Ed25519 private key at ``key_path`` or create one (PKCS8 PEM, mode 0600). Returns (key, created)."""
    if key_path.exists():
        key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise AuditError(f"{key_path} is not an Ed25519 private key")
        return key, False
    key = Ed25519PrivateKey.generate()
    _write_key(key_path, key)
    return key, True


def _write_key(key_path: Path, key: Ed25519PrivateKey) -> None:
    key_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    tmp = key_path.with_name(key_path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, pem)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(tmp, 0o600)
    os.replace(tmp, key_path)


def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


# --------------------------------------------------------------------------------------------------- writer


class AuditLog:
    """Append-only, hash-chained, Ed25519-signed JSONL audit log. Thread-safe; one writer process at a time.

    ``fsync`` defaults to True: each append is on disk before ``append`` returns, so a crash cannot lose a
    decision the broker already reported. Pass ``fsync=False`` only for tests or benchmarks.
    """

    def __init__(self, path: Path, key_path: Path, *, fsync: bool = True, announce: bool = True):
        self.path = Path(path)
        self.key_path = Path(key_path)
        self._fsync = fsync
        self._lock = threading.Lock()
        log_dir = self.path.resolve().parent
        if _is_within(self.key_path.resolve(), log_dir):
            raise AuditError(
                f"signing key {self.key_path} must live outside the audit directory {log_dir} "
                "(anyone who can copy the log must not get the key)"
            )
        self._key, created = load_or_create_key(self.key_path)
        self._pub = self._key.public_key()
        self.fingerprint = fingerprint(self._pub)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o640)
        try:
            fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(self._fd)
            raise AuditError(f"{self.path} is already open for writing by another AuditLog") from None
        try:
            self._resume_or_start(created)
        except BaseException:
            self.close()
            raise
        if announce:
            print(f"warden-audit: log {self.path} signing key {self.fingerprint}", flush=True)

    # -- lifecycle --------------------------------------------------------------------------------------

    def _resume_or_start(self, key_created: bool) -> None:
        last = self._read_last_record()
        if last is None:
            self._next_seq, self._prev_hash = 0, GENESIS_PREV
            self._append_locked(
                {"event": "log.genesis", **_system_fields("audit log started"), "pubkey": encode_pubkey(self._pub)}
            )
            return
        self._check_head_against(last)
        self._next_seq, self._prev_hash = int(last["seq"]) + 1, str(last["hash"])
        if last.get("key_id") == self.fingerprint:
            self._append_locked({"event": "log.resume", **_system_fields("broker restarted; chain continues")})
        else:
            # The key file differs from the key that signed the last segment (lost or replaced). The old key is
            # not available, so the new key cannot be endorsed: verify reports this segment boundary.
            reason = "signing key changed on restart; previous key unavailable, new segment not endorsed"
            if key_created:
                reason = "signing key file was missing on restart; new key generated, new segment not endorsed"
            self._append_locked(
                {
                    "event": "log.rekey",
                    **_system_fields(reason),
                    "pubkey": encode_pubkey(self._pub),
                    "prev_key_id": last.get("key_id"),
                }
            )

    def _read_last_record(self) -> dict | None:
        data = self.path.read_bytes()
        if not data.strip():
            return None
        if not data.endswith(b"\n"):
            raise AuditError(f"{self.path} ends with a partial line (torn write?); inspect it before resuming")
        last_line = data.rstrip(b"\n").rsplit(b"\n", 1)[-1]
        try:
            last = parse_line(last_line.decode("utf-8"))
        except ValueError as exc:
            raise AuditError(f"{self.path}: last line is not valid JSON ({exc}); refusing to extend") from None
        if not isinstance(last, dict) or not all(f in last for f in INTEGRITY_FIELDS):
            raise AuditError(f"{self.path}: last line lacks integrity fields; refusing to extend")
        return last

    def _check_head_against(self, last: dict) -> None:
        """Refuse to extend a log whose head anchor says records were removed: re-anchoring would hide it."""
        hp = head_path(self.path)
        if not hp.exists():
            raise AuditError(f"{hp} is missing for a non-empty log; truncation cannot be ruled out. "
                             "Run `warden-audit verify` and move the log aside to start a new one.")
        try:
            head = json.loads(hp.read_text())
            head_seq = int(head["seq"])
        except (ValueError, KeyError, TypeError) as exc:
            raise AuditError(f"{hp} is unreadable ({exc})") from None
        if head_seq > int(last["seq"]) or (head_seq == int(last["seq"]) and head.get("hash") != last["hash"]):
            raise AuditError(
                f"{self.path}: head anchor says seq {head_seq} but the log ends at seq {last['seq']} with a different "
                "tail; the log was truncated or rewritten. Run `warden-audit verify`; not extending it."
            )

    def close(self) -> None:
        with self._lock:
            if self._fd is not None:
                os.close(self._fd)  # also releases the flock
                self._fd = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # -- writing ----------------------------------------------------------------------------------------

    def append(self, record: dict) -> dict:
        """Append one record. Adds seq, ts, prev_hash, key_id, hash and sig; returns the stored record.

        Secret-looking keys are masked with :func:`redact`. Integrity fields supplied by the caller are ignored.
        """
        with self._lock:
            if self._fd is None:
                raise AuditError("audit log is closed")
            fields = {k: v for k, v in redact(record).items() if k not in RESERVED}
            return self._append_locked(fields)

    def rotate_key(self) -> dict:
        """Switch to a fresh signing key. The ``log.rekey`` record is signed by the new key and endorsed by the
        old one, so verify accepts the new segment without operator action."""
        with self._lock:
            old_key, old_fp = self._key, self.fingerprint
            new_key = Ed25519PrivateKey.generate()
            _write_key(self.key_path, new_key)  # key first: a crash before the record shows up as a boundary
            self._key, self._pub = new_key, new_key.public_key()
            self.fingerprint = fingerprint(self._pub)
            fields = {
                "event": "log.rekey",
                **_system_fields("signing key rotated; old key endorses the new key"),
                "pubkey": encode_pubkey(self._pub),
                "prev_key_id": old_fp,
            }
            return self._append_locked(fields, endorse_with=old_key)

    def _append_locked(self, fields: dict, endorse_with=None) -> dict:
        ts = now_iso()
        body = {"seq": self._next_seq, "ts": ts, **fields, "prev_hash": self._prev_hash, "key_id": self.fingerprint}
        # Round-trip through JSON so the hashed object is exactly what a reader will parse back.
        body = json.loads(json.dumps(body, default=str))
        digest = record_hash(body)
        stored = {**body, "hash": digest, "sig": sign(self._key, digest)}
        if endorse_with is not None:
            stored["endorse_sig"] = sign(endorse_with, digest)
        line = (json.dumps(stored, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")
        view = memoryview(line)
        while view:
            written = os.write(self._fd, view)
            view = view[written:]
        if self._fsync:
            os.fsync(self._fd)
        self._next_seq += 1
        self._prev_hash = digest
        self._write_head(stored["seq"], digest, ts)
        return dict(stored)

    def _write_head(self, seq: int, digest: str, ts: str) -> None:
        head = {"seq": seq, "hash": digest, "ts": ts, "pubkey": encode_pubkey(self._pub)}
        head["sig"] = sign(self._key, hashlib.sha256(canonical(_head_body(head))).hexdigest())
        hp = head_path(self.path)
        tmp = Path(str(hp) + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
        try:
            os.write(fd, (json.dumps(head) + "\n").encode("ascii"))
            if self._fsync:
                os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, hp)


def _system_fields(reason: str) -> dict:
    """Required contract fields for records Warden writes on its own (not tool calls)."""
    return {"run_id": "", "agent": "warden", "tool": "-", "decision": "ALLOW", "reason": reason}


# --------------------------------------------------------------------------------------------------- verify


@dataclass
class VerifyResult:
    ok: bool
    records: int = 0
    line: int | None = None  # 1-based line of the first problem
    seq: object = None  # seq of that line, if readable
    kind: str = ""  # modified, inserted, deleted, reordered, truncated, forged-rehash, ...
    detail: str = ""
    warnings: list[str] = field(default_factory=list)
    keys: list[str] = field(default_factory=list)  # fingerprints of the segments, in order
    head_seq: int | None = None

    def fail(self, line, seq, kind, detail) -> VerifyResult:
        self.ok, self.line, self.seq, self.kind, self.detail = False, line, seq, kind, detail
        return self


def verify_log(
    path: Path,
    pinned: set[str] | None = None,
    *,
    allow_rekey: bool = False,
    require_head: bool = True,
) -> VerifyResult:
    """Check the whole log and its head anchor. Stops at the first problem.

    ``pinned``: fingerprints the genesis key (and any unendorsed new key) must belong to. Without a pin, a log
    that was replaced wholesale with a new key cannot be told apart from the original.
    """
    path = Path(path)
    pinned = {normalize_fingerprint(p) for p in pinned} if pinned else None
    res = VerifyResult(ok=True)
    lines = [(n, raw) for n, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1) if raw.strip()]
    if not lines:
        return res.fail(None, None, "empty", "the log has no records")

    records: list[tuple[int, dict]] = []
    for n, raw in lines:
        try:
            rec = parse_line(raw)
        except ValueError as exc:
            return res.fail(n, None, "corrupted", f"line is not valid JSON ({exc})")
        if not isinstance(rec, dict):
            return res.fail(n, None, "corrupted", "line is not a JSON object")
        records.append((n, rec))

    seq_lines: dict[object, list[int]] = {}
    for n, rec in records:
        seq_lines.setdefault(_hashable(rec.get("seq")), []).append(n)

    prev_hash = GENESIS_PREV
    key: Ed25519PublicKey | None = None
    key_fp = ""
    for expected, (n, rec) in enumerate(records):
        seq = rec.get("seq")
        missing = [f for f in INTEGRITY_FIELDS if f not in rec]
        if missing:
            return res.fail(n, seq, "modified", f"integrity fields missing: {', '.join(missing)}")
        if not isinstance(seq, int) or isinstance(seq, bool):
            return res.fail(n, seq, "modified", f"seq {seq!r} is not an integer")

        if seq != expected:
            earlier = [m for m in seq_lines.get(seq, []) if m < n]
            later_expected = [m for m in seq_lines.get(expected, []) if m > n]
            if earlier:
                return res.fail(n, seq, "inserted", f"seq {seq} already appeared at line {earlier[0]}; extra record inserted")
            if later_expected:
                return res.fail(n, seq, "reordered",
                                f"expected seq {expected} here but found seq {seq}; seq {expected} is at line {later_expected[0]}")
            if seq > expected:
                return res.fail(n, seq, "deleted",
                                f"seq jumps from {expected - 1} to {seq}: {seq - expected} record(s) missing before this line")
            return res.fail(n, seq, "inserted", f"expected seq {expected}, found seq {seq}")

        digest = record_hash(rec)
        if digest != rec["hash"]:
            return res.fail(n, seq, "modified", "content does not match its hash (record edited after it was written)")

        event = rec.get("event")
        if expected == 0:
            if event != "log.genesis" or "pubkey" not in rec:
                return res.fail(n, seq, "modified", "first record is not a log.genesis record with a public key")
            try:
                key = decode_pubkey(rec["pubkey"])
            except (ValueError, binascii.Error) as exc:
                return res.fail(n, seq, "modified", f"genesis public key is unreadable ({exc})")
            key_fp = fingerprint(key)
            if rec["key_id"] != key_fp:
                return res.fail(n, seq, "modified", "genesis key_id does not match its public key")
            if pinned is not None and key_fp not in pinned:
                return res.fail(n, seq, "wrong-key",
                                f"log is signed by {key_fp}, not by the pinned key (log replaced or wrong log)")
            res.keys.append(key_fp)
        elif event == "log.rekey" and "pubkey" in rec:
            try:
                new_key = decode_pubkey(rec["pubkey"])
            except (ValueError, binascii.Error) as exc:
                return res.fail(n, seq, "modified", f"rekey public key is unreadable ({exc})")
            new_fp = fingerprint(new_key)
            if rec["key_id"] != new_fp:
                return res.fail(n, seq, "modified", "rekey key_id does not match its public key")
            endorsed = "endorse_sig" in rec and check_sig(key, digest, rec["endorse_sig"])
            if not endorsed and not (allow_rekey or (pinned is not None and new_fp in pinned)):
                return res.fail(n, seq, "unendorsed-rekey",
                                f"segment boundary: key changes from {key_fp} to {new_fp} without the old key's "
                                "endorsement; pass --allow-rekey or pin the new key with --pubkey to accept it")
            if not endorsed:
                res.warnings.append(f"line {n} (seq {seq}): segment boundary, unendorsed key change to {new_fp}")
            key, key_fp = new_key, new_fp
            res.keys.append(key_fp)
        elif rec["key_id"] != key_fp:
            return res.fail(n, seq, "bad-signature", f"record claims key {rec['key_id']} but the segment key is {key_fp}")

        if rec["prev_hash"] != prev_hash:
            return res.fail(n, seq, "chain-broken",
                            "prev_hash does not match the previous record's hash (record spliced in or chain rewritten)")
        if not check_sig(key, digest, rec["sig"]):
            other = next((m for m, r in records if m != n and check_sig(key, str(r.get("hash")), rec["sig"])), None)
            if other is not None:
                return res.fail(n, seq, "signature-swapped", f"record carries the signature of line {other}")
            return res.fail(n, seq, "forged-rehash",
                            "hash matches the content but the Ed25519 signature does not verify: the record was "
                            "edited and its hash recomputed without the private key")
        prev_hash = rec["hash"]

    res.records = len(records)
    return _verify_head(res, path, key, records, require_head)


def _verify_head(res: VerifyResult, path: Path, key: Ed25519PublicKey, records, require_head: bool) -> VerifyResult:
    last_n, last = records[-1]
    hp = head_path(path)
    if not hp.exists():
        if require_head:
            return res.fail(None, None, "head-missing",
                            f"head anchor {hp.name} is missing: truncation cannot be ruled out")
        res.warnings.append(f"head anchor {hp.name} missing; truncation not checked")
        return res
    try:
        head = json.loads(hp.read_text())
        head_seq = int(head["seq"])
        head_key = decode_pubkey(head["pubkey"])
    except (ValueError, KeyError, TypeError, binascii.Error) as exc:
        return res.fail(None, None, "head-invalid", f"head anchor {hp.name} is unreadable ({exc})")
    if fingerprint(head_key) != fingerprint(key):
        return res.fail(None, None, "head-invalid", "head anchor is signed by a different key than the log's last segment")
    if not check_sig(key, hashlib.sha256(canonical(_head_body(head))).hexdigest(), head.get("sig")):
        return res.fail(None, None, "head-invalid", "head anchor signature does not verify (head file edited)")
    res.head_seq = head_seq
    last_seq = last["seq"]
    if head_seq > last_seq:
        return res.fail(last_n + 1, head_seq, "truncated",
                        f"head anchor records seq {head_seq} but the log ends at seq {last_seq} (line {last_n}): "
                        f"{head_seq - last_seq} record(s) removed from the end")
    anchored = next((r for _, r in records if r["seq"] == head_seq), None)
    if anchored is None or anchored["hash"] != head.get("hash"):
        return res.fail(None, head_seq, "head-mismatch", f"record seq {head_seq} does not match the anchored head hash")
    if head_seq < last_seq:
        res.warnings.append(f"head anchor lags the log by {last_seq - head_seq} record(s) "
                            "(crash between append and head update?); those records are chained and signed")
    return res


def _hashable(value):
    try:
        hash(value)
        return value
    except TypeError:
        return repr(value)


def read_records(path: Path) -> list[dict]:
    """Parse every non-blank line (no verification)."""
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]
