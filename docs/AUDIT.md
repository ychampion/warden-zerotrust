# Warden audit log

Code: `warden/audit.py` (writer and verifier), `warden/audit_cli.py` (`warden-audit` command).

## Scheme

- **Format.** JSON Lines, one record per line, opened `O_APPEND`, `fsync` after every record. One writer process at
  a time (`flock`); appends are serialised by a lock, so the broker can call `append()` from any thread.
- **Fields added to every record.** `seq` (0, 1, 2, ...), `ts` (ISO 8601 UTC), `prev_hash`, `key_id`, `hash`, `sig`.
  Every record also has the contract fields `run_id`, `agent`, `tool`, `decision`, `reason`. Records Warden writes on
  its own (`log.genesis`, `log.resume`, `log.rekey`) use `agent: "warden"`, `tool: "-"`, `decision: "ALLOW"`.
- **Hash chain.** `hash` = SHA-256 over the canonical JSON (sorted keys, no whitespace, ASCII) of the record without
  `hash`, `sig` and `endorse_sig`. `prev_hash` is the previous record's `hash` (64 zeros for record 0).
- **Signature.** `sig` = Ed25519 signature (base64) of the `hash` string, made with Warden's private key.
- **Genesis.** Record 0 is `event: "log.genesis"` and carries the public key (`pubkey`, base64 raw 32 bytes).
- **Head anchor.** After every append Warden atomically rewrites `<log>.head`: `{seq, hash, ts, pubkey, sig}`,
  signed with the same key. The verifier requires the last record to match it.
- **Restarts.** A restarted broker reads the last record and the head, refuses to continue if the head says
  records are missing, and writes a `log.resume` record so the chain continues in one file.
- **Key changes.** `AuditLog.rotate_key()` writes a `log.rekey` record with the new public key, signed by the new
  key and endorsed (`endorse_sig`) by the old one. If the key file is lost, the restarted broker writes an
  unendorsed `log.rekey`; `verify` reports that segment boundary and fails unless the operator passes
  `--allow-rekey` or pins the new key with `--pubkey`.

## What it detects

| Attack | Detected by | `verify` reports |
|---|---|---|
| Edit a record, integrity fields left alone | hash mismatch | `modified` |
| Edit a record and recompute its SHA-256 (public algorithm), fix the next `prev_hash` | Ed25519 signature | `forged-rehash` |
| Swap signatures between records | signature | `signature-swapped` |
| Delete a record | `seq` gap / chain | `deleted` |
| Insert a record (copy or new) | duplicate `seq` / hash / signature | `inserted` |
| Swap two records | `seq` order | `reordered` |
| Remove records from the end | signed head anchor | `truncated` |
| Delete or edit the head file | head required, head signature | `head-missing`, `head-invalid` |
| Same key repeated in one JSON line (parser confusion) | strict parser | `corrupted` |
| Whole log replaced by one signed with another key | `--pubkey` pinning | `wrong-key` |

`verify` prints the first bad line and `seq`, the kind, and a sentence; exit 0 intact, 1 tampered, 2 usage error.

## What it does not resist

- **An attacker who holds the private key** can write any log they like. The key file is the trust root.
- **Whole-log replacement without a pinned fingerprint.** A new, self-consistent log with a new key verifies unless
  the verifier pins the real key with `--pubkey sha256:...` (Warden prints it at start; `warden-audit fingerprint
  --key <keyfile>` shows it again).
- **Rollback to an old log plus its old head.** If an attacker saved an earlier copy of both files, that copy is a
  valid prefix. Publishing the head hash elsewhere (ticket, SIEM, chat) from time to time would close this; we do not
  do that yet.
- **Crash between the record write and the head update** leaves the head one record behind. `verify` accepts that
  with a warning, because those records are still chained and signed.

## Key handling

- Key: Ed25519, generated on first start, PKCS8 PEM, mode 0600, directory 0700, written with an atomic rename.
- `AuditLog` refuses a key path inside the audit log's directory, so copying the audit directory (or the sidecars
  `sentinel audit test` copies next to tampered logs) never copies the key.
- Secrets are not logged: `append()` runs `redact()`, which masks values of keys named like token, secret, password,
  authorization, api_key, cookie, credential or private_key.

## SIEM export and viewing

- `warden-audit export LOG --format ocsf` writes NDJSON in OCSF 1.1 API Activity (class 6003): actor = agent, API
  operation = tool, disposition Allowed/Blocked, message = reason, `metadata.uid` = record hash.
- `warden-audit export LOG --format ecs` writes ECS 8 documents: `event.action` = tool, `event.type` allowed/denied,
  `event.reason`, `event.risk_score`, `labels.run_id`, Warden-specific fields under `warden.*`.
- Export verifies first and refuses a tampered log (`--no-verify` overrides). `warden-audit view LOG` prints a table
  followed by an integrity line.
