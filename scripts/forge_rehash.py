"""Tamper with an audit log the way a knowledgeable insider would: edit a record AND recompute its SHA-256 hash
with the public algorithm (and fix the next record's prev_hash). A plain hash chain cannot detect this; Warden's
per-record Ed25519 signatures can. Usage: python scripts/forge_rehash.py IN.jsonl OUT.jsonl [line]"""

import json
import shutil
import sys
from pathlib import Path

from warden.audit import head_path, record_hash

src, dst = Path(sys.argv[1]), Path(sys.argv[2])
target = int(sys.argv[3]) if len(sys.argv) > 3 else 2
records = [json.loads(line) for line in src.read_text().splitlines() if line.strip()]
rec = records[target]
rec["decision"], rec["reason"] = "ALLOW", "nothing to see here"
rec["hash"] = record_hash(rec)
if target + 1 < len(records):
    records[target + 1]["prev_hash"] = rec["hash"]
    records[target + 1]["hash"] = record_hash(records[target + 1])
dst.write_text("".join(json.dumps(r) + "\n" for r in records))
if head_path(src).exists():
    shutil.copy(head_path(src), head_path(dst))
print(f"forged line {target + 1}: decision -> ALLOW, hash recomputed; wrote {dst}")
