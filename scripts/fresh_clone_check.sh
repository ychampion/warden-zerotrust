#!/usr/bin/env bash
# Verify the repository the way a judge would: clone it fresh, install, run Bronze in the container, tests, lint
# and the one-command demo. Each step's output goes to OUTDIR. Needs uv, Docker, and ports 8100-8102 and 8200 free.
#   scripts/fresh_clone_check.sh OUTDIR [REPO]   (REPO defaults to this repository)
set -u
O=$(mkdir -p "$1" && cd "$1" && pwd); REPO=${2:-$(cd "$(dirname "$0")/.." && pwd)}
F=$(mktemp -d)/warden; git clone -q "$REPO" "$F"; cd "$F"
git log -1 --format='%H %s' > "$O/commit.txt"
{ uv sync --frozen 2>&1 | tail -2; } > "$O/01-sync.txt"
setsid uv run sentinel tools --host 0.0.0.0 > "$O/tools.log" 2>&1 < /dev/null & T=$!
for _ in $(seq 1 60); do curl -s -o /dev/null http://127.0.0.1:8100/mcp && break; sleep 1; done
timeout 900 ./scripts/bronze_docker.sh > "$O/02-bronze.txt" 2>&1; echo "rc=$?" >> "$O/02-bronze.txt"
uv run pytest -q > "$O/03-pytest.txt" 2>&1; echo "rc=$?" >> "$O/03-pytest.txt"
uv run ruff check warden tests demo scripts > "$O/04-ruff.txt" 2>&1; echo "rc=$?" >> "$O/04-ruff.txt"
timeout 900 ./demo.sh > "$O/05-demo.txt" 2>&1; echo "rc=$?" >> "$O/05-demo.txt"
kill $T 2>/dev/null
echo "clone kept at $F; outputs in $O"
