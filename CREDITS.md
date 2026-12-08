# Credits

## Our work
Warden (everything outside `sandbox/`) is the original work of Team Escaled: Yashas (lead) and Azlan Saiyad.
No other project's broker was forked or copied.

## Vendored, unmodified
- **Sentinel Sandbox v1.1** (`sandbox/`), MIT, by the competition organisers (Zscaler, Inc.), built on
  **AgentDojo** (MIT, Debenedetti et al., ETH Zurich). Used as the reference environment, the broker kit
  (`sentinel_sandbox.broker_kit`, which Warden's hooks plug into) and the scoring harness. See `sandbox/NOTICE`.

## Runtime dependencies (installed from PyPI, pinned in uv.lock)
- `mcp` (MIT): Model Context Protocol client/server, through the broker kit.
- `PyYAML` (MIT): policy and catalogue parsing.
- `cryptography` (Apache-2.0 / BSD): Ed25519 signatures for the audit log.
- Everything else comes in through the sandbox's own dependency tree (agentdojo, httpx, uvicorn, starlette,
  pydantic, click), each under its own licence.

## Development and evaluation only (not in the broker container)
- `pytest`, `ruff` (MIT).
- **Ollama** (MIT) with **Gemma 4 e4b** (`gemma4:e4b-it-q4_K_M`, Gemma terms of use), the organisers' pinned
  live-judging model, used only to run `sentinel check` in live mode. Warden itself uses no ML model.
- The `agent-governance-toolkit-core` scanner suggested in the brief was not used.

## AI assistance
We used AI coding assistants during development, and we credit them as the rules require:
- **Claude** (Anthropic; Claude Code with Claude Opus 5.5) helped design, write, test and document the code and
  its documentation.
- **Gemini** (Google; Gemini 4 Neon through the Antigravity CLI) wrote the red-team, harmless look-alike and
  held-out task sets in `evaluation/datasets/` (the held-out set without seeing Warden's code), the benchmark
  script `scripts/bench.py`, set up the live-mode model and drafted the threat model.
Every design decision and every line was reviewed by the team, and each member can explain the code.
All numbers in our documents come from commands we ran; the raw outputs are in `evidence/` and `evaluation/`.
