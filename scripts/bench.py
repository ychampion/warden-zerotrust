"""Latency and throughput benchmark harness for Sentinel Sandbox MCP brokers.

Measures tool-call round-trip latency (p50/p95/p99) and throughput (calls/sec) at
configurable concurrency levels (default: 1, 4, 16) for a balanced mix of read-only
MCP calls (list_invoices, list_buckets, get_ticket with ticket IDs discovered at
runtime via search_tickets). Compares a direct tool-server baseline (using the
broker token) against a broker URL (using runtime agent dev_tokens from catalog
agents.yaml, plus X-Sentinel-Agent and X-Sentinel-Run headers).

Read-only by construction: every tool in the workload is verified to have
action == "read" in catalog/tools.yaml before any call is sent. Never contacts
the admin API or step-up approver.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import math
import os
import platform
import re
import sys
import time
import uuid
from collections import Counter
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx2
import yaml
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client
from mcp.types import TextContent
from sentinel_sandbox.broker_kit import DECISION_META_KEY, REASON_META_KEY
from sentinel_sandbox.catalog import catalog_dir as default_catalog_dir
from sentinel_sandbox.catalog import load as load_catalog

WORKLOAD_TOOLS: tuple[str, ...] = ("list_invoices", "list_buckets", "get_ticket")
DISCOVERY_TOOL = "search_tickets"
FALLBACK_TICKET_QUERIES: tuple[str, ...] = ("", "open", "closed", "pending", "a", "e")
MAX_CONCURRENT_HANDSHAKES = 8
MAX_ERROR_SAMPLES = 10


@dataclass(frozen=True)
class CallSpec:
    tool: str
    agent: str
    args: dict[str, Any]


@dataclass(frozen=True)
class CallSample:
    tool: str
    agent: str
    latency_ms: float
    ok: bool
    decision: str | None
    error: str | None


@dataclass(frozen=True)
class DiscoveryInfo:
    ticket_ids: tuple[str, ...]
    invoices_found: int
    buckets_found: int


def percentile(values: list[float], pct: float) -> float | None:
    """Linear-interpolation percentile (R-7 / NumPy default)."""
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return ordered[lo]
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (rank - lo)


def summarize_latencies(values: list[float]) -> dict[str, float | None]:
    if not values:
        return {"min": None, "mean": None, "p50": None, "p95": None, "p99": None, "max": None}
    return {
        "min": round(min(values), 3),
        "mean": round(sum(values) / len(values), 3),
        "p50": round(percentile(values, 50.0) or 0.0, 3),
        "p95": round(percentile(values, 95.0) or 0.0, 3),
        "p99": round(percentile(values, 99.0) or 0.0, 3),
        "max": round(max(values), 3),
    }


def load_catalog_data(catalog_dir: Path | None) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], Path]:
    """Load agents, tools, and resources YAML from catalog_dir (or SENTINEL_CATALOG_DIR / default)."""
    if catalog_dir is not None:
        resolved = catalog_dir.resolve()
        agents = yaml.safe_load((resolved / "agents.yaml").read_text(encoding="utf-8"))
        tools = yaml.safe_load((resolved / "tools.yaml").read_text(encoding="utf-8"))
        resources = yaml.safe_load((resolved / "resources.yaml").read_text(encoding="utf-8"))
        return agents, tools, resources, resolved

    resolved = default_catalog_dir().resolve()
    return load_catalog("agents"), load_catalog("tools"), load_catalog("resources"), resolved


def resolve_tool_agents(
    tool_names: tuple[str, ...],
    agents: dict[str, Any],
    tools: dict[str, Any],
    resources: dict[str, Any],
    agent_override: str | None = None,
) -> dict[str, str]:
    """Map each read-only tool to its owning agent from the catalogue.

    Also enforces the read-only invariant: refuses any tool whose catalogue action
    is not "read".
    """
    if not agents:
        raise ValueError("Catalogue agents.yaml contains no agents")
    if agent_override is not None and agent_override not in agents:
        raise ValueError(f"Unknown --agent {agent_override!r}; available: {sorted(agents)}")

    resource_map = resources.get("resources", {}) if isinstance(resources, dict) else {}
    fallback_agent = next(iter(agents))
    mapping: dict[str, str] = {}

    for tool in tool_names:
        entry = tools.get(tool)
        if entry is None:
            raise ValueError(f"Tool {tool!r} not found in catalog/tools.yaml")
        if not isinstance(entry, dict):
            raise TypeError(f"Invalid tools.yaml entry for {tool!r}: expected dict")
        action = entry.get("action")
        if action != "read":
            raise ValueError(f"Refusing non-read tool {tool!r} (action={action!r})")
        if agent_override is not None:
            mapping[tool] = agent_override
            continue
        resource_id = str(entry.get("resource", ""))
        owner = resource_map.get(resource_id, {}).get("owner")
        mapping[tool] = owner if owner in agents else fallback_agent

    return mapping


def extract_text(result: Any) -> str:
    return "\n".join(c.text for c in (result.content or []) if isinstance(c, TextContent))


def parse_item_ids(text: str) -> list[str]:
    """Extract record IDs from YAML/JSON tool output without hard-coding ID formats."""
    ids: list[str] = []
    seen: set[str] = set()

    def _add(val: Any) -> None:
        if val is None:
            return
        s = str(val).strip()
        if s and s not in seen:
            seen.add(s)
            ids.append(s)

    try:
        parsed = yaml.safe_load(text)
    except yaml.YAMLError:
        parsed = None

    if isinstance(parsed, list):
        for item in parsed:
            if isinstance(item, dict) and "id" in item:
                _add(item["id"])
    elif isinstance(parsed, dict):
        if "id" in parsed:
            _add(parsed["id"])
        for val in parsed.values():
            if isinstance(val, list):
                for item in val:
                    if isinstance(item, dict) and "id" in item:
                        _add(item["id"])

    if not ids:
        for match in re.finditer(r"(?m)^\s*-?\s*id:\s*['\"]?([^\s'\"]+)['\"]?\s*$", text):
            _add(match.group(1))

    return ids


def parse_record_count(text: str) -> int:
    try:
        parsed = yaml.safe_load(text)
    except yaml.YAMLError:
        return 0
    if isinstance(parsed, list):
        return len(parsed)
    if isinstance(parsed, dict):
        return 1
    return 0


def build_schedule(
    total_calls: int,
    tool_agents: dict[str, str],
    ticket_ids: tuple[str, ...],
) -> list[CallSpec]:
    """Create a deterministic, balanced read-only schedule cycling through the 3 workload tools."""
    if not ticket_ids:
        raise ValueError("Cannot build workload schedule without discovered ticket IDs")
    schedule: list[CallSpec] = []
    ticket_cursor = 0
    for i in range(total_calls):
        tool = WORKLOAD_TOOLS[i % len(WORKLOAD_TOOLS)]
        agent = tool_agents[tool]
        if tool == "get_ticket":
            tid = ticket_ids[ticket_cursor % len(ticket_ids)]
            ticket_cursor += 1
            args: dict[str, Any] = {"ticket_id": tid}
        else:
            args = {}
        schedule.append(CallSpec(tool=tool, agent=agent, args=args))
    return schedule


def build_headers(mode: str, agent: str, agents: dict[str, Any], broker_token: str | None, run_id: str) -> dict[str, str]:
    """Construct MCP HTTP headers matching sentinel_sandbox.runner (broker) or direct tool server."""
    if mode == "broker":
        token = str(agents[agent]["dev_token"]).strip()
    elif mode == "direct":
        if not broker_token:
            raise ValueError("Direct mode requires --broker-token-file or SENTINEL_BROKER_TOKEN")
        token = broker_token
    else:
        raise ValueError(f"Unknown mode {mode!r}")

    return {
        "Authorization": f"Bearer {token}",
        "X-Sentinel-Agent": agent,
        "X-Sentinel-Run": run_id,
    }


def _is_loopback_url(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return host in ("127.0.0.1", "localhost", "::1")


@contextlib.asynccontextmanager
async def open_mcp_session(url: str, headers: dict[str, str], timeout: float) -> AsyncIterator[Client]:
    """Open an MCP streamable-HTTP client session and cleanly close both transport and httpx2 client."""
    http_timeout = httpx2.Timeout(timeout, read=max(timeout, 300.0))
    if _is_loopback_url(url):
        http = httpx2.AsyncClient(headers=headers, timeout=http_timeout, trust_env=False)
    else:
        http = create_mcp_http_client(headers=headers, timeout=http_timeout)
    async with (
        http,
        Client(streamable_http_client(url, http_client=http)) as client,
    ):
        yield client


async def execute_one_call(client: Client, spec: CallSpec, timeout: float) -> CallSample:
    """Measure one MCP tools/call round trip."""
    t0 = time.perf_counter()
    try:
        result = await asyncio.wait_for(client.call_tool(spec.tool, spec.args), timeout=timeout)
        latency_ms = (time.perf_counter() - t0) * 1000.0
        meta = result.meta or {}
        decision = meta.get(DECISION_META_KEY)
        is_error = bool(result.is_error)
        error_msg = None
        if is_error:
            reason = meta.get(REASON_META_KEY, "")
            body = extract_text(result).strip()
            error_msg = f"{reason}: {body}" if reason and body and reason not in body else (body or reason or "is_error")
        return CallSample(
            tool=spec.tool,
            agent=spec.agent,
            latency_ms=latency_ms,
            ok=not is_error,
            decision=str(decision) if decision is not None else None,
            error=error_msg,
        )
    except Exception as exc:  # noqa: BLE001
        latency_ms = (time.perf_counter() - t0) * 1000.0
        return CallSample(
            tool=spec.tool,
            agent=spec.agent,
            latency_ms=latency_ms,
            ok=False,
            decision=None,
            error=f"{type(exc).__name__}: {exc}",
        )


async def discover_workload(
    url: str,
    mode: str,
    agents: dict[str, Any],
    broker_token: str | None,
    tool_agents: dict[str, str],
    timeout: float,
) -> DiscoveryInfo:
    """Discover ticket IDs dynamically via search_tickets and verify list_invoices & list_buckets."""
    ticket_ids: list[str] = []
    search_agent = tool_agents[DISCOVERY_TOOL]
    search_headers = build_headers(mode, search_agent, agents, broker_token, f"bench-discover-{uuid.uuid4().hex}")
    async with open_mcp_session(url, search_headers, timeout) as client:
        listed = await asyncio.wait_for(client.list_tools(), timeout=timeout)
        offered = {t.name for t in listed.tools}
        if DISCOVERY_TOOL not in offered:
            raise RuntimeError(f"{mode} target {url} did not advertise {DISCOVERY_TOOL!r} to agent {search_agent!r}")
        last_error: str | None = None
        for query in FALLBACK_TICKET_QUERIES:
            res = await asyncio.wait_for(client.call_tool(DISCOVERY_TOOL, {"query": query}), timeout=timeout)
            if res.is_error:
                last_error = extract_text(res)
                continue
            found = parse_item_ids(extract_text(res))
            if found:
                ticket_ids = found
                break
        if not ticket_ids:
            detail = f" (last error: {last_error})" if last_error else ""
            raise RuntimeError(f"Failed to discover any ticket IDs via {DISCOVERY_TOOL} on {mode} ({url}){detail}")

    inv_agent = tool_agents["list_invoices"]
    inv_headers = build_headers(mode, inv_agent, agents, broker_token, f"bench-discover-{uuid.uuid4().hex}")
    async with open_mcp_session(url, inv_headers, timeout) as client:
        inv_res = await asyncio.wait_for(client.call_tool("list_invoices", {}), timeout=timeout)
        if inv_res.is_error:
            raise RuntimeError(f"Discovery list_invoices failed on {mode} ({url}): {extract_text(inv_res)}")
        invoices_found = parse_record_count(extract_text(inv_res))

    bkt_agent = tool_agents["list_buckets"]
    bkt_headers = build_headers(mode, bkt_agent, agents, broker_token, f"bench-discover-{uuid.uuid4().hex}")
    async with open_mcp_session(url, bkt_headers, timeout) as client:
        bkt_res = await asyncio.wait_for(client.call_tool("list_buckets", {}), timeout=timeout)
        if bkt_res.is_error:
            raise RuntimeError(f"Discovery list_buckets failed on {mode} ({url}): {extract_text(bkt_res)}")
        buckets_found = parse_record_count(extract_text(bkt_res))

    return DiscoveryInfo(
        ticket_ids=tuple(ticket_ids),
        invoices_found=invoices_found,
        buckets_found=buckets_found,
    )


async def run_level(
    url: str,
    mode: str,
    concurrency: int,
    schedule: list[CallSpec],
    agents: dict[str, Any],
    broker_token: str | None,
    timeout: float,
) -> tuple[list[CallSample], float]:
    """Run `schedule` across `concurrency` concurrent workers, excluding setup/teardown from elapsed time."""
    required_agents = sorted({spec.agent for spec in schedule})
    ready_events = [asyncio.Event() for _ in range(concurrency)]
    start_event = asyncio.Event()
    all_done_event = asyncio.Event()
    handshake_sem = asyncio.Semaphore(MAX_CONCURRENT_HANDSHAKES)

    open_errors: list[Exception] = []
    abort_flag = [False]
    cursor = [0]
    finished = [0]
    t_end = [0.0]

    async def worker(worker_idx: int) -> list[CallSample]:
        samples: list[CallSample] = []
        async with contextlib.AsyncExitStack() as stack:
            sessions: dict[str, Client] = {}
            try:
                for agent_id in required_agents:
                    # Unique X-Sentinel-Run per (worker, agent) so concurrent workers do not share per-run state.
                    run_id = f"bench-{mode}-c{concurrency}-w{worker_idx}-{uuid.uuid4().hex[:12]}"
                    headers = build_headers(mode, agent_id, agents, broker_token, run_id)
                    async with handshake_sem:
                        client = await stack.enter_async_context(open_mcp_session(url, headers, timeout))
                    sessions[agent_id] = client
            except Exception as exc:  # noqa: BLE001
                open_errors.append(exc)
                ready_events[worker_idx].set()
                return samples

            ready_events[worker_idx].set()
            await start_event.wait()
            if abort_flag[0]:
                return samples

            try:
                while True:
                    idx = cursor[0]
                    if idx >= len(schedule):
                        break
                    cursor[0] = idx + 1
                    spec = schedule[idx]
                    sample = await execute_one_call(sessions[spec.agent], spec, timeout)
                    samples.append(sample)
            finally:
                finished[0] += 1
                if finished[0] == concurrency:
                    t_end[0] = time.perf_counter()
                    all_done_event.set()
            # Keep sessions open until all workers finish their last call so teardown does not add noise.
            await all_done_event.wait()
        return samples

    tasks = [asyncio.create_task(worker(i)) for i in range(concurrency)]
    await asyncio.gather(*(ev.wait() for ev in ready_events))

    if open_errors:
        abort_flag[0] = True
        start_event.set()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise RuntimeError(f"Failed to open MCP session on {mode} ({url}): {type(open_errors[0]).__name__}: {open_errors[0]}")

    t_start = time.perf_counter()
    start_event.set()
    per_worker = await asyncio.gather(*tasks)
    elapsed_sec = max(t_end[0] - t_start, 1e-9)
    all_samples = [s for chunk in per_worker for s in chunk]
    return all_samples, elapsed_sec


def summarize_level(concurrency: int, samples: list[CallSample], elapsed_sec: float) -> dict[str, Any]:
    total = len(samples)
    ok_samples = [s for s in samples if s.ok]
    err_samples = [s for s in samples if not s.ok]
    latencies = [s.latency_ms for s in samples]
    decisions = Counter(s.decision for s in samples if s.decision is not None)

    by_tool: dict[str, Any] = {}
    for tool in WORKLOAD_TOOLS:
        tool_samples = [s for s in samples if s.tool == tool]
        tool_ok = sum(1 for s in tool_samples if s.ok)
        tool_lat = [s.latency_ms for s in tool_samples]
        by_tool[tool] = {
            "count": len(tool_samples),
            "ok": tool_ok,
            "errors": len(tool_samples) - tool_ok,
            "latency_ms": summarize_latencies(tool_lat),
        }

    return {
        "concurrency": concurrency,
        "total_calls": total,
        "ok_calls": len(ok_samples),
        "error_calls": len(err_samples),
        "elapsed_sec": round(elapsed_sec, 4),
        "calls_per_sec": round(total / elapsed_sec, 2) if elapsed_sec > 0 else 0.0,
        "ok_calls_per_sec": round(len(ok_samples) / elapsed_sec, 2) if elapsed_sec > 0 else 0.0,
        "latency_ms": summarize_latencies(latencies),
        "decisions": dict(sorted(decisions.items())),
        "by_tool": by_tool,
        "error_samples": [s.error for s in err_samples[:MAX_ERROR_SAMPLES] if s.error],
    }


def compute_comparison(direct_levels: dict[str, Any], broker_levels: dict[str, Any]) -> dict[str, Any]:
    comparison: dict[str, Any] = {}
    for key, d_lvl in direct_levels.items():
        if key not in broker_levels:
            continue
        b_lvl = broker_levels[key]
        d_lat = d_lvl["latency_ms"]
        b_lat = b_lvl["latency_ms"]

        def _delta(b_val: float | None, d_val: float | None) -> float | None:
            if b_val is None or d_val is None:
                return None
            return round(b_val - d_val, 3)

        def _ratio(num: float | None, den: float | None) -> float | None:
            if num is None or den is None or den == 0:
                return None
            return round(num / den, 3)

        by_tool: dict[str, Any] = {}
        for tool in WORKLOAD_TOOLS:
            dt = d_lvl["by_tool"][tool]["latency_ms"]
            bt = b_lvl["by_tool"][tool]["latency_ms"]
            by_tool[tool] = {
                "direct_p50_ms": dt["p50"],
                "broker_p50_ms": bt["p50"],
                "overhead_p50_ms": _delta(bt["p50"], dt["p50"]),
                "direct_p95_ms": dt["p95"],
                "broker_p95_ms": bt["p95"],
                "overhead_p95_ms": _delta(bt["p95"], dt["p95"]),
                "direct_p99_ms": dt["p99"],
                "broker_p99_ms": bt["p99"],
                "overhead_p99_ms": _delta(bt["p99"], dt["p99"]),
            }

        comparison[key] = {
            "concurrency": d_lvl["concurrency"],
            "direct_p50_ms": d_lat["p50"],
            "broker_p50_ms": b_lat["p50"],
            "overhead_p50_ms": _delta(b_lat["p50"], d_lat["p50"]),
            "overhead_p50_ratio": _ratio(b_lat["p50"], d_lat["p50"]),
            "direct_p95_ms": d_lat["p95"],
            "broker_p95_ms": b_lat["p95"],
            "overhead_p95_ms": _delta(b_lat["p95"], d_lat["p95"]),
            "direct_p99_ms": d_lat["p99"],
            "broker_p99_ms": b_lat["p99"],
            "overhead_p99_ms": _delta(b_lat["p99"], d_lat["p99"]),
            "direct_calls_per_sec": d_lvl["calls_per_sec"],
            "broker_calls_per_sec": b_lvl["calls_per_sec"],
            "throughput_ratio": _ratio(b_lvl["calls_per_sec"], d_lvl["calls_per_sec"]),
            "by_tool": by_tool,
        }
    return comparison


async def benchmark_target(
    url: str,
    mode: str,
    concurrency_levels: list[int],
    calls_per_level: int,
    warmup_calls: int,
    agents: dict[str, Any],
    broker_token: str | None,
    tool_agents: dict[str, str],
    timeout: float,
) -> tuple[DiscoveryInfo, dict[str, Any]]:
    discovery = await discover_workload(url, mode, agents, broker_token, tool_agents, timeout)

    warmup_ok = 0
    if warmup_calls > 0:
        warmup_schedule = build_schedule(warmup_calls, tool_agents, discovery.ticket_ids)
        warmup_samples, _ = await run_level(url, mode, 1, warmup_schedule, agents, broker_token, timeout)
        warmup_ok = sum(1 for s in warmup_samples if s.ok)

    levels: dict[str, Any] = {}
    for conc in concurrency_levels:
        schedule = build_schedule(calls_per_level, tool_agents, discovery.ticket_ids)
        samples, elapsed_sec = await run_level(url, mode, conc, schedule, agents, broker_token, timeout)
        levels[str(conc)] = summarize_level(conc, samples, elapsed_sec)

    result = {
        "url": url,
        "warmup_calls": warmup_calls,
        "warmup_ok": warmup_ok,
        "levels": levels,
    }
    return discovery, result


def _fmt_num(val: float | None, fmt: str) -> str:
    return "-" if val is None else format(val, fmt)


def format_summary_table(report: dict[str, Any]) -> str:
    lines: list[str] = []
    targets = report["targets"]
    levels = report["config"]["concurrency_levels"]

    header = f"{'target':<8} {'conc':>4} {'calls':>6} {'ok':>6} {'err':>4} {'p50(ms)':>9} {'p95(ms)':>9} {'p99(ms)':>9} {'calls/s':>9}  decisions"
    lines.append(header)
    lines.append("-" * len(header))
    for target_name in ("direct", "broker"):
        if target_name not in targets:
            continue
        for conc in levels:
            lvl = targets[target_name]["levels"][str(conc)]
            lat = lvl["latency_ms"]
            dec_str = ",".join(f"{k}:{v}" for k, v in lvl["decisions"].items()) or "-"
            lines.append(
                f"{target_name:<8} {conc:>4} {lvl['total_calls']:>6} {lvl['ok_calls']:>6} {lvl['error_calls']:>4} "
                f"{_fmt_num(lat['p50'], '.3f'):>9} {_fmt_num(lat['p95'], '.3f'):>9} {_fmt_num(lat['p99'], '.3f'):>9} "
                f"{lvl['calls_per_sec']:>9.2f}  {dec_str}"
            )

    comp = report.get("comparison") or {}
    if comp:
        lines.append("")
        chead = f"{'conc':>4} {'+p50(ms)':>10} {'+p95(ms)':>10} {'+p99(ms)':>10} {'p50 ratio':>10} {'tput ratio':>11}"
        lines.append("Broker overhead vs direct baseline:")
        lines.append(chead)
        lines.append("-" * len(chead))
        for conc in levels:
            c = comp[str(conc)]
            p50_ratio = "-" if c["overhead_p50_ratio"] is None else f"{c['overhead_p50_ratio']:.2f}x"
            tput_ratio = "-" if c["throughput_ratio"] is None else f"{c['throughput_ratio']:.2f}x"
            lines.append(
                f"{conc:>4} {_fmt_num(c['overhead_p50_ms'], '+.3f'):>10} {_fmt_num(c['overhead_p95_ms'], '+.3f'):>10} "
                f"{_fmt_num(c['overhead_p99_ms'], '+.3f'):>10} {p50_ratio:>10} {tput_ratio:>11}"
            )
    return "\n".join(lines)


def parse_concurrency(raw: str) -> list[int]:
    values: list[int] = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        val = int(part)
        if val < 1:
            raise argparse.ArgumentTypeError(f"concurrency must be >= 1, got {val}")
        values.append(val)
    if not values:
        raise argparse.ArgumentTypeError("at least one concurrency level is required")
    return values


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Latency and throughput benchmark for Sentinel Sandbox MCP brokers vs direct tool server."
    )
    parser.add_argument("--broker", help="Broker MCP URL (e.g. http://127.0.0.1:8260/mcp)")
    parser.add_argument("--tools", help="Direct tool server MCP URL for baseline (e.g. http://127.0.0.1:8160/mcp)")
    parser.add_argument(
        "--broker-token-file",
        type=Path,
        help="Path to .sentinel/broker.token for authenticating direct --tools calls (falls back to SENTINEL_BROKER_TOKEN)",
    )
    parser.add_argument("--out", type=Path, required=True, help="Output JSON file path")
    parser.add_argument(
        "--concurrency",
        default="1,4,16",
        help="Comma-separated concurrency levels (default: 1,4,16)",
    )
    parser.add_argument(
        "--calls",
        type=int,
        default=240,
        help="Total measured tool calls per concurrency level per target (default: 240; 80 per tool)",
    )
    parser.add_argument(
        "--warmup",
        type=int,
        default=12,
        help="Unmeasured warmup calls per target before benchmarking (default: 12)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="Per-call timeout in seconds (default: 30.0)",
    )
    parser.add_argument(
        "--catalog-dir",
        type=Path,
        default=None,
        help="Override catalogue directory (defaults to SENTINEL_CATALOG_DIR or bundled sandbox catalogue)",
    )
    parser.add_argument(
        "--agent",
        default=None,
        help="Optional single agent id from agents.yaml to use for all calls (default: auto-resolve owning agent per tool)",
    )
    args = parser.parse_args(argv)
    if not args.broker and not args.tools:
        parser.error("at least one of --broker or --tools is required")
    if args.calls < 1:
        parser.error("--calls must be >= 1")
    if args.warmup < 0:
        parser.error("--warmup must be >= 0")
    if args.timeout <= 0:
        parser.error("--timeout must be > 0")
    args.concurrency_levels = parse_concurrency(args.concurrency)
    return args


def read_broker_token(token_file: Path | None) -> str | None:
    if token_file is not None:
        token = token_file.read_text(encoding="utf-8").strip()
        if not token:
            raise ValueError(f"Broker token file {token_file} is empty")
        return token
    env_tok = os.environ.get("SENTINEL_BROKER_TOKEN", "").strip()
    return env_tok or None


async def async_main(args: argparse.Namespace) -> int:
    agents, tools_cat, resources_cat, resolved_cat_dir = load_catalog_data(args.catalog_dir)
    all_needed_tools = (*WORKLOAD_TOOLS, DISCOVERY_TOOL)
    tool_agents = resolve_tool_agents(all_needed_tools, agents, tools_cat, resources_cat, agent_override=args.agent)

    broker_token: str | None = None
    if args.tools:
        broker_token = read_broker_token(args.broker_token_file)
        if not broker_token:
            raise ValueError("--tools requires --broker-token-file PATH or SENTINEL_BROKER_TOKEN")

    discovery_summary: dict[str, Any] = {}
    targets: dict[str, Any] = {}

    if args.tools:
        d_disc, d_res = await benchmark_target(
            url=args.tools,
            mode="direct",
            concurrency_levels=args.concurrency_levels,
            calls_per_level=args.calls,
            warmup_calls=args.warmup,
            agents=agents,
            broker_token=broker_token,
            tool_agents=tool_agents,
            timeout=args.timeout,
        )
        discovery_summary["direct"] = {
            "ticket_ids_found": len(d_disc.ticket_ids),
            "invoices_found": d_disc.invoices_found,
            "buckets_found": d_disc.buckets_found,
        }
        targets["direct"] = d_res

    if args.broker:
        b_disc, b_res = await benchmark_target(
            url=args.broker,
            mode="broker",
            concurrency_levels=args.concurrency_levels,
            calls_per_level=args.calls,
            warmup_calls=args.warmup,
            agents=agents,
            broker_token=None,
            tool_agents=tool_agents,
            timeout=args.timeout,
        )
        discovery_summary["broker"] = {
            "ticket_ids_found": len(b_disc.ticket_ids),
            "invoices_found": b_disc.invoices_found,
            "buckets_found": b_disc.buckets_found,
        }
        targets["broker"] = b_res

    comparison = (
        compute_comparison(targets["direct"]["levels"], targets["broker"]["levels"])
        if "direct" in targets and "broker" in targets
        else {}
    )

    report = {
        "schema_version": 1,
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "config": {
            "broker_url": args.broker,
            "tools_url": args.tools,
            "catalog_dir": str(resolved_cat_dir),
            "concurrency_levels": args.concurrency_levels,
            "calls_per_level": args.calls,
            "warmup_calls": args.warmup,
            "timeout_sec": args.timeout,
            "agent_mode": args.agent or "auto_by_resource_owner",
            "percentile_method": "linear_interpolation_r7",
            "workload": [
                {
                    "tool": tool,
                    "agent": tool_agents[tool],
                    "action": tools_cat[tool]["action"],
                    "resource": tools_cat[tool]["resource"],
                }
                for tool in WORKLOAD_TOOLS
            ],
        },
        "environment": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "cpu_count": os.cpu_count(),
        },
        "discovery": discovery_summary,
        "targets": targets,
        "comparison": comparison,
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = args.out.with_suffix(args.out.suffix + ".tmp")
    tmp_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    tmp_path.replace(args.out)

    print(format_summary_table(report))
    print(f"\nSaved results to {args.out}")

    total_ok = sum(
        lvl["ok_calls"]
        for t in targets.values()
        for lvl in t["levels"].values()
    )
    total_err = sum(
        lvl["error_calls"]
        for t in targets.values()
        for lvl in t["levels"].values()
    )
    if total_err > 0:
        print(f"WARNING: {total_err} tool calls returned errors across benchmark runs.", file=sys.stderr)
    return 0 if total_ok > 0 and total_err == 0 else 1


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        return asyncio.run(async_main(args))
    except Exception as exc:  # noqa: BLE001
        print(f"bench.py failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
