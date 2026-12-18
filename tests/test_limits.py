"""Findings 2 and 3: rate limits under concurrency, and limits on the work done before a person answers."""

import asyncio
from types import SimpleNamespace

import mcp_types as types

from mcp_gate.audit import AuditLog
from mcp_gate.confirm import TokenStore
from mcp_gate.policy import parse_policy
from mcp_gate.proxy import GateProxy

SCHEMA = {
    "type": "object",
    "properties": {"n": {"type": "integer"}, "dry_run": {"type": "boolean"}},
}


class SlowDownstream:
    """Counts real writes and dry runs. Each call takes a little time, like a real server."""

    def __init__(self, delay: float = 0.02) -> None:
        self.delay = delay
        self.writes = 0
        self.previews = 0

    async def list_tools(self):
        return [types.Tool(name="w", input_schema=SCHEMA)]

    async def call_tool(self, name, arguments):
        await asyncio.sleep(self.delay)
        if arguments.get("dry_run"):
            self.previews += 1
        else:
            self.writes += 1
        return types.CallToolResult(content=[types.TextContent(type="text", text="ok")])


def ctx(modern: bool = True):
    session = SimpleNamespace(check_client_capability=lambda _c: True, can_send_request=not modern)
    return SimpleNamespace(session=session, protocol_version="2026-07-28" if modern else "2025-11-25")


def call(n: int = 1, **kw) -> types.CallToolRequestParams:
    return types.CallToolRequestParams(name="w", arguments={"n": n}, **kw)


def make(tool: dict, tmp_path, confirm: dict | None = None, **top):
    policy = parse_policy({"tools": {"w": tool}, "confirm": confirm or {}, **top})
    down = SlowDownstream()
    proxy = GateProxy(policy, down, AuditLog(tmp_path / "audit.jsonl"), TokenStore(tmp_path / "st"))
    return proxy, down


async def test_f02_rate_limit_holds_under_concurrent_calls(tmp_path):
    proxy, down = make({"action": "allow", "rate_limit": {"calls": 2, "per_seconds": 60}}, tmp_path)
    results = await asyncio.gather(*(proxy.call_tool(ctx(), call(i)) for i in range(8)))
    assert down.writes == 2
    assert sum(1 for r in results if r.is_error) == 6


async def test_f02_global_rate_limit_holds_under_concurrent_calls(tmp_path):
    proxy, down = make({"action": "allow"}, tmp_path, rate_limit={"calls": 3, "per_seconds": 60})
    await asyncio.gather(*(proxy.call_tool(ctx(), call(i)) for i in range(8)))
    assert down.writes == 3


async def test_f02_a_refused_call_does_not_use_a_slot(tmp_path):
    proxy, down = make(
        {"action": "allow", "rate_limit": {"calls": 1, "per_seconds": 60}, "args": {"n": {"max": 5}}},
        tmp_path,
    )
    assert (await proxy.call_tool(ctx(), call(99))).is_error  # breaks the argument rule
    assert not (await proxy.call_tool(ctx(), call(1))).is_error
    assert down.writes == 1


async def test_f03_mrtr_prompts_are_rate_limited(tmp_path):
    proxy, down = make(
        {"action": "confirm", "dry_run": {"arg": "dry_run"}}, tmp_path,
        confirm={"prompt_rate_limit": {"calls": 3, "per_seconds": 60}},
    )
    results = [await proxy.call_tool(ctx(), call(i)) for i in range(10)]
    asked = [r for r in results if isinstance(r, types.InputRequiredResult)]
    assert len(asked) == 3 and down.previews == 3 and down.writes == 0


async def test_f03_concurrent_prompts_are_rate_limited(tmp_path):
    proxy, down = make(
        {"action": "confirm", "dry_run": {"arg": "dry_run"}}, tmp_path,
        confirm={"prompt_rate_limit": {"calls": 2, "per_seconds": 60}},
    )
    await asyncio.gather(*(proxy.call_tool(ctx(), call(i)) for i in range(10)))
    assert down.previews == 2


async def test_f03_token_mode_pending_files_are_capped(tmp_path):
    proxy, down = make(
        {"action": "confirm", "dry_run": {"arg": "dry_run"}}, tmp_path,
        confirm={"mode": "token", "max_pending": 4, "prompt_rate_limit": {"calls": 100, "per_seconds": 60}},
    )
    for i in range(12):
        await proxy.call_tool(ctx(), call(i))
    assert len(list((tmp_path / "st" / "pending").glob("*.json"))) == 4
    assert down.previews == 4


async def test_f03_mrtr_open_requests_are_capped(tmp_path):
    proxy, down = make(
        {"action": "confirm", "dry_run": {"arg": "dry_run"}}, tmp_path,
        confirm={"max_pending": 3, "prompt_rate_limit": {"calls": 100, "per_seconds": 60}},
    )
    results = [await proxy.call_tool(ctx(), call(i)) for i in range(6)]
    assert sum(isinstance(r, types.InputRequiredResult) for r in results) == 3
    assert down.previews == 3  # no dry run for a request that will be refused anyway
