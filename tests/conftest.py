"""Shared fixtures: a gate in front of the demo CRM, connected in process."""

from __future__ import annotations

import asyncio
import copy
from contextlib import asynccontextmanager
from types import SimpleNamespace

import mcp_types as types
import pytest
from mcp import Client
from mcp_types import ElicitResult

import mcp_gate_demo.crm_server as crm
from mcp_gate.audit import AuditLog
from mcp_gate.confirm import TokenStore
from mcp_gate.policy import parse_policy
from mcp_gate.proxy import ClientDownstream, GateProxy, build_server


@pytest.fixture(autouse=True)
def fresh_crm():
    crm.state.clear()
    crm.state.update(copy.deepcopy(crm.SEED))
    yield


BASE_POLICY = {
    "default": "deny",
    "tools": {
        "get_customer": {"action": "allow"},
        "list_messages": {"action": "allow"},
        "update_customer_email": {
            "action": "confirm",
            "dry_run": {"arg": "dry_run"},
            "args": {
                "customer_id": {"min": 1, "max": 9},
                "email": {"regex": r"[^@\s]+@mail\.example"},
            },
            "snapshot": {"tool": "get_customer", "args": {"customer_id": "$customer_id"}},
        },
        "issue_refund": {
            "action": "confirm",
            "dry_run": {"arg": "dry_run"},
            "rate_limit": {"calls": 2, "per_seconds": 60},
            "args": {"customer_id": {"min": 1, "max": 9}, "amount": {"min": 0.01, "max": 100}},
        },
        "add_note": {"action": "allow", "dry_run": {"arg": "dry_run"}},
        "delete_customer": {"action": "deny"},
    },
    "output": {"mark": "datamark", "mask_secrets": True},
}


@asynccontextmanager
async def gate_client(
    tmp_path, policy_dict=None, answer: bool | str = True, mode="auto", holder: dict | None = None, **client_kw
):
    """Yield (client, prompts, audit_path, store). `answer` is what the scripted person says.

    Pass `holder={}` to get the GateProxy back as holder["proxy"].
    """
    prompts: list[str] = []

    async def elicit_cb(ctx, params):
        prompts.append(params.message)
        if answer == "decline":
            return ElicitResult(action="decline")
        return ElicitResult(action="accept", content={"approve": bool(answer)})

    policy = parse_policy(policy_dict or BASE_POLICY)
    audit_path = tmp_path / "audit.jsonl"
    store = TokenStore(tmp_path / "state")
    async with Client(crm.mcp) as down:
        proxy = GateProxy(policy, ClientDownstream(down), AuditLog(audit_path), store)
        if holder is not None:
            holder["proxy"] = proxy
        server = build_server(proxy)
        kw = {"elicitation_callback": elicit_cb, **client_kw}
        async with Client(server, mode=mode, **kw) as client:
            yield client, prompts, audit_path, store


# --- a fake downstream for unit tests of the proxy -----------------------------------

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
        self.on_call = None  # optional hook, called with the arguments before answering

    async def list_tools(self):
        return [types.Tool(name="w", input_schema=SCHEMA)]

    async def call_tool(self, name, arguments):
        await asyncio.sleep(self.delay)
        if self.on_call:
            self.on_call(arguments)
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
