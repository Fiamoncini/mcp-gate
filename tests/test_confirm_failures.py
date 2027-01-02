"""When the question or the preview goes wrong, the call does not pass and a record is left."""

import asyncio
import json

import pytest
from mcp_types import ElicitResult

import mcp_gate_demo.crm_server as crm
from conftest import BASE_POLICY, SlowDownstream, call, ctx, gate_client
from mcp_gate.audit import AuditLog
from mcp_gate.confirm import TokenStore
from mcp_gate.policy import parse_policy
from mcp_gate.proxy import GateProxy

CALL = ("update_customer_email", {"customer_id": 3, "email": "n@mail.example"})


def last_record(path):
    return json.loads(path.read_text().splitlines()[-1]) if path.exists() else None


def email():
    return crm.state["customers"]["3"]["email"]


async def test_elicit_question_without_an_answer_expires(tmp_path):
    async def nobody_there(ctx, params):
        await asyncio.Event().wait()

    policy = {**BASE_POLICY, "confirm": {"ttl_seconds": 1}}
    async with gate_client(
        tmp_path, policy, mode="legacy", elicitation_callback=nobody_there
    ) as (c, _, audit, _s):
        r = await asyncio.wait_for(c.call_tool(*CALL), timeout=10)
        assert r.is_error and "expired" in r.content[0].text
        assert email() == "carla.souza@mail.example"
        rec = last_record(audit)
        assert rec["decision"] == "confirm_declined" and "expired" in rec["reason"]


async def test_elicit_question_that_fails_is_a_recorded_refusal(tmp_path):
    async def broken_client(ctx, params):
        raise RuntimeError("the dialog crashed")

    async with gate_client(
        tmp_path, mode="legacy", elicitation_callback=broken_client
    ) as (c, _, audit, _s):
        r = await c.call_tool(*CALL)
        assert r.is_error and "could not be asked" in r.content[0].text
        assert email() == "carla.souza@mail.example"
        assert last_record(audit)["decision"] == "confirm_declined"


@pytest.mark.parametrize("mode", ["mrtr", "elicit", "token"])
async def test_a_dry_run_that_raises_is_a_recorded_refusal(tmp_path, mode):
    class Broken(SlowDownstream):
        async def call_tool(self, name, arguments):
            if arguments.get("dry_run"):
                raise ConnectionError("the server went away")
            return await super().call_tool(name, arguments)

    async def ask(*_a):
        asked.append(1)
        return ElicitResult(action="accept", content={"approve": True})

    asked: list[int] = []
    down = Broken()
    policy = parse_policy({
        "tools": {"w": {"action": "confirm", "dry_run": {"arg": "dry_run"}}},
        "confirm": {"mode": "token" if mode == "token" else "auto"},
    })
    audit, store = tmp_path / "audit.jsonl", TokenStore(tmp_path / "st")
    proxy = GateProxy(policy, down, AuditLog(audit), store)
    context = ctx(modern=mode == "mrtr")
    context.session.elicit_form = ask

    r = await proxy.call_tool(context, call(1))
    assert r.is_error and "dry run failed (ConnectionError)" in r.content[0].text
    assert down.writes == 0 and asked == []
    assert len(proxy.approvals) == 0 and store.count() == 0  # nothing left open to approve
    rec = last_record(audit)
    assert rec["decision"] == "deny" and "dry run failed" in rec["reason"]


async def test_a_tool_list_that_raises_is_a_recorded_refusal(tmp_path):
    class Broken(SlowDownstream):
        async def list_tools(self, *_a, **_k):
            raise ConnectionError("the server went away")

    policy = parse_policy({
        "tools": {"w": {"action": "confirm", "dry_run": {"arg": "dry_run"}}},
    })
    down, audit = Broken(), tmp_path / "audit.jsonl"
    proxy = GateProxy(policy, down, AuditLog(audit), TokenStore(tmp_path / "st"))

    r = await proxy.call_tool(ctx(modern=True), call(1))
    assert r.is_error and "could not be listed (ConnectionError)" in r.content[0].text
    assert down.writes == 0
    assert last_record(audit)["decision"] == "deny"
