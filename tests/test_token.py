import json
import time

import mcp_gate_demo.crm_server as crm
from conftest import BASE_POLICY, gate_client
from mcp_gate.cli import approve_command
from mcp_gate.confirm import TokenStore

TOKEN_POLICY = {**BASE_POLICY, "confirm": {"mode": "token"}}
CALL = ("update_customer_email", {"customer_id": 3, "email": "n@mail.example"})


async def test_token_flow_end_to_end(tmp_path):
    async with gate_client(tmp_path, TOKEN_POLICY) as (c, prompts, audit, store):
        first = await c.call_tool(*CALL)
        assert first.is_error and "Request id" in first.content[0].text
        assert prompts == [] and crm.state["customers"]["3"]["email"].startswith("carla")
        (pend,) = store.list_pending()
        assert pend.id in first.content[0].text
        # the model retries before the person acts: still waiting
        again = await c.call_tool(*CALL)
        assert "still waiting" in again.content[0].text
        # the person approves from a terminal
        out = []
        code = approve_command(store, pend.id, True, is_tty=True, ask=lambda _: "yes", out=out.append)
        assert code == 0
        done = await c.call_tool(*CALL)
        assert not done.is_error and crm.state["customers"]["3"]["email"] == "n@mail.example"
        # single use: an identical call asks again
        crm.state["customers"]["3"]["email"] = "carla.souza@mail.example"
        fresh = await c.call_tool(*CALL)
        assert fresh.is_error and "Request id" in fresh.content[0].text


async def test_changed_arguments_need_a_new_approval(tmp_path):
    async with gate_client(tmp_path, TOKEN_POLICY) as (c, _p, _a, store):
        await c.call_tool(*CALL)
        (pend,) = store.list_pending()
        store.decide(pend.id, True, "test")
        other = await c.call_tool("update_customer_email", {"customer_id": 3, "email": "x@mail.example"})
        assert other.is_error and "Request id" in other.content[0].text
        assert crm.state["customers"]["3"]["email"].startswith("carla")


async def test_denied_request_is_refused_once(tmp_path):
    async with gate_client(tmp_path, TOKEN_POLICY) as (c, _p, _a, store):
        await c.call_tool(*CALL)
        (pend,) = store.list_pending()
        store.decide(pend.id, False, "test")
        r = await c.call_tool(*CALL)
        assert r.is_error and "denied" in r.content[0].text


async def test_expired_approval_is_ignored(tmp_path):
    async with gate_client(tmp_path, TOKEN_POLICY) as (c, _p, _a, store):
        await c.call_tool(*CALL)
        (pend,) = store.list_pending()
        store.decide(pend.id, True, "test")
        f = store._path(pend.id)
        data = json.loads(f.read_text())
        data["expires"] = time.time() - 1
        f.write_text(json.dumps(data))
        r = await c.call_tool(*CALL)
        assert r.is_error and crm.state["customers"]["3"]["email"].startswith("carla")


def test_approve_refuses_without_a_terminal(tmp_path):
    store = TokenStore(tmp_path)
    p = store.create("t", {"a": 1}, None)
    out = []
    assert approve_command(store, p.id, True, is_tty=False, ask=lambda _: "yes", out=out.append) == 2
    assert store.get(p.id).status == "pending"
    assert approve_command(store, p.id, True, is_tty=True, ask=lambda _: "maybe", out=out.append) == 1
    assert store.get(p.id).status == "pending"
