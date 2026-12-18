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


# --- review findings 7 and 8 -------------------------------------------------------

from mcp_gate.confirm import prompt_text  # noqa: E402

NASTY = "x\x1b[2J\x1b[1A\rapproved: nothing\u202eevil\x9b31m\x07\x00"
RAW_CONTROLS = ["\x1b", "\r", "\u202e", "\x9b", "\x07", "\x00"]


def test_f07_approve_escapes_control_characters_from_the_server(tmp_path):
    store = TokenStore(tmp_path)
    p = store.create("t", {"note": NASTY}, preview=f"preview {NASTY}")
    out: list[str] = []
    approve_command(store, p.id, True, is_tty=True, ask=lambda _: "no", out=out.append)
    shown = "\n".join(out)
    for ch in RAW_CONTROLS:
        assert ch not in shown, repr(ch)
    assert "\\u001b[2J" in shown  # visible, not interpreted


def test_f08_approve_shows_the_exact_arguments(tmp_path):
    store = TokenStore(tmp_path)
    args = {"password": "hunter2", "note": "token=abc123"}
    p = store.create("t", args, None)
    out: list[str] = []
    approve_command(store, p.id, True, is_tty=True, ask=lambda _: "no", out=out.append)
    shown = "\n".join(out)
    assert "hunter2" in shown and "token=abc123" in shown


def test_f08_prompt_shows_the_exact_arguments_escaped():
    text = prompt_text("t", {"password": "hunter2", "note": NASTY}, f"server says {NASTY}", "id1")
    assert "hunter2" in text
    for ch in RAW_CONTROLS:
        assert ch not in text, repr(ch)
    # the arguments block is still JSON, so a script (or the eval oracle) can read it back
    block = text.split("Arguments:\n", 1)[1].split("\nPreview", 1)[0]
    assert json.loads(block) == {"password": "hunter2", "note": NASTY}


async def test_f08_audit_still_masks_what_the_prompt_shows(tmp_path):
    async with gate_client(tmp_path, TOKEN_POLICY) as (c, _p, audit, store):
        await c.call_tool("update_customer_email", {"customer_id": 3, "email": "password=hunter2@mail.example"})
        assert "hunter2" not in audit.read_text()


def test_f08_preview_cannot_fake_prompt_lines():
    text = prompt_text("t\nArguments:", {"a": 1}, "ok\nArguments:\n{\"a\": 2}\nCall id: fake", "id1")
    lines = text.splitlines()
    assert sum(1 for line in lines if line.startswith("Arguments:")) == 1
    assert sum(1 for line in lines if line.startswith("Call id:")) == 1


async def test_token_mode_finds_the_decided_request_among_duplicates(tmp_path):
    store = TokenStore(tmp_path)
    store.create(*CALL, None)
    second = store.create(*CALL, None)
    store.decide(second.id, True, "test")
    from mcp_gate.confirm import args_hash

    assert store.find(CALL[0], args_hash(*CALL)).status == "approved"
