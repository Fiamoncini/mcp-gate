"""Finding 1: the 2026-07-28 (input_required) approval must be unforgeable, single use and expiring.

These tests talk to the gate the way a raw JSON-RPC client would: they set `input_responses`
and `request_state` themselves instead of letting a person answer a dialog.
"""

from mcp_types import ElicitResult

import mcp_gate_demo.crm_server as crm
from conftest import gate_client
from mcp_gate.confirm import args_hash

CALL = ("update_customer_email", {"customer_id": 3, "email": "n@mail.example"})
YES = {"mcp_gate_approval": ElicitResult(action="accept", content={"approve": True})}


def email():
    return crm.state["customers"]["3"]["email"]


async def _first(c):
    return await c.session.call_tool(*CALL, allow_input_required=True)


async def _answer(c, state):
    return await c.session.call_tool(
        *CALL, input_responses=YES, request_state=state, allow_input_required=True
    )


async def test_f01_mrtr_forged_state_without_a_prompt_is_refused(tmp_path):
    """Anyone can compute SHA-256(tool + args). That must not be enough to approve."""
    async with gate_client(tmp_path) as (c, prompts, *_):
        r = await _answer(c, args_hash(*CALL))
        assert r.is_error
        assert email() == "carla.souza@mail.example"
        assert prompts == []


async def test_f01_mrtr_answer_without_any_state_is_refused(tmp_path):
    async with gate_client(tmp_path) as (c, *_):
        r = await _answer(c, None)
        assert r.is_error and email() == "carla.souza@mail.example"


async def test_f01_mrtr_approval_works_once(tmp_path):
    async with gate_client(tmp_path) as (c, *_):
        first = await _first(c)
        assert first.result_type == "input_required"
        ok = await _answer(c, first.request_state)
        assert not ok.is_error and email() == "n@mail.example"
        crm.state["customers"]["3"]["email"] = "carla.souza@mail.example"
        replay = await _answer(c, first.request_state)
        assert replay.is_error
        assert email() == "carla.souza@mail.example"


async def test_f01_mrtr_approval_expires(tmp_path):
    holder: dict = {}
    async with gate_client(tmp_path, holder=holder) as (c, *_):
        proxy = holder["proxy"]
        now = [1000.0]
        proxy.clock = lambda: now[0]
        first = await _first(c)
        now[0] += proxy.policy.confirm_ttl_seconds + 1
        r = await _answer(c, first.request_state)
        assert r.is_error and email() == "carla.souza@mail.example"


async def test_f01_mrtr_tampered_state_is_refused(tmp_path):
    async with gate_client(tmp_path) as (c, *_):
        first = await _first(c)
        state = first.request_state
        flipped = state[:-1] + ("0" if state[-1] != "0" else "1")
        r = await _answer(c, flipped)
        assert r.is_error and email() == "carla.souza@mail.example"


async def test_f01_mrtr_state_from_another_gate_process_is_refused(tmp_path):
    """The signing key is random per process, so a state minted elsewhere does not verify."""
    async with gate_client(tmp_path / "a") as (c1, *_):
        first = await _first(c1)
    async with gate_client(tmp_path / "b") as (c2, *_):
        r = await _answer(c2, first.request_state)
        assert r.is_error and email() == "carla.souza@mail.example"


async def test_f01_mrtr_garbage_state_is_a_clean_refusal(tmp_path):
    async with gate_client(tmp_path) as (c, *_):
        for state in ["a.1.\u00e9", "x.y.z", "....", "a" * 5000]:
            r = await _answer(c, state)
            assert r.is_error and email() == "carla.souza@mail.example"

