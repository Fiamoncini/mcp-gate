"""When the question or the preview goes wrong, the call does not pass and a record is left."""

import asyncio
import json

import mcp_gate_demo.crm_server as crm
from conftest import BASE_POLICY, gate_client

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
