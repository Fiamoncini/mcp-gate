import json

import pytest
from mcp import Client
from mcp_types import ElicitResult

import mcp_gate_demo.crm_server as crm
from conftest import BASE_POLICY, gate_client

MODES = ["legacy", "auto"]  # handshake era (elicitation/create) and 2026-07-28 era (input_required)


def audit_lines(path):
    return [json.loads(x) for x in path.read_text().splitlines()]


async def test_denied_tool_is_hidden_and_refused(tmp_path):
    async with gate_client(tmp_path) as (c, _, audit, _s):
        names = {t.name for t in (await c.list_tools()).tools}
        assert "delete_customer" not in names and "get_customer" in names
        r = await c.call_tool("delete_customer", {"customer_id": 9})
        assert r.is_error and "not allowed" in r.content[0].text
        assert "9" in crm.state["customers"]
        assert audit_lines(audit)[-1]["decision"] == "deny"


async def test_dry_run_argument_is_hidden_from_the_model(tmp_path):
    async with gate_client(tmp_path) as (c, *_):
        tool = next(t for t in (await c.list_tools()).tools if t.name == "update_customer_email")
        assert "dry_run" not in tool.input_schema["properties"]
        assert "person must approve" in tool.description


async def test_allowed_read_is_marked_as_data(tmp_path):
    async with gate_client(tmp_path) as (c, _, audit, _s):
        r = await c.call_tool("get_customer", {"customer_id": 3})
        text = r.content[0].text
        assert "untrusted data" in text and "Carla" in text
        assert r.structured_content is None
        assert audit_lines(audit)[-1]["approved_by"] == "policy"


@pytest.mark.parametrize("mode", MODES)
async def test_confirmed_write_runs_after_a_yes(tmp_path, mode):
    async with gate_client(tmp_path, mode=mode) as (c, prompts, audit, _s):
        r = await c.call_tool("update_customer_email", {"customer_id": 3, "email": "n@mail.example"})
        assert not r.is_error
        assert crm.state["customers"]["3"]["email"] == "n@mail.example"
        assert len(prompts) == 1
        assert "dry run" in prompts[0] and "carla.souza@mail.example" in prompts[0]  # the preview
        rec = audit_lines(audit)[-1]
        assert rec["decision"] == "confirm_approved" and rec["approved_by"].startswith("elicitation")
        assert "carla.souza@mail.example" in rec["before"] and "n@mail.example" in rec["after"]


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("answer", [False, "decline"])
async def test_declined_write_does_not_run(tmp_path, mode, answer):
    async with gate_client(tmp_path, answer=answer, mode=mode) as (c, prompts, audit, _s):
        r = await c.call_tool("update_customer_email", {"customer_id": 3, "email": "n@mail.example"})
        assert r.is_error and "not approved" in r.content[0].text
        assert crm.state["customers"]["3"]["email"] == "carla.souza@mail.example"
        assert audit_lines(audit)[-1]["decision"] == "confirm_declined"


@pytest.mark.parametrize("mode", MODES)
async def test_accept_with_empty_content_is_a_refusal(tmp_path, mode):
    async def blind_accept(ctx, params):
        return ElicitResult(action="accept")  # a client that clicks through without a form

    async with gate_client(tmp_path, mode=mode, elicitation_callback=blind_accept) as (c, *_):
        r = await c.call_tool("update_customer_email", {"customer_id": 3, "email": "n@mail.example"})
        assert r.is_error
        assert crm.state["customers"]["3"]["email"] == "carla.souza@mail.example"


async def test_argument_constraint_blocks_before_any_prompt(tmp_path):
    async with gate_client(tmp_path) as (c, prompts, audit, _s):
        r = await c.call_tool(
            "update_customer_email", {"customer_id": 3, "email": "attacker@evil.example"}
        )
        assert r.is_error and "does not match" in r.content[0].text
        assert prompts == []
        r = await c.call_tool("issue_refund", {"customer_id": 3, "amount": 900})
        assert r.is_error and "maximum" in r.content[0].text


async def test_unlisted_extra_argument_is_refused(tmp_path):
    async with gate_client(tmp_path) as (c, prompts, *_):
        r = await c.call_tool("issue_refund", {"customer_id": 3, "amount": 5, "reason": "x"})
        assert r.is_error and "unexpected" in r.content[0].text


async def test_model_cannot_switch_the_dry_run_off_or_on(tmp_path):
    async with gate_client(tmp_path, answer=False) as (c, prompts, *_):
        # Passing dry_run=False must not skip the confirmation.
        r = await c.call_tool("issue_refund", {"customer_id": 3, "amount": 5, "dry_run": False})
        assert r.is_error and crm.state["refunds"] == [] and len(prompts) == 1
    async with gate_client(tmp_path) as (c, prompts, *_):
        # Passing dry_run=True must not fake a preview: the approved call is a real one.
        r = await c.call_tool("issue_refund", {"customer_id": 3, "amount": 5, "dry_run": True})
        assert not r.is_error and crm.state["refunds"] == [{"customer_id": 3, "amount": 5}]


async def test_rate_limit_stops_a_loop(tmp_path):
    async with gate_client(tmp_path) as (c, *_):
        for _ in range(2):
            assert not (await c.call_tool("issue_refund", {"customer_id": 3, "amount": 5})).is_error
        r = await c.call_tool("issue_refund", {"customer_id": 3, "amount": 5})
        assert r.is_error and "rate limit" in r.content[0].text
        assert len(crm.state["refunds"]) == 2


async def test_secrets_in_arguments_never_reach_the_audit_file(tmp_path):
    secret = "hunter2-" + "not-a-real-password"
    async with gate_client(tmp_path) as (c, _, audit, _s):
        await c.call_tool("add_note", {"customer_id": 3, "text": f"password={secret}"})
        assert secret not in audit.read_text()


async def test_downstream_secret_is_masked_in_output(tmp_path):
    key = "AK" + "IA" + "ABCDEFGHIJKLMNOP"
    crm.state["customers"]["3"]["notes"] = f"aws key {key}"
    async with gate_client(tmp_path) as (c, *_):
        r = await c.call_tool("get_customer", {"customer_id": 3})
        assert key not in r.content[0].text and "REDACTED" in r.content[0].text


async def test_mrtr_retry_for_a_different_call_is_refused(tmp_path):
    """An approval for call A must not authorize call B (2026-07-28 flow)."""
    async with gate_client(tmp_path) as (c, *_):
        first = await c.session.call_tool(
            "update_customer_email", {"customer_id": 3, "email": "a@mail.example"},
            allow_input_required=True,
        )
        assert first.result_type == "input_required"
        answer = {"mcp_gate_approval": ElicitResult(action="accept", content={"approve": True})}
        second = await c.session.call_tool(
            "update_customer_email", {"customer_id": 3, "email": "b@mail.example"},
            input_responses=answer, request_state=first.request_state,
            allow_input_required=True,
        )
        assert second.is_error and "changed after approval" in second.content[0].text
        assert crm.state["customers"]["3"]["email"] == "carla.souza@mail.example"


async def test_forced_elicit_mode_without_client_support_declines(tmp_path):
    from mcp_gate.audit import AuditLog
    from mcp_gate.policy import parse_policy
    from mcp_gate.proxy import ClientDownstream, GateProxy, build_server

    policy = {**BASE_POLICY, "confirm": {"mode": "elicit"}}
    async with Client(crm.mcp) as down:
        proxy = GateProxy(parse_policy(policy), ClientDownstream(down), AuditLog(None), None)
        async with Client(build_server(proxy), mode="legacy") as c:  # no elicitation capability
            r = await c.call_tool("update_customer_email", {"customer_id": 3, "email": "n@mail.example"})
            assert r.is_error and "no way to ask" in r.content[0].text
