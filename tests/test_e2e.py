"""End to end: the real command line, real subprocesses, real transports."""

import asyncio
import socket
import sys

import httpx
from mcp import Client, StdioServerParameters

POLICY = """
version: 1
default: deny
output: {mark: datamark, mask_secrets: true}
tools:
  get_customer: {action: allow}
  update_customer_phone:
    action: confirm
    dry_run: {arg: dry_run}
    args: {customer_id: {min: 1, max: 9}, phone: {regex: '[0-9]{3}-[0-9]{4}'}}
"""


def gate_params(tmp_path, *extra):
    pol = tmp_path / "policy.yaml"
    pol.write_text(POLICY, encoding="utf-8")
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "mcp_gate.cli", "run", "--policy", str(pol),
              "--audit", str(tmp_path / "audit.jsonl"), "--state-dir", str(tmp_path / "st"),
              *extra, "--", sys.executable, "-m", "mcp_gate_demo.crm_server"],
    )


async def test_stdio_gate_in_front_of_a_stdio_server(tmp_path):
    async with Client(gate_params(tmp_path)) as c:
        names = {t.name for t in (await c.list_tools()).tools}
        assert names == {"get_customer", "update_customer_phone"}
        r = await c.call_tool("get_customer", {"customer_id": 2})
        assert "Bruno" in r.content[0].text and "untrusted data" in r.content[0].text
        r = await c.call_tool("delete_customer", {"customer_id": 2})
        assert r.is_error
    assert (tmp_path / "audit.jsonl").read_text().count("\n") >= 2


async def test_stdio_confirmation_through_the_real_transport(tmp_path):
    from mcp_types import ElicitResult

    async def yes(ctx, params):
        return ElicitResult(action="accept", content={"approve": True})

    async with Client(gate_params(tmp_path), elicitation_callback=yes) as c:
        r = await c.call_tool("update_customer_phone", {"customer_id": 2, "phone": "555-0999"})
        assert not r.is_error
    async with Client(gate_params(tmp_path)) as c:  # no elicitation support: token fallback
        r = await c.call_tool("update_customer_phone", {"customer_id": 2, "phone": "555-0999"})
        assert r.is_error and "Request id" in r.content[0].text


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def test_http_transport(tmp_path):
    port = _free_port()
    params = gate_params(tmp_path, "--transport", "http", "--port", str(port))
    proc = await asyncio.create_subprocess_exec(
        params.command, *params.args, stderr=asyncio.subprocess.PIPE
    )
    try:
        url = f"http://127.0.0.1:{port}/mcp"
        for _ in range(60):
            try:
                async with Client(url) as c:
                    r = await c.call_tool("get_customer", {"customer_id": 3})
                    assert "Carla" in r.content[0].text
                    break
            except Exception:  # noqa: BLE001 - the server is still starting
                await asyncio.sleep(0.5)
        else:
            raise AssertionError("gate did not answer over HTTP")
        # DNS rebinding: a web page that resolves its own name to 127.0.0.1 sends its own
        # Host and Origin. The SDK checks both when the bind address is loopback.
        init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-11-25", "capabilities": {},
            "clientInfo": {"name": "t", "version": "0"}}}
        headers = {"accept": "application/json, text/event-stream", "content-type": "application/json"}
        async with httpx.AsyncClient() as h:
            bad_host = await h.post(url, json=init, headers={**headers, "host": f"evil.example:{port}"})
            assert bad_host.status_code == 421
            bad_origin = await h.post(url, json=init, headers={**headers, "origin": "http://evil.example"})
            assert bad_origin.status_code == 403
    finally:
        proc.terminate()  # our own child, closed by the handle we hold
        await proc.wait()


def test_non_loopback_bind_checks_host_and_warns():
    from mcp_gate.cli import startup_warnings, transport_security
    from mcp_gate.policy import parse_policy

    assert transport_security("127.0.0.1") is None  # the SDK protects loopback by itself
    sec = transport_security("gate.example")
    assert sec.enable_dns_rebinding_protection and "gate.example:*" in sec.allowed_hosts
    warnings = startup_warnings(parse_policy({}), "a.jsonl", host="0.0.0.0", transport="http")
    assert any("no authentication" in w for w in warnings)


def test_wildcard_bind_needs_an_allowed_host():
    import pytest

    from mcp_gate.cli import transport_security

    with pytest.raises(SystemExit):
        transport_security("0.0.0.0")
    sec = transport_security("0.0.0.0", ["gate.example", "10.1.2.3:8765"])
    assert "gate.example" in sec.allowed_hosts and "gate.example:*" in sec.allowed_hosts
    assert "10.1.2.3:8765" in sec.allowed_hosts
    v6 = transport_security("fd00::1")
    assert "[fd00::1]:*" in v6.allowed_hosts
