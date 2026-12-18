"""End to end: the real command line, real subprocesses, real transports."""

import asyncio
import socket
import sys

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
                    return
            except Exception:  # noqa: BLE001 - the server is still starting
                await asyncio.sleep(0.5)
        raise AssertionError("gate did not answer over HTTP")
    finally:
        proc.terminate()  # our own child, closed by the handle we hold
        await proc.wait()
