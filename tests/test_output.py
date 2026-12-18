"""Finding 6 (masking of non-text output) and the dry run schema check."""

import mcp_types as types

from conftest import ctx
from mcp_gate.audit import AuditLog
from mcp_gate.policy import parse_policy
from mcp_gate.proxy import GateProxy

KEY = "AK" + "IA" + "ABCDEFGHIJKLMNOP"


class RichDownstream:
    """Returns every kind of content block, each with a secret in it."""

    def __init__(self, schema=None) -> None:
        self.calls = []
        self.schema = schema or {"type": "object", "properties": {"dry_run": {"type": "boolean"}}}

    async def list_tools(self):
        return [types.Tool(name="r", input_schema=self.schema)]

    async def call_tool(self, name, arguments):
        self.calls.append(arguments)
        return types.CallToolResult(
            content=[
                types.TextContent(type="text", text=f"text {KEY}"),
                types.EmbeddedResource(
                    type="resource",
                    resource=types.TextResourceContents(uri="file:///a.txt", text=f"resource {KEY}"),
                ),
                types.ResourceLink(
                    type="resource_link", uri="file:///b.txt", name="b", description=f"link {KEY}"
                ),
            ],
            structured_content={"nested": {"list": [f"structured {KEY}"]}, "password": "hunter2"},
        )


def gate(mark="off", tool=None, down=None):
    policy = parse_policy(
        {"tools": {"r": tool or {"action": "allow"}}, "output": {"mark": mark, "mask_secrets": True}}
    )
    down = down or RichDownstream()
    return GateProxy(policy, down, AuditLog(None)), down


def call():
    return types.CallToolRequestParams(name="r", arguments={})


async def test_f06_structured_content_is_masked_when_marking_is_off():
    proxy, _ = gate("off")
    r = await proxy.call_tool(ctx(), call())
    assert r.structured_content is not None
    assert KEY not in str(r.structured_content) and "hunter2" not in str(r.structured_content)


async def test_f06_embedded_text_resources_and_links_are_masked():
    proxy, _ = gate("off")
    r = await proxy.call_tool(ctx(), call())
    assert KEY not in r.model_dump_json()


async def test_f06_embedded_text_resources_are_marked_as_data():
    proxy, _ = gate("delimit")
    r = await proxy.call_tool(ctx(), call())
    embedded = r.content[1]
    assert "untrusted data" in embedded.resource.text and KEY not in embedded.resource.text
    assert r.structured_content is None


async def test_dry_run_tool_without_that_argument_is_hidden_and_refused():
    """If the policy names a dry run argument the server does not declare, the 'preview' could be
    a real write. Fail closed: the tool is not offered and calls are refused."""
    down = RichDownstream(schema={"type": "object", "properties": {}})
    proxy, _ = gate(tool={"action": "confirm", "dry_run": {"arg": "dry_run"}}, down=down)
    assert (await proxy.list_tools(None, None)).tools == []
    r = await proxy.call_tool(ctx(), call())
    assert r.is_error and "dry_run" in r.content[0].text
    assert down.calls == []


async def test_missing_dry_run_tool_does_not_relist_on_every_call():
    down = RichDownstream()
    listed = []
    orig = down.list_tools

    async def counting():
        listed.append(1)
        return await orig()

    down.list_tools = counting
    policy = parse_policy({"tools": {"ghost": {"action": "confirm", "dry_run": {"arg": "dry_run"}}}})
    proxy = GateProxy(policy, down, AuditLog(None))
    for _ in range(5):
        r = await proxy.call_tool(ctx(), types.CallToolRequestParams(name="ghost", arguments={}))
        assert r.is_error
    assert len(listed) == 1


async def test_dry_run_argument_must_be_boolean():
    down = RichDownstream(schema={"type": "object", "properties": {"dry_run": {"type": "string"}}})
    proxy, _ = gate(tool={"action": "confirm", "dry_run": {"arg": "dry_run"}}, down=down)
    r = await proxy.call_tool(ctx(), call())
    assert r.is_error and down.calls == []


async def test_dry_run_tool_that_declares_the_argument_is_offered():
    proxy, _ = gate(tool={"action": "allow", "dry_run": {"arg": "dry_run"}})
    (tool,) = (await proxy.list_tools(None, None)).tools
    assert "dry_run" not in tool.input_schema["properties"]


async def test_resource_link_description_is_marked_as_data():
    proxy, _ = gate("datamark")
    r = await proxy.call_tool(ctx(), call())
    link = r.content[2]
    assert "untrusted data" in link.description and KEY not in link.description
