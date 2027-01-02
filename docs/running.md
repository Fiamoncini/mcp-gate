# Running the gate

## What the gate does

- A YAML policy per tool: `allow`, `deny` or `confirm`, with argument rules (regex, range, list, length) and a rate limit.
- A real human confirmation on writes, through MCP elicitation when the client supports it, and an approval from a terminal when it does not.
- A dry run preview from the server shown before the question is asked. The gate controls the `dry_run` flag, so the model cannot skip it.
- A JSONL audit log with secrets masked, a before and after snapshot, and a hash chain. A call is not forwarded unless its record was written first. Optional OpenTelemetry spans.
- Tool output marked as untrusted data (spotlighting) with optional secret masking.
- An evaluation harness: 40 indirect prompt injection scenarios against a fake CRM, a real model and a real agent loop, with and without the gate, plus a scripted replay of hostile calls.

## Stdio

```bash
pip install -e .            # from a clone; needs Python 3.12+
mcp-gate run --policy examples/crm-policy.yaml -- mcp-gate-demo-crm
```

That starts the gate on stdio in front of the demo CRM. To use it from Claude Code, copy [`examples/claude-code/.mcp.json`](../examples/claude-code/.mcp.json) into your project, or:

```bash
claude mcp add crm-gated -- mcp-gate run --policy examples/crm-policy.yaml -- mcp-gate-demo-crm
```

## Streamable HTTP

In front of a server that is already running:

```bash
mcp-gate run --policy my-policy.yaml --transport http --port 8765 --upstream-url http://127.0.0.1:9000/mcp
```

Over HTTP the gate has no authentication. On a loopback address the SDK checks the `Host` and `Origin` headers, which stops DNS rebinding from a web page, but any local process that can reach the port is a client. Prefer stdio. If you bind to another address the gate also checks `Host` against that address and any `--allowed-host` you pass, and prints a warning at start-up. A `0.0.0.0` bind has no name to check, so it refuses to start without `--allowed-host`.

## Tests and linter

```bash
pip install -e ".[dev]"
pytest -q
ruff check .
```

## Layout

```
src/mcp_gate/        the gate: policy, ratelimit, sanitize, confirm, audit, otel, proxy, cli
src/mcp_gate_demo/   the fake CRM server
eval/                scenarios, agent loop, runner, report, policies, results
tests/               pytest, including stdio and HTTP end to end
examples/            a policy for the CRM and a Claude Code config
docs/                the detail behind the README
DESIGN.md            decisions and threat model
SECURITY.md          how to report a problem
```
