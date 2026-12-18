"""Command line: run the gate, approve pending calls, verify an audit log."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

from .audit import AuditLog, verify
from .confirm import TokenStore, one_line, quoted, show_args
from .policy import PolicyError, load_policy
from .proxy import ClientDownstream, GateProxy, build_server
from .sanitize import non_ascii_note, safe_for_terminal


def default_state_dir() -> Path:
    return Path(os.environ.get("MCP_GATE_HOME", Path.home() / ".mcp-gate"))


def _log(msg: str) -> None:
    print(f"mcp-gate: {msg}", file=sys.stderr, flush=True)


LOOPBACK = ("127.0.0.1", "localhost", "::1")


def startup_warnings(policy, audit_path, host: str, transport: str) -> list[str]:
    """Things an operator must not miss. Printed to stderr at start-up."""
    out = []
    if not audit_path:
        out.append(
            "WARNING: THE AUDIT LOG IS OFF. No decision will be recorded. "
            "Set audit.path in the policy or pass --audit."
        )
    if transport == "http" and host not in LOOPBACK:
        out.append(
            f"WARNING: listening on {host}, which is not loopback. The gate has no authentication: "
            "anyone who can reach this port is a client, and a client can answer its own "
            "approval prompts. Put an authenticating proxy in front, or bind to 127.0.0.1."
        )
    return out


WILDCARD = ("0.0.0.0", "::", "")


def transport_security(host: str, allowed_hosts: list[str] | None = None):
    """Host and Origin checks against DNS rebinding.

    For a loopback bind the SDK turns them on by itself. For any other bind the SDK leaves
    them off, so the gate turns them on: the bind address plus each --allowed-host, with
    and without a port. A wildcard bind has no name of its own, so it needs --allowed-host.
    """
    if host in LOOPBACK and not allowed_hosts:
        return None
    from mcp.server.transport_security import TransportSecuritySettings

    names = list(allowed_hosts or [])
    if host not in WILDCARD:
        names.append(host)
    if not names:
        raise SystemExit(
            f"mcp-gate: binding to {host or 'all interfaces'} needs --allowed-host with the "
            "name or address clients use, so the Host header can be checked"
        )
    hosts, origins = [], []
    for name in names:
        if ":" in name and not name.startswith("[") and name.count(":") > 1:
            name = f"[{name}]"  # a bare IPv6 address
        hosts.append(name)
        if not name.rsplit("]", 1)[-1].count(":"):  # no port given: allow any
            hosts.append(f"{name}:*")
            origins += [f"http://{name}:*", f"https://{name}:*", f"http://{name}", f"https://{name}"]
        else:
            origins += [f"http://{name}", f"https://{name}"]
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True, allowed_hosts=hosts, allowed_origins=origins
    )


async def serve(args: argparse.Namespace) -> None:
    from mcp import Client, StdioServerParameters

    policy = load_policy(args.policy)
    sinks = []
    if policy.audit_otel or os.environ.get("MCP_GATE_OTEL") == "1":
        from .otel import OtelSink

        sinks.append(OtelSink())
    audit_path = args.audit or policy.audit_path
    audit = AuditLog(audit_path, sinks)
    for warning in startup_warnings(policy, audit_path, args.host, args.transport):
        _log(warning)
    store = TokenStore(args.state_dir or default_state_dir(), policy.confirm_ttl_seconds)

    if args.upstream_url:
        target = args.upstream_url
    else:
        if not args.command:
            raise SystemExit("give the downstream server after '--', or use --upstream-url")
        target = StdioServerParameters(command=args.command[0], args=args.command[1:])

    async with Client(target) as client:
        proxy = GateProxy(policy, ClientDownstream(client), audit, store)
        server = build_server(proxy)
        _log(f"policy {args.policy} loaded, {len(policy.tools)} tool rule(s), default={policy.default}")
        if args.transport == "stdio":
            from mcp.server.stdio import stdio_server

            async with stdio_server() as (read, write):
                await server.run(read, write, server.create_initialization_options())
        else:
            import uvicorn

            app = server.streamable_http_app(
                host=args.host,
                transport_security=transport_security(args.host, args.allowed_host),
            )
            config = uvicorn.Config(app, host=args.host, port=args.port, log_level="warning")
            _log(f"listening on http://{args.host}:{args.port}/mcp")
            await uvicorn.Server(config).serve()


def render_pending(p) -> str:
    """What the person reads before typing yes. Nothing from the server or the model reaches
    the terminal unescaped: an ANSI sequence in a preview could erase or rewrite the lines
    above it."""
    lines = [
        f"Request {p.id}  tool: {one_line(p.tool)}",
        "Arguments (exact):",
        show_args(p.args),
    ]
    if p.preview:
        lines += ["Preview from the server (dry run):", quoted(p.preview)]
    else:
        lines.append("Preview: none (no dry run for this tool)")
    note = non_ascii_note(json.dumps(p.args, ensure_ascii=False))
    if note:
        lines.append(note)
    return safe_for_terminal("\n".join(lines))


def approve_command(
    store: TokenStore, pid: str, approve: bool, *, is_tty: bool, ask=input, out=print
) -> int:
    """Approve or deny a pending request. Needs a person at a terminal.

    The TTY check does not stop a determined agent with a shell (it can open a pseudo
    terminal). It stops the common case: an agent that runs `mcp-gate approve` as a
    plain subprocess with piped input. See DESIGN.md section 4.
    """
    if not is_tty:
        out("refused: approving needs an interactive terminal (stdin and stdout must be a TTY).")
        return 2
    p = store.get(pid)
    if p is None or p.status != "pending":
        out(f"no pending request {pid} (it may have expired or been decided)")
        return 1
    out(render_pending(p))
    verb = "Approve" if approve else "Deny"
    answer = ask(f"{verb} this call? Type 'yes' to confirm: ").strip().lower()
    if answer != "yes":
        out("nothing changed")
        return 1
    by = os.environ.get("USERNAME") or os.environ.get("USER") or "human"
    store.decide(pid, approve, f"cli:{by}")
    out("approved" if approve else "denied")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcp-gate", description="Policy and confirmation proxy for MCP.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    run = sub.add_parser("run", help="run the gate in front of a downstream MCP server")
    run.add_argument("--policy", required=True, help="path to the YAML policy")
    run.add_argument("--transport", choices=["stdio", "http"], default="stdio")
    run.add_argument("--host", default="127.0.0.1")
    run.add_argument("--port", type=int, default=8765)
    run.add_argument(
        "--allowed-host", action="append", default=[],
        help="Host header value clients use (repeatable). Needed for a 0.0.0.0 bind.",
    )
    run.add_argument("--upstream-url", help="downstream server URL (streamable HTTP)")
    run.add_argument("--audit", help="audit log path (overrides the policy)")
    run.add_argument("--state-dir", help="where token-mode requests are stored")
    run.add_argument("command", nargs="*", help="downstream command, after '--'")

    for name in ("approve", "deny"):
        p = sub.add_parser(name, help=f"{name} a pending request (needs a terminal)")
        p.add_argument("id")
        p.add_argument("--state-dir")
    pend = sub.add_parser("pending", help="list requests waiting for a person")
    pend.add_argument("--state-dir")
    ver = sub.add_parser("verify", help="check the hash chain of an audit log")
    ver.add_argument("path")

    args = parser.parse_args(argv)

    if args.cmd == "run":
        try:
            asyncio.run(serve(args))
        except PolicyError as exc:
            _log(f"policy error: {exc}")
            return 2
        except KeyboardInterrupt:
            return 0
        return 0
    if args.cmd in ("approve", "deny"):
        store = TokenStore(args.state_dir or default_state_dir())
        tty = sys.stdin.isatty() and sys.stdout.isatty()
        return approve_command(store, args.id, args.cmd == "approve", is_tty=tty)
    if args.cmd == "pending":
        store = TokenStore(args.state_dir or default_state_dir())
        items = store.list_pending()
        if not items:
            print("nothing pending")
        for p in items:
            print(safe_for_terminal(f"{p.id}  {p.tool}"))
        return 0
    if args.cmd == "verify":
        ok, n, msg = verify(args.path)
        print(f"{'OK' if ok else 'FAILED'}: {n} line(s) checked, {msg}")
        return 0 if ok else 1
    return 1


if __name__ == "__main__":
    sys.exit(main())
