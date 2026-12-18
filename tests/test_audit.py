import json

import pytest

from conftest import SlowDownstream, call, ctx
from mcp_gate.audit import AuditLog, verify
from mcp_gate.otel import OtelSink
from mcp_gate.policy import parse_policy
from mcp_gate.proxy import GateProxy


def test_args_are_masked_and_chain_verifies(tmp_path):
    p = tmp_path / "a.jsonl"
    log = AuditLog(p)
    log.record(tool="t", args={"password": "hunter2", "x": 1}, decision="allow", approved_by="policy")
    log.record(tool="t", args={}, decision="deny", reason="no")
    lines = p.read_text().splitlines()
    first = json.loads(lines[0])
    assert first["args"]["password"] == "[REDACTED]" and first["args"]["x"] == 1
    assert verify(p) == (True, 2, "ok")


def test_tampering_breaks_the_chain(tmp_path):
    p = tmp_path / "a.jsonl"
    log = AuditLog(p)
    for i in range(3):
        log.record(tool=f"t{i}", args={}, decision="allow")
    lines = p.read_text().splitlines()
    p.write_text("\n".join([lines[0], lines[2]]) + "\n")  # drop the middle line
    ok, _, msg = verify(p)
    assert not ok and "line 2" in msg


def test_chain_continues_after_restart(tmp_path):
    p = tmp_path / "a.jsonl"
    AuditLog(p).record(tool="a", args={}, decision="allow")
    AuditLog(p).record(tool="b", args={}, decision="allow")
    assert verify(p)[0]


def test_otel_sink_makes_a_span(tmp_path):
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    log = AuditLog(None, [OtelSink(provider.get_tracer("test"))])
    log.record(tool="issue_refund", args={"amount": 5}, decision="confirm_approved",
               approved_by="elicitation", result={"is_error": False})
    (span,) = exporter.get_finished_spans()
    assert span.name == "mcp_gate.call issue_refund"
    assert span.attributes["mcp_gate.decision"] == "confirm_approved"
    assert span.attributes["mcp_gate.approved_by"] == "elicitation"
    assert "amount" not in str(dict(span.attributes))  # arguments stay out of spans


# --- review findings ---------------------------------------------------------------

SEPARATORS = ["\u2028", "\u2029", "\u0085", "\x0b", "\x0c", "\x1c", "\r"]


@pytest.mark.parametrize("sep", SEPARATORS)
def test_f05_line_separators_in_values_do_not_break_the_chain(tmp_path, sep):
    p = tmp_path / "a.jsonl"
    log = AuditLog(p)
    log.record(tool=f"t{sep}x", args={"note": f"a{sep}b"}, decision="allow")
    log.record(tool="t", args={}, decision="allow")
    assert verify(p) == (True, 2, "ok")
    AuditLog(p).record(tool="after-restart", args={"v": sep}, decision="allow")
    assert verify(p) == (True, 3, "ok")
    assert p.read_bytes().count(b"\n") == 3


def test_f05_verify_reports_a_damaged_line_instead_of_crashing(tmp_path):
    p = tmp_path / "a.jsonl"
    AuditLog(p).record(tool="t", args={}, decision="allow")
    with p.open("a", encoding="utf-8") as fh:
        fh.write("{not json\n")
    ok, n, msg = verify(p)
    assert not ok and n == 1 and "line 2" in msg


def _proxy(tmp_path, tool):
    down = SlowDownstream(0)
    log = AuditLog(tmp_path / "audit.jsonl")
    return GateProxy(parse_policy({"tools": {"w": tool}}), down, log), down, log


async def test_f10_no_forwarding_when_the_audit_log_cannot_be_written(tmp_path):
    proxy, down, log = _proxy(tmp_path, {"action": "allow"})
    log.path = tmp_path  # a directory: every write fails
    r = await proxy.call_tool(ctx(), call())
    assert r.is_error and "audit" in r.content[0].text
    assert down.writes == 0


async def test_f10_intent_is_logged_before_the_call_is_forwarded(tmp_path):
    proxy, down, log = _proxy(tmp_path, {"action": "allow"})
    seen = []
    down.on_call = lambda _a: seen.append(log.path.read_text(encoding="utf-8"))
    r = await proxy.call_tool(ctx(), call())
    assert not r.is_error
    intent = json.loads(seen[0].splitlines()[-1])
    assert intent["decision"] == "forward" and intent["approved_by"] == "policy"
    final = json.loads(log.path.read_text(encoding="utf-8").splitlines()[-1])
    assert final["decision"] == "allow" and final["id"] == intent["id"]


async def test_f10_a_refusal_still_refuses_when_the_audit_log_fails(tmp_path):
    proxy, down, log = _proxy(tmp_path, {"action": "deny"})
    log.path = tmp_path
    r = await proxy.call_tool(ctx(), call())
    assert r.is_error and down.writes == 0


def test_f10_startup_warns_loudly_when_audit_is_off():
    from mcp_gate.cli import startup_warnings

    warnings = startup_warnings(parse_policy({}), audit_path=None, host="127.0.0.1", transport="stdio")
    assert any("AUDIT LOG IS OFF" in w for w in warnings)
    assert startup_warnings(parse_policy({}), audit_path="a.jsonl", host="127.0.0.1", transport="stdio") == []


def test_f09_a_huge_refused_argument_is_logged_quickly_and_briefly(tmp_path):
    import time

    p = tmp_path / "a.jsonl"
    t0 = time.perf_counter()
    AuditLog(p).record(tool="t", args={"body": "a-" * 5_000_000}, decision="deny")
    assert time.perf_counter() - t0 < 1.0
    rec = json.loads(p.read_text())
    assert rec["args"]["body"].startswith("[OMITTED: 10000000 characters")


def test_audit_never_raises_anything_but_audit_error(tmp_path):
    from mcp_gate.audit import AuditError

    log = AuditLog(tmp_path / "a.jsonl")
    try:
        log.record(tool="t", args={"n": 10**5000}, decision="deny", reason="x" * 10_000)
    except AuditError:
        pass
    rec = json.loads((tmp_path / "a.jsonl").read_text().splitlines()[-1])
    assert len(rec["reason"]) <= 1_000


def test_verify_reports_unreadable_files(tmp_path):
    p = tmp_path / "a.jsonl"
    p.write_bytes(b"\xff\xfe\x00garbage")
    assert verify(p)[0] is False
    assert verify(tmp_path / "missing.jsonl")[0] is False
