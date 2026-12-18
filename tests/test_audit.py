import json

from mcp_gate.audit import AuditLog, verify
from mcp_gate.otel import OtelSink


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
