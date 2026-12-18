"""Optional OpenTelemetry export of audit records as spans.

Off by default. Needs `pip install "mcp-gate[otel]"`. The rest of the package never
imports this module unless the policy or the environment asks for it.

The gate uses the global tracer provider. Configure the exporter (OTLP, console) in
your own process or with the standard OTEL_* environment variables and the
opentelemetry-instrument launcher. The gate does not choose an endpoint.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any


class OtelSink:
    def __init__(self, tracer: Any = None) -> None:
        if tracer is None:
            try:
                from opentelemetry import trace
            except ImportError as exc:  # pragma: no cover - message only
                raise RuntimeError(
                    "OpenTelemetry export needs the optional extra: pip install 'mcp-gate[otel]'"
                ) from exc
            tracer = trace.get_tracer("mcp_gate")
        self._tracer = tracer

    def emit(self, record: dict[str, Any]) -> None:
        end_ns = int(datetime.fromisoformat(record["ts"]).timestamp() * 1e9)
        span = self._tracer.start_span(f"mcp_gate.call {record['tool']}", start_time=end_ns)
        span.set_attribute("mcp_gate.tool", record["tool"])
        span.set_attribute("mcp_gate.decision", record["decision"])
        span.set_attribute("mcp_gate.call_id", record["id"])
        if record.get("approved_by"):
            span.set_attribute("mcp_gate.approved_by", record["approved_by"])
        if record.get("reason"):
            span.set_attribute("mcp_gate.reason", record["reason"])
        result = record.get("result")
        if result is not None:
            span.set_attribute("mcp_gate.result.is_error", bool(result.get("is_error")))
        # Arguments are already masked by the audit log. Keep them out of span attributes
        # by default: telemetry backends are often wider open than the audit file.
        span.end(end_time=end_ns)
