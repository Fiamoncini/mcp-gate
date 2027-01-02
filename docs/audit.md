# Audit log

One JSON line per decision:

```json
{"ts":"2026-12-18T16:30:00.120+00:00","id":"3f9c1a2b7d10","tool":"update_customer_phone",
 "args":{"customer_id":2,"phone":"555-0222"},"decision":"confirm_approved",
 "approved_by":"token:cli:alice","before":"{...phone 555-0102...}","after":"{...phone 555-0222...}",
 "result":{"is_error":false,"preview":"{\"ok\": true, ...}"},"prev":"<sha256 of the previous line>"}
```

Decisions: `allow`, `deny`, `confirm_requested`, `confirm_pending`, `confirm_approved`, `confirm_declined`, and `forward`.

- **Fail closed.** Before a call is sent to the server the gate writes a `forward` record with the same id. If that write fails, the call is not sent. The result record follows, and if it cannot be written the error goes to stderr and the result still reaches the client, because the write already happened.
- **Off means off, loudly.** With no `audit.path` and no `--audit`, the gate prints a warning at start-up that nothing will be recorded.
- **Masking.** Arguments pass through secret masking first. A string argument over 64 KB is replaced by its length and a hash, so a huge refused call costs little to log. Lines are ASCII only, so Unicode line separators in a value cannot split a record.
- **Hash chain.** `mcp-gate verify audit.jsonl` checks it. The chain catches an edited, inserted or deleted line. It does not catch lines cut off the end of the file, since a shorter chain is still valid, and it does not stop someone who can rewrite the whole file. Ship the log somewhere else if that matters.

## OpenTelemetry (optional)

`pip install "mcp-gate[otel]"` and set `audit: {otel: true}` or `MCP_GATE_OTEL=1`. Each audit record becomes a span named `mcp_gate.call <tool>` with the tool, decision, approver and result status. Arguments are left out of span attributes on purpose. The gate uses the global tracer provider, so configure the exporter the usual way. Without the extra installed, the package never imports OpenTelemetry.
