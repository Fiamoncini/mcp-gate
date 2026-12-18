"""Append-only JSONL audit log with a hash chain, plus an optional OpenTelemetry export."""

from __future__ import annotations

import hashlib
import json
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from .sanitize import mask_text, mask_value


class AuditError(RuntimeError):
    """The audit line could not be written."""


def _lines(text: str) -> list[str]:
    # Split on "\n" only. str.splitlines() also splits on U+2028, U+2029, U+0085 and
    # other separators that can sit inside a JSON string.
    return [line for line in text.split("\n") if line]


MAX_ARG_CHARS = 65_536  # a longer string argument is summarised, not stored or scanned
MAX_TEXT_CHARS = 2_000  # preview, before, after
MAX_REASON_CHARS = 1_000


def _bounded(value: Any) -> Any:
    """Replace huge strings before masking, so a giant refused call costs little to log."""
    if isinstance(value, str) and len(value) > MAX_ARG_CHARS:
        digest = hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()[:16]
        return f"[OMITTED: {len(value)} characters, sha256 {digest}]"
    if isinstance(value, int) and not isinstance(value, bool) and value.bit_length() > 63:
        return f"[OMITTED: integer of {value.bit_length()} bits]"  # str() fails past 4300 digits
    if isinstance(value, dict):
        return {k: _bounded(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_bounded(v) for v in value]
    return value


class Sink(Protocol):
    def emit(self, record: dict[str, Any]) -> None: ...


def _digest(line: str) -> str:
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


class AuditLog:
    """Writes one JSON object per line.

    Each record carries `prev`, the SHA-256 of the previous line. Deleting or editing a
    line breaks the chain, which `verify` reports. Cutting lines off the end does not:
    the shorter file is still a valid chain. Someone who can rewrite the whole file can
    rebuild the chain, so this detects accidents and casual edits only.

    `record` raises AuditError when the line cannot be written. The proxy relies on that
    to refuse to forward a call it could not log.
    """

    def __init__(self, path: str | Path | None, extra_sinks: list[Sink] | None = None) -> None:
        self.path = Path(path) if path else None
        self._sinks = extra_sinks or []
        self._lock = threading.Lock()
        self._last = "0" * 64
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if self.path.exists():
                lines = _lines(self.path.read_text(encoding="utf-8"))
                if lines:
                    self._last = _digest(lines[-1])

    def record(
        self,
        *,
        tool: str,
        args: dict[str, Any],
        decision: str,
        reason: str = "",
        approved_by: str | None = None,
        preview: str | None = None,
        before: str | None = None,
        after: str | None = None,
        result: dict[str, Any] | None = None,
        call_id: str | None = None,
    ) -> dict[str, Any]:
        rec: dict[str, Any] = {
            "ts": datetime.now(UTC).isoformat(timespec="milliseconds"),
            "id": call_id or uuid.uuid4().hex[:12],
            "tool": str(tool)[:MAX_REASON_CHARS],
            "args": mask_value(_bounded(args)),
            "decision": decision,
            "reason": mask_text(str(reason)[:MAX_REASON_CHARS]),
            "approved_by": approved_by,
        }
        for key, value in (("preview", preview), ("before", before), ("after", after)):
            if value is not None:
                # Mask a window ten times larger than what is kept, so a secret that
                # straddles the cut is masked before the cut, never half shown.
                rec[key] = mask_text(value[: MAX_TEXT_CHARS * 10])[:MAX_TEXT_CHARS]
        if result is not None:
            rec["result"] = result
        with self._lock:
            rec["prev"] = self._last
            # ASCII only: every line separator a reader might honour is escaped.
            try:
                line = json.dumps(rec, ensure_ascii=True, sort_keys=True, default=repr)
            except (ValueError, TypeError, RecursionError) as exc:
                raise AuditError(f"cannot encode the audit record: {type(exc).__name__}") from exc
            if self.path:
                try:
                    with self.path.open("a", encoding="utf-8", newline="\n") as fh:
                        fh.write(line + "\n")
                except OSError as exc:
                    raise AuditError(f"cannot write the audit log: {type(exc).__name__}") from exc
            self._last = _digest(line)
        for sink in self._sinks:
            try:
                sink.emit(rec)
            except Exception:  # noqa: BLE001 - an observability bug must not break a tool call
                pass
        return rec


def verify(path: str | Path) -> tuple[bool, int, str]:
    """Check the hash chain. Returns (ok, lines_checked, message)."""
    prev = "0" * 64
    count = 0
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return False, 0, f"cannot read the file: {type(exc).__name__}"
    for n, line in enumerate(_lines(text), start=1):
        try:
            rec = json.loads(line)
        except (ValueError, RecursionError):
            return False, count, f"line {n} is not valid JSON"
        if not isinstance(rec, dict) or rec.get("prev") != prev:
            return False, count, f"chain broken at line {n}"
        prev = _digest(line)
        count += 1
    return True, count, "ok"
