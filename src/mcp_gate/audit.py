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


class Sink(Protocol):
    def emit(self, record: dict[str, Any]) -> None: ...


def _digest(line: str) -> str:
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


class AuditLog:
    """Writes one JSON object per line.

    Each record carries `prev`, the SHA-256 of the previous line. Deleting or editing a
    line breaks the chain, which `verify` reports. Someone who can rewrite the whole file
    can rebuild the chain, so this detects accidents and casual edits only.
    """

    def __init__(self, path: str | Path | None, extra_sinks: list[Sink] | None = None) -> None:
        self.path = Path(path) if path else None
        self._sinks = extra_sinks or []
        self._lock = threading.Lock()
        self._last = "0" * 64
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if self.path.exists():
                lines = self.path.read_text(encoding="utf-8").splitlines()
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
            "tool": tool,
            "args": mask_value(args),
            "decision": decision,
            "reason": reason,
            "approved_by": approved_by,
        }
        for key, value in (("preview", preview), ("before", before), ("after", after)):
            if value is not None:
                rec[key] = mask_text(value)[:2000]
        if result is not None:
            rec["result"] = result
        with self._lock:
            rec["prev"] = self._last
            line = json.dumps(rec, ensure_ascii=False, sort_keys=True)
            if self.path:
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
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
    for n, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), start=1):
        rec = json.loads(line)
        if rec.get("prev") != prev:
            return False, count, f"chain broken at line {n}"
        prev = _digest(line)
        count += 1
    return True, count, "ok"
