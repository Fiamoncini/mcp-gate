"""Human confirmation: the pieces that do not depend on the MCP transport.

Three ways to get a yes from a person live in the proxy (mrtr, elicit, token). This
module holds what they share: how a call is hashed, how the prompt reads, how an
elicitation answer is judged, and the file-backed store for token mode.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .sanitize import mask_value


def canonical_args(args: dict[str, Any]) -> str:
    return json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def args_hash(tool: str, args: dict[str, Any]) -> str:
    """SHA-256 over the tool name and the canonical arguments."""
    return hashlib.sha256(f"{tool}\n{canonical_args(args)}".encode()).hexdigest()


def prompt_text(tool: str, args: dict[str, Any], preview: str | None, call_id: str) -> str:
    shown = json.dumps(mask_value(args), indent=2, ensure_ascii=False, sort_keys=True)
    lines = [
        "mcp-gate: an AI agent wants to run a write tool.",
        f"Tool: {tool}",
        f"Arguments:\n{shown}",
    ]
    if preview:
        lines.append(f"Preview from the server (dry run):\n{preview[:1500]}")
    else:
        lines.append("Preview: none (this tool has no dry run)")
    lines.append(f"Call id: {call_id}")
    return "\n".join(lines)


APPROVAL_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "approve": {
            "type": "boolean",
            "title": "Run this call",
            "description": "Tick to approve and press Accept. Decline refuses the call.",
            "default": False,
        }
    },
    "required": ["approve"],
}


def elicitation_says_yes(action: str, content: dict[str, Any] | None) -> bool:
    """Fail closed. Only an explicit `approve: true` inside an accepted form counts.

    A client that accepts without showing anything returns no content, which is a no.
    """
    return action == "accept" and bool(content) and content.get("approve") is True


# --- token mode -------------------------------------------------------------------


@dataclass
class Pending:
    id: str
    tool: str
    args_hash: str
    args: dict[str, Any]
    preview: str | None
    created: float
    expires: float
    status: str  # pending | approved | denied
    decided_by: str | None = None


class TokenStore:
    """One JSON file per request in a state directory.

    The id is public. It is not a secret and does not need to be. What makes an
    approval valid is that a person wrote it through the CLI on a terminal, and that it
    is tied to one (tool, argument hash) pair, expires, and is deleted when used.
    """

    def __init__(self, state_dir: str | Path, ttl_seconds: int = 300) -> None:
        self.dir = Path(state_dir) / "pending"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.ttl = ttl_seconds

    def _path(self, pid: str) -> Path:
        return self.dir / f"{pid}.json"

    def _load(self, path: Path) -> Pending | None:
        try:
            return Pending(**json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError, TypeError):
            return None

    def _save(self, p: Pending) -> None:
        tmp = self._path(p.id).with_suffix(".tmp")
        tmp.write_text(json.dumps(p.__dict__), encoding="utf-8")
        os.replace(tmp, self._path(p.id))

    def find(self, tool: str, ahash: str) -> Pending | None:
        now = time.time()
        for path in self.dir.glob("*.json"):
            p = self._load(path)
            if p and p.tool == tool and p.args_hash == ahash:
                if p.expires < now:
                    path.unlink(missing_ok=True)
                    continue
                return p
        return None

    def create(self, tool: str, args: dict[str, Any], preview: str | None) -> Pending:
        now = time.time()
        p = Pending(
            id=secrets.token_hex(4),
            tool=tool,
            args_hash=args_hash(tool, args),
            args=mask_value(args),
            preview=preview,
            created=now,
            expires=now + self.ttl,
            status="pending",
        )
        self._save(p)
        return p

    def get(self, pid: str) -> Pending | None:
        p = self._load(self._path(pid))
        if p and p.expires < time.time():
            self._path(pid).unlink(missing_ok=True)
            return None
        return p

    def decide(self, pid: str, approve: bool, by: str) -> Pending | None:
        p = self.get(pid)
        if p is None or p.status != "pending":
            return None
        p.status = "approved" if approve else "denied"
        p.decided_by = by
        self._save(p)
        return p

    def consume(self, p: Pending) -> None:
        """Single use: the file is deleted the moment the call is let through or refused."""
        self._path(p.id).unlink(missing_ok=True)

    def list_pending(self) -> list[Pending]:
        out = []
        now = time.time()
        for path in sorted(self.dir.glob("*.json")):
            p = self._load(path)
            if p and p.status == "pending" and p.expires >= now:
                out.append(p)
        return out
