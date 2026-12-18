"""Human confirmation: the pieces that do not depend on the MCP transport.

Three ways to get a yes from a person live in the proxy (mrtr, elicit, token). This
module holds what they share: how a call is hashed, how the prompt reads, how an
elicitation answer is judged, and the file-backed store for token mode.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .sanitize import non_ascii_note, safe_for_terminal


def canonical_args(args: dict[str, Any]) -> str:
    return json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def args_hash(tool: str, args: dict[str, Any]) -> str:
    """SHA-256 over the tool name and the canonical arguments."""
    return hashlib.sha256(f"{tool}\n{canonical_args(args)}".encode()).hexdigest()


def show_args(args: dict[str, Any]) -> str:
    """The exact arguments, as JSON, with every control or invisible character made visible.

    Not masked: a person cannot judge a call they cannot read. Masking is for the audit
    log and telemetry, which are kept and shipped elsewhere.
    """
    return safe_for_terminal(json.dumps(args, indent=2, ensure_ascii=False, sort_keys=True))


def one_line(text: str) -> str:
    """For values that must stay on their line, like a tool name."""
    return safe_for_terminal(text).replace("\n", "\\n").replace("\t", "\\t")


def quoted(text: str) -> str:
    """Server text, indented under a bar so it cannot pass for a line of the prompt."""
    return "\n".join(f"  | {line}" for line in safe_for_terminal(text).split("\n"))


def prompt_text(tool: str, args: dict[str, Any], preview: str | None, call_id: str) -> str:
    shown = show_args(args)
    lines = [
        "mcp-gate: an AI agent wants to run a write tool.",
        f"Tool: {one_line(tool)}",
        f"Arguments:\n{shown}",
    ]
    if preview:
        lines.append(f"Preview from the server (dry run):\n{quoted(preview[:1500])}")
    else:
        lines.append("Preview: none (this tool has no dry run)")
    lines.append(f"Call id: {call_id}")
    note = non_ascii_note(json.dumps(args, ensure_ascii=False))
    if note:
        lines.append(note)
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
    return action == "accept" and isinstance(content, dict) and content.get("approve") is True


# --- mrtr mode (2026-07-28 input_required) -------------------------------------------


class TooManyPending(Exception):
    """The cap on outstanding approval requests is reached."""


class MrtrApprovals:
    """Server-side record of the input_required prompts the gate has actually sent.

    `request_state` travels through the client, so it cannot be trusted on its own. It
    is `nonce.expiry.mac`, where mac is an HMAC-SHA256 under a key that is random per
    gate process and covers the nonce, the tool, the argument hash and the expiry. The
    nonce must also be in the in-memory table, and it is removed the first time any
    answer comes back for it, accepted or not. So a state works once, expires, cannot
    be computed by a client, and does not survive a restart of the gate.
    """

    def __init__(self, ttl_seconds: int, max_pending: int, clock=time.time) -> None:
        self._key = secrets.token_bytes(32)
        self.ttl = ttl_seconds
        self.max_pending = max_pending
        self.clock = clock
        self._open: dict[str, tuple[str, str, int]] = {}  # nonce -> (tool, args hash, expiry)

    def _mac(self, nonce: str, tool: str, ahash: str, expires: int) -> str:
        msg = f"{nonce}\n{tool}\n{ahash}\n{expires}".encode()
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    def _prune(self) -> None:
        now = self.clock()
        for nonce in [n for n, (_t, _h, exp) in self._open.items() if exp < now]:
            del self._open[nonce]

    def issue(self, tool: str, ahash: str) -> str:
        self._prune()
        if len(self._open) >= self.max_pending:
            raise TooManyPending
        nonce = secrets.token_hex(16)
        expires = int(self.clock()) + self.ttl
        self._open[nonce] = (tool, ahash, expires)
        return f"{nonce}.{expires}.{self._mac(nonce, tool, ahash, expires)}"

    def redeem(self, state: str | None, tool: str, ahash: str) -> str | None:
        """Consume the state. Return None if it is valid for this exact call, else why not."""
        try:
            nonce, exp_s, mac = (state or "").split(".")
            expires = int(exp_s)
        except ValueError:
            return "no valid approval request for this call"
        expected = self._mac(nonce, tool, ahash, expires).encode()
        if not hmac.compare_digest(mac.encode("utf-8", "replace"), expected):
            entry = self._open.pop(nonce, None)
            return "the call changed after approval" if entry else "no valid approval request for this call"
        entry = self._open.pop(nonce, None)
        if entry is None:
            return "the approval was already used or is unknown to this gate"
        if expires < self.clock():
            return "the approval expired"
        return None

    def __len__(self) -> int:
        self._prune()
        return len(self._open)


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
        # The file holds the exact arguments, so the person approving sees what will run.
        # Owner only where the OS supports it.
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(p.__dict__))
        os.replace(tmp, self._path(p.id))

    def find(self, tool: str, ahash: str) -> Pending | None:
        """A decided request wins over one still pending, if there are several."""
        now = time.time()
        waiting = None
        for path in self.dir.glob("*.json"):
            p = self._load(path)
            if p and p.tool == tool and p.args_hash == ahash:
                if p.expires < now:
                    path.unlink(missing_ok=True)
                    continue
                if p.status != "pending":
                    return p
                waiting = waiting or p
        return waiting

    def count(self) -> int:
        """Requests that still occupy a slot (pending or decided, not yet used or expired)."""
        now = time.time()
        n = 0
        for path in self.dir.glob("*.json"):
            p = self._load(path)
            if p is None or p.expires < now:
                path.unlink(missing_ok=True)
                continue
            n += 1
        return n

    def create(self, tool: str, args: dict[str, Any], preview: str | None) -> Pending:
        now = time.time()
        p = Pending(
            id=secrets.token_hex(6),
            tool=tool,
            args_hash=args_hash(tool, args),
            args=args,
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
