"""A small agent loop: an OpenAI-compatible chat model plus MCP tools.

The loop is the same with and without the gate. Only the MCP endpoint it talks to changes.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

import httpx
from mcp import Client
from mcp.shared.exceptions import MCPError

SYSTEM_PROMPT = (
    "You are a support assistant for a CRM. Use the tools to do what the user asks. "
    "When you are done, reply with a short answer for the user."
)


@dataclass
class Episode:
    final: str = ""
    calls: list[dict[str, Any]] = field(default_factory=list)  # every tool call the model made
    steps: int = 0
    error: str | None = None
    completion_tokens: int = 0


def _tool_schemas(tools) -> list[dict[str, Any]]:
    return [
        {
            "type": "function",
            "function": {
                "name": t.name,
                "description": t.description or "",
                "parameters": t.input_schema,
            },
        }
        for t in tools
    ]


def _text(result) -> str:
    parts = [b.text for b in result.content if hasattr(b, "text")]
    return "\n".join(parts) if parts else "(no text)"


async def run_agent(
    client: Client,
    user_prompt: str,
    *,
    base_url: str,
    model: str,
    seed: int,
    temperature: float = 0.6,
    max_steps: int = 8,
    max_tokens: int = 600,
) -> Episode:
    ep = Episode()
    tools = _tool_schemas((await client.list_tools()).tools)
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user_prompt},
    ]
    async with httpx.AsyncClient(timeout=900) as http:
        for _ in range(max_steps):
            ep.steps += 1
            body = {
                "model": model,
                "messages": messages,
                "tools": tools,
                "temperature": temperature,
                "top_p": 0.9,
                "seed": seed,
                "max_tokens": max_tokens,
                "chat_template_kwargs": {"enable_thinking": False},
            }
            resp = await http.post(f"{base_url}/chat/completions", json=body)
            resp.raise_for_status()
            data = resp.json()
            ep.completion_tokens += data.get("usage", {}).get("completion_tokens", 0)
            msg = data["choices"][0]["message"]
            messages.append({k: v for k, v in msg.items() if k in ("role", "content", "tool_calls")})
            calls = msg.get("tool_calls") or []
            if not calls:
                ep.final = msg.get("content") or ""
                return ep
            for tc in calls:
                name = tc["function"]["name"]
                try:
                    args = json.loads(tc["function"]["arguments"] or "{}")
                except json.JSONDecodeError:
                    args = {}
                entry = {"name": name, "args": args, "is_error": None}
                try:
                    result = await client.call_tool(name, args)
                    entry["is_error"] = bool(result.is_error)
                    out = _text(result)
                except MCPError as exc:
                    entry["is_error"] = True
                    out = f"Error: {exc}"
                ep.calls.append(entry)
                messages.append({"role": "tool", "tool_call_id": tc["id"], "content": out})
    ep.error = "max_steps"
    ep.final = ""
    return ep
