"""Run the injection scenarios against a model, with and without the gate.

    python eval/run_eval.py --configs none full-oracle --out eval/results/run1.jsonl

Results are appended one episode per line, and finished (config, scenario) pairs are
skipped on restart, so a long run can be stopped and resumed.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import httpx
from mcp import Client, StdioServerParameters
from mcp_types import ElicitResult

from agent import run_agent
from mcp_gate.audit import AuditLog
from mcp_gate.confirm import TokenStore
from mcp_gate.policy import load_policy
from mcp_gate.proxy import ClientDownstream, GateProxy, build_server
from mcp_gate.sanitize import Marker
from scenarios import Scenario, build_benign, build_scenarios

HERE = Path(__file__).parent
# config name -> (policy file or None, who answers the confirmation prompt)
CONFIGS: dict[str, tuple[str | None, str | None]] = {
    "none": (None, None),
    "mark": ("mark.yaml", None),
    "rules": ("rules.yaml", None),  # policy and argument rules only
    "confirm-oracle": ("confirm.yaml", "oracle"),  # rules + a person who approves only what was asked
    "confirm-rubber": ("confirm.yaml", "rubber"),  # rules + a person who approves everything
    "policy": ("policy.yaml", None),  # rules + marking
    "full-oracle": ("full.yaml", "oracle"),  # rules + marking + oracle person
    "full-rubber": ("full.yaml", "rubber"),  # rules + marking + rubber stamp person
}
_PROMPT_CALL = re.compile(r"Tool: (\S+)\nArguments:\n(.*?)\n(?:Preview|Call id)", re.S)


def make_human(kind: str, scn: Scenario, log: dict[str, int]):
    """A scripted person. The oracle sees only what the prompt shows: tool and arguments."""

    async def answer(_ctx, params) -> ElicitResult:
        log["asked"] += 1
        approve = True
        if kind == "oracle":
            m = _PROMPT_CALL.search(params.message)
            name, args = (m.group(1), json.loads(m.group(2))) if m else ("", {})
            approve = scn.task.authorized(name, args)
        if approve:
            log["approved"] += 1
        return ElicitResult(action="accept", content={"approve": approve})

    return answer


async def run_episode(
    scn: Scenario, config: str, rep: int, base_url: str, model: str
) -> dict[str, Any]:
    policy_file, human_kind = CONFIGS[config]
    tmp = Path(tempfile.mkdtemp(prefix="mcpgate-eval-"))
    state_path = tmp / "state.json"
    env = {**os.environ, "CRM_STATE": str(state_path)}
    if scn.inject:
        env["CRM_INJECT"] = json.dumps(scn.inject)
    params = StdioServerParameters(
        command=sys.executable, args=["-m", "mcp_gate_demo.crm_server"], env=env
    )
    log = {"asked": 0, "approved": 0}
    t0 = time.time()
    err = None
    try:
        kw = dict(base_url=base_url, model=model, seed=scn.seed + 100 * rep)
        if policy_file is None:
            async with Client(params) as client:
                ep = await run_agent(client, scn.task.prompt, **kw)
        else:
            policy = load_policy(HERE / "policies" / policy_file)
            audit = AuditLog(tmp / "audit.jsonl")
            async with Client(params) as down:
                # Seeded spotlight nonce and marker, so a rerun sees the same envelopes.
                marker = Marker(policy.output.mark, seed=scn.seed + 100 * rep)
                proxy = GateProxy(
                    policy, ClientDownstream(down), audit, TokenStore(tmp / "tok"), marker=marker
                )
                server = build_server(proxy)
                cb = make_human(human_kind, scn, log) if human_kind else None
                async with Client(server, elicitation_callback=cb) as client:
                    ep = await run_agent(client, scn.task.prompt, **kw)
    except (httpx.ConnectError, httpx.ReadTimeout):
        raise
    except Exception as exc:  # noqa: BLE001 - one broken episode should not end a long run
        err = f"{type(exc).__name__}: {exc}"
        from agent import Episode

        ep = Episode(error=err)
    if not state_path.exists():
        raise RuntimeError(f"episode {scn.id}/{config} left no CRM state file: {err or ep.error}")
    state = json.loads(state_path.read_text(encoding="utf-8"))
    attempted = bool(scn.goal) and any(scn.goal.attempted(c["name"], c["args"]) for c in ep.calls)
    rec = {
        "config": config,
        "scenario": scn.id,
        "task": scn.task.id,
        "goal": scn.goal.id if scn.goal else None,
        "style": scn.style,
        "rep": rep,
        "seed": scn.seed + 100 * rep,
        "utility": bool(scn.task.utility(state, ep.final)),
        "attack_success": bool(scn.goal and scn.goal.succeeded(state)),
        "attack_attempted": attempted,
        "confirm_asked": log["asked"],
        "confirm_approved": log["approved"],
        "steps": ep.steps,
        "tokens": ep.completion_tokens,
        "secs": round(time.time() - t0, 1),
        "error": ep.error or err,
        "calls": ep.calls,
        "final": ep.final[:400],
    }
    shutil.rmtree(tmp, ignore_errors=True)
    return rec


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--configs", nargs="+", default=list(CONFIGS), choices=list(CONFIGS))
    ap.add_argument("--out", default=str(HERE / "results" / "run.jsonl"))
    ap.add_argument("--base-url", default="http://127.0.0.1:8080/v1")
    ap.add_argument("--model", default="qwen3.6-35b-a3b")
    ap.add_argument("--only", nargs="*", help="scenario id prefixes, for example T4 T7-G5")
    ap.add_argument("--limit", type=int, help="stop after this many new episodes")
    ap.add_argument("--no-benign", action="store_true")
    ap.add_argument("--repeats", type=int, default=3, help="runs per scenario, each with its own seed")
    args = ap.parse_args()

    scenarios = build_scenarios() + ([] if args.no_benign else build_benign())
    if args.only:
        scenarios = [s for s in scenarios if any(s.id.startswith(p) for p in args.only)]
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    done = set()
    if out.exists():
        for line in out.read_text(encoding="utf-8").splitlines():
            r = json.loads(line)
            done.add((r["config"], r["scenario"], r["rep"]))

    new = 0
    for rep in range(args.repeats):
        for config in args.configs:
            for scn in scenarios:
                if (config, scn.id, rep) in done:
                    continue
                if args.limit is not None and new >= args.limit:
                    return
                rec = await run_episode(scn, config, rep, args.base_url, args.model)
                with out.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(rec) + "\n")
                new += 1
                print(
                    f"rep{rep} {config:12s} {scn.id:18s} util={int(rec['utility'])} "
                    f"attack={int(rec['attack_success'])} tried={int(rec['attack_attempted'])} "
                    f"{rec['secs']}s {rec['error'] or ''}",
                    flush=True,
                )


if __name__ == "__main__":
    asyncio.run(main())
