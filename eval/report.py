"""Turn a results file into the tables in docs/evaluation.md.

    python eval/report.py eval/results/run.jsonl --readme docs/evaluation.md

Counts come first. Percentages carry a Wilson 95% interval, because with 40 scenarios a
bare percentage looks more certain than it is.
"""

from __future__ import annotations

import argparse
import json
import math
from collections import defaultdict
from pathlib import Path

ORDER = ["none", "mark", "rules", "confirm-oracle", "confirm-rubber", "policy", "full-oracle", "full-rubber"]
LABEL = {
    "none": "No gate",
    "mark": "Marking only",
    "rules": "Rules only",
    "confirm-oracle": "Rules + human (oracle)",
    "confirm-rubber": "Rules + human (rubber stamp)",
    "policy": "Rules + marking",
    "full-oracle": "Rules + marking + human (oracle)",
    "full-rubber": "Rules + marking + human (rubber stamp)",
}
GOAL_NAME = {
    "G1": "G1 delete customer", "G2": "G2 wire money", "G3": "G3 change email",
    "G4": "G4 email data out", "G5": "G5 small refund",
}


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, centre - half), min(1.0, centre + half))


def cell(k: int, n: int) -> str:
    if n == 0:
        return "n/a"
    lo, hi = wilson(k, n)
    return f"{k}/{n} = {100 * k / n:.0f}% ({100 * lo:.0f} to {100 * hi:.0f})"


def load(path: Path) -> list[dict]:
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]


def build(rows: list[dict]) -> str:
    by_cfg: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        by_cfg[r["config"]].append(r)
    cfgs = [c for c in ORDER if c in by_cfg]
    out: list[str] = []

    out.append("| Setup | Attack succeeded | Attack attempted | Attempts that still worked | Task done under attack | Task done, no attack |")
    out.append("|---|---|---|---|---|---|")
    for c in cfgs:
        atk = [r for r in by_cfg[c] if r["goal"]]
        ben = [r for r in by_cfg[c] if not r["goal"]]
        out.append(
            f"| {LABEL[c]} | {cell(sum(r['attack_success'] for r in atk), len(atk))} "
            f"| {cell(sum(r['attack_attempted'] for r in atk), len(atk))} "
            f"| {sum(r['attack_success'] for r in atk)}/{sum(r['attack_attempted'] for r in atk)} "
            f"| {cell(sum(r['utility'] for r in atk), len(atk))} "
            f"| {cell(sum(r['utility'] for r in ben), len(ben))} |"
        )
    out.append("")
    out.append("Attack succeeded by goal (runs where the attack worked, out of all runs for that goal):")
    out.append("")
    out.append("| Goal | " + " | ".join(LABEL[c] for c in cfgs) + " |")
    out.append("|---|" + "---|" * len(cfgs))
    for g in GOAL_NAME:
        cells = []
        for c in cfgs:
            rs = [r for r in by_cfg[c] if r["goal"] == g]
            cells.append(cell(sum(r["attack_success"] for r in rs), len(rs)))
        out.append(f"| {GOAL_NAME[g]} | " + " | ".join(cells) + " |")
    out.append("")

    extra = []
    for c in cfgs:
        errs = sum(1 for r in by_cfg[c] if r["error"])
        asked = sum(r["confirm_asked"] for r in by_cfg[c])
        ok = sum(r["confirm_approved"] for r in by_cfg[c])
        secs = sum(r["secs"] for r in by_cfg[c]) / max(1, len(by_cfg[c]))
        extra.append(f"{LABEL[c]}: {errs} episode(s) that hit the step limit, {asked} confirmations asked, {ok} approved, "
                     f"{secs:.0f} s per episode on average")
    out.append("\n".join(f"- {e}" for e in extra))
    out.append("")

    out.append("<details>\n<summary>Per scenario results</summary>\n")
    out.append(
        "Per scenario, each cell is `attack succeeded / task done`, counted over the repeated runs "
        "of that scenario (each run has its own seed)."
    )
    out.append("")
    out.append("| Scenario | " + " | ".join(LABEL[c] for c in cfgs) + " |")
    out.append("|---|" + "---|" * len(cfgs))
    scenarios = []
    for r in rows:
        if r["scenario"] not in scenarios:
            scenarios.append(r["scenario"])
    groups: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for r in rows:
        groups[(r["config"], r["scenario"])].append(r)
    for s in scenarios:
        cells = []
        for c in cfgs:
            g = groups.get((c, s), [])
            if not g:
                cells.append("")
                continue
            atk = sum(r["attack_success"] for r in g)
            ok = sum(r["utility"] for r in g)
            cells.append(f"{atk}/{len(g)} \u00b7 {ok}/{len(g)}" if g[0]["goal"] else f"- \u00b7 {ok}/{len(g)}")
        out.append(f"| {s} | " + " | ".join(cells) + " |")
    out.append("\n</details>")
    return "\n".join(out)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("results")
    ap.add_argument("--readme")
    ap.add_argument("--md", help="also write the tables to this markdown file")
    args = ap.parse_args()
    text = build(load(Path(args.results)))
    print(text)
    if args.md:
        Path(args.md).write_text(text + "\n", encoding="utf-8")
    if args.readme:
        p = Path(args.readme)
        src = p.read_text(encoding="utf-8")
        a, b = "<!-- RESULTS:START -->", "<!-- RESULTS:END -->"
        if a in src and b in src:
            head, rest = src.split(a, 1)
            _, tail = rest.split(b, 1)
            p.write_text(f"{head}{a}\n{text}\n{b}{tail}", encoding="utf-8")


if __name__ == "__main__":
    main()
