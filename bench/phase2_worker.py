"""Runs inside the vigilant-x Docker image (see bench/phase2.py): Vigilant-X
stages 1-3 on SV-COMP tasks, one JSON line per finished task on --out.

    python -m bench.phase2_worker --tasks tasks.json --root <sv-benchmarks> --out rows.jsonl

Standard library and `vigilant` only: the image has no benchmark dependencies.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from vigilant.engines.cone import cone_of
from vigilant.engines.esbmc import EsbmcEngine
from vigilant.engines.ikos import IkosEngine
from vigilant.pipeline import analyze
from vigilant.verify import run


def verify_task(task: dict[str, Any], root: Path, t0: IkosEngine, t1: EsbmcEngine,
                t0_budget: float, t1_budget: float) -> dict[str, Any]:
    start = time.monotonic()
    row: dict[str, Any] = {"task_id": task["task_id"]}
    with tempfile.TemporaryDirectory(prefix="vx_task_") as tmp:
        db = Path(tmp, "compile_commands.json")
        width = "-m32" if task["data_model"] == "ILP32" else "-m64"
        db.write_text(json.dumps([{
            "directory": str(root), "file": task["input_file"],
            "arguments": ["clang", "-std=gnu11", width, "-w", "-c", task["input_file"]]}]))
        analysis = analyze(db, root, jobs=1)
    rep = run(analysis, root, t0, t1, jobs=1, t0_budget_s=t0_budget, t1_budget_s=t1_budget,
              closed=True)   # a task is one file with everything the program runs
    mains = [f for f in analysis.facts.functions if f.is_main]
    by_usr = {f.usr: f for f in analysis.facts.functions}
    reach = set(analysis.graph.reachable(mains[0].usr)) if len(mains) == 1 else set()
    row.update(
        analysed=not rep.units_not_analysed and len(mains) == 1,
        # verdict before T2 -> checks T2 made safe
        escalated=dict(Counter(v.value for v in rep.escalated.values())),
        blockers=cone_of(mains[0], analysis.graph, by_usr).blockers() if mains else [],
        disagreements=[d for _, d in rep.disagreements],
        unknown_reasons=dict(rep.unknown_reasons(50)),
        # [kind, function, file, line, verdict, engine, reachable from main, in main]
        obligations=[[o.kind.value, o.function_name, o.location.file, o.location.line,
                      rep.results[o.id].verdict.value, rep.results[o.id].evidence.engine,
                      o.function_usr in reach, bool(mains) and o.function_usr == mains[0].usr]
                     for o in rep.obligations],
        seconds=round(time.monotonic() - start, 1))
    return row


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tasks", type=Path, required=True)
    ap.add_argument("--root", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--jobs", type=int, default=5)
    ap.add_argument("--t0-budget", type=float, default=10)
    ap.add_argument("--t1-budget", type=float, default=30)
    ap.add_argument("--memlimit", default="2g")
    args = ap.parse_args()
    tasks = json.loads(args.tasks.read_text())
    done = {json.loads(ln)["task_id"] for ln in args.out.read_text().splitlines()} \
        if args.out.exists() else set()
    todo = [t for t in tasks if t["task_id"] not in done]
    t0, t1 = IkosEngine(), EsbmcEngine(memlimit=args.memlimit)
    t0.version(), t1.version()
    lock = threading.Lock()
    counts: Counter[str] = Counter()

    def one(task: dict[str, Any]) -> None:
        try:
            row = verify_task(task, args.root, t0, t1, args.t0_budget, args.t1_budget)
        except Exception as exc:  # recorded and counted as an error, never dropped
            row = {"task_id": task["task_id"], "error": f"{type(exc).__name__}: {exc}"[:500]}
        with lock:
            with args.out.open("a") as fh:
                fh.write(json.dumps(row) + "\n")
            counts["done"] += 1
            print(f"[{counts['done']}/{len(todo)}] {row['task_id']} "
                  f"{row.get('seconds', 'ERROR')}", file=sys.stderr, flush=True)

    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        list(pool.map(one, todo))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
