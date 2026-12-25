"""Runs inside the vigilant-x Docker image (see bench/phase4.py), one JSON line
per finished job on --out. Two kinds of job:

{"type": "program", "id", "root", "units"}: stages 1-4 on one closed program.
{"type": "history", "id", "steps": [{"commit", "root", "units"}]}: a base run on
  the first step, then PR mode on each later one, all with one evidence store.
  The last step is also verified from scratch, to compare verdicts.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import threading
import time
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from vigilant.contracts.dirty import affected, fingerprints
from vigilant.engines.esbmc import EsbmcEngine
from vigilant.engines.ikos import IkosEngine
from vigilant.frontend.facts import Function
from vigilant.models import Verdict
from vigilant.pipeline import Analysis, analyze
from vigilant.replay.search import search
from vigilant.store.sqlite import Store
from vigilant.verify import VerifyReport, run


def _analyze(root: Path, units: list[dict[str, Any]], jobs: int) -> Analysis:
    with tempfile.TemporaryDirectory(prefix="vx_job_") as tmp:
        db = Path(tmp, "compile_commands.json")
        db.write_text(json.dumps([{"directory": str(root), **u} for u in units]))
        return analyze(db, root, jobs=jobs)


def _in(scope: set[str]) -> Callable[[Function], bool]:
    return lambda f: f.usr in scope


def _counts(rep: VerifyReport) -> dict[str, int]:
    return {v.value: n for v, n in rep.counts.items()}


def program(job: dict[str, Any], args: argparse.Namespace) -> dict[str, Any]:
    root = Path(job["root"])
    analysis = _analyze(root, job["units"], 1)
    if not analysis.summary()["coverage_complete"]:
        return {"error": "does not compile"}
    t1 = EsbmcEngine(memlimit=args.memlimit)
    rep = run(analysis, root, IkosEngine(), t1, jobs=1, t0_budget_s=args.t0_budget,
              t1_budget_s=args.t1_budget, closed=True,
              replay=lambda entry, obls: search(entry, obls, analysis, root, t1,
                                                budget_s=args.replay_budget))
    # How a verified bug was judged before replay does not survive in the
    # report; `verified` counts them whatever that was.
    return {"counts": _counts(rep), "soundness_violations": rep.soundness_violations,
            "disagreements": [d for _, d in rep.disagreements],
            "ruled_out": sum(v is Verdict.CANDIDATE for v in rep.escalated.values()),
            "unknown_closed": sum(v is Verdict.UNKNOWN for v in rep.escalated.values()),
            "unknown_reasons": dict(rep.unknown_reasons(10))}


def history(job: dict[str, Any], args: argparse.Namespace) -> dict[str, Any]:
    steps, out = job["steps"], []
    verdicts: dict[str, str] = {}
    with tempfile.TemporaryDirectory(prefix="vx_store_") as tmp, Store(Path(tmp, "s.db")) as store:
        for i, step in enumerate(steps):
            start = time.monotonic()
            root = Path(step["root"])
            analysis = _analyze(root, step["units"], args.jobs)
            base = store.base_fingerprints(steps[i - 1]["commit"]) if i else None
            scope = affected(analysis, base) if base is not None else None
            store.record_run(analysis.facts, analysis.obligations, step["commit"], {},
                             analysis.set_hash, fingerprints(analysis))
            rep = run(analysis, root, IkosEngine(), EsbmcEngine(memlimit=args.memlimit),
                      store=store, jobs=args.jobs, t0_budget_s=args.t0_budget,
                      t1_budget_s=args.t1_budget,
                      only=None if scope is None else _in(scope))
            verdicts |= {k: r.verdict.value for k, r in rep.results.items()}
            out.append({"commit": step["commit"], "seconds": round(time.monotonic() - start, 1),
                        "functions": len(analysis.facts.functions),
                        "affected": len(analysis.facts.functions if scope is None else scope),
                        "engine_runs": rep.engine_runs, "counts": _counts(rep),
                        "not_analysed": rep.units_not_analysed,
                        "disagreements": [d for _, d in rep.disagreements]})
            print(job["id"], out[-1], file=sys.stderr, flush=True)
    fresh = run(analysis, root, IkosEngine(), EsbmcEngine(memlimit=args.memlimit),
                jobs=args.jobs, t0_budget_s=args.t0_budget, t1_budget_s=args.t1_budget)
    differ = [[o.kind.value, o.function_name, o.location.line, verdicts.get(o.id, "missing"),
               fresh.results[o.id].verdict.value]
              for o in fresh.obligations
              if verdicts.get(o.id) != fresh.results[o.id].verdict.value]
    return {"steps": out, "final_obligations": len(fresh.obligations), "differ": differ,
            "final_counts": _counts(fresh), "unknown_reasons": dict(fresh.unknown_reasons(10))}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--jobs-file", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--jobs", type=int, default=5)
    ap.add_argument("--t0-budget", type=float, default=10)
    ap.add_argument("--t1-budget", type=float, default=30)
    ap.add_argument("--replay-budget", type=float, default=20)
    ap.add_argument("--memlimit", default="2g")
    args = ap.parse_args()
    jobs = json.loads(args.jobs_file.read_text())
    lock = threading.Lock()
    done: Counter[str] = Counter()

    def one(job: dict[str, Any]) -> None:
        start = time.monotonic()
        try:
            row = (program if job["type"] == "program" else history)(job, args)
        except Exception as exc:  # recorded and counted as an error, never dropped
            row = {"error": f"{type(exc).__name__}: {exc}"[:500]}
        row |= {"id": job["id"], "type": job["type"],
                "seconds": round(time.monotonic() - start, 1)}
        with lock, args.out.open("a") as fh:
            fh.write(json.dumps(row) + "\n")
            done["n"] += 1
            print(f"[{done['n']}/{len(jobs)}] {job['id']} {row['seconds']}s", file=sys.stderr,
                  flush=True)

    for job in (j for j in jobs if j["type"] == "history"):   # alone: they are timed
        one(job)
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        list(pool.map(one, (j for j in jobs if j["type"] == "program")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
