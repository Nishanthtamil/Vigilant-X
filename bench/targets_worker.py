"""Runs inside the vigilant-x Docker image (see bench/targets.py): one JSON line per job."""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from vigilant.frontend.compile_db import CompileUnit
from vigilant.pipeline import analyze
from vigilant.replay.crash import stack_functions, unplaced
from vigilant.replay.fuzz import EARLIER, fuzz, is_fuzz_target
from vigilant.replay.runner import CHECKS, MEMORY_CHECKS, Program


def run_job(job: dict[str, Any]) -> dict[str, Any]:
    start = time.monotonic()
    root = Path(job["root"])
    with tempfile.TemporaryDirectory(prefix="vx_job_") as tmp:
        db = Path(tmp, "compile_commands.json")
        db.write_text(json.dumps([{"directory": str(root), **u} for u in job["units"]]))
        analysis = analyze(db, root, jobs=1)
    entries = [f for f in analysis.facts.functions if is_fuzz_target(f)]
    if not analysis.summary()["coverage_complete"] or len(entries) != 1:
        bad = [f"{u.file}: {u.errors[:1]}" for u in analysis.facts.units if u.errors]
        return {"id": job["id"], "error": f"does not compile or has no target {bad[:2]}"}
    r = fuzz(entries[0], analysis.obligations, analysis, root, runs=job["runs"],
             budget_s=job["budget"], seeds=[Path(s) for s in job.get("seeds", [])])
    by_id = {o.id: o for o in analysis.obligations}
    changed = {f.name for f in analysis.facts.functions
               if any(f.line <= last and first <= f.end_line
                      for first, last in job.get("changed", {}).get(f.file, []))}
    # An input runs elsewhere with the checks of the build that verified the bug.
    checks = {i: MEMORY_CHECKS if any(a.kind == EARLIER for a in v.assumptions) else CHECKS
              for i, v in r.verified.items()}
    clean: dict[tuple[str, str], bool] = {}
    latest: dict[tuple[str, str], bool] = {}
    for control, survives in ((job["control"], clean), (job.get("latest"), latest)):
        if not control:
            continue
        c_root = Path(control)
        units = [CompileUnit(file=c_root / u["file"], directory=c_root,
                             arguments=tuple(u["arguments"]))
                 for u in job["latest_units" if survives is latest else "units"]]
        with tempfile.TemporaryDirectory(prefix="vx_control_") as tmp:
            programs = {}
            for i, name in ((CHECKS, "all"), (MEMORY_CHECKS, "memory")):
                Path(tmp, name).mkdir()
                programs[i] = Program(units, c_root, Path(tmp, name), checks=i)
            for data, with_checks in dict.fromkeys((r.inputs[i][0], checks[i]) for i in checks):
                survives[data, with_checks] = not any(
                    x.error or x.crash or unplaced(x.output)
                    for x in programs[with_checks].run_fuzz_target(bytes.fromhex(data)))
    return {"id": job["id"], "replays": r.replays, "notes": r.notes, "unmatched": r.unmatched,
            "seconds": round(time.monotonic() - start, 1),
            "verified": sorted(({
                "kind": by_id[i].kind.value, "function": by_id[i].function_name,
                "file": by_id[i].location.file, "line": by_id[i].location.line,
                "message": v.evidence.trace[0].message, "input": r.inputs[i][0],
                "control_clean": clean.get((r.inputs[i][0], checks[i])),
                **({"through_change": sorted(changed.intersection(
                    stack_functions(v.evidence.sanitizer_output or "")))}
                   if "changed" in job else {}),
                **({"latest_clean": latest[r.inputs[i][0], checks[i]]}
                   if job.get("latest") else {})}
                for i, v in r.verified.items()), key=lambda b: (b["file"], b["line"]))}


def main() -> int:
    jobs = json.loads(Path(sys.argv[1]).read_text())
    lock = threading.Lock()

    def one(job: dict[str, Any]) -> None:
        try:
            row = run_job(job)
        except Exception as exc:  # recorded and counted as an error, never dropped
            row = {"id": job["id"], "error": f"{type(exc).__name__}: {exc}"[:500]}
        with lock:
            print(json.dumps(row), flush=True)

    with ThreadPoolExecutor(max_workers=int(sys.argv[2])) as pool:
        list(pool.map(one, jobs))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
