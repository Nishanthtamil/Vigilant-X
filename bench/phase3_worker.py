"""Runs inside the vigilant-x Docker image (see bench/phase3.py): stage 4 only,
i.e. search from `main` and replay, one JSON line per finished job on --out.

A job: {"id", "root", "units": [{"file", "arguments"}], "bounds", "budget"},
optionally with "control": {"root", "units"}, another build of the same program
(a fixed release) that is run on the inputs that crashed the first.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from vigilant.engines.esbmc import EsbmcEngine
from vigilant.frontend.compile_db import CompileUnit
from vigilant.pipeline import analyze
from vigilant.replay.runner import Program
from vigilant.replay.search import search


def run_job(job: dict[str, Any], esbmc: EsbmcEngine) -> dict[str, Any]:
    start = time.monotonic()
    root = Path(job["root"])
    with tempfile.TemporaryDirectory(prefix="vx_job_") as tmp:
        db = Path(tmp, "compile_commands.json")
        db.write_text(json.dumps([{"directory": str(root), **u} for u in job["units"]]))
        analysis = analyze(db, root, jobs=1)
    mains = [f for f in analysis.facts.functions if f.is_main]
    if not analysis.summary()["coverage_complete"] or len(mains) != 1:
        return {"id": job["id"], "error": "does not compile or has no main"}
    r = search(mains[0], analysis.obligations, analysis, root, esbmc,
               budget_s=job["budget"], bounds=tuple(job["bounds"]))
    by_id = {o.id: o for o in analysis.obligations}
    control = []
    if "control" in job:
        c_root = Path(job["control"]["root"])
        units = [CompileUnit(file=c_root / u["file"], directory=c_root,
                             arguments=tuple(u["arguments"])) for u in job["control"]["units"]]
        with tempfile.TemporaryDirectory(prefix="vx_control_") as tmp:
            program = Program(units, c_root, Path(tmp))
            for inputs in dict.fromkeys(r.inputs.values()):
                # Any sanitizer report counts here, matched to a place or not.
                control += [{"inputs": inputs, "compiler": run.compiler, "error": run.error,
                             "crashed": "Sanitizer" in run.output
                             or "runtime error" in run.output} for run in program.run(inputs)]
    return {
        "id": job["id"], "replays": r.replays, "control": control,
        "unmatched": r.unmatched, "notes": r.notes,
        "verified": [{
            "kind": by_id[i].kind.value, "function": by_id[i].function_name,
            "file": by_id[i].location.file, "line": by_id[i].location.line,
            "message": v.evidence.trace[0].message,
            "compiler": v.evidence.engine_version.split(";")[0],
            "inputs": r.inputs[i], "replay_test": v.evidence.replay_test}
            for i, v in r.verified.items()],
        "seconds": round(time.monotonic() - start, 1)}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--jobs-file", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--jobs", type=int, default=5)
    ap.add_argument("--memlimit", default="2g")
    args = ap.parse_args()
    jobs = json.loads(args.jobs_file.read_text())
    esbmc = EsbmcEngine(memlimit=args.memlimit)
    esbmc.version()
    lock = threading.Lock()

    def one(job: dict[str, Any]) -> None:
        try:
            row = run_job(job, esbmc)
        except Exception as exc:  # recorded and counted as an error, never dropped
            row = {"id": job["id"], "error": f"{type(exc).__name__}: {exc}"[:500]}
        with lock, args.out.open("a") as fh:
            fh.write(json.dumps(row) + "\n")

    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        list(pool.map(one, jobs))
    print(f"{len(jobs)} jobs done", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
