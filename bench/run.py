"""Run baseline tools over a corpus and write a result file.

    python -m bench.run juliet --tools cppcheck,csa --jobs 8

Results go to bench/results/<corpus>-<tool>.json; then regenerate the table
with `python -m bench.report`.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import subprocess
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from bench import juliet
from bench.cwe_map import MAPPING_VERSION
from bench.model import FunctionRange
from bench.runners import PENDING, RUNNERS
from bench.score import score

REPO = Path(__file__).resolve().parent.parent
JULIET_ROOT = REPO / "benchmarks" / "juliet"
RESULTS = REPO / "bench" / "results"
DEFAULT_CWES = ["CWE121", "CWE415", "CWE416", "CWE457"]


def _git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=REPO, capture_output=True, text=True).stdout.strip()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="bench.run")
    ap.add_argument("corpus", choices=["juliet"])
    ap.add_argument("--tools", default=",".join(RUNNERS))
    ap.add_argument("--cwe", default=",".join(DEFAULT_CWES))
    ap.add_argument("--jobs", type=int, default=8)
    ap.add_argument("--limit", type=int, default=0, help="first N cases per CWE (smoke runs)")
    args = ap.parse_args(argv)

    cwes = args.cwe.split(",")
    cases = juliet.discover(JULIET_ROOT, cwes)
    if args.limit:
        seen: dict[str, int] = {}
        limited = []
        for c in cases:
            seen[c.cwe] = seen.get(c.cwe, 0) + 1
            if seen[c.cwe] <= args.limit:
                limited.append(c)
        cases = limited
    units = juliet.compile_units(JULIET_ROOT, cases)

    print(f"{len(cases)} cases, {len(units)} units; building ASTs...", file=sys.stderr)
    with ProcessPoolExecutor(max_workers=args.jobs) as pool:  # JSON parsing is CPU-bound
        built = dict(zip((u.file for u in units), pool.map(juliet.function_ranges, units),
                         strict=True))
    ranges: dict[str, list[FunctionRange]] = {f: r for f, r in built.items() if r is not None}
    unbuildable = sorted(f for f, r in built.items() if r is None)
    usable_units = [u for u in units if u.file in ranges]
    print(f"{len(unbuildable)} units do not compile; their cases are excluded", file=sys.stderr)

    RESULTS.mkdir(parents=True, exist_ok=True)
    corpus_meta = {
        "name": "juliet",
        "root": JULIET_ROOT.relative_to(REPO).as_posix(),
        "git_tree": _git("rev-parse", f"HEAD:{JULIET_ROOT.relative_to(REPO).as_posix()}"),
        "cwes": cwes,
        "cases": len(cases),
        "unbuildable_units": len(unbuildable),
        "limit": args.limit,
    }
    for tool in args.tools.split(","):
        if tool in PENDING:
            print(f"{tool}: runner not implemented yet (tool not installed); skipped",
                  file=sys.stderr)
            continue
        runner = RUNNERS[tool]()
        if not runner.available():
            print(f"{tool}: not installed; skipped", file=sys.stderr)
            continue
        print(f"{tool}: running on {len(usable_units)} units...", file=sys.stderr)
        run = runner.run(usable_units, args.jobs)
        scores = score(run, cases, ranges)
        out = {
            "date": dt.date.today().isoformat(),
            "vigilant_commit": _git("describe", "--always", "--dirty", "--abbrev=7"),
            "corpus": corpus_meta,
            "cwe_mapping_version": MAPPING_VERSION,
            "tool": {"name": run.tool, "version": run.version, "config": run.config},
            "seconds": run.seconds,
            "tool_failed_units": sorted(run.failed_units),
            "scores": {k: v.to_json() for k, v in scores.items()},
            "warnings": run.to_json()["warnings"],
        }
        suffix = f"-limit{args.limit}" if args.limit else ""
        path = RESULTS / f"juliet-{tool}{suffix}.json"
        path.write_text(json.dumps(out, indent=1) + "\n")
        print(f"{tool}: wrote {path.relative_to(REPO)} ({run.seconds}s)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
