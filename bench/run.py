"""Run baseline tools over a corpus and write one result file per tool.

    python -m bench.run juliet --tools cppcheck,csa,infer,codeql,esbmc
    python -m bench.run svcomp --tools cppcheck,csa,infer,codeql,esbmc

Results go to bench/results/<corpus>-<tool>.json; regenerate the tables with
`python -m bench.report`.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import subprocess
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path
from typing import Any

from bench import esbmc, juliet, svcomp
from bench.cwe_map import MAPPING_VERSION, MEMSAFETY, esbmc_cwes, in_family, matches
from bench.model import CompileUnit, FunctionRange, ToolWarning
from bench.runners import RUNNERS, VERIFIERS
from bench.score import CweScore, score

REPO = Path(__file__).resolve().parent.parent
JULIET_ROOT = REPO / "benchmarks" / "juliet"
RESULTS = REPO / "bench" / "results"
DEFAULT_CWES = ["CWE121", "CWE415", "CWE416", "CWE457"]
ESBMC_TIMEOUT_S = 60


def _git(*args: str, cwd: Path = REPO) -> str:
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True).stdout.strip()


def _write(name: str, payload: dict[str, Any]) -> None:
    RESULTS.mkdir(parents=True, exist_ok=True)
    path = RESULTS / f"{name}.json"
    path.write_text(json.dumps(payload, indent=1) + "\n")
    print(f"wrote {path.relative_to(REPO)}", file=sys.stderr)


def _commit() -> str:
    """HEAD, plus "-dirty" only if code differs: result files and the generated
    BENCHMARKS.md change during every run and say nothing about the harness."""
    head = _git("rev-parse", "--short=7", "HEAD")
    dirty = _git("status", "--porcelain", "--", ".", ":!bench/results", ":!BENCHMARKS.md")
    return f"{head}-dirty" if dirty else head


def _header(corpus: dict[str, Any], tool: dict[str, str], seconds: float) -> dict[str, Any]:
    return {
        "date": dt.date.today().isoformat(),
        "vigilant_commit": _commit(),
        "corpus": corpus,
        "cwe_mapping_version": MAPPING_VERSION,
        "tool": tool,
        "seconds": seconds,
    }


# ─────────────────────────────────────────────────────────────────────────────
# Juliet
# ─────────────────────────────────────────────────────────────────────────────


def run_juliet(tools: list[str], cwes: list[str], jobs: int, esbmc_jobs: int,
               limit: int) -> None:
    cases = juliet.discover(JULIET_ROOT, cwes)
    if limit:
        seen: Counter[str] = Counter()
        cases = [c for c in cases if (seen.update([c.cwe]) or seen[c.cwe] <= limit)]
    units = juliet.compile_units(JULIET_ROOT, cases)
    print(f"juliet: {len(cases)} cases, {len(units)} units; building ASTs...", file=sys.stderr)
    with ProcessPoolExecutor(max_workers=jobs) as pool:  # JSON parsing is CPU-bound
        built = dict(zip((u.file for u in units), pool.map(juliet.function_ranges, units),
                         strict=True))
    ranges: dict[str, list[FunctionRange]] = {f: r for f, r in built.items() if r is not None}
    unbuildable = sorted(f for f, r in built.items() if r is None)
    usable = [u for u in units if u.file in ranges]
    print(f"juliet: {len(unbuildable)} units do not compile (cases excluded)", file=sys.stderr)
    corpus = {
        "name": "juliet",
        "version": "NIST Juliet C/C++ 1.3 (subset committed in benchmarks/juliet)",
        "root": JULIET_ROOT.relative_to(REPO).as_posix(),
        "git_tree": _git("rev-parse", f"HEAD:{JULIET_ROOT.relative_to(REPO).as_posix()}"),
        "cwes": cwes, "cases": len(cases), "unbuildable_units": len(unbuildable),
        "limit": limit,
    }
    suffix = f"-limit{limit}" if limit else ""
    for tool in tools:
        if tool == "esbmc":
            _juliet_esbmc(cases, ranges, corpus, esbmc_jobs, suffix)
            continue
        runner = RUNNERS[tool]()
        if not runner.available():
            print(f"{tool}: not installed; skipped", file=sys.stderr)
            continue
        print(f"{tool}: running on {len(usable)} units...", file=sys.stderr)
        run = runner.run(usable, jobs)
        scores = score(run, cases, ranges)
        _write(f"juliet-{tool}{suffix}", {
            **_header(corpus, {"name": run.tool, "version": run.version,
                               "config": run.config}, run.seconds),
            "tool_failed_units": sorted(run.failed_units),
            "scores": {k: v.to_json() for k, v in scores.items()},
            "warnings": run.to_json()["warnings"],
        })


def _juliet_esbmc(cases: list[juliet.JulietCase], ranges: dict[str, list[FunctionRange]],
                  corpus: dict[str, Any], jobs: int, suffix: str) -> None:
    bin_ = esbmc.binary()
    if bin_ is None:
        print("esbmc: not installed; skipped", file=sys.stderr)
        return
    usable = [c for c in cases if all(f in ranges for f in c.files)]
    jobs_list = [(c, omit) for c in usable for omit in ("OMITGOOD", "OMITBAD")]
    print(f"esbmc: {len(jobs_list)} runs ({jobs} parallel)...", file=sys.stderr)

    def one(job: tuple[juliet.JulietCase, str]) -> esbmc.Outcome:
        c, omit = job
        return esbmc.juliet_case(bin_, JULIET_ROOT, c.files, omit, ESBMC_TIMEOUT_S)

    start = time.monotonic()
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        outcomes = list(pool.map(one, jobs_list))
    seconds = round(time.monotonic() - start, 1)

    by_case: dict[str, dict[str, esbmc.Outcome]] = {}
    for (c, omit), o in zip(jobs_list, outcomes, strict=True):
        by_case.setdefault(c.case_id, {})[omit] = o
    scores: dict[str, CweScore] = {}
    failed: list[str] = []
    status_counts: Counter[str] = Counter()
    for c in usable:
        bad, good = by_case[c.case_id]["OMITGOOD"], by_case[c.case_id]["OMITBAD"]
        status_counts.update([f"bad:{bad.status}", f"good:{good.status}"])
        if "error" in (bad.status, good.status):
            failed.append(c.case_id)
            continue
        s = scores.setdefault(c.cwe, CweScore(c.cwe))
        s.cases += 1
        for o, field in ((bad, "detected"), (good, "false_alarm")):
            if o.status != "failed":
                continue
            setattr(s, f"{field}_any", getattr(s, f"{field}_any") + 1)
            if in_family(c.cwe, esbmc_cwes(o.message, o.cwes)):
                setattr(s, field, getattr(s, field) + 1)
    _write(f"juliet-esbmc{suffix}", {
        **_header(corpus, {"name": "esbmc", "version": esbmc.version(bin_),
                           "config": esbmc.JULIET_CONFIG + f"; timeout {ESBMC_TIMEOUT_S}s"},
                  seconds),
        "tool_failed_units": sorted(failed),
        "outcome_counts": dict(sorted(status_counts.items())),
        "scores": {k: v.to_json() for k, v in sorted(scores.items())},
        "outcomes": {
            f"{c.case_id}:{omit}": {"status": o.status, "file": o.file, "line": o.line,
                                    "message": o.message, "cwes": o.cwes, "detail": o.detail,
                                    "seconds": o.seconds}
            for (c, omit), o in zip(jobs_list, outcomes, strict=True)
        },
    })


# ─────────────────────────────────────────────────────────────────────────────
# SV-COMP MemSafety subset
# ─────────────────────────────────────────────────────────────────────────────


def _svcomp_units(tasks: list[svcomp.Task]) -> list[CompileUnit]:
    root = str(svcomp.ROOT)
    return [CompileUnit(
        file=t.input_file,
        arguments=("clang", "-std=gnu11", "-m32" if t.data_model == "ILP32" else "-m64",
                   "-w", "-c", t.input_file),
        directory=root,
    ) for t in tasks]


def run_svcomp(tools: list[str], jobs: int, esbmc_jobs: int, limit: int) -> None:
    if not svcomp.ROOT.exists():
        print(f"svcomp: {svcomp.ROOT} missing; run `python -m bench.fetch` first",
              file=sys.stderr)
        return
    tasks = svcomp.discover()
    if limit:
        tasks = tasks[:limit]
    corpus = {
        "name": "svcomp-memsafety",
        "version": f"sv-benchmarks {svcomp.TAG} ({_git('rev-parse', 'HEAD', cwd=svcomp.ROOT)})",
        "dirs": list(svcomp.SUBSET_DIRS), "property": svcomp.PROPERTY,
        "tasks": len(tasks), "expected_true": sum(t.expected for t in tasks),
        "expected_false": sum(not t.expected for t in tasks), "limit": limit,
    }
    suffix = f"-limit{limit}" if limit else ""
    for tool in tools:
        if tool == "esbmc":
            _svcomp_esbmc(tasks, corpus, esbmc_jobs, suffix)
            continue
        runner = RUNNERS[tool]()
        if not runner.available():
            print(f"{tool}: not installed; skipped", file=sys.stderr)
            continue
        units = _svcomp_units(tasks)
        print(f"{tool}: running on {len(units)} SV-COMP tasks...", file=sys.stderr)
        run = runner.run(units, jobs)
        by_file: dict[str, list[ToolWarning]] = {}
        for w in run.warnings:
            by_file.setdefault(w.file, []).append(w)
        failed = set(run.failed_units)
        s = svcomp.TaskScore()
        verdicts = {}
        for t in tasks:
            if t.input_file in failed:
                verdict = "error"
            elif any(matches(tool, MEMSAFETY, w) for w in by_file.get(t.input_file, [])):
                verdict = "false"
            else:
                verdict = "unknown"
            verdicts[t.task_id] = verdict
            s.add(t, verdict)
        _write(f"svcomp-{tool}{suffix}", {
            **_header(corpus, {"name": run.tool, "version": run.version,
                               "config": run.config}, run.seconds),
            "score": s.__dict__,
            "verdicts": verdicts,
            "warnings": run.to_json()["warnings"],
        })


# SV-COMP rules: malloc and alloca never fail, so a NULL return is not a bug.
SVCOMP_ESBMC_FLAGS = ["--force-malloc-success", "--memory-leak-check", "--no-reachable-memory-leak",
                      "--no-div-by-zero-check", "--k-induction", "--max-k-step", "10",
                      "--memlimit", "2g"]


def _svcomp_esbmc(tasks: list[svcomp.Task], corpus: dict[str, Any], jobs: int,
                  suffix: str) -> None:
    bin_ = esbmc.binary()
    if bin_ is None:
        print("esbmc: not installed; skipped", file=sys.stderr)
        return
    print(f"esbmc: {len(tasks)} SV-COMP tasks ({jobs} parallel)...", file=sys.stderr)

    def one(t: svcomp.Task) -> esbmc.Outcome:
        width = "--32" if t.data_model == "ILP32" else "--64"
        return esbmc.run(bin_, [t.input_file, width, *SVCOMP_ESBMC_FLAGS], svcomp.ROOT,
                         ESBMC_TIMEOUT_S)

    start = time.monotonic()
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        outcomes = list(pool.map(one, tasks))
    seconds = round(time.monotonic() - start, 1)
    s = svcomp.TaskScore()
    detail = {}
    for t, o in zip(tasks, outcomes, strict=True):
        verdict = {"successful": "true", "failed": "false", "error": "error"}.get(o.status,
                                                                                 "unknown")
        sub = svcomp.esbmc_subproperty(o.message) if verdict == "false" else ""
        s.add(t, verdict, sub)
        detail[t.task_id] = {"verdict": verdict, "status": o.status, "subproperty": sub,
                             "expected": t.expected, "expected_subproperty": t.subproperty,
                             "message": o.message, "detail": o.detail, "seconds": o.seconds}
    _write(f"svcomp-esbmc{suffix}", {
        **_header(corpus, {"name": "esbmc", "version": esbmc.version(bin_),
                           "config": " ".join(SVCOMP_ESBMC_FLAGS)
                           + f"; --32/--64 per data model; timeout {ESBMC_TIMEOUT_S}s"},
                  seconds),
        "score": s.__dict__,
        "verdicts": detail,
    })


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="bench.run")
    ap.add_argument("corpus", choices=["juliet", "svcomp"])
    ap.add_argument("--tools", default=",".join([*RUNNERS, *VERIFIERS]))
    ap.add_argument("--cwe", default=",".join(DEFAULT_CWES), help="Juliet only")
    ap.add_argument("--jobs", type=int, default=8)
    ap.add_argument("--esbmc-jobs", type=int, default=4, help="ESBMC is memory-hungry")
    ap.add_argument("--limit", type=int, default=0, help="smoke runs: first N per CWE/tasks")
    args = ap.parse_args(argv)
    tools = args.tools.split(",")
    unknown = [t for t in tools if t not in RUNNERS and t not in VERIFIERS]
    if unknown:
        ap.error(f"unknown tools: {unknown}")
    if args.corpus == "juliet":
        run_juliet(tools, args.cwe.split(","), args.jobs, args.esbmc_jobs, args.limit)
    else:
        run_svcomp(tools, args.jobs, args.esbmc_jobs, args.limit)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
