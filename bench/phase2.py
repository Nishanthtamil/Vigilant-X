"""Phase 2 exit gate: zero wrong verdicts on the SV-COMP MemSafety subset.

    python -m bench.phase2            # verify all tasks in Docker, score, report
    python -m bench.phase2 --resume   # keep finished tasks of an interrupted run

Vigilant-X runs in the pinned image on the working tree. Its verdicts are per
obligation, SV-COMP's are per program, so the gate checks three things:

1. Task labels. A program is *claimed safe* when every obligation of the
   checked kinds in every function reachable from `main` is PROVEN_SAFE and
   nothing in main's call cone is unmodelled. A claim on a task whose expected
   verdict is a valid-deref or valid-free violation is wrong. Memory leaks
   (valid-memtrack) are not an obligation kind, so those tasks are counted
   apart.
2. Violation sites. Task labels cannot see a false proof while anything else in
   the program is undecided. ESBMC therefore also runs on the whole program
   from `main` (the Phase 0 baseline configuration, no harness, none of our
   mapping) on every task where that baseline finds a violation. An obligation
   of that kind at that line that is PROVEN_SAFE is wrong. The label of these
   tasks confirms there is a violation; its location is ESBMC's.
3. Engine disagreements. IKOS and ESBMC contradicting each other on an
   obligation means one of them (or our mapping) is wrong.

Raw rows stay in .tools/phase2/; results go to bench/results/phase2-svcomp.json
and the generated Phase 2 section of BENCHMARKS.md.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import subprocess
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path
from typing import Any

from bench import esbmc, svcomp
from bench.run import ESBMC_TIMEOUT_S, SVCOMP_ESBMC_FLAGS, _commit
from vigilant.engines.esbmc import kinds_of

REPO = Path(__file__).resolve().parent.parent
WORK = REPO / ".tools" / "phase2"
RESULTS = REPO / "bench" / "results" / "phase2-svcomp.json"
BASELINE = REPO / "bench" / "results" / "svcomp-esbmc.json"
IMAGE = "vigilant-x:dev"
BEGIN, END = "<!-- phase2:begin -->", "<!-- phase2:end -->"
# Kinds behind valid-deref and valid-free that some engine decides. No engine
# decides mismatched-dealloc yet; in C, ESBMC's checks on `free` fail as
# double-free, so an invalid free is still covered.
CLAIM_KINDS = frozenset({"out-of-bounds", "null-deref", "use-after-free", "double-free"})
VERDICTS = ("PROVEN_SAFE", "BOUNDED_SAFE", "CANDIDATE", "UNKNOWN")
KIND, FUNCTION, FILE, LINE, VERDICT, ENGINE, REACHABLE, IN_MAIN = range(8)


def claims_safe(row: dict[str, Any]) -> bool:
    """Whether the per-obligation verdicts add up to "this program is safe"."""
    if "error" in row or not row["analysed"] or row["blockers"] or row["disagreements"]:
        return False
    return all(o[VERDICT] == "PROVEN_SAFE" for o in row["obligations"]
               if o[REACHABLE] and o[KIND] in CLAIM_KINDS)


def site_verdict(row: dict[str, Any], function: str, line: int, message: str) -> str:
    """How the obligations at a known violation were judged: "wrong" (proven
    safe), "bounded", "not-safe", or "no-site" if none matches."""
    if "error" in row:
        return "not-safe"
    kinds = {k.value for k in kinds_of(message)}
    here = [o[VERDICT] for o in row["obligations"]
            if o[FUNCTION] == function and o[LINE] == line and o[KIND] in kinds]
    if not here:
        # ESBMC reports a statement's first line; fall back to the function.
        here = [o[VERDICT] for o in row["obligations"]
                if o[FUNCTION] == function and o[KIND] in kinds]
    if not here:
        return "no-site"
    if all(v == "PROVEN_SAFE" for v in here):
        return "wrong"
    return "bounded" if all(v in ("PROVEN_SAFE", "BOUNDED_SAFE") for v in here) else "not-safe"


def score(tasks: list[svcomp.Task], rows: dict[str, dict[str, Any]],
          sites: dict[str, dict[str, Any]]) -> dict[str, Any]:
    c: Counter[str] = Counter()
    verdicts: Counter[str] = Counter()
    reasons: Counter[str] = Counter()
    escalated: Counter[str] = Counter()
    by_kind: dict[str, Counter[str]] = {}
    wrong: list[str] = []
    disagreements: list[str] = []
    for t in tasks:
        row = rows.get(t.task_id, {"error": "missing"})
        if "error" in row:
            c["errors"] += 1
            continue
        for o in row["obligations"]:
            verdicts[o[VERDICT]] += 1
            by_kind.setdefault(o[KIND], Counter())[o[VERDICT]] += 1
        reasons.update(row["unknown_reasons"])
        escalated.update(row.get("escalated", {}))
        disagreements += [f"{t.task_id}: {d}" for d in row["disagreements"]]
        c["not_analysed"] += not row["analysed"]
        if claims_safe(row):
            if t.expected:
                c["claimed_safe_correct"] += 1
            elif t.subproperty == "valid-memtrack":
                c["claimed_safe_leak_only"] += 1
            else:
                c["claimed_safe_wrong"] += 1
                wrong.append(f"{t.task_id}: claimed safe, expected {t.subproperty} violation")
        if t.expected and any(o[VERDICT] == "CANDIDATE" and o[IN_MAIN] and o[KIND] in CLAIM_KINDS
                              for o in row["obligations"]):
            c["safe_tasks_with_candidate_in_main"] += 1
    for task_id, s in sites.items():
        c[f"site_{s['judged']}"] += 1
        if s["judged"] == "wrong":
            wrong.append(f"{task_id}: {s['function']}:{s['line']} proven safe, but: {s['message']}")
    return {
        "tasks": len(tasks), "expected_safe": sum(t.expected for t in tasks),
        "counts": dict(sorted(c.items())),
        "obligations": {v: verdicts[v] for v in VERDICTS},
        "by_kind": {k: {v: n[v] for v in VERDICTS} for k, n in sorted(by_kind.items())},
        "unknown_reasons": dict(sorted(reasons.items(), key=lambda kv: (-kv[1], kv[0]))[:15]),
        "escalated": dict(sorted(escalated.items())),
        "wrong": wrong, "disagreements": disagreements,
        "gate_met": not wrong and not disagreements and not c["errors"]
        and verdicts["PROVEN_SAFE"] > 0,
    }


def _verify(tasks: list[svcomp.Task], args: argparse.Namespace) -> None:
    (WORK / "tasks.json").write_text(json.dumps([dataclasses.asdict(t) for t in tasks]))
    subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}",
         "--entrypoint", "/opt/vigilant/venv/bin/python", "-e", "HOME=/tmp",
         "-e", "PYTHONPATH=/src", "-e", "PYTHONDONTWRITEBYTECODE=1",
         "-v", f"{REPO}:/src:ro", "-v", f"{WORK}:/out", "-w", "/src", IMAGE,
         "-m", "bench.phase2_worker", "--tasks", "/out/tasks.json",
         "--root", "/src/.tools/sv-benchmarks", "--out", "/out/rows.jsonl",
         "--jobs", str(args.jobs), "--t0-budget", str(args.t0_budget),
         "--t1-budget", str(args.t1_budget), "--memlimit", args.memlimit], check=True)


def _sites(tasks: list[svcomp.Task], rows: dict[str, dict[str, Any]],
           jobs: int) -> dict[str, dict[str, Any]]:
    bin_ = esbmc.binary()
    if bin_ is None:
        raise SystemExit("phase2: ESBMC not installed on the host (ESBMC=<path>)")
    base = json.loads(BASELINE.read_text())["verdicts"]
    todo = [t for t in tasks if not t.expected
            and base.get(t.task_id, {}).get("verdict") == "false"]

    def one(t: svcomp.Task) -> tuple[str, dict[str, Any]]:
        width = "--32" if t.data_model == "ILP32" else "--64"
        o = esbmc.run(bin_, [t.input_file, width, *SVCOMP_ESBMC_FLAGS], svcomp.ROOT,
                      ESBMC_TIMEOUT_S)
        if o.status != "failed":
            judged = "not-reproduced"
        elif svcomp.esbmc_subproperty(o.message) == "valid-memtrack":
            judged = "leak"
        else:
            judged = site_verdict(rows.get(t.task_id, {"error": "missing"}), o.function, o.line,
                                  o.message)
        return t.task_id, {"function": o.function, "line": o.line, "message": o.message,
                           "judged": judged}

    with ThreadPoolExecutor(max_workers=jobs) as pool:
        return dict(pool.map(one, todo))


def render(r: dict[str, Any]) -> list[str]:
    s, c = r["score"], Counter(r["score"]["counts"])
    total = sum(s["obligations"].values()) or 1
    sites = {k: n for k, n in c.items() if k.startswith("site_")}
    lines = [
        BEGIN, "",
        f"Generated by `python -m bench.phase2` on {r['date']} at `{r['commit']}`. "
        f"{r['corpus']}, {s['tasks']} tasks ({s['expected_safe']} safe). {r['config']}. "
        f"Wall time {r['seconds']:.0f}s"
        + (f" for the last {r['resumed']} tasks of an interrupted run." if r.get("resumed")
           else "."), "",
        "| Check | Result |", "| --- | ---: |",
        f"| Programs wrongly claimed safe | {c['claimed_safe_wrong']} |",
        f"| Known violation sites proven safe | {c['site_wrong']} of {sum(sites.values())} |",
        f"| Engine disagreements (obligations) | {len(s['disagreements'])} |",
        f"| Tasks that failed to run | {c['errors']} |",
        f"| Tasks Clang 18 does not compile (nothing verified) | {c['not_analysed']} |", "",
        f"**Gate met: {'yes' if s['gate_met'] else 'no'}.**", "",
        "What was decided (a tool that always answers UNKNOWN would also have no wrong "
        "verdicts):", "",
        f"- Safe programs claimed safe: {c['claimed_safe_correct']} of {s['expected_safe']}. "
        f"Programs whose only defect is a leak, claimed free of the checked kinds: "
        f"{c['claimed_safe_leak_only']}.",
        "- Known violation sites: " + ", ".join(
            f"{n} {k.removeprefix('site_')}" for k, n in sorted(sites.items())) + ".",
        f"- Safe programs with a hidden CANDIDATE in `main`: "
        f"{c['safe_tasks_with_candidate_in_main']} (not reported as bugs; Vigilant-X lets "
        "`malloc` fail, SV-COMP does not).", "",
        "| Obligation kind | " + " | ".join(VERDICTS) + " |",
        "| --- |" + " ---: |" * len(VERDICTS)]
    for k, n in s["by_kind"].items():
        lines.append(f"| {k} | " + " | ".join(str(n[v]) for v in VERDICTS) + " |")
    lines.append("| **all** | " + " | ".join(
        f"{s['obligations'][v]} ({100 * s['obligations'][v] / total:.1f}%)"
        for v in VERDICTS) + " |")
    if s.get("escalated"):
        lines += ["", "Checks made safe by judging a function as its callers call it (T2): "
                  + ", ".join(f"{n} that were {k}" for k, n in s["escalated"].items())
                  + ". Each task is treated as a closed program."]
    lines += ["", "Main reasons for UNKNOWN: " + "; ".join(
        f"{k} ({n})" for k, n in list(s["unknown_reasons"].items())[:6]) + "."]
    if s["wrong"]:
        lines += ["", "Wrong verdicts:", "", *(f"- `{w}`" for w in s["wrong"])]
    if s["disagreements"]:
        lines += ["", "Disagreements:", "", *(f"- `{d}`" for d in s["disagreements"][:30])]
    return [*lines, "", END]


def _publish(r: dict[str, Any]) -> None:
    RESULTS.write_text(json.dumps(r, indent=1) + "\n")
    md = REPO / "BENCHMARKS.md"
    text, block = md.read_text(), "\n".join(render(r))
    if BEGIN in text:
        text = text[:text.index(BEGIN)] + block + text[text.index(END) + len(END):]
    else:
        text += ("\n## Phase 2: first proofs\n\n"
                 "Exit gate: zero wrong verdicts on the SV-COMP MemSafety subset. How task "
                 "labels, known violation sites and engine disagreements are checked is "
                 "described at the top of `bench/phase2.py`.\n\n" + block + "\n")
    md.write_text(text)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="bench.phase2")
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--jobs", type=int, default=5, help="parallel tasks; ESBMC is memory-hungry")
    ap.add_argument("--t0-budget", type=float, default=10)
    ap.add_argument("--t1-budget", type=float, default=30)
    ap.add_argument("--memlimit", default="2g")
    args = ap.parse_args(argv)
    WORK.mkdir(parents=True, exist_ok=True)
    out = WORK / "rows.jsonl"
    if not args.resume:
        out.unlink(missing_ok=True)
    tasks = svcomp.discover()
    done = len(out.read_text().splitlines()) if out.exists() else 0
    start = time.monotonic()
    commit = _commit()
    _verify(tasks, args)
    rows = {r["task_id"]: r for r in map(json.loads, out.read_text().splitlines())}
    seconds = round(time.monotonic() - start, 1)
    sites = _sites(tasks, rows, args.jobs)
    result: dict[str, Any] = {
        "date": date.today().isoformat(), "commit": commit, "seconds": seconds,
        **({"resumed": len(tasks) - done} if done else {}),
        "corpus": f"sv-benchmarks {svcomp.TAG}, `{svcomp.PROPERTY}`",
        "config": (f"IKOS 3.5 {args.t0_budget:g}s then ESBMC 8.8.0 {args.t1_budget:g}s per "
                   f"function, unwind 8, {args.memlimit} per ESBMC run, {args.jobs} tasks in "
                   "parallel, image `" + IMAGE + "`"),
        "score": score(tasks, rows, sites), "sites": sites,
        "tasks": {t.task_id: {
            "expected": t.expected, "subproperty": t.subproperty,
            **({"error": rows[t.task_id]["error"]} if "error" in rows[t.task_id] else {
                "claimed_safe": claims_safe(rows[t.task_id]),
                "blockers": rows[t.task_id]["blockers"],
                "verdicts": dict(sorted(Counter(
                    o[VERDICT] for o in rows[t.task_id]["obligations"]).items()))})}
            for t in tasks if t.task_id in rows},
    }
    _publish(result)
    print(json.dumps({k: result["score"][k] for k in ("counts", "obligations", "wrong",
                                                       "gate_met")}, indent=1))
    return 0 if result["score"]["gate_met"] else 1


if __name__ == "__main__":
    sys.exit(main())
