"""Phase 4 exit gate: publish the candidate-to-verified ratio and PR time.

    python -m bench.phase4                          # everything
    python -m bench.phase4 --per-cwe 1 --commits 2  # smoke run, not published

Candidates. Stages 1-4 on bad-only builds of NIST Juliet C (the sample of
bench/phase3.py, fewer cases), each a closed program. For every engine trace:
ruled out by its calling contexts (T2), verified by replay, or left a hidden
CANDIDATE. A crash on a check that was PROVEN_SAFE is a soundness violation and
fails the run.

PR time. The first-parent history of an open-source C library: every commit or
merge that changes the analysed files is one "PR", verified with `--since` its
predecessor and one evidence store, as CI would with a warm cache. The time is
wall clock for everything (parsing, scoping, engines), without replay, since a
library has no `main`. The final commit is also verified from scratch; verdicts
that differ from the incremental ones are listed.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import statistics
import subprocess
import sys
import tarfile
import time
from collections import Counter
from datetime import date
from pathlib import Path
from typing import Any

from bench.phase3 import CWES, IMAGE, JULIET, evenly, juliet_cases
from bench.run import _commit

REPO = Path(__file__).resolve().parent.parent
WORK = REPO / ".tools" / "phase4"
RESULTS = REPO / "bench" / "results" / "phase4-incremental.json"
BEGIN, END = "<!-- phase4:begin -->", "<!-- phase4:end -->"
PROJECTS: dict[str, dict[str, Any]] = {
    "cJSON": {"url": "https://github.com/DaveGamble/cJSON.git", "tag": "v1.7.18",
              "sources": ["cJSON.c", "cJSON_Utils.c"], "headers": ["cJSON.h", "cJSON_Utils.h"],
              "flags": []},
    "zlib": {"url": "https://github.com/madler/zlib.git", "tag": "v1.3.1",
             "sources": [f"{n}.c" for n in (
                 "adler32", "compress", "crc32", "deflate", "gzclose", "gzlib", "gzread",
                 "gzwrite", "infback", "inffast", "inflate", "inftrees", "trees", "uncompr",
                 "zutil")],
             "headers": ["*.h"], "flags": ["-DHAVE_UNISTD_H"]},
}


def _git(repo: Path, *args: str) -> bytes:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True).stdout


def _history_job(name: str, commits: int) -> dict[str, Any]:
    p = PROJECTS[name]
    clone = WORK / "git" / name
    if not clone.exists():
        clone.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "clone", "--quiet", p["url"], str(clone)], check=True)
    log = _git(clone, "log", "--first-parent", "--format=%H", p["tag"], "--",
               *p["sources"], *p["headers"]).decode().split()[:commits]
    shas = [_git(clone, "rev-parse", f"{log[-1]}^").decode().strip(), *reversed(log)]
    steps = []
    for sha in shas:
        tree = WORK / "trees" / name / sha[:12]
        if not tree.exists():
            tree.mkdir(parents=True)
            with tarfile.open(fileobj=io.BytesIO(_git(clone, "archive", sha))) as tar:
                tar.extractall(tree, filter="data")
        steps.append({"commit": sha, "root": f"/out/trees/{name}/{sha[:12]}", "units": [
            {"file": f, "arguments": ["cc", "-I.", *p["flags"], "-c", f]} for f in p["sources"]]})
    return {"type": "history", "id": name, "steps": steps}


def _program_jobs(per_cwe: int) -> list[dict[str, Any]]:
    return [{"type": "program", "id": f"{cwe}/{case}", "root": "/juliet", "units": [
        {"file": f, "arguments": ["cc", "-Itestcasesupport", "-DINCLUDEMAIN", "-DOMITGOOD",
                                  "-c", f]} for f in [*files, "testcasesupport/io.c"]]}
            for cwe in CWES for case, files in evenly(juliet_cases(cwe), per_cwe)]


def score(rows: dict[str, dict[str, Any]]) -> dict[str, Any]:
    programs = {k: r for k, r in rows.items() if r["type"] == "program"}
    histories = {k: r for k, r in rows.items() if r["type"] == "history"}
    counts: Counter[str] = Counter()
    reasons: Counter[str] = Counter()
    c: Counter[str] = Counter()
    unsound: list[str] = []
    disagreements: list[str] = []
    for k, r in sorted(programs.items()):
        if "error" in r:
            continue
        counts.update(r["counts"])
        reasons.update(r["unknown_reasons"])
        c.update(ruled_out=r["ruled_out"], unknown_closed=r["unknown_closed"])
        unsound += [f"{k}: {v}" for v in r["soundness_violations"]]
        disagreements += [f"{k}: {d}" for d in r["disagreements"]]
    prs: dict[str, Any] = {}
    for k, r in sorted(histories.items()):
        if "error" in r:
            continue
        times = [s["seconds"] for s in r["steps"][1:]]
        prs[k] = {"prs": len(times), "p50": round(statistics.median(times), 1),
                  "max": max(times), "base_seconds": r["steps"][0]["seconds"],
                  "functions": r["steps"][-1]["functions"],
                  "affected_p50": statistics.median(s["affected"] for s in r["steps"][1:]),
                  "obligations": r["final_obligations"], "differ": r["differ"],
                  "counts": r["final_counts"], "unknown_reasons": r["unknown_reasons"]}
        disagreements += [f"{k} {s['commit'][:7]}: {d}" for s in r["steps"]
                          for d in s["disagreements"]]
    steps = [s for r in histories.values() if "error" not in r for s in r["steps"][1:]]
    all_times = [s["seconds"] for s in steps]
    real = [s["seconds"] for s in steps if s["affected"]]
    errors = [f"{k}: {r['error']}" for k, r in sorted(rows.items()) if "error" in r]
    return {
        "programs": len(programs), "counts": dict(counts), "ruled_out": c["ruled_out"],
        "unknown_closed": c["unknown_closed"], "unknown_reasons": dict(reasons.most_common(10)),
        "projects": prs, "prs": len(all_times),
        "pr_p50": round(statistics.median(all_times), 1) if all_times else None,
        "prs_affecting": len(real),
        "pr_p50_affecting": round(statistics.median(real), 1) if real else None,
        "soundness_violations": unsound, "disagreements": disagreements, "errors": errors,
        "gate_met": bool(all_times) and counts["VERIFIED_BUG"] > 0 and not unsound
        and not errors and not disagreements,
    }


def render(r: dict[str, Any]) -> list[str]:
    s = r["score"]
    n = Counter(s["counts"])
    left, verified = n["CANDIDATE"], n["VERIFIED_BUG"]
    ratio = f"{left / verified:.2f}" if verified else "undefined"
    lines = [
        BEGIN, "",
        f"Generated by `python -m bench.phase4` on {r['date']} at `{r['commit']}`. {r['config']}. "
        f"Wall time {r['seconds']:.0f}s.", "",
        f"**Hidden candidates per verified bug: {ratio}** ({left} candidates, {verified} "
        f"verified) on {s['programs']} bad-only Juliet builds. Judging functions in their "
        f"calling contexts (T2) ruled out {s['ruled_out']} candidates and closed "
        f"{s['unknown_closed']} checks that were UNKNOWN.", "",
        f"**PR time, median: {s['pr_p50']}s** over {s['prs']} PRs, with a warm evidence store. "
        f"{s['prs'] - s['prs_affecting']} of them affect no function (comments, for example); "
        f"the median of the other {s['prs_affecting']} is {s['pr_p50_affecting']}s. Functions "
        "that end UNKNOWN because of an unmodelled call cost almost no time.", "",
        "| Project | PRs | Median | Slowest | Full run (cold) | Functions | Affected (median) |",
        "| --- |" + " ---: |" * 6]
    for k, p in s["projects"].items():
        lines.append(f"| {k} | {p['prs']} | {p['p50']}s | {p['max']}s | {p['base_seconds']}s "
                     f"| {p['functions']} | {p['affected_p50']:g} |")
    lines += ["", "Verdicts:", "", "| Corpus | Proven | Bounded | Candidate | Verified | Unknown |",
              "| --- |" + " ---: |" * 5]
    for k, cnt in [("Juliet sample", s["counts"]),
                   *((f"{k} (last commit)", p["counts"]) for k, p in s["projects"].items())]:
        lines.append(f"| {k} | " + " | ".join(str(cnt.get(v, 0)) for v in (
            "PROVEN_SAFE", "BOUNDED_SAFE", "CANDIDATE", "VERIFIED_BUG", "UNKNOWN")) + " |")
    for k, p in s["projects"].items():
        lines += ["", f"{k}: {len(p['differ'])} of {p['obligations']} verdicts differ between the "
                  "incremental runs and a run from scratch"
                  + ("; ".join([":"] + [f"`{d[1]}:{d[2]} {d[0]}` {d[3]} vs {d[4]}"
                                        for d in p["differ"][:10]]) if p["differ"] else "") + "."]
    lines += ["", "Main reasons for UNKNOWN on Juliet: "
              + "; ".join(f"{k} ({v})" for k, v in list(s["unknown_reasons"].items())[:5]) + "."]
    for title, items in (("Soundness violations", s["soundness_violations"]),
                         ("Engine disagreements", s["disagreements"]), ("Errors", s["errors"])):
        lines += ["", f"{title}: {len(items)}."]
        lines += ["", *(f"- `{i}`" for i in items[:20])] if items else []
    return [*lines, "", f"**Gate met: {'yes' if s['gate_met'] else 'no'}.**", "", END]


def _publish(r: dict[str, Any]) -> None:
    RESULTS.write_text(json.dumps(r, indent=1) + "\n")
    md = REPO / "BENCHMARKS.md"
    text, block = md.read_text(), "\n".join(render(r))
    if BEGIN in text:
        text = text[:text.index(BEGIN)] + block + text[text.index(END) + len(END):]
    else:
        text += ("\n## Phase 4: composition and incremental runs\n\n"
                 "Exit gate: candidate-to-verified ratio and median PR time, measured and "
                 "published. How is described at the top of `bench/phase4.py`.\n\n" + block + "\n")
    md.write_text(text)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="bench.phase4")
    ap.add_argument("--per-cwe", type=int, default=0, help="smoke run: N cases, not published")
    ap.add_argument("--commits", type=int, default=10, help="PRs per project")
    ap.add_argument("--jobs", type=int, default=5)
    args = ap.parse_args(argv)
    per_cwe = args.per_cwe or 20
    WORK.mkdir(parents=True, exist_ok=True)
    out = WORK / "rows.jsonl"
    out.unlink(missing_ok=True)
    commit = _commit()
    jobs = [*(_history_job(n, args.commits) for n in PROJECTS), *_program_jobs(per_cwe)]
    (WORK / "jobs.json").write_text(json.dumps(jobs))
    start = time.monotonic()
    subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}",
         "--entrypoint", "/opt/vigilant/venv/bin/python", "-e", "HOME=/tmp",
         "-e", "PYTHONPATH=/src", "-e", "PYTHONDONTWRITEBYTECODE=1",
         "-v", f"{REPO}:/src:ro", "-v", f"{WORK}:/out", "-v", f"{JULIET}:/juliet:ro",
         "-w", "/src", IMAGE, "-m", "bench.phase4_worker", "--jobs-file", "/out/jobs.json",
         "--out", "/out/rows.jsonl", "--jobs", str(args.jobs)], check=True)
    rows = {r["id"]: r for r in map(json.loads, out.read_text().splitlines())}
    for j in jobs:
        rows.setdefault(j["id"], {"id": j["id"], "type": j["type"], "error": "missing"})
    result: dict[str, Any] = {
        "date": date.today().isoformat(), "commit": commit,
        "seconds": round(time.monotonic() - start, 1),
        "config": (f"NIST Juliet C 1.3, {per_cwe} cases for each of {len(CWES)} CWEs; "
                   f"IKOS 3.5 10s and ESBMC 8.8.0 30s per function, unwind 8, {args.jobs} "
                   f"workers on {os.cpu_count()} hardware threads; image `{IMAGE}`"),
        "score": score(rows),
        "rows": {k: {f: v for f, v in r.items() if f != "id"} for k, r in sorted(rows.items())},
    }
    if args.per_cwe:
        (WORK / "smoke.json").write_text(json.dumps(result, indent=1))
        print("\n".join(render(result)))
    else:
        _publish(result)
        print("\n".join(render(result)))
    return 0 if result["score"]["gate_met"] else 1


if __name__ == "__main__":
    sys.exit(main())
