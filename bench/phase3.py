"""Phase 3 exit gate: 100% replay precision on Juliet, a first verified real CVE.

    python -m bench.phase3                 # everything
    python -m bench.phase3 --per-cwe 3     # smoke run, not published

Juliet. C cases of NIST Juliet 1.3 (`.tools/juliet13/C`), CWEs whose kind the
replay stage handles, Windows-only cases excluded. `--per-cwe` cases per CWE,
evenly spaced over the sorted list, so the sample is fixed and covers all flow
variants. Each case is built twice: bad-only (-DOMITGOOD) and good-only
(-DOMITBAD). A VERIFIED_BUG in a good-only build is a false report. One in a
bad-only build counts as correct if its kind is the CWE's, and is listed for
review otherwise. Precision is correct / all reports. Cases without a report
are misses, published next to it.

CVEs. bench/cve/<name>/ holds a driver that uses the library's public API as
documented; the library is the unmodified upstream release. The bug must be
verified in the vulnerable release. As a control, the inputs that crash it are run
on the fixed release, which must run them all without any sanitizer report. (A
search on the fixed release says nothing unless it finishes, and it does not.)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections import Counter
from datetime import date
from pathlib import Path
from typing import Any

from bench.run import _commit

REPO = Path(__file__).resolve().parent.parent
WORK = REPO / ".tools" / "phase3"
JULIET = REPO / ".tools" / "juliet13" / "C"
RESULTS = REPO / "bench" / "results" / "phase3-replay.json"
IMAGE = "vigilant-x:dev"
BEGIN, END = "<!-- phase3:begin -->", "<!-- phase3:end -->"
CWES = {   # CWE -> obligation kinds its flaw shows up as
    "CWE121": {"out-of-bounds"}, "CWE122": {"out-of-bounds"}, "CWE124": {"out-of-bounds"},
    "CWE126": {"out-of-bounds"}, "CWE127": {"out-of-bounds"}, "CWE190": {"signed-overflow"},
    "CWE191": {"signed-overflow"}, "CWE369": {"div-by-zero"}, "CWE415": {"double-free"},
    "CWE416": {"use-after-free"}, "CWE476": {"null-deref"},
}
# name -> CVE facts; "bugs": CVE -> the check a verified bug must have.
CVES: dict[str, dict[str, Any]] = {
    "cjson-minify": {
        "url": "https://github.com/DaveGamble/cJSON.git", "vulnerable": "v1.7.10",
        "fixed": "v1.7.11", "sources": ["cJSON.c"], "function": "cJSON_Minify",
        "kind": "out-of-bounds",
        "cves": "CVE-2019-11834 (string literal), CVE-2019-11835 (multiline comment)",
    },
}
_CASE = re.compile(r"^(?P<case>.*_\d{2})(?P<part>[a-e])?\.c$")


def juliet_cases(cwe: str) -> list[tuple[str, list[str]]]:
    """(case, files relative to JULIET), sorted, without Windows-only cases."""
    groups: dict[str, list[str]] = {}
    for f in JULIET.glob(f"testcases/{cwe}_*/**/*.c"):
        m = _CASE.match(f.name)
        if m and "w32" not in f.name:
            groups.setdefault(m["case"], []).append(f.relative_to(JULIET).as_posix())
    return [(c, sorted(fs)) for c, fs in sorted(groups.items())]


def evenly(items: list[Any], n: int) -> list[Any]:
    return items if len(items) <= n else [items[i * len(items) // n] for i in range(n)]


def _juliet_jobs(per_cwe: int, budget: float) -> list[dict[str, Any]]:
    jobs = []
    for cwe in CWES:
        for case, files in evenly(juliet_cases(cwe), per_cwe):
            for build, omit in (("bad", "OMITGOOD"), ("good", "OMITBAD")):
                jobs.append({
                    "id": f"{cwe}/{case}:{build}", "root": "/juliet", "bounds": [8, 128],
                    "budget": budget,
                    "units": [{"file": f, "arguments": [
                        "cc", "-Itestcasesupport", "-DINCLUDEMAIN", f"-D{omit}", "-c", f]}
                        for f in [*files, "testcasesupport/io.c"]]})
    return jobs


def _cve_jobs() -> list[dict[str, Any]]:
    jobs = []
    for name, c in CVES.items():
        for build in ("vulnerable", "fixed"):
            src = WORK / "cve" / name / build
            if not (src / "lib").exists():
                src.mkdir(parents=True, exist_ok=True)
                subprocess.run(["git", "-c", "advice.detachedHead=false", "clone", "--quiet",
                                "--depth", "1", "--branch", c[build], c["url"],
                                str(src / "lib")], check=True)
            shutil.copy(REPO / "bench" / "cve" / name / "driver.c", src / "driver.c")
        units = [{"file": f, "arguments": ["cc", "-Ilib", "-c", f]}
                 for f in ["driver.c", *(f"lib/{s}" for s in c["sources"])]]
        jobs.append({"id": name, "root": f"/out/cve/{name}/vulnerable", "units": units,
                     "bounds": [8], "budget": 120,
                     "control": {"root": f"/out/cve/{name}/fixed", "units": units}})
    return jobs


def score(rows: dict[str, dict[str, Any]]) -> dict[str, Any]:
    table: dict[str, Counter[str]] = {}
    false: list[str] = []
    other: list[str] = []
    for id_, row in sorted(rows.items()):
        if not id_.startswith("CWE"):
            continue
        cwe, build = id_.split("/")[0], id_.rsplit(":", 1)[1]
        t = table.setdefault(cwe, Counter())
        t[f"{build}_builds"] += 1
        if "error" in row:
            t["errors"] += 1
            continue
        kinds = [v["kind"] for v in row["verified"]]
        reports = [f"{id_} {v['kind']} {v['function']}:{v['line']} {v['message']}"
                   for v in row["verified"]]
        t["unmatched"] += len(row["unmatched"])
        if build == "good":
            t["false_reports"] += len(kinds)
            false += reports
            continue
        right = [k in CWES[cwe] for k in kinds]
        t["detected"] += any(right)
        t["correct_reports"] += sum(right)
        other += [r for r, ok in zip(reports, right, strict=True) if not ok]
    total = sum(table.values(), Counter())
    reports_n = total["correct_reports"] + total["false_reports"] + len(other)
    cves = {}
    for name, c in CVES.items():
        vuln = rows.get(name, {"error": "missing"})
        control = vuln.get("control", [])
        hits = [v for v in vuln.get("verified", [])
                if v["function"] == c["function"] and v["kind"] == c["kind"]]
        cves[name] = {
            "verified": hits, "control": control,
            "ok": bool(hits) and bool(control)
            and not any(x["error"] or x["crashed"] for x in control)}
    return {
        "by_cwe": {k: dict(sorted(v.items())) for k, v in table.items()},
        "total": dict(sorted(total.items())), "reports": reports_n,
        "false_reports": false, "other_kind_reports": other, "cves": cves,
        "gate_met": bool(total["correct_reports"]) and not false and not other
        and not total["errors"] and any(c["ok"] for c in cves.values()),
    }


def render(r: dict[str, Any]) -> list[str]:
    s = r["score"]
    t = Counter(s["total"])
    pct = 100 * t["correct_reports"] / s["reports"] if s["reports"] else 0.0
    lines = [
        BEGIN, "",
        f"Generated by `python -m bench.phase3` on {r['date']} at `{r['commit']}`. {r['config']}. "
        f"Wall time {r['seconds']:.0f}s.", "",
        f"**Juliet replay precision: {t['correct_reports']} of {s['reports']} reports correct "
        f"({pct:.1f}%)**, {t['false_reports']} in {t['good_builds']} good-only builds. "
        f"Detected: {t['detected']} of {t['bad_builds']} bad-only builds. "
        "Everything not detected stays unreported, including "
        f"{t['unmatched']} crashes at a place that has no obligation of that kind.", "",
        "| CWE | Bad-only builds | Detected | Correct reports | Good-only builds "
        "| False reports | Errors |", "| --- |" + " ---: |" * 6]
    for cwe, row in s["by_cwe"].items():
        c = Counter(row)
        lines.append(f"| {cwe} | {c['bad_builds']} | {c['detected']} | {c['correct_reports']} "
                     f"| {c['good_builds']} | {c['false_reports']} | {c['errors']} |")
    for title, items in (("False reports", s["false_reports"]),
                         ("Reports of another kind than the CWE's", s["other_kind_reports"])):
        if items:
            lines += ["", f"{title}:", "", *(f"- `{i}`" for i in items[:30])]
    lines += ["", "Real CVEs, on unmodified upstream releases with a driver from `bench/cve/`:", "",
              "| CVEs | Release | Verified | Same inputs on the fixed release |",
              "| --- | --- | --- | --- |"]
    for name, c in s["cves"].items():
        info = CVES[name]
        hits = "; ".join(f"`{Path(v['file']).name}:{v['line']}` {v['message']}"
                         for v in c["verified"]) or "nothing"
        clean = sum(not (x["error"] or x["crashed"]) for x in c["control"])
        fixed = f"{clean} of {len(c['control'])} runs clean"
        lines.append(f"| {info['cves']} | {name} {info['vulnerable']} | {hits} "
                     f"| {info['fixed']}: {fixed} |")
    return [*lines, "", f"**Gate met: {'yes' if s['gate_met'] else 'no'}.**", "", END]


def _publish(r: dict[str, Any]) -> None:
    RESULTS.write_text(json.dumps(r, indent=1) + "\n")
    md = REPO / "BENCHMARKS.md"
    text, block = md.read_text(), "\n".join(render(r))
    if BEGIN in text:
        text = text[:text.index(BEGIN)] + block + text[text.index(END) + len(END):]
    else:
        text += ("\n## Phase 3: witness replay\n\n"
                 "Exit gate: a first verified real CVE and 100% replay precision on Juliet. "
                 "The sample and the scoring are described at the top of `bench/phase3.py`.\n\n"
                 + block + "\n")
    md.write_text(text)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="bench.phase3")
    ap.add_argument("--per-cwe", type=int, default=0, help="smoke run: N cases, not published")
    ap.add_argument("--budget", type=float, default=20, help="ESBMC seconds per bound")
    ap.add_argument("--jobs", type=int, default=5)
    args = ap.parse_args(argv)
    per_cwe = args.per_cwe or 40
    WORK.mkdir(parents=True, exist_ok=True)
    out = WORK / "rows.jsonl"
    out.unlink(missing_ok=True)
    commit = _commit()
    jobs = [*_cve_jobs(), *_juliet_jobs(per_cwe, args.budget)]
    (WORK / "jobs.json").write_text(json.dumps(jobs))
    start = time.monotonic()
    subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}",
         "--entrypoint", "/opt/vigilant/venv/bin/python", "-e", "HOME=/tmp",
         "-e", "PYTHONPATH=/src", "-e", "PYTHONDONTWRITEBYTECODE=1",
         "-v", f"{REPO}:/src:ro", "-v", f"{WORK}:/out", "-v", f"{JULIET}:/juliet:ro",
         "-w", "/src", IMAGE, "-m", "bench.phase3_worker", "--jobs-file", "/out/jobs.json",
         "--out", "/out/rows.jsonl", "--jobs", str(args.jobs)], check=True)
    rows = {r["id"]: r for r in map(json.loads, out.read_text().splitlines())}
    for j in jobs:
        rows.setdefault(j["id"], {"id": j["id"], "error": "missing"})
    result: dict[str, Any] = {
        "date": date.today().isoformat(), "commit": commit,
        "seconds": round(time.monotonic() - start, 1),
        "config": (f"NIST Juliet C 1.3, up to {per_cwe} cases per CWE; ESBMC 8.8.0 from main, "
                   f"unwind 8 then 128, {args.budget:g}s each; replay with clang-18 and gcc, "
                   f"ASan+UBSan, 64-bit; image `{IMAGE}`"),
        "score": score(rows),
        "rows": {k: {f: v for f, v in r.items() if f != "id"} for k, r in sorted(rows.items())},
    }
    if args.per_cwe:
        (WORK / "smoke.json").write_text(json.dumps(result, indent=1))
        print("\n".join(render(result)))
    else:
        _publish(result)
        print(json.dumps({k: result["score"][k] for k in ("total", "gate_met")}, indent=1))
    return 0 if result["score"]["gate_met"] else 1


if __name__ == "__main__":
    sys.exit(main())
