"""Recall on real CVEs: which known bugs does replay from a fuzz target find?

    python -m bench.cves                    # all cases, publish
    python -m bench.cves --only libexif --no-publish

Cases. For each library, every upstream commit whose message cites a CVE and
that changes the library's own source, whether or not we expect to find it. A
case is one fix commit (it may fix several CVEs). Left out, with the reason in
EXCLUDED: CVEs that are not memory-safety bugs, and incomplete duplicates.

Scoring needs no labels of ours. The parent of the fix commit is verified; the
case counts as FOUND only if a bug verified there (a replayed sanitizer crash
that matches an obligation) no longer crashes, on the same input, on the fix
commit built with the same checks, and a function the commit changes is on the
stack of the crash. Without the second condition a fix that makes the library
reject the input earlier would count for any bug behind that point. Every other
bug is counted apart. The parent may hold more than one bug that the commit fixes,
so the function is shown.

Disclosure. Every crashing input also runs on the newest upstream commit
("latest"). A bug that still crashes there may be unknown to the project: it is
left out of the published results, which only count it, and its details go to
.tools/cve/undisclosed.json (not in git) to be reported upstream first.

Entry points are the general drivers in bench/cve/<library>/target.c, written
by us against the public API and shared by all cases of the library. They are
not aimed at any CVE. A bug that needs an API call they do not make, or an
input of gigabytes, is missed and counted as missed.

Seeds are sample files the project had before the fix ("samples": directories in
the parent commit) and ordinary valid files from bench/cve/make_seeds.py. Files
added with or after a fix are never used: they often are the crashing input.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import time
from datetime import date
from pathlib import Path
from typing import Any

from bench.run import _commit

REPO = Path(__file__).resolve().parent.parent
WORK = REPO / ".tools" / "cve"
RESULTS = REPO / "bench" / "results" / "cves.json"
IMAGE = "vigilant-x:dev"
BEGIN, END = "<!-- cves:begin -->", "<!-- cves:end -->"
_EXIF = [f"libexif/{n}.c" for n in (
    "exif-byte-order", "exif-content", "exif-data", "exif-entry", "exif-format", "exif-ifd",
    "exif-loader", "exif-log", "exif-mem", "exif-mnote-data", "exif-tag", "exif-utils",
    *(f"{v}/{n}" for v in ("canon", "fuji", "olympus", "pentax")
      for n in (f"exif-mnote-data-{v}", f"mnote-{v}-entry", f"mnote-{v}-tag")))]
# "latest": the newest upstream commit when the case list was made (2026-12-25).
# "cases": fix commit -> CVEs its message cites.
LIBRARIES: dict[str, dict[str, Any]] = {
    "libexif": {
        "latest": "42006e88aac2",
        "url": "https://github.com/libexif/libexif.git", "sources": _EXIF,
        "flags": ["-I.", "-Ilibexif", '-DGETTEXT_PACKAGE="libexif-12"', '-DLOCALEDIR="/"'],
        "generated": {"config.h": "", "libexif/_stdint.h": "#include <stdint.h>\n"},
        "samples": ["test/testdata"],
        "cases": {
            "28d48aeb7f": "CVE-2012-2814", "51dd79380c": "CVE-2012-2840",
            "f5e7294ab5": "CVE-2012-2813", "03afda072d": "CVE-2012-2812",
            "d79aff4565": "CVE-2012-2841", "8ce72b7f81": "CVE-2012-2836 (1st fix)",
            "00986f6fa9": "CVE-2012-2836 (2nd fix)", "3d40ba705f": "CVE-2012-2837",
            "41bd04234b": "CVE-2016-6328", "75aa73267f": "CVE-2019-9278",
            "5ae5973bed": "CVE-2020-0093", "435e21f050": "CVE-2020-13112",
            "ec412aa458": "CVE-2020-13113", "ce03ad7ef4": "CVE-2020-0198",
            "9266d14b5c": "CVE-2020-0452"}},
    "stb_vorbis": {
        "latest": "21866938dc82",
        "url": "https://github.com/nothings/stb.git", "sources": ["stb_vorbis.c"],
        "flags": ["-I."], "cases": {"98fdfc6df8": "CVE-2019-13217 to CVE-2019-13223"}},
    "expat": {
        "latest": "434fc8385071",
        "url": "https://github.com/libexpat/libexpat.git", "subdir": "expat",
        "sources": ["lib/xmlparse.c", "lib/xmlrole.c", "lib/xmltok.c"],
        "latest_only": ["lib/xcs.c"],
        "flags": ["-I.", "-Ilib", "-DHAVE_EXPAT_CONFIG_H", "-DXML_STATIC"],
        "generated": {"expat_config.h": (
            "#define BYTEORDER 1234\n#define HAVE_MEMMOVE 1\n#define STDC_HEADERS 1\n"
            "#define XML_CONTEXT_BYTES 1024\n#define XML_DTD 1\n#define XML_NS 1\n"
            "#define XML_GE 1\n#define HAVE_GETRANDOM 1\n#define XML_POOR_ENTROPY 1\n")},
        "cases": {
            "ba0f9c3b40": "CVE-2015-1283", "d4f735b88d": "CVE-2016-9063",
            "0adcb34c49": "CVE-2021-45960", "85ae9a2d7d": "CVE-2021-46143",
            "9f93e8036e": "CVE-2022-22822 to CVE-2022-22827", "847a645152": "CVE-2022-23852",
            "ede41d1e18": "CVE-2022-23990", "98599f6dcc": "CVE-2026-66046"}},
    "cJSON": {
        "latest": "6d9f2443ab07",
        "url": "https://github.com/DaveGamble/cJSON.git", "flags": ["-I."],
        "sources": ["cJSON.c", "cJSON_Utils.c"], "samples": ["fuzzing/inputs", "tests/inputs"],
        "cases": {"60ff122ef5": "CVE-2023-50471, CVE-2023-50472", "a328d65ad4": "CVE-2023-26819",
                  "74e1ff4994": "CVE-2025-57052"}},
}
EXCLUDED = {
    "libexif 6aa11df549 (CVE-2018-20030)": "unbounded recursion",
    "libexif e6a38a1a23 (CVE-2020-13114)": "long running time",
    "expat c4bf96bb51 (CVE-2017-9233)": "infinite loop",
    "expat 3f0a0cb644 (CVE-2022-25235)": "missing encoding validation, harms the application",
    "expat a2fe525e66, 2ba6c76fca (CVE-2022-25236)": "namespace injection",
    "expat f0bec73b01 (CVE-2015-1283)": "rework of an earlier fix",
    "expat d5a654b488 (CVE-2026-50219)": "calling the parser from its own handler",
}


def _git(repo: Path, *args: str) -> bytes:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True).stdout


def checkout(lib: str, sha: str) -> Path:
    """The tree of a commit, with the generated headers and our driver."""
    c = LIBRARIES[lib]
    clone = WORK / "git" / lib.removesuffix("_vorbis")
    if not clone.exists():
        clone.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "clone", "--quiet", "--bare", "--filter=blob:none", c["url"],
                        str(clone)], check=True)
    full = _git(clone, "rev-parse", sha).decode().strip()
    tree = WORK / "trees" / lib / full[:12]
    if not tree.exists():
        paths = [c["subdir"]] if "subdir" in c else []
        tree.mkdir(parents=True)
        with tarfile.open(fileobj=io.BytesIO(_git(clone, "archive", full, *paths))) as tar:
            tar.extractall(tree, filter="data")
    root = tree / str(c.get("subdir", ""))
    for name, text in c.get("generated", {}).items():
        (root / name).write_text(text)
    (root / "vx_target.c").write_bytes((REPO / "bench" / "cve" / lib / "target.c").read_bytes())
    return root


def changed_lines(diff: str) -> dict[str, list[tuple[int, int]]]:
    """File -> line ranges of the old version that a `git diff -U0` touches."""
    out: dict[str, list[tuple[int, int]]] = {}
    name = ""
    for line in diff.splitlines():
        if line.startswith("--- "):
            name = line[4:].removeprefix("a/")
        elif m := re.match(r"@@ -(\d+)(?:,(\d+))? ", line):
            first, n = int(m[1]), int(m[2] or 1)
            out.setdefault(name, []).append((first, first + max(n, 1) - 1))
    return out


def jobs(only: str | None, runs: int, budget: float) -> list[dict[str, Any]]:
    out = []
    for lib, c in LIBRARIES.items():
        if only not in (None, lib):
            continue
        def build(files: list[str], flags: list[str] = c["flags"]) -> list[dict[str, Any]]:
            return [{"file": f, "arguments": ["cc", *flags, "-w", "-c", f]} for f in files]

        units = build(["vx_target.c", *c["sources"]])
        latest_units = units + build(c.get("latest_only", []))
        for sha, cves in c["cases"].items():
            newest = checkout(lib, c["latest"])
            before, after = checkout(lib, f"{sha}^"), checkout(lib, sha)
            clone = WORK / "git" / lib.removesuffix("_vorbis")
            diff = _git(clone, "diff", "-U0", "--relative=" + c.get("subdir", ""), f"{sha}^", sha,
                        "--", "*.c").decode(errors="replace")
            out.append({"id": f"{lib} {sha}", "changed": changed_lines(diff),
                        "library": lib, "fix": sha, "cves": cves,
                        "root": f"/out/{before.relative_to(WORK)}", "units": units,
                        "control": f"/out/{after.relative_to(WORK)}", "runs": runs,
                        "latest": f"/out/{newest.relative_to(WORK)}",
                        "latest_units": latest_units,
                        "seeds": [f"/src/bench/cve/{lib}/seeds",
                                  *(f"/out/{(before / d).relative_to(WORK)}"
                                    for d in c.get("samples", []) if (before / d).is_dir())],
                        "budget": budget})
    return out


def withhold(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Take the bugs that the newest upstream version still has out of `rows`.
    Anything that crashed without a verdict may be one too, so only its hash stays."""
    held = []
    for r in rows:
        for b in r.get("verified", []):
            if not b["latest_clean"]:
                held.append({"case": r["id"], **b})
        r["verified"] = [b for b in r.get("verified", []) if b["latest_clean"]]
        for u in r.get("unmatched", []):
            held.append({"case": r["id"], "unmatched": u})
        r["unmatched"] = [hashlib.sha256(u.encode()).hexdigest()[:16]
                          for u in r.get("unmatched", [])]
    return held


def fixed_bugs(row: dict[str, Any]) -> list[dict[str, Any]]:
    """Verified bugs that the fix commit removes, in code that it changes."""
    return [b for b in row.get("verified", []) if b["control_clean"] and b["through_change"]]


def score(rows: list[dict[str, Any]]) -> dict[str, Any]:
    by_lib: dict[str, list[int]] = {}
    for r in rows:
        n = by_lib.setdefault(r["library"], [0, 0])
        n[0] += bool(fixed_bugs(r))
        n[1] += 1
    return {"cases": len(rows), "found": sum(n[0] for n in by_lib.values()), "by_library": by_lib,
            "other_bugs": len({(r["library"], b["function"], b["kind"]) for r in rows
                               for b in r.get("verified", []) if b not in fixed_bugs(r)}),
            "errors": [f"{r['id']}: {r['error']}" for r in rows if "error" in r]}


def render(result: dict[str, Any]) -> list[str]:
    s = result["score"]
    lines = [BEGIN, "",
             f"Generated by `python -m bench.cves` on {result['date']} at `{result['commit']}`. "
             f"{result['config']}. Wall time {result['seconds']:.0f}s.", "",
             f"**Found: {s['found']} of {s['cases']} CVE fixes.** Other verified bugs in these "
             f"releases (function and kind): {s['other_bugs']}. Withheld because the newest "
             f"upstream version still has them: {s['withheld']}. Errors: {len(s['errors'])}.", "",
             "| Library | Fix | CVEs | Bugs the fix removes | Notes |",
             "| --- | --- | --- | --- | --- |"]
    for r in result["rows"]:
        bugs = "<br>".join(dict.fromkeys(
            f"`{b['function']}` {Path(b['file']).name}:{b['line']} {b['kind']}"
            for b in fixed_bugs(r))) or "not found"
        notes = r["error"] if "error" in r else "; ".join(
            n.split(": ", 1)[-1] for n in r["notes"])
        lines.append(f"| {r['library']} | `{r['fix']}` | {r['cves']} | {bugs} | "
                     f"{notes.replace('|', '/')[:160]} |")
    lines += ["", "Left out: " + "; ".join(f"{k}: {v}" for k, v in EXCLUDED.items()) + "."]
    return [*lines, "", END]


def publish(result: dict[str, Any]) -> None:
    RESULTS.write_text(json.dumps(result, indent=1) + "\n")
    md = REPO / "BENCHMARKS.md"
    text, block = md.read_text(), "\n".join(render(result))
    if BEGIN in text:
        text = text[:text.index(BEGIN)] + block + text[text.index(END) + len(END):]
    else:
        text += ("\n## Recall on real CVEs\n\nNot a gate. How cases are chosen and scored is "
                 "described at the top of `bench/cves.py`.\n\n" + block + "\n")
    md.write_text(text)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="bench.cves")
    ap.add_argument("--only", choices=list(LIBRARIES))
    ap.add_argument("--runs", type=int, default=150_000, help="inputs per round")
    ap.add_argument("--budget", type=float, default=300, help="seconds per round, a safety net")
    ap.add_argument("--jobs", type=int, default=6)
    ap.add_argument("--no-publish", action="store_true")
    args = ap.parse_args(argv)
    if args.only and not args.no_publish:
        ap.error("--only needs --no-publish")
    commit = _commit()
    todo = jobs(args.only, args.runs, args.budget)
    (WORK / "jobs.json").write_text(json.dumps(todo))
    start = time.monotonic()
    p = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--cpus", str(args.jobs),
         "--user", f"{os.getuid()}:{os.getgid()}",
         "--entrypoint", "/opt/vigilant/venv/bin/python", "-e", "HOME=/tmp",
         "-e", "PYTHONPATH=/src", "-e", "PYTHONDONTWRITEBYTECODE=1", "-v", f"{REPO}:/src:ro",
         "-v", f"{WORK}:/out:ro", "-w", "/src", IMAGE, "-m", "bench.targets_worker",
         "/out/jobs.json", str(args.jobs)], check=True, stdout=subprocess.PIPE, text=True)
    done = {r["id"]: r for r in map(json.loads, p.stdout.splitlines())}
    rows = [{**{k: j[k] for k in ("id", "library", "fix", "cves")},
             **done.get(j["id"], {"error": "missing"})} for j in todo]
    held = withhold(rows)
    (WORK / "undisclosed.json").write_text(json.dumps(held, indent=1))
    withheld = len({(h["case"].split()[0], h["function"], h["kind"])
                    for h in held if "function" in h})
    result: dict[str, Any] = {
        "date": date.today().isoformat(), "commit": commit,
        "seconds": round(time.monotonic() - start, 1),
        "config": f"libFuzzer (Clang 18), {args.runs} inputs per round, up to 10 rounds, fixed "
                  "random seeds, sample files from before each fix and generic ones; replay "
                  f"with clang-18 and gcc, ASan+UBSan; image `{IMAGE}`",
        "score": {**score(rows), "withheld": withheld}, "rows": rows}
    (WORK / "last.json").write_text(json.dumps(result, indent=1))    # not in git
    if args.no_publish:
        print("\n".join(render(result)))
    else:
        publish(result)
        print(json.dumps(result["score"], indent=1))
    return 1 if result["score"]["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
