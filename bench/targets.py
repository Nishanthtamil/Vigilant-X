"""Bugs found from the projects' own fuzz targets (replay/fuzz.py).

    python -m bench.targets            # verify, control, publish

Each library is an unmodified upstream release, entered through a fuzz target
its authors wrote. A release that ships none gets the target of a later release
of the same library ("target from"); no driver is ours. Only stage 4 runs.

Control: every input that verified a bug is run again on the newest release
listed for the library, which must finish it without a sanitizer report. That a
newest release has no bug here only means none was found in this many runs.
A search cut short by the clock is listed: its result can vary by machine.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from datetime import date
from pathlib import Path
from typing import Any

from bench.run import _commit

REPO = Path(__file__).resolve().parent.parent
WORK = REPO / ".tools" / "targets"
RESULTS = REPO / "bench" / "results" / "targets.json"
IMAGE = "vigilant-x:dev"
BEGIN, END = "<!-- targets:begin -->", "<!-- targets:end -->"
_LZ4 = ["-Ilib", "-DLZ4_DEBUG=1", "-DXXH_NAMESPACE=LZ4_",
        "-DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION"]       # upstream's ossfuzz/Makefile
_LZ4_SOURCES = ["ossfuzz/lz4_helpers.c", "ossfuzz/fuzz_data_producer.c", "lib/lz4.c",
                "lib/lz4hc.c", "lib/lz4frame.c", "lib/xxhash.c"]
# "releases": tag -> tag the targets come from. The last one is the control.
LIBRARIES: dict[str, dict[str, Any]] = {
    "cJSON": {
        "url": "https://github.com/DaveGamble/cJSON.git", "flags": ["-I."],
        "targets": ["fuzzing/cjson_read_fuzzer.c"], "sources": ["cJSON.c"],
        "releases": {"v1.5.0": "v1.7.18", "v1.7.10": "v1.7.18", "v1.7.18": "v1.7.18"}},
    "md4c": {
        "url": "https://github.com/mity/md4c.git", "flags": ["-Isrc"],
        "targets": ["test/fuzzers/fuzz-mdhtml.c"],
        "sources": ["src/md4c-html.c", "src/md4c.c", "src/entity.c"],
        "releases": {"release-0.4.5": "v0.6.0", "release-0.4.7": "v0.6.0", "v0.6.0": "v0.6.0"}},
    "lz4": {
        "url": "https://github.com/lz4/lz4.git", "flags": _LZ4, "sources": _LZ4_SOURCES,
        "targets": ["ossfuzz/decompress_fuzzer.c", "ossfuzz/decompress_frame_fuzzer.c"],
        "releases": {"v1.9.3": "v1.9.3", "v1.12.0": "v1.12.0"}},
    "miniz": {
        "url": "https://github.com/richgel999/miniz.git", "flags": ["-I."],
        "targets": ["tests/uncompress_fuzzer.c", "tests/small_fuzzer.c", "tests/zip_fuzzer.c"],
        "sources": ["miniz.c", "miniz_tdef.c", "miniz_tinfl.c", "miniz_zip.c"],
        # Written by upstream's CMake build.
        "generated": {"miniz_export.h": "#define MINIZ_EXPORT\n"},
        "releases": {"2.2.0": "2.2.0", "3.1.2": "3.1.2"}},
}


def checkout(lib: str, tag: str) -> Path:
    path = WORK / "src" / f"{lib}-{tag}"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "-c", "advice.detachedHead=false", "clone", "--quiet", "--depth",
                        "1", "--branch", tag, LIBRARIES[lib]["url"], str(path)], check=True)
    for name, text in LIBRARIES[lib].get("generated", {}).items():
        (path / name).write_text(text)
    return path


def jobs(runs: int, budget: float) -> list[dict[str, Any]]:
    out = []
    for lib, c in LIBRARIES.items():
        newest = list(c["releases"])[-1]
        for tag, target_tag in c["releases"].items():
            root = checkout(lib, tag)
            for target in c["targets"]:
                if tag != target_tag:
                    (root / target).parent.mkdir(parents=True, exist_ok=True)
                    (root / target).write_bytes((checkout(lib, target_tag) / target).read_bytes())
                units = [{"file": f, "arguments": ["cc", *c["flags"], "-c", f]}
                         for f in [target, *c["sources"]]]
                out.append({"id": f"{lib} {tag} {Path(target).stem}", "library": lib,
                            "release": tag, "target": target, "target_from": target_tag,
                            "root": f"/out/src/{lib}-{tag}", "units": units, "runs": runs,
                            "budget": budget,
                            "control": f"/out/src/{lib}-{newest}" if tag != newest else None})
    return out


def score(rows: list[dict[str, Any]]) -> dict[str, Any]:
    bugs = [(r, b) for r in rows for b in r.get("verified", [])]
    return {"bugs": len(bugs),
            "bugs_in_newest": [f"{r['id']}: {b['function']}:{b['line']}"
                               for r, b in bugs if r["control"] is None],
            "control_failures": [f"{r['id']}: {b['function']}:{b['line']}"
                                 for r, b in bugs if r["control"] and not b["control_clean"]],
            "errors": [f"{r['id']}: {r['error']}" for r in rows if "error" in r]}


def render(result: dict[str, Any]) -> list[str]:
    s = result["score"]
    lines = [BEGIN, "",
             f"Generated by `python -m bench.targets` on {result['date']} at "
             f"`{result['commit']}`. {result['config']}. Wall time {result['seconds']:.0f}s.", "",
             f"**{s['bugs']} verified bugs**; {len(s['bugs_in_newest'])} of them in the "
             f"newest release listed per library. Crashing inputs that also crash that one: "
             f"{len(s['control_failures'])}. Errors: {len(s['errors'])}.", "",
             "| Library | Release | Target (from) | Verified bugs | Notes |",
             "| --- | --- | --- | --- | --- |"]
    for r in result["rows"]:
        bugs = "<br>".join(f"`{b['function']}` {Path(b['file']).name}:{b['line']} {b['kind']}"
                           for b in r.get("verified", [])) or "none found"
        notes = "; ".join([r["error"]] if "error" in r else [
            *(n.split(": ", 1)[-1] for n in r["notes"]), *(f"crash without a kind: {u}"
                                                           for u in r["unmatched"])])
        lines.append(f"| {r['library']} | {r['release']} | {Path(r['target']).name} "
                     f"({r['target_from']}) | {bugs} | {notes.replace('|', '/')} |")
    for title in ("bugs_in_newest", "control_failures", "errors"):
        if s[title]:
            lines += ["", f"{title}: " + "; ".join(s[title])]
    return [*lines, "", END]


def publish(result: dict[str, Any]) -> None:
    RESULTS.write_text(json.dumps(result, indent=1) + "\n")
    md = REPO / "BENCHMARKS.md"
    text, block = md.read_text(), "\n".join(render(result))
    if BEGIN in text:
        text = text[:text.index(BEGIN)] + block + text[text.index(END) + len(END):]
    else:
        text += ("\n## Bugs found from the projects' own fuzz targets\n\n"
                 "Not a gate. What is run, and the control, is described at the top of "
                 "`bench/targets.py`.\n\n" + block + "\n")
    md.write_text(text)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="bench.targets")
    ap.add_argument("--runs", type=int, default=300_000, help="inputs per round")
    ap.add_argument("--budget", type=float, default=120, help="seconds per round, a safety net")
    ap.add_argument("--jobs", type=int, default=6)
    ap.add_argument("--no-publish", action="store_true")
    args = ap.parse_args(argv)
    commit = _commit()
    (WORK / "src").mkdir(parents=True, exist_ok=True)
    todo = jobs(args.runs, args.budget)
    (WORK / "jobs.json").write_text(json.dumps(todo))
    start = time.monotonic()
    p = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}",
         "--entrypoint", "/opt/vigilant/venv/bin/python", "-e", "HOME=/tmp",
         "-e", "PYTHONPATH=/src", "-e", "PYTHONDONTWRITEBYTECODE=1", "-v", f"{REPO}:/src:ro",
         "-v", f"{WORK}:/out:ro", "-w", "/src", IMAGE, "-m", "bench.targets_worker",
         "/out/jobs.json", str(args.jobs)], check=True, stdout=subprocess.PIPE, text=True)
    done = {r["id"]: r for r in map(json.loads, p.stdout.splitlines())}
    rows = [{**{k: j[k] for k in ("id", "library", "release", "target", "target_from", "control")},
             **done.get(j["id"], {"error": "missing"})} for j in todo]
    result: dict[str, Any] = {"date": date.today().isoformat(), "commit": commit,
              "seconds": round(time.monotonic() - start, 1),
              "config": f"libFuzzer (Clang 18), {args.runs} inputs per round, up to 5 rounds, "
                        f"fixed seeds, no seed corpus; replay with clang-18 and gcc, ASan+UBSan; "
                        f"image `{IMAGE}`",
              "score": score(rows), "rows": rows}
    if args.no_publish:
        print("\n".join(render(result)))
    else:
        publish(result)
        print(json.dumps(result["score"], indent=1))
    return 1 if result["score"]["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
