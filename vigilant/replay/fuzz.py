"""
vigilant/replay/fuzz.py
───────────────────────
Stage 4 from the project's own fuzz targets.

A library has no `main`, but many ship `LLVMFuzzerTestOneInput`: a caller,
written by the library's authors, that must survive any bytes. A crash that
starts there is reachable through the public API as its authors use it.

libFuzzer (part of the pinned Clang) proposes inputs and nothing else. Each
input it stops on is run again by runner.py, on the plain sources with both
compilers, and only a crash that matches an obligation counts (crash.py).
Finding nothing is no evidence of safety and changes no verdict.

libFuzzer stops at its first crash, which would hide every bug behind it. So
the target is fuzzed in rounds: the functions that crashed are built without
sanitizers in the next round. The replay build always checks everything.

Seed and number of runs are fixed. The time budget is only a safety net; if it
cuts a round short, the result depends on the machine and a note says so.
"""

from __future__ import annotations

import re
import tempfile
from collections.abc import Iterable
from pathlib import Path

from vigilant.engines.base import run_tool
from vigilant.engines.flags import absolute_preprocessor, tool_args
from vigilant.frontend.compile_db import CompileUnit
from vigilant.frontend.facts import Function
from vigilant.obligations.model import Obligation
from vigilant.pipeline import Analysis
from vigilant.replay.crash import parse_crash, unplaced
from vigilant.replay.runner import LINK, SANITIZE, Program, link, reached_missing, sandboxed
from vigilant.replay.search import SearchResult, entry_units, record

TARGET = "LLVMFuzzerTestOneInput"
CC = "clang-18"
# libFuzzer counts a new stack depth as progress. The depth depends on how the
# randomised stack start is aligned, so equal runs took one of two courses
# (measured 2026-12-25: 7 against 5 of 12).
DETERMINISTIC = ["-fno-sanitize-coverage=stack-depth"]
ROUNDS = 5
INPUT_TIMEOUT_S = 5         # one input running longer is a hang
_ENV = ["ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1:color=never",
        "UBSAN_OPTIONS=print_stacktrace=1:color=never"]
_DONE = re.compile(r"^Done (\d+) runs in ", re.M)


def is_fuzz_target(fn: Function) -> bool:
    return fn.name == TARGET and fn.externally_visible and not fn.is_method


def build(units: list[CompileUnit], work: Path,
          skip: set[str]) -> tuple[Path | None, str, list[str]]:
    """The fuzzing binary, or why there is none, and the symbols it lacks.
    `skip`: functions left unchecked."""
    ignore, exe = work / "ignore.txt", work / "fuzz"
    ignore.write_text("".join(f"fun:{name}\n" for name in sorted(skip)))
    objects = []
    for i, u in enumerate(units):
        args = tool_args(u)
        if not args.ok or args.language != "c" or args.word_size != 64:
            return None, f"cannot fuzz {u.file.name}: only 64-bit C with plain flags", []
        obj = str(work / f"fuzz-{i}.o")
        r = run_tool([CC, *([f"-std={args.std}"] if args.std else []), *SANITIZE, "-O1",
                      "-fsanitize=fuzzer-no-link", *DETERMINISTIC,
                      f"-fsanitize-ignorelist={ignore}",
                      *absolute_preprocessor(u, args.preprocessor), "-c", str(u.file), "-o", obj],
                     60, cwd=work)
        if r.returncode != 0:
            return None, f"{CC} failed on {u.file.name}: {r.stderr.strip()[:300]}", []
        objects.append(obj)
    r, missing = link([CC, *SANITIZE, "-fsanitize=fuzzer", *objects, "-o", str(exe), *LINK],
                      60, work)
    return (exe, "", missing) if r.returncode == 0 else (
        None, f"fuzzer link: {r.stderr[-300:]}", [])


def fuzz(entry: Function, obligations: Iterable[Obligation], analysis: Analysis, root: Path, *,
         runs: int = 500_000, budget_s: float = 60.0, rounds: int = ROUNDS) -> SearchResult:
    out = SearchResult()
    if not sandboxed():
        out.notes.append("not in a sandbox (VIGILANT_SANDBOX is not set)")
        return out
    units = entry_units(entry, analysis, root)
    reachable = set(analysis.graph.reachable(entry.usr))
    candidates = [o for o in obligations if o.function_usr in reachable]
    skip: set[str] = set()

    def note(text: str) -> None:
        if text not in out.notes:
            out.notes.append(text)

    with tempfile.TemporaryDirectory(prefix="vx_fuzz_") as tmp:
        work = Path(tmp)
        program = Program(units, root, work)
        for n in range(1, rounds + 1):
            exe, error, missing = build(units, work, skip)
            if exe is None:
                note(error)
                break
            found = work / f"round-{n}"
            found.mkdir()
            r = run_tool(["env", *_ENV, str(exe), f"-seed={n}", f"-runs={runs}",
                          f"-timeout={INPUT_TIMEOUT_S}", "-rss_limit_mb=2048",
                          f"-max_total_time={max(1, int(budget_s))}",
                          f"-artifact_prefix={found}/"], budget_s + 30, cwd=found)
            text = r.stderr + r.stdout
            crashes = sorted(found.glob("crash-*"))
            if not crashes:
                done = _DONE.search(text)
                if list(found.glob("timeout-*")):
                    note(f"{entry.unit}: an input ran for over {INPUT_TIMEOUT_S}s (a hang is "
                         "not a checked kind); fuzzing stopped there")
                elif list(found.glob("oom-*")):
                    note(f"{entry.unit}: an input used over 2 GB; fuzzing stopped there")
                elif done is None:
                    note(f"{entry.unit}: the fuzzer failed: {text.strip()[-200:]}")
                elif int(done[1]) < runs:
                    note(f"{entry.unit}: fuzzing cut off after {budget_s:g}s and "
                         f"{done[1]} of {runs} runs")
                else:
                    note(f"{entry.unit}: round {n}: no crash in {runs} runs")
                break
            if name := reached_missing(text, missing):
                note(f"{entry.unit}: fuzzing reached {name}, which is in no unit that was linked")
                break
            data = crashes[0].read_bytes()
            replayed = program.run_fuzz_target(data)
            record(out, replayed, candidates, root, (data.hex(),),
                   lambda cc, d=data: program.fuzz_recipe(d, cc),  # type: ignore[misc]
                   f"input from libFuzzer, seed {n}")
            if not any(x.crash or x.error or unplaced(x.output) for x in replayed):
                after = " (damage by bugs already found is likely)" if skip else ""
                note(f"{entry.unit}: round {n}: the crash did not replay{after}")
            crashed = {c.function for c in (*(x.crash for x in replayed), parse_crash(text, root))
                       if c is not None}
            # Nothing new to skip: another seed may still reach the same bug in a
            # way the sanitizers can name (a wild SEGV has no kind).
            skip |= crashed
    out.unmatched = list(dict.fromkeys(out.unmatched))
    return out
