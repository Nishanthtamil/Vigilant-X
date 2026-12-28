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
the fuzzing build saves the input and goes on (hooks.py). What still ends a run
is too much memory, or a crash or hang in libc; another round then goes on from
the inputs collected so far, with another seed.

A replay stops at its first report. Where that is arithmetic (a shift of a sign
bit, say) and the fuzzer saw a memory error, the input is replayed once more on
a build that checks memory only. The verdict then lists the arithmetic error
that comes before it as an assumption.

Random bytes are rejected by the first header check of most formats, so valid
sample files matter most (measured 2026-12-25: 5% of stb_vorbis reached without
any). They are taken from where projects keep them for OSS-Fuzz, next to the
target: `<target>_seed_corpus/` and `<target>.dict`; and from `seeds`.

Seed and number of runs are fixed. The time budget is only a safety net; if it
cuts a round short, the result depends on the machine and a note says so.
"""

from __future__ import annotations

import hashlib
import re
import tempfile
from collections.abc import Iterable
from pathlib import Path

from vigilant.engines.base import run_tool
from vigilant.engines.flags import absolute_preprocessor, compiled_args
from vigilant.frontend.compile_db import CompileUnit
from vigilant.frontend.facts import Function
from vigilant.models import Assumption, ObligationKind
from vigilant.obligations.model import Obligation
from vigilant.pipeline import Analysis
from vigilant.replay.crash import match
from vigilant.replay.hooks import FIRST, HANG_S, HOOKS, LAST, PER_SITE, WRAPPED
from vigilant.replay.runner import (
    CHECKS,
    LINK,
    MEMORY_CHECKS,
    Program,
    ReplayRun,
    link,
    sandboxed,
    sanitize,
)
from vigilant.replay.search import SearchResult, entry_units, record

TARGET = "LLVMFuzzerTestOneInput"
CC = "clang-18"
# libFuzzer counts a new stack depth as progress. The depth depends on how the
# randomised stack start is aligned, so equal runs took one of two courses
# (measured 2026-12-25: 7 against 5 of 12).
DETERMINISTIC = ["-fno-sanitize-coverage=stack-depth"]
# Rounds take turns. -O1 is about 1.6 times as fast (measured 2026-12-28), but drops
# accesses whose result is not used and merges equal ones, which the replay has.
LEVELS = ("-O1", "-O0")
ROUNDS = 10
MAX_LEN = 32_768            # larger samples are left out
MIN_LEN = 4_096             # inputs may grow to this, or to the largest sample
INPUT_TIMEOUT_S = 5         # one input running longer is a hang
EARLIER = "earlier-undefined-behaviour"    # assumption: verified on the memory-only build
ARITHMETIC = (ObligationKind.INVALID_SHIFT, ObligationKind.SIGNED_OVERFLOW)
# Reports are not read here, so naming their places would be lost time.
_ENV = ["ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1:halt_on_error=0:"
        "max_allocation_size_mb=256:suppress_equal_pcs=0:symbolize=0:color=never",
        "UBSAN_OPTIONS=halt_on_error=0:symbolize=0"]
_DONE = re.compile(r"^Done (\d+) runs in ", re.M)


def is_fuzz_target(fn: Function) -> bool:
    return fn.name == TARGET and fn.externally_visible and not fn.is_method


def build(units: list[CompileUnit], work: Path, level: str) -> tuple[Path | None, str]:
    """The fuzzing binary, or why there is none."""
    work = work / f"build{level}"
    work.mkdir()
    exe, objects = work / "fuzz", []
    for i, u in enumerate(units):
        args = compiled_args(u)
        if not args.ok or args.language != "c" or args.word_size != 64:
            return None, f"cannot fuzz {u.file.name}: only 64-bit C with plain flags"
        obj = str(work / f"fuzz-{i}.o")
        r = run_tool([CC, *([f"-std={args.std}"] if args.std else []), *sanitize(CHECKS),
                      f"-fsanitize-recover={CHECKS}", level, "-fsanitize=fuzzer-no-link",
                      *DETERMINISTIC, *absolute_preprocessor(u, args.preprocessor),
                      "-c", str(u.file), "-o", obj], 60, cwd=work)
        if r.returncode != 0:
            return None, f"{CC} failed on {u.file.name}: {r.stderr.strip()[:300]}"
        objects.append(obj)
    for name, source in (("first", FIRST), ("last", LAST), ("hooks", HOOKS)):
        Path(work, f"vx_{name}.c").write_text(source)
        r = run_tool([CC, "-O1", "-c", f"vx_{name}.c"], 60, cwd=work)
        if r.returncode != 0:
            return None, f"{CC} failed on the fuzzing hooks: {r.stderr.strip()[:300]}"
    r, _ = link([CC, *sanitize(CHECKS), "-fsanitize=fuzzer", "vx_first.o", *objects,
                       "vx_last.o", "vx_hooks.o", *(f"-Wl,--wrap={name}" for name in WRAPPED),
                       "-o", str(exe), *LINK],
                      60, work)
    return (exe, "") if r.returncode == 0 else (None, f"fuzzer link: {r.stderr[-300:]}")


def seed_files(target: Path, extra: Iterable[Path] = ()) -> tuple[list[Path], int]:
    """Sample inputs for a target, and how many were left out for their size."""
    found = []
    for d in (target.with_name(target.stem + "_seed_corpus"), *extra):
        found += [f for f in sorted(d.rglob("*")) if f.is_file() and not f.is_symlink()]
    fit = [f for f in found if 0 < f.stat().st_size <= MAX_LEN]
    return fit, len(found) - len(fit)


def collect(corpus: Path, files: Iterable[Path]) -> None:
    """Named by content, so equal samples run once and in the same order."""
    for f in files:
        data = f.read_bytes()
        (corpus / hashlib.sha256(data).hexdigest()[:32]).write_bytes(data)


def fuzz(entry: Function, obligations: Iterable[Obligation], analysis: Analysis, root: Path, *,
         runs: int = 500_000, budget_s: float = 60.0, rounds: int = ROUNDS,
         seeds: Iterable[Path] = ()) -> SearchResult:
    out = SearchResult()
    if not sandboxed():
        out.notes.append("not in a sandbox (VIGILANT_SANDBOX is not set)")
        return out
    units = entry_units(entry, analysis, root)
    reachable = set(analysis.graph.reachable(entry.usr))
    candidates = [o for o in obligations if o.function_usr in reachable]
    tries: dict[str, int] = {}      # place -> inputs replayed; -1 = a bug is verified

    def note(text: str) -> None:
        if text not in out.notes:
            out.notes.append(text)

    with tempfile.TemporaryDirectory(prefix="vx_fuzz_") as tmp:
        work = Path(tmp)
        for d in ("all", "memory", "corpus"):
            (work / d).mkdir()
        everything = Program(units, root, work / "all")
        memory = Program(units, root, work / "memory", checks=MEMORY_CHECKS)

        def replay(data: bytes, is_memory: bool, proposer: str) -> bool:
            """Whether the input verified a bug or crashed at a verified one."""
            def by(program: Program, assumptions: Iterable[Assumption] = ()) -> list[ReplayRun]:
                runs = program.run_fuzz_target(data)
                record(out, runs, candidates, root, (data.hex(),),
                       lambda cc: program.fuzz_recipe(data, cc), proposer, assumptions)
                return runs

            runs = by(everything)
            before = [r.crash for r in runs if r.crash and r.crash.kind in ARITHMETIC]
            if is_memory and before and not any(
                    r.crash and r.crash.kind not in ARITHMETIC for r in runs):
                c = before[0]
                runs = by(memory, [Assumption(
                    kind=EARLIER,
                    detail=f"{c.kind.value} in {c.function} {Path(c.file).name}:{c.line} comes "
                           "first on this input; the build that crashed here does not check it")])
            return any(r.crash and (o := match(r.crash, candidates, root))
                       and o.id in out.verified for r in runs)

        target, corpus = root / entry.file, work / "corpus"
        files, too_large = seed_files(target, seeds)
        collect(corpus, files)
        if too_large:
            note(f"{entry.unit}: {too_large} sample files over {MAX_LEN} bytes or empty, not used")
        longest = max([MIN_LEN, *(f.stat().st_size for f in files)])
        words = target.with_suffix(".dict")
        dictionary = [f"-dict={words}"] if words.is_file() else []
        binaries = []
        for level in LEVELS:
            exe, error = build(units, work, level)
            if exe is None:
                note(error)
                return out
            binaries.append(exe)
        quiet = 0       # rounds in a row that ran to their end and found nothing new
        for n in range(1, rounds + 1):
            exe = binaries[(n - 1) % len(LEVELS)]
            found = work / f"round-{n}"
            found.mkdir()
            r = run_tool(["env", *_ENV, str(exe), f"-seed={n}", f"-runs={runs}",
                          f"-timeout={INPUT_TIMEOUT_S}", "-rss_limit_mb=2048",
                          f"-max_total_time={max(1, int(budget_s))}",
                          f"-max_len={longest}", *dictionary,
                          f"-artifact_prefix={found}/", str(corpus)], budget_s + 30, cwd=found)
            text = r.stderr + r.stdout
            new = False
            # crash-*: what ended the run. Its place is unknown, so it is its own.
            for f in sorted([*found.glob("site-[am]-*"), *found.glob("crash-*")]):
                is_site = f.name.startswith("site-")
                # An address means something in its own binary only.
                place = f"{exe.parent.name}/" + (f.name.rsplit("-", 1)[0] if is_site else f.name)
                if not 0 <= tries.get(place, 0) < PER_SITE:
                    continue
                new = True
                tries[place] = tries.get(place, 0) + 1
                if replay(f.read_bytes(), not f.name.startswith("site-a-"),
                          f"input from libFuzzer, seed {n}"):
                    tries[place] = -1
            if list(found.glob("site-h-*")):
                note(f"{entry.unit}: some inputs ran for over {HANG_S}s and were given up (a "
                     "hang is not a checked kind)")
            if list(found.glob("timeout-*")):
                note(f"{entry.unit}: an input ran for over {INPUT_TIMEOUT_S}s (a hang is "
                     "not a checked kind); that round stopped there")
            elif list(found.glob("oom-*")):
                note(f"{entry.unit}: an input used over 2 GB; that round stopped there")
            elif list(found.glob("crash-*")):
                pass
            elif (done := _DONE.search(text)) is None:
                note(f"{entry.unit}: the fuzzer failed: {text.strip()[-200:]}")
                break
            elif int(done[1]) < runs:
                note(f"{entry.unit}: fuzzing cut off after {budget_s:g}s and "
                     f"{done[1]} of {runs} runs")
                break
            elif not new:
                quiet += 1
                if quiet == len(LEVELS):
                    note(f"{entry.unit}: round {n}: nothing new in {quiet} rounds of {runs} runs")
                    break
                continue
            quiet = 0
        if places := sum(k > 0 for k in tries.values()):
            note(f"{entry.unit}: {places} places where the fuzzer saw an error that did not "
                 "replay as a checked bug there")
    out.unmatched = list(dict.fromkeys(out.unmatched))
    return out
