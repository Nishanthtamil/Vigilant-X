"""
vigilant/replay/search.py
─────────────────────────
Stage 4: find a crash that starts at a program entry and replay it.

A counterexample for a function on its own (arbitrary arguments) is not a bug:
no caller may ever pass them. So this stage starts only at a program entry:
`main` here, or the project's own fuzz targets (fuzz.py). From `main`:
  1. ESBMC runs the whole program from `main`, with every unit main can reach,
     and exports the inputs of each counterexample.
  2. The original sources run on those inputs under sanitizers (runner.py).
  3. A crash that matches an obligation makes it VERIFIED_BUG (crash.py).

The ESBMC run here only proposes inputs. It is not used for any safe verdict,
so it may do what a proof must not: assume malloc succeeds, cut loops at the
bound, and treat unmodelled library calls as returning anything.
"""

from __future__ import annotations

import re
import tempfile
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

from vigilant.engines.base import SINGLE_THREADED, ObligationResult, run_tool
from vigilant.engines.esbmc import EsbmcEngine, supported
from vigilant.engines.flags import absolute_preprocessor, compiled_args
from vigilant.frontend.compile_db import CompileUnit
from vigilant.frontend.facts import Function
from vigilant.models import Assumption, Evidence, TraceStep, Verdict
from vigilant.obligations.model import Obligation
from vigilant.pipeline import Analysis
from vigilant.replay.crash import match, unplaced
from vigilant.replay.runner import Program, ReplayRun

BOUNDS = (8, 128)       # unwinding bounds tried in turn, until something is verified
MAX_INPUTS = 24         # distinct counterexamples replayed per bound
_INPUT = re.compile(r"<input[^>]*>([^<]*)</input>")
_INDEX = re.compile(r"-(\d+)\.xml$")


@dataclass
class SearchResult:
    verified: dict[str, ObligationResult] = field(default_factory=dict)   # obligation ID ->
    inputs: dict[str, tuple[str, ...]] = field(default_factory=dict)      # obligation ID ->
    replays: int = 0            # program runs
    unmatched: list[str] = field(default_factory=list)  # crashes no obligation accounts for
    notes: list[str] = field(default_factory=list)      # why something was not replayed


def record(out: SearchResult, runs: list[ReplayRun], candidates: list[Obligation], root: Path,
           inputs: tuple[str, ...], recipe: Callable[[str], str], proposer: str,
           assumptions: Iterable[Assumption] = ()) -> None:
    """Turn the crashes of one input into verdicts. The first input that verifies
    an obligation is kept. `recipe` gives the crashing test for a compiler."""
    out.replays += sum(not r.error for r in runs)
    for r in runs:
        if r.error and r.error not in out.notes:
            out.notes.append(r.error)
        if r.crash is None:
            if not r.error and (what := unplaced(r.output)):
                out.unmatched.append(f"{what} ({r.compiler})")
            continue
        o = match(r.crash, candidates, root)
        if o is None:
            c = r.crash
            out.unmatched.append(f"{c.kind.value} in {c.function} "
                                 f"{Path(c.file).name}:{c.line} ({r.compiler})")
        elif o.id not in out.verified:
            out.inputs[o.id] = inputs
            out.verified[o.id] = ObligationResult(
                o.id, Verdict.VERIFIED_BUG,
                Evidence(engine="replay", engine_version=f"{r.compiler}; {proposer}",
                         trace=[TraceStep(location=o.location, message=r.crash.message)],
                         replay_test=recipe(r.compiler), sanitizer_output=r.output),
                [SINGLE_THREADED, *assumptions])


def entry_units(entry: Function, analysis: Analysis, root: Path) -> list[CompileUnit]:
    """The entry's unit first, then every unit that defines a reachable function."""
    by_usr = {f.usr: f for f in analysis.facts.functions}
    names = [entry.unit] + sorted({by_usr[u].unit for u in analysis.graph.reachable(entry.usr)
                                   if u in by_usr} - {entry.unit})
    out = []
    for name in names:
        out += [u for u in analysis.units
                if str(u.file) in (str(root / name), name)][:1]
    return out


def read_testcases(directory: Path) -> list[tuple[str, ...]]:
    """Distinct input vectors ESBMC wrote, in the order of its counterexamples."""
    files = [(int(m[1]), f) for f in directory.glob("testcase-*.xml")
             if (m := _INDEX.search(f.name))]
    vectors = [tuple(v.strip() for v in _INPUT.findall(f.read_text(errors="replace")))
               for _, f in sorted(files)]
    return list(dict.fromkeys(vectors))


def propose_inputs(units: list[CompileUnit], esbmc: EsbmcEngine, unwind: int,
                   budget_s: float) -> tuple[list[tuple[str, ...]], str]:
    """Inputs of the counterexamples ESBMC finds from `main`, or a reason."""
    parsed = [compiled_args(u) for u in units]
    if not all(a.ok and a.language == "c" for a in parsed):
        return [], "only C with plain compile flags is searched"
    flags = {tuple(absolute_preprocessor(u, a.preprocessor)) for u, a in
             zip(units, parsed, strict=True)}
    if len(flags) != 1 or len({a.word_size for a in parsed}) != 1:
        return [], "units have different preprocessor flags"
    common = parsed[0]
    common.preprocessor = list(next(iter(flags)))
    with tempfile.TemporaryDirectory(prefix="vx_search_") as tmp:
        cmd = [esbmc.esbmc, *(str(u.file) for u in units), *esbmc.common_args(common, Path(tmp)),
               "--multi-property", "--unwind", str(unwind), "--no-unwinding-assertions",
               "--force-malloc-success", "--generate-testcase", "--timeout", f"{int(budget_s)}s"]
        r = run_tool(cmd, budget_s + 15, cwd=Path(tmp))
        out = r.stdout + r.stderr
        vectors = read_testcases(Path(tmp))   # kept on a timeout: replay decides
        if vectors:
            return vectors, ""
        if "VERIFICATION FAILED" in out:
            return [()], ""                   # a violation that needs no input
        if "VERIFICATION SUCCESSFUL" in out:
            return [], f"no violation from main up to bound {unwind}"
        return [], f"the search from main gave no result at bound {unwind}"


def search(entry: Function, obligations: Iterable[Obligation], analysis: Analysis, root: Path,
           esbmc: EsbmcEngine, *, budget_s: float = 60.0,
           bounds: tuple[int, ...] = BOUNDS) -> SearchResult:
    out = SearchResult()
    version = esbmc.version()
    if not supported(version):
        out.notes.append(f"unsupported ESBMC version {version!r}")
        return out
    units = entry_units(entry, analysis, root)
    reachable = set(analysis.graph.reachable(entry.usr))
    candidates = [o for o in obligations if o.function_usr in reachable]
    tried: set[tuple[str, ...]] = set()
    with tempfile.TemporaryDirectory(prefix="vx_replay_") as tmp:
        program = Program(units, root, Path(tmp))
        for unwind in bounds:
            vectors, note = propose_inputs(units, esbmc, unwind, budget_s)
            if note:
                out.notes.append(note)
            for inputs in [v for v in vectors if v not in tried][:MAX_INPUTS]:
                tried.add(inputs)
                record(out, program.run(inputs), candidates, root, inputs,
                       lambda cc, v=inputs: program.recipe(v, cc), version)  # type: ignore[misc]
            if out.verified:
                break
    out.unmatched = list(dict.fromkeys(out.unmatched))
    return out
