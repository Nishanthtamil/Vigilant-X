"""
vigilant/engines/esbmc.py
─────────────────────────
T1: ESBMC 8.8 (bounded model checking, k-induction), one harness per function.

Harness. The program entry (`main`, never called) runs as the program does:
globals start at their initialisers. Any other function `f` gets a harness
appended to its own translation unit (`#include` of the original file, so
`static` functions and original line numbers are kept):

    void __vx_harness(void) {
      { struct { __typeof__(g) v; } __vx_nd; *(__typeof__(__vx_nd) *)&g = __vx_nd; }
      T0 __vx_p0; ...                  /* uninitialised = nondeterministic */
      (void)f(__vx_p0, ...);
    }

Every non-const global in the call cone is overwritten with arbitrary bytes
(ESBMC's `--function f` keeps static initialisers, which makes per-function
proofs false; ARCHITECTURE §5.9).

Callees in other units are linked in by passing their files too, if all of them
have the same flags. ESBMC keeps file-local names and same-named types of
different files apart (measured 2026-12-25).

Runs.
1. `--multi-property --unwind K` with unwinding assertions. No failure at all:
   every checked obligation is PROVEN_SAFE. Only unwinding assertions failed:
   BOUNDED_SAFE(K) at best.
   ESBMC does not stop a path at a failed unwinding assertion: it leaves the
   loop with its condition still true. That only adds paths, so safe verdicts
   hold, but a failure may be infeasible. If 1 has both, it is repeated with
   `--no-unwinding-assertions` (paths cut at the bound); failures that vanish
   are marked `past_bound`.
2. If 1 was bounded, `--k-induction` on the same harness; VERIFICATION
   SUCCESSFUL upgrades to PROVEN_SAFE.
3. If 1 timed out, once more at a small bound (SHALLOW), paths cut there. Its
   failures are traces like any other; what does not fail stays UNKNOWN.

Mapping is per statement and kind (claims.py): ESBMC reports a check on one of
its statement's lines, not on its own. With `#line` directives it is per
function and kind.

Memory model choices: malloc may fail (no --force-malloc-success), user
assertions are not obligations (--no-assertions), signed overflow and
shift UB are checked (--overflow-check, --ub-shift-check).
"""

from __future__ import annotations

import re
import tempfile
import threading
from dataclasses import dataclass, field, replace
from pathlib import Path

from vigilant.contracts.preconditions import describe, harness_lines
from vigilant.engines.base import (
    LOAD,
    NO_EARLIER_UB,
    PAST_BOUND,
    POSSIBLE_VIOLATION,
    SINGLE_THREADED,
    FunctionTask,
    ObligationResult,
    run_limited,
    run_tool,
    timeout_reason,
    unknown_for,
)
from vigilant.engines.claims import ALL_KINDS, Claim, Status, decide
from vigilant.engines.flags import (
    ToolArgs,
    absolute_preprocessor,
    build_variant,
    compiled_args,
    has_line_directives,
    macro_header,
)
from vigilant.engines.libc import (
    CONSTANT_P,
    CONSTANT_P_MODEL,
    ESBMC_CHECKED_CALLS,
    MODEL_LIMITS,
    STUBBED,
    STUBBED_VALUES,
    STUBS,
    needs_stubs,
    stub_args,
    stubs_hash,
)
from vigilant.frontend.compile_db import CompileUnit
from vigilant.models import Assumption, Evidence, TraceStep, Verdict
from vigilant.models import ObligationKind as K
from vigilant.obligations.model import Obligation

SUPPORTED_VERSION = "ESBMC version 8.8.0"


def supported(version: str) -> bool:
    """`esbmc --version` prints e.g. "ESBMC version 8.8.0 64-bit x86_64 linux":
    the version must match exactly, the build platform after it may vary."""
    return version == SUPPORTED_VERSION or version.startswith(SUPPORTED_VERSION + " ")


CHECKED = frozenset({K.OUT_OF_BOUNDS, K.NULL_DEREF, K.USE_AFTER_FREE, K.DOUBLE_FREE,
                     K.DIV_BY_ZERO, K.SIGNED_OVERFLOW, K.INVALID_SHIFT})
HARNESS = "__vx_harness"
INFERRED = "inferred-precondition"  # assumption kind: see contracts/preconditions.py
DECLARED = "declared-contract"      # assumption kind: rests on a promise nobody could check

_CLAIM = re.compile(r"^\s+(?P<status>[A-Z][A-Z ]*?)\s+\[(?P<id>[^\]]+)\]\s+line +(?P<line>\d+)"
                    r"\s+(?P<msg>.*)$", re.M)
_COUNT = re.compile(r"^\*\* (\d+) of (\d+) properties failed", re.M)
_STATUS = {"PASSED": Status.PASS, "FAILED": Status.FAIL}


GIVE_UP = "vx_give_up"      # in stubs/libc.c: the model cannot judge this call


def kinds_of(message: str) -> frozenset[K]:
    """Obligation kinds an ESBMC property message can stand for. Unknown
    messages stand for every kind."""
    m = message.lower()
    if "array bounds violated" in m or "out of bounds" in m or "object bounds" in m:
        return frozenset({K.OUT_OF_BOUNDS})
    if "null pointer" in m:
        return frozenset({K.NULL_DEREF})
    if "invalidated dynamic object" in m or "free" in m:
        return frozenset({K.USE_AFTER_FREE, K.DOUBLE_FREE, K.MISMATCHED_DEALLOC})
    if "division by zero" in m:
        return frozenset({K.DIV_BY_ZERO})
    if "overflow on shl" in m:   # signed E1 << E2 not representable: a shift obligation
        return frozenset({K.INVALID_SHIFT})
    if "overflow" in m:
        return frozenset({K.SIGNED_OVERFLOW})
    if "shift" in m:
        return frozenset({K.INVALID_SHIFT})
    if m.startswith("dereference failure"):
        return frozenset({K.NULL_DEREF, K.OUT_OF_BOUNDS, K.USE_AFTER_FREE, K.DOUBLE_FREE})
    return ALL_KINDS


def parse_output(out: str) -> tuple[str, list[Claim], bool]:
    """(result, claims, unwinding_failed). result is "successful", "failed"
    or "" (no verdict: error, timeout, memory-out, unknown)."""
    if "VERIFICATION SUCCESSFUL" in out:
        result = "successful"
    elif "VERIFICATION FAILED" in out:
        result = "failed"
    else:
        return "", [], False
    claims: list[Claim] = []
    unwinding = False
    for m in _CLAIM.finditer(out):
        status = _STATUS.get(m["status"], Status.INCONCLUSIVE)
        msg = m["msg"].strip()
        if "unwinding assertion" in msg:
            unwinding |= status is not Status.PASS
            continue
        function = m["id"].rsplit(".", 2)[0]
        # It fails as a null dereference, but says nothing of any check.
        kinds = ALL_KINDS if function == GIVE_UP else kinds_of(msg)
        claims.append(Claim(function=function, file="", line=int(m["line"]),
                            status=status, kinds=kinds, message=msg,
                            violates=violates(msg)))
    count = _COUNT.search(out)
    if count:
        total = int(count[2])
        if total != len(claims) + sum(1 for m in _CLAIM.finditer(out)
                                      if "unwinding assertion" in m["msg"]):
            return "", [], False   # could not read every property: no verdict
    elif result == "failed":
        return "", [], False
    return result, claims, unwinding


def no_proof(o: Obligation) -> bool:
    """Calls whose arguments ESBMC does not fully check: its printf notices a
    freed string but not an unterminated one."""
    return (o.detail.startswith("call:")
            and o.detail.removeprefix("call:") not in ESBMC_CHECKED_CALLS)


def violates(message: str) -> frozenset[K] | None:
    """Kinds a failure is a definite violation of, where that is narrower than
    the kinds it voids. A pointer to a dead local is a use after its lifetime:
    neither null nor necessarily out of bounds."""
    if "accessed expired variable pointer" in message:
        return frozenset({K.USE_AFTER_FREE})
    return None


def mark_past_bound(claims: list[Claim], cut: list[Claim]) -> list[Claim]:
    """Mark failures that no longer occur in `cut`, the same run with paths cut
    at the unwinding bound."""
    real = {(c.function, c.line, c.message) for c in cut if c.status is not Status.PASS}
    return [replace(c, past_bound=c.status is Status.FAIL
                    and (c.function, c.line, c.message) not in real) for c in claims]


def mark_foreign(claims: list[Claim], task: FunctionTask) -> list[Claim]:
    """Flag claims outside the cone's own functions. ESBMC links its libc
    model as source, so an overflow in `memcpy(a, b, n)` is reported inside
    `memcpy`, not at the call."""
    own = {usr.rsplit("@F@", 1)[-1] for usr in task.cone.functions} - set(task.cone.external)
    return [replace(c, foreign=c.function not in own) for c in claims]


def linked_args(units: tuple[CompileUnit, ...]) -> ToolArgs | None:
    """The arguments all units share, with absolute paths, or None if they differ."""
    parsed = [compiled_args(u) for u in units]
    flags = {(tuple(absolute_preprocessor(u, a.preprocessor)), a.word_size, a.language, a.std)
             for u, a in zip(units, parsed, strict=True)}
    if len(flags) != 1 or not all(a.ok for a in parsed):
        return None
    return replace(parsed[0], preprocessor=list(next(iter(flags))[0]))


def harness_source(task: FunctionTask) -> str | None:
    """The harness for a non-entry function, or None if none can be written."""
    fn = task.harnessed
    if any(p == "" for p in fn.params):
        return None
    lines = [f'#include "{task.unit.file}"', "#line 1 \"__vx_harness.c\"",
             f"void {HARNESS}(void) {{"]
    for g in task.cone.globals:
        n = g.name
        lines.append(f"  {{ struct {{ __typeof__({n}) v; }} __vx_nd; "
                     f"*(__typeof__(__vx_nd) *)&{n} = __vx_nd; }}")
    for p in fn.params:
        lines.append(f"  {p};")
    # Contents are arbitrary, as of any new block.
    lines += [f"  {line}" for line in harness_lines(task.pointers)]
    args = ", ".join(f"__vx_p{i}" for i in range(len(fn.params)))
    lines += [f"  (void){fn.name}({args});", "}", ""]
    return "\n".join(lines)


# Where the bound proper times out, violations are still looked for at this one.
# Of 12 programs that time out at 8, 10 are done at 2 within the same limit
# (measured 2026-12-28); most of their time goes into a trace per violation.
SHALLOW = 2
NOT_DEEP = f"timeout; no violation found with loops cut after {SHALLOW} iterations"


@dataclass(frozen=True)
class _Run:
    claims: list[Claim]
    complete: bool          # no loop was cut, or k-induction closed them
    upgraded: bool          # by k-induction
    disturbed: bool = False # a further run timed out because of other programs
    shallow: bool = False   # timed out; these claims are of a run at SHALLOW


@dataclass
class _Slot:
    lock: threading.Lock = field(default_factory=threading.Lock)
    value: _Run | str | None = None


class EsbmcEngine:
    name = "esbmc"

    def __init__(self, esbmc: str = "esbmc", unwind: int = 8, max_k: int = 16,
                 solver: str = "bitwuzla", memlimit: str = "4g") -> None:
        self.esbmc = esbmc
        self.unwind = unwind
        self.max_k = max_k
        self.solver = solver
        self.memlimit = memlimit
        self._version: str | None = None
        self._lock = threading.Lock()
        self._runs: dict[tuple[object, ...], _Slot] = {}

    def version(self) -> str:
        if self._version is None:
            r = run_tool([self.esbmc, "--version"], 30)
            self._version = (r.stdout.strip().splitlines() or ["unavailable"])[0]
        return self._version

    def config(self) -> dict[str, object]:
        return {"unwind": self.unwind, "max_k": self.max_k, "shallow": SHALLOW,
                "solver": self.solver, "memlimit": self.memlimit,
                "checks": ["default", "--overflow-check", "--ub-shift-check",
                           "--no-assertions"], "malloc": "may fail",
                "checked": sorted(CHECKED), "stubs": stubs_hash()}

    def common_args(self, args: ToolArgs, work: Path) -> list[str]:
        """`work`: a directory for the macros. ESBMC 8.8.0 has no -U."""
        out = [f"--{self.solver}", f"--{args.word_size}", "--no-assertions",
               "--overflow-check", "--ub-shift-check", "--memlimit", self.memlimit]
        i = 0
        macros, pre = macro_header(args.preprocessor)
        header = work / "__vx_macros.h"
        header.write_text(macros)
        out += ["--include-file", str(header)]
        while i < len(pre):
            a = pre[i]
            if a in ("-I", "-isystem", "-iquote", "-idirafter"):
                out += ["-I", pre[i + 1]]
                i += 2
            elif a == "-include":
                out += ["--include-file", pre[i + 1]]
                i += 2
            else:
                out.append(a)
                i += 1
        return out

    def _analyse(self, task: FunctionTask, budget_s: float) -> _Run | str:
        """The run of the harness for `task.harnessed`, or why there is none.
        Computed once per harness: the run also covers every callee, and
        caller contexts read those results."""
        fn = task.harnessed
        key = (task.unit, task.linked, fn.usr, fn.function_hash, budget_s, task.pointers,
               task.callbacks.digest if task.callbacks else "")
        with self._lock:
            slot = self._runs.setdefault(key, _Slot())
        with slot.lock:
            if slot.value is None:
                slot.value = self._analyse_uncached(task, budget_s)
            return slot.value

    def _analyse_uncached(self, task: FunctionTask, budget_s: float) -> _Run | str:
        if not supported(self.version()):
            return f"unsupported ESBMC version {self.version()!r}"
        blockers = task.cone.esbmc_blockers(linked=bool(task.linked))
        if blockers:
            return "; ".join(blockers)
        args = compiled_args(task.unit)
        if not args.ok:
            return "unsupported compile flags: " + " ".join(args.rejected)
        if task.linked:   # one ESBMC run has one set of flags
            shared = linked_args((task.unit, *task.linked))
            if shared is None:
                return "callees in units with other compile flags"
            args = shared
        if args.word_size == 32 and task.cone.reads_va_args:
            # Measured on 8.8.0: va_arg on a va_list from another function reads 0.
            return "variable arguments on a 32-bit target"
        if args.language != "c" or task.harnessed.is_method:
            return "C++ is not analysed by ESBMC yet"
        if task.cone.contracts:
            if task.callbacks is None or not set(task.cone.contracts) <= set(
                    task.callbacks.applied):
                return "a callback contract is not available"
            args = replace(args, preprocessor=absolute_preprocessor(task.unit, args.preprocessor))
            moved = task.callbacks.apply((task.unit, *task.linked), args)
            if isinstance(moved, str):
                return moved
            (unit, *linked), args = moved
            task = replace(task, unit=unit, linked=tuple(linked))
        if CONSTANT_P in task.cone.external:
            args = replace(args, preprocessor=[CONSTANT_P_MODEL, *args.preprocessor])

        with tempfile.TemporaryDirectory(prefix="vx_esbmc_") as tmp:
            if task.cone.program_entry:
                source, entry = str(task.unit.file), list[str]()
            else:
                text = harness_source(task)
                if text is None:
                    return "a parameter type cannot be declared in a harness"
                h = Path(tmp, "harness.c")
                h.write_text(text)
                source, entry = str(h), ["--function", HARNESS]
            others = [str(u.file) for u in task.linked]
            stubs: list[str] = []
            if needs_stubs(task.cone.external):
                if not STUBS.is_file():
                    return f"library models not found at {STUBS}"
                others.append(str(STUBS))
                stubs = stub_args()
            base = [self.esbmc, source, *others, *entry, *self.common_args(args, Path(tmp)), *stubs]
            half = budget_s / 2      # at most two runs, each with a limit of its own
            r = run_limited([*base, "--multi-property", "--unwind", str(self.unwind)], half,
                            cwd=task.unit.directory)
            result, claims, unwinding = parse_output(r.stdout + r.stderr)
            if r.timed_out and self.unwind > SHALLOW:
                s = run_limited([*base, "--multi-property", "--unwind", str(SHALLOW),
                                 "--no-unwinding-assertions"], half, cwd=task.unit.directory)
                result, claims, _ = parse_output(s.stdout + s.stderr)
                if s.timed_out or not result:
                    return LOAD if r.disturbed or s.disturbed else "timeout"
                return _Run(mark_foreign(claims, task), False, False, r.disturbed, shallow=True)
            if r.timed_out or not result:
                return timeout_reason(r) if r.timed_out else "ESBMC gave no verdict"
            disturbed = False
            if unwinding and any(c.status is Status.FAIL for c in claims):
                c = run_limited([*base, "--multi-property", "--unwind", str(self.unwind),
                                 "--no-unwinding-assertions"], half, cwd=task.unit.directory)
                disturbed = c.disturbed
                cut_result, cut, _ = parse_output(c.stdout + c.stderr)
                if cut_result and not c.timed_out:   # else keep every failure as it is
                    claims = mark_past_bound(claims, cut)
            claims = mark_foreign(claims, task)
            complete, upgraded = not unwinding, False
            if unwinding and all(c.status is Status.PASS for c in claims):
                k = run_limited([*base, "--k-induction", "--max-k-step", str(self.max_k)], half,
                                cwd=task.unit.directory)
                disturbed = k.disturbed
                if not k.timed_out and "VERIFICATION SUCCESSFUL" in k.stdout + k.stderr:
                    complete = upgraded = True
        return _Run(claims, complete, upgraded, disturbed)

    def prove_harness(self, source: str, unit: CompileUnit, budget_s: float) -> str:
        """"" if the harness has no violation at all, or why that is not proven."""
        if not supported(self.version()):
            return f"unsupported ESBMC version {self.version()!r}"
        args = compiled_args(unit)
        if not args.ok or args.language != "c":
            return "its unit is not C with plain compile flags"
        args = replace(args, preprocessor=absolute_preprocessor(unit, args.preprocessor))
        with tempfile.TemporaryDirectory(prefix="vx_esbmc_") as tmp:
            h = Path(tmp, "harness.c")
            h.write_text(source)
            r = run_limited([self.esbmc, str(h), str(STUBS), "--function", HARNESS,
                             *self.common_args(args, Path(tmp)), *stub_args(), "--multi-property",
                             "--unwind", str(self.unwind)], budget_s, cwd=unit.directory)
        result, claims, unwinding = parse_output(r.stdout + r.stderr)
        if r.timed_out or not result:
            return timeout_reason(r) if r.timed_out else "ESBMC gave no verdict"
        bad = sorted({c.message for c in claims if c.status is not Status.PASS})
        if bad or unwinding or result != "successful":
            return bad[0] if bad else "a loop was cut"
        return "" if claims else "nothing was checked"

    def run(self, task: FunctionTask, budget_s: float) -> list[ObligationResult]:
        version = self.version()
        run = self._analyse(task, budget_s)
        if isinstance(run, str):
            return unknown_for(task, self.name, version, run)
        bound = None if run.complete else SHALLOW if run.shallow else self.unwind
        files = {o.id: str((task.root / o.location.file).resolve()) for o in task.obligations}
        fn_file = str((task.root / task.function.file).resolve())
        obligations = task.obligations
        try:
            renumbered = has_line_directives({fn_file})
        except OSError:
            renumbered = True
        if renumbered:
            obligations = tuple(replace(o, statement=(0, 0)) for o in obligations)
        decisions = decide(task.function, fn_file, obligations, run.claims,
                           CHECKED, per_line=False, complete=run.complete, obligation_file=files,
                           no_proof=frozenset(o.id for o in task.obligations if no_proof(o)))
        assumptions = [SINGLE_THREADED, NO_EARLIER_UB, *build_variant(compiled_args(task.unit))]
        for name in task.cone.no_write_calls():
            assumptions.append(Assumption(kind="havoc-call",
                                          detail=f"{name}: assumed to write no program memory"))
        models = [e for e in task.cone.external if e in STUBBED or e in STUBBED_VALUES]
        if models:
            assumptions.append(Assumption(
                kind="library-model", detail="stubs/libc.c stands in for " + ", ".join(models)))
            assumptions += [Assumption(kind="library-model", detail=f"{e}: {MODEL_LIMITS[e]}")
                            for e in models if e in MODEL_LIMITS]
        if not task.cone.program_entry:
            of = f" of {task.caller.name}" if task.caller else ""
            assumptions.append(Assumption(
                kind="arbitrary-inputs", detail=f"parameters{of} and non-const globals arbitrary"))
        if task.pointers:
            assumptions.append(Assumption(kind=INFERRED, detail=describe(task.pointers)))
        for p in task.cone.contracts:
            if task.callbacks and p in task.callbacks.applied:
                a = task.callbacks.applied[p]
                assumptions.append(Assumption(
                    kind="checked-contract" if a.complete else DECLARED,
                    detail=a.contract.text()))
        if bound is not None:
            assumptions.append(Assumption(kind="loop-bound",
                                          detail=f"loops and recursion unwound {bound} times"))
        if run.disturbed:
            assumptions.append(Assumption(kind="further-run", detail=LOAD))
        if run.upgraded:
            assumptions.append(Assumption(kind="k-induction",
                                          detail=f"proved by k-induction, k <= {self.max_k}"))
        out = []
        for o, d in zip(task.obligations, decisions, strict=True):
            ev = Evidence(engine=self.name, engine_version=version,
                          bound=bound if d.verdict is Verdict.BOUNDED_SAFE
                          and not run.shallow else None)
            # So few iterations may not even reach the check: that is no "safe".
            shallow = run.shallow and d.verdict is not None and d.verdict is not Verdict.CANDIDATE
            if d.verdict is None or shallow:
                out.append(ObligationResult(
                    o.id, Verdict.UNKNOWN, ev, [
                        *assumptions, Assumption(
                            kind="unknown-reason",
                            detail=NOT_DEEP if shallow else POSSIBLE_VIOLATION)]))
            else:
                if d.message:
                    ev.trace.append(TraceStep(location=o.location, message=d.message))
                extra = [PAST_BOUND] if d.past_bound else []
                out.append(ObligationResult(o.id, d.verdict, ev, [*assumptions, *extra]))
        return out
