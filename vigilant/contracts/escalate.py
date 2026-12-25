"""
vigilant/contracts/escalate.py
──────────────────────────────
T2: judge a function as its callers call it (ARCHITECTURE §5.1).

On its own a function gets arbitrary arguments, so `get(buf, i)` fails for an
`i` nobody passes. But the engine run of a caller executes the callee too, on
exactly the arguments that caller can pass. An obligation of `f` that holds in
the runs of a set of functions C holds in the program if every execution of
`f` happens inside a call to some member of C.

How C is chosen:
* Closed program (`closed`: the analysed sources are the whole program, one
  `main`): C = {main}, one exact run that covers everything main reaches.
* Otherwise C starts as f's direct callers. A caller g whose run does not
  settle the obligation is replaced by all of g's callers, up to `levels` times.
  This needs every caller to be known: a function that is visible outside its
  file (unless `closed`), has its address taken, or is an entry cannot be
  replaced, nor be f itself. The frontend counts constructors, `cleanup`
  handlers and alias targets as address-taken.
* If a translation unit was not analysed, `closed` is ignored: it could hold a
  caller. A function with several versions (one file built with different
  macros) is never escalated: the call graph cannot tell their callers apart.

Replacing g by all its callers keeps the property, since every call chain into
f that went through g goes through one of them. An empty C (f is never called)
proves nothing.

With callback contracts, calls through those pointers are not in the graph. The
run from main then does not show every call of a function that an address-taken
function can reach, so that function is not judged from main. (As a caller, an
address-taken function already ends the climb.)

Only the engine's own sound results are used, and only to turn an undecided or
CANDIDATE obligation into a safe one. Each such verdict lists its callers.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from vigilant.engines.base import ObligationResult
from vigilant.engines.cone import shared_usrs
from vigilant.frontend.facts import Function, UnitStatus
from vigilant.models import Assumption, Evidence, Verdict
from vigilant.obligations.model import Obligation
from vigilant.pipeline import Analysis

SAFE = (Verdict.PROVEN_SAFE, Verdict.BOUNDED_SAFE)
# (caller, callee, callee's obligations) -> one result per obligation
RunIn = Callable[[Function, Function, tuple[Obligation, ...]], list[ObligationResult]]


@dataclass
class Callers:
    analysis: Analysis
    closed: bool = False
    levels: int = 3
    by_usr: dict[str, Function] = field(init=False)
    ambiguous: frozenset[str] = field(init=False)
    _callers: dict[str, tuple[str, ...]] = field(init=False)

    def __post_init__(self) -> None:
        facts = self.analysis.facts
        self.by_usr = {f.usr: f for f in facts.functions}
        self.ambiguous = shared_usrs(facts.functions)
        if any(u.status is not UnitStatus.OK for u in facts.units):
            self.closed = False
        self._callers = self.analysis.graph.callers()

    def main(self) -> Function | None:
        """The entry of a closed program, if there is exactly one."""
        fns = self.analysis.facts.functions
        mains = [f for f in fns if f.is_main]
        if (not self.closed or len(mains) != 1
                or any("runs-outside-main" in f.features for f in fns)):
            return None
        return mains[0]

    def behind_contract(self, fn: Function) -> bool:
        """Whether `fn` may also run inside a callback that a model stands for."""
        graph = self.analysis.graph
        return bool(graph.contracted) and any(
            fn.usr in graph.reachable(u) for u in self.analysis.facts.address_taken
            if u in self.by_usr)

    def of(self, fn: Function) -> list[Function] | None:
        """All callers of `fn`, or None if some may be unknown."""
        if (fn.is_main or fn.is_method or fn.usr in self.ambiguous
                or fn.usr in self.analysis.facts.address_taken
                or (fn.externally_visible and not self.closed)):
            return None
        return [self.by_usr[u] for u in self._callers.get(fn.usr, ()) if u != fn.usr]


def escalate(fn: Function, open_: tuple[Obligation, ...], callers: Callers,
             run_in: RunIn) -> dict[str, ObligationResult]:
    """Safe results for those of `open_` that hold in every calling context."""
    out: dict[str, ObligationResult] = {}
    if fn.usr in callers.ambiguous:
        return out
    main = callers.main()
    if main is not None and main.usr != fn.usr \
            and fn.usr in callers.analysis.graph.reachable(main.usr) \
            and not callers.behind_contract(fn):
        for o, r in zip(open_, run_in(main, fn, open_), strict=True):
            if r.verdict in SAFE:
                out[o.id] = _combined(o, [(main, r)], callers.closed)
    for o in open_:
        if o.id not in out:
            found = _climb(fn, o, callers, run_in)
            if found is not None:
                out[o.id] = found
    return out


def _climb(fn: Function, o: Obligation, callers: Callers,
           run_in: RunIn) -> ObligationResult | None:
    frontier = callers.of(fn)
    seen = {fn.usr}
    held: list[tuple[Function, ObligationResult]] = []
    for _ in range(callers.levels):
        if not frontier:
            break
        above: dict[str, Function] = {}
        for g in frontier:
            if g.usr in seen:
                continue
            seen.add(g.usr)
            r = run_in(g, fn, (o,))[0]
            if r.verdict in SAFE:
                held.append((g, r))
                continue
            up = callers.of(g)
            if not up:          # unknown callers, or none: g itself had to hold
                return None
            above.update((h.usr, h) for h in up)
        frontier = [above[u] for u in sorted(above) if u not in seen]
        if not frontier:
            return _combined(o, held, callers.closed) if held else None
    return None


def _combined(o: Obligation, held: list[tuple[Function, ObligationResult]],
              closed: bool) -> ObligationResult:
    bounded = [r for _, r in held if r.verdict is Verdict.BOUNDED_SAFE]
    first = held[0][1]
    assumptions: list[Assumption] = []
    for _, r in held:
        assumptions += [a for a in r.assumptions if a not in assumptions]
    names = ", ".join(sorted(g.name for g, _ in held))
    assumptions.append(Assumption(kind="caller-context", detail=f"as called from {names}"))
    if closed:
        assumptions.append(Assumption(
            kind="closed-program", detail="the analysed sources are the whole program"))
    return ObligationResult(
        o.id, Verdict.BOUNDED_SAFE if bounded else Verdict.PROVEN_SAFE,
        Evidence(engine=first.evidence.engine, engine_version=first.evidence.engine_version,
                 bound=bounded[0].evidence.bound if bounded else None),
        assumptions)
