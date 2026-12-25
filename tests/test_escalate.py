"""T2 (contracts/escalate.py): when a caller context may turn a check safe."""

from __future__ import annotations

import dataclasses
from pathlib import Path

from vigilant.contracts.escalate import Callers, escalate
from vigilant.engines.base import FunctionTask, ObligationResult
from vigilant.engines.funnel import verify
from vigilant.frontend.callgraph import CallGraph
from vigilant.frontend.compile_db import CompileUnit
from vigilant.frontend.facts import Function, ProjectFacts, UnitResult, UnitStatus
from vigilant.models import Evidence, Verdict
from vigilant.models import ObligationKind as K
from vigilant.obligations.model import Obligation
from vigilant.pipeline import Analysis

from .engine_helpers import function, obligation

V = Verdict


def _fn(name: str, *, static: bool = True, **kw: object) -> Function:
    return dataclasses.replace(function(name), externally_visible=not static, **kw)  # type: ignore[arg-type]


def _analysis(calls: dict[str, str], *, exported: str = "", address: str = "",
              status: UnitStatus = UnitStatus.OK) -> Analysis:
    """`calls`: caller -> callees, one letter per function. m is main."""
    names = sorted(set(calls) | set("".join(calls.values())))
    fns = {n: _fn(n, static=n not in exported, is_main=n == "m") for n in names}
    edges = {fns[n].usr: tuple(fns[c].usr for c in calls.get(n, "")) for n in names}
    facts = ProjectFacts(root=Path("/x"), clang_version="18",
                         units=[UnitResult(file="a.c", flags_hash="", status=status)],
                         functions=list(fns.values()),
                         address_taken=frozenset(fns[n].usr for n in address))
    return Analysis(facts, CallGraph(edges, {}, {}, ()), [], [])


def _escalate(a: Analysis, safe_in: dict[str, Verdict], *, closed: bool = False,
              levels: int = 3) -> tuple[Verdict | None, str]:
    f = next(x for x in a.facts.functions if x.name == "f")
    o = obligation("o", K.OUT_OF_BOUNDS, 1, fn=f)

    def run_in(g: Function, fn: Function, obls: tuple[Obligation, ...]) -> list[ObligationResult]:
        assert fn.name == "f"
        return [ObligationResult(x.id, safe_in.get(g.name, V.CANDIDATE), Evidence(engine="e"))
                for x in obls]

    r = escalate(f, (o,), Callers(a, closed, levels), run_in).get("o")
    if r is None:
        return None, ""
    return r.verdict, next(x.detail for x in r.assumptions if x.kind == "caller-context")


SAFE, BOUND = V.PROVEN_SAFE, V.BOUNDED_SAFE


def test_every_direct_caller_must_hold() -> None:
    a = _analysis({"g": "f", "h": "f"}, exported="gh")
    assert _escalate(a, {"g": SAFE, "h": SAFE}) == (SAFE, "as called from g, h")
    assert _escalate(a, {"g": SAFE, "h": BOUND})[0] is BOUND
    assert _escalate(a, {"g": SAFE})[0] is None          # h is exported: nowhere to climb


def test_a_failing_static_caller_is_replaced_by_its_callers() -> None:
    a = _analysis({"g": "f", "h": "g", "k": "g"}, exported="hk")
    assert _escalate(a, {"h": SAFE, "k": SAFE}) == (SAFE, "as called from h, k")
    assert _escalate(a, {"h": SAFE})[0] is None
    assert _escalate(a, {"h": SAFE, "k": SAFE}, levels=1)[0] is None


def test_unknown_callers_block_escalation() -> None:
    safe = {"g": SAFE}
    assert _escalate(_analysis({"g": "f"}), safe)[0] is SAFE
    assert _escalate(_analysis({"g": "f"}, exported="f"), safe)[0] is None
    assert _escalate(_analysis({"g": "f"}, exported="f"), safe, closed=True)[0] is SAFE
    assert _escalate(_analysis({"g": "f"}, address="f"), safe, closed=True)[0] is None
    # Some unit was not analysed: the program is not closed after all.
    broken = _analysis({"g": "f"}, exported="f", status=UnitStatus.COMPILE_ERRORS)
    assert _escalate(broken, safe, closed=True)[0] is None


def test_no_callers_proves_nothing() -> None:
    assert _escalate(_analysis({"f": ""}), {})[0] is None
    assert _escalate(_analysis({"f": "f"}), {})[0] is None                # only itself
    assert _escalate(_analysis({"g": "f"}), {})[0] is None                # g has no caller


def test_recursion_through_a_caller() -> None:
    a = _analysis({"g": "f", "f": "g", "h": "g"}, exported="h")
    assert _escalate(a, {"h": SAFE})[0] is SAFE
    assert _escalate(a, {"h": V.UNKNOWN})[0] is None


def test_main_of_a_closed_program_decides_at_any_depth() -> None:
    a = _analysis({"m": "p", "p": "q", "q": "r", "r": "s", "s": "f"}, exported="mpqrsf")
    assert _escalate(a, {"m": SAFE}, closed=True) == (SAFE, "as called from m")
    assert _escalate(a, {"m": SAFE})[0] is None
    ctor = dataclasses.replace(a.facts.functions[-1], usr="c:@F@z", name="z",
                               features=("runs-outside-main",))
    a.facts.functions.append(ctor)
    assert _escalate(a, {"m": SAFE}, closed=True)[0] is None


def test_functions_sharing_a_usr_are_not_escalated() -> None:
    a = _analysis({"g": "f"})
    f = next(x for x in a.facts.functions if x.name == "f")
    a.facts.functions.append(dataclasses.replace(f, function_hash="other flags"))
    assert _escalate(a, {"g": SAFE})[0] is None


class _Engine:
    """Safe only when run through the caller g; T0 answers `alone` always."""

    def __init__(self, name: str, alone: Verdict, called: Verdict) -> None:
        self.name, self.alone, self.called = name, alone, called

    def version(self) -> str:
        return "1"

    def config(self) -> dict[str, object]:
        return {}

    def run(self, task: FunctionTask, budget_s: float) -> list[ObligationResult]:
        v = self.called if task.caller else self.alone
        return [ObligationResult(o.id, v if o.id == "o" else V.UNKNOWN, Evidence(engine=self.name))
                for o in task.obligations]


def test_funnel_escalates_open_checks_but_not_contradicted_ones(tmp_path: Path) -> None:
    a = _analysis({"g": "f"})
    f = next(x for x in a.facts.functions if x.name == "f")
    # A second, never decided check makes sure T1 runs even if T0 proves the first.
    a.obligations += [obligation(i, K.OUT_OF_BOUNDS, 1, fn=f) for i in ("o", "open")]
    a.units.append(CompileUnit(file=tmp_path / "a.c", directory=tmp_path, arguments=("cc",)))

    def once(t0: Verdict, t1: Verdict, levels: int = 3) -> tuple[Verdict, dict[str, Verdict]]:
        out = verify(a, tmp_path, _Engine("t0", t0, t0), _Engine("t1", t1, SAFE), levels=levels)
        return out.results["o"].verdict, out.escalated

    assert once(V.UNKNOWN, V.CANDIDATE) == (SAFE, {"o": V.CANDIDATE})
    assert once(V.UNKNOWN, V.CANDIDATE, levels=0) == (V.CANDIDATE, {})
    assert once(V.PROVEN_SAFE, V.CANDIDATE) == (V.UNKNOWN, {})     # engines disagree
    assert once(V.CANDIDATE, V.UNKNOWN) == (V.CANDIDATE, {})       # T0 found a violation
