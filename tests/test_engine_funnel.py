"""Phase 2: the T0 -> T1 engine funnel (engines/funnel.py), with scripted engines.

The disagreement rules are soundness-critical: when the two engines contradict
each other the obligation must end UNKNOWN, never safe (ARCHITECTURE §5.7).
"""

from __future__ import annotations

import dataclasses
from pathlib import Path

from vigilant.engines.base import LOAD, PAST_BOUND, FunctionTask, ObligationResult
from vigilant.engines.funnel import verify
from vigilant.frontend.callgraph import CallGraph
from vigilant.frontend.compile_db import CompileUnit
from vigilant.frontend.facts import Function, ProjectFacts
from vigilant.models import Assumption, Evidence, Verdict
from vigilant.models import ObligationKind as K
from vigilant.obligations.model import Obligation
from vigilant.pipeline import Analysis
from vigilant.store.sqlite import Store

from .engine_helpers import function, obligation

V = Verdict


class Scripted:
    """An engine that answers from a table: obligation ID -> verdict."""

    def __init__(self, name: str, answers: dict[str, Verdict], default: Verdict = V.UNKNOWN):
        self.name = name
        self.answers = answers
        self.default = default
        self.tasks: list[FunctionTask] = []

    def version(self) -> str:
        return f"{self.name} 1.0"

    def config(self) -> dict[str, object]:
        return {"scripted": True}

    def run(self, task: FunctionTask, budget_s: float) -> list[ObligationResult]:
        self.tasks.append(task)
        return [ObligationResult(o.id, self.answers.get(o.id, self.default),
                                 Evidence(engine=self.name, engine_version=self.version()),
                                 [Assumption(kind="by", detail=self.name)])
                for o in task.obligations]


def _analysis(root: Path, fns: list[Function], obls: list[Obligation],
              edges: dict[str, tuple[str, ...]] | None = None,
              units: list[str] | None = None) -> Analysis:
    facts = ProjectFacts(root=root, clang_version="18", units=[], functions=fns,
                         address_taken=frozenset())
    graph = CallGraph(edges=edges or {}, external={}, unresolved_indirect={}, sccs=())
    cus = [CompileUnit(file=root / u, directory=root, arguments=("cc", "-c", u))
           for u in (units if units is not None else sorted({f.unit for f in fns}))]
    return Analysis(facts=facts, graph=graph, obligations=obls, units=cus)


F = function("f")
OBLS = [obligation("o1", K.OUT_OF_BOUNDS, 3, fn=F), obligation("o2", K.NULL_DEREF, 4, fn=F)]


def _run(tmp_path: Path, t0: Scripted, t1: Scripted, **kw: object):  # type: ignore[no-untyped-def]
    return verify(_analysis(tmp_path, [F], OBLS), tmp_path, t0, t1, **kw)  # type: ignore[arg-type]


def test_t1_is_skipped_when_t0_proves_everything(tmp_path: Path) -> None:
    t0, t1 = Scripted("ikos", {}, V.PROVEN_SAFE), Scripted("esbmc", {})
    out = _run(tmp_path, t0, t1)
    assert {r.verdict for r in out.results.values()} == {V.PROVEN_SAFE}
    assert t1.tasks == [] and out.engine_runs == {"ikos": 1}


def test_t1_decides_what_t0_left_open(tmp_path: Path) -> None:
    t0 = Scripted("ikos", {"o1": V.PROVEN_SAFE})
    t1 = Scripted("esbmc", {"o1": V.PROVEN_SAFE, "o2": V.BOUNDED_SAFE})
    out = _run(tmp_path, t0, t1)
    assert out.results["o1"].evidence.engine == "ikos"       # T0's proof stands
    assert out.results["o2"].verdict is V.BOUNDED_SAFE
    assert out.results["o2"].evidence.engine == "esbmc"
    assert out.disagreements == []


def test_t0_proof_contradicted_by_t1_becomes_unknown(tmp_path: Path) -> None:
    t0 = Scripted("ikos", {"o1": V.PROVEN_SAFE})
    t1 = Scripted("esbmc", {"o1": V.CANDIDATE})
    out = _run(tmp_path, t0, t1)
    r = out.results["o1"]
    assert r.verdict is V.UNKNOWN
    assert any(a.kind == "engine-disagreement" for a in r.assumptions)
    assert out.disagreements == [("o1", "ikos PROVEN_SAFE, esbmc CANDIDATE")]
    assert out.results["o2"].verdict is V.UNKNOWN          # undecided by both


def test_t0_candidate_contradicted_by_t1_safe_becomes_unknown(tmp_path: Path) -> None:
    for safe in (V.PROVEN_SAFE, V.BOUNDED_SAFE):
        out = _run(tmp_path, Scripted("ikos", {"o1": V.CANDIDATE}),
                   Scripted("esbmc", {"o1": safe}))
        assert out.results["o1"].verdict is V.UNKNOWN
        # "Safe up to bound k" does not contradict a violation: still UNKNOWN,
        # but only a proof against a CANDIDATE is an engine disagreement.
        assert [d[0] for d in out.disagreements] == (["o1"] if safe is V.PROVEN_SAFE else [])


def test_t1_trace_past_the_bound_is_unknown_but_no_disagreement(tmp_path: Path) -> None:
    class PastBound(Scripted):
        def run(self, task: FunctionTask, budget_s: float) -> list[ObligationResult]:
            out = super().run(task, budget_s)
            for r in out:
                r.assumptions = [*r.assumptions, PAST_BOUND]
            return out

    out = _run(tmp_path, Scripted("ikos", {"o1": V.PROVEN_SAFE}),
               PastBound("esbmc", {"o1": V.CANDIDATE}))
    assert out.results["o1"].verdict is V.UNKNOWN
    assert out.disagreements == []


def test_t1_unknown_keeps_t0_result(tmp_path: Path) -> None:
    out = _run(tmp_path, Scripted("ikos", {"o1": V.PROVEN_SAFE, "o2": V.CANDIDATE}),
               Scripted("esbmc", {}))
    assert out.results["o1"].verdict is V.PROVEN_SAFE
    assert out.results["o2"].verdict is V.CANDIDATE
    assert out.disagreements == []


def test_both_unknown_is_unknown(tmp_path: Path) -> None:
    out = _run(tmp_path, Scripted("ikos", {}), Scripted("esbmc", {}))
    assert {r.verdict for r in out.results.values()} == {V.UNKNOWN}


def test_missing_compile_unit_is_unknown_without_running_engines(tmp_path: Path) -> None:
    t0, t1 = Scripted("ikos", {}, V.PROVEN_SAFE), Scripted("esbmc", {}, V.PROVEN_SAFE)
    out = verify(_analysis(tmp_path, [F], OBLS, units=[]), tmp_path, t0, t1)
    assert {r.verdict for r in out.results.values()} == {V.UNKNOWN}
    assert t0.tasks == [] and t1.tasks == []


def test_only_filter_and_functions_without_obligations(tmp_path: Path) -> None:
    g = function("g")
    h = function("h")                      # no obligations: never sent to an engine
    obls = [*OBLS, obligation("g1", K.OUT_OF_BOUNDS, 9, fn=g)]
    t0 = Scripted("ikos", {}, V.PROVEN_SAFE)
    out = verify(_analysis(tmp_path, [F, g, h], obls), tmp_path, t0, Scripted("esbmc", {}),
                 only=lambda fn: fn.name == "g")
    assert set(out.results) == {"g1"}
    assert [t.function.name for t in t0.tasks] == ["g"]


def test_results_do_not_depend_on_job_count(tmp_path: Path) -> None:
    fns = [function(f"f{i}") for i in range(8)]
    obls = [obligation(f"o{i}", K.OUT_OF_BOUNDS, 3, fn=fn) for i, fn in enumerate(fns)]
    answers = {f"o{i}": (V.PROVEN_SAFE, V.CANDIDATE, V.UNKNOWN)[i % 3] for i in range(8)}

    def once(jobs: int) -> dict[str, Verdict]:
        out = verify(_analysis(tmp_path, fns, obls), tmp_path, Scripted("ikos", answers),
                     Scripted("esbmc", {}), jobs=jobs)
        return {k: r.verdict for k, r in out.results.items()}

    assert once(1) == once(4)


# Caching -------------------------------------------------------------------------------

def _store(tmp_path: Path, analysis: Analysis) -> Store:
    s = Store(tmp_path / "vx.db")
    s.record_run(analysis.facts, analysis.obligations, "rev", {}, analysis.set_hash)
    return s


def test_second_run_is_served_from_the_store(tmp_path: Path) -> None:
    a = _analysis(tmp_path, [F], OBLS)
    with _store(tmp_path, a) as store:
        first = verify(a, tmp_path, Scripted("ikos", {"o1": V.PROVEN_SAFE}),
                       Scripted("esbmc", {"o2": V.BOUNDED_SAFE}), store=store)
        t0, t1 = Scripted("ikos", {}), Scripted("esbmc", {})   # would answer differently
        second = verify(a, tmp_path, t0, t1, store=store)
    assert second.engine_runs == {} and t0.tasks == [] and t1.tasks == []
    assert {k: r.verdict for k, r in second.results.items()} == \
        {k: r.verdict for k, r in first.results.items()}
    assert second.results["o1"].assumptions == first.results["o1"].assumptions


def test_a_timeout_under_load_is_not_served_from_the_store(tmp_path: Path) -> None:
    class Loaded(Scripted):
        def run(self, task: FunctionTask, budget_s: float) -> list[ObligationResult]:
            return [dataclasses.replace(r, assumptions=[Assumption(kind="x", detail=LOAD)])
                    for r in super().run(task, budget_s)]

    a = _analysis(tmp_path, [F], OBLS)
    with _store(tmp_path, a) as store:
        verify(a, tmp_path, Scripted("ikos", {}), Loaded("esbmc", {}), store=store)
        out = verify(a, tmp_path, Scripted("ikos", {}),
                     Scripted("esbmc", {"o1": V.BOUNDED_SAFE}), store=store)
    assert out.engine_runs == {"esbmc": 1}
    assert out.results["o1"].verdict is V.BOUNDED_SAFE


def test_changed_callee_invalidates_the_cached_verdict(tmp_path: Path) -> None:
    callee = function("c")
    a = _analysis(tmp_path, [F, callee], OBLS, edges={F.usr: (callee.usr,)})
    with _store(tmp_path, a) as store:
        verify(a, tmp_path, Scripted("ikos", {}, V.PROVEN_SAFE), Scripted("esbmc", {}),
               store=store)
        changed = dataclasses.replace(callee, function_hash="h-c-edited")
        b = _analysis(tmp_path, [F, changed], OBLS, edges={F.usr: (callee.usr,)})
        store.record_run(b.facts, b.obligations, "rev2", {}, b.set_hash)
        t0 = Scripted("ikos", {}, V.PROVEN_SAFE)
        out = verify(b, tmp_path, t0, Scripted("esbmc", {}), store=store)
    assert out.engine_runs == {"ikos": 1} and len(t0.tasks) == 1


def test_changed_engine_config_invalidates_the_cached_verdict(tmp_path: Path) -> None:
    a = _analysis(tmp_path, [F], OBLS)
    with _store(tmp_path, a) as store:
        verify(a, tmp_path, Scripted("ikos", {}, V.PROVEN_SAFE), Scripted("esbmc", {}),
               store=store)
        t0 = Scripted("ikos", {}, V.PROVEN_SAFE)
        t0.config = lambda: {"scripted": False}  # type: ignore[method-assign]
        out = verify(a, tmp_path, t0, Scripted("esbmc", {}), store=store)
    assert out.engine_runs == {"ikos": 1}
