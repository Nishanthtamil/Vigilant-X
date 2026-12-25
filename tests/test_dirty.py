"""PR mode (contracts/dirty.py): what a change can affect."""

from __future__ import annotations

import dataclasses
from pathlib import Path

from vigilant.contracts.dirty import affected, fingerprints
from vigilant.frontend.callgraph import CallGraph
from vigilant.frontend.facts import Function, GlobalVar, ProjectFacts, UnitResult, UnitStatus
from vigilant.pipeline import Analysis
from vigilant.store.sqlite import Store

from .engine_helpers import function

#   top -> mid -> leaf,  top -> side,  other -> lone
CALLS = {"top": ("mid", "side"), "mid": ("leaf",), "other": ("lone",)}
NAMES = ("top", "mid", "side", "leaf", "other", "lone")


def _analysis(address: str = "", status: UnitStatus = UnitStatus.OK,
              **changed: Function) -> Analysis:
    fns = {n: changed.get(n, function(n)) for n in NAMES}
    fns.update(changed)
    edges = {fns[n].usr: tuple(fns[c].usr for c in CALLS.get(n, ())) for n in fns}
    facts = ProjectFacts(root=Path("/x"), clang_version="18", functions=list(fns.values()),
                         units=[UnitResult(file="a.c", flags_hash="", status=status)],
                         address_taken=frozenset({function(address).usr} if address else ()))
    return Analysis(facts, CallGraph(edges, {}, {}, ()), [], [])


def _names(new: Analysis) -> set[str]:
    return {u.removeprefix("c:@F@") for u in affected(new, fingerprints(_analysis()))}


def test_no_change_affects_nothing() -> None:
    assert _names(_analysis()) == set()


def test_changed_function_affects_callers_and_what_they_call() -> None:
    # side is included: top may now call it with a value that came from mid.
    assert _names(_analysis(mid=function("mid", function_hash="new"))) == \
        {"mid", "top", "leaf", "side"}
    assert _names(_analysis(lone=function("lone", function_hash="new"))) == {"lone", "other"}


def test_changed_global_value_affects_its_users() -> None:
    def user(init: str) -> Function:
        return function("lone", globals_=(GlobalVar("c:@N", "N", "const int", True, init),))

    base = fingerprints(_analysis(lone=user("3")))
    got = affected(_analysis(lone=user("9")), base)
    assert got == {function("lone").usr, function("other").usr}


def test_newly_address_taken_or_new_function_counts_as_changed() -> None:
    assert _names(_analysis(address="lone")) == {"lone", "other"}
    assert _names(_analysis(fresh=function("fresh"))) == {"fresh"}


def test_project_wide_facts_affect_everything() -> None:
    ctor = dataclasses.replace(function("lone"), features=("runs-outside-main",))
    assert _names(_analysis(lone=ctor)) == set(NAMES)
    assert _names(_analysis(status=UnitStatus.FAILED)) == set(NAMES)


def test_store_returns_the_latest_run_of_a_revision(tmp_path: Path) -> None:
    a = _analysis()
    with Store(tmp_path / "s.db") as s:
        assert s.base_fingerprints("r1") is None
        s.record_run(a.facts, [], "r1", {}, "", {"u": "old"})
        s.record_run(a.facts, [], "r1", {}, "", {"u": "new"})
        s.record_run(a.facts, [], "r2", {}, "", {"u": "other"})
        assert s.base_fingerprints("r1") == {"u": "new"}
