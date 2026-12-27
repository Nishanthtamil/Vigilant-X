"""Phase 2: call cones and when they forbid a safe verdict (engines/cone.py)."""

from __future__ import annotations

from vigilant.engines.cone import Cone, cone_of
from vigilant.engines.libc import ESBMC_ALLOWED, IKOS_ALLOWED, writes_nothing
from vigilant.frontend.callgraph import CallGraph
from vigilant.frontend.facts import Function, GlobalVar

from .engine_helpers import cone, function


def _graph(edges: dict[str, tuple[str, ...]], external: dict[str, tuple[str, ...]] | None = None,
           unresolved: dict[str, int] | None = None) -> CallGraph:
    return CallGraph(edges=edges, external=external or {}, unresolved_indirect=unresolved or {},
                     sccs=())


def _by_usr(*fns: Function) -> dict[str, Function]:
    return {f.usr: f for f in fns}


def test_cone_collects_callees_globals_externals_transitively() -> None:
    g_mut = GlobalVar(usr="c:@g", name="g", type="int", is_const=False)
    g_const = GlobalVar(usr="c:@k", name="k", type="const int", is_const=True)
    f = function("f", globals_=(g_mut,))
    h = function("h", globals_=(g_mut, g_const), features=("loop",))
    j = function("j")
    graph = _graph({f.usr: (h.usr,), h.usr: (j.usr,)}, external={j.usr: ("malloc",)},
                   unresolved={h.usr: 1})
    c = cone_of(f, graph, _by_usr(f, h, j))
    assert c.functions == tuple(sorted((f.usr, h.usr, j.usr)))
    assert c.globals == (g_mut,)                      # const dropped, deduplicated
    assert c.external == ("malloc",)
    assert c.unresolved_indirect == 1
    assert c.features == ("loop",)
    assert c.out_of_unit == ()
    assert not c.program_entry


def test_callee_in_another_unit_is_recorded() -> None:
    f = function("f", file="a.c")
    other = function("o", file="b.c")
    c = cone_of(f, _graph({f.usr: (other.usr,)}), _by_usr(f, other))
    assert c.out_of_unit == ("o",)
    assert any("another translation unit" in b for b in c.blockers())


def test_program_entry_only_for_an_uncalled_main() -> None:
    m = function("main", is_main=True)
    caller = function("boot")
    assert cone_of(m, _graph({}), _by_usr(m)).program_entry
    called = _graph({caller.usr: (m.usr,)})
    assert not cone_of(m, called, _by_usr(m, caller)).program_entry


def test_external_call_classes() -> None:
    assert "malloc" in IKOS_ALLOWED <= ESBMC_ALLOWED and not writes_nothing("malloc")
    assert writes_nothing("printf")
    assert writes_nothing("__VERIFIER_nondet_int")
    assert "sscanf" in ESBMC_ALLOWED and "sscanf" not in IKOS_ALLOWED
    assert "vfprintf" not in ESBMC_ALLOWED and not writes_nothing("vfprintf")


def test_no_blockers_for_a_closed_cone() -> None:
    assert cone(external=("malloc", "free", "printf")).blockers() == []


def test_each_blocker() -> None:
    cases: list[tuple[Cone, str]] = [
        (cone(external=("read",)), "unmodelled external calls: read"),
        (cone(unresolved=2), "2 indirect calls with no known target"),
        (cone(features=("inline-asm",)), "inline assembly"),
        (cone(features=("mutable-static-local",)), "mutable static local variable"),
    ]
    for c, expected in cases:
        assert c.blockers() == [expected]


def test_variable_arguments_are_trusted_only_from_the_program_entry() -> None:
    why = ["variable arguments in an arbitrary state"]
    for c in (dict(features=("va-arg",)), dict(external=("vsnprintf",))):
        assert cone(**c).esbmc_blockers(linked=False) == why
        assert cone(**c, program_entry=True).esbmc_blockers(linked=False) == []


def test_static_local_is_fine_from_the_program_entry() -> None:
    assert cone(features=("mutable-static-local",), program_entry=True).blockers() == []


def test_no_write_calls_lists_only_havocked_externals() -> None:
    c = cone(external=("__VERIFIER_nondet_int", "malloc", "printf"))
    assert c.no_write_calls() == ("__VERIFIER_nondet_int", "printf")
