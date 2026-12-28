"""
vigilant/engines/cone.py
────────────────────────
The call cone of a function: everything a per-function harness executes.
Engines verify one translation unit at a time, so the cone also says what in
it the engine cannot see, and therefore when a "safe" verdict is not allowed.

Measured on ESBMC 8.8 and IKOS 3.5 (2026-12-10), both of which motivate the
blockers below:
* ESBMC treats a function without a body as returning an arbitrary value and
  writing nothing. `int i = 0; ext(&i); a[i]` verifies. So an external call is
  allowed only if the engine models it or it writes no program memory.
* IKOS reports the same case as an "ignored side effect" check, which the
  IKOS adapter treats as voiding the run's proofs.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import PurePath

from vigilant.engines.libc import (
    CTYPE,
    ESBMC_ALLOWED,
    IKOS_ALLOWED,
    STUBBED,
    STUBBED_VALUES,
    VA_LIST_MODELS,
    needs_stubs,
    writes_nothing,
)
from vigilant.frontend.callgraph import CallGraph
from vigilant.frontend.facts import Function, GlobalVar


@dataclass(frozen=True)
class Cone:
    functions: tuple[str, ...]           # USRs, the function itself included
    globals: tuple[GlobalVar, ...]       # non-const globals used anywhere in the cone
    external: tuple[str, ...]            # names of called functions with no body in the project
    out_of_unit: tuple[str, ...]         # callees defined in another translation unit
    unresolved_indirect: int
    features: tuple[str, ...]
    program_entry: bool                  # `main`, never called: starts from the initial state
    members: tuple[Function, ...] = ()   # the project functions among `functions`
    several_versions: tuple[str, ...] = ()  # callees with more than one body (built twice)
    # Non-const globals used only by callees in other units: a harness in this
    # unit has no declaration to make them arbitrary with.
    unreachable_globals: tuple[str, ...] = ()
    # Const globals with pointers defined in another unit. Linked in, they may
    # point to a mutable global that no harness here makes arbitrary. Not those
    # whose definition is known to hold nothing but literals.
    extern_consts: tuple[str, ...] = ()
    # Functions of the project named like one in stubs/libc.c, which therefore
    # cannot be linked.
    redefined: tuple[str, ...] = ()
    # Fields called through that have a contract (contracts/callbacks.py).
    contracts: tuple[str, ...] = ()

    def esbmc_blockers(self, *, linked: bool) -> list[str]:
        """`blockers` for ESBMC, which has more library models than IKOS."""
        out = self.blockers(linked=linked, modelled=ESBMC_ALLOWED)
        if not self.program_entry and any(
                c.kind == "indirect" and not c.table and c.through not in self.contracts
                for m in self.members for c in m.calls):
            # Measured on 8.8.0: a call through an arbitrary pointer is dropped,
            # with everything the callee would have done, and nothing fails.
            out.append("calls through function pointers in an arbitrary state")
        if self.reads_va_args and not self.program_entry:
            # Measured on 8.8.0: with no variable arguments passed, or from an
            # arbitrary va_list, va_arg gives one value instead of any, so
            # `int *p = va_arg(ap, int *); return p[4];` verifies.
            out.append("variable arguments in an arbitrary state")
        if "comma-callee" in self.features:
            out.append("call through a comma expression")    # dropped the same way
        if self.redefined and needs_stubs(self.external):
            out.append("library functions redefined: " + ", ".join(self.redefined))
        return out

    @property
    def reads_va_args(self) -> bool:
        """Reads variable arguments it does not pass itself: `va_arg`, also in
        the models of functions that take a va_list."""
        return "va-arg" in self.features or not VA_LIST_MODELS.isdisjoint(self.external)

    def blockers(self, *, linked: bool = False,
                 modelled: frozenset[str] = IKOS_ALLOWED) -> list[str]:
        """Why no engine may call anything in this function safe. Empty = none.
        `linked`: the engine is given the other units of the cone too.
        `modelled`: the library functions it checks."""
        out = []
        if self.several_versions:
            out.append("callees with several versions: " + ", ".join(self.several_versions))
        bad = [e for e in self.external if e not in modelled and not writes_nothing(e)]
        if bad:
            out.append("unmodelled external calls: " + ", ".join(bad))
        if linked and self.out_of_unit:
            units = {m.unit for m in self.members}
            if len({PurePath(u).name for u in units}) < len(units):
                out.append("callees in files of the same name")   # engines may mix up statics
            hidden = sorted({*self.unreachable_globals, *self.extern_consts})
            if hidden and not self.program_entry:
                out.append("globals of another translation unit: " + ", ".join(hidden))
        elif self.out_of_unit:
            out.append("callees defined in another translation unit: "
                       + ", ".join(self.out_of_unit))
        if self.unresolved_indirect:
            out.append(f"{self.unresolved_indirect} indirect calls with no known target")
        if "inline-asm" in self.features:
            out.append("inline assembly")
        if "format-may-write" in self.features:
            out.append("printf format is not a literal or uses %n")
        if "cleanup-attribute" in self.features:
            # The call at scope exit is not in the call graph.
            out.append("cleanup attribute")
        if "mutable-static-local" in self.features and not self.program_entry:
            # A harness cannot give a static local the value an earlier call left.
            out.append("mutable static local variable")
        return out

    def no_write_calls(self) -> tuple[str, ...]:
        return tuple(e for e in self.external if writes_nothing(e))


def shared_usrs(functions: Iterable[Function]) -> frozenset[str]:
    """USRs with several bodies: one file built with different macros or flags."""
    n = Counter(f.usr for f in functions)
    return frozenset(u for u in n if n[u] > 1)


def cone_of(fn: Function, graph: CallGraph, by_usr: dict[str, Function],
            shared: frozenset[str] = frozenset(),
            literal: frozenset[str] = frozenset()) -> Cone:
    """`shared`: shared_usrs of the project. The call graph cannot tell which
    body a call reaches, so a cone that calls one is not decided.
    `literal`: ProjectFacts.literal_globals."""
    usrs = graph.reachable(fn.usr)
    members = [fn if u == fn.usr else by_usr[u] for u in usrs if u in by_usr or u == fn.usr]
    here = {g.usr for m in members if m.unit == fn.unit for g in m.globals}
    globals_: dict[str, GlobalVar] = {}
    features: set[str] = set()
    external: set[str] = set()
    out_of_unit: set[str] = set()
    unresolved = 0
    for m in members:
        for g in m.globals:
            if not g.is_const:
                globals_.setdefault(g.usr, g)
        features.update(m.features)
        external.update(graph.external.get(m.usr, ()))
        unresolved += graph.unresolved_indirect.get(m.usr, 0)
        if m.unit != fn.unit:
            out_of_unit.add(m.name)
    callers = graph.callers()
    contracts = {c.through for m in members for c in m.calls} & graph.contracted
    return Cone(
        functions=usrs,
        globals=tuple(sorted(globals_.values(), key=lambda g: (g.name, g.usr))),
        external=tuple(sorted(external)),
        out_of_unit=tuple(sorted(out_of_unit)),
        unresolved_indirect=unresolved,
        features=tuple(sorted(features)),
        program_entry=fn.is_main and not callers.get(fn.usr),
        members=tuple(members),
        several_versions=tuple(sorted(m.name for m in members
                                      if m.usr in shared and m.usr != fn.usr)),
        unreachable_globals=tuple(sorted({g.name for g in globals_.values()
                                          if g.usr not in here})),
        extern_consts=tuple(sorted({g.name for m in members for g in m.globals
                                    if g.is_const and g.init_hash == "extern"
                                    and g.holds_pointer and g.usr not in literal})),
        redefined=tuple(sorted({f.name for f in by_usr.values()}
                               & (STUBBED | STUBBED_VALUES | CTYPE))),
        contracts=tuple(sorted(contracts)),
    )
