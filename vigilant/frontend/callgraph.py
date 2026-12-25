"""
vigilant/frontend/callgraph.py
──────────────────────────────
Project call graph over function USRs.

* direct calls: the callee Clang resolved;
* virtual calls: class-hierarchy analysis, i.e. the called method plus every
  project method that (transitively) overrides it;
* indirect calls: every address-taken project function whose type is the
  type called through. This over-approximates, which is what escalation
  needs (a missed caller would be unsound, an extra one only costs time). A
  pointer read from a const table calls only what the table holds. A call
  through a field with a contract (contracts/callbacks.py) calls nothing here:
  the engine runs a model instead, and the functions that may be behind it were
  checked on their own;

Calls to functions with no definition in the project (libc, third-party) are
kept as external callees: they are havoc'd or stubbed later, and recorded as
assumptions.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from vigilant.frontend.facts import Function


@dataclass(frozen=True)
class CallGraph:
    edges: dict[str, tuple[str, ...]]        # caller USR -> sorted callee USRs (defined in project)
    external: dict[str, tuple[str, ...]]     # caller USR -> sorted external callee names
    unresolved_indirect: dict[str, int]      # caller USR -> indirect calls with no candidate
    sccs: tuple[tuple[str, ...], ...]        # strongly connected components, callees first
    contracted: frozenset[str] = frozenset()  # "record.field" with a contract

    def reachable(self, usr: str) -> tuple[str, ...]:
        """The function and every project function it can (transitively) call,
        sorted. A harness for `usr` runs all of them."""
        seen = {usr}
        stack = [usr]
        while stack:
            for c in self.edges.get(stack.pop(), ()):
                if c not in seen:
                    seen.add(c)
                    stack.append(c)
        return tuple(sorted(seen))

    def callers(self) -> dict[str, tuple[str, ...]]:
        rev: dict[str, set[str]] = defaultdict(set)
        for caller, callees in self.edges.items():
            for c in callees:
                rev[c].add(caller)
        return {k: tuple(sorted(v)) for k, v in sorted(rev.items())}


def build(functions: list[Function], address_taken: frozenset[str],
          contracted: frozenset[str] = frozenset()) -> CallGraph:
    defined = {f.usr for f in functions}

    # CHA: method -> every method overriding it, transitively.
    overridden_by: dict[str, set[str]] = defaultdict(set)
    for f in functions:
        for base in f.overrides:
            overridden_by[base].add(f.usr)

    def overriders(m: str) -> set[str]:
        out: set[str] = set()
        stack = [m]
        while stack:
            for o in overridden_by.get(stack.pop(), ()):
                if o not in out:
                    out.add(o)
                    stack.append(o)
        return out

    by_signature: dict[str, set[str]] = defaultdict(set)
    for f in functions:
        if f.usr in address_taken:
            by_signature[f.signature].add(f.usr)

    edges: dict[str, set[str]] = defaultdict(set)
    external: dict[str, set[str]] = defaultdict(set)
    unresolved: dict[str, int] = defaultdict(int)
    for f in functions:
        edges.setdefault(f.usr, set())
        for c in f.calls:
            targets: set[str] = set()
            if c.kind == "indirect" and c.through in contracted:
                continue
            if c.table:
                for r in c.table:
                    if r.usr in defined:
                        edges[f.usr].add(r.usr)
                    else:
                        external[f.usr].add(r.name)
                continue
            if c.kind == "indirect":
                targets = set(by_signature.get(c.callee_type, ()))
                if not targets:
                    unresolved[f.usr] += 1
                    continue
            else:
                targets = {c.callee_usr}
                if c.kind == "virtual":
                    targets |= overriders(c.callee_usr)
            for t in targets:
                if t in defined:
                    edges[f.usr].add(t)
                elif c.kind != "indirect":
                    external[f.usr].add(c.callee_name or t)

    frozen = {k: tuple(sorted(v)) for k, v in sorted(edges.items())}
    return CallGraph(
        edges=frozen,
        external={k: tuple(sorted(v)) for k, v in sorted(external.items())},
        unresolved_indirect=dict(sorted(unresolved.items())),
        sccs=_tarjan(frozen),
        contracted=contracted,
    )


def _tarjan(edges: dict[str, tuple[str, ...]]) -> tuple[tuple[str, ...], ...]:
    """Iterative Tarjan. Components come out in reverse topological order
    (callees before callers); members are sorted for determinism."""
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    on_stack: set[str] = set()
    stack: list[str] = []
    out: list[tuple[str, ...]] = []
    counter = 0
    for start in edges:
        if start in index:
            continue
        work: list[tuple[str, int]] = [(start, 0)]
        while work:
            node, i = work.pop()
            if i == 0:
                index[node] = low[node] = counter
                counter += 1
                stack.append(node)
                on_stack.add(node)
            succs = edges.get(node, ())
            if i < len(succs):
                work.append((node, i + 1))
                nxt = succs[i]
                if nxt not in index:
                    work.append((nxt, 0))
                elif nxt in on_stack:
                    low[node] = min(low[node], index[nxt])
                continue
            if low[node] == index[node]:
                comp: list[str] = []
                while True:
                    w = stack.pop()
                    on_stack.discard(w)
                    comp.append(w)
                    if w == node:
                        break
                out.append(tuple(sorted(comp)))
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[node])
    return tuple(out)
