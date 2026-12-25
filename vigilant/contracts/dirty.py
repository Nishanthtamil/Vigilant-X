"""
vigilant/contracts/dirty.py
───────────────────────────
PR mode: which functions a change can affect (ARCHITECTURE §3, dirty cone).

Each run records one fingerprint per function: everything about the function
itself that a verdict can depend on. Compared with a base run:
* changed: functions whose fingerprint the base run does not have;
* their transitive callers, because a harness runs the whole call cone;
* everything any of those can call, because T2 judges a function by how its
  callers call it, and those calls may have changed.

Facts that change the rules for the whole project (a constructor appears, a
unit stops compiling) are part of every fingerprint, so they affect everything.
"""

from __future__ import annotations

import hashlib

from vigilant.frontend.facts import UnitStatus
from vigilant.pipeline import Analysis


def fingerprints(analysis: Analysis) -> dict[str, str]:
    """USR -> fingerprint. Functions sharing a USR share one."""
    facts = analysis.facts
    project = (any("runs-outside-main" in f.features for f in facts.functions),
               sum(f.is_main for f in facts.functions) == 1,
               all(u.status is UnitStatus.OK for u in facts.units))
    parts: dict[str, list[str]] = {}
    for f in facts.functions:
        parts.setdefault(f.usr, []).append("\0".join([
            f.function_hash, f.unit, str(f.externally_visible), str(f.usr in facts.address_taken),
            *sorted(f"{g.usr}={g.init_hash}" for g in f.globals)]))
    return {usr: hashlib.sha256(repr((project, sorted(p))).encode()).hexdigest()[:32]
            for usr, p in sorted(parts.items())}


def affected(analysis: Analysis, base: dict[str, str]) -> set[str]:
    """USRs of the functions whose verdicts may differ from the base run's."""
    changed = {u for u, h in fingerprints(analysis).items() if base.get(u) != h}
    up = _closure(changed, analysis.graph.callers())
    return _closure(up, analysis.graph.edges)


def _closure(start: set[str], edges: dict[str, tuple[str, ...]]) -> set[str]:
    seen, stack = set(start), list(start)
    while stack:
        for n in edges.get(stack.pop(), ()):
            if n not in seen:
                seen.add(n)
                stack.append(n)
    return seen
