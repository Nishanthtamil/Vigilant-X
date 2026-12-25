"""
vigilant/engines/funnel.py
──────────────────────────
Stage 3: the engine funnel, cheapest first (ARCHITECTURE §3).

For each function with obligations:
  T0 IKOS. A PROVEN_SAFE from IKOS stands unless T1 contradicts it.
  T1 ESBMC, if anything is left undecided. ESBMC runs on the whole function,
     so it also re-checks IKOS's proofs: an IKOS PROVEN_SAFE that ESBMC marks
     CANDIDATE is an engine disagreement. The obligation becomes UNKNOWN and
     the disagreement is counted (§5.7: disagreement fails the bench gate).
     It is UNKNOWN too, but no contradiction and not counted, when ESBMC's
     trace may run past the unwinding bound, or when IKOS marks CANDIDATE what
     ESBMC only found safe up to its bound.

  T2 escalation (contracts/escalate.py), for what T1 left UNKNOWN or CANDIDATE:
     ESBMC judges the function as its callers call it. This can only turn an
     obligation safe. It is not tried where the engines disagree or where IKOS
     itself reports a violation.

The final verdict of each obligation carries the deciding engine's evidence
and assumptions. Results are cached by obligation, engine, version, config and
the function's call-cone hash.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from vigilant.contracts.escalate import Callers, escalate
from vigilant.engines.base import (
    PAST_BOUND,
    Engine,
    FunctionTask,
    ObligationResult,
    config_hash,
)
from vigilant.engines.cone import Cone, cone_of
from vigilant.frontend.compile_db import CompileUnit
from vigilant.frontend.facts import Function
from vigilant.models import Assumption, Evidence, Verdict
from vigilant.obligations.model import Obligation
from vigilant.pipeline import Analysis
from vigilant.store.sqlite import Store


@dataclass
class FunnelResult:
    results: dict[str, ObligationResult] = field(default_factory=dict)   # obligation ID -> final
    disagreements: list[tuple[str, str]] = field(default_factory=list)  # (obligation ID, detail)
    engine_runs: dict[str, int] = field(default_factory=dict)  # engine -> uncached runs
    # Obligation ID -> its verdict before T2 made it safe.
    escalated: dict[str, Verdict] = field(default_factory=dict)


def context_hash(fn: Function, cone: Cone, by_usr: dict[str, Function]) -> str:
    h = hashlib.sha256(b"context/2\0")
    parts = [f"{u}:{by_usr[u].function_hash}" if u in by_usr else u for u in cone.functions]
    # Const globals too: their values are part of what was proven.
    used = sorted({f"{g.usr}={g.init_hash}" for u in cone.functions if u in by_usr
                   for g in by_usr[u].globals})
    for p in (*parts, "|", *cone.external, "|", *used, "|",
              str(cone.program_entry), fn.unit):
        h.update(p.encode())
        h.update(b"\0")
    return h.hexdigest()[:32]


def _unit_for(fn: Function, analysis: Analysis, root: Path) -> CompileUnit | None:
    for u in analysis.units:
        try:
            rel = u.file.relative_to(root).as_posix()
        except ValueError:
            rel = str(u.file)
        if rel == fn.unit:
            return u
    return None


def _from_cache(row: tuple[str, str, str], oid: str) -> ObligationResult:
    v, ev, asm = row
    return ObligationResult(oid, Verdict(v), Evidence.model_validate_json(ev),
                            [Assumption.model_validate(a) for a in json.loads(asm)])


def _run_cached(engine: Engine, task: FunctionTask, ctx: str, budget_s: float,
                store: Store | None, runs: dict[str, int]) -> list[ObligationResult]:
    cfg = config_hash(engine)
    version = engine.version()
    ids = [o.id for o in task.obligations]
    if store is not None:
        cached = store.cached_verdicts(ids, engine.name, version, cfg, ctx)
        if len(cached) == len(ids):
            return [_from_cache(cached[i], i) for i in ids]
    results = engine.run(task, budget_s)
    runs[engine.name] = runs.get(engine.name, 0) + 1
    if store is not None:
        store.put_verdicts(
            (r.obligation_id, engine.name, version, cfg, ctx, r.verdict.value,
             r.evidence.model_dump_json(),
             json.dumps([a.model_dump() for a in r.assumptions], sort_keys=True))
            for r in results)
    return results


def verify(analysis: Analysis, root: Path, t0: Engine, t1: Engine, *, store: Store | None = None,
           jobs: int = 4, t0_budget_s: float = 10.0, t1_budget_s: float = 60.0,
           only: Callable[[Function], bool] | None = None,
           closed: bool = False, levels: int = 3) -> FunnelResult:
    """`closed`: the analysed sources are the whole program. `levels`: how many
    caller levels T2 climbs (0 = no escalation)."""
    by_usr = {f.usr: f for f in analysis.facts.functions}
    obligations: dict[str, list[Obligation]] = {}
    for o in analysis.obligations:
        obligations.setdefault(o.function_usr, []).append(o)
    out = FunnelResult()
    callers = Callers(analysis, closed=closed, levels=levels)

    def run_in(g: Function, fn: Function, obls: tuple[Obligation, ...]) -> list[ObligationResult]:
        cone = cone_of(g, analysis.graph, by_usr)
        unit = _unit_for(g, analysis, root)
        if unit is None:
            return [ObligationResult(o.id, Verdict.UNKNOWN, Evidence(engine="funnel"))
                    for o in obls]
        task = FunctionTask(function=fn, obligations=obls, unit=unit, root=root, cone=cone,
                            caller=g)
        ctx = context_hash(g, cone, by_usr) + ":caller:" + g.usr
        return _run_cached(t1, task, ctx, t1_budget_s, store, out.engine_runs)

    def one(fn: Function) -> tuple[list[ObligationResult], list[tuple[str, str]]]:
        obls = tuple(obligations[fn.usr])
        cone = cone_of(fn, analysis.graph, by_usr)
        unit = _unit_for(fn, analysis, root)
        if unit is None:
            reason = Assumption(kind="unknown-reason", detail="no compile command for the unit")
            return [ObligationResult(o.id, Verdict.UNKNOWN, Evidence(engine="funnel"), [reason])
                    for o in obls], []
        task = FunctionTask(function=fn, obligations=obls, unit=unit, root=root, cone=cone)
        ctx = context_hash(fn, cone, by_usr)
        # Store access is serialised by sqlite3's own lock; each thread uses it briefly.
        r0 = _run_cached(t0, task, ctx, t0_budget_s, store, out.engine_runs)
        if all(r.verdict is Verdict.PROVEN_SAFE for r in r0):
            return r0, []
        r1 = _run_cached(t1, task, ctx, t1_budget_s, store, out.engine_runs)
        final: list[ObligationResult] = []
        disagree: list[tuple[str, str]] = []
        for a, b in zip(r0, r1, strict=True):
            safe_b = b.verdict in (Verdict.PROVEN_SAFE, Verdict.BOUNDED_SAFE)
            if ((a.verdict is Verdict.PROVEN_SAFE and b.verdict is Verdict.CANDIDATE)
                    or (a.verdict is Verdict.CANDIDATE and safe_b)):
                detail = f"{t0.name} {a.verdict.value}, {t1.name} {b.verdict.value}"
                bounded = b.verdict is Verdict.BOUNDED_SAFE or PAST_BOUND in b.assumptions
                if not bounded:
                    disagree.append((a.obligation_id, detail))
                kind = "unknown-reason" if bounded else "engine-disagreement"
                final.append(ObligationResult(a.obligation_id, Verdict.UNKNOWN, b.evidence, [
                    *b.assumptions, Assumption(
                        kind=kind, detail=detail + (" (bound reached)" if bounded else ""))]))
            elif a.verdict is Verdict.PROVEN_SAFE:
                final.append(a)
            elif b.verdict is Verdict.UNKNOWN and a.verdict is not Verdict.UNKNOWN:
                final.append(a)
            else:
                final.append(b)
        if levels > 0:
            contradicted = {i for i, _ in disagree}
            open_ = tuple(o for o, a, r in zip(obls, r0, final, strict=True)
                          if r.verdict in (Verdict.UNKNOWN, Verdict.CANDIDATE)
                          and a.verdict is not Verdict.CANDIDATE
                          and o.id not in contradicted)
            closed_by = escalate(fn, open_, callers, run_in) if open_ else {}
            for r in final:
                if r.obligation_id in closed_by:
                    out.escalated[r.obligation_id] = r.verdict
            final = [closed_by.get(r.obligation_id, r) for r in final]
        return final, disagree

    fns = [f for f in analysis.facts.functions
           if f.usr in obligations and (only is None or only(f))]
    with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        for final, disagree in pool.map(one, fns):
            for r in final:
                out.results[r.obligation_id] = r
            out.disagreements += disagree
    return out
