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

  Preconditions (contracts/preconditions.py), for what is still open in a public
     function: would it be safe on sensible arguments? The answer is kept apart
     in `if_precondition` and changes no verdict.

The final verdict of each obligation carries the deciding engine's evidence
and assumptions. Results are cached by obligation, engine, version, config and
the function's call-cone hash.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from pathlib import Path

from vigilant.contracts.callbacks import Callbacks
from vigilant.contracts.escalate import Callers, escalate
from vigilant.contracts.preconditions import may_help, preconditions
from vigilant.engines.base import (
    PAST_BOUND,
    Engine,
    FunctionTask,
    ObligationResult,
    config_hash,
    hit_by_load,
)
from vigilant.engines.cone import Cone, cone_of, shared_usrs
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
    # Obligation ID -> safe result under an inferred precondition nobody checked.
    # Its verdict in `results` stays CANDIDATE or UNKNOWN.
    if_precondition: dict[str, ObligationResult] = field(default_factory=dict)


def context_hash(fn: Function, cone: Cone) -> str:
    h = hashlib.sha256(b"context/2\0")
    # A function hash covers the values of the globals the function uses.
    # Across units it does not: an `extern` one gets its value elsewhere.
    parts = sorted(f"{m.usr}:{m.function_hash}:{m.unit}"
                   + (f":{m.unit_globals}" if cone.out_of_unit else "") for m in cone.members)
    for p in (*cone.functions, "|", *parts, "|", *cone.external, "|",
              *(g.usr for g in cone.globals), "|", *cone.esbmc_blockers(linked=True), "|",
              str(cone.program_entry), fn.unit, *cone.contracts):
        h.update(p.encode())
        h.update(b"\0")
    return h.hexdigest()[:32]


def statements_hash(fn: Function, obls: tuple[Obligation, ...]) -> str:
    """Which checks share a statement's lines decides what a failure voids, and
    the obligation IDs do not cover that."""
    rel = [(a - fn.line, b - fn.line) if a else (0, 0) for a, b in (o.statement for o in obls)]
    return hashlib.sha256(repr(rel).encode()).hexdigest()[:16]


def _unit_for(fn: Function, analysis: Analysis, root: Path) -> CompileUnit | None:
    if 0 <= fn.unit_no < len(analysis.units):
        return analysis.units[fn.unit_no]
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
    ctx += f":{budget_s:g}s"
    version = engine.version()
    ids = [o.id for o in task.obligations]
    if store is not None:
        cached = store.cached_verdicts(ids, engine.name, version, cfg, ctx)
        if len(cached) == len(ids):
            return [_from_cache(cached[i], i) for i in ids]
    results = engine.run(task, budget_s)
    runs[engine.name] = runs.get(engine.name, 0) + 1
    if store is not None and not hit_by_load(results):   # else try again next time
        store.put_verdicts(
            (r.obligation_id, engine.name, version, cfg, ctx, r.verdict.value,
             r.evidence.model_dump_json(),
             json.dumps([a.model_dump() for a in r.assumptions], sort_keys=True))
            for r in results)
    return results


def verify(analysis: Analysis, root: Path, t0: Engine, t1: Engine, *, store: Store | None = None,
           jobs: int = 4, t0_budget_s: float = 10.0, t1_budget_s: float = 60.0,
           only: Callable[[Function], bool] | None = None,
           closed: bool = False, levels: int = 3,
           callbacks: Callbacks | None = None, try_preconditions: bool = True) -> FunnelResult:
    """`closed`: the analysed sources are the whole program. `levels`: how many
    caller levels T2 climbs (0 = no escalation)."""
    by_usr = {f.usr: f for f in analysis.facts.functions}
    shared = shared_usrs(analysis.facts.functions)
    obligations: dict[tuple[str, str], list[Obligation]] = {}
    for o in analysis.obligations:
        obligations.setdefault((o.function_usr, o.function_hash), []).append(o)
    out = FunnelResult()
    callers = Callers(analysis, closed=closed, levels=levels)

    def task_for(harnessed: Function, fn: Function,
                 obls: tuple[Obligation, ...]) -> tuple[FunctionTask, str] | None:
        """The task and its context hash; None without a compile command."""
        cone = cone_of(harnessed, analysis.graph, by_usr, shared,
                       analysis.facts.literal_globals)
        unit = _unit_for(harnessed, analysis, root)
        if unit is None:
            return None
        found = {m.unit: _unit_for(m, analysis, root) for m in cone.members
                 if m.unit != harnessed.unit}
        linked = tuple(u for _, u in sorted(found.items()) if u is not None)
        called = harnessed is not fn
        task = FunctionTask(function=fn, obligations=obls, unit=unit, root=root, cone=cone,
                            caller=harnessed if called else None,
                            linked=linked if len(linked) == len(found) else (),
                            callbacks=callbacks)
        ctx = context_hash(harnessed, cone) + ":" + statements_hash(fn, obls)
        if cone.contracts:
            ctx += ":" + analysis.contracts
        return task, ctx + (f":caller:{harnessed.usr}" if called else "")

    def run_in(g: Function, fn: Function, obls: tuple[Obligation, ...]) -> list[ObligationResult]:
        prepared = task_for(g, fn, obls)
        if prepared is None:
            return [ObligationResult(o.id, Verdict.UNKNOWN, Evidence(engine="funnel"))
                    for o in obls]
        return _run_cached(t1, *prepared, t1_budget_s, store, out.engine_runs)

    def one(fn: Function) -> tuple[list[ObligationResult], list[tuple[str, str]]]:
        obls = tuple(obligations[fn.usr, fn.function_hash])
        prepared = task_for(fn, fn, obls)
        if prepared is None:
            reason = Assumption(kind="unknown-reason", detail="no compile command for the unit")
            return [ObligationResult(o.id, Verdict.UNKNOWN, Evidence(engine="funnel"), [reason])
                    for o in obls], []
        task, ctx = prepared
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
        contradicted = {i for i, _ in disagree}
        ask = tuple(o for o, a, b, r in zip(obls, r0, r1, final, strict=True)
                    if r.verdict in (Verdict.UNKNOWN, Verdict.CANDIDATE) and may_help(b)
                    and a.verdict is not Verdict.CANDIDATE and o.id not in contradicted)
        if (try_preconditions and fn.externally_visible
                and not fn.is_main and not callers.closed
                and fn.usr not in callers.ambiguous and callers.of(fn) is None):
            for pointers in preconditions(fn):
                if not ask:
                    break
                where = f"{context_hash(fn, task.cone)}:{statements_hash(fn, ask)}"
                if task.cone.contracts:
                    where += ":" + analysis.contracts
                asked = replace(task, obligations=ask, pointers=pointers)
                got = _run_cached(t1, asked, f"{where}:pointers:{pointers}", t1_budget_s, store,
                                  out.engine_runs)
                out.if_precondition |= {r.obligation_id: r for r in got if r.verdict in (
                    Verdict.PROVEN_SAFE, Verdict.BOUNDED_SAFE)}
                ask = tuple(o for o, r in zip(ask, got, strict=True)
                            if o.id not in out.if_precondition and may_help(r))
        return final, disagree

    fns = [f for f in analysis.facts.functions
           if (f.usr, f.function_hash) in obligations and (only is None or only(f))]
    with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        for final, disagree in pool.map(one, fns):
            for r in final:
                out.results[r.obligation_id] = r
            out.disagreements += disagree
    return out
