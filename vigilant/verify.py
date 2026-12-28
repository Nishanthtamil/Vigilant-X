"""
vigilant/verify.py
──────────────────
Stages 1-4 end to end: frontend, obligations, engine funnel, witness replay.
Builds the verdict report for `vigilant-x verify`.

Replay starts at each `main` (replay/search.py) and at each fuzz target of the
project (replay/fuzz.py). A crash there that matches an
obligation is VERIFIED_BUG whatever the engines said; if they had said
PROVEN_SAFE, that is a soundness violation and is reported as one. Every other
engine trace stays CANDIDATE and is hidden unless asked for. A run is clean
only if every obligation in scope ended PROVEN_SAFE or BOUNDED_SAFE, every
translation unit was analysed, the engines never disagreed and nothing crashed.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from vigilant.contracts.callbacks import Callbacks
from vigilant.engines.base import Engine, ObligationResult, hit_by_load
from vigilant.engines.esbmc import DECLARED
from vigilant.engines.funnel import FunnelResult, verify
from vigilant.frontend.facts import Function, UnitStatus
from vigilant.models import Assumption, Evidence, Verdict
from vigilant.obligations.model import Obligation
from vigilant.pipeline import Analysis
from vigilant.replay.fuzz import is_fuzz_target
from vigilant.replay.search import SearchResult
from vigilant.store.sqlite import Store

SAFE = (Verdict.PROVEN_SAFE, Verdict.BOUNDED_SAFE)
VERDICT_ORDER = (Verdict.VERIFIED_BUG, Verdict.CANDIDATE, Verdict.PROVEN_SAFE,
                 Verdict.BOUNDED_SAFE, Verdict.UNKNOWN, Verdict.API_PRECONDITION)


@dataclass
class VerifyReport:
    obligations: list[Obligation]                       # in scope, sorted by location
    results: dict[str, ObligationResult]                # one per obligation in scope
    disagreements: list[tuple[str, str]]
    engines: dict[str, str]                             # name -> version
    engine_runs: dict[str, int]
    units_not_analysed: list[str] = field(default_factory=list)
    soundness_violations: list[str] = field(default_factory=list)  # proven safe, yet crashed
    replays: int = 0
    replay_notes: list[str] = field(default_factory=list)
    escalated: dict[str, Verdict] = field(default_factory=dict)   # made safe by T2 -> before
    contracts: list[str] = field(default_factory=list)      # what became of each contract
    contract_rejected: bool = False
    # Safe only under an inferred precondition that nobody checked. The verdict
    # in `results` is still CANDIDATE or UNKNOWN: these are in none of `counts`.
    if_precondition: dict[str, ObligationResult] = field(default_factory=dict)

    def on_declared_contract(self, oid: str) -> bool:
        """Safe only if a callback nobody could check keeps its promise."""
        r = self.results[oid]
        return r.verdict in SAFE and any(a.kind == DECLARED for a in r.assumptions)

    @property
    def conditional(self) -> dict[Verdict, int]:
        """How many of `counts` rest on a declared contract."""
        c = Counter(self.results[o.id].verdict for o in self.obligations
                    if self.on_declared_contract(o.id))
        return {v: c[v] for v in SAFE if c[v]}

    @property
    def counts(self) -> dict[Verdict, int]:
        c = Counter(self.results[o.id].verdict for o in self.obligations)
        return {v: c[v] for v in VERDICT_ORDER if c[v]}

    @property
    def clean(self) -> bool:
        return (not self.units_not_analysed and not self.disagreements
                and not self.soundness_violations and not self.contract_rejected
                and all(self.results[o.id].verdict in SAFE for o in self.obligations))

    def unknown_reasons(self, top: int = 8) -> list[tuple[str, int]]:
        """Most common reasons for UNKNOWN, first clause only, for the summary."""
        c: Counter[str] = Counter()
        for o in self.obligations:
            r = self.results[o.id]
            if r.verdict is not Verdict.UNKNOWN:
                continue
            reasons = [a.detail for a in r.assumptions
                       if a.kind in ("unknown-reason", "engine-disagreement")]
            c[(reasons[-1] if reasons else "no reason recorded").split(";")[0][:120]] += 1
        return sorted(c.items(), key=lambda kv: (-kv[1], kv[0]))[:top]

    def to_json(self, *, show_candidates: bool = False) -> dict[str, object]:
        rows = []
        for o in self.obligations:
            r = self.results[o.id]
            if r.verdict is Verdict.CANDIDATE and not show_candidates:
                continue
            rows.append({
                "id": o.id, "kind": o.kind.value, "function": o.function_name,
                "file": o.location.file, "line": o.location.line, "col": o.location.column,
                "verdict": r.verdict.value, "engine": r.evidence.engine,
                "engine_version": r.evidence.engine_version, "bound": r.evidence.bound,
                "trace": [s.message for s in r.evidence.trace],
                "on_declared_contract": self.on_declared_contract(o.id),
                "assumptions": [a.model_dump() for a in r.assumptions],
                **({"replay_test": r.evidence.replay_test,
                    "sanitizer_output": r.evidence.sanitizer_output}
                   if r.verdict is Verdict.VERIFIED_BUG else {}),
            })
        return {
            "engines": dict(sorted(self.engines.items())),
            "counts": {v.value: n for v, n in self.counts.items()},
            "of_these_on_declared_contracts": {v.value: n for v, n in self.conditional.items()},
            "contracts": self.contracts,
            "safe_if_inferred_precondition": [{
                "id": o.id, "kind": o.kind.value, "function": o.function_name,
                "file": o.location.file, "line": o.location.line, "col": o.location.column,
                "would_be": r.verdict.value, "bound": r.evidence.bound,
                "assumptions": [a.model_dump() for a in r.assumptions]}
                for o in self.obligations if o.id in self.if_precondition
                for r in [self.if_precondition[o.id]]],
            "candidates_hidden": 0 if show_candidates else self.counts.get(Verdict.CANDIDATE, 0),
            "disagreements": [{"id": i, "detail": d} for i, d in sorted(self.disagreements)],
            "units_not_analysed": self.units_not_analysed,
            "soundness_violations": self.soundness_violations,
            "escalated": {i: v.value for i, v in sorted(self.escalated.items())},
            "replay": {"runs": self.replays, "notes": self.replay_notes},
            "clean": self.clean,
            "verdicts": rows,
        }


def run(analysis: Analysis, root: Path, t0: Engine, t1: Engine, *, store: Store | None = None,
        jobs: int = 4, t0_budget_s: float = 10.0, t1_budget_s: float = 60.0,
        only: Callable[[Function], bool] | None = None,
        replay: Callable[[Function, list[Obligation]], SearchResult] | None = None,
        closed: bool = False, levels: int = 3,
        callbacks: Callbacks | None = None, preconditions: bool = True) -> VerifyReport:
    """`replay` searches for a crash from one program entry; None = stages 1-3."""
    funnel: FunnelResult = verify(analysis, root, t0, t1, store=store, jobs=jobs,
                                  t0_budget_s=t0_budget_s, t1_budget_s=t1_budget_s, only=only,
                                  closed=closed, levels=levels, callbacks=callbacks,
                                  try_preconditions=preconditions)
    by_usr = {f.usr: f for f in analysis.facts.functions}
    scope = [o for o in analysis.obligations
             if only is None or (o.function_usr in by_usr and only(by_usr[o.function_usr]))]
    scope.sort(key=lambda o: (o.location.file, o.location.line, o.location.column, o.id))
    results = dict(funnel.results)
    for o in scope:   # never let an obligation drop out of the report silently
        results.setdefault(o.id, ObligationResult(
            o.id, Verdict.UNKNOWN, Evidence(engine="funnel"),
            [Assumption(kind="unknown-reason", detail="not attempted")]))
    violations: list[str] = []
    replays, notes = 0, [] if replay else ["not run"]
    if replay is not None:
        entries = [f for f in analysis.facts.functions if f.is_main or is_fuzz_target(f)]
        if not entries:
            notes.append("no main or fuzz target: nothing can be verified as a bug")
        for entry in entries:
            found = replay(entry, scope)
            replays += found.replays
            notes += [n for n in found.notes if n not in notes]
            notes += [f"crash without an obligation: {u}" for u in found.unmatched]
            for oid, r in found.verified.items():
                if results[oid].verdict is Verdict.PROVEN_SAFE:
                    violations.append(f"{oid}: {results[oid].evidence.engine} PROVEN_SAFE, "
                                      "but it crashed in replay")
                results[oid] = r
    return VerifyReport(
        soundness_violations=violations, replays=replays, replay_notes=notes,
        obligations=scope, escalated=funnel.escalated,
        if_precondition={o.id: funnel.if_precondition[o.id] for o in scope
                         if o.id in funnel.if_precondition
                         and results[o.id].verdict is not Verdict.VERIFIED_BUG},
        results={o.id: results[o.id] for o in scope},
        disagreements=funnel.disagreements,
        contracts=callbacks.lines() if callbacks else [],
        contract_rejected=bool(callbacks and callbacks.rejected),
        engines={t0.name: t0.version(), t1.name: t1.version()},
        engine_runs=funnel.engine_runs,
        units_not_analysed=sorted(u.file for u in analysis.facts.units
                                  if u.status is not UnitStatus.OK),
    )


def render_summary(rep: VerifyReport, *, show_candidates: bool = False) -> str:
    total = len(rep.obligations)
    lines = ["engines: " + ", ".join(f"{n} [{v}]" for n, v in sorted(rep.engines.items())),
             f"obligations in scope: {total}"]
    for v, n in rep.counts.items():
        note = "  (hidden: not replayed; --show-candidates)" \
            if v is Verdict.CANDIDATE and not show_candidates else ""
        held = rep.conditional.get(v, 0)
        lines.append(f"  {v.value:<14} {n - held:>7}  {100 * (n - held) / total:5.1f}%{note}")
        if held:
            lines.append(f"    + {held} more if the declared contracts are kept")
    held = sum(rep.conditional.values())
    safe = sum(rep.counts.get(v, 0) for v in SAFE) - held
    proven, bounded = (rep.counts.get(v, 0) - rep.conditional.get(v, 0)
                       for v in (Verdict.PROVEN_SAFE, Verdict.BOUNDED_SAFE))
    more = f" {held} more under declared contracts;" if held else ""
    lines.append(f"coverage: {safe}/{total} obligations safe"
                 f" ({proven} proven, {bounded} bounded),{more}"
                 " single-threaded semantics; per-verdict assumptions in --out")
    if rep.if_precondition:
        proven = sum(r.verdict is Verdict.PROVEN_SAFE for r in rep.if_precondition.values())
        lines.append(f"not counted as safe: {len(rep.if_precondition)} checks in public functions "
                     f"would be ({proven} proven, {len(rep.if_precondition) - proven} bounded) if "
                     "the pointer arguments are as assumed (inferred, not checked)")
    lines += rep.contracts
    if rep.escalated:
        lines.append(f"decided from calling contexts: {len(rep.escalated)}")
    for o in rep.obligations:
        r = rep.results[o.id]
        if r.verdict is Verdict.VERIFIED_BUG:
            what = r.evidence.trace[0].message if r.evidence.trace else ""
            lines.append(f"BUG {o.location.file}:{o.location.line} {o.kind.value} in "
                         f"{o.function_name}: {what} [replayed]")
    lines.append(f"replay: {rep.replays} program runs"
                 + (f" ({'; '.join(rep.replay_notes[:4])})" if rep.replay_notes else ""))
    if rep.soundness_violations:
        lines.append("SOUNDNESS VIOLATION (please report): " + "; ".join(rep.soundness_violations))
    if rep.units_not_analysed:
        lines.append(f"NOT ANALYSED: {len(rep.units_not_analysed)} translation units")
    if rep.disagreements:
        lines.append(f"ENGINE DISAGREEMENTS: {len(rep.disagreements)} (marked UNKNOWN)")
        lines += [f"  {i}: {d}" for i, d in sorted(rep.disagreements)[:10]]
    if n := sum(hit_by_load([r]) for r in rep.results.values()):
        lines.append(f"DISTURBED BY OTHER PROGRAMS: {n} checks may be decided on a quiet machine "
                     "(not cached, tried again next time)")
    reasons = rep.unknown_reasons()
    if reasons:
        lines.append("top reasons for UNKNOWN:")
        lines += [f"  {n:>7}  {r}" for r, n in reasons]
    unavailable = [n for n, v in rep.engines.items() if v == "unavailable"]
    if unavailable:
        lines.append("WARNING: engine not found: " + ", ".join(unavailable)
                     + " (run inside the vigilant-x Docker image, or pass --ikos/--esbmc)")
    return "\n".join(lines)
