"""Phase 2: the verify report (vigilant/verify.py) and `vigilant-x verify`."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import cast

from typer.testing import CliRunner

from vigilant.cli import EXIT_INCOMPLETE, app
from vigilant.engines.base import ObligationResult
from vigilant.frontend.facts import Function, UnitResult, UnitStatus
from vigilant.models import Evidence
from vigilant.models import ObligationKind as K
from vigilant.models import Verdict as V
from vigilant.obligations.model import Obligation
from vigilant.replay.search import SearchResult
from vigilant.verify import render_summary, run

from .engine_helpers import function, obligation
from .test_engine_funnel import OBLS, Scripted, _analysis

F = function("f")


def _ids(report_json: dict[str, object]) -> list[object]:
    rows = cast(list[dict[str, object]], report_json["verdicts"])
    return [r["id"] for r in rows]


def test_clean_only_when_everything_in_scope_is_safe(tmp_path: Path) -> None:
    a = _analysis(tmp_path, [F], OBLS)
    rep = run(a, tmp_path, Scripted("ikos", {"o1": V.PROVEN_SAFE}),
              Scripted("esbmc", {"o2": V.BOUNDED_SAFE}))
    assert rep.clean
    assert rep.counts == {V.PROVEN_SAFE: 1, V.BOUNDED_SAFE: 1}
    rep = run(a, tmp_path, Scripted("ikos", {"o1": V.PROVEN_SAFE}), Scripted("esbmc", {}))
    assert not rep.clean


def test_disagreement_or_unanalysed_unit_is_never_clean(tmp_path: Path) -> None:
    a = _analysis(tmp_path, [F], OBLS)
    rep = run(a, tmp_path, Scripted("ikos", {}, V.PROVEN_SAFE), Scripted("esbmc", {}))
    assert rep.clean
    a.facts.units.append(UnitResult(file="broken.c", flags_hash="x",
                                    status=UnitStatus.COMPILE_ERRORS, errors=["boom"]))
    rep = run(a, tmp_path, Scripted("ikos", {}, V.PROVEN_SAFE), Scripted("esbmc", {}))
    assert not rep.clean and rep.units_not_analysed == ["broken.c"]
    a.facts.units.clear()
    rep = run(a, tmp_path, Scripted("ikos", {"o1": V.PROVEN_SAFE, "o2": V.PROVEN_SAFE}),
              Scripted("esbmc", {}))
    assert rep.clean
    rep = run(a, tmp_path, Scripted("ikos", {"o1": V.CANDIDATE, "o2": V.PROVEN_SAFE}),
              Scripted("esbmc", {"o1": V.PROVEN_SAFE, "o2": V.BOUNDED_SAFE}))
    assert rep.disagreements and not rep.clean


def _crash_on(oid: str) -> Callable[[Function, list[Obligation]], SearchResult]:
    r = ObligationResult(oid, V.VERIFIED_BUG, Evidence(engine="replay", replay_test="shim"))
    return lambda entry, obls: SearchResult(verified={oid: r}, replays=2)


def test_replayed_crash_becomes_a_verified_bug(tmp_path: Path) -> None:
    a = _analysis(tmp_path, [function("f", is_main=True)], OBLS)
    rep = run(a, tmp_path, Scripted("ikos", {"o1": V.PROVEN_SAFE}),
              Scripted("esbmc", {"o2": V.CANDIDATE}), replay=_crash_on("o2"))
    assert rep.results["o2"].verdict is V.VERIFIED_BUG and not rep.clean
    assert rep.soundness_violations == [] and rep.replays == 2
    rows = cast(list[dict[str, object]], rep.to_json()["verdicts"])
    assert [r["replay_test"] for r in rows if r["id"] == "o2"] == ["shim"]
    assert "BUG a.c:" in render_summary(rep)


def test_crash_on_a_proven_obligation_is_a_soundness_violation(tmp_path: Path) -> None:
    a = _analysis(tmp_path, [function("f", is_main=True)], OBLS)
    rep = run(a, tmp_path, Scripted("ikos", {}, V.PROVEN_SAFE), Scripted("esbmc", {}),
              replay=_crash_on("o1"))
    assert rep.results["o1"].verdict is V.VERIFIED_BUG
    assert len(rep.soundness_violations) == 1 and not rep.clean
    assert "SOUNDNESS VIOLATION" in render_summary(rep)


def test_library_without_main_is_never_replayed(tmp_path: Path) -> None:
    a = _analysis(tmp_path, [F], OBLS)
    rep = run(a, tmp_path, Scripted("ikos", {}), Scripted("esbmc", {}), replay=_crash_on("o1"))
    assert V.VERIFIED_BUG not in rep.counts and "no main" in rep.replay_notes[0]


def test_candidates_are_hidden_from_json_unless_asked(tmp_path: Path) -> None:
    rep = run(_analysis(tmp_path, [F], OBLS), tmp_path, Scripted("ikos", {"o1": V.CANDIDATE}),
              Scripted("esbmc", {}))
    hidden = rep.to_json()
    assert hidden["candidates_hidden"] == 1
    assert _ids(hidden) == ["o2"]
    shown = rep.to_json(show_candidates=True)
    assert _ids(shown) == ["o1", "o2"]
    json.dumps(shown)   # serialisable


def test_function_filter_limits_scope(tmp_path: Path) -> None:
    g = function("g")
    obls = [*OBLS, obligation("g1", K.OUT_OF_BOUNDS, 2, fn=g)]
    rep = run(_analysis(tmp_path, [F, g], obls), tmp_path, Scripted("ikos", {}, V.PROVEN_SAFE),
              Scripted("esbmc", {}), only=lambda fn: fn.name == "g")
    assert [o.id for o in rep.obligations] == ["g1"] and rep.clean


def test_obligation_without_a_known_function_is_reported_unknown(tmp_path: Path) -> None:
    orphan = obligation("x", K.NULL_DEREF, 2, fn=function("gone"))
    rep = run(_analysis(tmp_path, [F], [*OBLS, orphan]), tmp_path,
              Scripted("ikos", {}, V.PROVEN_SAFE), Scripted("esbmc", {}))
    assert rep.results["x"].verdict is V.UNKNOWN and not rep.clean
    assert rep.unknown_reasons() == [("not attempted", 1)]


def test_summary_mentions_hidden_candidates_and_missing_engines(tmp_path: Path) -> None:
    t0 = Scripted("ikos", {"o1": V.CANDIDATE})
    t0.version = lambda: "unavailable"  # type: ignore[method-assign]
    rep = run(_analysis(tmp_path, [F], OBLS), tmp_path, t0, Scripted("esbmc", {}))
    text = render_summary(rep)
    assert "hidden: not replayed" in text
    assert "coverage: 0/2 obligations safe" in text
    assert "WARNING: engine not found: ikos" in text


def test_cli_verify_without_a_compile_db_reports_zero_coverage(tmp_path: Path) -> None:
    res = CliRunner().invoke(app, ["verify", "-p", str(tmp_path / "missing.json"),
                                   "-r", str(tmp_path)])
    assert res.exit_code == EXIT_INCOMPLETE
    assert "coverage: 0%" in res.output
