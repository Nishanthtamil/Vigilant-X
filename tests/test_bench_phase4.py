"""Phase 4 gate scoring (bench/phase4.py)."""

from __future__ import annotations

from typing import Any

from bench.phase4 import render, score


def _program(**kw: Any) -> dict[str, Any]:
    return {"type": "program", "counts": {"CANDIDATE": 3, "VERIFIED_BUG": 2}, "ruled_out": 1,
            "unknown_closed": 4, "unknown_reasons": {}, "soundness_violations": [],
            "disagreements": [], **kw}


def _history(*seconds: float) -> dict[str, Any]:
    steps = [{"commit": str(i) * 40, "seconds": s, "affected": 5, "functions": 9,
              "disagreements": []} for i, s in enumerate((100.0, *seconds))]
    return {"type": "history", "steps": steps, "final_obligations": 7, "differ": [],
            "final_counts": {"UNKNOWN": 7}, "unknown_reasons": {}}


def test_ratio_and_median_leave_out_the_base_run() -> None:
    s = score({"a": _program(), "b": _program(), "p": _history(1, 9, 2), "q": _history(4)})
    assert s["gate_met"] and s["pr_p50"] == 3.0 and s["prs"] == 4
    assert s["projects"]["p"]["p50"] == 2 and s["projects"]["p"]["base_seconds"] == 100
    text = "\n".join(render({"score": s, "date": "d", "commit": "c", "config": "x", "seconds": 1}))
    assert "Hidden candidates per verified bug: 1.50** (6 candidates, 4 verified)" in text


def test_prs_that_affect_nothing_are_reported_apart() -> None:
    h = _history(1, 1, 7)
    h["steps"][1]["affected"] = h["steps"][2]["affected"] = 0
    s = score({"a": _program(), "p": h})
    assert (s["pr_p50"], s["pr_p50_affecting"], s["prs_affecting"]) == (1, 7, 1)


def test_unsound_or_incomplete_runs_do_not_meet_the_gate() -> None:
    good = {"p": _history(1), "a": _program()}
    assert score(good)["gate_met"]
    for bad in (_program(soundness_violations=["x"]), _program(disagreements=["x"]),
                {"type": "program", "error": "boom"}):
        assert not score({**good, "b": bad})["gate_met"]
    assert not score({"a": _program()})["gate_met"]                 # no PR was timed
    assert not score({"p": _history(1)})["gate_met"]                # nothing was verified
