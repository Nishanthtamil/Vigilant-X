"""Phase 3 gate scoring (bench/phase3.py): it must notice false reports."""

from __future__ import annotations

from typing import Any

from bench.phase3 import evenly, score

CASE = "CWE415/CWE415_Double_Free__x_01"


def _bug(kind: str = "double-free", function: str = "x_bad") -> dict[str, Any]:
    return {"kind": kind, "function": function, "line": 3, "file": "a.c", "message": "m"}


def _row(*bugs: dict[str, Any], **kw: Any) -> dict[str, Any]:
    return {"verified": list(bugs), "unmatched": [], "notes": [], "replays": 2, **kw}


def _cve(**kw: Any) -> dict[str, Any]:
    ok = {"inputs": ["1"], "compiler": "gcc", "error": "", "crashed": False}
    return _row(_bug("out-of-bounds", "cJSON_Minify"), control=[ok], **kw)


def _rows(**kw: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {f"{CASE}:bad": kw.get("bad", _row(_bug())), f"{CASE}:good": kw.get("good", _row()),
            "cjson-minify": kw.get("cve", _cve())}


def test_gate_is_met_when_all_reports_are_correct() -> None:
    s = score(_rows())
    assert s["gate_met"] and s["reports"] == 1 and s["total"]["detected"] == 1


def test_report_in_a_good_build_fails_the_gate() -> None:
    s = score(_rows(good=_row(_bug(function="goodG2B"))))
    assert not s["gate_met"] and s["reports"] == 2 and len(s["false_reports"]) == 1


def test_report_of_another_kind_is_not_counted_as_correct() -> None:
    s = score(_rows(bad=_row(_bug("null-deref"))))
    assert not s["gate_met"] and len(s["other_kind_reports"]) == 1


def test_errors_and_no_detection_fail_the_gate() -> None:
    assert not score(_rows(good={"error": "boom"}))["gate_met"]
    assert not score(_rows(bad=_row()))["gate_met"]


def test_cve_needs_a_hit_and_a_control_that_ran_clean() -> None:
    run = {"inputs": ["1"], "compiler": "gcc", "error": "", "crashed": False}
    bug = _bug("out-of-bounds", "cJSON_Minify")
    for bad in (_row(control=[run]), _row(bug, control=[]), {"error": "boom"},
                _row(bug, control=[{**run, "crashed": True}]),
                _row(bug, control=[{**run, "error": "link failed"}])):
        assert not score(_rows(cve=bad))["gate_met"]


def test_sample_is_even_and_fixed() -> None:
    assert evenly(list(range(10)), 5) == [0, 2, 4, 6, 8]
    assert evenly([1, 2], 5) == [1, 2]
