"""Unit tests for the benchmark harness (no external tools needed)."""

from __future__ import annotations

from pathlib import Path

import pytest

from bench.cwe_map import matches
from bench.juliet import _walk_functions, discover, label
from bench.model import FunctionRange, ToolRun, ToolWarning
from bench.score import enclosing, score


def test_discover_groups_multifile_variants(tmp_path: Path) -> None:
    d = tmp_path / "CWE415"
    d.mkdir()
    for name in ["CWE415_Double_Free__x_62a.cpp", "CWE415_Double_Free__x_62b.cpp",
                 "CWE415_Double_Free__x_84_bad.cpp", "CWE415_Double_Free__x_84_goodG2B.cpp",
                 "CWE415_Double_Free__x_84a.cpp", "CWE415_Double_Free__x_33.cpp", "main.cpp"]:
        (d / name).write_text("")
    cases = {c.case_id: c.files for c in discover(tmp_path, ["CWE415"])}
    assert set(cases) == {"CWE415_Double_Free__x_33", "CWE415_Double_Free__x_62",
                          "CWE415_Double_Free__x_84"}
    assert len(cases["CWE415_Double_Free__x_84"]) == 3


@pytest.mark.parametrize("qualname,expected", [
    ("CWE415_Double_Free__x_33::bad", "bad"),
    ("CWE415_Double_Free__x_62::badSource", "bad"),
    ("CWE415_Double_Free__x_33::goodG2B", "good"),
    ("CWE121_x_84::CWE121_x_84_bad::~CWE121_x_84_bad", "bad"),
    ("CWE121_x_84::CWE121_x_84_goodB2G::action", "good"),
    ("CWE121_x_33::helper", "other"),
    ("printLine", "other"),
])
def test_label(qualname: str, expected: str) -> None:
    assert label(qualname) == expected


def test_ast_walker_replays_elided_lines() -> None:
    # Clang omits "line" when unchanged since the previous printed location.
    ast = {"kind": "TranslationUnitDecl", "inner": [
        {"kind": "NamespaceDecl", "name": "ns",
         "loc": {"offset": 1, "file": "a.cpp", "line": 3, "col": 1},
         "range": {"begin": {"offset": 1, "col": 1}, "end": {"offset": 9, "line": 30, "col": 1}},
         "inner": [
             {"kind": "FunctionDecl", "name": "bad",
              "loc": {"offset": 2, "line": 5, "col": 6},
              "range": {"begin": {"offset": 2, "col": 1}, "end": {"offset": 3, "line": 9}},
              "inner": [{"kind": "CompoundStmt"}]},
             {"kind": "FunctionDecl", "name": "decl_only",
              "loc": {"offset": 4, "line": 11, "col": 6},
              "range": {"begin": {"offset": 4, "col": 1}, "end": {"offset": 5, "col": 9}}},
         ]},
    ]}
    fns = list(_walk_functions(ast, "dir/a.cpp"))
    assert fns == [FunctionRange("ns::bad", "dir/a.cpp", 5, 9)]


def test_enclosing_picks_innermost() -> None:
    outer = FunctionRange("ns::C_bad::outer", "f", 1, 50)
    inner = FunctionRange("ns::C_good::lambda", "f", 10, 12)
    assert enclosing([outer, inner], 11) == inner
    assert enclosing([outer, inner], 60) is None


def test_cwe_mapping() -> None:
    assert matches("cppcheck", "CWE415", ToolWarning("f", 1, "doubleFree", cwe=415))
    assert not matches("cppcheck", "CWE415", ToolWarning("f", 1, "memleak", cwe=401))
    assert matches("csa", "CWE416",
                   ToolWarning("f", 1, "unix.Malloc", "Use of memory after it is freed"))
    assert not matches("csa", "CWE416",
                       ToolWarning("f", 1, "unix.Malloc", "Attempt to free released memory"))
    assert matches("csa", "CWE415",
                   ToolWarning("f", 1, "unix.Malloc", "Attempt to free released memory"))


def test_score_counts_cases_not_warnings() -> None:
    from bench.juliet import JulietCase

    case = JulietCase("CWE415_x_33", "CWE415", ("CWE415/x_33.cpp",))
    ranges = {"CWE415/x_33.cpp": [FunctionRange("ns::bad", "CWE415/x_33.cpp", 1, 10),
                                  FunctionRange("ns::goodG2B", "CWE415/x_33.cpp", 20, 30)]}
    df = "Attempt to free released memory"
    run = ToolRun("csa", "v", "cfg", warnings=[
        ToolWarning("CWE415/x_33.cpp", 5, "unix.Malloc", df),
        ToolWarning("CWE415/x_33.cpp", 6, "unix.Malloc", df),
        ToolWarning("CWE415/x_33.cpp", 25, "deadcode.DeadStores", "never read"),
    ])
    s = score(run, [case], ranges)["CWE415"]
    assert (s.cases, s.detected, s.false_alarm, s.detected_any, s.false_alarm_any) == (
        1, 1, 0, 1, 1)


def test_score_excludes_unbuilt_and_failed_units() -> None:
    from bench.juliet import JulietCase

    a = JulietCase("CWE416_a_33", "CWE416", ("a.cpp",))
    b = JulietCase("CWE416_b_33", "CWE416", ("b.cpp",))
    run = ToolRun("csa", "v", "cfg", failed_units=["b.cpp"])
    assert score(run, [a, b], {"b.cpp": []}) == {}
