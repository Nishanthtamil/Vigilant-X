"""Verdict lattice, SARIF writer, suppression, PR rendering and CLI exit codes."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vigilant.cli import EXIT_BUGS, EXIT_CLEAN, EXIT_INCOMPLETE, exit_code
from vigilant.models import (
    Assumption,
    CoverageSummary,
    Evidence,
    Finding,
    ObligationKind,
    ReviewReport,
    SourceLocation,
    TraceStep,
    Verdict,
)
from vigilant.report.pr_commenter import coverage_line, render_markdown
from vigilant.report.sarif_writer import _normalize_uri, write_sarif
from vigilant.suppression import apply_suppressions, load_suppressions


def _finding(verdict: Verdict, file: str = "src/a.cpp", line: int = 10,
             kind: ObligationKind = ObligationKind.OUT_OF_BOUNDS) -> Finding:
    return Finding(
        obligation_id=f"h:{file}:{line}:{kind.value}",
        kind=kind,
        function="parse",
        location=SourceLocation(file=file, line=line),
        verdict=verdict,
        message="write past end of buf",
        assumptions=[Assumption(kind="single-threaded")],
        evidence=[Evidence(
            engine="esbmc", engine_version="7.x",
            trace=[TraceStep(location=SourceLocation(file=file, line=line - 2), message="len=65")],
        )],
    )


def test_verdict_lattice_is_exactly_the_documented_set() -> None:
    assert {v.value for v in Verdict} == {
        "VERIFIED_BUG", "CANDIDATE", "PROVEN_SAFE", "BOUNDED_SAFE", "UNKNOWN", "API_PRECONDITION",
    }


def _sarif(tmp_path: Path, findings: list[Finding], **kw: bool) -> dict:
    out = tmp_path / "out.sarif"
    write_sarif(findings, CoverageSummary(build_available=True), out, **kw)
    return json.loads(out.read_text())


def test_only_verified_bugs_are_reported_by_default(tmp_path: Path) -> None:
    data = _sarif(tmp_path, [_finding(v) for v in Verdict])
    results = data["runs"][0]["results"]
    assert [r["properties"]["verdict"] for r in results] == ["VERIFIED_BUG"]
    assert results[0]["level"] == "error"
    assert results[0]["codeFlows"][0]["threadFlows"][0]["locations"][0]["location"][
        "physicalLocation"]["region"]["startLine"] == 8
    assert results[0]["properties"]["assumptions"] == [{"kind": "single-threaded", "detail": ""}]


def test_candidates_and_api_preconditions_are_opt_in(tmp_path: Path) -> None:
    data = _sarif(tmp_path, [_finding(v) for v in Verdict],
                  show_candidates=True, show_api_preconditions=True)
    verdicts = {r["properties"]["verdict"] for r in data["runs"][0]["results"]}
    assert verdicts == {"VERIFIED_BUG", "CANDIDATE", "API_PRECONDITION"}


@pytest.mark.parametrize("raw,expected", [
    ("/home/runner/work/repo/repo/src/main.cpp", "src/main.cpp"),
    ("/github/workspace/lib/util.cpp", "lib/util.cpp"),
    ("src\\windows\\path.cpp", "src/windows/path.cpp"),
    ("./src/main.cpp", "src/main.cpp"),
    ("src/main.cpp", "src/main.cpp"),
])
def test_normalize_uri(raw: str, expected: str) -> None:
    assert _normalize_uri(raw) == expected


def test_suppression_exact_and_wildcard(tmp_path: Path) -> None:
    (tmp_path / ".vigilant-x-ignore").write_text(
        "# comment\nmalformed\nsrc/a.cpp:10:out-of-bounds\nsrc/b.cpp:0:null-deref\n"
    )
    sups = load_suppressions(tmp_path)
    assert len(sups) == 2
    findings = [
        _finding(Verdict.VERIFIED_BUG, "src/a.cpp", 10),
        _finding(Verdict.VERIFIED_BUG, "src/a.cpp", 11),
        _finding(Verdict.VERIFIED_BUG, "src/b.cpp", 99, ObligationKind.NULL_DEREF),
        _finding(Verdict.VERIFIED_BUG, "src/b.cpp", 99, ObligationKind.DIV_BY_ZERO),
    ]
    kept = apply_suppressions(findings, sups)
    assert [(f.location.line, f.kind) for f in kept] == [
        (11, ObligationKind.OUT_OF_BOUNDS), (99, ObligationKind.DIV_BY_ZERO),
    ]


def test_missing_ignore_file(tmp_path: Path) -> None:
    assert load_suppressions(tmp_path) == set()


def test_coverage_line_no_build_is_loud() -> None:
    assert "0% coverage" in coverage_line(CoverageSummary(build_available=False))


def test_coverage_line_counts_and_assumptions() -> None:
    cov = CoverageSummary(
        build_available=True,
        counts={Verdict.PROVEN_SAFE: 398, Verdict.VERIFIED_BUG: 2, Verdict.UNKNOWN: 12},
        assumptions=[Assumption(kind="loop-bound", detail="8")],
    )
    assert coverage_line(cov) == (
        "412 checks: 398 proven safe, 2 verified bugs, 12 unknown (assumptions: loop-bound: 8)"
    )


def test_markdown_hides_candidates_by_default() -> None:
    report = ReviewReport(pr_number=1, github_repo="o/r",
                          findings=[_finding(Verdict.CANDIDATE)],
                          coverage=CoverageSummary(build_available=True))
    assert "CANDIDATE" not in render_markdown(report)
    assert "CANDIDATE" in render_markdown(report, show_candidates=True)


def test_exit_codes() -> None:
    def rep(findings: list[Finding], cov: CoverageSummary) -> ReviewReport:
        return ReviewReport(pr_number=0, github_repo="", findings=findings, coverage=cov)

    built = CoverageSummary(build_available=True, counts={Verdict.PROVEN_SAFE: 1})
    assert exit_code(rep([], CoverageSummary())) == EXIT_INCOMPLETE
    assert exit_code(rep([], built)) == EXIT_CLEAN
    assert exit_code(rep([_finding(Verdict.VERIFIED_BUG)], built)) == EXIT_BUGS
    unknown = CoverageSummary(build_available=True, counts={Verdict.UNKNOWN: 1})
    assert exit_code(rep([], unknown)) == EXIT_INCOMPLETE
