"""vigilant/communication/sarif_writer.py — SARIF 2.1.0 for GitHub Code Scanning.

Only VERIFIED_BUG is reported as an error. CANDIDATE and API_PRECONDITION are
written only when explicitly enabled. Safe/unknown verdicts appear in the run's
coverage properties, never as results.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path, PurePosixPath
from typing import Any

from vigilant import __version__
from vigilant.models import CoverageSummary, Finding, Verdict

_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

_CI_PREFIXES = [
    re.compile(p)
    for p in (
        r"^/home/runner/work/[^/]+/[^/]+/",
        r"^/github/workspace/",
        r"^/repo/",
        r"^/workspace/",
        r"^/app/",
    )
]


def _normalize_uri(file_path: str, repo_root: str | None = None) -> str:
    """Normalize a path to a repo-relative POSIX URI, as Code Scanning requires."""
    normalized = file_path.replace("\\", "/")
    if normalized.startswith("./"):
        normalized = normalized[2:]
    if normalized.startswith("/") and repo_root:
        try:
            normalized = Path(file_path).relative_to(repo_root).as_posix()
        except ValueError:
            pass
    for pattern in _CI_PREFIXES:
        match = pattern.match(normalized)
        if match:
            normalized = normalized[match.end():]
            break
    normalized = normalized.lstrip("/")
    return PurePosixPath(normalized).as_posix() if normalized else file_path


def _fingerprint(f: Finding) -> str:
    return hashlib.sha256(f.obligation_id.encode()).hexdigest()[:32]


def _location(file: str, line: int, repo_root: str | None) -> dict[str, Any]:
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": _normalize_uri(file, repo_root), "uriBaseId": "%SRCROOT%"},
            "region": {"startLine": max(1, line)},
        }
    }


def _code_flows(f: Finding, repo_root: str | None) -> list[dict[str, Any]]:
    steps = [step for ev in f.evidence for step in ev.trace]
    if not steps:
        return []
    return [{
        "threadFlows": [{
            "locations": [
                {
                    "location": {
                        **_location(s.location.file, s.location.line, repo_root),
                        "message": {"text": s.message},
                    }
                }
                for s in steps
            ]
        }]
    }]


def reportable_verdicts(show_candidates: bool, show_api_preconditions: bool) -> dict[Verdict, str]:
    """Map of verdict → SARIF level for verdicts that become SARIF results."""
    levels = {Verdict.VERIFIED_BUG: "error"}
    if show_candidates:
        levels[Verdict.CANDIDATE] = "note"
    if show_api_preconditions:
        levels[Verdict.API_PRECONDITION] = "warning"
    return levels


def write_sarif(
    findings: list[Finding],
    coverage: CoverageSummary,
    output_path: Path,
    repo_root: str | None = None,
    show_candidates: bool = False,
    show_api_preconditions: bool = False,
) -> None:
    levels = reportable_verdicts(show_candidates, show_api_preconditions)
    results = []
    for f in findings:
        if f.verdict not in levels:
            continue
        result: dict[str, Any] = {
            "ruleId": f"vigilant-x/{f.kind.value}",
            "level": levels[f.verdict],
            "message": {"text": f.message or f"{f.kind.value} in {f.function}"},
            "locations": [_location(f.location.file, f.location.line, repo_root)],
            "partialFingerprints": {"vigilantObligationId/v1": _fingerprint(f)},
            "properties": {
                "verdict": f.verdict.value,
                "obligationId": f.obligation_id,
                "assumptions": [a.model_dump() for a in f.assumptions],
                "engines": [
                    {"engine": e.engine, "version": e.engine_version} for e in f.evidence
                ],
            },
        }
        flows = _code_flows(f, repo_root)
        if flows:
            result["codeFlows"] = flows
        results.append(result)

    sarif = {
        "$schema": _SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Vigilant-X", "version": __version__}},
            "results": results,
            "properties": {
                "buildAvailable": coverage.build_available,
                "verdictCounts": {v.value: n for v, n in coverage.counts.items()},
                "assumptions": [a.model_dump() for a in coverage.assumptions],
                "notes": coverage.notes,
            },
        }],
    }
    output_path.write_text(json.dumps(sarif, indent=2))
