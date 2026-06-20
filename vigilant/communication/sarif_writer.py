"""vigilant/communication/sarif_writer.py — SARIF 2.1.0 for GitHub Code Scanning."""
from __future__ import annotations
import json
import hashlib
from pathlib import Path
from vigilant.models import AgentState, VulnerabilityStatus

_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

# Only statuses that represent a real, confirmed finding get written to SARIF.
# WARNING, ADVISORY, and FALSE_POSITIVE are intentionally excluded.
_REPORTABLE = {
    VulnerabilityStatus.PROVEN,
    VulnerabilityStatus.FORMALLY_PROVEN_KLEE,
    VulnerabilityStatus.SANDBOX_VERIFIED,
    VulnerabilityStatus.FUZZ_VERIFIED,
    VulnerabilityStatus.LIKELY,
}

_LEVEL = {
    VulnerabilityStatus.PROVEN: "error",
    VulnerabilityStatus.FORMALLY_PROVEN_KLEE: "error",
    VulnerabilityStatus.SANDBOX_VERIFIED: "error",
    VulnerabilityStatus.FUZZ_VERIFIED: "warning",
    VulnerabilityStatus.LIKELY: "note",
}

_MIN_CONFIDENCE = 0.85  # findings below this threshold are dropped from SARIF


def _fingerprint(vuln) -> str:
    p = vuln.taint_path
    sig = f"{p.sink.file_path}:{p.sink.line_number}:{p.rule_id or 'memory-safety'}"
    return hashlib.sha256(sig.encode()).hexdigest()[:32]


def _normalize_uri(file_path: str, repo_root: str | None = None) -> str:
    """
    Normalize a file path to a repo-relative POSIX URI for SARIF.
    GitHub Code Scanning requires relative paths to match source files.

    Handles:
    - Absolute paths from misconfigured backends
    - CI runner paths (/home/runner/work/..., /github/workspace/...)
    - Windows-style backslash paths
    - Paths with leading ./
    """
    import re as _re
    from pathlib import Path as _Path

    normalized = file_path.replace("\\", "/")

    if normalized.startswith("./"):
        normalized = normalized[2:]

    if normalized.startswith("/") and repo_root:
        try:
            normalized = str(
                _Path(file_path).relative_to(repo_root)
            ).replace("\\", "/")
        except ValueError:
            pass

    ci_prefixes = [
        r"^/home/runner/work/[^/]+/[^/]+/",
        r"^/github/workspace/",
        r"^/repo/",
        r"^/workspace/",
        r"^/app/",
    ]
    for pattern in ci_prefixes:
        match = _re.match(pattern, normalized)
        if match:
            normalized = normalized[match.end():]
            break

    normalized = normalized.lstrip("/")

    from pathlib import PurePosixPath
    return PurePosixPath(normalized).as_posix() if normalized else file_path


def write_sarif(
    state: AgentState,
    output_path: Path,
    repo_root: str | None = None,
) -> None:
    results = []
    for vuln in state.vulnerabilities:
        if vuln.status not in _REPORTABLE:
            continue
        if vuln.confidence < _MIN_CONFIDENCE:
            continue
        proof_lower = (vuln.z3_proof or "").lower()
        negative_phrases = [
            "no use-after-free", "no double-free", "no uninitialized",
            "not detected", "no raw malloc", "no bstr", "no complex com",
            "no c-style cast", "no raw new", "no exception",
        ]
        if any(phrase in proof_lower for phrase in negative_phrases):
            continue

        p = vuln.taint_path

        # Normalize all paths — critical for GitHub Code Scanning
        sink_uri = _normalize_uri(p.sink.file_path, repo_root)
        source_uri = _normalize_uri(p.source.file_path, repo_root)

        results.append({
            "ruleId": p.rule_id or "vigilant-x/memory-safety",
            "level": _LEVEL[vuln.status],
            "message": {"text": vuln.summary},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": sink_uri,
                        "uriBaseId": "%SRCROOT%",
                    },
                    "region": {"startLine": max(1, p.sink.line_number)},
                }
            }],
            "relatedLocations": [{
                "id": 0,
                "message": {"text": "taint source"},
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": source_uri,
                        "uriBaseId": "%SRCROOT%",
                    },
                    "region": {
                        "startLine": max(1, p.source.line_number)
                    },
                },
            }],
            "partialFingerprints": {
                "primaryLocationLineHash/v1": _fingerprint(vuln)
            },
            "properties": {
                "confidence": round(vuln.confidence, 2),
                "z3Proof": vuln.z3_proof,
                "findingSource": (
                    "klee_symbolic_execution"
                    if vuln.status == VulnerabilityStatus.FORMALLY_PROVEN_KLEE
                    else "graph+z3" if "[Graph+Z3]" in vuln.summary
                    else "deep_scan"
                ),
                **({"kleeWitnessHex": vuln.klee_witness,
                    "kleeUsedRealCode": vuln.klee_used_real_code,
                    "proofTool": "KLEE 3.0"} if vuln.klee_witness else {}),
            },
        })

    quality_props: dict = {}
    if hasattr(state, "analysis_quality") and state.analysis_quality:
        q = state.analysis_quality
        quality_props = {
            "cpgTier": q.cpg_tier,
            "coverageEstimate": q.coverage_estimate,
            "neo4jAvailable": q.neo4j_available,
            "sandboxAvailable": q.sandbox_available,
        }

    sarif = {
        "$schema": _SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Vigilant-X",
                    "version": "0.1.0",
                    "informationUri": "https://github.com/nishanth/Vigilant-X",
                }
            },
            "results": results,
            "properties": quality_props,
        }],
    }
    output_path.write_text(json.dumps(sarif, indent=2))
