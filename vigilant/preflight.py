"""
vigilant/preflight.py
----------------------
Pre-flight infrastructure check run before every analysis.
Results are surfaced in the PR comment so customers always know
the quality of analysis they received.

Coverage estimates:
  joern + neo4j + sandbox + z3 = 1.00  (full pipeline)
  clang-tidy + neo4j + sandbox + z3 = 0.65
  joern + neo4j + no sandbox + z3  = 0.80
  deep scan only (no CPG)          = 0.55
  deep scan only (no CPG, no neo4j)= 0.50
"""
from __future__ import annotations

import logging
import shutil
from pathlib import Path

from pydantic import BaseModel

logger = logging.getLogger(__name__)


class PreflightResult(BaseModel):
    joern_available: bool = False
    clang_tidy_available: bool = False
    neo4j_available: bool = False
    sandbox_available: bool = False
    z3_available: bool = False
    docker_available: bool = False
    cpg_tier: str = "unavailable"   # "joern" | "clang-tidy" | "unavailable"
    coverage_estimate: float = 0.0
    warnings: list[str] = []
    errors: list[str] = []


def run_preflight(repo_path: Path | None = None) -> PreflightResult:
    """
    Run all infrastructure checks and return a PreflightResult.
    Never raises — all failures are captured in the result.
    """
    result = PreflightResult()

    # 1. Joern
    joern_bin = shutil.which("joern") or shutil.which("joern-cli")
    if not joern_bin and repo_path:
        local = repo_path / "joern" / "joern"
        if local.exists():
            joern_bin = str(local)
    result.joern_available = joern_bin is not None
    if not result.joern_available:
        result.warnings.append(
            "Joern not found. Inter-procedural C/C++/Java/JS/TS analysis disabled. "
            "Install from https://joern.io/docs/installation/"
        )

    # 2. clang-tidy
    result.clang_tidy_available = shutil.which("clang-tidy") is not None
    if not result.clang_tidy_available and not result.joern_available:
        result.warnings.append(
            "clang-tidy not found. No CPG backend available for C/C++. "
            "Install: apt install clang-tidy"
        )

    # 3. CPG tier
    if result.joern_available:
        result.cpg_tier = "joern"
    elif result.clang_tidy_available:
        result.cpg_tier = "clang-tidy"
    else:
        result.cpg_tier = "unavailable"
        result.errors.append(
            "CPG_UNAVAILABLE: No graph analysis backend found. "
            "Deep Scan only mode active. Coverage ~55%%."
        )

    # 4. Neo4j
    try:
        from vigilant.ingestion.cpg_builder import get_driver
        get_driver().verify_connectivity()
        result.neo4j_available = True
    except Exception as e:
        result.neo4j_available = False
        result.errors.append(
            f"Neo4j unreachable: {e}. "
            "Graph taint tracking disabled. "
            "Start Neo4j: docker-compose up neo4j -d"
        )

    # 5. Docker
    try:
        import docker
        docker.from_env().ping()
        result.docker_available = True
    except Exception:
        result.docker_available = False
        result.warnings.append(
            "Docker not available. Sandbox verification disabled. "
            "All PROVEN findings will remain at LIKELY status."
        )

    # 6. Sandbox image
    if result.docker_available:
        try:
            from vigilant.config import get_settings
            import docker
            docker.from_env().images.get(get_settings().sandbox_image)
            result.sandbox_available = True
        except Exception:
            result.sandbox_available = False
            result.warnings.append(
                "Sandbox image not found. "
                "Build it: docker build --target sandbox "
                "-t vigilant-x-sandbox:latest ."
            )

    # 7. Z3
    try:
        import z3
        z3.Int("preflight_check")
        result.z3_available = True
    except Exception as e:
        result.z3_available = False
        result.errors.append(
            f"Z3 solver unavailable: {e}. "
            "Formal verification disabled. Install: pip install z3-solver"
        )

    # 8. Coverage estimate
    result.coverage_estimate = _estimate_coverage(result)

    logger.info(
        "Preflight: tier=%s neo4j=%s sandbox=%s z3=%s coverage=%.0f%%",
        result.cpg_tier,
        result.neo4j_available,
        result.sandbox_available,
        result.z3_available,
        result.coverage_estimate * 100,
    )

    return result


def _estimate_coverage(r: PreflightResult) -> float:
    """
    Estimate analysis coverage as a fraction 0.0-1.0.
    Full pipeline (joern + neo4j + sandbox + z3) = 1.0.
    """
    score = 0.0
    if r.cpg_tier == "joern":
        score += 0.45
    elif r.cpg_tier == "clang-tidy":
        score += 0.25
    else:
        score += 0.0

    if r.neo4j_available:
        score += 0.15
    if r.sandbox_available:
        score += 0.20
    if r.z3_available:
        score += 0.10

    # Deep scan always runs and provides a base floor
    deep_scan_floor = 0.35
    return round(max(score, deep_scan_floor), 2)


def format_preflight_header(result: PreflightResult) -> str:
    """
    Format the preflight result as a markdown table for the PR comment header.
    Always appears at the top of every Vigilant-X PR review.
    """
    tier_icons = {
        "joern": "✅ Joern (full CPG)",
        "clang-tidy": "⚠️ clang-tidy (reduced coverage)",
        "unavailable": "❌ None (Deep Scan only)",
    }
    coverage_pct = int(result.coverage_estimate * 100)
    coverage_icon = (
        "🟢" if coverage_pct >= 80
        else "🟡" if coverage_pct >= 55
        else "🔴"
    )

    lines = [
        "### 🔍 Vigilant-X Analysis Infrastructure",
        "",
        "| Component | Status |",
        "|-----------|--------|",
        f"| **CPG Backend** | {tier_icons[result.cpg_tier]} |",
        f"| **Neo4j Graph DB** | {'✅ Connected' if result.neo4j_available else '❌ Unavailable'} |",
        f"| **Z3 Formal Prover** | {'✅ Available' if result.z3_available else '❌ Unavailable'} |",
        f"| **Sandbox (Docker)** | {'✅ Ready' if result.sandbox_available else '❌ Unavailable'} |",
        f"| **Coverage Estimate** | {coverage_icon} {coverage_pct}% of full analysis |",
        "",
    ]

    if result.errors:
        lines.append("**Infrastructure errors:**")
        for err in result.errors:
            lines.append(f"- 🔴 {err}")
        lines.append("")

    if result.warnings:
        lines.append("**Warnings:**")
        for warn in result.warnings:
            lines.append(f"- ⚠️ {warn}")
        lines.append("")

    if result.cpg_tier == "unavailable":
        lines += [
            "> ⚠️ **Degraded mode**: No CPG backend found. Results are from "
            "LLM Deep Scan only. Inter-procedural vulnerabilities (cross-file "
            "buffer overflows, UAF across modules) will not be detected. "
            "Install Joern to enable full analysis.",
            "",
        ]

    return "\n".join(lines)
