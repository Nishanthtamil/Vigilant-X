"""Tests for preflight infrastructure checks."""
from __future__ import annotations
import pytest
from vigilant.preflight import (
    run_preflight, format_preflight_header,
    _estimate_coverage, PreflightResult,
)


def test_preflight_never_raises():
    """Preflight must never throw regardless of infrastructure state."""
    result = run_preflight()
    assert isinstance(result, PreflightResult)


def test_preflight_coverage_full_pipeline():
    r = PreflightResult(
        joern_available=True,
        neo4j_available=True,
        sandbox_available=True,
        z3_available=True,
        cpg_tier="joern",
    )
    assert _estimate_coverage(r) >= 0.85


def test_preflight_coverage_deep_scan_floor():
    r = PreflightResult(
        joern_available=False,
        neo4j_available=False,
        sandbox_available=False,
        z3_available=False,
        cpg_tier="unavailable",
    )
    assert 0.30 <= _estimate_coverage(r) <= 0.60


def test_preflight_header_contains_coverage():
    r = PreflightResult(cpg_tier="joern", coverage_estimate=0.95)
    header = format_preflight_header(r)
    assert "95%" in header


def test_preflight_header_warns_on_degraded():
    r = PreflightResult(
        cpg_tier="unavailable",
        coverage_estimate=0.35,
        errors=["CPG_UNAVAILABLE: No CPG backend"],
    )
    header = format_preflight_header(r)
    assert "Degraded mode" in header or "unavailable" in header.lower()


def test_preflight_tier_icons_present():
    for tier in ("joern", "clang-tidy", "unavailable"):
        r = PreflightResult(cpg_tier=tier)
        header = format_preflight_header(r)
        assert "CPG Backend" in header
