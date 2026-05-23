"""Tests for CPG failure handling — failures must be explicit not silent."""
from __future__ import annotations
import tempfile
from pathlib import Path
import pytest


def test_cpg_unavailable_error_is_raised_not_swallowed(mocker):
    """When no CPG backend is available CPGUnavailableError must propagate."""
    mocker.patch("vigilant.ingestion.cpg_builder._find_joern", return_value=None)
    mocker.patch("vigilant.ingestion.cpg_builder._clang_tidy_cpg", return_value=None)
    from vigilant.ingestion.cpg_builder import _run_joern
    from vigilant.exceptions import CPGUnavailableError
    with pytest.raises(CPGUnavailableError):
        _run_joern(Path("/tmp"))


def test_cpg_build_error_on_joern_failure(mocker):
    """When Joern is found but fails, CPGBuildError is raised."""
    mocker.patch(
        "vigilant.ingestion.cpg_builder._find_joern",
        return_value="/usr/bin/joern",
    )
    mocker.patch(
        "subprocess.run",
        return_value=mocker.Mock(returncode=1, stderr="joern crashed"),
    )
    mocker.patch(
        "vigilant.ingestion.cpg_builder._clang_tidy_cpg",
        return_value=None,
    )
    from vigilant.ingestion.cpg_builder import _run_joern
    from vigilant.exceptions import CPGBuildError
    with pytest.raises(CPGBuildError) as exc_info:
        _run_joern(Path("/tmp"))
    assert exc_info.value.tier == "joern"


def test_orchestrator_handles_cpg_unavailable_gracefully(mocker):
    """node_ingest must set ingestion_mode=unavailable, not crash."""
    from vigilant.exceptions import CPGUnavailableError
    mocker.patch(
        "vigilant.ingestion.cpg_builder.CPGBuilder.build_cpg",
        side_effect=CPGUnavailableError(),
    )
    mocker.patch(
        "vigilant.ingestion.intent_parser.IntentParser.parse",
        return_value=mocker.Mock(
            purpose="test",
            changed_modules=[],
            risk_areas=[],
            code_law_violations_suspected=[],
            dynamic_sources=[],
            dynamic_sinks=[],
        ),
    )
    from vigilant.orchestrator import node_ingest
    from vigilant.models import AgentState, PRContext
    state = AgentState(
        pr_context=PRContext(
            repo_path="/tmp",
            pr_number=1,
            base_sha="a",
            head_sha="b",
            changed_files=["test.cpp"],
        )
    ).model_dump()

    result = node_ingest(state)
    agent = AgentState(**result)
    assert agent.cpg_summary.ingestion_mode == "unavailable"
    assert any("CPG_UNAVAILABLE" in e for e in agent.errors)


def test_no_stub_cpg_function_exists():
    """_stub_cpg must have been deleted from cpg_builder."""
    import vigilant.ingestion.cpg_builder as mod
    assert not hasattr(mod, "_stub_cpg"), (
        "_stub_cpg must be removed. "
        "It was replaced by CPGUnavailableError handling."
    )
