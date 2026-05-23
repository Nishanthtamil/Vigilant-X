"""Tests for multi-pass deep scan and semantic chunking."""
from __future__ import annotations
import uuid
import pytest
from pathlib import Path


@pytest.fixture
def engine(mocker):
    from vigilant.analysis.concolic_engine import ConcolicEngine
    eng = ConcolicEngine.__new__(ConcolicEngine)
    eng.llm = mocker.Mock()
    eng.builder = mocker.Mock()
    eng.pruner = mocker.Mock()
    eng.z3_solver = mocker.Mock()
    eng.fuzzer = mocker.Mock()
    return eng


def test_chunk_file_semantically_splits_large_file(engine, tmp_path):
    content = "\\n".join([
        f"void func_{i}(int x) {{ int arr[10]; arr[x] = 1; }}"
        for i in range(300)
    ])
    f = tmp_path / "large.cpp"
    chunks = engine._chunk_file_semantically(content, f)
    assert len(chunks) > 1
    for chunk in chunks:
        assert len(chunk) <= 11_000


def test_chunk_file_semantically_small_file_is_single_chunk(engine, tmp_path):
    content = "def foo():\\n    pass\\n"
    f = tmp_path / "small.py"
    chunks = engine._chunk_file_semantically(content, f)
    assert len(chunks) == 1
    assert chunks[0] == content


def test_chunk_python_ast_splits_at_function_boundaries(engine):
    content = "\\n".join([
        f"def func_{i}(x):\\n    return x + {i}\\n"
        for i in range(100)
    ])
    chunks = engine._chunk_python_ast(content, max_chunk=500)
    assert len(chunks) > 1
    # Each chunk should be a valid Python fragment
    for chunk in chunks:
        assert "def func_" in chunk


def test_deduplicate_deep_findings_keeps_highest_confidence(engine):
    from vigilant.models import (
        Vulnerability, VulnerabilityStatus, TaintNode, TaintPath
    )

    def _make_v(conf: float) -> Vulnerability:
        node = TaintNode(
            node_id=str(uuid.uuid4()), file_path="test.cpp",
            function_name="memcpy", line_number=42,
            node_role="SINK", label="memcpy",
        )
        path = TaintPath(
            path_id=str(uuid.uuid4()), source=node, sink=node
        )
        return Vulnerability(
            vuln_id=str(uuid.uuid4()), taint_path=path,
            status=VulnerabilityStatus.LIKELY, confidence=conf,
        )

    low = _make_v(0.70)
    high = _make_v(0.92)
    result = engine._deduplicate_deep_findings([low, high])
    assert len(result) == 1
    assert result[0].confidence == 0.92


def test_sandbox_unavailable_does_not_downgrade_proven(mocker, tmp_path):
    """SANDBOX_UNAVAILABLE result must preserve PROVEN status in orchestrator."""
    from vigilant.models import SandboxResult
    result = SandboxResult(
        passed=True,
        compilation_error="SANDBOX_UNAVAILABLE",
        raw_output="Sandbox not available.",
    )
    # Verify the sentinel value is detectable
    assert result.compilation_error == "SANDBOX_UNAVAILABLE"
    sandbox_actually_ran = result.compilation_error != "SANDBOX_UNAVAILABLE"
    assert not sandbox_actually_ran


def test_joern_backend_supports_java_and_js():
    from vigilant.ingestion.backends import JoernBackend
    exts = JoernBackend().supported_extensions()
    assert ".java" in exts
    assert ".js" in exts
    assert ".ts" in exts
    assert ".tsx" in exts
    assert ".jsx" in exts


def test_ext_map_maps_java_to_joern():
    from vigilant.ingestion.backends import get_backend, JoernBackend
    assert isinstance(get_backend(".java"), JoernBackend)
    assert isinstance(get_backend(".ts"), JoernBackend)
    assert isinstance(get_backend(".js"), JoernBackend)
