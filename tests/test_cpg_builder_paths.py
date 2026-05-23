"""
tests/test_cpg_builder_paths.py
────────────────────────────────
Tests for CPG path handling and failure mode behavior.

NOTE: _stub_cpg was removed in the architectural improvement that replaced
the regex stub with explicit CPGUnavailableError handling. These tests now
verify that the failure modes are explicit and correctly typed.
"""
from __future__ import annotations
import tempfile
from pathlib import Path
import pytest


def test_cpg_unavailable_error_propagates_from_run_joern(mocker):
    """
    When no CPG backend is available, _run_joern must raise
    CPGUnavailableError — NOT return an empty dict silently.
    This is the core regression test for the stub removal.
    """
    mocker.patch(
        "vigilant.ingestion.cpg_builder._find_joern",
        return_value=None,
    )
    mocker.patch(
        "vigilant.ingestion.cpg_builder._clang_tidy_cpg",
        return_value=None,
    )
    from vigilant.ingestion.cpg_builder import _run_joern
    from vigilant.exceptions import CPGUnavailableError

    with tempfile.TemporaryDirectory() as tmp:
        with pytest.raises(CPGUnavailableError):
            _run_joern(Path(tmp), None)


def test_cpg_build_error_raised_when_joern_fails(mocker):
    """
    When Joern is found on PATH but exits non-zero, CPGBuildError
    must be raised with tier='joern' and the stderr content.
    """
    mocker.patch(
        "vigilant.ingestion.cpg_builder._find_joern",
        return_value="/usr/local/bin/joern",
    )
    mock_proc = mocker.Mock()
    mock_proc.returncode = 1
    mock_proc.stderr = "java.lang.OutOfMemoryError: Java heap space"
    mocker.patch("subprocess.run", return_value=mock_proc)

    from vigilant.ingestion.cpg_builder import _run_joern
    from vigilant.exceptions import CPGBuildError

    with tempfile.TemporaryDirectory() as tmp:
        with pytest.raises(CPGBuildError) as exc_info:
            _run_joern(Path(tmp), None)

    assert exc_info.value.tier == "joern"
    assert "OutOfMemoryError" in exc_info.value.stderr


def test_clang_tidy_fallback_used_when_joern_missing(mocker):
    """
    When Joern is absent but clang-tidy is available, _run_joern
    must return the clang-tidy CPG dict (not raise an error).
    """
    mocker.patch(
        "vigilant.ingestion.cpg_builder._find_joern",
        return_value=None,
    )
    fake_cpg = {
        "nodes": [
            {
                "node_id": "abc123",
                "file_path": "src/main.cpp",
                "function_name": "memcpy",
                "line_start": 42,
                "line_end": 42,
                "node_type": "CALL_SINK",
                "code": "memcpy(buf, src, len)",
            }
        ],
        "edges": [],
    }
    mocker.patch(
        "vigilant.ingestion.cpg_builder._clang_tidy_cpg",
        return_value=fake_cpg,
    )

    from vigilant.ingestion.cpg_builder import _run_joern

    with tempfile.TemporaryDirectory() as tmp:
        result = _run_joern(Path(tmp), None)

    assert result["nodes"][0]["file_path"] == "src/main.cpp"
    assert result["nodes"][0]["function_name"] == "memcpy"


def test_clang_tidy_cpg_returns_repo_relative_posix_paths(mocker):
    """
    Paths emitted by clang-tidy CPG must be repo-relative POSIX strings.
    Absolute paths break SARIF matching in GitHub Code Scanning.
    """
    import shutil

    if shutil.which("clang-tidy") is None:
        pytest.skip("clang-tidy not installed")

    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        src_dir = repo / "src"
        src_dir.mkdir()
        vuln_file = src_dir / "main.cpp"
        vuln_file.write_text(
            "#include <cstring>\n"
            "void foo(const char* in) {\n"
            "    char buf[64];\n"
            "    strcpy(buf, in);\n"
            "}\n"
        )

        from vigilant.ingestion.cpg_builder import _clang_tidy_cpg
        result = _clang_tidy_cpg(repo, None)

        if result is None:
            pytest.skip("clang-tidy produced no findings on this platform")

        for node in result.get("nodes", []):
            fp = node["file_path"]
            assert not Path(fp).is_absolute(), (
                f"file_path must be repo-relative, got absolute: {fp}"
            )
            assert "\\" not in fp, (
                f"file_path must use POSIX separators, got: {fp}"
            )


def test_no_stub_cpg_exists_anywhere():
    """
    Regression test: _stub_cpg must not exist in the codebase.
    Its presence would indicate the regex fallback was re-introduced.
    """
    import vigilant.ingestion.cpg_builder as mod
    assert not hasattr(mod, "_stub_cpg"), (
        "_stub_cpg must not exist. "
        "The regex stub was replaced with CPGUnavailableError. "
        "Do not re-add it."
    )
