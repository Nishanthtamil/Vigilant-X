"""Tests for SARIF URI normalization."""
from vigilant.communication.sarif_writer import _normalize_uri


def test_absolute_path_stripped_to_relative():
    uri = _normalize_uri("/repo/src/main.cpp", repo_root="/repo")
    assert uri == "src/main.cpp"


def test_github_actions_path_normalized():
    uri = _normalize_uri(
        "/home/runner/work/my-repo/my-repo/src/main.cpp"
    )
    assert "home/runner" not in uri
    assert "src/main.cpp" in uri


def test_already_relative_path_unchanged():
    uri = _normalize_uri("src/main.cpp")
    assert uri == "src/main.cpp"


def test_windows_path_normalized():
    uri = _normalize_uri("src\\auth\\login.cpp")
    assert "\\" not in uri
    assert uri == "src/auth/login.cpp"


def test_leading_dotslash_stripped():
    uri = _normalize_uri("./src/main.cpp")
    assert uri == "src/main.cpp"


def test_docker_mount_prefix_stripped():
    uri = _normalize_uri("/workspace/src/main.cpp")
    assert "workspace" not in uri
    assert uri == "src/main.cpp"


def test_empty_fallback():
    uri = _normalize_uri("", repo_root=None)
    assert uri == ""
