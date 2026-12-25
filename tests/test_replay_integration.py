"""Phase 3: `vigilant-x verify` in the real image, from source to VERIFIED_BUG."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parent.parent
IMAGE = "vigilant-x:dev"


def _verify(tmp_path: Path, *files: str) -> tuple[int, dict[str, Any], str]:
    if not shutil.which("docker") or subprocess.run(
            ["docker", "image", "inspect", IMAGE], capture_output=True).returncode:
        pytest.skip(f"needs the {IMAGE} Docker image")
    for f in files:
        shutil.copy(REPO / "tests/data" / f, tmp_path)
    (tmp_path / "compile_commands.json").write_text(json.dumps([
        {"directory": "/w", "file": Path(f).name, "arguments": ["cc", "-c", Path(f).name]}
        for f in files]))
    p = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}",
         "-e", "HOME=/tmp", "-e", "PYTHONPATH=/src", "-e", "PYTHONDONTWRITEBYTECODE=1",
         "-v", f"{REPO}:/src:ro", "-v", f"{tmp_path}:/w", "-w", "/w", IMAGE,
         "verify", "-p", ".", "--root", ".", "--out", "out.json"],
        capture_output=True, text=True, timeout=300)
    log = p.stdout + p.stderr
    return p.returncode, json.loads((tmp_path / "out.json").read_text()), log


@pytest.mark.integration
def test_verify_reports_the_replayed_bug_and_nothing_else(tmp_path: Path) -> None:
    code, report, log = _verify(tmp_path, "replay/prog.c")
    assert code == 1, log
    bugs = [v for v in report["verdicts"] if v["verdict"] == "VERIFIED_BUG"]
    assert [(b["function"], b["kind"], b["line"]) for b in bugs] == [("pick", "out-of-bounds", 7)]
    assert "{4ull" in bugs[0]["replay_test"]          # the only input that gets there
    assert "stack-buffer-overflow" in bugs[0]["sanitizer_output"]
    assert report["soundness_violations"] == [] and report["counts"]["CANDIDATE"] > 0


@pytest.mark.integration
def test_a_unit_missing_from_the_replay_build_is_not_a_bug(tmp_path: Path) -> None:
    """Regression: the missing global read as garbage and "crashed" this correct program."""
    code, report, log = _verify(tmp_path, "unlinked/main.c", "unlinked/last.c")
    assert "VERIFIED_BUG" not in report["counts"] and code != 1, log
