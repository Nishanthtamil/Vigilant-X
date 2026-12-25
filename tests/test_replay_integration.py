"""Phase 3: `vigilant-x verify` in the real image, from source to VERIFIED_BUG."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
IMAGE = "vigilant-x:dev"


@pytest.mark.integration
def test_verify_reports_the_replayed_bug_and_nothing_else(tmp_path: Path) -> None:
    if not shutil.which("docker") or subprocess.run(
            ["docker", "image", "inspect", IMAGE], capture_output=True).returncode:
        pytest.skip(f"needs the {IMAGE} Docker image")
    shutil.copy(REPO / "tests/data/replay/prog.c", tmp_path / "prog.c")
    (tmp_path / "compile_commands.json").write_text(json.dumps([
        {"directory": "/w", "file": "prog.c", "arguments": ["cc", "-c", "prog.c"]}]))
    p = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}",
         "-e", "HOME=/tmp", "-e", "PYTHONPATH=/src", "-e", "PYTHONDONTWRITEBYTECODE=1",
         "-v", f"{REPO}:/src:ro", "-v", f"{tmp_path}:/w", "-w", "/w", IMAGE,
         "verify", "-p", ".", "--root", ".", "--out", "out.json"],
        capture_output=True, text=True, timeout=300)
    assert p.returncode == 1, p.stdout + p.stderr
    report = json.loads((tmp_path / "out.json").read_text())
    bugs = [v for v in report["verdicts"] if v["verdict"] == "VERIFIED_BUG"]
    assert [(b["function"], b["kind"], b["line"]) for b in bugs] == [("pick", "out-of-bounds", 7)]
    assert "{4ull" in bugs[0]["replay_test"]          # the only input that gets there
    assert "stack-buffer-overflow" in bugs[0]["sanitizer_output"]
    assert report["soundness_violations"] == [] and report["counts"]["CANDIDATE"] > 0
