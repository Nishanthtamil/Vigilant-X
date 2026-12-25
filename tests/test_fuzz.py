"""Stage 4 from a fuzz target: libFuzzer proposes inputs, replay decides."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import replace
from pathlib import Path

import pytest

from vigilant.frontend.callgraph import CallGraph
from vigilant.frontend.facts import ProjectFacts
from vigilant.pipeline import Analysis
from vigilant.replay.fuzz import TARGET, fuzz, is_fuzz_target
from vigilant.replay.runner import Program, fuzz_driver_source

from .engine_helpers import function

REPO = Path(__file__).resolve().parent.parent
IMAGE = "vigilant-x:dev"


def test_only_a_visible_function_of_that_name_is_a_target() -> None:
    target = replace(function(TARGET), externally_visible=True)
    assert is_fuzz_target(target)
    assert not is_fuzz_target(replace(target, externally_visible=False))
    assert not is_fuzz_target(replace(target, name="main"))


def test_driver_passes_the_bytes_in_a_block_of_their_size() -> None:
    src = fuzz_driver_source(b"A\x00\xff")
    assert "{65, 0, 255}" in src and "size_t size = 3;" in src and "malloc(size)" in src
    assert "size_t size = 0;" in fuzz_driver_source(b"")


def test_nothing_is_fuzzed_outside_a_sandbox(tmp_path: Path,
                                             monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VIGILANT_SANDBOX", raising=False)
    entry = function(TARGET)
    empty = Analysis(ProjectFacts(tmp_path, "", [], [entry], frozenset()),
                     CallGraph({}, {}, {}, ()), [])
    r = fuzz(entry, [], empty, tmp_path)
    assert not r.verified and r.replays == 0 and "not in a sandbox" in r.notes[0]
    assert "not in a sandbox" in Program([], tmp_path, tmp_path).run_fuzz_target(b"")[0].error


@pytest.mark.integration
def test_both_bugs_behind_a_fuzz_target_are_verified(tmp_path: Path) -> None:
    if not shutil.which("docker") or subprocess.run(
            ["docker", "image", "inspect", IMAGE], capture_output=True).returncode:
        pytest.skip(f"needs the {IMAGE} Docker image")
    shutil.copytree(REPO / "tests/data/fuzz", tmp_path, dirs_exist_ok=True)
    (tmp_path / "compile_commands.json").write_text(json.dumps([
        {"directory": "/w", "file": f, "arguments": ["cc", "-I.", "-c", f]}
        for f in ("target.c", "lib.c")]))
    p = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}",
         "-e", "HOME=/tmp", "-e", "PYTHONPATH=/src", "-e", "PYTHONDONTWRITEBYTECODE=1",
         "-v", f"{REPO}:/src:ro", "-v", f"{tmp_path}:/w", "-w", "/w", IMAGE,
         "verify", "-p", ".", "--root", ".", "--out", "out.json"],
        capture_output=True, text=True, timeout=300)
    assert p.returncode == 1, p.stdout + p.stderr
    report = json.loads((tmp_path / "out.json").read_text())
    bugs = [v for v in report["verdicts"] if v["verdict"] == "VERIFIED_BUG"]
    assert [(b["function"], b["kind"], b["line"]) for b in bugs] == [
        ("first", "out-of-bounds", 4), ("second", "out-of-bounds", 9)]
    assert all(TARGET in b["replay_test"] and "libFuzzer" in b["engine_version"] for b in bugs)
    assert report["soundness_violations"] == []
