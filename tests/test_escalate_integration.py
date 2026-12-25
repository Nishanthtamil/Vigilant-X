"""T2 with the real engines on tests/data/escalate/prog.c, and the cache key."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
PROG = REPO / "tests" / "data" / "escalate" / "prog.c"
IMAGE = "vigilant-x:dev"
_CLI = ["docker", "run", "--rm", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}",
        "-e", "HOME=/tmp", "-e", "PYTHONPATH=/src", "-e", "PYTHONDONTWRITEBYTECODE=1",
        "-v", f"{REPO}:/src:ro", "-w", "/src", "--entrypoint", "/opt/vigilant/venv/bin/python"]
pytestmark = pytest.mark.integration


def _verify(work: Path, *args: str) -> dict[tuple[int, str], set[str]]:
    """(line, function) -> verdicts of its out-of-bounds checks."""
    if not shutil.which("docker") or subprocess.run(
            ["docker", "image", "inspect", IMAGE], capture_output=True).returncode:
        pytest.skip(f"needs the {IMAGE} Docker image")
    db = [{"directory": "/w", "file": "prog.c", "arguments": ["cc", "-std=gnu11", "-c", "prog.c"]}]
    (work / "compile_commands.json").write_text(json.dumps(db))
    p = subprocess.run([*_CLI, "-v", f"{work}:/w", IMAGE, "-m", "vigilant.cli", "verify", "-p",
                        "/w", "-r", "/w", "--no-replay", "--show-candidates", "--out", "/w/o.json",
                        *args], capture_output=True, text=True, timeout=300)
    assert p.returncode in (0, 3), p.stderr[-2000:]
    out: dict[tuple[int, str], set[str]] = {}
    for r in json.loads((work / "o.json").read_text())["verdicts"]:
        if r["kind"] == "out-of-bounds":
            out.setdefault((r["line"], r["function"]), set()).add(r["verdict"])
    assert out
    return out


@pytest.mark.parametrize("closed", [False, True])
def test_calling_contexts(tmp_path: Path, closed: bool) -> None:
    shutil.copy(PROG, tmp_path / "prog.c")
    got = _verify(tmp_path, *(["--closed-program"] if closed else []))
    tags = {n: m[1] for n, line in enumerate(PROG.read_text().splitlines(), 1)
            if (m := re.search(r"/\* (SAFE|BUG|OPEN) \*/", line))}
    seen = set()
    for (line, name), verdicts in got.items():
        if line in tags:
            seen.add(line)
            safe = tags[line] == "SAFE" or (closed and tags[line] == "OPEN")
            assert ("PROVEN_SAFE" in verdicts) == safe, (line, name, verdicts)
    assert seen == set(tags)


def test_changed_constant_is_not_served_from_the_cache(tmp_path: Path) -> None:
    text = "const int N = {};\nint f(void) {{ int a[4] = {{0}}; return a[N]; }}\n"
    for value, safe in ((3, True), (9, False)):
        (tmp_path / "prog.c").write_text(text.format(value))
        got = _verify(tmp_path, "--store", "/w/s.db")
        assert (got[(2, "f")] == {"PROVEN_SAFE"}) is safe
