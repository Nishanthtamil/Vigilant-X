"""Real engines on small programs: T2, callees in other units, the cache key.

Tags in the sources: SAFE = must be proven; OPEN = proven only with
--closed-program; BUG = must never be called safe."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
DATA = REPO / "tests" / "data"
IMAGE = "vigilant-x:dev"
_CLI = ["docker", "run", "--rm", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}",
        "-e", "HOME=/tmp", "-e", "PYTHONPATH=/src", "-e", "PYTHONDONTWRITEBYTECODE=1",
        "-v", f"{REPO}:/src:ro", "-w", "/src", "--entrypoint", "/opt/vigilant/venv/bin/python"]
pytestmark = pytest.mark.integration


def _verify(work: Path, *args: str, builds: list[list[str]] | None = None
            ) -> dict[tuple[str, int], set[str]]:
    """(file, line) -> verdicts of its out-of-bounds checks."""
    if not shutil.which("docker") or subprocess.run(
            ["docker", "image", "inspect", IMAGE], capture_output=True).returncode:
        pytest.skip(f"needs the {IMAGE} Docker image")
    db = [{"directory": "/w", "file": f, "arguments": ["cc", "-std=gnu11", "-I.", *extra, "-c", f]}
          for f in sorted(p.relative_to(work).as_posix() for p in work.rglob("*.c"))
          for extra in builds or [[]]]
    (work / "compile_commands.json").write_text(json.dumps(db))
    p = subprocess.run([*_CLI, "-v", f"{work}:/w", IMAGE, "-m", "vigilant.cli", "verify", "-p",
                        "/w", "-r", "/w", "--no-replay", "--show-candidates", "--out", "/w/o.json",
                        *args], capture_output=True, text=True, timeout=300)
    assert p.returncode in (0, 3), p.stderr[-2000:]
    out: dict[tuple[str, int], set[str]] = {}
    for r in json.loads((work / "o.json").read_text())["verdicts"]:
        if r["kind"] == "out-of-bounds":
            out.setdefault((r["file"], r["line"]), set()).add(r["verdict"])
    assert out
    return out


@pytest.mark.parametrize("closed", [False, True])
@pytest.mark.parametrize("program", ["escalate", "linked"])
def test_tagged_checks(tmp_path: Path, program: str, closed: bool) -> None:
    work = tmp_path / "w"
    shutil.copytree(DATA / program, work)
    got = _verify(work, *(["--closed-program"] if closed else []))
    tags = {(p.relative_to(work).as_posix(), n): m[1] for p in work.rglob("*.c")
            for n, line in enumerate(p.read_text().splitlines(), 1)
            if (m := re.search(r"/\* (SAFE|BUG|OPEN) \*/", line))}
    assert set(tags) <= set(got), "tag without an obligation"
    for at, tag in tags.items():
        safe = tag == "SAFE" or (closed and tag == "OPEN")
        if safe:
            assert got[at] == {"PROVEN_SAFE"}, (at, tag)
        else:
            assert not got[at] <= {"PROVEN_SAFE", "BOUNDED_SAFE"}, (at, tag)


def test_changed_constant_is_not_served_from_the_cache(tmp_path: Path) -> None:
    text = "const int N = {};\nint f(void) {{ int a[4] = {{0}}; return a[N]; }}\n"
    for value, safe in ((3, True), (9, False)):
        (tmp_path / "prog.c").write_text(text.format(value))
        got = _verify(tmp_path, "--store", "/w/s.db")
        assert (got["prog.c", 2] == {"PROVEN_SAFE"}) is safe


def test_constant_changed_in_another_unit_is_not_served_from_the_cache(tmp_path: Path) -> None:
    (tmp_path / "main.c").write_text(
        "extern int limit; int id(int);\n"
        "int main(void) { int a[4] = {0}; return a[id(limit)]; }\n")
    for value, safe in ((3, True), (9, False)):
        (tmp_path / "lib.c").write_text(f"int limit = {value};\nint id(int i) {{ return i; }}\n")
        got = _verify(tmp_path, "--store", "/w/s.db")
        assert (got["main.c", 2] == {"PROVEN_SAFE"}) is safe


def test_file_built_twice_with_different_macros(tmp_path: Path) -> None:
    """user() has the same text in both builds, idx() does not."""
    (tmp_path / "prog.c").write_text(
        "static int idx(void) { return N; }\n"
        "int user(void) { int a[4] = {0}; return a[idx()]; }\n")
    got = _verify(tmp_path, builds=[["-DN=3"], ["-DN=9"]])
    assert "PROVEN_SAFE" not in got["prog.c", 2]


def test_table_with_another_definition_in_a_linked_unit(tmp_path: Path) -> None:
    """Two programs define `t`. Linked with b.c it points to a variable, which no
    harness makes arbitrary, and nothing in b.c but the definition says so."""
    (tmp_path / "a.c").write_text(
        'const char *const t[1] = {"a"};\nint first(void) { return t[0][0]; }\n')
    (tmp_path / "b.c").write_text(
        "static char buf[2];\nconst char *const t[1] = {buf};\n"
        "void set(char c) { buf[0] = c; }\nint helper(void) { return 0; }\n")
    (tmp_path / "use.c").write_text(
        "extern const char *const t[1]; int helper(void);\n"
        "int bad(void) { int a[1] = {0}; helper(); if (t[0][0]) return a[1]; return 0; }\n")
    assert not _verify(tmp_path)["use.c", 2] <= {"PROVEN_SAFE", "BOUNDED_SAFE"}
