"""Callback contracts with the real engines: what a promise may prove, and which
implementations break it."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from .test_escalate_integration import _CLI, DATA, IMAGE

pytestmark = pytest.mark.integration
SAFE = {"PROVEN_SAFE", "BOUNDED_SAFE"}
_NOTE = re.compile(r"/\* (HELD|SAFE|BUG): ([a-z, -]+) \*/")


def _verify(work: Path, *args: str) -> dict[str, Any]:
    if not shutil.which("docker") or subprocess.run(
            ["docker", "image", "inspect", IMAGE], capture_output=True).returncode:
        pytest.skip(f"needs the {IMAGE} Docker image")
    (work / "compile_commands.json").write_text(json.dumps([
        {"directory": "/w", "file": p.name, "arguments": ["cc", "-I.", "-c", p.name]}
        for p in sorted(work.glob("*.c"))]))
    p = subprocess.run([*_CLI, "-v", f"{work}:/w", IMAGE, "-m", "vigilant.cli", "verify", "-p",
                        "/w", "-r", "/w", "--no-replay", "--show-candidates", "--out", "/w/o.json",
                        *args], capture_output=True, text=True, timeout=300)
    assert p.returncode in (0, 3), p.stderr[-2000:]
    out: dict[str, Any] = json.loads((work / "o.json").read_text())
    out["text"] = p.stdout
    return out


def _wrong(work: Path, out: dict[str, Any], held: bool) -> list[object]:
    """Tagged checks with another verdict than their tag allows."""
    rows: dict[tuple[str, int, str], list[dict[str, Any]]] = {}
    for r in out["verdicts"]:
        rows.setdefault((r["file"], r["line"], r["kind"]), []).append(r)
    wrong: list[object] = []
    for f in sorted(work.glob("*.c")):
        for n, line in enumerate(f.read_text().splitlines(), 1):
            for tag, kinds in _NOTE.findall(line):
                for kind in kinds.split(", "):
                    got = rows[f.name, n, kind]
                    safe = all(r["verdict"] in SAFE for r in got)
                    declared = any(r["on_declared_contract"] for r in got)
                    want = {"BUG": (False, False), "SAFE": (True, False),
                            "HELD": (held, held)}[tag]
                    if (safe, declared and safe) != want:
                        wrong.append((tag, f.name, n, kind, [r["verdict"] for r in got]))
    return wrong


def test_declared_contracts(tmp_path: Path) -> None:
    dirs = [tmp_path / "with", tmp_path / "without"]
    for d in dirs:
        shutil.copytree(DATA / "callbacks", d)
    with ThreadPoolExecutor(2) as pool:
        a = pool.submit(_verify, dirs[0], "--contracts", "/w/contracts.toml")
        b = pool.submit(_verify, dirs[1])
    out, plain = a.result(), b.result()
    assert not _wrong(dirs[0], out, held=True)
    assert not _wrong(dirs[1], plain, held=False)
    assert "more if the declared contracts are kept" in out["text"]
    assert out["text"].count("contract DECLARED") == 3
    assert "declared" not in plain["text"]


_GOOD = "void *mine(void *o, unsigned n, unsigned size) { return malloc(n * size); }"
#   what the project's own allocator does -> part of the reason, "" = contract applies
IMPLEMENTATIONS = {
    _GOOD: "",
    "void *mine(void *o, unsigned n, unsigned size) "
    "{ return n > 9 || size > 9 ? 0 : malloc(n * size + 8); }": "",
    # keeps it, but ESBMC clears the block in a loop without a bound
    "void *mine(void *o, unsigned n, unsigned size) { return calloc(n, size); }": "not proven",
    # the sum wraps around: 1 * 0xffffffff + 8 == 7
    "void *mine(void *o, unsigned n, unsigned size) { return malloc(n * size + 8); }": "not proven",
    # smaller than promised
    "void *mine(void *o, unsigned n, unsigned size) { return malloc(n); }": "not proven",
    "void *mine(void *o, unsigned n, unsigned size) { return malloc(n * size - 1); }": "not proven",
    # not a new block
    "void *mine(void *o, unsigned n, unsigned size) { return o; }": "not proven",
    "static char pool[64]; void *mine(void *o, unsigned n, unsigned size) "
    "{ return pool; }": "global",
    # does something else as well
    "int calls; void *mine(void *o, unsigned n, unsigned size) "
    "{ calls++; return malloc(n * size); }": "global",
    "void *mine(void *o, unsigned n, unsigned size) "
    "{ *(int *)o = 9; return malloc(n * size); }": "accesses memory",
    "void *mine(void *o, unsigned n, unsigned size) "
    "{ free(o); return malloc(n * size); }": "it calls free",
    "void other(void *); void *mine(void *o, unsigned n, unsigned size) "
    "{ other(o); return malloc(n * size); }": "it calls other",
}


def test_implementations_in_the_project_are_checked(tmp_path: Path) -> None:
    def one(job: tuple[int, tuple[str, str]]) -> str:
        i, (code, reason) = job
        work = tmp_path / str(i)
        work.mkdir()
        for f in ("lib.h",):
            shutil.copy(DATA / "callbacks" / f, work)
        (work / "impl.c").write_text(
            f'#include <stdlib.h>\n#include "lib.h"\n{code}\n'
            "void set(stream *s) { s->alloc = mine; }\n"
            "int use(stream *s) {\n  if (!s) return 0;\n  char *p = ALLOC(s, 2, 4);\n"
            "  if (!p) return 0;\n  p[7] = 1; /* HELD: out-of-bounds */\n  return 0;\n}\n")
        (work / "c.toml").write_text(
            '[[callback]]\npointer = "stream.alloc"\npromise = "allocates"\n'
            'size = "arg1 * arg2"\n')
        out = _verify(work, "--contracts", "/w/c.toml", "-j", "2")
        line = next(x for x in out["contracts"] if "stream.alloc" in x)
        if _wrong(work, out, held=not reason):
            return f"{code}: {_wrong(work, out, held=not reason)}: {line}"
        ok = line.startswith("contract DECLARED") if not reason else (
            line.startswith("contract REJECTED") and reason in line)
        return "" if ok else f"{code}: {line}"

    with ThreadPoolExecutor(4) as pool:
        wrong = [w for w in pool.map(one, enumerate(IMPLEMENTATIONS.items())) if w]
    assert not wrong, "\n".join(wrong)


_CLOSED = """#include <stdlib.h>
#include "lib.h"
static void *mine(void *o, unsigned n, unsigned size) {{ return malloc(n * size); }}
static int at(stream *s, unsigned i) {{
  char *p = ALLOC(s, 2, 4);
  if (!p) return 0;
  p[i] = 1; /* {tag}: out-of-bounds */
  return 0;
}}
int main(void) {{ stream s = {{0}}; s.alloc = mine; {extra} return at(&s, {i}); }}
"""


@pytest.mark.parametrize(("tag", "i", "extra", "kind"), [
    ("SAFE", 7, "", "checked"), ("BUG", 8, "", "checked"),
    # A function of another type whose address is taken could be cast into the field.
    ("HELD", 7, "static void (*later)(void); later = quit;", "DECLARED")])
def test_closed_program(tmp_path: Path, tag: str, i: int, extra: str, kind: str) -> None:
    shutil.copy(DATA / "callbacks" / "lib.h", tmp_path)
    text = _CLOSED.format(tag=tag, i=i, extra=extra)
    if extra:
        text = text.replace("int main", "static void quit(void) {}\nint main")
    (tmp_path / "prog.c").write_text(text)
    (tmp_path / "c.toml").write_text('[[callback]]\npointer = "stream.alloc"\n'
                                     'promise = "allocates"\nsize = "arg1 * arg2"\n')
    out = _verify(tmp_path, "--contracts", "/w/c.toml", "--closed-program")
    assert out["contracts"][0].startswith(f"contract {kind}")
    assert not _wrong(tmp_path, out, held=True)
