"""Inferred preconditions (contracts/preconditions.py): reported apart, never a verdict."""

from __future__ import annotations

import dataclasses
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from vigilant.contracts.preconditions import Pointer, harness_lines, preconditions
from vigilant.models import Verdict as V
from vigilant.verify import render_summary, run

from .engine_helpers import function
from .test_engine_funnel import OBLS, Scripted, _analysis

REPO = Path(__file__).resolve().parent.parent
LIB = REPO / "tests" / "data" / "preconditions" / "lib.c"
IMAGE = "vigilant-x:dev"


class Asked(Scripted):
    """Says "safe" only when the pointers are assumed valid."""

    def run(self, task, budget_s):  # type: ignore[no-untyped-def]
        self.default = V.PROVEN_SAFE if task.pointers else V.CANDIDATE
        return super().run(task, budget_s)


PUBLIC = dataclasses.replace(function("f"), externally_visible=True,
                             signature="int (struct s *)", params=("struct s *__vx_p0",))


@pytest.mark.parametrize("signature, n, variadic, expected", [
    ("int (struct s *, int, char *)", 3, False, (0, 2)),
    ("void (void (*)(int, char *), void *)", 2, False, (1,)),
    ("int (const char *, ...)", 1, True, (0,)),
    ("void (int (*)[4], char **)", 2, False, (1,)),
    ("void (*(int *))(int)", 1, False, ()),
    ("int (void)", 0, False, ()),
])
def test_pointer_params(signature: str, n: int, variadic: bool, expected: tuple[int, ...]) -> None:
    fn = dataclasses.replace(PUBLIC, signature=signature, is_variadic=variadic,
                             params=tuple(f"T __vx_p{i}" for i in range(n)))
    tried = preconditions(fn)
    assert tuple(p.index for p in tried[0]) == expected if expected else not tried


def test_an_integer_right_after_a_pointer_is_tried_as_its_length() -> None:
    fn = dataclasses.replace(PUBLIC, signature="int (int *, unsigned long, char *, char, void *)",
                             params=tuple(f"T __vx_p{i}" for i in range(5)))
    assert preconditions(fn) == [(Pointer(0), Pointer(2), Pointer(4)),
                                 (Pointer(0, 1), Pointer(2), Pointer(4))]
    assert len(harness_lines(preconditions(fn)[1])) == 4
    # deflatePrime(strm, bits, value): bits is not how many streams there are
    fn = dataclasses.replace(PUBLIC, signature="int (struct s *, int, int)",
                             params=tuple(f"T __vx_p{i}" for i in range(3)))
    assert preconditions(fn) == [(Pointer(0),)]


def test_a_conditional_result_changes_no_verdict_count_or_exit(tmp_path: Path) -> None:
    rep = run(_analysis(tmp_path, [PUBLIC], OBLS), tmp_path, Scripted("ikos", {}),
              Asked("esbmc", {}))
    assert set(rep.if_precondition) == {"o1", "o2"}
    assert rep.counts == {V.CANDIDATE: 2} and not rep.clean and not rep.conditional
    text = render_summary(rep)
    assert "coverage: 0/2 obligations safe" in text and "not counted as safe: 2 checks" in text
    assert rep.to_json()["verdicts"] == []


def test_not_asked_when_callers_are_known_or_it_cannot_help(tmp_path: Path) -> None:
    static = dataclasses.replace(PUBLIC, externally_visible=False)
    plain = dataclasses.replace(PUBLIC, signature="int (int)", params=("int __vx_p0",))
    main = dataclasses.replace(PUBLIC, is_main=True)
    for fn, kw in ((static, {}), (plain, {}), (main, {}), (PUBLIC, {"closed": True}),
                   (PUBLIC, {"preconditions": False})):
        t1 = Asked("esbmc", {})
        rep = run(_analysis(tmp_path, [fn], OBLS), tmp_path, Scripted("ikos", {}), t1,
                  **kw)  # type: ignore[arg-type]
        assert not rep.if_precondition and not any(t.pointers for t in t1.tasks)
    t1 = Scripted("esbmc", {})      # UNKNOWN, such as after a timeout
    run(_analysis(tmp_path, [PUBLIC], OBLS), tmp_path, Scripted("ikos", {}), t1)
    assert not any(t.pointers for t in t1.tasks)
    # IKOS reports a violation: no second opinion.
    rep = run(_analysis(tmp_path, [PUBLIC], OBLS), tmp_path, Scripted("ikos", {}, V.CANDIDATE),
              Asked("esbmc", {}))
    assert not rep.if_precondition


@pytest.mark.integration
def test_real_engine_on_right_and_wrong_preconditions(tmp_path: Path) -> None:
    if not shutil.which("docker") or subprocess.run(
            ["docker", "image", "inspect", IMAGE], capture_output=True).returncode:
        pytest.skip(f"needs the {IMAGE} Docker image")
    shutil.copy(LIB, tmp_path)
    (tmp_path / "compile_commands.json").write_text(json.dumps([
        {"directory": "/w", "file": "lib.c", "arguments": ["cc", "-w", "-c", "lib.c"]}]))
    p = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}",
         "-e", "HOME=/tmp", "-e", "PYTHONPATH=/src", "-e", "PYTHONDONTWRITEBYTECODE=1",
         "-v", f"{REPO}:/src:ro", "-v", f"{tmp_path}:/w", "-w", "/src", "--entrypoint",
         "/opt/vigilant/venv/bin/python", IMAGE, "-m", "vigilant.cli", "verify", "-p", "/w",
         "-r", "/w", "-j", "4", "--no-replay", "--show-candidates", "--out", "/w/o.json"],
        capture_output=True, text=True, timeout=300)
    assert p.returncode == 3, p.stderr[-2000:]
    data = json.loads((tmp_path / "o.json").read_text())
    kinds = {"out-of-bounds", "null-deref", "use-after-free"}
    safe = {V.PROVEN_SAFE.value, V.BOUNDED_SAFE.value}
    verdicts: dict[int, list[tuple[str, bool]]] = {}
    held = {r["id"] for r in data["safe_if_inferred_precondition"]}
    for r in data["verdicts"]:
        if r["kind"] in kinds:
            verdicts.setdefault(r["line"], []).append((r["verdict"], r["id"] in held))
    wrong = []
    for n, line in enumerate(LIB.read_text().splitlines(), 1):
        m = re.search(r"/\* (IF|BUG|SAFE) \*/$", line)
        if not m:
            continue
        got = verdicts.get(n, [])
        settled = [v in safe or h for v, h in got]
        ok = bool(got) and {
            "SAFE": all(v in safe for v, _ in got),
            "IF": all(settled) and not all(v in safe for v, _ in got),
            "BUG": not all(settled)}[m[1]]
        if not ok:
            wrong.append((line.strip(), got))
    assert not wrong, "\n".join(map(str, wrong))
