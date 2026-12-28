"""What ESBMC finds at a small bound after a timeout (engines/esbmc.py)."""

from __future__ import annotations

from pathlib import Path

import pytest

from vigilant.engines import esbmc
from vigilant.engines.base import LOAD, ToolRun, hit_by_load
from vigilant.engines.esbmc import NOT_DEEP, SHALLOW, EsbmcEngine
from vigilant.models import ObligationKind as K
from vigilant.models import Verdict as V

from .engine_helpers import cone, function, obligation, task

OUT = """** Results:
a.c, function main
  PASSED       [main.array-bounds-violated.1]  line 3  array bounds violated: array `a' upper bound
  FAILED       [main.array-bounds-violated.2]  line 4  array bounds violated: array `a' upper bound
** 1 of 2 properties failed, 1 passed
VERIFICATION FAILED
"""


def _run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *runs: ToolRun):  # type: ignore[no-untyped-def]
    left, bounds = list(runs), []

    def fake(cmd: list[str], cap_s: float, cwd: Path | None = None) -> ToolRun:
        bounds.append((cmd[cmd.index("--unwind") + 1], "--no-unwinding-assertions" in cmd))
        return left.pop(0)

    monkeypatch.setattr(esbmc, "run_limited", fake)
    monkeypatch.setattr(EsbmcEngine, "version", lambda self: "ESBMC version 8.8.0")
    (tmp_path / "a.c").write_text("int main(void) {\n int a[1];\n a[0];\n a[1];\n}\n")
    main = function("main", is_main=True)
    obls = (obligation("ok", K.OUT_OF_BOUNDS, 3, fn=main, statement=(3, 3)),
            obligation("bad", K.OUT_OF_BOUNDS, 4, fn=main, statement=(4, 4)))
    t = task(main, obls, root=tmp_path, the_cone=cone(main.usr, program_entry=True))
    return {r.obligation_id: r for r in EsbmcEngine().run(t, 60)}, bounds


TIMEOUT = ToolRun(-9, "", "", 30, True)


def _why(r) -> list[str]:  # type: ignore[no-untyped-def]
    return [a.detail for a in r.assumptions if a.kind == "unknown-reason"]


def test_failures_count_and_the_rest_stays_unknown(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    got, bounds = _run(tmp_path, monkeypatch, TIMEOUT, ToolRun(1, OUT, "", 1, False))
    assert bounds == [("8", False), (str(SHALLOW), True)]
    assert got["bad"].verdict is V.CANDIDATE
    assert got["ok"].verdict is V.UNKNOWN and _why(got["ok"]) == [NOT_DEEP]
    assert got["ok"].evidence.bound is None


def test_no_failure_at_all_is_not_safe_either(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    out = OUT.replace("FAILED ", "PASSED ").replace("1 of 2 properties failed, 1", "0 of 2 "
                      "properties failed, 2").replace("VERIFICATION FAILED",
                                                      "VERIFICATION SUCCESSFUL")
    got, _ = _run(tmp_path, monkeypatch, TIMEOUT, ToolRun(0, out, "", 1, False))
    assert {r.verdict for r in got.values()} == {V.UNKNOWN}


def test_two_timeouts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    got, _ = _run(tmp_path, monkeypatch, TIMEOUT, TIMEOUT)
    assert {tuple(_why(r)) for r in got.values()} == {("timeout",)}


def test_load_during_the_first_run_keeps_the_result_out_of_the_cache(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    slow = ToolRun(-9, "", "", 30, True, disturbed=True)
    got, _ = _run(tmp_path, monkeypatch, slow, ToolRun(1, OUT, "", 1, False))
    assert hit_by_load(list(got.values()))
    got, _ = _run(tmp_path, monkeypatch, slow, TIMEOUT)
    assert _why(got["ok"]) == [LOAD]
