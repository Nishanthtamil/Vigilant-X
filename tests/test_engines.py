"""Phase 2 groundwork: the engine protocol's failure handling (engines/base.py)."""

from __future__ import annotations

import sys
from pathlib import Path

from vigilant.engines.base import (
    SINGLE_THREADED,
    FunctionTask,
    config_hash,
    run_tool,
    unknown_for,
)
from vigilant.engines.cone import Cone
from vigilant.frontend.compile_db import CompileUnit
from vigilant.frontend.facts import Function
from vigilant.models import ObligationKind, SourceLocation, Verdict
from vigilant.obligations.model import Obligation


def _task(n: int) -> FunctionTask:
    fn = Function(usr="c:@F@f", name="f", signature="int f(int)", file="a.c", line=1, col=1,
                  end_line=3, ast_hash="a", flags_hash="b", function_hash="h", unit="a.c",
                  externally_visible=True, is_main=False, is_method=False, is_virtual=False,
                  overrides=(), features=(), calls=(), sites=())
    obls = tuple(Obligation(id=f"o{i}", kind=ObligationKind.NULL_DEREF, detail="p",
                            function_usr=fn.usr, function_name=fn.name, function_hash="h",
                            location=SourceLocation(file="a.c", line=2, column=i))
                 for i in range(n))
    unit = CompileUnit(file=Path("/x/a.c"), directory=Path("/x"), arguments=("cc", "a.c"))
    cone = Cone(functions=(fn.usr,), globals=(), external=(), out_of_unit=(),
                unresolved_indirect=0, features=(), program_entry=False)
    return FunctionTask(function=fn, obligations=obls, unit=unit, root=Path("/x"), cone=cone)


def test_unknown_for_covers_every_obligation_in_order() -> None:
    res = unknown_for(_task(3), "esbmc", "8.8", "timeout")
    assert [r.obligation_id for r in res] == ["o0", "o1", "o2"]
    assert all(r.verdict is Verdict.UNKNOWN for r in res)
    assert all(SINGLE_THREADED in r.assumptions for r in res)
    assert all(any(a.kind == "unknown-reason" and a.detail == "timeout"
                   for a in r.assumptions) for r in res)


def test_run_tool_timeout_kills_process_group() -> None:
    # The child spawns a grandchild that would outlive a plain kill().
    code = "import subprocess,time; subprocess.Popen(['sleep','30']); time.sleep(30)"
    run = run_tool([sys.executable, "-c", code], timeout_s=0.5)
    assert run.timed_out
    assert run.seconds < 10


def test_run_tool_captures_output() -> None:
    run = run_tool([sys.executable, "-c", "print('ok')"], timeout_s=10)
    assert not run.timed_out and run.returncode == 0 and run.stdout.strip() == "ok"


class _Eng:
    name = "fake"

    def __init__(self, unwind: int) -> None:
        self.unwind = unwind

    def version(self) -> str:
        return "1"

    def config(self) -> dict[str, object]:
        return {"unwind": self.unwind}

    def run(self, task: FunctionTask, budget_s: float) -> list:  # type: ignore[type-arg]
        return []


def test_config_hash_changes_with_config() -> None:
    assert config_hash(_Eng(4)) == config_hash(_Eng(4))
    assert config_hash(_Eng(4)) != config_hash(_Eng(8))


def test_run_tool_missing_binary_is_a_failed_run_not_an_exception() -> None:
    r = run_tool(["/nonexistent/vx-tool", "--version"], 5)
    assert r.returncode == 127 and not r.timed_out and "vx-tool" in r.stderr
