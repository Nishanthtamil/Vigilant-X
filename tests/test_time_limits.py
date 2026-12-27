"""Whether a run times out must not depend on what else is running (engines/base.py)."""

from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest

from vigilant.engines import base
from vigilant.engines.base import SLOWDOWN, ToolRun, run_limited, run_tool


@pytest.mark.parametrize("loaded, alone, expected, runs", [
    (4.9, None, "done", 1),         # within the limit although others ran
    (None, None, "timeout", 1),     # not even done after the cap
    (7.0, 4.0, "done", 2),          # slow only because of the others
    (7.0, None, "timeout", 2),      # too slow on its own
])
def test_the_time_a_run_needs_alone_decides(
        monkeypatch: pytest.MonkeyPatch, loaded: float | None, alone: float | None,
        expected: str, runs: int) -> None:
    calls: list[tuple[float, bool]] = []

    def fake(cmd: list[str], timeout_s: float, cwd: Path | None = None, stdin: str = "", *,
             alone: bool = False, times: tuple[float | None, ...] = (loaded, alone)) -> ToolRun:
        calls.append((timeout_s, alone))
        t = times[len(calls) - 1]
        return ToolRun(0, "", "", timeout_s if t is None else t, t is None)

    monkeypatch.setattr(base, "run_tool", fake)
    r = run_limited(["x"], 10)
    assert ("timeout" if r.timed_out else "done") == expected
    assert calls == [(10, False), (10 / SLOWDOWN, True)][:runs]


def test_nothing_runs_beside_a_run_that_is_alone() -> None:
    spans: list[tuple[bool, float, float]] = []

    def go(alone: bool) -> None:
        r = run_tool(["sh", "-c", "date +%s.%N; sleep 0.1; date +%s.%N"], 10, alone=alone)
        a, b = map(float, r.stdout.split())
        spans.append((alone, a, b))

    threads = [threading.Thread(target=go, args=(i in (2, 5),)) for i in range(9)]
    for t in threads:
        t.start()
        time.sleep(0.02)
    for t in threads:
        t.join(20)
    assert len(spans) == 9
    for i, (alone, a, b) in enumerate(spans):
        if alone:
            assert all(d <= a or c >= b for j, (_, c, d) in enumerate(spans) if j != i)
