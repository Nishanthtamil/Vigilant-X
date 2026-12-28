"""Whether a run times out must depend little on what else is running (engines/base.py)."""

from __future__ import annotations

import sys
import threading
import time
from pathlib import Path

import pytest

from vigilant.engines import base
from vigilant.engines.base import LOAD, SLOWDOWN, ToolRun, run_limited, run_tool, timeout_reason

SPIN = "import time\nwhile time.process_time() < {}: pass\nprint('done')"


@pytest.mark.parametrize("needs, expected, runs", [
    ([4.9], "done", 1),                     # within the limit although others ran
    ([None], "timeout", 1),                 # not even done after the cap
    ([7.0, 4.0], "done", 2),                # slow only because of the others
    ([7.0, None, 4.8], "done", 3),          # alone, one try in three is enough
    ([7.0, None, None, None], "timeout", 4),    # too slow on its own
])
def test_the_cpu_time_a_run_needs_alone_decides(
        monkeypatch: pytest.MonkeyPatch, needs: list[float | None], expected: str,
        runs: int) -> None:
    calls: list[tuple[float | None, bool]] = []

    def fake(cmd: list[str], timeout_s: float, cwd: Path | None = None, stdin: str = "", *,
             alone: bool = False, cpu_s: float | None = None) -> ToolRun:
        assert cpu_s is not None and timeout_s > cpu_s
        calls.append((cpu_s, alone))
        t = needs[len(calls) - 1]
        return ToolRun(0, "", "", 0.0, t is None, cpu_s if t is None else t)

    monkeypatch.setattr(base, "run_tool", fake)
    r = run_limited(["x"], 10)
    assert ("timeout" if r.timed_out else "done") == expected
    assert calls == [(10, False), *[(10 / SLOWDOWN, True)] * 3][:runs]


def test_a_run_without_a_cpu_is_tried_again_alone(monkeypatch: pytest.MonkeyPatch) -> None:
    runs = [ToolRun(-9, "", "", 40, True, 3.0), ToolRun(0, "", "", 5, False, 4.0)]
    monkeypatch.setattr(base, "run_tool", lambda *a, **k: runs.pop(0))
    assert not run_limited(["x"], 10).timed_out


def test_waiting_is_not_cpu_time() -> None:
    r = run_tool([sys.executable, "-c", "import time; time.sleep(0.6); print('done')"], 20,
                 cpu_s=0.5)
    assert not r.timed_out and r.stdout == "done\n" and r.cpu_seconds < 0.5 < r.seconds


@pytest.mark.parametrize("child", [False, True])
def test_cpu_time_ends_a_run_also_when_a_child_uses_it(child: bool) -> None:
    code = SPIN.format(30)
    if child:
        code = f"import subprocess, sys; subprocess.run([sys.executable, '-c', {code!r}])"
    r = run_tool([sys.executable, "-c", code], 25, cpu_s=0.4)
    assert r.timed_out and r.returncode == -9 and 0.4 <= r.cpu_seconds < 5


def test_programs_of_others_are_noticed_and_our_own_are_not(
        monkeypatch: pytest.MonkeyPatch) -> None:
    ours = [threading.Thread(target=run_tool, args=([sys.executable, "-c", SPIN.format(1.0)], 20))
            for _ in range(3)]
    for t in ours:
        t.start()
    time.sleep(0.1)
    before = base._busy_cpu_s(), base._own_cpu_s()
    time.sleep(0.4)
    assert base._own_cpu_s() - before[1] > 0.5      # they have not ended yet
    for t in ours:
        t.join()

    monkeypatch.setattr(base, "_own_cpu_s", lambda: 0.0)    # now all are others
    monkeypatch.setattr(base, "BUSY_CPUS", 0.1)
    r = run_tool([sys.executable, "-c", SPIN.format(30)], 20, cpu_s=0.4)
    assert r.disturbed and timeout_reason(r) == LOAD
    monkeypatch.setattr(base, "BUSY_CPUS", 10_000.0)
    r = run_tool([sys.executable, "-c", SPIN.format(30)], 20, cpu_s=0.4)
    assert not r.disturbed and timeout_reason(r) == "timeout"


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
