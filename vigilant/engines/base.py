"""
vigilant/engines/base.py
────────────────────────
The one protocol every engine implements (CLAUDE.md, engineering conventions):
obligations of one function in → verdict + evidence + assumptions out, with a
hard time budget. Engines are external processes; a timeout or a crash of the
tool yields UNKNOWN, never an exception that fails the run.
"""

from __future__ import annotations

import hashlib
import json
import os
import select
import signal
import subprocess
import tempfile
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, TYPE_CHECKING, Protocol

from vigilant.engines.cone import Cone
from vigilant.frontend.compile_db import CompileUnit
from vigilant.frontend.facts import Function
from vigilant.models import Assumption, Evidence, Verdict
from vigilant.obligations.model import Obligation

if TYPE_CHECKING:
    from vigilant.contracts.callbacks import Callbacks
    from vigilant.contracts.preconditions import Pointer

# Every verdict carries this until concurrency is in scope (ARCHITECTURE §5.6).
SINGLE_THREADED = Assumption(kind="single-threaded",
                             detail="verified under single-threaded semantics")

# Engines stop following an execution at its first undefined behaviour, so a
# safe verdict says nothing about what happens after an earlier violation.
NO_EARLIER_UB = Assumption(kind="no-earlier-ub",
                           detail="no undefined behaviour earlier in the same execution")

# On a CANDIDATE: the failure disappears when paths are cut at the unwinding
# bound, so its trace may leave a loop whose condition still holds.
PAST_BOUND = Assumption(kind="trace-past-bound",
                        detail="the trace runs past a loop cut at the unwinding bound and may "
                               "be infeasible")


# Reason for UNKNOWN: the engine finished, and a violation it found may be this one.
POSSIBLE_VIOLATION = "ESBMC found a possible violation of this kind in the function"


@dataclass(frozen=True)
class FunctionTask:
    """What an engine gets: one function, its obligations, and the exact
    compile command of the translation unit it was analysed in."""

    function: Function
    obligations: tuple[Obligation, ...]
    unit: CompileUnit
    root: Path
    cone: Cone          # of the function the harness calls
    # The function the harness calls, if not `function` itself: a caller, whose
    # run is then used to judge `function` as called from it (escalate.py).
    caller: Function | None = None
    # The other units of the cone. Empty although cone.out_of_unit is not: one
    # of them has no compile command.
    linked: tuple[CompileUnit, ...] = ()
    callbacks: Callbacks | None = None      # needed if cone.contracts is not empty
    # What the pointer parameters are assumed to point to (contracts/preconditions.py).
    pointers: tuple[Pointer, ...] = ()

    @property
    def harnessed(self) -> Function:
        return self.caller or self.function


@dataclass
class ObligationResult:
    obligation_id: str
    verdict: Verdict
    evidence: Evidence
    assumptions: list[Assumption] = field(default_factory=list)


class Engine(Protocol):
    name: str

    def version(self) -> str:
        """Exact tool version, recorded with every verdict."""
        ...

    def config(self) -> dict[str, object]:
        """Every option that can change a verdict. Hashed into the cache key."""
        ...

    def run(self, task: FunctionTask, budget_s: float) -> list[ObligationResult]:
        """One result per obligation in the task, in the same order.
        Must not raise for tool failures or timeouts: return UNKNOWN."""
        ...


# Revision of the code that turns engine output into verdicts (this package).
# Bump it when a change there can change a verdict: cached verdicts of an older
# revision are then not reused. 2: libc-model failures, partial IKOS checks.
# 3: expired stack pointers, failures past the unwinding bound.
# 4: string arguments of print calls are never proven.
# 5: globals reached only through another global's initialiser are arbitrary.
# 6: callees in other units are linked in.
# 7: library models; no proofs past a call through an arbitrary pointer.
# 8: an ESBMC failure voids the statements it can belong to, not the function.
# 9: abs() can overflow, and no engine proves that it does not.
# 10: no proofs past a call through a comma expression.
# 11: realloc to size 0 frees the old block.
# 12: calls through const tables; callback contracts.
# 13: a library model that gives up voids every kind; no proofs from variable
#     arguments that no analysed call passes.
# 14: library models read strings of up to 80 characters.
# 15: time limits that do not depend on what else is running.
# 16: engines see the macros that -O, -std, -march and other flags define.
# 17: more library models; constant tables of other units.
# 18: limits of CPU time.
# 19: IKOS does not prove the bounds of arrays inside larger objects.
# 20: violations at a small bound where the bound proper times out.
# 21: IKOS relates variables to each other.
ADAPTER_REVISION = 21


def config_hash(engine: Engine) -> str:
    blob = json.dumps({"engine": engine.name, "adapter": ADAPTER_REVISION,
                       "config": engine.config()}, sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()[:16]


def unknown_for(task: FunctionTask, engine: str, version: str,
                reason: str) -> list[ObligationResult]:
    """UNKNOWN for every obligation, with the reason in the evidence."""
    return [ObligationResult(
        obligation_id=o.id, verdict=Verdict.UNKNOWN,
        evidence=Evidence(engine=engine, engine_version=version),
        assumptions=[SINGLE_THREADED, Assumption(kind="unknown-reason", detail=reason)],
    ) for o in task.obligations]


@dataclass(frozen=True)
class ToolRun:
    returncode: int
    stdout: str
    stderr: str
    seconds: float
    timed_out: bool
    cpu_seconds: float = 0.0    # of the tool and the children it waited for
    disturbed: bool = False     # timed out while programs of others kept the machine busy


class _Machine:
    """Lets tools run side by side, or one on its own."""

    def __init__(self) -> None:
        self._cond = threading.Condition()
        self._running = 0
        self._alone = 0         # running alone, or waiting to

    @contextmanager
    def use(self, alone: bool) -> Iterator[None]:
        with self._cond:
            if alone:
                self._alone += 1        # from here on nothing else starts
                self._cond.wait_for(lambda: self._running == 0)
            else:
                self._cond.wait_for(lambda: self._alone == 0)
            self._running += 1
        try:
            yield
        finally:
            with self._cond:
                self._running -= 1
                self._alone -= alone
                self._cond.notify_all()


_MACHINE = _Machine()

# How much more CPU time a run may take because others run too: two hardware
# threads share a core, and the clock slows down. Measured 2026-12-27 on 8 cores
# with 16 hardware threads, ESBMC: 1.4 with 5 runs in parallel, 1.7 with 8, 3.2
# with 16. Hence at most one worker per core (default_jobs).
SLOWDOWN = 2.0
# The same run, alone, took 9.5 to 18.2 s of CPU time (measured 2026-12-28). The
# fastest of several is closest to what it needs.
TRIES = 3
# Elapsed time only ends a run that hangs or hardly gets a CPU.
WALL = 4.0
# This many CPUs busy with programs of others can slow a run down.
BUSY_CPUS = 1.0
LOAD = "timeout while other programs used the machine"


def timeout_reason(r: ToolRun) -> str:
    return LOAD if r.disturbed else "timeout"


def hit_by_load(results: list[ObligationResult]) -> bool:
    """Whether these results may be better on a quiet machine: not for the cache."""
    return any(a.detail == LOAD for r in results for a in r.assumptions)


def default_jobs() -> int:
    """One worker per core, taking two hardware threads for a core."""
    return max(1, (os.cpu_count() or 1) // 2)


def run_limited(cmd: list[str], cap_s: float, cwd: Path | None = None) -> ToolRun:
    """Run a tool so that whether it times out depends little on what else runs.

    What counts is the CPU time it needs alone: at most cap_s / SLOWDOWN. Other
    work only adds to it, so a run within that limit is fine, and one that takes
    cap_s would not have made it alone. In between it is run again, alone, up to
    TRIES times. No engine can be limited by work done instead of time, and
    counting instructions needs privileges a container does not have, so a run
    that needs just about the limit can still go either way. `disturbed` tells
    when programs that are not ours may be the reason for a timeout."""
    limit = cap_s / SLOWDOWN
    r = run_tool(cmd, WALL * cap_s, cwd, cpu_s=cap_s)
    if not r.timed_out and r.cpu_seconds <= limit:
        return r
    if r.timed_out and r.cpu_seconds >= cap_s:
        return r
    for _ in range(TRIES):
        r = run_tool(cmd, WALL * limit, cwd, alone=True, cpu_s=limit)
        if not r.timed_out:
            break
    return r


def run_tool(cmd: list[str], timeout_s: float, cwd: Path | None = None,
             stdin: str = "", *, alone: bool = False, cpu_s: float | None = None) -> ToolRun:
    """Run an external tool with a hard budget of elapsed time, and of CPU time
    if `cpu_s` is given. The tool runs in its own process group so a timeout
    kills its children too. `alone`: with no other tool of this process running."""
    with _MACHINE.use(alone):
        return _run_tool(cmd, timeout_s, cwd, stdin, cpu_s)


def _busy_cpu_s() -> float:
    """CPU seconds the whole machine has worked, also outside a container."""
    try:
        v = [int(x) for x in Path("/proc/stat").read_text().split("\n", 1)[0].split()[1:9]]
    except (OSError, ValueError):
        return 0.0
    return (sum(v) - v[3] - v[4]) / os.sysconf("SC_CLK_TCK")     # all but idle and iowait


_LIVE: set[int] = set()     # process groups of the tools running now


def _own_cpu_s() -> float:
    t = os.times()      # its children count once they have ended
    return t.user + t.system + t.children_user + t.children_system + _cpu_of_groups({*_LIVE})


def _cpu_of_groups(pgids: set[int]) -> float:
    """CPU seconds of process groups so far, with the children they waited for."""
    ticks = 0
    for d in os.scandir("/proc"):
        if d.name.isdigit():
            try:
                f = Path(d.path, "stat").read_text().rpartition(")")[2].split()
            except OSError:         # gone
                continue
            if int(f[2]) in pgids:
                ticks += sum(map(int, f[11:15]))
    return ticks / os.sysconf("SC_CLK_TCK")


def _run_tool(cmd: list[str], timeout_s: float, cwd: Path | None, stdin: str,
              cpu_s: float | None) -> ToolRun:
    start, busy, own = time.monotonic(), _busy_cpu_s(), _own_cpu_s()
    with tempfile.TemporaryFile() as fin, tempfile.TemporaryFile() as fout, \
            tempfile.TemporaryFile() as ferr:
        fin.write(stdin.encode())
        fin.seek(0)
        try:
            proc = subprocess.Popen(cmd, cwd=cwd, stdin=fin, stdout=fout, stderr=ferr,
                                    start_new_session=True)
        except OSError as exc:   # not installed, not executable: a tool failure, not a crash
            return ToolRun(127, "", f"{cmd[0]}: {exc.strerror or exc}", 0.0, False)
        _LIVE.add(proc.pid)
        fd = os.pidfd_open(proc.pid)
        try:
            timed_out, cpu = _wait(fd, proc.pid, start + timeout_s, cpu_s)
            # Not waited for yet, so the group still exists and is this one.
            if timed_out:
                os.killpg(proc.pid, signal.SIGKILL)
            _, status, used = os.wait4(proc.pid, 0)
        finally:
            _LIVE.discard(proc.pid)
            os.close(fd)
        proc.returncode = os.waitstatus_to_exitcode(status)
        seconds = time.monotonic() - start
        # What killed children used is only in the first of the two.
        cpu = max(cpu, used.ru_utime + used.ru_stime)
        out, err = (_text(f) for f in (fout, ferr))
    if cpu_s is not None and cpu >= cpu_s:
        timed_out = True
    others = _busy_cpu_s() - busy - (_own_cpu_s() - own)
    return ToolRun(-9 if timed_out else proc.returncode, out, err, seconds, timed_out,
                   cpu, timed_out and others > BUSY_CPUS * seconds)


def _wait(fd: int, pid: int, deadline: float, cpu_s: float | None) -> tuple[bool, float]:
    """Until the process ends or has used up its elapsed or CPU time (True).
    Also the CPU time of its group when last looked at."""
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    left_cpu, cpu = cpu_s, 0.0
    while (left := deadline - time.monotonic()) > 0:
        # One thread cannot use CPU time faster than time passes; children can.
        step = left if left_cpu is None else min(left, max(0.05, left_cpu / 4))
        if poll.poll(step * 1000):
            return False, cpu
        if cpu_s is not None:
            cpu = _cpu_of_groups({pid})
            left_cpu = cpu_s - cpu
            if left_cpu <= 0:
                return True, cpu
    return True, cpu


def _text(f: IO[bytes]) -> str:
    f.seek(0)
    return f.read().decode(errors="replace").replace("\r\n", "\n")
