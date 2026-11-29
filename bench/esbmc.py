"""ESBMC as a baseline verifier (separate process, never linked).

Juliet: each case is built twice into one translation unit (ESBMC's C++
frontend reads a single C++ file): once bad-only (-DOMITGOOD) and once
good-only (-DOMITBAD), both with -DINCLUDEMAIN. A violation in the bad build
is a detection; one in the good build is a false alarm.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DEFAULT_BIN = REPO / ".tools" / "esbmc" / "release" / "bin" / "esbmc"

# Prelude for the Juliet wrapper TU. ESBMC's bundled headers lack these
# declarations; without bodies the calls are havoc'd (recorded in the config).
_PRELUDE = """#include <wchar.h>
extern "C" int wprintf(const wchar_t *, ...);
extern "C" int swscanf(const wchar_t *, const wchar_t *, ...);
#define alloca __builtin_alloca
"""

_VIOLATION = re.compile(
    r"Violated property:\n\s+file (?P<file>\S+) line (?P<line>\d+)"
    r"(?: column \d+)?(?: function (?P<function>\S+))?\n(?P<message>[^\n]*)"
    r"(?:\n\s+CWE: (?P<cwes>[^\n]+))?"
)


def binary() -> Path | None:
    env = os.environ.get("ESBMC")
    if env:
        return Path(env)
    if DEFAULT_BIN.exists():
        return DEFAULT_BIN
    found = shutil.which("esbmc")
    return Path(found) if found else None


def version(bin_: Path) -> str:
    return subprocess.run([str(bin_), "--version"], capture_output=True, text=True).stdout.strip()


@dataclass
class Outcome:
    status: str                    # "failed" | "successful" | "unknown" | "timeout" | "error"
    seconds: float = 0.0
    file: str = ""
    line: int = 0
    function: str = ""
    message: str = ""
    cwes: list[int] = field(default_factory=list)
    detail: str = ""               # first error line, for status == "error"


def run(bin_: Path, args: list[str], cwd: Path, timeout_s: int) -> Outcome:
    start = time.monotonic()
    try:
        proc = subprocess.run(
            [str(bin_), *args, "--timeout", f"{timeout_s}s"],
            cwd=cwd, capture_output=True, text=True, timeout=timeout_s + 30,
        )
    except subprocess.TimeoutExpired:
        return Outcome("timeout", round(time.monotonic() - start, 2))
    secs = round(time.monotonic() - start, 2)
    out = proc.stdout + proc.stderr
    if "VERIFICATION FAILED" in out:
        m = _VIOLATION.search(out)
        if not m:
            return Outcome("failed", secs)
        cwes = [int(c) for c in re.findall(r"CWE-(\d+)", m["cwes"] or "")]
        return Outcome("failed", secs, m["file"], int(m["line"]), m["function"] or "",
                       m["message"].strip(), cwes)
    if "VERIFICATION SUCCESSFUL" in out:
        return Outcome("successful", secs)
    if "VERIFICATION UNKNOWN" in out:
        return Outcome("unknown", secs)
    if re.search(r"[Tt]imed? ?out", out):
        return Outcome("timeout", secs)
    err = next((ln for ln in out.splitlines() if "error" in ln.lower()), out.strip()[-200:])
    return Outcome("error", secs, detail=err[:300])


JULIET_FLAGS = ["--no-div-by-zero-check", "--unwind", "8", "--no-unwinding-assertions",
                "--memlimit", "4g"]
JULIET_CONFIG = ("single-TU wrapper per case (headers given #pragma once), -DINCLUDEMAIN, "
                 "bad-only and good-only builds; " + " ".join(JULIET_FLAGS)
                 + "; wprintf/swscanf havoc'd; alloca -> __builtin_alloca")


def juliet_case(bin_: Path, root: Path, files: tuple[str, ...], omit: str,
                timeout_s: int) -> Outcome:
    """Run one Juliet case with -D<omit> (OMITGOOD = bad build, OMITBAD = good build)."""
    with tempfile.TemporaryDirectory(prefix="vx_esbmc_") as tmp:
        work = Path(tmp)
        case_dir = root / Path(files[0]).parent
        stem = re.sub(r"(?:[a-z]|_bad|_good\w*)?\.cpp$", "", Path(files[0]).name)
        for h in case_dir.glob(f"{stem}*.h"):
            (work / h.name).write_text("#pragma once\n" + h.read_text())
        for f in files:
            shutil.copy(root / f, work / Path(f).name)
        support = (root / "support").resolve()
        wrapper = _PRELUDE + f'#include "{support / "io.c"}"\n' + "".join(
            f'#include "{Path(f).name}"\n' for f in files)
        (work / "wrapper.cpp").write_text(wrapper)
        return run(bin_, ["wrapper.cpp", f"-I{support}", "-DINCLUDEMAIN", f"-D{omit}",
                          *JULIET_FLAGS], work, timeout_s)
