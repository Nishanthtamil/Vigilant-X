"""
vigilant/replay/crash.py
────────────────────────
Read a sanitizer report and match it to obligations. Pure functions.

A crash verifies an obligation only if its kind, function, file and line all
agree (CLAUDE.md rule 1). A report whose kind is not in the table below (a wild
SEGV, a stack overflow, overlapping memcpy) verifies nothing.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

from vigilant.models import ObligationKind as K
from vigilant.obligations.model import Obligation

# First match wins, so the order matters within a sanitizer.
_UBSAN: tuple[tuple[str, K], ...] = (
    (r"shift exponent|left shift of", K.INVALID_SHIFT),
    (r"division by zero", K.DIV_BY_ZERO),
    (r"signed integer overflow|cannot be represented in type", K.SIGNED_OVERFLOW),
    (r"index -?\d+ out of bounds", K.OUT_OF_BOUNDS),
    (r"null pointer", K.NULL_DEREF),
)
_ASAN: tuple[tuple[str, K], ...] = (
    (r"heap-use-after-free|stack-use-after-(?:scope|return)", K.USE_AFTER_FREE),
    (r"attempting double-free", K.DOUBLE_FREE),
    (r"alloc-dealloc-mismatch|attempting free on address which was not malloc",
     K.MISMATCHED_DEALLOC),
    (r"(?:heap|stack|global|dynamic-stack)-buffer-(?:overflow|underflow)", K.OUT_OF_BOUNDS),
    (r"FPE on unknown address", K.DIV_BY_ZERO),
)
_UBSAN_LINE = re.compile(r"^(?P<file>[^\n:]+):(?P<line>\d+):(?P<col>\d+): runtime error: "
                         r"(?P<msg>[^\n]*)$", re.M)
_ASAN_LINE = re.compile(r"ERROR: AddressSanitizer: (?P<msg>[^\n]*)")
_FRAME = re.compile(r"^\s+#(?P<n>\d+) 0x[0-9a-f]+ in (?P<fn>\S+)(?: (?P<file>/[^\n]*?)"
                    r":(?P<line>\d+)(?::(?P<col>\d+))?)?(?: |$)", re.M)


@dataclass(frozen=True)
class Crash:
    kind: K
    function: str
    file: str       # absolute, real path
    line: int
    message: str


def _first_stack(text: str) -> list[re.Match[str]]:
    """Frames of the first stack in the text: the faulting access."""
    frames: list[re.Match[str]] = []
    for m in _FRAME.finditer(text):
        if int(m["n"]) != len(frames):
            break
        frames.append(m)
    return frames


def stack_functions(output: str) -> list[str]:
    """The functions of the first stack in a report, innermost first."""
    return [m["fn"] for m in _first_stack(output)]


def _project_frame(text: str, root: Path) -> tuple[str, str, int] | None:
    """The innermost frame in the project's sources. Frames above it are libc
    or sanitizer interceptors (`memcpy`, `free`) called from that line."""
    for m in _first_stack(text):
        if m["file"]:
            real = os.path.realpath(m["file"])
            if real.startswith(str(root) + os.sep):
                return m["fn"], real, int(m["line"])
    return None


def parse_crash(output: str, root: Path) -> Crash | None:
    """The first sanitizer report, or None if there is none we can place."""
    ub, asan = _UBSAN_LINE.search(output), _ASAN_LINE.search(output)
    if ub and (not asan or ub.start() < asan.start()):
        kind = next((k for p, k in _UBSAN if re.search(p, ub["msg"])), None)
        frame = _project_frame(output[ub.end():], root)
        real = os.path.realpath(ub["file"])
        if kind is None or frame is None or frame[1] != real:
            return None
        return Crash(kind, frame[0], real, int(ub["line"]), ub["msg"])
    if asan is None:
        return None
    msg = asan["msg"]
    kind = next((k for p, k in _ASAN if re.search(p, msg)), None)
    if kind is None and "SEGV" in msg and "address points to the zero page" in output:
        kind = K.NULL_DEREF
    frame = _project_frame(output[asan.end():], root)
    if kind is None or frame is None:
        return None
    return Crash(kind, *frame, message=re.split(r" (?:on (?:unknown )?address|at pc) ", msg)[0])


def unplaced(output: str) -> str:
    """What a report says that parse_crash() could not use, or "" if there is
    none: a wild SEGV is a real crash, but does not say which check it broke."""
    m = _ASAN_LINE.search(output) or _UBSAN_LINE.search(output)
    if m is None:
        return ""
    where = next((f"{f['fn']} {os.path.basename(f['file'])}:{f['line']}"
                  for f in _first_stack(output[m.end():]) if f["file"]), "unknown place")
    what = re.split(r" (?:on (?:unknown )?address|at pc) ", m["msg"])[0]
    return f"{what} in {where}"


def match(crash: Crash, obligations: list[Obligation], root: Path) -> Obligation | None:
    """The obligation this crash violates. Sanitizer and frontend columns name
    different tokens of an access, so when a line has several obligations of
    the kind, one crash still verifies only one: the first."""
    here = [o for o in obligations
            if o.kind is crash.kind and o.function_name == crash.function
            and o.location.line == crash.line
            and os.path.realpath(root / o.location.file) == crash.file]
    return min(here, key=lambda o: (o.location.column, o.id)) if here else None
