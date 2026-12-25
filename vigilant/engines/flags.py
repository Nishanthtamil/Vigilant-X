"""
vigilant/engines/flags.py
─────────────────────────
Turn a compile-database entry into arguments for an engine's front end.

Engines must see the program the compiler sees (CLAUDE.md rule 3), so every
argument is either passed on, dropped because it cannot change semantics
(warnings, optimisation, debug info, outputs, dependency files), or rejected.
A rejected argument makes the engine return UNKNOWN for the unit instead of
analysing a different program.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from vigilant.frontend.compile_db import CompileUnit

_PREPROCESSOR_WITH_VALUE = {"-D", "-U", "-I", "-isystem", "-iquote", "-idirafter", "-include"}
_DROP_WITH_VALUE = {"-o", "-MF", "-MT", "-MQ", "-Xclang-dependency-file"}
_DROP_EXACT = {"-c", "-w", "-MD", "-MMD", "-MP", "-M", "-MM", "-pipe", "-v", "-fPIC", "-fpic",
               "-fPIE", "-fpie", "-fno-PIC", "-fno-pic", "-fno-PIE", "-fno-pie", "-pthread",
               "-ffunction-sections", "-fdata-sections", "-fno-common", "-fcommon",
               "-fexceptions", "-fno-exceptions", "-fasynchronous-unwind-tables",
               "-fno-omit-frame-pointer", "-fomit-frame-pointer", "-fno-builtin",
               "-fstack-protector", "-fstack-protector-strong", "-fstack-protector-all",
               "-fno-stack-protector", "-pedantic", "-ansi"}
_DROP_PREFIX = ("-W", "-g", "-O", "-fdiagnostics", "-fcolor-diagnostics",
                "-fno-color-diagnostics", "-fmessage-length", "-fdebug-prefix-map",
                "-ffile-prefix-map", "-fmacro-prefix-map", "-fvisibility", "-flto",
                "-march=", "-mtune=", "-fprofile", "-fcoverage", "-fsanitize", "-fno-sanitize",
                "-pedantic")


@dataclass
class ToolArgs:
    preprocessor: list[str] = field(default_factory=list)   # -D/-U/-I/... as given
    std: str = ""                                            # e.g. "gnu99"
    word_size: int = 64
    language: str = "c"                                      # "c" | "c++"
    rejected: list[str] = field(default_factory=list)        # semantic flags we cannot pass on

    @property
    def ok(self) -> bool:
        return not self.rejected


def tool_args(unit: CompileUnit) -> ToolArgs:
    """Arguments of `unit` an engine needs, relative to unit.directory."""
    out = ToolArgs()
    if unit.file.suffix in (".cc", ".cpp", ".cxx", ".c++", ".C", ".ii"):
        out.language = "c++"
    args = list(unit.arguments[1:])
    i = 0
    while i < len(args):
        a = args[i]
        nxt = args[i + 1] if i + 1 < len(args) else ""
        if a in _PREPROCESSOR_WITH_VALUE:
            out.preprocessor += [a, nxt]
            i += 2
            continue
        if any(a.startswith(p) and len(a) > len(p) for p in ("-D", "-U", "-I")):
            out.preprocessor.append(a)
            i += 1
            continue
        if a in _DROP_WITH_VALUE:
            i += 2
            continue
        if any(a.startswith(p) and len(a) > len(p) for p in ("-o", "-MF", "-MT", "-MQ")):
            i += 1
            continue
        if a in _DROP_EXACT or a.startswith(_DROP_PREFIX):
            i += 1
            continue
        if a.startswith("-std="):
            out.std = a[len("-std="):]
            i += 1
            continue
        if a in ("-m32", "-m64"):
            out.word_size = int(a[2:])
            i += 1
            continue
        if a == "-x" and nxt in ("c", "c++"):
            out.language = nxt
            i += 2
            continue
        p = a if os.path.isabs(a) else os.path.join(unit.directory, a)
        if not a.startswith("-") and os.path.realpath(p) == str(unit.file):
            i += 1
            continue
        out.rejected.append(a)
        i += 1
    return out


def absolute_preprocessor(unit: CompileUnit, args: list[str]) -> list[str]:
    """-I and friends of a unit, usable from any directory."""
    def absolute(p: str) -> str:
        return os.path.normpath(os.path.join(unit.directory, p))

    out: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-I", "-isystem", "-iquote", "-idirafter"):
            out += [a, absolute(args[i + 1])]
            i += 2
        elif a == "-include" and os.path.exists(absolute(args[i + 1])):
            out += [a, absolute(args[i + 1])]
            i += 2
        elif a.startswith("-I"):
            out.append("-I" + absolute(a[2:]))
            i += 1
        else:
            out.append(a)
            i += 1
    return out


_LINE_DIRECTIVE = re.compile(rb"^[ \t]*#[ \t]*(?:line[ \t]+)?[0-9]", re.M)


def has_line_directives(files: set[str]) -> bool:
    """Engines report lines as renumbered by `#line`, the frontend physical ones.
    With directives a check could be matched to the wrong obligation."""
    return any(_LINE_DIRECTIVE.search(Path(f).read_bytes()) for f in sorted(files))
