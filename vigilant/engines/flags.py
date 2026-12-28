"""
vigilant/engines/flags.py
─────────────────────────
Turn a compile-database entry into arguments for an engine's front end.

Engines must see the program the compiler sees (CLAUDE.md rule 3), so every
argument is either passed on, dropped because it cannot change semantics
(warnings, optimisation, debug info, outputs, dependency files), or rejected.
A rejected argument makes the engine return UNKNOWN for the unit instead of
analysing a different program.

Flags also define macros, so one that is dropped can still choose another
`#if` branch: -O2 defines __OPTIMIZE__, -std=c89 undefines __STDC_VERSION__,
-march=haswell defines __AVX2__. Measured 2026-12-28: ESBMC called safe what was
a violation under `#ifdef __OPTIMIZE__` in a unit built with -O3. So nothing is
assumed about any flag: `compiled_args` asks the frontend's compiler for the
macros of the whole command and passes on every one that differs. (Without
flags, all integer macros of Clang 18 have the same value in ESBMC 8.8.0.)

Two kinds of flags are left out for the frontend too (native/facts.cpp), so
that all stages still see one program: `_FORTIFY_SOURCE` and `-fsanitize`. Both
only add checks that end a run which is already undefined. A verdict that
depends on it says so (`Assumption` build-variant).
"""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass, field, replace
from functools import lru_cache
from pathlib import Path

from vigilant.frontend.compile_db import CompileUnit
from vigilant.models import Assumption

# The compiler the frontend is built on: its macros are the program's.
CC = "clang-18"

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
    left_out: tuple[str, ...] = ()      # checks of the build that no stage sees

    @property
    def ok(self) -> bool:
        return not self.rejected


def tool_args(unit: CompileUnit) -> ToolArgs:
    """The command of `unit` sorted into what is passed on, dropped and rejected.
    Use `compiled_args`: this does not know which macros the dropped flags define."""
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
        if a.startswith("-fsanitize-coverage"):     # __has_feature(coverage_sanitizer)
            out.rejected.append(a)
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


_MACRO = re.compile(r"#define (?P<name>\w+)(?P<params>\([^)]*\))? ?(?P<body>.*)")
Macros = dict[str, tuple[str, str]]     # name -> (parameters with parentheses or "", body)


def _macros(args: tuple[str, ...], directory: Path) -> Macros | None:
    """What is defined before the first line of a file compiled with `args`."""
    try:
        r = subprocess.run([CC, *args, "-w", "-dM", "-E", os.devnull], cwd=directory,
                           stdin=subprocess.DEVNULL, capture_output=True, text=True,
                           errors="replace", timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    found = [_MACRO.fullmatch(line) for line in r.stdout.splitlines()]
    if r.returncode != 0 or not found or not all(found):
        return None
    return {m["name"]: (m["params"] or "", m["body"]) for m in found if m}


def _defining(unit: CompileUnit) -> list[str]:
    """The arguments of `unit` without inputs, outputs and included files."""
    out: list[str] = []
    args = list(unit.arguments[1:])
    i = 0
    while i < len(args):
        a = args[i]
        if a in _DROP_WITH_VALUE or a == "-include":
            i += 2
            continue
        if a in _PREPROCESSOR_WITH_VALUE or a == "-x":
            out += args[i:i + 2]
            i += 2
            continue
        i += 1
        if a.startswith("-Wp,"):    # may define macros, or write dependency files
            out += [f"-Wp,{p}" for p in a.split(",")[1:] if p.startswith(("-D", "-U"))]
        elif a.startswith("-") and a not in ("-c", "-S", "-E") and not a.startswith(("-M", "-o")):
            out.append(a)
    return out


@lru_cache(maxsize=4096)
def _compiled_args(unit: CompileUnit) -> ToolArgs:
    args = tool_args(unit)
    if not args.ok:
        return args
    language = ("-x", args.language)
    want = _macros((*_defining(unit), "-fno-sanitize=all", *language), unit.directory)
    have = _macros((f"-m{args.word_size}", *language), unit.directory)
    if want is None or have is None:
        return replace(args, rejected=[f"({CC} does not say which macros they define)"])
    left_out = ["-fsanitize"] if any(a.startswith("-fsanitize=") for a in unit.arguments) else []
    if want.pop("_FORTIFY_SOURCE", ("", "0"))[1] != "0":
        left_out.append("_FORTIFY_SOURCE")
    changed = sorted(n for n in {*want, *have} if want.get(n) != have.get(n))
    macros = [f"-U{n}" for n in changed if n in have]
    macros += [f"-D{n}{want[n][0]}={want[n][1]}" for n in changed if n in want]
    rest: list[str] = []
    given = iter(args.preprocessor)
    for a in given:
        if a in ("-D", "-U"):
            next(given, "")
        elif not a.startswith(("-D", "-U")):
            rest.append(a)
    return replace(args, preprocessor=[*macros, *rest], left_out=tuple(left_out))


def compiled_args(unit: CompileUnit) -> ToolArgs:
    """Arguments of `unit` an engine needs, relative to unit.directory. They
    define every macro as the unit's own command does, with -D and -U first."""
    args = _compiled_args(unit)
    return replace(args, preprocessor=list(args.preprocessor), rejected=list(args.rejected))


def macro_header(preprocessor: list[str]) -> tuple[str, list[str]]:
    """The -D and -U of `compiled_args` as C source, and the other arguments."""
    lines, rest = [], []
    for a in preprocessor:
        if a.startswith("-U"):
            lines.append(f"#undef {a[2:]}")
        elif a.startswith("-D"):
            name, _, body = a[2:].partition("=")
            lines.append(f"#define {name} {body}")
        else:
            rest.append(a)
    return "\n".join([*lines, ""]), rest


def build_variant(args: ToolArgs) -> list[Assumption]:
    return [Assumption(kind="build-variant", detail="verified as built without "
                       + " and ".join(args.left_out))] if args.left_out else []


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
