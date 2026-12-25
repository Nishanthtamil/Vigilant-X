"""
vigilant/frontend/compile_db.py
───────────────────────────────
Load `compile_commands.json`: the only source of build semantics (CLAUDE.md
rule 3). A missing or empty database is an error, never a silent fallback.
"""

from __future__ import annotations

import hashlib
import json
import os
import shlex
from dataclasses import dataclass
from pathlib import Path

C_CXX_SUFFIXES = {".c", ".cc", ".cpp", ".cxx", ".c++", ".cp", ".C",
                  ".i", ".ii"}   # .i/.ii: already preprocessed


class CompileDBError(Exception):
    """The compile database is missing or unusable. Coverage is 0%."""


@dataclass(frozen=True)
class CompileUnit:
    """One entry of the compile database (one compile of one source file)."""

    file: Path               # absolute, symlinks resolved
    directory: Path          # absolute working directory of the compile
    arguments: tuple[str, ...]

    def entry(self) -> dict[str, object]:
        """The entry as Clang tooling reads it."""
        return {
            "directory": str(self.directory),
            "file": str(self.file),
            "arguments": list(self.arguments),
        }


def find_compile_db(path: Path) -> Path:
    """Accept the JSON file itself or a directory holding it."""
    candidates = [path] if path.suffix == ".json" else [
        path / "compile_commands.json",
        path / "build" / "compile_commands.json",
    ]
    for c in candidates:
        if c.is_file():
            return c.resolve()
    raise CompileDBError(
        f"No compile_commands.json at {path}. Generate one with CMake "
        "(-DCMAKE_EXPORT_COMPILE_COMMANDS=ON) or Bear (bear -- make)."
    )


def load_compile_db(path: Path) -> list[CompileUnit]:
    """Parse a compile database into units, sorted by file then arguments.

    Entries for non-C/C++ files (assembler, etc.) are dropped. Duplicate
    entries (same file, directory and arguments) are kept once.
    """
    db_file = find_compile_db(path)
    try:
        raw = json.loads(db_file.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise CompileDBError(f"Cannot read {db_file}: {exc}") from exc
    if not isinstance(raw, list):
        raise CompileDBError(f"{db_file} is not a JSON array")

    units: set[CompileUnit] = set()
    for entry in raw:
        if not isinstance(entry, dict) or "file" not in entry or "directory" not in entry:
            raise CompileDBError(f"Malformed entry in {db_file}: {entry!r}")
        directory = Path(entry["directory"])
        if not directory.is_absolute():
            directory = (db_file.parent / directory)
        directory = Path(os.path.realpath(directory))
        file = Path(entry["file"])
        if not file.is_absolute():
            file = directory / file
        file = Path(os.path.realpath(file))
        if file.suffix not in C_CXX_SUFFIXES:
            continue
        if "arguments" in entry:
            args = tuple(str(a) for a in entry["arguments"])
        elif "command" in entry:
            # The JSON Compilation Database spec defines `command` as a
            # shell-escaped string.
            args = tuple(shlex.split(entry["command"]))
        else:
            raise CompileDBError(f"Entry for {file} has neither arguments nor command")
        units.add(CompileUnit(file=file, directory=directory, arguments=args))

    if not units:
        raise CompileDBError(f"{db_file} has no C/C++ entries")
    return sorted(units, key=lambda u: (str(u.file), u.arguments, str(u.directory)))


# The function hash already covers the AST, so flags whose whole effect is
# visible in the AST (macros, include paths, forced includes) are not hashed
# again: otherwise one file built twice (e.g. a shared and a static library,
# `-DZLIB_DLL -fPIC`) would count every function twice. What is hashed: flags
# that change semantics *without* changing the AST, such as -fwrapv,
# -fno-strict-aliasing, -funsigned-char, -m32, --target, -std.
_DROP_WITH_VALUE = {"-o", "-MF", "-MT", "-MQ", "-D", "-U", "-I", "-isystem", "-iquote",
                    "-idirafter", "-include", "-imacros", "-isysroot", "--sysroot",
                    "-Xclang-dependency-file"}
_DROP_EXACT = {"-c", "-MD", "-MMD", "-MP", "-M", "-MM", "-pipe", "-v", "-fPIC", "-fpic",
               "-fPIE", "-fpie", "-fno-PIC", "-fno-pic", "-fno-PIE", "-fno-pie", "-pthread",
               "-ffunction-sections", "-fdata-sections"}
_DROP_PREFIX = ("-W", "-g", "-O", "-D", "-U", "-I", "-isystem", "-iquote", "-idirafter",
                "--sysroot=", "-fdiagnostics", "-fcolor-diagnostics", "-fno-color-diagnostics",
                "-fmessage-length", "-fdebug-prefix-map", "-ffile-prefix-map",
                "-fmacro-prefix-map", "-fvisibility", "-fstack-protector", "-flto",
                "-march=", "-mtune=", "-fprofile", "-fcoverage")


def semantic_flags(unit: CompileUnit, root: Path) -> list[str]:
    """The compile flags that can change a verdict without changing the AST.
    `-Wl,`/`-Wa,` (linker/assembler) go with the warnings; `-Werror` cannot
    change the AST of a file that compiled. Paths are made relative to the
    repository root so another checkout hashes the same."""
    root_s = str(root)
    out: list[str] = []
    args = list(unit.arguments[1:])  # drop the compiler executable
    i = 0
    while i < len(args):
        a = args[i]
        if a in _DROP_WITH_VALUE:
            i += 2
            continue
        if a in _DROP_EXACT or a.startswith(_DROP_PREFIX):
            i += 1
            continue
        if any(a.startswith(p) and len(a) > len(p) for p in ("-o", "-MF", "-MT", "-MQ")):
            i += 1
            continue
        # The source file itself
        p = Path(a) if os.path.isabs(a) else unit.directory / a
        if os.path.realpath(p) == str(unit.file):
            i += 1
            continue
        out.append(a.replace(str(unit.directory), "$DIR").replace(root_s, "$ROOT"))
        i += 1
    return out


def flags_hash(unit: CompileUnit, root: Path) -> str:
    h = hashlib.sha256()
    h.update(b"flags/1\0")
    for f in semantic_flags(unit, root):
        h.update(f.encode())
        h.update(b"\0")
    return h.hexdigest()
