"""NIST Juliet corpus: test-case discovery, compile units, ground truth.

Ground truth follows the Juliet convention: a warning inside a function whose
qualified name contains "bad" counts toward detection; a warning inside one
whose qualified name contains "good" is a false alarm. Function ranges come
from Clang's JSON AST dump (compiler semantics, never regex parsing of C++).
"""

from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from bench.model import CompileUnit, FunctionRange

# CWE415_Double_Free__malloc_free_char_62a.cpp      -> case ..._62
# CWE121_..._81_goodB2G.cpp / ..._84_bad.cpp         -> case ..._81 / ..._84
_CASE_RE = re.compile(r"^(?P<case>(?P<cwe>CWE\d+)_.+?_\d+)(?:[a-z]|_bad|_good\w*)?\.(?:c|cpp)$")

_FUNC_KINDS = {"FunctionDecl", "CXXMethodDecl", "CXXConstructorDecl", "CXXDestructorDecl"}
_SCOPE_KINDS = {"NamespaceDecl", "CXXRecordDecl", "ClassTemplateDecl"}


@dataclass(frozen=True)
class JulietCase:
    case_id: str
    cwe: str
    files: tuple[str, ...]  # corpus-relative


def discover(root: Path, cwes: list[str]) -> list[JulietCase]:
    groups: dict[tuple[str, str], list[str]] = {}
    for cwe in cwes:
        for path in sorted((root / cwe).glob("*")):
            m = _CASE_RE.match(path.name)
            if not m:
                continue  # main.cpp, main_linux.cpp, ...
            groups.setdefault((m["case"], m["cwe"]), []).append(
                path.relative_to(root).as_posix()
            )
    return [JulietCase(c, w, tuple(fs)) for (c, w), fs in sorted(groups.items())]


def compile_units(root: Path, cases: list[JulietCase]) -> list[CompileUnit]:
    support = (root / "support").resolve()
    units = []
    for case in cases:
        for f in case.files:
            cxx = f.endswith(".cpp")
            args = ("clang++" if cxx else "clang", "-std=c++11" if cxx else "-std=c99",
                    f"-I{support}", "-c", f)
            units.append(CompileUnit(file=f, arguments=args, directory=str(root.resolve())))
    return units


def write_compile_db(units: list[CompileUnit], out: Path) -> None:
    out.write_text(json.dumps(
        [{"directory": u.directory, "file": u.file, "arguments": list(u.arguments)}
         for u in units], indent=1))


def function_ranges(unit: CompileUnit) -> list[FunctionRange] | None:
    """Function definitions in the unit's main file, with begin/end lines.

    Returns None if the unit does not compile: such cases are excluded from
    scoring and reported, never guessed at.
    """
    argv = [a for a in unit.arguments if a not in ("-c", unit.file)]
    proc = subprocess.run(
        [*argv, "-fsyntax-only", "-Xclang", "-ast-dump=json", unit.file],
        cwd=unit.directory, capture_output=True, text=True, timeout=120,
    )
    if proc.returncode != 0 or not proc.stdout:
        return None
    return list(_walk_functions(json.loads(proc.stdout), unit.file))


class _LocState:
    """Clang's JSON dump omits `file`/`line` when unchanged since the last
    printed location, in document order. Replay that state machine."""

    def __init__(self) -> None:
        self.file = ""
        self.line = 0

    def update(self, loc: dict[str, Any]) -> tuple[str, int]:
        for sub in ("spellingLoc", "expansionLoc"):
            if sub in loc:
                self.update(loc[sub])
        if "offset" in loc:
            if "file" in loc:
                self.file = loc["file"]
            if "line" in loc:
                self.line = loc["line"]
        # For macro locations, the expansion location is printed last.
        return self.file, self.line


def _walk_functions(root: dict[str, Any], main_file: str) -> Iterator[FunctionRange]:
    state = _LocState()
    main_name = Path(main_file).name

    def visit(node: dict[str, Any], scope: tuple[str, ...]) -> Iterator[FunctionRange]:
        if "loc" in node:
            state.update(node["loc"])
        begin = end = (state.file, state.line)
        if "range" in node:
            begin = state.update(node["range"].get("begin", {}))
            end = state.update(node["range"].get("end", {}))
        kind = node.get("kind", "")
        name = node.get("name", "")
        in_main = Path(begin[0]).name == main_name
        if (kind in _FUNC_KINDS and in_main and not node.get("isImplicit")
                and any(c.get("kind") == "CompoundStmt" for c in node.get("inner", []))):
            yield FunctionRange("::".join((*scope, name)), main_file, begin[1], end[1])
        child_scope = (*scope, name) if kind in _SCOPE_KINDS and name else scope
        for child in node.get("inner", []):
            yield from visit(child, child_scope)

    yield from visit(root, ())


def label(qualname: str) -> str:
    """'bad', 'good' or 'other' for a qualified function name."""
    # Check the innermost scopes first: Juliet namespaces never contain bad/good,
    # but class names in the 81-84 variants do (CWE..._84_bad::~CWE..._84_bad).
    low = qualname.split("::", 1)[-1].lower() if "::" in qualname else qualname.lower()
    if "bad" in low:
        return "bad"
    if "good" in low:
        return "good"
    return "other"
