"""
vigilant/frontend/facts.py
──────────────────────────
Run the native `vigilant-facts` helper once per compile unit (a separate
process each, with a time budget) and merge the per-TU facts into one
project-wide, deterministically ordered view.

A unit whose AST did not build, or built with errors, contributes no
functions: its code is not covered, and that is reported, not guessed around.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from enum import StrEnum
from pathlib import Path
from typing import Any

from vigilant.frontend.compile_db import CompileUnit, flags_hash

FACTS_SCHEMA = "vigilant-facts/10"
_REPO = Path(__file__).resolve().parents[2]
DEFAULT_HELPER = _REPO / "vigilant" / "native" / "build" / "vigilant-facts"


class FrontendError(Exception):
    pass


class UnitStatus(StrEnum):
    OK = "ok"
    COMPILE_ERRORS = "compile-errors"   # AST built but Clang reported errors
    FAILED = "failed"                   # helper crashed or produced no AST
    TIMEOUT = "timeout"


@dataclass(frozen=True)
class Site:
    kind: str           # ObligationKind value
    detail: str
    file: str           # repo-relative
    line: int
    col: int
    # First and last line of the statement it belongs to; (0, 0) = not known.
    statement: tuple[int, int] = (0, 0)
    # Indexes an array inside a larger object, or selects what such an array is in.
    inner_array: bool = False


@dataclass(frozen=True)
class FunctionRef:
    usr: str
    name: str
    signature: str


@dataclass(frozen=True)
class CallText:
    """Where an indirect call is written: byte offsets in a file. [callee, args)
    is the callee with its "(", [field, field_end) the field access in it. All
    but `callee` are 0 if it is not a field access written in one piece."""
    file: str           # repo-relative
    callee: int
    args: int
    field: int
    field_end: int


@dataclass(frozen=True)
class Call:
    kind: str           # direct | virtual | indirect
    callee_usr: str
    callee_name: str
    callee_type: str
    file: str
    line: int
    col: int
    through: str = ""   # indirect: "record.field" the pointer is read from
    text: CallText | None = None
    table: tuple[FunctionRef, ...] = ()  # all it can call, if read from a const global


@dataclass(frozen=True)
class GlobalVar:
    usr: str
    name: str
    type: str
    is_const: bool
    # Of its initialiser; "" = defined without one, "extern" = not defined in this unit.
    init_hash: str = ""
    holds_pointer: bool = True   # its type contains a pointer, or may


@dataclass(frozen=True)
class Function:
    usr: str
    name: str
    signature: str
    file: str           # repo-relative
    line: int
    col: int
    end_line: int
    ast_hash: str
    flags_hash: str
    function_hash: str  # of the AST, the flags and the values of the globals it uses
    unit: str           # repo-relative source file of the TU analysed
    externally_visible: bool
    is_main: bool
    is_method: bool
    is_virtual: bool
    overrides: tuple[str, ...]
    features: tuple[str, ...]
    calls: tuple[Call, ...]
    sites: tuple[Site, ...]
    globals: tuple[GlobalVar, ...] = ()
    # Harness declarations `T __vx_p<i>`, one per parameter; "" = not declarable.
    params: tuple[str, ...] = ()
    is_variadic: bool = False
    # Index of the compile command analysed, in the sorted compile DB. `unit`
    # alone is ambiguous when a file is built twice. -1 = look it up by `unit`.
    unit_no: int = -1
    unit_globals: str = ""   # hash of every global its unit defines, with values


@dataclass
class UnitResult:
    file: str                      # repo-relative (or absolute if outside the root)
    flags_hash: str
    status: UnitStatus
    errors: list[str] = field(default_factory=list)
    functions: list[Function] = field(default_factory=list)
    address_taken: list[str] = field(default_factory=list)
    taken: list[FunctionRef] = field(default_factory=list)   # the same, with types
    # USRs of the file-scope variables it defines: constants whose value refers
    # to no variable or function, and all others.
    literal_globals: list[str] = field(default_factory=list)
    other_globals: list[str] = field(default_factory=list)


@dataclass
class ProjectFacts:
    root: Path
    clang_version: str
    units: list[UnitResult]
    functions: list[Function]          # deduplicated, sorted
    address_taken: frozenset[str]
    taken: tuple[FunctionRef, ...] = ()    # the same with types, sorted
    # Constants that every unit defining them gives a value without pointers to
    # variables or functions, such as a table of messages.
    literal_globals: frozenset[str] = frozenset()

    @property
    def unit_counts(self) -> dict[UnitStatus, int]:
        counts = {s: 0 for s in UnitStatus}
        for u in self.units:
            counts[u.status] += 1
        return counts


def helper_path() -> Path:
    p = Path(os.environ.get("VIGILANT_FACTS", DEFAULT_HELPER))
    if not p.is_file():
        raise FrontendError(
            f"vigilant-facts helper not found at {p}. Build it with: "
            "cmake -S vigilant/native -B vigilant/native/build -G Ninja && "
            "ninja -C vigilant/native/build (or set VIGILANT_FACTS)."
        )
    return p


def _rel(path: str, root: Path) -> str:
    try:
        return str(Path(path).relative_to(root))
    except ValueError:
        return path


def function_hash(ast_hash: str, flags: str, globals_: Iterable[str] = ()) -> str:
    """`globals_`: "usr=init hash" of each global used. A verdict depends on
    those values, and two builds of a file (-DN=4, -DN=9) can differ only there."""
    text = "\0".join(["function/2", ast_hash, flags, *sorted(globals_)])
    return hashlib.sha256(text.encode()).hexdigest()


def _call(c: dict[str, Any], root: Path) -> Call:
    text = CallText(_rel(c["text_file"], root), *c["text"]) if c.get("text_file") else None
    return Call(kind=c["kind"], callee_usr=c["callee_usr"], callee_name=c["callee_name"],
                callee_type=c["callee_type"], file=_rel(c["file"], root), line=c["line"],
                col=c["col"], through=c.get("through", ""), text=text,
                table=tuple(FunctionRef(**r) for r in c.get("table", ())))


def _parse(raw: dict[str, object], unit: CompileUnit, root: Path, fh: str) -> UnitResult:
    if raw.get("schema") != FACTS_SCHEMA:
        raise FrontendError(f"helper schema {raw.get('schema')!r}, expected {FACTS_SCHEMA}")
    diags = raw["diagnostics"]
    assert isinstance(diags, dict)
    result = UnitResult(file=_rel(str(unit.file), root), flags_hash=fh, status=UnitStatus.OK,
                        errors=list(diags["first_errors"]))
    if not raw["ast_built"]:
        result.status = UnitStatus.FAILED
        return result
    if diags["errors"]:
        result.status = UnitStatus.COMPILE_ERRORS
        return result
    result.taken = [FunctionRef(**r) for r in raw["address_taken"]]  # type: ignore[attr-defined]
    result.address_taken = [r.usr for r in result.taken]
    result.literal_globals = list(raw["literal_globals"])  # type: ignore[call-overload]
    result.other_globals = list(raw["other_globals"])  # type: ignore[call-overload]
    for f in raw["functions"]:  # type: ignore[attr-defined]
        result.functions.append(Function(
            usr=f["usr"], name=f["name"], signature=f["signature"],
            file=_rel(f["file"], root), line=f["line"], col=f["col"], end_line=f["end_line"],
            ast_hash=f["ast_hash"], flags_hash=fh,
            function_hash=function_hash(f["ast_hash"], fh, (
                f"{g['usr']}={g['init_hash']}" for g in f["globals"])),
            unit=result.file,
            externally_visible=f["externally_visible"], is_main=f["is_main"],
            is_method=f["is_method"], is_virtual=f["is_virtual"],
            overrides=tuple(f["overrides"]), features=tuple(f["features"]),
            calls=tuple(_call(c, root) for c in f["calls"]),
            sites=tuple(Site(kind=s["kind"], detail=s["detail"], file=_rel(s["file"], root),
                             line=s["line"], col=s["col"],
                             statement=(s["stmt_begin"], s["stmt_end"]),
                             inner_array=s["inner_array"])
                        for s in f["sites"]),
            globals=tuple(GlobalVar(usr=g["usr"], name=g["name"], type=g["type"],
                                    is_const=g["is_const"], init_hash=g["init_hash"],
                                    holds_pointer=g["holds_pointer"])
                          for g in f["globals"]),
            unit_globals=str(raw["globals_hash"]), params=tuple(f["params"]),
            is_variadic=f["is_variadic"],
        ))
    return result


def run_unit(unit: CompileUnit, root: Path, timeout_s: float = 120.0,
             helper: Path | None = None) -> tuple[UnitResult, str]:
    """Extract facts for one compile unit. Returns the result and the helper's
    Clang version. Never raises for a bad unit: that is a status."""
    helper = helper or helper_path()
    fh = flags_hash(unit, root)
    rel = _rel(str(unit.file), root)
    with tempfile.TemporaryDirectory(prefix="vigilant-facts-") as tmp:
        # One entry per DB so a file compiled twice with different flags is
        # analysed with exactly the command we mean.
        Path(tmp, "compile_commands.json").write_text(json.dumps([unit.entry()]))
        try:
            proc = subprocess.run(
                [str(helper), "-p", tmp, "--root", str(root), str(unit.file)],
                capture_output=True, text=True, errors="replace", timeout=timeout_s, check=False,
            )
        except subprocess.TimeoutExpired:
            return UnitResult(file=rel, flags_hash=fh, status=UnitStatus.TIMEOUT,
                              errors=[f"timed out after {timeout_s:.0f}s"]), ""
    try:
        raw = json.loads(proc.stdout)
    except json.JSONDecodeError:
        tail = (proc.stderr or "").strip().splitlines()[-5:]
        return UnitResult(file=rel, flags_hash=fh, status=UnitStatus.FAILED,
                          errors=[f"helper exit {proc.returncode}"] + tail), ""
    return _parse(raw, unit, root, fh), str(raw.get("clang_version", ""))


def extract(units: Iterable[CompileUnit], root: Path, jobs: int | None = None,
            timeout_s: float = 120.0) -> ProjectFacts:
    """Extract facts for every unit and merge them.

    Functions are identified by (USR, function hash). A header function seen
    in several TUs with the same hash is kept once, attributed to the first TU
    in sorted order; with different flags it is a different function.
    """
    root = Path(os.path.realpath(root))
    helper = helper_path()
    unit_list = list(units)
    with ThreadPoolExecutor(max_workers=jobs or os.cpu_count() or 1) as pool:
        results = list(pool.map(lambda u: run_unit(u, root, timeout_s, helper), unit_list))

    versions = sorted({v for _, v in results if v})
    seen: dict[tuple[str, str], Function] = {}
    address_taken: set[str] = set()
    taken: set[FunctionRef] = set()
    for no, (res, _) in enumerate(results):  # unit_list is sorted, so this order is deterministic
        address_taken.update(res.address_taken)
        taken.update(res.taken)
        for fn in res.functions:
            seen.setdefault((fn.usr, fn.function_hash), replace(fn, unit_no=no))
    functions = sorted(seen.values(), key=lambda f: (f.file, f.line, f.col, f.usr, f.function_hash))
    return ProjectFacts(root=root, clang_version=",".join(versions),
                        units=[r for r, _ in results], functions=functions,
                        address_taken=frozenset(address_taken),
                        taken=tuple(sorted(taken, key=lambda r: (r.usr, r.signature))),
                        literal_globals=frozenset(
                            u for r, _ in results for u in r.literal_globals).difference(
                            *(r.other_globals for r, _ in results)))
