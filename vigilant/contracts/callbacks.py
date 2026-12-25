"""
vigilant/contracts/callbacks.py
───────────────────────────────
Contracts for callbacks: functions a library calls through a struct field that
its user fills in (ARCHITECTURE §5.2), such as zlib's `zalloc`. No tool can see
the user's function, and ESBMC drops a call through an arbitrary pointer, so a
function that makes one is UNKNOWN. The user can state what the callback does:

    [[callback]]
    pointer = "z_stream_s.zalloc"     # record.field
    promise = "allocates"             # NULL, or a new block, as malloc does
    size = "arg1 * arg2"              # in C, with the types of the parameters

    [[callback]]
    pointer = "z_stream_s.zfree"
    promise = "frees"                 # as free does; accesses nothing else
    block = "arg1"

    [[callback]]
    pointer = "internal_hooks.reallocate"
    promise = "reallocates"           # as realloc does
    block = "arg0"
    size = "arg1"

Every promise includes: the field holds a function (a call through NULL is not
looked for), which writes no other memory of the program, and returns.

What is checked. Every function of the project that has the type of the field
and whose address is taken could be the callback. Each must be proven to keep
the promise, else the contract is rejected and the calls stay UNKNOWN:
* it has no memory access of its own, uses no variable global or static, and
  calls only the library functions of its promise. So it cannot write anything;
* ESBMC proves, on arbitrary arguments, that the result is as promised and that
  no other argument was freed. (calloc of an arbitrary size is not proven: ESBMC
  clears the block in a loop.)
Of functions outside the project only the C library's own malloc, calloc, free
and realloc are accepted. What the library's user passes in cannot be checked:
a safe verdict that depends on a contract says so ("declared-contract") and is
counted apart. In a closed program every candidate was checked
("checked-contract"), unless the address of a function of some other type is
taken too: a cast could store that one in the field.

How it is applied. In a copy of the sources each such call

    (*((strm)->zalloc))((strm)->opaque, n, size)
becomes
    __vx_c0(((strm)->zalloc) != 0, (strm)->opaque, n, size)

with a model `__vx_c0` of the promise. The field is still read, so that access
is still checked, and line numbers do not change. The positions are Clang's.
The call must be direct: ESBMC also drops `((void)x, __vx_c0)(...)` (measured
2026-12-25). Only ESBMC gets the copy; frontend and replay use the sources.
"""

from __future__ import annotations

import hashlib
import os
import re
import tempfile
import threading
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path

from vigilant.engines.base import run_tool
from vigilant.engines.flags import ToolArgs
from vigilant.frontend.callgraph import build
from vigilant.frontend.compile_db import CompileUnit
from vigilant.frontend.facts import CallText, Function, UnitStatus
from vigilant.pipeline import Analysis

CC = "clang-18"
PROMISES = {"allocates": ("size",), "frees": ("block",), "reallocates": ("block", "size")}
# What an implementation in the project may call, and what may be the callback itself.
_LIBRARY = {"allocates": frozenset({"malloc", "calloc"}), "frees": frozenset({"free"}),
            "reallocates": frozenset({"realloc"})}
_LIBRARY_SIZE = {"malloc": "arg0", "realloc": "arg1"}
_ARG = re.compile(r"arg(\d+)")
_SIZE = re.compile(r"(?:arg\d+|\d+)(?: *[*+] *(?:arg\d+|\d+))*")
# Parameter types a model can be declared with, in Clang's canonical spelling.
_INTEGER = re.compile(r"(?:unsigned |signed )?(?:char|short|int|long|long long)")
_POINTER = re.compile(r"(?:const )?(?:void|(?:unsigned |signed )?(?:char|short|int|long)) \*")
_SIGNATURE = re.compile(r"(?P<ret>[^()]*?)\((?P<params>[^()]*)\)")


class ContractError(Exception):
    """The contract file cannot be used at all."""


@dataclass(frozen=True)
class Contract:
    pointer: str
    promise: str
    size: str = ""
    block: str = ""

    def text(self) -> str:
        detail = {"allocates": f"returns NULL or a new block of {self.size} bytes, as malloc",
                  "frees": f"frees {self.block}",
                  "reallocates": f"reallocates {self.block} to {self.size} bytes"}[self.promise]
        return f"{self.pointer} is set, {detail}, and changes nothing else"


@dataclass(frozen=True)
class Applied:
    """A contract that passed every check that can be made."""
    contract: Contract
    model: str                  # name of the function that stands in for the callback
    source: str                 # its definition
    checked: tuple[str, ...]    # candidates in the project or the C library, all checked
    complete: bool              # nothing else can be the callback (closed program)


@dataclass
class Callbacks:
    applied: dict[str, Applied] = field(default_factory=dict)       # pointer ->
    rejected: dict[str, str] = field(default_factory=dict)          # pointer -> reason
    edits: dict[str, list[tuple[CallText, str]]] = field(default_factory=dict)  # file ->
    root: Path = Path("/")
    digest: str = ""
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _tmp: tempfile.TemporaryDirectory[str] | None = None

    def lines(self) -> list[str]:
        out = []
        for p, a in sorted(self.applied.items()):
            by = f"; checked: {', '.join(a.checked)}" if a.checked else ""
            out.append(f"contract {'checked' if a.complete else 'DECLARED'}: "
                       f"{a.contract.text()}{by}")
        return out + [f"contract REJECTED: {p}: {why}" for p, why in sorted(self.rejected.items())]

    def overlay(self) -> Path:
        """The copy of the sources, made once: links, except for edited files."""
        with self._lock:
            if self._tmp is None:
                self._tmp = tempfile.TemporaryDirectory(prefix="vx_contracts_")
                _copy(self.root, Path(self._tmp.name, "src"), self.edits)
                Path(self._tmp.name, "models.h").write_text(_models(self.applied))
            return Path(self._tmp.name)

    def apply(self, units: tuple[CompileUnit, ...],
              args: ToolArgs) -> tuple[tuple[CompileUnit, ...], ToolArgs] | str:
        """The units in the copy, with arguments (absolute paths) that see the
        models, or why the engine might still read an unedited file."""
        top = self.overlay()
        src = str(top / "src")

        def moved(path: str) -> str:
            real = os.path.realpath(path)
            root = str(self.root)
            return src + real[len(root):] if real == root or real.startswith(root + os.sep) \
                else path

        out = tuple(replace(u, file=Path(moved(str(u.file))), directory=Path(
            moved(str(u.directory)))) for u in units)
        pre = [moved(a) if a.startswith("/") else
               a[:2] + moved(a[2:]) if a.startswith("-I/") else a for a in args.preprocessor]
        args = replace(args, preprocessor=[*pre, "-include", str(top / "models.h")])
        originals = {str(self.root / f) for f in self.edits}
        for u in out:
            r = run_tool([CC, f"-m{args.word_size}", *([f"-std={args.std}"] if args.std else []),
                          *args.preprocessor, "-M", str(u.file)], 60, cwd=u.directory)
            if r.returncode != 0:
                return "contracts: cannot list the files the unit includes"
            names = r.stdout.replace("\\\n", " ").split(":", 1)[-1].split()
            if originals & {os.path.realpath(os.path.join(u.directory, n)) for n in names}:
                return "contracts: a file with a contracted call is reached outside the copy"
        return out, args


def load(path: Path) -> list[Contract]:
    try:
        data = tomllib.loads(path.read_text())
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ContractError(f"{path}: {exc}") from exc
    if set(data) - {"callback"} or not isinstance(data.get("callback", []), list):
        raise ContractError(f"{path}: only [[callback]] entries are known")
    out: list[Contract] = []
    for e in data.get("callback", []):
        pointer, promise = e.get("pointer"), e.get("promise")
        if not isinstance(pointer, str) or not re.fullmatch(r"[\w:]+\.\w+", pointer):
            raise ContractError(f"{path}: pointer must be \"record.field\", not {pointer!r}")
        if promise not in PROMISES:
            raise ContractError(f"{path}: {pointer}: promise must be one of {', '.join(PROMISES)}")
        want = PROMISES[promise]
        if set(e) != {"pointer", "promise", *want}:
            raise ContractError(f"{path}: {pointer}: {promise} takes exactly {', '.join(want)}")
        size, block = e.get("size", ""), e.get("block", "")
        if "size" in want and not (isinstance(size, str) and _SIZE.fullmatch(size)):
            raise ContractError(f"{path}: {pointer}: size is a sum or product of argN and numbers")
        if "block" in want and not (isinstance(block, str) and _ARG.fullmatch(block)):
            raise ContractError(f"{path}: {pointer}: block is an argument, such as arg0")
        if pointer in (c.pointer for c in out):
            raise ContractError(f"{path}: {pointer} has two contracts")
        out.append(Contract(pointer, promise, size, block))
    return out


def split_signature(signature: str) -> tuple[str, list[str]] | None:
    """Return and parameter types, if a model can be declared with them."""
    m = _SIGNATURE.fullmatch(signature)
    if m is None:
        return None
    ret = m["ret"].strip()
    params = [p.strip() for p in m["params"].split(",")]
    if not (ret == "void" or _POINTER.fullmatch(ret)) or not all(
            _INTEGER.fullmatch(p) or _POINTER.fullmatch(p) for p in params):
        return None
    return ret, params


def fits(c: Contract, ret: str, params: list[str]) -> str:
    """Why the contract does not suit the type of the pointer, or ""."""
    if (c.promise == "frees") != (ret == "void"):
        return f"{c.promise} does not match the return type {ret}"
    for n in map(int, _ARG.findall(c.size)):
        if n >= len(params) or not _INTEGER.fullmatch(params[n]):
            return f"arg{n} is not an integer parameter"
    if c.block:
        n = int(c.block[3:])
        if n >= len(params) or not _POINTER.fullmatch(params[n]):
            return f"arg{n} is not a pointer parameter"
    return ""


def model_source(c: Contract, name: str, ret: str, params: list[str]) -> str:
    decl = ", ".join(["int set", *(f"{p} arg{i}" for i, p in enumerate(params))])
    body = {"allocates": f"return malloc({c.size});", "frees": f"free((void *){c.block});",
            # As in stubs/libc.c: size 0 frees the block.
            "reallocates": f"if ({c.block} && !({c.size})) {{ free((void *){c.block}); "
                           f"return malloc(0); }} "
                           f"return realloc((void *){c.block}, {c.size});"}[c.promise]
    return f"static {ret} {name}({decl}) {{ (void)set; {body} }}"


def _models(applied: dict[str, Applied]) -> str:
    return "\n".join([
        "extern void *malloc(__SIZE_TYPE__);",
        "extern void *realloc(void *, __SIZE_TYPE__);",
        "extern void free(void *);", *(a.source for _, a in sorted(applied.items())), ""])


def edited(data: bytes, edits: list[tuple[CallText, str]]) -> bytes:
    """The file with each call made to its model, on the same lines."""
    for t, model in sorted(edits, key=lambda e: e[0].callee, reverse=True):
        access = data[t.field:t.field_end]
        data = b"%s%s((%s) != 0, %s" % (data[:t.callee], model.encode(), access, data[t.args:])
    return data


def text_problem(data: bytes, t: CallText) -> str:
    """Why the call cannot be edited in place, or ""."""
    if not t.callee <= t.field < t.field_end < t.args <= len(data):
        return "its text is not in one piece"
    whole, access = data[t.callee:t.args], data[t.field:t.field_end]
    if not whole.endswith(b"(") or whole.count(b"\n") != access.count(b"\n"):
        return "the callee is written over several lines"
    return ""


def _copy(root: Path, to: Path, edits: dict[str, list[tuple[CallText, str]]]) -> None:
    for here, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d != ".git"]
        rel = os.path.relpath(here, root)
        target = to / rel
        target.mkdir(parents=True, exist_ok=True)
        for d in [d for d in dirs if os.path.islink(os.path.join(here, d))]:
            os.symlink(os.path.realpath(os.path.join(here, d)), target / d)
        for f in files:
            name = os.path.normpath(os.path.join(rel, f))
            if name in edits:
                (target / f).write_bytes(edited(Path(here, f).read_bytes(), edits[name]))
            else:
                os.symlink(os.path.join(here, f), target / f)


def implementation_problem(fn: Function, promise: str, analysis: Analysis) -> str:
    """Why `fn` might write memory or have a state, judged by its AST, or ""."""
    if sum(f.usr == fn.usr for f in analysis.facts.functions) != 1:
        return "it has several versions"
    if fn.features:
        return "it uses " + ", ".join(fn.features)
    if any(not g.is_const for g in fn.globals):
        return "it uses a global variable"
    if any(s.kind in ("null-deref", "out-of-bounds", "use-after-free") for s in fn.sites):
        return "it accesses memory"
    for c in fn.calls:
        if c.kind != "direct" or c.callee_name not in _LIBRARY[promise]:
            return f"it calls {c.callee_name or 'through a pointer'}"
        if any(f.usr == c.callee_usr for f in analysis.facts.functions):
            return f"the project defines {c.callee_name}"
    return ""


def check_source(fn: Function, c: Contract, unit: CompileUnit, params: list[str]) -> str:
    """A harness that is free of violations only if `fn` keeps the promise."""
    call = ", ".join(f"arg{i}" for i in range(len(params)))
    pointers = [i for i, p in enumerate(params) if _POINTER.fullmatch(p)]
    lines = [f'#include "{unit.file}"', "extern void *malloc(__SIZE_TYPE__);",
             "extern void free(void *);", "int __vx_choice(void);", "void __vx_harness(void) {"]
    lines += [f"  {p} arg{i};" for i, p in enumerate(params) if i not in pointers]
    lines += [f"  void *arg{i} = malloc(1); if (!arg{i}) return;" for i in pointers]
    if c.block:
        lines.append(f"  if (__vx_choice()) {{ free({c.block}); {c.block} = 0; }}")
    if c.promise == "frees":
        lines.append(f"  {fn.name}({call});")
    else:
        # In bounds up to the last byte, a heap block of its own, and not an argument.
        # NULL from `reallocates` means the old block is still there, or freed if
        # the size is 0. The model frees it then, so either is covered.
        lines += [f"  __SIZE_TYPE__ size = {c.size};", f"  char *r = {fn.name}({call});",
                  "  if (r) { if (size) { r[0] = 1; r[size - 1] = 1; } free(r); }"]
        if c.block:
            lines.append(f"  else if (size && {c.block}) {{ *(volatile char *){c.block}; }}")
    lines += [f"  *(volatile char *)arg{i};" for i in pointers if f"arg{i}" != c.block]
    return "\n".join([*lines, "}", ""])


def check(contracts: list[Contract], analysis: Analysis, root: Path,
          prove: Callable[[str, CompileUnit], str], *, closed: bool = False) -> Callbacks:
    """Decide which contracts apply, and rebuild the call graph of `analysis`
    without the calls they cover. `prove`: a harness and the unit whose flags it
    is compiled with -> "" if ESBMC proves it free of violations, or why not."""
    root = Path(os.path.realpath(root))
    out = Callbacks(root=root)
    facts = analysis.facts
    defined = {f.usr: f for f in facts.functions}
    indirect = [c for f in facts.functions for c in f.calls if c.kind == "indirect"]
    closed = closed and all(u.status is UnitStatus.OK for u in facts.units)
    # All that is called through each piece of text. Macros are written once and
    # used many times.
    written: dict[tuple[str, int], set[tuple[str, CallText]]] = {}
    for c in indirect:
        if c.text:
            written.setdefault((c.text.file, c.text.callee), set()).add((c.through, c.text))
    texts: dict[str, set[CallText]] = {}

    def consider(contract: Contract, model: str) -> Applied | str:
        calls = [c for c in indirect if c.through == contract.pointer]
        if not calls:
            return "no call goes through it"
        types = {c.callee_type for c in calls}
        split = split_signature(next(iter(types))) if len(types) == 1 else None
        if split is None:
            return "a model cannot be declared with its type: " + ", ".join(sorted(types))
        ret, params = split
        if why := fits(contract, ret, params):
            return why
        redefined = {"malloc", "calloc", "realloc", "free"} & {f.name for f in facts.functions}
        if redefined:
            return "the project defines " + ", ".join(sorted(redefined))
        if any(f.name.startswith("__vx_") for f in facts.functions):
            return "the project uses names that start with __vx_"
        for c in calls:
            where = f"{c.file}:{c.line}"
            if c.text is None:
                return f"the call at {where} is not written in a project file"
            if len(written[c.text.file, c.text.callee]) != 1:
                return f"the text of the call at {where} also stands for another call"
            if any(f == c.text.file and c.text.callee < at < c.text.args for f, at in written):
                return f"the call at {where} finds its callee with another indirect call"
            if why := text_problem((root / c.text.file).read_bytes(), c.text):
                return f"the call at {where}: {why}"
        checked = []
        for r in facts.taken:
            if r.signature != next(iter(types)):
                continue
            checked.append(r.name)
            fn = defined.get(r.usr)
            if fn is None:
                size = _LIBRARY_SIZE.get(r.name, "")
                if (r.name not in _LIBRARY[contract.promise] or contract.size != size
                        or contract.block not in ("", "arg0")):
                    return f"{r.name}, which may be the callback, is not in the project"
                continue
            if why := implementation_problem(fn, contract.promise, analysis):
                return f"{fn.name}, which may be the callback, cannot be checked: {why}"
            unit = analysis.units[fn.unit_no]
            if why := prove(check_source(fn, contract, unit, params), unit):
                return f"{fn.name}, which may be the callback, is not proven to keep it: {why}"
        texts[contract.pointer] = {c.text for c in calls if c.text}
        return Applied(contract, model, model_source(contract, model, ret, params),
                       tuple(sorted(set(checked))), closed and bool(checked)
                       and all(r.signature in types for r in facts.taken))

    for i, contract in enumerate(sorted(contracts, key=lambda c: c.pointer)):
        result = consider(contract, f"__vx_c{i}")
        if isinstance(result, str):
            out.rejected[contract.pointer] = result
            continue
        out.applied[contract.pointer] = result
        for t in texts[contract.pointer]:
            out.edits.setdefault(t.file, []).append((t, result.model))
    implementations = sorted(defined[r.usr].function_hash for r in facts.taken if r.usr in defined)
    out.digest = hashlib.sha256(repr((
        sorted(out.applied.items()), sorted(out.rejected.items()),
        implementations)).encode()).hexdigest()[:32]
    analysis.graph = build(facts.functions, facts.address_taken, frozenset(out.applied))
    analysis.contracts = out.digest
    return out
