"""
vigilant/engines/ikos.py
────────────────────────
T0: IKOS 3.5 (sound abstract interpretation), one entry point per function.

How a function is analysed:
* its translation unit is compiled to LLVM 14 bitcode with clang-14 and the
  unit's own preprocessor flags, word size and standard (`-femit-all-decls`
  so that unreferenced `static` functions exist as entry points);
* `ikos -e <fn> --opt=none`; unless the function is the program entry,
  `--no-init-globals <fn>`, so globals hold arbitrary values (measured: by
  default IKOS keeps their initialisers and proves `a[g]` with `g = 0` safe
  in a function that another function can run after `g = 5`);
* the JSON report with every check status is read back. IKOS's own
  soundness checks ("ignored side effect", "unknown function pointer",
  "inline assembly", ...) void every safe verdict of the run, except an
  ignored side effect of a call to a function that writes no memory
  (libc.NO_WRITE), which is recorded as an assumption instead.

The domain relates variables (`i <= n - 1`), which walking an array of unknown
length needs. If that takes too long, the interval domain gets the same time.

IKOS is sound and unbounded, so a discharged obligation is PROVEN_SAFE. It
only reports possible errors as warnings; a definite error ("error" status)
becomes a CANDIDATE.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

from vigilant.engines.base import (
    LOAD,
    NO_EARLIER_UB,
    SINGLE_THREADED,
    FunctionTask,
    ObligationResult,
    run_limited,
    run_tool,
    unknown_for,
)
from vigilant.engines.claims import Claim, Status, decide
from vigilant.engines.flags import build_variant, compiled_args, has_line_directives
from vigilant.engines.libc import writes_nothing
from vigilant.models import Assumption, Evidence, Verdict
from vigilant.models import ObligationKind as K
from vigilant.obligations.model import Obligation

SUPPORTED_VERSION = "ikos 3.5"

# ikos/enums.py CheckKind, IKOS 3.5: index -> short name. Pinned to the
# version above; any other IKOS version is refused rather than misread.
CHECK_KINDS = (
    "unreachable", "unexpected-operand", "uninitialized-variable", "assert",
    "division-by-zero", "shift-count", "begin-int-overflow", "signed-int-underflow",
    "signed-int-overflow", "unsigned-int-underflow", "unsigned-int-overflow",
    "end-int-overflow", "null-pointer-deref", "null-pointer-comparison",
    "invalid-pointer-comparison", "pointer-comparison", "pointer-overflow",
    "invalid-pointer-deref", "unknown-memory-access", "unaligned-pointer",
    "begin-buffer-overflow", "buffer-overflow-gets", "buffer-overflow",
    "end-buffer-overflow", "begin-soundness", "ignored-store", "ignored-memory-copy",
    "ignored-memory-move", "ignored-memory-set", "ignored-free",
    "ignored-call-side-effect-pointer-param", "ignored-call-side-effect",
    "recursive-function-call", "end-soundness", "begin-function-call",
    "function-call-inline-asm", "unknown-function-call-pointer", "function-call",
    "end-function-call", "free",
)
_STATUS = {0: Status.PASS, 1: Status.WARN, 2: Status.FAIL, 3: Status.PASS}  # 3 = unreachable

# check -> (obligation kinds it constrains, the kind it proves when it passes)
_MAP: dict[str, tuple[frozenset[K], K | None]] = {
    "uninitialized-variable": (frozenset({K.UNINIT_READ}), K.UNINIT_READ),
    "division-by-zero": (frozenset({K.DIV_BY_ZERO}), K.DIV_BY_ZERO),
    "shift-count": (frozenset({K.INVALID_SHIFT}), K.INVALID_SHIFT),
    "signed-int-underflow": (frozenset({K.SIGNED_OVERFLOW}), K.SIGNED_OVERFLOW),
    "signed-int-overflow": (frozenset({K.SIGNED_OVERFLOW}), K.SIGNED_OVERFLOW),
    "null-pointer-deref": (frozenset({K.NULL_DEREF}), K.NULL_DEREF),
    "buffer-overflow": (frozenset({K.OUT_OF_BOUNDS}), K.OUT_OF_BOUNDS),
    "buffer-overflow-gets": (frozenset({K.OUT_OF_BOUNDS}), K.OUT_OF_BOUNDS),
    "pointer-overflow": (frozenset({K.OUT_OF_BOUNDS}), None),
    "invalid-pointer-deref": (frozenset({K.OUT_OF_BOUNDS, K.NULL_DEREF, K.USE_AFTER_FREE}),
                              None),
    "unknown-memory-access": (frozenset({K.OUT_OF_BOUNDS, K.NULL_DEREF, K.USE_AFTER_FREE}),
                              None),
}
# Kinds IKOS may decide. Use-after-free, double free and mismatched
# deallocation are left to ESBMC until IKOS's handling of them is measured.
CHECKED = frozenset({K.OUT_OF_BOUNDS, K.NULL_DEREF, K.DIV_BY_ZERO, K.INVALID_SHIFT,
                     K.SIGNED_OVERFLOW, K.UNINIT_READ})
# Calls whose memory accesses IKOS checks over their full size. For string
# functions it checks the first byte only and assumes the string is well formed
# (buffer_overflow.cpp, check_string_access).
_SIZED_CALLS = frozenset({"call:memcpy", "call:memmove", "call:memset"})
# After malloc/realloc of a constant size IKOS 3.5 treats the result as never
# null: allocate_memory() writes "undefined" through the pointer, which refines
# it to non-null. Everything after that call would rest on an allocation that
# cannot fail. calloc and alloca are not affected.
_NEVER_NULL = frozenset({"malloc", "realloc"})
# Best first. On 8 SV-COMP programs with string loops the first leaves 33 to 55 %
# fewer checks open than the second (measured 2026-12-28).
DOMAINS = ("var-pack-dbm", "interval")
_SOUNDNESS = {"unexpected-operand", "ignored-store", "ignored-memory-copy",
              "ignored-memory-move", "ignored-memory-set", "ignored-free",
              "ignored-call-side-effect-pointer-param", "ignored-call-side-effect",
              "recursive-function-call", "function-call-inline-asm",
              "unknown-function-call-pointer", "function-call"}
_SIDE_EFFECT = {"ignored-call-side-effect-pointer-param", "ignored-call-side-effect"}


def no_proof(o: Obligation) -> bool:
    """Obligations a passing IKOS check does not establish."""
    if o.inner_array:       # IKOS compares with the end of the whole object
        return True
    if o.kind is K.OUT_OF_BOUNDS and o.detail.startswith("call:"):
        return o.detail not in _SIZED_CALLS
    if o.kind is K.SIGNED_OVERFLOW and o.detail.startswith("call:"):
        return True     # abs(): another check on the line would pass for it
    # IKOS checks the shift count, not whether a signed left operand is
    # negative or its value overflows.
    return o.kind is K.INVALID_SHIFT and o.detail == "<<"


class IkosEngine:
    name = "ikos"

    def __init__(self, ikos: str = "ikos", clang: str = "clang-14") -> None:
        self.ikos = ikos
        self.clang = clang
        self._version: str | None = None

    def version(self) -> str:
        if self._version is None:
            r = run_tool([self.ikos, "--version"], 30)
            self._version = (r.stdout.strip().splitlines() or ["unavailable"])[0]
        return self._version

    def config(self) -> dict[str, object]:
        return {"domains": list(DOMAINS), "opt": "none", "analyses": "default",
                "globals": "arbitrary unless program entry", "proc": "inter",
                "clang": self.clang, "checked": sorted(CHECKED)}

    def run(self, task: FunctionTask, budget_s: float) -> list[ObligationResult]:
        version = self.version()
        if version != SUPPORTED_VERSION:
            return unknown_for(task, self.name, version, f"unsupported IKOS version {version!r}")
        blockers = task.cone.blockers()
        if task.cone.contracts:
            blockers.append("callback contracts are only applied for ESBMC")
        if blockers:
            return unknown_for(task, self.name, version, "; ".join(blockers))
        never_null = sorted(_NEVER_NULL.intersection(task.cone.external))
        if never_null:
            return unknown_for(task, self.name, version, "IKOS 3.5 assumes "
                               + "/".join(never_null) + " never fails")
        args = compiled_args(task.unit)
        if not args.ok:
            return unknown_for(task, self.name, version,
                               "unsupported compile flags: " + " ".join(args.rejected))
        if args.language != "c":
            return unknown_for(task, self.name, version, "C++ is not analysed by IKOS yet")

        fn_file = os.path.realpath(task.root / task.function.file)
        files = {o.id: os.path.realpath(task.root / o.location.file) for o in task.obligations}
        try:
            renumbered = has_line_directives({fn_file, *files.values()})
        except OSError as exc:
            return unknown_for(task, self.name, version, f"cannot read the source: {exc.strerror}")
        if renumbered:
            return unknown_for(task, self.name, version, "#line directives in the source")

        with tempfile.TemporaryDirectory(prefix="vx_ikos_") as tmp:
            bc = Path(tmp, "unit.bc")
            cmd = [self.clang, f"-m{args.word_size}", *([f"-std={args.std}"] if args.std else []),
                   *args.preprocessor, "-c", "-emit-llvm", "-g", "-O0",
                   "-Xclang", "-disable-O0-optnone", "-Xclang", "-femit-all-decls",
                   "-o", str(bc), str(task.unit.file)]
            cc = run_tool(cmd, 60, cwd=task.unit.directory)
            if cc.timed_out or cc.returncode != 0:
                return unknown_for(task, self.name, version,
                                   "clang-14 could not compile the unit: "
                                   + (cc.stderr.strip().splitlines() or ["timeout"])[-1][:200])
            report = Path(tmp, "report.json")
            fn = task.function.name
            cmd = [self.ikos, str(bc), "-e", fn, "--opt=none", "-f", "json",
                   "--report-file", str(report), "--status-filter=*",
                   "-o", str(Path(tmp, "output.db"))]
            if not task.cone.program_entry:
                cmd += ["--no-init-globals", fn]
            disturbed = False
            for domain in DOMAINS:
                r = run_limited([*cmd, "-d", domain], budget_s / len(DOMAINS), cwd=Path(tmp))
                disturbed |= r.disturbed
                if not r.timed_out:
                    break
            if r.timed_out:
                return unknown_for(task, self.name, version, LOAD if disturbed else "timeout")
            if r.returncode != 0 or not report.is_file():
                err = (r.stderr.strip().splitlines() or [f"exit {r.returncode}"])[-1]
                return unknown_for(task, self.name, version, f"ikos failed: {err[:200]}")
            claims, poison, no_write = parse_report(json.loads(report.read_text()))

        if poison:
            return unknown_for(task, self.name, version, "IKOS soundness warning: " + poison)
        decisions = decide(task.function, fn_file, task.obligations, claims, CHECKED,
                           per_line=True, complete=True, obligation_file=files,
                           no_proof=frozenset(o.id for o in task.obligations if no_proof(o)))
        assumptions = [SINGLE_THREADED, NO_EARLIER_UB,
                       Assumption(kind="ikos-domain", detail=f"{domain} domain, --opt=none"),
                       *build_variant(args)]
        if disturbed:
            assumptions.append(Assumption(kind="further-run", detail=LOAD))
        for name in sorted(no_write):
            assumptions.append(Assumption(kind="havoc-call",
                                          detail=f"{name}: assumed to write no program memory"))
        if not task.cone.program_entry:
            assumptions.append(Assumption(kind="arbitrary-inputs",
                                          detail="parameters and non-const globals arbitrary"))
        out = []
        for o, d in zip(task.obligations, decisions, strict=True):
            ev = Evidence(engine=self.name, engine_version=version)
            if d.verdict is None:
                out.append(ObligationResult(o.id, Verdict.UNKNOWN, ev,
                                            [*assumptions, Assumption(
                                                kind="unknown-reason",
                                                detail="IKOS could not discharge it")]))
            else:
                out.append(ObligationResult(o.id, d.verdict, ev, list(assumptions)))
        return out


def parse_report(data: dict[str, Any]) -> tuple[list[Claim], str, set[str]]:
    """Claims, a soundness problem ("" if none) and the no-write functions
    whose ignored side effects were accepted."""
    functions = {f["id"]: f["name"] for f in data["functions"]}
    files = {f["id"]: f["path"] for f in data["files"]}
    statements = {s["id"]: s for s in data["statements"]}
    claims: list[Claim] = []
    no_write: set[str] = set()
    for rep in data["reports"]:
        kind_i = rep["kind"]
        if not 0 <= kind_i < len(CHECK_KINDS):
            return [], f"unknown check kind {kind_i}", set()
        kind = CHECK_KINDS[kind_i]
        status = _STATUS.get(rep["status"], Status.INCONCLUSIVE)
        st = statements[rep["statement_id"]]
        fname = functions.get(st["function_id"], "")
        path = files.get(st["file_id"]) or ""
        path = os.path.realpath(path) if path else ""
        if kind in _SOUNDNESS:
            if status is Status.PASS:
                continue
            info = rep.get("info") or {}
            callee = functions.get(info.get("fun_id"), "") if isinstance(info, dict) else ""
            if kind in _SIDE_EFFECT and callee and writes_nothing(callee):
                no_write.add(callee)
                continue
            where = f"{os.path.basename(path)}:{st['line']}" if path else "?"
            return [], f"{kind}{' (' + callee + ')' if callee else ''} at {where}", set()
        if kind not in _MAP:
            continue
        kinds, proves = _MAP[kind]
        claims.append(Claim(function=fname, file=path, line=int(st["line"] or 0), status=status,
                            kinds=kinds, proves=proves, message=kind))
    return claims, "", no_write
