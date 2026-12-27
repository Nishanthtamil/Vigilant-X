"""Phase 2: reading engine output (engines/esbmc.py, engines/ikos.py).

Fixtures in tests/data/{esbmc,ikos}/ are real output of ESBMC 8.8.0 and
IKOS 3.5 (vigilant-x:dev image) on the .c files next to them, captured
2026-12-23. Regenerate them when an engine version is bumped.
"""

from __future__ import annotations

import copy
import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from vigilant.engines.claims import ALL_KINDS, Claim, Status
from vigilant.engines.esbmc import (
    HARNESS,
    harness_source,
    kinds_of,
    mark_foreign,
    mark_past_bound,
    parse_output,
    violates,
)
from vigilant.engines.flags import has_line_directives
from vigilant.engines.ikos import CHECK_KINDS, no_proof, parse_report
from vigilant.frontend.facts import GlobalVar
from vigilant.models import ObligationKind as K

from .engine_helpers import DATA, cone, function, obligation, task


def _esbmc(name: str) -> str:
    return (DATA / "esbmc" / f"{name}.out").read_text()


def _ikos(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((DATA / "ikos" / f"{name}.json").read_text())
    return data


# ESBMC -----------------------------------------------------------------------------------

def test_esbmc_failed_run_reads_every_property() -> None:
    result, claims, unwinding = parse_output(_esbmc("bug"))
    assert result == "failed" and not unwinding
    assert [(c.function, c.line, c.status) for c in claims] == [
        ("f", 5, Status.FAIL), ("f", 6, Status.FAIL), ("f", 6, Status.FAIL),
        ("f", 6, Status.FAIL)]
    assert [c.kinds for c in claims] == [frozenset({K.SIGNED_OVERFLOW})] * 2 + [
        frozenset({K.OUT_OF_BOUNDS})] * 2


def test_esbmc_successful_run() -> None:
    result, claims, unwinding = parse_output(_esbmc("safe"))
    assert result == "successful" and not unwinding
    assert {(c.function, c.line, c.status) for c in claims} == {("g", 4, Status.PASS)}


def test_esbmc_unwinding_assertion_is_not_a_claim_but_marks_the_run_incomplete() -> None:
    result, claims, unwinding = parse_output(_esbmc("loop"))
    assert result == "failed" and unwinding
    assert all(c.status is Status.PASS for c in claims) and len(claims) == 2


def test_esbmc_memory_messages_map_to_kinds() -> None:
    _, claims, _ = parse_output(_esbmc("mem"))
    by_msg = {c.message: c.kinds for c in claims}
    assert by_msg["dereference failure: NULL pointer"] == {K.NULL_DEREF}
    assert by_msg["dereference failure: invalidated dynamic object freed"] >= {
        K.USE_AFTER_FREE, K.DOUBLE_FREE}
    assert by_msg["undefined behavior on shift operation shl"] == {K.INVALID_SHIFT}
    # Generic dereference failures stand for every memory kind.
    assert by_msg["dereference failure: invalid pointer"] >= {
        K.NULL_DEREF, K.OUT_OF_BOUNDS, K.USE_AFTER_FREE}


def test_esbmc_padded_line_numbers_are_read() -> None:
    # ESBMC right-aligns line numbers when their widths differ.
    out = ("** Results:\n/w/t.c, function f\n"
           "  PASSED       [f.assertion.1]                line  17  dereference failure: x\n"
           "/esbmc-vfs/libc/library/stdlib.c, function calloc\n"
           "  PASSED       [calloc.division-by-zero.1]    line 112  division by zero\n\n"
           "** 0 of 2 properties failed, 2 passed\n\nVERIFICATION SUCCESSFUL\n")
    result, claims, _ = parse_output(out)
    assert result == "successful"
    assert [(c.function, c.line) for c in claims] == [("f", 17), ("calloc", 112)]


def test_esbmc_left_shift_overflow_is_a_shift_obligation() -> None:
    assert kinds_of("arithmetic overflow on shl") == {K.INVALID_SHIFT}
    assert kinds_of("arithmetic overflow on add") == {K.SIGNED_OVERFLOW}


def test_esbmc_claims_outside_the_cone_are_foreign() -> None:
    fn = function("f")
    t = task(fn, (), the_cone=cone(fn.usr, "c:a.c@F@helper", external=("memcpy",)))
    claims = [Claim(function=n, file="", line=1, status=Status.FAIL, kinds=ALL_KINDS)
              for n in ("f", "helper", "memcpy", HARNESS)]
    assert [c.foreign for c in mark_foreign(claims, t)] == [False, False, True, True]


@pytest.mark.parametrize(("kind", "detail", "want"), [
    (K.OUT_OF_BOUNDS, "call:strcpy", True), (K.OUT_OF_BOUNDS, "call:strlen", True),
    (K.OUT_OF_BOUNDS, "call:memcpy", False), (K.OUT_OF_BOUNDS, "subscript", False),
    (K.NULL_DEREF, "call:strcpy", False), (K.INVALID_SHIFT, "<<", True),
    (K.INVALID_SHIFT, ">>", False),
])
def test_ikos_obligations_it_only_partly_checks(kind: K, detail: str, want: bool) -> None:
    o = replace(obligation("o", kind, 1), detail=detail)
    assert no_proof(o) is want


@pytest.mark.parametrize(("text", "want"), [
    ("int x;\n#line 5\nint y;\n", True), ('# 1 "a.c"\nint x;\n', True),
    ("#include <a.h>\n#define N 3\nint x;\n", False),
])
def test_ikos_line_directives_are_noticed(tmp_path: Path, text: str, want: bool) -> None:
    f = tmp_path / "a.c"
    f.write_text(text)
    assert has_line_directives({str(f)}) is want


def test_esbmc_expired_stack_pointer_is_a_use_after_free_only() -> None:
    msg = "dereference failure: accessed expired variable pointer `a'"
    assert violates(msg) == {K.USE_AFTER_FREE}
    assert kinds_of(msg) >= {K.NULL_DEREF, K.OUT_OF_BOUNDS}   # still voids their safe verdicts
    assert violates("dereference failure: invalid pointer") is None


def test_esbmc_failures_that_vanish_when_paths_are_cut_are_past_the_bound() -> None:
    def c(line: int, status: Status) -> Claim:
        return Claim(function="f", file="", line=line, status=status, kinds=ALL_KINDS)
    full = [c(1, Status.FAIL), c(2, Status.FAIL), c(3, Status.PASS)]
    cut = [c(1, Status.FAIL), c(2, Status.PASS), c(3, Status.PASS)]
    assert [x.past_bound for x in mark_past_bound(full, cut)] == [False, True, False]


def test_esbmc_unknown_message_stands_for_every_kind() -> None:
    assert kinds_of("something new in ESBMC 9") == ALL_KINDS


@pytest.mark.parametrize("text", [
    "",                                                     # crash, no output
    "ERROR: PARSING ERROR\n",
    "Timed out\n",
])
def test_esbmc_no_verdict(text: str) -> None:
    assert parse_output(text) == ("", [], False)


def test_esbmc_property_count_mismatch_is_no_verdict() -> None:
    # A property line we could not read must not let the rest pass as a proof.
    out = _esbmc("safe").replace("** 0 of 2 properties failed", "** 0 of 3 properties failed")
    assert parse_output(out) == ("", [], False)


def test_esbmc_failed_without_a_count_is_no_verdict() -> None:
    out = "\n".join(ln for ln in _esbmc("bug").splitlines() if "properties failed" not in ln)
    assert parse_output(out) == ("", [], False)


def test_harness_havocs_globals_and_declares_parameters() -> None:
    g = GlobalVar(usr="c:@g", name="g", type="int", is_const=False)
    fn = function("f")
    fn = fn.__class__(**{**fn.__dict__, "params": ("int __vx_p0", "char *__vx_p1")})
    the_cone = cone(fn.usr)
    the_cone = the_cone.__class__(**{**the_cone.__dict__, "globals": (g,)})
    src = harness_source(task(fn, (), the_cone=the_cone))
    assert src is not None
    assert f"void {HARNESS}(void) {{" in src
    assert "__typeof__(g)" in src
    assert "int __vx_p0;" in src and "char *__vx_p1;" in src
    assert "(void)f(__vx_p0, __vx_p1);" in src


def test_no_harness_when_a_parameter_cannot_be_declared() -> None:
    fn = function("f")
    fn = fn.__class__(**{**fn.__dict__, "params": ("int __vx_p0", "")})
    assert harness_source(task(fn, ())) is None


# IKOS ------------------------------------------------------------------------------------

def test_ikos_reads_real_report() -> None:
    claims, poison, no_write = parse_report(_ikos("bug"))
    assert poison == "" and no_write == set()
    f = [c for c in claims if c.function == "f"]
    assert {c.file for c in f} == {"/w/bug.c"}
    # line 6: `return a[i] + s;` with i arbitrary
    assert any(c.line == 6 and c.status is Status.WARN and c.proves is K.OUT_OF_BOUNDS
               for c in f)
    # line 5: `x + 1` may overflow
    assert any(c.line == 5 and c.status is Status.WARN and c.proves is K.SIGNED_OVERFLOW
               for c in f)


def test_ikos_unknown_memory_access_proves_nothing() -> None:
    claims, _, _ = parse_report(_ikos("mem"))
    uma = [c for c in claims if c.message == "unknown-memory-access"]
    assert uma and all(c.proves is None for c in uma)


def _with_report(kind: str, status: int, info: dict[str, Any] | None = None) -> dict[str, Any]:
    data = copy.deepcopy(_ikos("safe"))
    data["reports"].append({"kind": CHECK_KINDS.index(kind), "status": status,
                            "statement_id": data["statements"][0]["id"],
                            "call_context_ids": [0], "operands": None, "info": info})
    return data


@pytest.mark.parametrize("kind", ["ignored-store", "ignored-free", "recursive-function-call",
                                  "function-call-inline-asm", "unknown-function-call-pointer"])
def test_ikos_soundness_warning_poisons_the_whole_run(kind: str) -> None:
    claims, poison, _ = parse_report(_with_report(kind, 1))
    assert claims == [] and poison.startswith(kind)


def test_ikos_passing_soundness_check_is_harmless() -> None:
    _, poison, _ = parse_report(_with_report("ignored-store", 0))
    assert poison == ""


def test_ikos_ignored_side_effect_of_a_no_write_function_is_accepted() -> None:
    data = _with_report("ignored-call-side-effect", 1, {"fun_id": 9999})
    data["functions"].append({"id": 9999, "name": "printf", "demangled": None,
                              "definition": False, "file_id": 0, "line": 0})
    _, poison, no_write = parse_report(data)
    assert poison == "" and no_write == {"printf"}


def test_ikos_ignored_side_effect_of_any_other_function_poisons() -> None:
    data = _with_report("ignored-call-side-effect", 1, {"fun_id": 9999})
    data["functions"].append({"id": 9999, "name": "read", "demangled": None,
                              "definition": False, "file_id": 0, "line": 0})
    _, poison, _ = parse_report(data)
    assert "read" in poison


def test_ikos_unknown_check_kind_poisons() -> None:
    data = copy.deepcopy(_ikos("safe"))
    data["reports"][0]["kind"] = len(CHECK_KINDS)
    claims, poison, _ = parse_report(data)
    assert claims == [] and "unknown check kind" in poison


def test_esbmc_version_match_ignores_only_the_platform_suffix() -> None:
    from vigilant.engines.esbmc import supported
    assert supported("ESBMC version 8.8.0 64-bit x86_64 linux")   # real 8.8.0 output
    assert supported("ESBMC version 8.8.0")
    assert not supported("ESBMC version 8.8.01")
    assert not supported("ESBMC version 8.8.1 64-bit x86_64 linux")
    assert not supported("unavailable")


def test_a_model_that_gives_up_voids_every_kind() -> None:
    """Regression: it fails as a null dereference, and `scanf("%s", a)` was in bounds."""
    out = ("  FAILED       [vx_give_up.null-pointer-dereference.1]  line 37  "
           "dereference failure: NULL pointer\n** 1 of 1 properties failed\nVERIFICATION FAILED\n")
    _, claims, _ = parse_output(out)
    assert claims[0].kinds == ALL_KINDS
