"""Phase 3: a crash verifies an obligation only on kind + function + file + line."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from vigilant.frontend.compile_db import CompileUnit
from vigilant.models import ObligationKind as K
from vigilant.replay.crash import Crash, match, parse_crash, unplaced
from vigilant.replay.runner import (
    Program,
    absolute_preprocessor,
    missing_args,
    reached_missing,
    shim_source,
)
from vigilant.replay.search import read_testcases

from .engine_helpers import function, obligation


def _asan(what: str, frames: str, extra: str = "") -> str:
    return (f"==1==ERROR: AddressSanitizer: {what} on address 0x502000000014 at pc 0x55 bp 0x7f\n"
            f"READ of size 1 at 0x502000000014 thread T0\n{frames}\n{extra}\n"
            "SUMMARY: AddressSanitizer: x\n")


def test_innermost_project_frame_is_the_location(tmp_path: Path) -> None:
    out = _asan("heap-buffer-overflow",
                "    #0 0x5a in __interceptor_memcpy /usr/lib/asan/memintrinsics.cpp:22:3\n"
                f"    #1 0x5b in copy {tmp_path}/a.c:7:14\n"
                f"    #2 0x5c in main {tmp_path}/a.c:20:3\n")
    assert parse_crash(out, tmp_path) == Crash(K.OUT_OF_BOUNDS, "copy", f"{tmp_path}/a.c", 7,
                                               "heap-buffer-overflow")


def test_only_the_faulting_stack_is_used(tmp_path: Path) -> None:
    # No project frame in the access stack: the allocation stack must not stand in for it.
    out = _asan("heap-use-after-free", "    #0 0x5a in strlen (/lib/libc.so.6+0x1)\n",
                f"freed by thread T0 here:\n    #0 0x5b in f {tmp_path}/a.c:9:3\n")
    assert parse_crash(out, tmp_path) is None


@pytest.mark.parametrize(("msg", "kind"), [
    ("signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'",
     K.SIGNED_OVERFLOW),
    ("division of -2147483648 by -1 cannot be represented in type 'int'", K.SIGNED_OVERFLOW),
    ("left shift of 1 by 31 places cannot be represented in type 'int'", K.INVALID_SHIFT),
    ("division by zero", K.DIV_BY_ZERO),
    ("index 5 out of bounds for type 'int[4]'", K.OUT_OF_BOUNDS),
    ("load of null pointer of type 'int'", K.NULL_DEREF),
])
def test_ubsan_kinds(tmp_path: Path, msg: str, kind: K) -> None:
    f = f"{tmp_path}/a.c"
    c = parse_crash(f"{f}:5:9: runtime error: {msg}\n    #0 0x5 in f {f}:5:9\n", tmp_path)
    assert c is not None and (c.kind, c.function, c.line) == (kind, "f", 5)


def test_segv_is_a_null_dereference_only_on_the_zero_page(tmp_path: Path) -> None:
    frames = f"    #0 0x5a in f {tmp_path}/a.c:3:3\n"
    wild = "AddressSanitizer:DEADLYSIGNAL\n" + _asan("SEGV", frames)
    assert parse_crash(wild, tmp_path) is None
    null = _asan("SEGV", "==1==Hint: address points to the zero page.\n" + frames)
    c = parse_crash(null, tmp_path)
    assert c is not None and c.kind is K.NULL_DEREF


@pytest.mark.parametrize("text", [
    "", "ok\n", "AddressSanitizer: stack-overflow",
    "==1==ERROR: AddressSanitizer: stack-overflow on address 0x7f\n    #0 0x5 in f /x/a.c:1:1\n",
    "==1==ERROR: AddressSanitizer: memcpy-param-overlap: memory ranges overlap\n",
])
def test_anything_else_verifies_nothing(tmp_path: Path, text: str) -> None:
    assert parse_crash(text.replace("/x", str(tmp_path)), tmp_path) is None


def test_match_needs_kind_function_file_and_line(tmp_path: Path) -> None:
    fn = function("f")
    o = obligation("o", K.OUT_OF_BOUNDS, 7, fn=fn)
    crash = Crash(K.OUT_OF_BOUNDS, "f", f"{tmp_path}/a.c", 7, "")
    assert match(crash, [o], tmp_path) is o
    for wrong in (replace(crash, kind=K.NULL_DEREF), replace(crash, function="g"),
                  replace(crash, file=f"{tmp_path}/b.c"), replace(crash, line=8)):
        assert match(wrong, [o], tmp_path) is None


def test_one_crash_verifies_one_obligation(tmp_path: Path) -> None:
    obls = [obligation("b", K.OUT_OF_BOUNDS, 7, col=9), obligation("a", K.OUT_OF_BOUNDS, 7, col=3)]
    m = match(Crash(K.OUT_OF_BOUNDS, "f", f"{tmp_path}/a.c", 7, ""), obls, tmp_path)
    assert m is not None and m.id == "a"


def test_shim_returns_inputs_in_order_and_rejects_non_integers() -> None:
    src = shim_source(("47", "-1"))
    assert "{47ull, 18446744073709551615ull}" in src and "vx_next < 2u" in src
    assert "vx_next < 0u" in shim_source(())
    for bad in ("1.5", "0); system(\"x\"", str(2**64), ""):
        with pytest.raises(ValueError, match="unsupported input"):
            shim_source((bad,))


def test_testcases_are_read_in_counterexample_order_without_duplicates(tmp_path: Path) -> None:
    for i, v in ((10, "3"), (2, "1"), (3, "1")):
        (tmp_path / f"testcase-base-k8-{i}.xml").write_text(
            f"<testcase>\n<input>{v}</input>\n<input>-2</input>\n</testcase>")
    (tmp_path / "metadata.xml").write_text("<test-metadata/>")
    assert read_testcases(tmp_path) == [("1", "-2"), ("3", "-2")]


def test_include_paths_become_absolute(tmp_path: Path) -> None:
    u = CompileUnit(file=tmp_path / "a.c", directory=tmp_path, arguments=())
    assert absolute_preprocessor(u, ["-Iinc", "-isystem", "../sys", "-DX=1"]) == [
        f"-I{tmp_path}/inc", "-isystem", f"{tmp_path.parent}/sys", "-DX=1"]


def test_nothing_runs_outside_a_sandbox(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VIGILANT_SANDBOX", raising=False)
    runs = Program([], tmp_path, tmp_path).run(())
    assert [r.crash for r in runs] == [None] and "not in a sandbox" in runs[0].error


def test_a_crash_at_a_missing_symbol_is_recognised() -> None:
    names = ["f", "g"]
    assert missing_args(names) == ["-Wl,--defsym=f=0x70000000", "-Wl,--defsym=g=0x70010000"]
    segv = "ERROR: AddressSanitizer: SEGV on unknown address 0x{} (pc 0x{} bp 0x7f"
    assert reached_missing(segv.format("000070010004", "000000401000"), names) == "g"   # read
    assert reached_missing(segv.format("000070000000", "000070000000"), names) == "f"   # call
    for address in ("000000000000", "000070020000", "602000000010"):
        assert reached_missing(segv.format(address, "000000401000"), names) == ""
    assert reached_missing("", names) == ""


def test_a_crash_without_a_kind_is_still_described(tmp_path: Path) -> None:
    wild = _asan("SEGV", f"    #0 0x5a in f {tmp_path}/a.c:3:3\n")
    assert parse_crash(wild, tmp_path) is None and unplaced(wild) == "SEGV in f a.c:3"
    assert unplaced("all fine\n") == ""
