"""Sanitizer output parsing (pure) plus one Docker integration test."""

from __future__ import annotations

from pathlib import Path

import pytest

from vigilant.models import ObligationKind, ReplayTest
from vigilant.replay.sandbox import SandboxRunner, compile_matrix, parse_output

ASAN = """==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000090
WRITE of size 1 at 0x602000000090 thread T0
    #0 0x55d in main /workspace/build/repro.cpp:7:14
    #1 0x7f1 in __libc_start_main
SUMMARY: AddressSanitizer: heap-buffer-overflow /workspace/build/repro.cpp:7:14 in main
"""

UBSAN = "src/math.c:12:9: runtime error: signed integer overflow: 2147483647 + 1\n" \
        "SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior src/math.c:12:9\n"


def test_parse_asan_heap_overflow() -> None:
    r = parse_output(ASAN, "clang++")
    assert r.crashed and r.crash_type == "heap-buffer-overflow" and r.sanitizer == "ASan"
    assert r.crash_location is not None
    assert (r.crash_location.file, r.crash_location.line) == ("/workspace/build/repro.cpp", 7)


def test_parse_ubsan_signed_overflow() -> None:
    r = parse_output(UBSAN, "g++")
    assert r.crashed and r.crash_type == "signed-integer-overflow" and r.sanitizer == "UBSan"
    assert r.crash_location is not None
    assert (r.crash_location.file, r.crash_location.line) == ("src/math.c", 12)


def test_parse_compile_error_is_not_a_crash() -> None:
    r = parse_output("repro.cpp:3:1: error: expected ';'", "clang++")
    assert not r.crashed and r.compilation_error


def test_parse_clean_run() -> None:
    r = parse_output("ok\n", "clang++")
    assert not r.crashed and not r.compilation_error


def test_matrix_uses_clang_and_gcc_except_msan() -> None:
    assert [c for c, _ in compile_matrix(ObligationKind.OUT_OF_BOUNDS)] == ["clang++", "g++"]
    assert [c for c, _ in compile_matrix(ObligationKind.UNINIT_READ)] == ["clang++"]


@pytest.mark.integration
def test_sandbox_replays_heap_overflow(tmp_path: Path) -> None:
    runner = SandboxRunner(repo_path=tmp_path)
    if not runner.available:
        pytest.skip("sandbox image not available")
    src = (Path(__file__).parent / "data" / "heap_overflow.cpp").read_text()
    results = runner.run(ReplayTest(content=src), ObligationKind.OUT_OF_BOUNDS)
    # Every compiler either reproduces the crash or reports an infra error
    # (e.g. compiler missing from an old image). Never a silent "no crash".
    for r in results:
        assert (r.crashed and r.crash_type == "heap-buffer-overflow") or r.infrastructure_error
    assert any(r.crashed for r in results)
