"""Phase 2: compile command -> engine arguments (engines/flags.py).

An argument that can change program semantics must be passed on or rejected,
never dropped (CLAUDE.md rule 3).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from vigilant.engines.flags import tool_args
from vigilant.frontend.compile_db import CompileUnit


def _args(*argv: str, file: str = "src/a.c") -> CompileUnit:
    return CompileUnit(file=Path("/p") / file, directory=Path("/p"), arguments=("cc", *argv))


def test_preprocessor_flags_are_kept_in_order_both_spellings() -> None:
    t = tool_args(_args("-DX=1", "-D", "Y", "-Iinc", "-I", "/abs", "-isystem", "sys",
                        "-include", "cfg.h", "-UZ", "-c", "src/a.c"))
    assert t.ok
    assert t.preprocessor == ["-DX=1", "-D", "Y", "-Iinc", "-I", "/abs", "-isystem", "sys",
                              "-include", "cfg.h", "-UZ"]


def test_semantics_free_flags_are_dropped() -> None:
    t = tool_args(_args("-O2", "-g3", "-Wall", "-w", "-Werror", "-fPIC", "-pipe", "-MD", "-MF",
                        "dep.d", "-o", "a.o", "-ofoo.o", "-fsanitize=address", "-march=native",
                        "-fdiagnostics-color=always", "-c", "src/a.c"))
    assert t.ok, t.rejected
    assert t.preprocessor == []


def test_std_word_size_and_language() -> None:
    t = tool_args(_args("-std=gnu99", "-m32", "-c", "src/a.c"))
    assert (t.std, t.word_size, t.language) == ("gnu99", 32, "c")
    assert tool_args(_args("-c", "src/a.cpp", file="src/a.cpp")).language == "c++"
    assert tool_args(_args("-x", "c++", "-c", "src/a.c")).language == "c++"


def test_the_source_file_itself_is_not_an_argument() -> None:
    assert tool_args(_args("-c", "src/a.c")).ok
    assert tool_args(_args("-c", "/p/src/a.c")).ok


@pytest.mark.parametrize("flag", ["-fwrapv", "-fno-strict-aliasing", "-ffast-math",
                                  "-funsigned-char", "-fshort-enums",
                                  "-fno-delete-null-pointer-checks", "other.c"])
def test_unknown_or_semantic_flags_are_rejected(flag: str) -> None:
    t = tool_args(_args(flag, "-c", "src/a.c"))
    assert not t.ok
    assert t.rejected == [flag]
