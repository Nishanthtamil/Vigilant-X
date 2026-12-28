"""Phase 2: compile command -> engine arguments (engines/flags.py).

An argument that can change program semantics must be passed on or rejected,
never dropped (CLAUDE.md rule 3).
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from vigilant.engines.flags import CC, build_variant, compiled_args, macro_header, tool_args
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


def test_sanitizer_coverage_is_rejected() -> None:
    assert not tool_args(_args("-fsanitize-coverage=edge", "-c", "src/a.c")).ok


def _real(tmp_path: Path, *argv: str) -> CompileUnit:
    return CompileUnit(file=tmp_path / "a.c", directory=tmp_path, arguments=("cc", *argv, "a.c"))


needs_clang = pytest.mark.skipif(not shutil.which(CC), reason=f"needs {CC}")


@needs_clang
def test_macros_of_dropped_flags_are_passed_on(tmp_path: Path) -> None:
    t = compiled_args(_real(tmp_path, "-O2", "-std=c89", "-pthread", "-Wp,-DW=3,-MMD,x.d", "-Iinc",
                            "-DX", "-D", "F(a)=a + 1", "-DY=1", "-UY", "-o", "a.o", "-c"))
    assert t.ok, t.rejected
    assert {"-D__OPTIMIZE__=1", "-U__NO_INLINE__", "-U__STDC_VERSION__", "-D_REENTRANT=1", "-DW=3",
            "-DX=1", "-DF(a)=a + 1"} <= set(t.preprocessor)
    assert not [a for a in t.preprocessor if a.startswith("-DY") or a.startswith("-UY")]
    assert t.preprocessor[-1] == "-Iinc"
    assert list(tmp_path.iterdir()) == []       # neither a.o nor x.d


@needs_clang
def test_no_macro_differs_without_flags(tmp_path: Path) -> None:
    assert compiled_args(_real(tmp_path, "-Wall", "-g", "-c")).preprocessor == []


@needs_clang
def test_fortify_and_sanitizers_are_left_out_and_reported(tmp_path: Path) -> None:
    t = compiled_args(_real(tmp_path, "-O2", "-D_FORTIFY_SOURCE=2", "-fsanitize=address", "-c"))
    assert not [a for a in t.preprocessor if "FORTIFY" in a]
    assert "-fsanitize and _FORTIFY_SOURCE" in build_variant(t)[0].detail
    assert build_variant(compiled_args(_real(tmp_path, "-O2", "-c"))) == []


@needs_clang
def test_a_command_the_compiler_refuses_is_rejected(tmp_path: Path) -> None:
    assert not compiled_args(_real(tmp_path, "-std=nonsense", "-c")).ok


def test_macro_header() -> None:
    text, rest = macro_header(["-UA", "-DB=1 = 2", "-DF(x)=x", "-DE=", "-I/x", "-include", "c.h"])
    assert text == "#undef A\n#define B 1 = 2\n#define F(x) x\n#define E \n"
    assert rest == ["-I/x", "-include", "c.h"]
