"""Baseline tool runners. Each runs a third-party tool as a separate process."""

from __future__ import annotations

from bench.runners.base import Runner
from bench.runners.clang_sa import ClangStaticAnalyzer
from bench.runners.codeql import CodeQL
from bench.runners.cppcheck import Cppcheck
from bench.runners.infer import Infer

RUNNERS: dict[str, type[Runner]] = {
    "cppcheck": Cppcheck,
    "csa": ClangStaticAnalyzer,
    "infer": Infer,
    "codeql": CodeQL,
}
VERIFIERS = ("esbmc",)
