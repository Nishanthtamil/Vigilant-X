"""Baseline tool runners. Each runs a third-party tool as a separate process."""

from __future__ import annotations

from bench.runners.base import Runner
from bench.runners.clang_sa import ClangStaticAnalyzer
from bench.runners.cppcheck import Cppcheck

RUNNERS: dict[str, type[Runner]] = {
    "cppcheck": Cppcheck,
    "csa": ClangStaticAnalyzer,
}

# Required by the Phase 0 gate but not wired up yet (tool not installed here).
PENDING = ("infer", "codeql", "esbmc")
