"""vigilant/exceptions.py — Structured exceptions for CPG pipeline failures."""
from __future__ import annotations


class CPGBuildError(Exception):
    """
    Raised when a CPG backend is available but fails during execution.
    This is a recoverable error — clang-tidy fallback may succeed.
    """
    def __init__(
        self,
        tier: str,
        reason: str,
        stderr: str = "",
        recoverable: bool = True,
    ) -> None:
        self.tier = tier
        self.reason = reason
        self.stderr = stderr
        self.recoverable = recoverable
        super().__init__(f"CPG build failed ({tier}): {reason}")


class CPGUnavailableError(Exception):
    """
    Raised when NO CPG backend (Joern or clang-tidy) is available.
    Graph analysis is impossible. Deep Scan will compensate.
    This must NEVER be silently swallowed — it must reach the
    orchestrator so it can set cpg_summary.ingestion_mode = 'unavailable'.
    """
    def __init__(self, message: str = "") -> None:
        default = (
            "No CPG backend available. Joern is required for graph-based "
            "analysis.\n"
            "Install Joern: https://joern.io/docs/installation/\n"
            "Install clang-tidy for reduced C/C++ coverage: "
            "apt install clang-tidy\n"
            "Graph analysis will be skipped. Deep Scan (LLM-only) will "
            "still run and provide ~60%% coverage."
        )
        super().__init__(message or default)


class SandboxUnavailableError(Exception):
    """Raised when the Docker sandbox image is not found on the host."""
    pass


class Neo4jUnavailableError(Exception):
    """Raised when Neo4j connection cannot be established."""
    pass
