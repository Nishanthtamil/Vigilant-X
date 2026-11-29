"""
vigilant/models.py
───────────────────
Core data model for the proof-first pipeline.

The verdict lattice below is binding (see CLAUDE.md). There are no other
statuses: no confidence scores, no "likely", no AI-assigned labels.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, Field


class Verdict(StrEnum):
    """The only statuses an obligation can have."""

    VERIFIED_BUG = "VERIFIED_BUG"          # replayed sanitizer crash, kind + location match
    CANDIDATE = "CANDIDATE"                # engine trace that has not replayed (hidden by default)
    PROVEN_SAFE = "PROVEN_SAFE"            # discharged by a sound engine; assumptions attached
    BOUNDED_SAFE = "BOUNDED_SAFE"          # no violation up to bound k; never "proven"
    UNKNOWN = "UNKNOWN"                    # timeout, unsupported construct, or not attempted
    API_PRECONDITION = "API_PRECONDITION"  # crashes only under public-API misuse (off by default)


class ObligationKind(StrEnum):
    """One kind per check site. Mirrors the obligation list in CLAUDE.md."""

    OUT_OF_BOUNDS = "out-of-bounds"
    NULL_DEREF = "null-deref"
    USE_AFTER_FREE = "use-after-free"
    DOUBLE_FREE = "double-free"
    MISMATCHED_DEALLOC = "mismatched-dealloc"
    SIGNED_OVERFLOW = "signed-overflow"
    INVALID_SHIFT = "invalid-shift"
    DIV_BY_ZERO = "div-by-zero"
    UNINIT_READ = "uninit-read"
    CONTRACT = "contract"


class SourceLocation(BaseModel):
    file: str            # repo-relative path
    line: int
    column: int = 0


class Assumption(BaseModel):
    """Something a verdict depends on. Always shown in reports."""

    kind: str            # e.g. "loop-bound", "havoc-call", "trusted-contract", "single-threaded"
    detail: str = ""


class TraceStep(BaseModel):
    location: SourceLocation
    message: str = ""


class Evidence(BaseModel):
    """What backs a verdict: which tool, which version, what it produced."""

    engine: str                                   # "ikos", "esbmc", "replay", ...
    engine_version: str = ""
    trace: list[TraceStep] = Field(default_factory=list)
    replay_test: str = ""                         # source of the crashing test (VERIFIED_BUG)
    sanitizer_output: str = ""
    bound: int | None = None                      # k, for BOUNDED_SAFE


class Finding(BaseModel):
    """The verdict on a single obligation."""

    obligation_id: str
    kind: ObligationKind
    function: str
    location: SourceLocation
    verdict: Verdict = Verdict.UNKNOWN
    message: str = ""
    assumptions: list[Assumption] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)


class CoverageSummary(BaseModel):
    """Verdict counts for a run. A run with no build has zero coverage."""

    build_available: bool = False
    counts: dict[Verdict, int] = Field(default_factory=dict)
    assumptions: list[Assumption] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)

    @property
    def total(self) -> int:
        return sum(self.counts.values())


# ─────────────────────────────────────────────────────────────────────────────
# Replay (stage 4)
# ─────────────────────────────────────────────────────────────────────────────


class ReplayTest(BaseModel):
    """A concrete test derived from an engine trace, compiled under sanitizers."""

    file_name: str = "repro.cpp"
    content: str
    extra_flags: list[str] = Field(default_factory=list)


class SandboxResult(BaseModel):
    crashed: bool = False
    crash_type: str = ""          # "heap-buffer-overflow", "use-after-free", ...
    sanitizer: str = ""           # "ASan", "UBSan", "MSan"
    crash_location: SourceLocation | None = None
    compiler: str = ""
    stack_trace: str = ""
    raw_output: str = ""
    compilation_error: str = ""
    infrastructure_error: str = ""


# ─────────────────────────────────────────────────────────────────────────────
# Report (stage 5)
# ─────────────────────────────────────────────────────────────────────────────


class PRContext(BaseModel):
    repo_path: str
    pr_number: int
    base_sha: str
    head_sha: str
    changed_files: list[str] = Field(default_factory=list)
    github_repo: str = ""  # "owner/repo"


class ReviewReport(BaseModel):
    pr_number: int
    github_repo: str
    head_sha: str = ""
    findings: list[Finding] = Field(default_factory=list)
    coverage: CoverageSummary = Field(default_factory=CoverageSummary)
    markdown_body: str = ""
    posted_comment_url: str = ""
