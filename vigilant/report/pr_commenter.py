"""
vigilant/report/pr_commenter.py
────────────────────────────────
Renders a ReviewReport as Markdown and posts it to a GitHub PR.

The body is built only from verdicts and evidence; nothing here is generated
by a model.
"""

from __future__ import annotations

import logging

from vigilant.config import get_settings
from vigilant.models import CoverageSummary, Finding, ReviewReport, Verdict

logger = logging.getLogger(__name__)


def coverage_line(cov: CoverageSummary) -> str:
    """e.g. '412 checks: 398 proven safe, 2 verified bugs, 12 unknown (assumptions: ...)'."""
    if not cov.build_available:
        return "**0% coverage: the project could not be built, so nothing was verified.**"
    labels = [
        (Verdict.PROVEN_SAFE, "proven safe"),
        (Verdict.BOUNDED_SAFE, "bounded safe"),
        (Verdict.VERIFIED_BUG, "verified bugs"),
        (Verdict.CANDIDATE, "unreplayed candidates"),
        (Verdict.API_PRECONDITION, "API preconditions"),
        (Verdict.UNKNOWN, "unknown"),
    ]
    parts = [f"{cov.counts[v]} {label}" for v, label in labels if cov.counts.get(v)]
    line = f"{cov.total} checks: " + (", ".join(parts) if parts else "none")
    if cov.assumptions:
        line += " (assumptions: " + "; ".join(
            f"{a.kind}: {a.detail}" if a.detail else a.kind for a in cov.assumptions
        ) + ")"
    return line


def render_markdown(report: ReviewReport, show_candidates: bool = False) -> str:
    shown = {Verdict.VERIFIED_BUG} | ({Verdict.CANDIDATE} if show_candidates else set())
    lines = ["## Vigilant-X", "", coverage_line(report.coverage), ""]
    lines += [f"> {n}" for n in report.coverage.notes]
    for f in (f for f in report.findings if f.verdict in shown):
        lines += _render_finding(f)
    return "\n".join(lines).rstrip() + "\n"


def _render_finding(f: Finding) -> list[str]:
    out = [
        f"### {f.verdict.value}: {f.kind.value} in `{f.function}`",
        f"`{f.location.file}:{f.location.line}` — {f.message}",
    ]
    if f.assumptions:
        out.append("Assumptions: " + "; ".join(a.kind for a in f.assumptions))
    for ev in f.evidence:
        if ev.replay_test:
            out += ["<details><summary>Crashing test</summary>", "", "```cpp",
                    ev.replay_test.rstrip(), "```", "</details>"]
    out.append("")
    return out


class PRCommenter:
    def __init__(self) -> None:
        self.settings = get_settings()

    def post(self, report: ReviewReport, dry_run: bool = False) -> ReviewReport:
        if not report.markdown_body:
            report.markdown_body = render_markdown(report, self.settings.show_candidates)
        if dry_run:
            print(report.markdown_body)
            report.posted_comment_url = "dry-run://no-post"
            return report
        if not self.settings.github_token:
            logger.error("PRCommenter: GITHUB_TOKEN not set; not posting.")
            return report
        try:
            from github import Github

            pr = Github(self.settings.github_token).get_repo(report.github_repo).get_pull(
                report.pr_number
            )
            pr.create_issue_comment(report.markdown_body)
            report.posted_comment_url = (
                f"https://github.com/{report.github_repo}/pull/{report.pr_number}"
            )
        except Exception as e:  # noqa: BLE001
            logger.error("PRCommenter: failed to post: %s", e)
        return report
