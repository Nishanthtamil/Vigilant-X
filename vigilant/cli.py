"""
vigilant/cli.py
────────────────
Typer CLI entry point.

Phase 0 status: the frontend and engines are not built yet, so `review`
verifies nothing. It says so loudly (0% coverage) instead of guessing.

Exit codes: 0 = every check proven/bounded safe, 1 = verified bugs,
3 = incomplete coverage (UNKNOWN checks or no build).
"""

from __future__ import annotations

import json
from pathlib import Path

import typer

from vigilant import __version__
from vigilant.config import get_settings
from vigilant.models import CoverageSummary, Finding, ReviewReport, Verdict
from vigilant.report.pr_commenter import PRCommenter, render_markdown
from vigilant.report.sarif_writer import write_sarif

app = typer.Typer(
    name="vigilant-x",
    help="Vigilant-X — proof-first verifier for C/C++.",
    add_completion=False,
    no_args_is_help=True,
)

EXIT_CLEAN, EXIT_BUGS, EXIT_INCOMPLETE = 0, 1, 3


@app.command()
def version() -> None:
    """Print the version and exit."""
    typer.echo(f"vigilant-x v{__version__}")


@app.command()
def review(
    repo: Path = typer.Option(Path("."), "--repo", "-r", exists=True, file_okay=False),
    compile_db: Path | None = typer.Option(
        None, "--compile-db", help="Path to compile_commands.json (default: <repo>/build or root)."
    ),
    pr_number: int = typer.Option(0, "--pr-number", "-n"),
    head_sha: str = typer.Option("", "--head-sha"),
    github_repo: str = typer.Option("", "--github-repo", "-g", envvar="GITHUB_REPO"),
    sarif: Path = typer.Option(Path("vigilant-results.sarif"), "--sarif"),
    output_json: Path | None = typer.Option(None, "--output-json"),
    dry_run: bool = typer.Option(True, "--dry-run/--post"),
) -> None:
    """Verify a C/C++ repo. Requires compile_commands.json."""
    settings = get_settings()
    db = compile_db or _find_compile_db(repo)
    coverage = CoverageSummary(build_available=False)
    findings: list[Finding] = []

    if db is None:
        coverage.notes.append(
            "No compile_commands.json found. Generate one with CMake "
            "(-DCMAKE_EXPORT_COMPILE_COMMANDS=ON) or Bear, then pass --compile-db."
        )
    else:
        coverage.notes.append(
            f"Found {db}, but the frontend and engines are not implemented yet "
            "(Phase 0). Nothing was verified."
        )

    report = ReviewReport(
        pr_number=pr_number,
        github_repo=github_repo or settings.github_repo,
        head_sha=head_sha,
        findings=findings,
        coverage=coverage,
    )
    report.markdown_body = render_markdown(report, settings.show_candidates)
    write_sarif(findings, coverage, sarif, repo_root=str(repo.resolve()),
                show_candidates=settings.show_candidates,
                show_api_preconditions=settings.show_api_preconditions)
    PRCommenter().post(report, dry_run=dry_run or pr_number == 0)
    if output_json:
        output_json.write_text(json.dumps(report.model_dump(mode="json"), indent=2))

    raise typer.Exit(code=exit_code(report))


def exit_code(report: ReviewReport) -> int:
    if any(f.verdict is Verdict.VERIFIED_BUG for f in report.findings):
        return EXIT_BUGS
    if not report.coverage.build_available or report.coverage.counts.get(Verdict.UNKNOWN):
        return EXIT_INCOMPLETE
    return EXIT_CLEAN


def _find_compile_db(repo: Path) -> Path | None:
    for rel in ("compile_commands.json", "build/compile_commands.json"):
        if (repo / rel).is_file():
            return repo / rel
    return None


if __name__ == "__main__":
    app()
