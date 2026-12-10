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


@app.command()
def obligations(
    compile_db: Path = typer.Option(..., "--compile-db", "-p",
                                    help="compile_commands.json or the directory holding it."),
    root: Path = typer.Option(Path("."), "--root", "-r", exists=True, file_okay=False,
                              help="Repository root: only functions under it are analysed."),
    store: Path | None = typer.Option(None, "--store", help="SQLite store to record the run in."),
    out: Path | None = typer.Option(None, "--out", help="Write obligations as JSON here."),
    revision: str = typer.Option("", "--revision", help="Commit being analysed (recorded)."),
    jobs: int = typer.Option(0, "--jobs", "-j", help="Parallel TUs (0 = all cores)."),
    timeout: float = typer.Option(120.0, "--timeout", help="Seconds per translation unit."),
) -> None:
    """Stages 1-2: build AST facts and the obligation set (no engines yet)."""
    from vigilant.frontend.compile_db import CompileDBError
    from vigilant.frontend.facts import FrontendError
    from vigilant.pipeline import analyze
    from vigilant.store.sqlite import Store

    try:
        analysis = analyze(compile_db, root, jobs=jobs or None, timeout_s=timeout)
    except (CompileDBError, FrontendError) as exc:
        typer.echo(f"error: {exc}", err=True)
        typer.echo("coverage: 0% (nothing was analysed)", err=True)
        raise typer.Exit(code=EXIT_INCOMPLETE) from exc

    summary = analysis.summary()
    for u in analysis.facts.units:
        if u.status.value != "ok":
            first = u.errors[0] if u.errors else ""
            typer.echo(f"NOT ANALYSED ({u.status.value}): {u.file}  {first}", err=True)
    typer.echo(json.dumps(summary, indent=2))

    if out:
        out.write_text(json.dumps([
            {"id": o.id, "kind": o.kind.value, "detail": o.detail, "function": o.function_name,
             "usr": o.function_usr, "function_hash": o.function_hash,
             "file": o.location.file, "line": o.location.line, "col": o.location.column}
            for o in analysis.obligations], indent=1))
    if store:
        with Store(store) as s:
            s.record_run(analysis.facts, analysis.obligations, revision,
                         {"clang": analysis.facts.clang_version, "vigilant-x": __version__},
                         analysis.set_hash)
    if not summary["coverage_complete"]:
        raise typer.Exit(code=EXIT_INCOMPLETE)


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
