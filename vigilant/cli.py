"""
vigilant/cli.py
────────────────
Typer CLI entry point.

`obligations` runs stages 1-2, `verify` stages 1-4 (replay needs a
sandbox). `review` is not wired to them yet: it verifies nothing and
says so loudly (0% coverage) instead of guessing.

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


@app.command(name="verify")
def verify_cmd(
    compile_db: Path = typer.Option(..., "--compile-db", "-p",
                                    help="compile_commands.json or the directory holding it."),
    root: Path = typer.Option(Path("."), "--root", "-r", exists=True, file_okay=False,
                              help="Repository root: only functions under it are analysed."),
    store: Path | None = typer.Option(None, "--store",
                                      help="SQLite store: records the run, caches verdicts."),
    out: Path | None = typer.Option(None, "--out", help="Write verdicts as JSON here."),
    function: list[str] = typer.Option([], "--function", "-f",
                                       help="Only verify functions with this name (repeatable)."),
    revision: str = typer.Option("", "--revision", help="Commit being analysed (recorded)."),
    since: str = typer.Option("", "--since", help="PR mode: only functions affected by the "
                              "changes since this revision, which --store must hold a run of."),
    jobs: int = typer.Option(0, "--jobs", "-j", help="Parallel workers (0 = one per "
                             "core). More make time limits depend on the load."),
    timeout: float = typer.Option(120.0, "--timeout", help="Frontend seconds per TU."),
    t0_budget: float = typer.Option(10.0, "--t0-budget", help="IKOS seconds per function. Half of "
                                   "it must do when nothing else runs."),
    t1_budget: float = typer.Option(60.0, "--t1-budget", help="ESBMC seconds per function, for two "
                                   "runs. Half of it must do when nothing else runs."),
    ikos: str = typer.Option("ikos", "--ikos", help="IKOS binary."),
    clang: str = typer.Option("clang-14", "--clang", help="Clang for IKOS's LLVM bitcode."),
    esbmc: str = typer.Option("esbmc", "--esbmc", help="ESBMC binary."),
    unwind: int = typer.Option(8, "--unwind", help="ESBMC loop unwinding bound."),
    show_candidates: bool = typer.Option(False, "--show-candidates",
                                         help="Include unreplayed engine traces."),
    closed_program: bool = typer.Option(
        False, "--closed-program", help="The compile database is the whole program: nothing "
        "else calls its functions. Recorded as an assumption."),
    contracts: Path = typer.Option(None, "--contracts", exists=True, dir_okay=False,
                                   help="TOML file with what callbacks promise "
                                        "(contracts/callbacks.py). Checks that rest on a "
                                        "promise nobody could check are counted apart."),
    caller_levels: int = typer.Option(3, "--caller-levels",
                                      help="Caller levels to climb for undecided checks."),
    preconditions: bool = typer.Option(
        True, "--preconditions/--no-preconditions", help="Also judge public functions on valid "
        "pointer arguments. Reported apart; changes no verdict."),
    replay: bool = typer.Option(True, "--replay/--no-replay",
                                help="Run the program from main under sanitizers to confirm "
                                     "bugs. Only in a sandbox (the Docker image)."),
    replay_budget: float = typer.Option(60.0, "--replay-budget",
                                        help="Seconds per search: ESBMC from main per bound, "
                                             "libFuzzer from a fuzz target per round."),
    fuzz_runs: int = typer.Option(500_000, "--fuzz-runs", help="Inputs libFuzzer tries per "
                                  "round on each LLVMFuzzerTestOneInput in the project."),
    seeds: list[Path] = typer.Option([], "--seeds", exists=True, file_okay=False,
                                     help="Directory of sample inputs for the fuzz targets, "
                                          "besides <target>_seed_corpus/. Repeatable."),
) -> None:
    """Stages 1-4: obligations, IKOS (T0) and ESBMC (T1) per function, then replay from
    main and from the project's fuzz targets.

    Exit 0 only if every obligation in scope is proven or bounded safe, 1 if a bug was
    verified, 3 otherwise.
    """
    from vigilant.contracts import callbacks as cb
    from vigilant.contracts.dirty import affected, fingerprints
    from vigilant.engines.base import default_jobs
    from vigilant.engines.esbmc import EsbmcEngine
    from vigilant.engines.ikos import IkosEngine
    from vigilant.frontend.compile_db import CompileDBError
    from vigilant.frontend.facts import FrontendError, Function
    from vigilant.obligations.model import Obligation
    from vigilant.pipeline import analyze
    from vigilant.replay.fuzz import fuzz, is_fuzz_target
    from vigilant.replay.runner import sandboxed
    from vigilant.replay.search import SearchResult, search
    from vigilant.store.sqlite import Store
    from vigilant.verify import render_summary, run

    if since and store is None:
        raise typer.BadParameter("--since needs --store")
    try:
        analysis = analyze(compile_db, root, jobs=jobs or None, timeout_s=timeout)
    except (CompileDBError, FrontendError) as exc:
        typer.echo(f"error: {exc}", err=True)
        typer.echo("coverage: 0% (nothing was analysed)", err=True)
        raise typer.Exit(code=EXIT_INCOMPLETE) from exc

    t0, t1 = IkosEngine(ikos, clang), EsbmcEngine(esbmc, unwind=unwind)
    names = set(function)
    workers = jobs or default_jobs()
    root = root.resolve()
    held = None
    if contracts is not None:
        try:
            held = cb.check(cb.load(contracts), analysis, root,
                            lambda source, unit: t1.prove_harness(source, unit, t1_budget),
                            closed=closed_program)
        except cb.ContractError as exc:
            raise typer.BadParameter(str(exc)) from exc
    if replay and not sandboxed():
        typer.echo("replay skipped: the analysed program only runs in a sandbox (use the "
                   "vigilant-x Docker image with --network none)", err=True)

    def replay_from(entry: Function, obls: list[Obligation]) -> SearchResult:
        if is_fuzz_target(entry):
            return fuzz(entry, obls, analysis, root, runs=fuzz_runs, budget_s=replay_budget,
                        seeds=seeds)
        return search(entry, obls, analysis, root, t1, budget_s=replay_budget)

    replayer = replay_from if replay and sandboxed() else None
    s = Store(store) if store else None
    try:
        scope: set[str] | None = None
        if s is not None:
            base = s.base_fingerprints(since) if since else None
            if base is not None:
                scope = affected(analysis, base)
                typer.echo(f"changes since {since} can affect {len(scope)} of "
                           f"{len(analysis.facts.functions)} functions")
            elif since:
                typer.echo(f"no run of {since} in the store: verifying everything", err=True)
            s.record_run(analysis.facts, analysis.obligations, revision,
                         {"clang": analysis.facts.clang_version, "vigilant-x": __version__,
                          t0.name: t0.version(), t1.name: t1.version()},
                         analysis.set_hash, fingerprints(analysis))
        only = None if not names and scope is None else (
            lambda fn: (not names or fn.name in names) and (scope is None or fn.usr in scope))
        rep = run(analysis, root, t0, t1, store=s, jobs=workers, t0_budget_s=t0_budget,
                  t1_budget_s=t1_budget, only=only, replay=replayer,
                  closed=closed_program, levels=caller_levels, callbacks=held,
                  preconditions=preconditions)
    finally:
        if s is not None:
            s.close()

    if names and not rep.obligations:
        typer.echo("warning: no obligations in functions named " + ", ".join(sorted(names)),
                   err=True)
    typer.echo(render_summary(rep, show_candidates=show_candidates))
    if out:
        out.write_text(json.dumps(rep.to_json(show_candidates=show_candidates), indent=1))
    if rep.counts.get(Verdict.VERIFIED_BUG):
        raise typer.Exit(code=EXIT_BUGS)
    raise typer.Exit(code=EXIT_CLEAN if rep.clean else EXIT_INCOMPLETE)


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
