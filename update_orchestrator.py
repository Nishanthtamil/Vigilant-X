import re
from pathlib import Path

f = Path("vigilant/orchestrator.py")
content = f.read_text()

# 8.1 Imports
if "from vigilant.exceptions" not in content:
    content = content.replace("from vigilant.config import CodeLaw, get_settings", 
                              "from vigilant.exceptions import CPGUnavailableError, CPGBuildError\nfrom vigilant.preflight import run_preflight\nfrom vigilant.models import AnalysisQuality\nfrom vigilant.config import CodeLaw, get_settings")

# 10.1 Add _get_caller_depth_score
if "def _get_caller_depth_score" not in content:
    depth_score_code = """def _get_caller_depth_score(file_path: str) -> float:
    \"\"\"
    Query Neo4j for how many distinct files call into this file.
    Returns a bonus score capped at 5.0.
    Returns 0.0 if Neo4j is unavailable (non-fatal).
    \"\"\"
    try:
        from vigilant.ingestion.cpg_builder import get_driver
        with get_driver().session() as s:
            result = s.run(
                \"\"\"
                MATCH (:CPGNode {file_path: $fp})
                      <-[:CALL*1..3]-(caller:CPGNode)
                WHERE caller.file_path <> $fp
                RETURN count(DISTINCT caller.file_path) AS cnt
                \"\"\",
                fp=file_path,
            )
            rec = result.single()
            count = rec["cnt"] if rec else 0
            return min(count * 0.15, 5.0)
    except Exception:
        return 0.0

class DeepScanBudget:"""
    content = content.replace("class DeepScanBudget:", depth_score_code)

# 10.2 Update DeepScanBudget.prioritize scoring
score_old = """        def _score(arg: tuple) -> float:
            f_rel, f_path, rules = arg
            score = 0.0
            # In-PR files are highest priority
            if f_rel in changed_set:
                score += 10.0
            # File extension signals — compiled languages > scripts
            ext = Path(f_rel).suffix
            if ext in (".cpp", ".cc", ".c"):
                score += 3.0
            elif ext in (".py", ".ts", ".js"):
                score += 2.0
            # More critical rules = more likely to find something
            critical_count = sum(1 for r in rules if r.severity.value == "CRITICAL")
            score += critical_count * 0.5
            return score"""

score_new = """        def _score(arg: tuple) -> float:
            f_rel, f_path, rules = arg
            score = 0.0

            if f_rel in changed_set:
                score += 10.0

            # Call-depth score: files depended upon by many others are
            # higher priority because a vulnerability there has wider impact
            score += _get_caller_depth_score(f_rel)

            ext = Path(f_rel).suffix
            score += {
                ".cpp": 3.0, ".cc": 3.0, ".c": 3.0,
                ".java": 2.5,
                ".py": 2.0, ".ts": 2.0, ".js": 2.0,
                ".go": 1.5, ".rb": 1.5,
                ".rs": 1.0,
            }.get(ext, 0.5)

            critical_count = sum(
                1 for r in rules if r.severity.value == "CRITICAL"
            )
            score += critical_count * 0.5
            return score"""
content = content.replace(score_old, score_new)

# 8.2 Update node_ingest CPG build block
ingest_old = """    try:
        logger.info("[Ingestion] Building CPG for %s", repo_path)
        builder = CPGBuilder()
        cpg_summary = builder.build_cpg(
            repo_path=repo_path,
            changed_files=ctx.changed_files,
            base_commit=ctx.base_sha,
        )
        agent.cpg_summary = cpg_summary
        logger.info("[Ingestion] CPG: %s", cpg_summary.model_dump())
    except Exception as e:
        agent.errors.append(f"CPG build error: {e}")
        logger.error("[Ingestion] CPG error: %s", e)"""

ingest_new = """    try:
        logger.info("[Ingestion] Building CPG for %s", repo_path)
        builder = CPGBuilder()
        cpg_summary = builder.build_cpg(
            repo_path=repo_path,
            changed_files=ctx.changed_files,
            base_commit=ctx.base_sha,
        )
        agent.cpg_summary = cpg_summary
        logger.info("[Ingestion] CPG: %s", cpg_summary.model_dump())

    except CPGUnavailableError as e:
        agent.cpg_summary = CPGSummary(
            ingestion_mode="unavailable",
            cpg_tier="unavailable",
            nodes_created=0,
            edges_created=0,
        )
        agent.errors.append(f"CPG_UNAVAILABLE: {e}")
        logger.warning(
            "[Ingestion] No CPG backend — graph analysis disabled. "
            "Deep Scan will provide ~55%% coverage."
        )

    except CPGBuildError as e:
        agent.cpg_summary = CPGSummary(
            ingestion_mode=f"failed_{e.tier}",
            cpg_tier="unavailable",
            nodes_created=0,
        )
        agent.errors.append(f"CPG_BUILD_FAILED ({e.tier}): {e.reason}")
        if e.stderr:
            logger.error("[Ingestion] CPG stderr: %s", e.stderr[-500:])

    except Exception as e:
        agent.cpg_summary = CPGSummary(
            ingestion_mode="failed_unknown",
            cpg_tier="unavailable",
            nodes_created=0,
        )
        agent.errors.append(f"CPG build error: {e}")
        logger.error("[Ingestion] CPG error: %s", e)"""
content = content.replace(ingest_old, ingest_new)

# 8.3 Update node_analyze
analyze_old_part1 = """    try:
        # ── Phase 1: Graph-based taint analysis ─────────────────────────────
        logger.info("[Analysis] Running taint tracker")
        code_law = CodeLaw(repo_path=repo_path)
        tracker = TaintTracker(code_law=code_law, repo_path=repo_path)
        paths = tracker.find_taint_paths(
            pr_intent=agent.pr_intent,
            changed_files=ctx.changed_files if ctx else None
        )
        logger.info("[Analysis] Found %d taint paths", len(paths))

        logger.info("[Analysis] Running concolic engine")
        engine = ConcolicEngine()
        graph_vulns = engine.analyze(paths)

        # ── Phase 2: LLM Deep Scan — ALWAYS runs, independent of Phase 1 ───"""

analyze_new_part1 = """    cpg_available = (
        agent.cpg_summary is not None
        and agent.cpg_summary.ingestion_mode not in (
            "unavailable", "failed_joern", "failed_clang",
            "failed_unknown",
        )
        and agent.cpg_summary.nodes_created > 0
    )

    if not cpg_available:
        logger.info(
            "[Analysis] CPG unavailable (mode=%s, nodes=%d) — "
            "skipping graph analysis, running deep scan only",
            agent.cpg_summary.ingestion_mode
            if agent.cpg_summary else "none",
            agent.cpg_summary.nodes_created
            if agent.cpg_summary else 0,
        )

    code_law = CodeLaw(repo_path=repo_path)
    engine = ConcolicEngine()
    graph_vulns = []
    paths = []

    if cpg_available:
        try:
            # ── Phase 1: Graph-based taint analysis ─────────────────────────────
            logger.info("[Analysis] Running taint tracker")
            tracker = TaintTracker(code_law=code_law, repo_path=repo_path)
            paths = tracker.find_taint_paths(
                pr_intent=agent.pr_intent,
                changed_files=ctx.changed_files if ctx else None
            )
            logger.info("[Analysis] Found %d taint paths", len(paths))

            logger.info("[Analysis] Running concolic engine")
            graph_vulns = engine.analyze(paths)
        except Exception as e:
            agent.errors.append(f"Graph analysis error: {e}")
            logger.error("[Analysis] Graph analysis failed: %s", e)

    try:
        # ── Phase 2: LLM Deep Scan — ALWAYS runs, independent of Phase 1 ───"""

content = content.replace(analyze_old_part1, analyze_new_part1)


# 8.4 node_validate sandbox result handling
val_old = """                if not result.passed and not result.compilation_error:
                    # Confirmed crash — upgrade to SANDBOX_VERIFIED
                    vuln = vuln.model_copy(update={"status": VulnerabilityStatus.SANDBOX_VERIFIED})
                    logger.info("[Validation] Sandbox CRASH confirmed: %s", result.crash_type)

                elif result.passed:
                    # Sandbox passed.
                    ran_correct_sanitizer = not (
                        getattr(vuln, "requires_msan", False)
                        and sanitizer_type not in ("memory",)
                    )
                    if ran_correct_sanitizer:
                        old_status = vuln.status
                        # If sandbox passed with correct sanitizer, it's a false positive or not exploitable.
                        # Downgrade to WARNING (to distinguish from Verified)
                        vuln = vuln.model_copy(update={"status": VulnerabilityStatus.WARNING})
                        logger.info(
                            "[Validation] Sandbox PASSED with correct sanitizer. "
                            "Downgrading %s: %s → WARNING",
                            vuln.vuln_id[:8], old_status,
                        )
                    else:
                        # Wrong sanitizer for this vuln class — preserve PROVEN
                        logger.info(
                            "[Validation] Sandbox PASSED but wrong sanitizer (%s) "
                            "for MSan-class vuln %s — preserving %s status",
                            sanitizer_type, vuln.vuln_id[:8], vuln.status,
                        )
                elif result.compilation_error:
                    # PoC couldn't compile — infrastructure issue, not proof of safety.
                    # Keep as is or downgrade PROVEN to LIKELY.
                    if vuln.status == VulnerabilityStatus.PROVEN:
                        vuln = vuln.model_copy(update={"status": VulnerabilityStatus.LIKELY})
                        logger.info(
                            "[Validation] PoC compile error for %s — "
                            "downgrading PROVEN → LIKELY (infrastructure issue)",
                            vuln.vuln_id[:8],
                        )
                    else:
                        # already LIKELY or similar
                        pass"""

val_new = """                sandbox_actually_ran = (
                    result.compilation_error != "SANDBOX_UNAVAILABLE"
                )

                if not result.passed and not result.compilation_error:
                    vuln = vuln.model_copy(
                        update={"status": VulnerabilityStatus.SANDBOX_VERIFIED}
                    )
                    logger.info(
                        "[Validation] Sandbox CRASH confirmed: %s",
                        result.crash_type,
                    )

                elif result.passed and sandbox_actually_ran:
                    ran_correct_sanitizer = not (
                        getattr(vuln, "requires_msan", False)
                        and sanitizer_type not in ("memory",)
                    )
                    if ran_correct_sanitizer:
                        vuln = vuln.model_copy(
                            update={"status": VulnerabilityStatus.WARNING}
                        )
                        logger.info(
                            "[Validation] Sandbox PASSED correct sanitizer — "
                            "downgrading %s -> WARNING", vuln.vuln_id[:8],
                        )
                    else:
                        logger.info(
                            "[Validation] Sandbox PASSED but wrong sanitizer "
                            "(%s) for MSan-class vuln %s — preserving %s",
                            sanitizer_type, vuln.vuln_id[:8], vuln.status,
                        )

                elif not sandbox_actually_ran:
                    logger.info(
                        "[Validation] Sandbox unavailable for %s — "
                        "preserving status %s",
                        vuln.vuln_id[:8], vuln.status,
                    )

                elif (result.compilation_error
                      and result.compilation_error != "SANDBOX_UNAVAILABLE"):
                    if vuln.status == VulnerabilityStatus.PROVEN:
                        vuln = vuln.model_copy(
                            update={"status": VulnerabilityStatus.LIKELY}
                        )
                        logger.info(
                            "[Validation] PoC compile error for %s — "
                            "downgrading PROVEN -> LIKELY",
                            vuln.vuln_id[:8],
                        )"""
content = content.replace(val_old, val_new)

# 8.5 run_review preflight
rr_old = """    initial_state = AgentState(
        pr_context=PRContext(
            repo_path=repo_path,
            pr_number=pr_number,
            base_sha=base_sha,
            head_sha=head_sha,
            changed_files=changed_files,
            pr_title=pr_title,
            pr_body=pr_body,
            github_repo=github_repo,
        ),
        dry_run=dry_run,
    ).model_dump()"""

rr_new = """    from vigilant.preflight import run_preflight
    from vigilant.models import AnalysisQuality
    preflight = run_preflight(repo_path=Path(repo_path))

    initial_state = AgentState(
        pr_context=PRContext(
            repo_path=repo_path,
            pr_number=pr_number,
            base_sha=base_sha,
            head_sha=head_sha,
            changed_files=changed_files,
            pr_title=pr_title,
            pr_body=pr_body,
            github_repo=github_repo,
        ),
        analysis_quality=AnalysisQuality(
            cpg_tier=preflight.cpg_tier,
            neo4j_available=preflight.neo4j_available,
            sandbox_available=preflight.sandbox_available,
            z3_available=preflight.z3_available,
            coverage_estimate=preflight.coverage_estimate,
        ),
        dry_run=dry_run,
    ).model_dump()"""
content = content.replace(rr_old, rr_new)

# 8.6 node_communicate write_sarif and generate_report
comm_old1 = """        report = reviewer.generate_report(
            pr_number=ctx.pr_number,
            github_repo=ctx.github_repo,
            head_sha=ctx.head_sha,
            vulnerabilities=agent.vulnerabilities,
            sandbox_results=agent.sandbox_results,
            poc_files=agent.poc_files,
            repo_path=repo_path,
            pr_intent=agent.pr_intent,
            changed_files=ctx.changed_files,
        )"""

comm_new1 = """        report = reviewer.generate_report(
            pr_number=ctx.pr_number,
            github_repo=ctx.github_repo,
            head_sha=ctx.head_sha,
            vulnerabilities=agent.vulnerabilities,
            sandbox_results=agent.sandbox_results,
            poc_files=agent.poc_files,
            repo_path=repo_path,
            pr_intent=agent.pr_intent,
            changed_files=ctx.changed_files,
            analysis_quality=agent.analysis_quality,
        )"""
content = content.replace(comm_old1, comm_new1)

comm_old2 = """        write_sarif(agent, sarif_out)"""
comm_new2 = """        write_sarif(agent, sarif_out, repo_root=ctx.repo_path)"""
content = content.replace(comm_old2, comm_new2)

f.write_text(content)
print("vigilant/orchestrator.py updated")
