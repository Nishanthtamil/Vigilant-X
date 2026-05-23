import re
from pathlib import Path

f = Path("vigilant/communication/reviewer.py")
content = f.read_text()

# 9.1 Update generate_report signature
gen_report_old = """    def generate_report(
        self,
        pr_number: int,
        github_repo: str,
        head_sha: str,
        vulnerabilities: list[Vulnerability],
        sandbox_results: dict[str, SandboxResult],
        poc_files: dict[str, PoCFile],
        repo_path: Path | None = None,
        pr_intent: PRIntent | None = None,
        changed_files: list[str] | None = None,
    ) -> ReviewReport:"""
gen_report_new = """    def generate_report(
        self,
        pr_number: int,
        github_repo: str,
        head_sha: str,
        vulnerabilities: list[Vulnerability],
        sandbox_results: dict[str, SandboxResult],
        poc_files: dict[str, PoCFile],
        repo_path: Path | None = None,
        pr_intent: PRIntent | None = None,
        changed_files: list[str] | None = None,
        analysis_quality: "AnalysisQuality | None" = None,
    ) -> ReviewReport:
        self._analysis_quality = analysis_quality"""
content = content.replace(gen_report_old, gen_report_new)

# 9.2 Update _compose_markdown signature
comp_md_old = """    def _compose_markdown(
        self,
        verified: list[Vulnerability],
        fixes: dict[str, Fix],
        sandbox_results: dict[str, SandboxResult],
        advisory_comments: list[str],
        walkthrough: str = "",
        likely_vulns: list[Vulnerability] | None = None,
        pr_intent: PRIntent | None = None,
        changed_files: list[str] | None = None,
        repo_path: Path | None = None,
    ) -> str:
        likely_vulns = likely_vulns or []
        changed_files = changed_files or []
        
        # Always start with summary card
        prefix = self._generate_pr_summary_card(pr_intent, verified + likely_vulns, changed_files, advisory_count=len(advisory_comments))"""

comp_md_new = """    def _compose_markdown(
        self,
        verified: list[Vulnerability],
        fixes: dict[str, Fix],
        sandbox_results: dict[str, SandboxResult],
        advisory_comments: list[str],
        walkthrough: str = "",
        likely_vulns: list[Vulnerability] | None = None,
        pr_intent: PRIntent | None = None,
        changed_files: list[str] | None = None,
        repo_path: Path | None = None,
        analysis_quality=None,
    ) -> str:
        likely_vulns = likely_vulns or []
        changed_files = changed_files or []

        infra_header = ""
        if analysis_quality:
            from vigilant.preflight import PreflightResult, format_preflight_header
            pf = PreflightResult(
                cpg_tier=analysis_quality.cpg_tier,
                neo4j_available=analysis_quality.neo4j_available,
                sandbox_available=analysis_quality.sandbox_available,
                z3_available=analysis_quality.z3_available,
                coverage_estimate=analysis_quality.coverage_estimate,
            )
            infra_header = format_preflight_header(pf) + "\\n\\n"

        prefix = infra_header
        prefix += self._generate_pr_summary_card(pr_intent, verified + likely_vulns, changed_files, advisory_count=len(advisory_comments))"""
content = content.replace(comp_md_old, comp_md_new)

# Update call to _compose_markdown
call_md_old = """        markdown_body = self._compose_markdown(
            verified_vulns, fixes, sandbox_results, advisory_comments,
            walkthrough=walkthrough,
            likely_vulns=likely_vulns,
            pr_intent=pr_intent,
            changed_files=changed_files,
            repo_path=repo_path,
        )"""

call_md_new = """        markdown_body = self._compose_markdown(
            verified_vulns, fixes, sandbox_results, advisory_comments,
            walkthrough=walkthrough,
            likely_vulns=likely_vulns,
            pr_intent=pr_intent,
            changed_files=changed_files,
            repo_path=repo_path,
            analysis_quality=analysis_quality,
        )"""
content = content.replace(call_md_old, call_md_new)

f.write_text(content)
print("Updated reviewer.py")
