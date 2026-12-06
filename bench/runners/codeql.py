"""CodeQL baseline. Benchmark use on open-source code only; never bundled or
called from Vigilant-X (see CLAUDE.md licensing constraints)."""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from bench.model import CompileUnit, ToolRun, ToolWarning
from bench.runners.base import Runner

_DEFAULT = Path(__file__).resolve().parents[2] / ".tools" / "codeql" / "codeql" / "codeql"
SUITE = "codeql/cpp-queries:codeql-suites/cpp-code-scanning.qls"


def _as_c(args: tuple[str, ...]) -> list[str]:
    """CodeQL's extractor skips inputs with a `.i` suffix (preprocessed C, as in
    SV-COMP), so name the language explicitly for those."""
    if args and args[-1].endswith(".i"):
        return [*args[:-1], "-x", "c", args[-1]]
    return list(args)


class CodeQL(Runner):
    name = "codeql"
    config = f"one database for the corpus (traced build of every unit); suite {SUITE}"

    def __init__(self) -> None:
        self.binary = os.environ.get("CODEQL", str(_DEFAULT))

    def available(self) -> bool:
        return Path(self.binary).exists()

    def version(self) -> str:
        out = subprocess.run([self.binary, "version", "--format=terse"],
                             capture_output=True, text=True)
        return f"CodeQL {out.stdout.strip()}"

    def run_unit(self, unit: CompileUnit) -> list[ToolWarning] | None:
        raise NotImplementedError("CodeQL analyses one database for the whole corpus")

    def run(self, units: list[CompileUnit], jobs: int) -> ToolRun:
        start = time.monotonic()
        result = ToolRun(tool=self.name, version=self.version(), config=self.config)
        root = Path(units[0].directory)
        with tempfile.TemporaryDirectory(prefix="vx_codeql_") as tmp:
            t = Path(tmp)
            # One script per unit; a unit that does not compile is recorded and
            # the build goes on (CodeQL aborts the whole database otherwise).
            failed_log = t / "failed.txt"
            scripts = []
            for i, u in enumerate(units):
                us = t / f"unit{i}.sh"
                us.write_text(
                    f"cd {shlex.quote(u.directory)}\n"
                    f"{shlex.join([*_as_c(u.arguments), '-o', '/dev/null'])}"
                    f" || echo {shlex.quote(u.file)} >> {shlex.quote(str(failed_log))}\n")
                scripts.append(str(us))
            cmds = t / "commands.txt"
            cmds.write_text("".join(f"{x}\n" for x in scripts))
            build = t / "build.sh"
            build.write_text(f"#!/bin/sh\nxargs -P {jobs} -d '\\n' -n1 sh < {cmds}\nexit 0\n")
            build.chmod(0o755)
            db, sarif = t / "db", t / "out.sarif"
            steps = [
                [self.binary, "database", "create", str(db), "--language=cpp",
                 f"--source-root={root}", f"--command={build}", f"--threads={jobs}",
                 "--overwrite"],
                [self.binary, "database", "analyze", str(db), SUITE,
                 "--format=sarif-latest", f"--output={sarif}", f"--threads={jobs}"],
            ]
            for cmd in steps:
                proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
                if proc.returncode != 0:
                    print(f"codeql: {cmd[1]} {cmd[2]} failed (exit {proc.returncode}):\n"
                          f"{proc.stderr[-2000:]}", file=sys.stderr)
                    break
            if not sarif.exists():
                result.failed_units = [u.file for u in units]
                result.seconds = round(time.monotonic() - start, 1)
                return result
            data = json.loads(sarif.read_text())
            if failed_log.exists():
                result.failed_units = sorted(set(failed_log.read_text().split()))
        for run in data["runs"]:
            rules = {r["id"]: r for r in run["tool"]["driver"].get("rules", [])}
            for res in run.get("results", []):
                rule = rules.get(res["ruleId"], {})
                tags = rule.get("properties", {}).get("tags", [])
                cwes = [int(m[1]) for tg in tags
                        if (m := re.fullmatch(r"external/cwe/cwe-0*(\d+)", tg))]
                phys = res["locations"][0]["physicalLocation"]
                base = ToolWarning(file=phys["artifactLocation"]["uri"],
                                   line=int(phys["region"]["startLine"]),
                                   rule=res["ruleId"], message=res["message"]["text"])
                # One warning per CWE tag, so family matching sees every tag.
                for cwe in cwes or [None]:  # type: ignore[list-item]
                    result.warnings.append(ToolWarning(base.file, base.line, base.rule,
                                                       base.message, cwe))
        result.seconds = round(time.monotonic() - start, 1)
        return result
