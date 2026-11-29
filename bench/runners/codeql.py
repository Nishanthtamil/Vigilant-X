"""CodeQL baseline. Benchmark use on open-source code only; never bundled or
called from Vigilant-X (see CLAUDE.md licensing constraints)."""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import tempfile
import time
from pathlib import Path

from bench.model import CompileUnit, ToolRun, ToolWarning
from bench.runners.base import Runner

_DEFAULT = Path(__file__).resolve().parents[2] / ".tools" / "codeql" / "codeql" / "codeql"
SUITE = "codeql/cpp-queries:codeql-suites/cpp-code-scanning.qls"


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
            cmds = t / "commands.txt"
            cmds.write_text("".join(
                shlex.join([*u.arguments, "-o", "/dev/null"]) + "\n" for u in units))
            build = t / "build.sh"
            build.write_text(f"#!/bin/sh\ncd {shlex.quote(str(root))}\n"
                             f"xargs -P {jobs} -d '\\n' -I{{}} sh -c '{{}}' < {cmds}\n")
            build.chmod(0o755)
            db, sarif = t / "db", t / "out.sarif"
            subprocess.run([self.binary, "database", "create", str(db), "--language=cpp",
                            f"--source-root={root}", f"--command={build}",
                            f"--threads={jobs}", "--overwrite"],
                           capture_output=True, text=True, check=False)
            subprocess.run([self.binary, "database", "analyze", str(db), SUITE,
                            "--format=sarif-latest", f"--output={sarif}",
                            f"--threads={jobs}"],
                           capture_output=True, text=True, check=False)
            if not sarif.exists():
                result.failed_units = [u.file for u in units]
                return result
            data = json.loads(sarif.read_text())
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
