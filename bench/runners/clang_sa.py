from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path

from bench.model import CompileUnit, ToolWarning
from bench.runners.base import UNIT_TIMEOUT_S, Runner


class ClangStaticAnalyzer(Runner):
    name = "csa"
    binary = "clang"
    config = "clang --analyze, default checkers, SARIF output, per translation unit"

    def run_unit(self, unit: CompileUnit) -> list[ToolWarning] | None:
        compiler, *rest = unit.arguments
        rest = [a for a in rest if a != "-c"]
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out.sarif"
            proc = subprocess.run(
                [compiler, "--analyze", "--analyzer-output", "sarif", "-o", str(out), *rest],
                cwd=unit.directory, capture_output=True, text=True, timeout=UNIT_TIMEOUT_S,
            )
            if proc.returncode != 0 or not out.exists():
                return None
            data = json.loads(out.read_text())
        warnings = []
        for run in data.get("runs", []):
            for r in run.get("results", []):
                phys = r["locations"][0]["physicalLocation"]
                uri = phys["artifactLocation"]["uri"].removeprefix("file://")
                try:
                    rel = Path(uri).resolve().relative_to(Path(unit.directory).resolve())
                    file = rel.as_posix()
                except ValueError:
                    file = uri
                warnings.append(ToolWarning(
                    file=file, line=int(phys["region"]["startLine"]),
                    rule=r.get("ruleId", ""), message=r["message"]["text"],
                ))
        return warnings
