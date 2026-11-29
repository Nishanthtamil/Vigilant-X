from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

from bench.juliet import write_compile_db
from bench.model import CompileUnit, ToolRun, ToolWarning
from bench.runners.base import Runner

_DEFAULT = (Path(__file__).resolve().parents[2] / ".tools" / "infer"
            / "infer-linux-x86_64-v1.3.0" / "bin" / "infer")
# Infer's own bookkeeping, not findings about the program.
_IGNORED = {"DEAD_STORE"}  # kept out of "any warning" too: it is a style check


class Infer(Runner):
    name = "infer"
    config = "infer run --compilation-database (whole corpus), default checkers; DEAD_STORE ignored"

    def __init__(self) -> None:
        self.binary = os.environ.get("INFER", str(_DEFAULT))

    def available(self) -> bool:
        return Path(self.binary).exists()

    def run_unit(self, unit: CompileUnit) -> list[ToolWarning] | None:
        raise NotImplementedError("Infer runs over the whole compilation database")

    def run(self, units: list[CompileUnit], jobs: int) -> ToolRun:
        start = time.monotonic()
        result = ToolRun(tool=self.name, version=self.version(), config=self.config)
        root = Path(units[0].directory)
        with tempfile.TemporaryDirectory(prefix="vx_infer_") as tmp:
            cdb, out = Path(tmp) / "compile_commands.json", Path(tmp) / "infer-out"
            write_compile_db(units, cdb)
            subprocess.run(
                [self.binary, "run", "--compilation-database", str(cdb), "-o", str(out),
                 "-j", str(jobs), "--project-root", str(root), "-q"],
                capture_output=True, text=True, check=False,
            )
            report = out / "report.json"
            if not report.exists():
                result.failed_units = [u.file for u in units]
                return result
            for r in json.loads(report.read_text()):
                if r["bug_type"] in _IGNORED:
                    continue
                result.warnings.append(ToolWarning(
                    file=r["file"], line=int(r["line"]), rule=r["bug_type"],
                    message=r.get("qualifier", ""),
                ))
        result.seconds = round(time.monotonic() - start, 1)
        return result
