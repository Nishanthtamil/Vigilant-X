from __future__ import annotations

import subprocess
import xml.etree.ElementTree as ET

from bench.model import CompileUnit, ToolWarning
from bench.runners.base import UNIT_TIMEOUT_S, Runner

_IGNORED_SEVERITIES = {"information"}
_FAILURE_IDS = {"syntaxError", "internalError", "preprocessorErrorDirective", "cppcheckError"}


class Cppcheck(Runner):
    name = "cppcheck"
    binary = "cppcheck"
    config = "--enable=warning, per translation unit, include paths from the compile DB"

    def version(self) -> str:
        out = subprocess.run([self.binary, "--version"], capture_output=True, text=True)
        return out.stdout.strip()

    def run_unit(self, unit: CompileUnit) -> list[ToolWarning] | None:
        incs = [a for a in unit.arguments if a.startswith(("-I", "-D"))]
        # cppcheck spells it --std= and has no GNU dialects.
        incs += ["-" + a.replace("=gnu", "=c") for a in unit.arguments if a.startswith("-std=")]
        lang = "c++" if unit.file.endswith(".cpp") else "c"
        proc = subprocess.run(
            [self.binary, "--xml", "--xml-version=2", "-q", "--enable=warning",
             f"--language={lang}", *incs, unit.file],
            cwd=unit.directory, capture_output=True, text=True, timeout=UNIT_TIMEOUT_S,
        )
        try:
            root = ET.fromstring(proc.stderr)
        except ET.ParseError:
            return None
        warnings = []
        for err in root.iter("error"):
            if err.get("id") in _FAILURE_IDS:
                return None
            if err.get("severity") in _IGNORED_SEVERITIES:
                continue
            loc = err.find("location")
            if loc is None:
                continue
            cwe = err.get("cwe")
            warnings.append(ToolWarning(
                file=loc.get("file", unit.file), line=int(loc.get("line", "0")),
                rule=err.get("id", ""), message=err.get("msg", ""),
                cwe=int(cwe) if cwe else None,
            ))
        return warnings
