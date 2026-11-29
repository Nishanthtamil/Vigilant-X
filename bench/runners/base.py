from __future__ import annotations

import shutil
import subprocess
import time
from abc import ABC, abstractmethod
from concurrent.futures import ThreadPoolExecutor

from bench.model import CompileUnit, ToolRun, ToolWarning

UNIT_TIMEOUT_S = 300


class Runner(ABC):
    name: str
    binary: str
    config: str  # human-readable description of the exact configuration

    def available(self) -> bool:
        return shutil.which(self.binary) is not None

    def version(self) -> str:
        out = subprocess.run([self.binary, "--version"], capture_output=True, text=True)
        return (out.stdout or out.stderr).strip().splitlines()[0]

    @abstractmethod
    def run_unit(self, unit: CompileUnit) -> list[ToolWarning] | None:
        """Warnings for one unit, or None if the tool failed on it."""

    def run(self, units: list[CompileUnit], jobs: int) -> ToolRun:
        start = time.monotonic()
        result = ToolRun(tool=self.name, version=self.version(), config=self.config)
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            for unit, warnings in zip(units, pool.map(self._safe_run, units), strict=True):
                if warnings is None:
                    result.failed_units.append(unit.file)
                else:
                    result.warnings.extend(warnings)
        result.seconds = round(time.monotonic() - start, 1)
        return result

    def _safe_run(self, unit: CompileUnit) -> list[ToolWarning] | None:
        try:
            return self.run_unit(unit)
        except subprocess.TimeoutExpired:
            return None
