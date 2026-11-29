"""Plain data types shared by corpora, runners and scoring."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True, order=True)
class ToolWarning:
    file: str            # corpus-relative path
    line: int
    rule: str            # tool's own checker / error id
    message: str = ""
    cwe: int | None = None


@dataclass(frozen=True)
class CompileUnit:
    """One translation unit, as a compile_commands.json entry would describe it."""

    file: str                    # corpus-relative path
    arguments: tuple[str, ...]   # full compiler argv, file included
    directory: str               # absolute working directory


@dataclass(frozen=True)
class FunctionRange:
    qualname: str
    file: str
    begin: int
    end: int


@dataclass
class ToolRun:
    tool: str
    version: str
    config: str
    warnings: list[ToolWarning] = field(default_factory=list)
    failed_units: list[str] = field(default_factory=list)   # units the tool could not analyse
    seconds: float = 0.0

    def to_json(self) -> dict[str, Any]:
        d = asdict(self)
        d["warnings"] = [asdict(w) for w in sorted(self.warnings)]
        d["failed_units"] = sorted(self.failed_units)
        return d
