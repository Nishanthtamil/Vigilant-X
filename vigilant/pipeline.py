"""
vigilant/pipeline.py
────────────────────
Stages 1-2 end to end: compile DB → AST facts → call graph → obligations.
Engines (stage 3) are Phase 2.
"""

from __future__ import annotations

import hashlib
import os
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from vigilant.frontend import callgraph
from vigilant.frontend.compile_db import CompileUnit, load_compile_db
from vigilant.frontend.facts import ProjectFacts, UnitStatus, extract
from vigilant.obligations.model import Obligation, generate


@dataclass
class Analysis:
    facts: ProjectFacts
    graph: callgraph.CallGraph
    obligations: list[Obligation]
    units: list[CompileUnit] = field(default_factory=list)
    contracts: str = ""     # digest of the callback contracts in force

    @property
    def set_hash(self) -> str:
        """Hash of the sorted obligation IDs: equal hashes = identical sets."""
        return obligation_set_hash(o.id for o in self.obligations)

    def summary(self) -> dict[str, object]:
        units = self.facts.unit_counts
        return {
            "units": {s.value: n for s, n in units.items()},
            "functions": len(self.facts.functions),
            "obligations": len(self.obligations),
            "by_kind": dict(sorted(Counter(o.kind.value for o in self.obligations).items())),
            "call_edges": sum(len(v) for v in self.graph.edges.values()),
            "unresolved_indirect_calls": sum(self.graph.unresolved_indirect.values()),
            "functions_with_inline_asm": sum("inline-asm" in f.features
                                             for f in self.facts.functions),
            "obligation_set_hash": self.set_hash,
            "clang_version": self.facts.clang_version,
            "coverage_complete": units[UnitStatus.OK] == len(self.facts.units),
        }


def obligation_set_hash(ids: object) -> str:
    h = hashlib.sha256(b"obligation-set/1\0")
    for i in sorted(ids):  # type: ignore[call-overload]
        h.update(i.encode())
        h.update(b"\0")
    return h.hexdigest()


def analyze(compile_db: Path, root: Path, jobs: int | None = None,
            timeout_s: float = 120.0) -> Analysis:
    root = Path(os.path.realpath(root))
    units = load_compile_db(compile_db)
    facts = extract(units, root, jobs=jobs, timeout_s=timeout_s)
    graph = callgraph.build(facts.functions, facts.address_taken)
    return Analysis(facts=facts, graph=graph, obligations=generate(facts.functions), units=units)
