"""Case-level scoring against Juliet ground truth."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass
from typing import Any

from bench.cwe_map import matches
from bench.juliet import JulietCase, label
from bench.model import FunctionRange, ToolRun, ToolWarning


@dataclass
class CweScore:
    cwe: str
    cases: int = 0
    detected: int = 0        # >= 1 mapped warning inside a "bad" function
    false_alarm: int = 0     # >= 1 mapped warning inside a "good" function
    detected_any: int = 0    # same, any warning regardless of CWE mapping
    false_alarm_any: int = 0

    def to_json(self) -> dict[str, Any]:
        d = asdict(self)
        d["recall"] = _ratio(self.detected, self.cases)
        d["false_alarm_rate"] = _ratio(self.false_alarm, self.cases)
        d["recall_any"] = _ratio(self.detected_any, self.cases)
        d["false_alarm_rate_any"] = _ratio(self.false_alarm_any, self.cases)
        return d


def _ratio(n: int, d: int) -> float | None:
    return round(n / d, 4) if d else None


def enclosing(ranges: list[FunctionRange], line: int) -> FunctionRange | None:
    hits = [r for r in ranges if r.begin <= line <= r.end]
    return min(hits, key=lambda r: r.end - r.begin) if hits else None


def score(
    run: ToolRun,
    cases: list[JulietCase],
    ranges: dict[str, list[FunctionRange]],
) -> dict[str, CweScore]:
    """Score only cases whose every unit was built and analysed."""
    by_file: dict[str, list[ToolWarning]] = defaultdict(list)
    for w in run.warnings:
        by_file[w.file].append(w)
    failed = set(run.failed_units)

    scores: dict[str, CweScore] = {}
    for case in cases:
        if any(f not in ranges or f in failed for f in case.files):
            continue
        s = scores.setdefault(case.cwe, CweScore(case.cwe))
        s.cases += 1
        hit = {"bad": False, "good": False}
        hit_any = {"bad": False, "good": False}
        for f in case.files:
            for w in by_file.get(f, []):
                fn = enclosing(ranges[f], w.line)
                lab = label(fn.qualname) if fn else "other"
                if lab == "other":
                    continue
                hit_any[lab] = True
                if matches(run.tool, case.cwe, w):
                    hit[lab] = True
        s.detected += hit["bad"]
        s.false_alarm += hit["good"]
        s.detected_any += hit_any["bad"]
        s.false_alarm_any += hit_any["good"]
    return dict(sorted(scores.items()))
