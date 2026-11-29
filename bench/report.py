"""Regenerate the results section of BENCHMARKS.md from bench/results/*.json.

Only numbers present in result files are printed; nothing is typed by hand.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from bench.runners import PENDING

REPO = Path(__file__).resolve().parent.parent
RESULTS = REPO / "bench" / "results"
DOC = REPO / "BENCHMARKS.md"
BEGIN, END = "<!-- bench:begin -->", "<!-- bench:end -->"


def _pct(x: float | None) -> str:
    return "—" if x is None else f"{x * 100:.1f}%"


def render(results: list[dict[str, Any]]) -> str:
    lines = [BEGIN, ""]
    for r in sorted(results, key=lambda r: r["tool"]["name"]):
        c = r["corpus"]
        lines += [
            f"### {r['tool']['name']} on Juliet ({r['date']})",
            "",
            f"- Tool: `{r['tool']['version']}`; config: {r['tool']['config']}",
            f"- Corpus: `{c['root']}` (git tree `{c['git_tree'][:12]}`), {c['cases']} cases; "
            f"{c['unbuildable_units']} units do not compile and their cases are excluded; "
            f"{len(r['tool_failed_units'])} units the tool failed on are excluded",
            f"- CWE mapping v{r['cwe_mapping_version']} (`bench/cwe_map.py`); "
            f"Vigilant-X commit `{r['vigilant_commit']}`; wall time {r['seconds']}s",
            "",
            "| CWE | Scored cases | Detected (mapped) | False alarm (mapped) "
            "| Detected (any warning) | False alarm (any warning) |",
            "| --- | ---: | ---: | ---: | ---: | ---: |",
        ]
        for cwe, s in r["scores"].items():
            lines.append(
                f"| {cwe} | {s['cases']} | {s['detected']} ({_pct(s['recall'])}) "
                f"| {s['false_alarm']} ({_pct(s['false_alarm_rate'])}) "
                f"| {s['detected_any']} ({_pct(s['recall_any'])}) "
                f"| {s['false_alarm_any']} ({_pct(s['false_alarm_rate_any'])}) |"
            )
        lines.append("")
    done = {r["tool"]["name"] for r in results}
    missing = [t for t in PENDING if t not in done]
    if missing:
        lines += ["Not yet run: " + ", ".join(f"`{t}`" for t in missing)
                  + " (Phase 0 gate requires them), and the SV-COMP MemSafety subset.", ""]
    lines.append(END)
    return "\n".join(lines)


def main() -> int:
    results = [json.loads(p.read_text()) for p in sorted(RESULTS.glob("*.json"))
               if "-limit" not in p.name]
    text = DOC.read_text()
    start, stop = text.index(BEGIN), text.index(END) + len(END)
    DOC.write_text(text[:start] + render(results) + text[stop:])
    print(f"updated {DOC.relative_to(REPO)} from {len(results)} result file(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
