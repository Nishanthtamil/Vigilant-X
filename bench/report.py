"""Regenerate the results section of BENCHMARKS.md from bench/results/*.json.

Only numbers present in result files are printed; nothing is typed by hand.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parent.parent
RESULTS = REPO / "bench" / "results"
DOC = REPO / "BENCHMARKS.md"
BEGIN, END = "<!-- bench:begin -->", "<!-- bench:end -->"
REQUIRED = ("csa", "cppcheck", "infer", "codeql", "esbmc")
TOOL_ORDER = {t: i for i, t in enumerate(REQUIRED)}


def _pct(x: float | None) -> str:
    return "—" if x is None else f"{x * 100:.1f}%"


def _frac(n: int, d: int) -> str:
    return f"{n} ({n / d * 100:.1f}%)" if d else str(n)


def _sorted(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(results, key=lambda r: TOOL_ORDER.get(r["tool"]["name"], 99))


def _tool_lines(results: list[dict[str, Any]]) -> list[str]:
    lines = ["| Tool | Version | Configuration | Wall time |", "| --- | --- | --- | ---: |"]
    for r in _sorted(results):
        t = r["tool"]
        lines.append(f"| {t['name']} | `{t['version']}` | {t['config']} | {r['seconds']}s |")
    return lines


def render_juliet(results: list[dict[str, Any]]) -> list[str]:
    if not results:
        return []
    c = results[0]["corpus"]
    out = [
        "### Juliet",
        "",
        f"Corpus: {c['version']}, `{c['root']}` (git tree `{c['git_tree'][:12]}`), CWEs "
        f"{', '.join(c['cwes'])}: {c['cases']} cases, {c['unbuildable_units']} units that do "
        "not compile. Run on "
        + ", ".join(sorted({f"{r['date']} at `{r['vigilant_commit']}`" for r in results}))
        + f"; CWE mapping v{results[0]['cwe_mapping_version']}.",
        "",
        *_tool_lines(results),
        "",
        "Detected = share of cases with a mapped warning in a `bad` function (for ESBMC: a "
        "mapped violation in the bad-only build). False alarm = share of cases with a mapped "
        "warning in a `good` function (ESBMC: in the good-only build). Cells are "
        "mapped / any-warning.",
        "",
    ]
    cwes = sorted({k for r in results for k in r["scores"]})
    head = "| Tool | Excluded cases | " + " | ".join(
        f"{w} detected | {w} false alarm" for w in cwes) + " |"
    out += [head, "| --- | ---: |" + " ---: |" * (2 * len(cwes))]
    for r in _sorted(results):
        cells = []
        for w in cwes:
            s = r["scores"].get(w)
            if s is None:
                cells += ["—", "—"]
                continue
            cells.append(f"{_pct(s['recall'])} / {_pct(s['recall_any'])}")
            cells.append(f"{_pct(s['false_alarm_rate'])} / {_pct(s['false_alarm_rate_any'])}")
        scored = sum(s["cases"] for s in r["scores"].values())
        out.append(f"| {r['tool']['name']} | {c['cases'] - scored} | " + " | ".join(cells) + " |")
    out += ["", "Scored cases per CWE: " + ", ".join(
        f"{w} {results[0]['scores'][w]['cases']}" for w in cwes if w in results[0]["scores"]
    ) + " (fewer for a tool that failed on some cases; see Excluded).", ""]
    return out


def render_svcomp(results: list[dict[str, Any]]) -> list[str]:
    if not results:
        return []
    c = results[0]["corpus"]
    out = [
        "### SV-COMP MemSafety subset",
        "",
        f"Corpus: {c['version']}, property `{c['property']}`, directories "
        f"{', '.join(f'`{d}`' for d in c['dirs'])}: {c['tasks']} tasks "
        f"({c['expected_true']} safe, {c['expected_false']} unsafe). Run on "
        + ", ".join(sorted({f"{r['date']} at `{r['vigilant_commit']}`" for r in results}))
        + ".",
        "",
        *_tool_lines(results),
        "",
        "Bug finders cannot prove safety: a task counts as \"violation found\" if they emit a "
        "mapped memory-safety warning, otherwise unknown. *Wrong safe* is a soundness "
        "failure.",
        "",
        "| Tool | Correct safe | Correct violation (subproperty match) | Wrong safe "
        "| Wrong violation | Unknown | Error |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in _sorted(results):
        s = r["score"]
        sub = (f" ({s['correct_false_subprop']})" if r["tool"]["name"] in ("esbmc",)
               else " (n/a)")
        out.append(
            f"| {r['tool']['name']} | {_frac(s['correct_true'], c['expected_true'])} "
            f"| {_frac(s['correct_false'], c['expected_false'])}{sub} "
            f"| {s['wrong_true']} | {s['wrong_false']} | {s['unknown']} | {s['error']} |"
        )
    out.append("")
    return out


def render(results: list[dict[str, Any]]) -> str:
    juliet = [r for r in results if r["corpus"]["name"] == "juliet"]
    sv = [r for r in results if r["corpus"]["name"] == "svcomp-memsafety"]
    lines = [BEGIN, "", *render_juliet(juliet), *render_svcomp(sv)]
    missing = [f"{t} on {name}" for name, group in (("Juliet", juliet), ("SV-COMP", sv))
               for t in REQUIRED if t not in {r["tool"]["name"] for r in group}]
    if missing:
        lines += ["Not yet run (required by the Phase 0 gate): " + ", ".join(missing) + ".", ""]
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
