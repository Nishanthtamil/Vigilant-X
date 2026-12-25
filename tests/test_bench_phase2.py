"""Phase 2 gate scoring (bench/phase2.py): it must notice wrong verdicts."""

from __future__ import annotations

from typing import Any

from bench.phase2 import claims_safe, render, score, site_verdict
from bench.svcomp import Task

OOB = "dereference failure: array bounds violated"


def _obl(verdict: str, *, kind: str = "out-of-bounds", line: int = 5, reachable: bool = True,
         in_main: bool = True) -> list[Any]:
    return [kind, "main", "a.i", line, verdict, "esbmc", reachable, in_main]


def _row(*obls: list[Any], **kw: Any) -> dict[str, Any]:
    return {"task_id": "t", "analysed": True, "blockers": [], "disagreements": [],
            "unknown_reasons": {}, "obligations": list(obls), **kw}


def _task(expected: bool, sub: str = "") -> Task:
    return Task("t", "a.i", expected, sub, "LP64")


def test_a_program_is_claimed_safe_only_if_everything_reachable_is_proven() -> None:
    assert claims_safe(_row(_obl("PROVEN_SAFE")))
    assert not claims_safe(_row(_obl("PROVEN_SAFE"), _obl("BOUNDED_SAFE")))
    assert not claims_safe(_row(_obl("PROVEN_SAFE"), blockers=["inline assembly"]))
    assert not claims_safe(_row(analysed=False))
    assert claims_safe(_row(_obl("PROVEN_SAFE"), _obl("UNKNOWN", reachable=False)))


def test_wrong_claim_fails_the_gate_but_a_leak_does_not() -> None:
    rows = {"t": _row(_obl("PROVEN_SAFE"))}
    bad = score([_task(False, "valid-deref")], rows, {})
    assert not bad["gate_met"] and len(bad["wrong"]) == 1
    assert score([_task(False, "valid-memtrack")], rows, {})["gate_met"]
    assert score([_task(True)], rows, {})["gate_met"]


def test_proven_safe_violation_site_fails_the_gate() -> None:
    row = _row(_obl("PROVEN_SAFE"), _obl("UNKNOWN", line=9))
    judged = site_verdict(row, "main", 5, OOB)
    assert judged == "wrong"
    site = {"function": "main", "line": 5, "message": OOB, "judged": judged}
    assert not score([_task(False, "valid-deref")], {"t": row}, {"t": site})["gate_met"]


def test_site_verdicts() -> None:
    assert site_verdict(_row(_obl("BOUNDED_SAFE")), "main", 5, OOB) == "bounded"
    assert site_verdict(_row(_obl("CANDIDATE")), "main", 5, OOB) == "not-safe"
    # Not on that line: judged over the function.
    assert site_verdict(_row(_obl("UNKNOWN", line=9)), "main", 5, OOB) == "not-safe"
    assert site_verdict(_row(_obl("PROVEN_SAFE")), "memcpy", 5, OOB) == "no-site"


def test_disagreements_errors_and_all_unknown_fail_the_gate() -> None:
    t = [_task(True)]
    assert not score(t, {"t": _row(_obl("PROVEN_SAFE"), disagreements=["x"])}, {})["gate_met"]
    assert not score(t, {"t": {"task_id": "t", "error": "boom"}}, {})["gate_met"]
    assert not score(t, {}, {})["gate_met"]
    assert not score(t, {"t": _row(_obl("UNKNOWN"))}, {})["gate_met"]


def test_render_names_wrong_verdicts() -> None:
    s = score([_task(False, "valid-free")], {"t": _row(_obl("PROVEN_SAFE"))}, {})
    text = "\n".join(render({"date": "d", "commit": "c", "seconds": 1.0, "corpus": "x",
                             "config": "y", "score": s}))
    assert "Gate met: no" in text and "expected valid-free violation" in text
