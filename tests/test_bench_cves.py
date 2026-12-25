"""The CVE recall benchmark: a case counts only if the fix removes the crash."""

from __future__ import annotations

from typing import Any

from bench.cves import EXCLUDED, LIBRARIES, REPO, score


def _row(lib: str, *clean: bool | None, **extra: Any) -> dict[str, Any]:
    return {"id": f"{lib} x", "library": lib, "verified": [
        {"function": f"f{i}", "kind": "out-of-bounds", "control_clean": c}
        for i, c in enumerate(clean)], **extra}


def test_only_a_crash_the_fix_removes_counts_as_found() -> None:
    s = score([_row("a", True, False), _row("a", False), _row("a", None), _row("b"),
               {"id": "b y", "library": "b", "error": "does not compile"}])
    assert (s["found"], s["cases"]) == (1, 5)
    assert s["by_library"] == {"a": [1, 3], "b": [0, 2]}
    assert s["other_bugs"] == 2      # f1 and f0, once each
    assert s["errors"] == ["b y: does not compile"]


def test_every_library_has_a_driver_and_no_excluded_case() -> None:
    for lib, c in LIBRARIES.items():
        assert (REPO / "bench" / "cve" / lib / "target.c").is_file()
        assert not [sha for sha in c["cases"] if any(sha in e for e in EXCLUDED)]
