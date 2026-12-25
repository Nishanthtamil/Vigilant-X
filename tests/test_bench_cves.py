"""The CVE recall benchmark: a case counts only if the fix removes the crash."""

from __future__ import annotations

from typing import Any

from bench.cves import EXCLUDED, LIBRARIES, REPO, changed_lines, fixed_bugs, score, withhold


def _row(lib: str, *clean: bool | None, **extra: Any) -> dict[str, Any]:
    return {"id": f"{lib} x", "library": lib, "verified": [
        {"function": f"f{i}", "kind": "out-of-bounds", "control_clean": c, "through_change": ["f"]}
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


def test_a_bug_the_newest_version_still_has_is_withheld() -> None:
    known = {"function": "f", "kind": "null-deref", "input": "00", "latest_clean": True}
    live = {"function": "g", "kind": "null-deref", "input": "41", "latest_clean": False}
    rows = [{"id": "a x", "verified": [known, live], "unmatched": ["SEGV in h a.c:3"]},
            {"id": "a y", "error": "missing"}]
    held = withhold(rows)
    assert rows[0]["verified"] == [known] and rows[1]["verified"] == []
    assert "SEGV" not in str(rows)
    assert held == [{"case": "a x", **live}, {"case": "a x", "unmatched": "SEGV in h a.c:3"}]


def test_a_crash_that_never_enters_changed_code_is_not_the_cve() -> None:
    # CVE-2020-13112: the fix rejects the file, so a bug behind it goes too.
    bug = {"function": "f", "kind": "invalid-shift", "control_clean": True}
    row = {"verified": [{**bug, "through_change": []}, {**bug, "through_change": ["load"]}]}
    assert fixed_bugs(row) == [row["verified"][1]]


def test_changed_lines_of_the_old_version() -> None:
    diff = ("--- a/x/a.c\n+++ b/x/a.c\n@@ -30,0 +31,2 @@ f\n+a\n+b\n@@ -40,3 +43 @@ g\n-a\n"
            "--- a/b.c\n+++ b/b.c\n@@ -7 +7 @@\n-x\n+y\n")
    assert changed_lines(diff) == {"x/a.c": [(30, 30), (40, 42)], "b.c": [(7, 7)]}
