"""vigilant/suppression.py — user-written `.vigilant-x-ignore` rules.

Suppressions are written by humans only; nothing automated may add them.
Each non-comment line is `relative/path.cpp:LINE:kind`, where `kind` is an
ObligationKind value (e.g. `out-of-bounds`). LINE 0 matches every line.
"""

from __future__ import annotations

import logging
from pathlib import Path

from vigilant.models import Finding

logger = logging.getLogger(__name__)
IGNORE_FILE = ".vigilant-x-ignore"


def load_suppressions(repo_path: Path) -> set[tuple[str, int, str]]:
    ignore_file = repo_path / IGNORE_FILE
    suppressions: set[tuple[str, int, str]] = set()
    if not ignore_file.exists():
        return suppressions
    for raw in ignore_file.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 3:
            logger.warning("Suppression: malformed line: %s", line)
            continue
        try:
            line_number = int(parts[1].strip())
        except ValueError:
            logger.warning("Suppression: invalid line number in: %s — skipping", line)
            continue
        suppressions.add((parts[0].strip(), line_number, parts[2].strip()))
    return suppressions


def apply_suppressions(
    findings: list[Finding],
    suppressions: set[tuple[str, int, str]],
) -> list[Finding]:
    """Return the findings not covered by a suppression rule."""
    if not suppressions:
        return findings
    kept = []
    for f in findings:
        key = f.kind.value
        if (f.location.file, f.location.line, key) in suppressions or (
            f.location.file, 0, key
        ) in suppressions:
            logger.info("Suppressed: %s:%d [%s]", f.location.file, f.location.line, key)
            continue
        kept.append(f)
    return kept
