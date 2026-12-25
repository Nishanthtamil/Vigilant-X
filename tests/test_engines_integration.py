"""Phase 2: real engines on small functions with known violations.

Each engine is judged on its own. In the funnel a false proof by one engine can
be hidden by the other disagreeing, until the other one times out.

Every function in cone.MODELLED must have a violation through it here: that is
the evidence for letting a cone that calls it be proven safe.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from vigilant.engines.cone import MODELLED

REPO = Path(__file__).resolve().parent.parent
CORPUS = REPO / "tests" / "data" / "soundness"
IMAGE = "vigilant-x:dev"
SAFE = {"PROVEN_SAFE", "BOUNDED_SAFE"}
_NOTE = re.compile(r"/\* (BUG|SAFE|DEEP): ([a-z, -]+) \*/")


def annotations(tag: str) -> set[tuple[str, int, str]]:
    out = set()
    for f in sorted(CORPUS.glob("*.c")):
        for n, line in enumerate(f.read_text().splitlines(), 1):
            for m in _NOTE.finditer(line):
                if m[1] == tag:
                    out |= {(f.name, n, k.strip()) for k in m[2].split(",")}
    return out


def test_every_modelled_function_has_a_violation_in_the_corpus() -> None:
    text = "".join(f.read_text() for f in sorted(CORPUS.glob("*.c")))
    for name in MODELLED - {"alloca"}:   # a macro for __builtin_alloca in <alloca.h>
        assert re.search(rf"\b{name}\s*\(", text), name


@pytest.fixture(scope="module")
def rows() -> list[dict[str, object]]:
    if not shutil.which("docker") or subprocess.run(
            ["docker", "image", "inspect", IMAGE], capture_output=True).returncode:
        pytest.skip(f"needs the {IMAGE} Docker image")
    p = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--entrypoint",
         "/opt/vigilant/venv/bin/python", "-e", "PYTHONPATH=/src",
         "-e", "PYTHONDONTWRITEBYTECODE=1", "-v", f"{REPO}:/src:ro", IMAGE,
         "/src/tests/engine_probe.py", "/src/tests/data/soundness"],
        capture_output=True, text=True, timeout=1200)
    assert p.returncode == 0, p.stderr[-2000:]
    result: list[dict[str, object]] = json.loads(p.stdout)
    return result


def _key(r: dict[str, object]) -> tuple[object, object, object]:
    return (r["file"], r["line"], r["kind"])


@pytest.mark.integration
def test_no_engine_calls_a_known_violation_safe(rows: list[dict[str, object]]) -> None:
    bugs = annotations("BUG")
    assert bugs <= {_key(r) for r in rows}, "annotation without an obligation"
    # Several obligations can share a line and kind; at least one is violated,
    # so an engine is wrong only if it calls all of them safe.
    wrong = []
    for b in sorted(bugs):
        for engine in ("ikos", "esbmc"):
            verdicts = [r["verdict"] for r in rows if _key(r) == b and r["engine"] == engine]
            if verdicts and all(v in SAFE for v in verdicts):
                wrong.append((engine, *b))
    assert not wrong, "\n".join(map(str, wrong))


@pytest.mark.integration
def test_no_engine_proves_a_violation_beyond_the_bound(rows: list[dict[str, object]]) -> None:
    deep = annotations("DEEP")
    assert deep and deep <= {_key(r) for r in rows}
    assert not [r for r in rows if _key(r) in deep and r["verdict"] == "PROVEN_SAFE"]


@pytest.mark.integration
def test_safe_lines_are_proven_by_some_engine(rows: list[dict[str, object]]) -> None:
    proven = {_key(r) for r in rows if r["verdict"] == "PROVEN_SAFE"}
    missing = annotations("SAFE") - proven
    detail = [r for r in rows if _key(r) in missing]
    assert not missing, "\n".join(map(str, detail))
