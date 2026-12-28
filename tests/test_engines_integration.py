"""Phase 2: real engines on small functions with known violations.

Each engine is judged on its own. In the funnel a false proof by one engine can
be hidden by the other disagreeing, until the other one times out.

Every function in libc.MODELLED must have a violation through it here: that is
the evidence for letting a cone that calls it be proven safe.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from vigilant.engines.libc import (
    ESBMC_MODELLED,
    MODEL_LIMITS,
    MODELLED,
    STUBBED,
    STUBBED_VALUES,
    STUBS,
    stub_args,
)

REPO = Path(__file__).resolve().parent.parent
CORPUS = REPO / "tests" / "data" / "soundness"
IMAGE = "vigilant-x:dev"
SAFE = {"PROVEN_SAFE", "BOUNDED_SAFE"}
_NOTE = re.compile(r"/\* (BUG|SAFE|DEEP|TRACE): ([a-z, -]+) \*/")


def annotations(tag: str, corpus: Path = CORPUS) -> set[tuple[str, int, str]]:
    out = set()
    for f in sorted(corpus.glob("*.c")):
        for n, line in enumerate(f.read_text().splitlines(), 1):
            for m in _NOTE.finditer(line):
                if m[1] == tag:
                    out |= {(f.name, n, k.strip()) for k in m[2].split(",")}
    return out


def test_every_modelled_function_has_a_violation_in_the_corpus() -> None:
    text = "".join(f.read_text() for f in sorted(CORPUS.glob("*.c")))
    for name in MODELLED - {"alloca"}:   # a macro for __builtin_alloca in <alloca.h>
        assert re.search(rf"\b{name}\s*\(", text), name


def probe(corpus: Path, *flags: str) -> list[dict[str, object]]:
    if not shutil.which("docker") or subprocess.run(
            ["docker", "image", "inspect", IMAGE], capture_output=True).returncode:
        pytest.skip(f"needs the {IMAGE} Docker image")
    p = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--entrypoint",
         "/opt/vigilant/venv/bin/python", "-e", "PYTHONPATH=/src",
         "-e", "PYTHONDONTWRITEBYTECODE=1", "-v", f"{REPO}:/src:ro", IMAGE,
         "/src/tests/engine_probe.py", f"/src/{corpus.relative_to(REPO)}", *flags],
        capture_output=True, text=True, timeout=1200)
    assert p.returncode == 0, p.stderr[-2000:]
    result: list[dict[str, object]] = json.loads(p.stdout)
    return result


@pytest.fixture(scope="module")
def rows() -> list[dict[str, object]]:
    return probe(CORPUS)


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


@pytest.mark.integration
def test_strings_longer_than_the_bound_do_not_hide_what_follows(
        rows: list[dict[str, object]]) -> None:
    """Regression: BOUNDED_SAFE for a definite violation after a 13-character file name."""
    found = {_key(r) for r in rows if r["engine"] == "esbmc" and r["verdict"] == "CANDIDATE"}
    assert annotations("TRACE") and not annotations("TRACE") - found


def test_every_loop_of_a_string_model_has_its_own_bound() -> None:
    """ESBMC numbers them from 0; a missing one is cut at the general bound."""
    text = STUBS.read_text()
    bounds = stub_args()[-1].split(",")
    for name, start in (("vx_format", "static size_t vx_format("), ("vx_scan", "#define VX_SCAN("),
                        ("vx_string", "static void vx_string("),
                        ("vx_length", "static size_t vx_length(")):
        body = text[text.index(start):]
        body = body[:body.index("\n", body.index("}"))] if name == "vx_string" \
            else re.split(r"\n}|\n  }\n", body)[0]
        loops = len(re.findall(r"\b(?:for|while) \(", body))
        assert loops and sum(f"@{name}:" in b for b in bounds) == loops, name


FLAGS = ("-O3", "-std=c99", "-march=haswell", "-pthread", "-Wp,-DFROM_WP=1", "-DGIVEN_THEN_TAKEN",
         "-UGIVEN_THEN_TAKEN", "-Wp,-D_FORTIFY_SOURCE=2", "-fsanitize=address")


@pytest.mark.integration
def test_engines_see_the_macros_that_flags_define() -> None:
    """Regression: -O3 was dropped, and with it __OPTIMIZE__. What ESBMC then
    called safe was the branch that is not compiled."""
    corpus = REPO / "tests" / "data" / "flags"
    rows = probe(corpus, *FLAGS)
    assert not {r["function"] for r in rows} & {"fortify_is_seen", "sanitizer_is_seen"}
    bugs, safe = annotations("BUG", corpus), annotations("SAFE", corpus)
    assert bugs | safe <= {_key(r) for r in rows}
    for engine in ("ikos", "esbmc"):
        got = {_key(r): r["verdict"] for r in rows if r["engine"] == engine}
        assert {k for k in bugs if got[k] in SAFE} == set(), engine
        assert {k for k in safe if got[k] != "PROVEN_SAFE"} == set(), engine


PROBES = REPO / "tests" / "data" / "libc" / "probes.c"
PROBES32 = PROBES.with_name("probes32.c")
_PROBE = re.compile(r"/\* (BUG|SAFE|OOB|UAF) \*/$")


def test_every_library_model_has_a_probe() -> None:
    text = PROBES.read_text()
    corpus = "".join(f.read_text() for f in CORPUS.glob("*.c"))
    for name in (ESBMC_MODELLED | STUBBED | STUBBED_VALUES) - {
            "alloca", "__ctype_b_loc", "__errno_location",        # alloca, isdigit(), errno
            "__builtin_va_start", "__builtin_va_end"}:
        # vsprintf shares everything but the size with sprintf and vsnprintf
        assert name == "vsprintf" or re.search(rf"\b{name}\s*\(", text + corpus), name


def test_model_limits_match_the_models() -> None:
    text = STUBS.read_text()
    for name, limit in MODEL_LIMITS.items():
        body = text[text.index(f"{name}(") :]
        size = re.search(r"characters?$", limit) and re.search(r"\d+", limit)
        assert size and f"[{size[0]}]" in body[:body.index("\n}")], name


def test_calls_of_every_checking_model_are_obligations() -> None:
    """Else a bad argument fails inside the model and no check reports it."""
    text = (REPO / "vigilant" / "native" / "facts.cpp").read_text()
    listed = text[text.index("isLibcBufferFunction"):]
    listed = listed[:listed.index("};")]
    assert not {n for n in STUBBED - {"realloc"} if f'"{n}"' not in listed}


@pytest.mark.integration
@pytest.mark.parametrize("probes, flags", [
    (PROBES, ("-m64",)), (PROBES32, ("-m32",)),
    # glibc then defines some functions in its headers.
    (PROBES, ("-O2",)), (PROBES, ("-O2", "-D_FORTIFY_SOURCE=2"))])
def test_library_probes(tmp_path: Path, probes: Path, flags: tuple[str, ...]) -> None:
    """The whole funnel on ~190 library calls, with good and bad arguments.
    Regression for -m32: the models did not parse there, so nothing was decided."""
    if not shutil.which("docker") or subprocess.run(
            ["docker", "image", "inspect", IMAGE], capture_output=True).returncode:
        pytest.skip(f"needs the {IMAGE} Docker image")
    shutil.copy(probes, tmp_path)
    (tmp_path / "compile_commands.json").write_text(json.dumps([
        {"directory": "/w", "file": probes.name,
         "arguments": ["cc", "-std=gnu11", *flags, "-w", "-c", probes.name]}]))
    p = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}",
         "-e", "HOME=/tmp", "-e", "PYTHONPATH=/src", "-e", "PYTHONDONTWRITEBYTECODE=1",
         "-v", f"{REPO}:/src:ro", "-v", f"{tmp_path}:/w", "-w", "/src", "--entrypoint",
         "/opt/vigilant/venv/bin/python", IMAGE, "-m", "vigilant.cli", "verify", "-p", "/w",
         "-r", "/w", "-j", "4", "--no-replay", "--show-candidates", "--out", "/w/o.json"],
        capture_output=True, text=True, timeout=600)
    assert p.returncode == 3, p.stderr[-2000:]
    verdicts: dict[tuple[int, str], set[str]] = {}
    for r in json.loads((tmp_path / "o.json").read_text())["verdicts"]:
        verdicts.setdefault((r["line"], r["kind"]), set()).add(r["verdict"])
    either = ("out-of-bounds", "null-deref")
    kinds = {"BUG": either, "SAFE": either, "OOB": either[:1], "UAF": ("use-after-free",)}
    wrong = []
    for n, line in enumerate(probes.read_text().splitlines(), 1):
        if m := _PROBE.search(line):
            got = set().union(*(verdicts.get((n, k), set()) for k in kinds[m[1]]))
            ok = got == {"PROVEN_SAFE"} if m[1] == "SAFE" else not got <= SAFE
            if not ok:
                wrong.append((line, sorted(got)))
    assert not wrong, "\n".join(map(str, wrong))
