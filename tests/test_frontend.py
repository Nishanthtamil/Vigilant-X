"""Phase 1: compile DB ingest, native facts, call graph, obligation IDs, store."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vigilant.frontend.callgraph import build
from vigilant.frontend.compile_db import (
    CompileDBError,
    CompileUnit,
    flags_hash,
    load_compile_db,
    semantic_flags,
)
from vigilant.frontend.facts import DEFAULT_HELPER, UnitStatus
from vigilant.pipeline import Analysis, analyze
from vigilant.store.sqlite import Store

needs_helper = pytest.mark.skipif(not DEFAULT_HELPER.is_file(),
                                  reason="vigilant-facts not built (vigilant/native)")


def _project(tmp: Path, files: dict[str, str], flags: list[str] | None = None) -> Path:
    entries = []
    for name, src in files.items():
        (tmp / name).write_text(src)
        compiler = "c++" if name.endswith(".cpp") else "cc"
        # Absolute source paths, as CMake writes them.
        entries.append({"directory": str(tmp), "file": str(tmp / name),
                        "arguments": [compiler, "-c", str(tmp / name), "-o", name + ".o",
                                      *(flags or [])]})
    (tmp / "compile_commands.json").write_text(json.dumps(entries))
    return tmp


def _run(tmp: Path) -> Analysis:
    return analyze(tmp, tmp, jobs=2)


# ── compile DB ───────────────────────────────────────────────────────────────

def test_missing_compile_db_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(CompileDBError):
        load_compile_db(tmp_path)


def test_command_string_and_sorting(tmp_path: Path) -> None:
    (tmp_path / "compile_commands.json").write_text(json.dumps([
        {"directory": str(tmp_path), "file": "b.c", "command": "cc -c 'b.c' -DX=\"1 2\""},
        {"directory": str(tmp_path), "file": "a.c", "arguments": ["cc", "-c", "a.c"]},
        {"directory": str(tmp_path), "file": "start.S", "arguments": ["cc", "-c", "start.S"]},
    ]))
    units = load_compile_db(tmp_path)
    assert [u.file.name for u in units] == ["a.c", "b.c"]
    assert units[1].arguments == ("cc", "-c", "b.c", "-DX=1 2")


def test_flags_hash_keeps_only_semantics_outside_the_ast(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    src = root / "src" / "a.c"
    src.write_text("")

    def unit(*extra: str) -> CompileUnit:
        return CompileUnit(file=src, directory=root,
                           arguments=("cc", "-c", str(src), *extra))

    base = unit("-O2", f"-I{root}/include", "-o", "a.o", "-Wall", "-g", "-MD", "-MF", "a.d",
                "-DZLIB_DLL", "-fPIC", "-std=c99", "--target=x86_64-linux-gnu",
                "-include", f"{root}/config.h")
    assert semantic_flags(base, root) == ["-std=c99", "--target=x86_64-linux-gnu"]
    assert flags_hash(base, root) == flags_hash(
        unit("-std=c99", "--target=x86_64-linux-gnu", "-O0"), root)
    assert flags_hash(base, root) != flags_hash(unit("-std=c99", "-fwrapv"), root)
    assert flags_hash(unit("-m32"), root) != flags_hash(unit(), root)


# ── facts and obligations ────────────────────────────────────────────────────

SAMPLE = """\
#include <stdlib.h>
int scale(int *p, int n) {
  int k;
  if (n > 3) k = 2;
  return p[n] * k / n;  /* subscript, mul, div, uninit read */
}
"""


@needs_helper
def test_obligations_from_sample(tmp_path: Path) -> None:
    a = _run(_project(tmp_path, {"a.c": SAMPLE}))
    assert a.facts.unit_counts[UnitStatus.OK] == 1
    kinds = sorted((o.kind.value, o.detail) for o in a.obligations)
    assert kinds == sorted([
        ("out-of-bounds", "subscript"), ("null-deref", "subscript"),
        ("use-after-free", "subscript"), ("signed-overflow", "*"),
        ("signed-overflow", "/"), ("div-by-zero", "/"), ("uninit-read", "k"),
    ])


@needs_helper
def test_ids_are_deterministic(tmp_path: Path) -> None:
    p = _project(tmp_path, {"a.c": SAMPLE})
    assert _run(p).set_hash == _run(p).set_hash


@needs_helper
def test_ids_survive_moving_and_comments_but_not_edits(tmp_path: Path) -> None:
    p = _project(tmp_path, {"a.c": SAMPLE})
    before = {o.id for o in _run(p).obligations}

    (p / "a.c").write_text(SAMPLE.replace("#include <stdlib.h>\n",
                                          "#include <stdlib.h>\n/* moved */\n\n\n"))
    moved = _run(p)
    assert {o.id for o in moved.obligations} == before
    assert {o.location.line for o in moved.obligations} == {8}  # locations still move

    (p / "a.c").write_text(SAMPLE.replace("k = 2", "k = 3"))
    assert {o.id for o in _run(p).obligations}.isdisjoint(before)


@needs_helper
def test_flags_change_function_hash(tmp_path: Path) -> None:
    p = _project(tmp_path, {"a.c": SAMPLE})
    h1 = _run(p).facts.functions[0].function_hash
    _project(tmp_path, {"a.c": SAMPLE}, flags=["-fwrapv"])
    assert _run(p).facts.functions[0].function_hash != h1


@needs_helper
def test_compile_errors_are_not_analysed(tmp_path: Path) -> None:
    a = _run(_project(tmp_path, {"bad.c": "int f(void) { return undeclared; }\n",
                                 "ok.c": "int g(int x) { return x + 1; }\n"}))
    status = {u.file: u.status for u in a.facts.units}
    assert status == {"bad.c": UnitStatus.COMPILE_ERRORS, "ok.c": UnitStatus.OK}
    assert [f.name for f in a.facts.functions] == ["g"]
    assert a.summary()["coverage_complete"] is False


@needs_helper
def test_unevaluated_and_address_only_have_no_sites(tmp_path: Path) -> None:
    src = ("#include <stdlib.h>\n"
           "int *f(int *p) { int *q = malloc(sizeof(*p)); free(q); return &p[2]; }\n")
    a = _run(_project(tmp_path, {"a.c": src}))
    assert sorted(o.kind.value for o in a.obligations) == ["double-free", "mismatched-dealloc"]


CPP = """\
struct Base { virtual int run(int x) { return x; } virtual ~Base() {} };
struct Mid : Base { int run(int x) override { return x + 1; } };
struct Leaf : Mid { int run(int x) override { return x * 2; } };
static int twice(int x) { return 2 * x; }
int (*hook)(int) = twice;
int drive(Base *b, int v) { return b->run(v) + hook(v); }
"""


@needs_helper
def test_callgraph_cha_and_indirect(tmp_path: Path) -> None:
    a = _run(_project(tmp_path, {"a.cpp": CPP}))
    names = {f.usr: f.name for f in a.facts.functions}
    drive = next(u for u, n in names.items() if n == "drive")
    callees = sorted(names[c] for c in a.graph.edges[drive])
    assert callees == ["Base::run", "Leaf::run", "Mid::run", "twice"]


def test_tarjan_orders_callees_first() -> None:
    from vigilant.frontend.callgraph import _tarjan
    sccs = _tarjan({"main": ("a",), "a": ("b",), "b": ("a", "c"), "c": ()})
    assert sccs == (("c",), ("a", "b"), ("main",))
    assert build([], frozenset()).edges == {}


@needs_helper
def test_store_dedupes_by_content(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    p = _project(tmp_path / "src", {"a.c": SAMPLE})
    a = _run(p)
    with Store(tmp_path / "store.sqlite") as s:
        r1 = s.record_run(a.facts, a.obligations, "rev1", {}, a.set_hash)
        r2 = s.record_run(a.facts, a.obligations, "rev1", {}, a.set_hash)
        assert s.run_obligation_ids(r1) == s.run_obligation_ids(r2)
        assert s.counts() == {"runs": 2, "functions": 1, "obligations": 7, "verdicts": 0}


ANON = """\
struct tree { union { unsigned short freq; unsigned short code; } fc; int len; };
static int code_of(struct tree *t, int i) { return t[i].fc.code + t[i].len; }
int use(struct tree *t) { struct { int a; } local = {1}; return code_of(t, local.a); }
"""


@needs_helper
def test_ids_do_not_depend_on_checkout_path(tmp_path: Path) -> None:
    # Regression: Clang spells anonymous records "(unnamed at /abs/path:L:C)".
    (tmp_path / "one").mkdir()
    (tmp_path / "two" / "deeper").mkdir(parents=True)
    a = _run(_project(tmp_path / "one", {"a.c": ANON}, flags=[f"-I{tmp_path}/one"]))
    b = _run(_project(tmp_path / "two" / "deeper", {"a.c": ANON},
                      flags=[f"-I{tmp_path}/two/deeper"]))
    assert a.obligations and a.set_hash == b.set_hash


GLOBALS = """\
const int table[4] = {1, 2, 3, 4};
int counter;
static int limit = 3;
static int bump(void) { return ++counter; }
int next(int i) {
  static int calls;
  calls++;
  return table[i & 3] + bump() + limit;
}
"""


LITERALS = """
enum { N = 2 };
int target;
const char *const words[3] = {"ab", (const char *)0, "c" "d"};
const int sizes[2] = {N, -(int)sizeof target};
int *const to_variable = &target;
int (*const to_function)(void) = 0;
int f(void);
int (*const calls_f)(void) = f;
int *const unnamed = (int[1]){0};
int changes = 3;
extern const char *const elsewhere[2];
int f(void) {
  return words[0] && sizes[0] && to_variable && to_function && calls_f && unnamed && changes
         && elsewhere[0];
}
"""


@needs_helper
def test_constants_that_hold_only_literals(tmp_path: Path) -> None:
    a = _run(_project(tmp_path, {"a.c": LITERALS}))
    names = {g.usr: g.name for f in a.facts.functions for g in f.globals}
    assert {names[u] for u in a.facts.literal_globals} == {"words", "sizes", "to_function"}


@needs_helper
@pytest.mark.parametrize("other, literal", [
    ('const char *const t[1] = {"b"};', True),
    ("char c; const char *const t[1] = {&c}; int g(void) { return t[0][0]; }", False),
    ("char c; const char *const t[1] = {&c}; int g(void) { return 0; }", False),   # no use of it
    ("const char *const t[1];", False)])
def test_a_table_is_literal_only_if_every_definition_is(
        tmp_path: Path, other: str, literal: bool) -> None:
    a = _run(_project(tmp_path, {
        "a.c": 'const char *const t[1] = {"a"}; int f(void) { return t[0][0]; }', "b.c": other}))
    assert a.facts.literal_globals == ({"c:@t"} if literal else set())


@needs_helper
def test_globals_and_static_locals(tmp_path: Path) -> None:
    a = _run(_project(tmp_path, {"a.c": GLOBALS}))
    fns = {f.name: f for f in a.facts.functions}
    used = {g.name: g.is_const for g in fns["next"].globals}
    assert used == {"table": True, "limit": False}   # static local `calls` is not a global
    assert "mutable-static-local" in fns["next"].features
    assert [g.name for g in fns["bump"].globals] == ["counter"]
    reach = a.graph.reachable(fns["next"].usr)
    reached = {g.name for f in a.facts.functions if f.usr in reach for g in f.globals}
    assert reached == {"table", "limit", "counter"}


INNER = """
struct s { char b[4]; char tail[8]; int x; }; struct f { int n; char data[]; };
int whole(int i) { int a[4] = {0}; return a[i] + "abc"[i]; }
int pointer(struct s *p, int i) { return p[i].x; }
int flexible(struct f *p, int i) { return p->data[i]; }
int fits(struct s *p, int i) { return p[i].b[3]; }
int member(struct s *p, int i) { return p->b[i]; }
int too_far(struct s *p) { return p->b[4]; }
int both(struct s (*p)[3], int i) { return (*p)[i].b[i]; }
int rows(int i) { int m[4][4] = {{0}}; return m[i][i]; }
int row_fits(int i) { int m[4][4] = {{0}}; return m[i][0]; }
int through_pointer(int i) { int *t[4] = {0}; return t[i][i]; }
"""


@needs_helper
def test_subscripts_of_arrays_inside_larger_objects(tmp_path: Path) -> None:
    a = _run(_project(tmp_path, {"a.c": INNER}))
    got: dict[str, list[bool]] = {}
    for o in a.obligations:
        if o.kind.value == "out-of-bounds" and o.detail == "subscript":
            got.setdefault(o.function_name, []).append(o.inner_array)
    assert got == {
        "whole": [False, False], "pointer": [False], "flexible": [False], "fits": [False, False],
        "member": [True], "too_far": [True], "both": [True, True], "rows": [True, True],
        "row_fits": [False, False], "through_pointer": [False, False]}
