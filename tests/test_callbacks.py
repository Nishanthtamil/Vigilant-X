"""Callback contracts without engines: reading, fitting and applying them."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vigilant.contracts import callbacks as cb
from vigilant.contracts.dirty import fingerprints
from vigilant.engines.cone import cone_of
from vigilant.pipeline import Analysis, analyze

ALLOC = cb.Contract("st.get", "allocates", size="arg0")
HEAD = ("#include <stdlib.h>\n"
        "typedef struct st { void *(*get)(unsigned long); void (*put)(void *); } st;\n")


def _analysis(tmp_path: Path, **files: str) -> Analysis:
    for name, text in files.items():
        (tmp_path / f"{name}.c").write_text(HEAD + text)
    db = tmp_path / "compile_commands.json"
    db.write_text(json.dumps([{"directory": str(tmp_path), "file": f"{n}.c",
                               "arguments": ["cc", "-c", f"{n}.c"]} for n in sorted(files)]))
    return analyze(db, tmp_path)


def _check(tmp_path: Path, *contracts: cb.Contract, **files: str) -> cb.Callbacks:
    return cb.check(list(contracts or (ALLOC,)), _analysis(tmp_path, **files), tmp_path,
                    lambda source, unit: "")


@pytest.mark.parametrize(("text", "message"), [
    ("[[callback]\n", "contracts.toml"),
    ("[other]\n", "only"),
    ('[[callback]]\npointer = "zalloc"\npromise = "allocates"\nsize = "arg0"\n', "record.field"),
    ('[[callback]]\npointer = "a.b"\npromise = "is fine"\n', "promise must be"),
    ('[[callback]]\npointer = "a.b"\npromise = "allocates"\n', "takes exactly size"),
    ('[[callback]]\npointer = "a.b"\npromise = "frees"\nblock = "arg0"\nsize = "arg1"\n',
     "takes exactly block"),
    ('[[callback]]\npointer = "a.b"\npromise = "allocates"\nsize = "arg0); free(p"\n', "size is"),
    ('[[callback]]\npointer = "a.b"\npromise = "frees"\nblock = "0"\n', "block is"),
    (2 * '[[callback]]\npointer = "a.b"\npromise = "frees"\nblock = "arg0"\n', "two contracts"),
])
def test_unusable_files_are_refused(tmp_path: Path, text: str, message: str) -> None:
    f = tmp_path / "contracts.toml"
    f.write_text(text)
    with pytest.raises(cb.ContractError, match=message):
        cb.load(f)


def test_a_contract_must_fit_the_type() -> None:
    assert cb.split_signature("void *(void *, unsigned int)") == ("void *", ["void *",
                                                                            "unsigned int"])
    for other in ("int (struct s *)", "void *(unsigned long, ...)", "void *(double)",
                  "void (void (*)(int))"):
        assert cb.split_signature(other) is None
    assert not cb.fits(ALLOC, "void *", ["unsigned long"])
    assert cb.fits(ALLOC, "void", ["unsigned long"])
    assert cb.fits(ALLOC, "void *", ["void *"])
    assert cb.fits(cb.Contract("a.b", "frees", block="arg1"), "void", ["void *"])


def test_the_call_is_made_to_the_model_on_the_same_line(tmp_path: Path) -> None:
    held = _check(tmp_path, a="#define GET(s, n) (*((s)->get))(n)\n"
                              "void *f(st *s) { return GET(s, 4); }\n"
                              "void *g(st *s) { return s->get( 5 ); }\n")
    assert not held.rejected
    copy = (held.overlay() / "src" / "a.c").read_text().splitlines()
    assert copy[2] == "#define GET(s, n) __vx_c0(((s)->get) != 0, n)"
    assert copy[4] == "void *g(st *s) { return __vx_c0((s->get) != 0,  5 ); }"
    assert "return malloc(arg0);" in (held.overlay() / "models.h").read_text()
    assert (tmp_path / "a.c").read_text().count("__vx") == 0


@pytest.mark.parametrize(("code", "why"), [
    ("int f(void) { return 0; }", "no call goes through it"),
    # one macro, two pointers
    ("typedef struct { void *(*get)(unsigned long); } other;\n#define GET(s) (s)->get(4)\n"
     "void *f(st *s) { return GET(s); }\nvoid *g(other *s) { return GET(s); }",
     "also stands for another call"),
    # the same, but the other record has no name
    ("struct { void *(*get)(unsigned long); } none;\n#define GET(s) (s)->get(4)\n"
     "void *f(st *s) { return GET(s); }\nvoid *g(void) { return GET(&none); }",
     "also stands for another call"),
    # the pointer comes from a macro argument
    ("#define CALL(f) (f)(4)\nvoid *f(st *s) { return CALL(s->get); }", "not in one piece"),
    # an indirect call inside the callee of another
    ("typedef struct in { st *(*pick)(void); } in;\n"
     "void *f(in *x) { return (x->pick())->get(4); }", "another indirect call"),
    ("void *f(st *s) { return (s\n->get)(4) ; }\nvoid *g(st *s) { return (*\ns->get)(4); }",
     "several lines"),
    ("void *malloc(unsigned long n) { return 0; }\nvoid *f(st *s) { return s->get(4); }",
     "the project defines malloc"),
    ("extern void *lib_get(unsigned long);\nvoid h(st *s) { s->get = lib_get; }\n"
     "void *f(st *s) { return s->get(4); }", "lib_get, which may be the callback, is not in"),
])
def test_calls_that_cannot_be_replaced_reject_the_contract(tmp_path: Path, code: str,
                                                           why: str) -> None:
    held = _check(tmp_path, a=code)
    assert why in held.rejected["st.get"]
    assert not held.applied and not held.edits
    assert "contract REJECTED: st.get" in held.lines()[0]


def test_a_contract_opens_only_its_own_calls(tmp_path: Path) -> None:
    analysis = _analysis(tmp_path, a="void f(st *s) { s->get(4); }\nvoid g(st *s) { s->put(0); }")
    held = cb.check([ALLOC], analysis, tmp_path, lambda source, unit: "")
    assert list(held.applied) == ["st.get"]
    by = {f.usr: f for f in analysis.facts.functions}
    blocked = {f.name: bool(cone_of(f, analysis.graph, by).esbmc_blockers(linked=False))
               for f in by.values()}
    assert blocked == {"f": False, "g": True}


def test_pr_mode_sees_a_changed_promise(tmp_path: Path) -> None:
    prints = []
    for size in ("arg0", "arg0 + 8"):
        analysis = _analysis(tmp_path, a="void *f(st *s) { return s->get(4); }")
        cb.check([cb.Contract("st.get", "allocates", size=size)], analysis, tmp_path,
                 lambda source, unit: "")
        prints.append(fingerprints(analysis))
    assert prints[0] != prints[1]


def test_a_table_calls_only_what_it_holds(tmp_path: Path) -> None:
    analysis = _analysis(tmp_path, a=(
        "static int one(int x) { return x; }\nstatic int two(int x) { return x; }\n"
        "int (*other)(int) = two;\nstatic int (*const t[])(int) = {one};\n"
        "int f(void) { return t[0](1); }\nint g(void) { return other(1); }\n"))
    name = {f.usr: f.name for f in analysis.facts.functions}
    calls = {name[u]: {name[v] for v in vs} for u, vs in analysis.graph.edges.items()}
    assert calls["f"] == {"one"} and calls["g"] == {"one", "two"}
