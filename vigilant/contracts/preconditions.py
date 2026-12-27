"""
vigilant/contracts/preconditions.py
───────────────────────────────────
Inferred preconditions of public functions (ARCHITECTURE §5.1-2).

The callers of a public function are not known, so it is judged on arbitrary
arguments, and `int get(struct s *p) { return p->n; }` fails: p may be NULL.
Nobody can check what a library's user passes. So Vigilant-X asks a second
question: would the check hold if the arguments were sensible? The one
precondition tried so far:

    every pointer argument points to a heap block of its own that holds exactly
    one object of its type (one byte for void *), with arbitrary contents.

A pointer inside such an object stays arbitrary, and so does every other
argument and global. The run is otherwise the same as T1's.

The answer never changes a verdict. The check stays CANDIDATE or UNKNOWN, and
"safe if the precondition holds" is reported next to it and counted apart:
nothing here shows that the precondition is kept, or that the author meant it.
"""

from __future__ import annotations

import re

from vigilant.engines.base import POSSIBLE_VIOLATION, ObligationResult
from vigilant.frontend.facts import Function
from vigilant.models import Verdict

_SIGNATURE = re.compile(r"[^()]*\((?P<params>.*)\)")


def pointer_params(fn: Function) -> tuple[int, ...]:
    """Indices of the parameters that point to objects. The signature has
    canonical types, so typedefs of pointers are seen through."""
    m = _SIGNATURE.fullmatch(fn.signature)
    if m is None:       # returns a function pointer, for example
        return ()
    types, depth = [""], 0
    for c in m["params"]:
        depth += (c in "([{") - (c in ")]}")
        if c == "," and depth == 0:
            types.append("")
        else:
            types[-1] += c
    if len(types) - fn.is_variadic != len(fn.params):
        return ()
    return tuple(i for i, t in enumerate(types[:len(fn.params)]) if t.strip().endswith("*"))


def describe(params: tuple[int, ...]) -> str:
    which = ", ".join(str(i + 1) for i in params)
    return (f"inferred, not checked: pointer argument(s) {which} each point to a heap block of "
            "their own that holds one object of their type")


def may_help(result: ObligationResult) -> bool:
    """Whether T1 finished and found a violation, which other arguments may rule
    out. After a timeout or a blocker another run would end the same way."""
    return result.verdict is Verdict.CANDIDATE or any(
        a.kind == "unknown-reason" and a.detail == POSSIBLE_VIOLATION for a in result.assumptions)
