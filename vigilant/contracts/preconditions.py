"""
vigilant/contracts/preconditions.py
───────────────────────────────────
Inferred preconditions of public functions (ARCHITECTURE §5.1-2).

The callers of a public function are not known, so it is judged on arbitrary
arguments, and `int get(struct s *p) { return p->n; }` fails: p may be NULL.
Nobody can check what a library's user passes. So Vigilant-X asks a second
question: would the check hold if the arguments were sensible? Two
preconditions are tried, the second for what the first leaves open:

1. every pointer argument points to a heap block of its own that holds exactly
   one object of its type (one byte for void *);
2. the same, but where an integer argument follows directly, as in
   `(buf, len)`, the block holds that many objects. The integer is not negative.
   Only for pointers to numbers, characters or void: in zlib the integer after a
   pointer to a struct is a level, a flag or a number of bits.

That the integer is a length is a guess from its position. A wrong guess, as in
`(int *result, int flags)`, gives a precondition no caller has in mind, which is
one more reason to spell it out and to count these results apart.

The contents are arbitrary. A pointer inside such an object stays arbitrary, and
so does every other argument and global. The run is otherwise the same as T1's.

The answer never changes a verdict. The check stays CANDIDATE or UNKNOWN, and
"safe if the precondition holds" is reported next to it and counted apart:
nothing here shows that the precondition is kept, or that the author meant it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from vigilant.engines.base import POSSIBLE_VIOLATION, ObligationResult
from vigilant.frontend.facts import Function
from vigilant.models import Verdict

# Canonical types, so size_t is `unsigned long`. Not char or _Bool: no lengths.
_LENGTH = re.compile(r"(?:unsigned )?(?:short|int|long|long long)")
_BUFFER = re.compile(r"(?:const )?(?:void|float|double|(?:(?:un)?signed )?"
                     r"(?:char|short|int|long|long long)) \*")
_SIGNATURE = re.compile(r"[^()]*\((?P<params>.*)\)")


@dataclass(frozen=True)
class Pointer:
    """Parameter `index` points to one object, or to as many as parameter
    `length` says."""
    index: int
    length: int | None = None


def _types(fn: Function) -> list[str]:
    """Canonical parameter types: typedefs are seen through."""
    m = _SIGNATURE.fullmatch(fn.signature)
    if m is None:       # returns a function pointer, for example
        return []
    types, depth = [""], 0
    for c in m["params"]:
        depth += (c in "([{") - (c in ")]}")
        if c == "," and depth == 0:
            types.append("")
        else:
            types[-1] += c
    if len(types) - fn.is_variadic != len(fn.params):
        return []
    return [t.strip() for t in types[:len(fn.params)]]


def preconditions(fn: Function) -> list[tuple[Pointer, ...]]:
    """The preconditions to try, in this order."""
    types = _types(fn)
    pointers = [i for i, t in enumerate(types) if t.endswith("*")]
    if not pointers:
        return []
    single = tuple(Pointer(i) for i in pointers)
    sized = tuple(Pointer(i, i + 1 if i + 1 < len(types) and _BUFFER.fullmatch(types[i])
                          and _LENGTH.fullmatch(types[i + 1]) else None) for i in pointers)
    return [single] if sized == single else [single, sized]


def harness_lines(pointers: tuple[Pointer, ...]) -> list[str]:
    """C statements that make the parameters __vx_p<i> as described."""
    out = []
    for p in pointers:
        x = f"__vx_p{p.index}"
        size = f"sizeof *{x}"
        if p.length is not None:
            n = f"__vx_p{p.length}"
            # No object is larger than PTRDIFF_MAX bytes, so no caller has one.
            out.append(f"if ({n} < 0 || (__SIZE_TYPE__){n} > __PTRDIFF_MAX__ / {size}) return;")
            size += f" * (__SIZE_TYPE__){n}"
        out.append(f"{x} = __builtin_malloc({size}); if (!{x}) return;")
    return out


def describe(pointers: tuple[Pointer, ...]) -> str:
    each = "; ".join(
        f"argument {p.index + 1} points to " + (
            "one object of its type" if p.length is None else
            f"as many objects of its type as argument {p.length + 1} says") for p in pointers)
    return f"inferred, not checked: {each}; each in a heap block of its own"


def may_help(result: ObligationResult) -> bool:
    """Whether T1 finished and found a violation, which other arguments may rule
    out. After a timeout or a blocker another run would end the same way."""
    return result.verdict is Verdict.CANDIDATE or any(
        a.kind == "unknown-reason" and a.detail == POSSIBLE_VIOLATION for a in result.assumptions)
