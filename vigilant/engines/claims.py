"""
vigilant/engines/claims.py
──────────────────────────
Map an engine's per-check results ("claims") onto Vigilant-X obligations.

Engines and the frontend do not locate checks the same way (measured
2026-12-10):
* IKOS reports each check at the LLVM debug location of its own expression:
  line-accurate, column somewhere inside the expression.
* ESBMC reports every check of a statement at the statement's first line
  (`return a[0] +\\n a[i] +\\n *p;` puts the `a[i]` and `*p` checks on the
  `return` line), or at a subexpression's. Line matching would let a failure
  on one line pass as a proof on the next. The line is always one of the
  statement's (measured 2026-12-25; the frontend's StatementLines defines
  "statement"), so ESBMC claims are used per statement and kind.

Rules, all erring towards *not* deciding:

* Only kinds the engine checks (`checked`) are decided.
* `per_line=False` (ESBMC): a failing or inconclusive claim voids the safe
  verdicts of its kinds in every statement that includes its line. If no
  obligation of its kinds is in such a statement, it voids them in the whole
  function. An obligation whose statement is not known is voided by any such
  claim in the function. A failing claim on the obligation's own line marks it
  CANDIDATE.
* `per_line=True` (IKOS): an obligation is safe only if a passing check on its
  line establishes exactly its kind (`proves`: a passing "unknown memory
  access" check is not enough for out-of-bounds, a buffer-overflow check
  is), and no check of a compatible kind on that line failed or was
  inconclusive. A non-passing claim that matches no obligation cannot be
  attributed and voids its kinds in the whole function.
* A non-passing claim outside the program's own functions (`foreign`: inside
  the engine's libc model, e.g. an overflow in its `memcpy` body) cannot be
  attributed to a call site. It voids its kinds in the function.
* An obligation in `no_proof` is one the engine does not fully check, so its
  passing checks establish nothing. It can still become CANDIDATE.
* An obligation outside the function's own file (expanded from a header) is
  decided safe only when no claim in the function failed.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from vigilant.frontend.facts import Function
from vigilant.models import ObligationKind as K
from vigilant.models import Verdict
from vigilant.obligations.model import Obligation

ALL_KINDS = frozenset(K)


class Status(StrEnum):
    PASS = "pass"           # holds (or the code is unreachable)
    FAIL = "fail"           # definitely violated on some execution of the harness
    WARN = "warn"           # may be violated (abstract interpretation could not prove it)
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class Claim:
    function: str           # name as the engine reports it
    file: str               # absolute path, or "" if the engine does not say
    line: int
    status: Status
    kinds: frozenset[K]     # obligation kinds this check can stand for
    message: str = ""
    proves: K | None = None  # per_line: the kind a passing check establishes
    violates: frozenset[K] | None = None  # kinds a failure is a violation of, if fewer than `kinds`
    past_bound: bool = False  # failure seen only on paths that overrun the unwinding bound
    foreign: bool = False   # not in a function of the program (engine's libc model)


@dataclass(frozen=True)
class Decision:
    verdict: Verdict | None             # None = undecided by this engine
    message: str = ""
    past_bound: bool = False


def decide(fn: Function, fn_file: str, obligations: tuple[Obligation, ...],
           claims: list[Claim], checked: frozenset[K], *, per_line: bool,
           complete: bool, obligation_file: dict[str, str],
           no_proof: frozenset[str] = frozenset()) -> list[Decision]:
    """One decision per obligation, in order. `fn_file` and `obligation_file`
    (obligation ID -> absolute path) are absolute, to compare with claims."""
    own = [c for c in claims if c.function == fn.name]
    bad = [c for c in own if c.status is not Status.PASS]
    safe_verdict = Verdict.PROVEN_SAFE if complete else Verdict.BOUNDED_SAFE

    def at(c: Claim, o: Obligation) -> bool:
        return (c.line == o.location.line and o.kind in c.kinds
                and (not c.file or c.file == obligation_file[o.id]))

    def may_be(c: Claim, o: Obligation) -> bool:
        """Whether `c` can be a check of `o`."""
        if per_line:
            return at(c, o)
        first, last = o.statement
        return o.kind in c.kinds and first <= c.line <= last

    voided: set[K] = set()
    for c in claims:
        if c.foreign and c.status is not Status.PASS:
            voided |= c.kinds
    for c in bad:
        if not any(may_be(c, o) for o in obligations):
            voided |= c.kinds

    out: list[Decision] = []
    for o in obligations:
        if o.kind not in checked:
            out.append(Decision(None))
            continue
        here = [c for c in own if at(c, o)]
        fails = [c for c in here if c.status is Status.FAIL
                 and (c.violates is None or o.kind in c.violates)]
        if fails:
            fails.sort(key=lambda c: c.past_bound)   # prefer a trace within the bound
            out.append(Decision(Verdict.CANDIDATE, fails[0].message, fails[0].past_bound))
            continue
        if (o.id in no_proof or o.kind in voided
                or any(c.status is not Status.PASS for c in here)
                or any(may_be(c, o) for c in bad)
                or (not per_line and o.statement == (0, 0)
                    and any(o.kind in c.kinds for c in bad))):
            out.append(Decision(None))
            continue
        if obligation_file[o.id] != fn_file and bad:
            out.append(Decision(None))
            continue
        if per_line and not any(c.proves is o.kind for c in here):
            out.append(Decision(None))
            continue
        out.append(Decision(safe_verdict))
    return out
