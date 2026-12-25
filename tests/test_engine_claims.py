"""Phase 2: mapping engine claims onto obligations (engines/claims.py).

Every rule here errs towards UNKNOWN. A test that turns an undecided
obligation into a safe one is a soundness regression (CLAUDE.md).
"""

from __future__ import annotations

from vigilant.engines.claims import ALL_KINDS, Claim, Decision, Status, decide
from vigilant.models import ObligationKind as K
from vigilant.models import Verdict
from vigilant.obligations.model import Obligation

from .engine_helpers import function, obligation

FN = function("f")
FILE = "/x/a.c"
CHECKED = frozenset({K.OUT_OF_BOUNDS, K.NULL_DEREF, K.SIGNED_OVERFLOW})


def _claim(line: int, status: Status, kinds: set[K], *, proves: K | None = None,
           fn: str = "f", file: str = FILE, msg: str = "") -> Claim:
    return Claim(function=fn, file=file, line=line, status=status, kinds=frozenset(kinds),
                 message=msg, proves=proves)


def _decide(obls: list[Obligation], claims: list[Claim], *, per_line: bool,
            complete: bool = True, files: dict[str, str] | None = None) -> list[Decision]:
    return decide(FN, FILE, tuple(obls), claims, CHECKED, per_line=per_line,
                  complete=complete, obligation_file=files or {o.id: FILE for o in obls})


def _verdicts(ds: list[Decision]) -> list[Verdict | None]:
    return [d.verdict for d in ds]


# Rules shared by both modes ----------------------------------------------------------

def test_one_decision_per_obligation_in_order() -> None:
    obls = [obligation(f"o{i}", K.OUT_OF_BOUNDS, 3 + i) for i in range(5)]
    assert len(_decide(obls, [], per_line=False)) == 5
    assert len(_decide(obls, [], per_line=True)) == 5


def test_unchecked_kind_is_never_decided() -> None:
    o = obligation("o", K.USE_AFTER_FREE, 3)
    passing = [_claim(3, Status.PASS, {K.USE_AFTER_FREE}, proves=K.USE_AFTER_FREE)]
    assert _verdicts(_decide([o], passing, per_line=False)) == [None]
    assert _verdicts(_decide([o], passing, per_line=True)) == [None]


def test_failing_claim_on_the_obligations_line_is_candidate_with_message() -> None:
    o = obligation("o", K.OUT_OF_BOUNDS, 6)
    for per_line in (False, True):
        d = _decide([o], [_claim(6, Status.FAIL, {K.OUT_OF_BOUNDS}, msg="upper bound")],
                    per_line=per_line)
        assert d == [Decision(Verdict.CANDIDATE, "upper bound")]


def test_claims_of_other_functions_are_ignored() -> None:
    o = obligation("o", K.OUT_OF_BOUNDS, 6)
    other = [_claim(6, Status.FAIL, {K.OUT_OF_BOUNDS}, fn="g")]
    assert _verdicts(_decide([o], other, per_line=False)) == [Verdict.PROVEN_SAFE]


# ESBMC mode: per function and kind ---------------------------------------------------

def test_esbmc_no_failures_is_proven_when_complete_and_bounded_otherwise() -> None:
    o = obligation("o", K.OUT_OF_BOUNDS, 4)
    passing = [_claim(4, Status.PASS, {K.OUT_OF_BOUNDS})]
    assert _verdicts(_decide([o], passing, per_line=False)) == [Verdict.PROVEN_SAFE]
    assert _verdicts(_decide([o], passing, per_line=False, complete=False)) == [
        Verdict.BOUNDED_SAFE]


def test_esbmc_failure_on_another_line_voids_its_kind_in_the_whole_function() -> None:
    # ESBMC puts all checks of a multi-line statement on its first line, so a
    # failure on line 5 may really be the access on line 6.
    on_6 = obligation("a", K.OUT_OF_BOUNDS, 6)
    other_kind = obligation("b", K.NULL_DEREF, 6)
    claims = [_claim(5, Status.FAIL, {K.OUT_OF_BOUNDS})]
    assert _verdicts(_decide([on_6, other_kind], claims, per_line=False)) == [
        None, Verdict.PROVEN_SAFE]


def test_esbmc_failure_voids_only_the_statements_it_can_belong_to() -> None:
    same = obligation("a", K.OUT_OF_BOUNDS, 6, statement=(5, 7))
    loop = obligation("b", K.OUT_OF_BOUNDS, 9, statement=(3, 9))
    after = obligation("c", K.OUT_OF_BOUNDS, 8, statement=(8, 8))
    unknown = obligation("d", K.OUT_OF_BOUNDS, 8)
    claims = [_claim(5, Status.FAIL, {K.OUT_OF_BOUNDS})]
    assert _verdicts(_decide([same, loop, after, unknown], claims, per_line=False)) == [
        None, None, Verdict.PROVEN_SAFE, None]


def test_esbmc_failure_in_no_known_statement_voids_the_whole_function() -> None:
    o = obligation("a", K.OUT_OF_BOUNDS, 8, statement=(8, 8))
    other_kind = obligation("b", K.NULL_DEREF, 5, statement=(5, 5))
    claims = [_claim(5, Status.FAIL, {K.OUT_OF_BOUNDS})]
    assert _verdicts(_decide([o, other_kind], claims, per_line=False)) == [
        None, Verdict.PROVEN_SAFE]


def test_esbmc_inconclusive_claim_voids_its_kinds() -> None:
    o = obligation("o", K.SIGNED_OVERFLOW, 9)
    claims = [_claim(2, Status.INCONCLUSIVE, {K.SIGNED_OVERFLOW})]
    assert _verdicts(_decide([o], claims, per_line=False)) == [None]


def test_esbmc_unrecognised_message_voids_every_kind() -> None:
    obls = [obligation("a", K.OUT_OF_BOUNDS, 4), obligation("b", K.NULL_DEREF, 7)]
    claims = [_claim(2, Status.FAIL, set(ALL_KINDS))]
    assert _verdicts(_decide(obls, claims, per_line=False)) == [None, None]


def test_esbmc_failure_in_the_libc_model_voids_its_kinds() -> None:
    # An overflow in memcpy(a, b, n) is reported inside ESBMC's own memcpy.
    oob, null = obligation("a", K.OUT_OF_BOUNDS, 6), obligation("b", K.NULL_DEREF, 6)
    claims = [Claim(function="memcpy", file="", line=343, status=Status.FAIL,
                    kinds=frozenset({K.OUT_OF_BOUNDS}), foreign=True)]
    assert _verdicts(_decide([oob, null], claims, per_line=False)) == [None, Verdict.PROVEN_SAFE]


def test_no_proof_obligation_is_never_safe_but_can_be_a_candidate() -> None:
    o = obligation("o", K.OUT_OF_BOUNDS, 4)
    for status, want in ((Status.PASS, None), (Status.FAIL, Verdict.CANDIDATE)):
        claim = _claim(4, status, {K.OUT_OF_BOUNDS}, proves=K.OUT_OF_BOUNDS)
        d = decide(FN, FILE, (o,), [claim], CHECKED, per_line=True, complete=True,
                   obligation_file={"o": FILE}, no_proof=frozenset({"o"}))
        assert _verdicts(d) == [want]


# IKOS mode: per line, and a pass must prove the exact kind ---------------------------

def test_ikos_pass_proving_the_kind_is_safe() -> None:
    o = obligation("o", K.OUT_OF_BOUNDS, 4)
    claims = [_claim(4, Status.PASS, {K.OUT_OF_BOUNDS}, proves=K.OUT_OF_BOUNDS)]
    assert _verdicts(_decide([o], claims, per_line=True)) == [Verdict.PROVEN_SAFE]


def test_ikos_no_check_on_the_line_is_not_a_proof() -> None:
    o = obligation("o", K.OUT_OF_BOUNDS, 4)
    claims = [_claim(5, Status.PASS, {K.OUT_OF_BOUNDS}, proves=K.OUT_OF_BOUNDS)]
    assert _verdicts(_decide([o], claims, per_line=True)) == [None]


def test_ikos_weaker_passing_check_is_not_a_proof() -> None:
    # A passing "unknown memory access" check does not establish bounds.
    o = obligation("o", K.OUT_OF_BOUNDS, 4)
    claims = [_claim(4, Status.PASS, {K.OUT_OF_BOUNDS, K.NULL_DEREF})]
    assert _verdicts(_decide([o], claims, per_line=True)) == [None]


def test_ikos_warning_on_the_same_line_blocks_the_proof() -> None:
    o = obligation("o", K.OUT_OF_BOUNDS, 4)
    claims = [_claim(4, Status.PASS, {K.OUT_OF_BOUNDS}, proves=K.OUT_OF_BOUNDS),
              _claim(4, Status.WARN, {K.OUT_OF_BOUNDS})]
    assert _verdicts(_decide([o], claims, per_line=True)) == [None]


def test_ikos_attributed_warning_does_not_void_other_lines() -> None:
    a = obligation("a", K.OUT_OF_BOUNDS, 4)
    b = obligation("b", K.OUT_OF_BOUNDS, 8)
    claims = [_claim(4, Status.WARN, {K.OUT_OF_BOUNDS}),
              _claim(8, Status.PASS, {K.OUT_OF_BOUNDS}, proves=K.OUT_OF_BOUNDS)]
    assert _verdicts(_decide([a, b], claims, per_line=True)) == [None, Verdict.PROVEN_SAFE]


def test_ikos_unattributable_warning_voids_its_kinds_in_the_function() -> None:
    o = obligation("o", K.OUT_OF_BOUNDS, 8)
    claims = [_claim(2, Status.WARN, {K.OUT_OF_BOUNDS}),   # no obligation on line 2
              _claim(8, Status.PASS, {K.OUT_OF_BOUNDS}, proves=K.OUT_OF_BOUNDS)]
    assert _verdicts(_decide([o], claims, per_line=True)) == [None]


def test_ikos_claim_in_another_file_does_not_match() -> None:
    o = obligation("o", K.OUT_OF_BOUNDS, 4)
    claims = [_claim(4, Status.PASS, {K.OUT_OF_BOUNDS}, proves=K.OUT_OF_BOUNDS,
                     file="/x/other.h")]
    assert _verdicts(_decide([o], claims, per_line=True)) == [None]


# Obligations expanded from a header ---------------------------------------------------

def test_header_obligation_is_undecided_when_anything_in_the_function_failed() -> None:
    o = obligation("o", K.NULL_DEREF, 4, file="a.h")
    files = {"o": "/x/a.h"}
    fail_elsewhere = [_claim(9, Status.FAIL, {K.OUT_OF_BOUNDS}, file=FILE)]
    assert _verdicts(_decide([o], fail_elsewhere, per_line=False, files=files)) == [None]
    assert _verdicts(_decide([o], [], per_line=False, files=files)) == [Verdict.PROVEN_SAFE]
