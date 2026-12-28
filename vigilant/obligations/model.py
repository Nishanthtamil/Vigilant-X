"""
vigilant/obligations/model.py
─────────────────────────────
Obligations: one per check site and kind. Generated from the AST facts only.

Stable ID
---------
ID = sha256("obligation/1", function USR, function hash, kind, detail,
position, ordinal).

* The USR tells apart identical functions (e.g. the same `static` helper
  copied into two files): their verdicts may differ once callers matter.
* The function hash covers the normalised AST and the semantic compile flags,
  so any change that could change the verdict changes the ID.
* The position is relative to the function's first line when the site is in
  the function's own file. Moving a function down the file, or editing
  another function above it, keeps its obligation IDs (and cached verdicts).
  A site expanded from another file uses that file's path and absolute line.
* The ordinal tells apart sites that share everything else (e.g. two macro
  expansions at one location), in AST traversal order.
"""

from __future__ import annotations

import hashlib
from collections import Counter
from dataclasses import dataclass

from vigilant.frontend.facts import Function
from vigilant.models import ObligationKind, SourceLocation

ID_SCHEME = "obligation/1"


@dataclass(frozen=True)
class Obligation:
    id: str
    kind: ObligationKind
    detail: str
    function_usr: str
    function_name: str
    function_hash: str
    location: SourceLocation
    # Lines of its statement, for engines that report checks per statement;
    # (0, 0) = not known. Not part of the ID.
    statement: tuple[int, int] = (0, 0)
    # Staying in the object does not mean staying in the array (Site.inner_array).
    # Not part of the ID.
    inner_array: bool = False

    def key(self) -> tuple[str, str, str, int, int]:
        return (self.location.file, self.function_usr, self.kind.value,
                self.location.line, self.location.column)


def obligation_id(usr: str, function_hash: str, kind: str, detail: str, position: str,
                  ordinal: int) -> str:
    h = hashlib.sha256()
    for part in (ID_SCHEME, usr, function_hash, kind, detail, position, str(ordinal)):
        h.update(part.encode())
        h.update(b"\0")
    return h.hexdigest()[:32]


def for_function(fn: Function) -> list[Obligation]:
    out: list[Obligation] = []
    seen: Counter[tuple[str, str, str]] = Counter()
    for s in fn.sites:
        kind = ObligationKind(s.kind)
        if s.file == fn.file:
            position = f"+{s.line - fn.line}:{s.col}"
        else:
            position = f"{s.file}:{s.line}:{s.col}"
        k = (s.kind, s.detail, position)
        ordinal = seen[k]
        seen[k] += 1
        out.append(Obligation(
            id=obligation_id(fn.usr, fn.function_hash, s.kind, s.detail, position, ordinal),
            kind=kind, detail=s.detail, function_usr=fn.usr, function_name=fn.name,
            function_hash=fn.function_hash,
            location=SourceLocation(file=s.file, line=s.line, column=s.col),
            statement=s.statement, inner_array=s.inner_array,
        ))
    return out


def generate(functions: list[Function]) -> list[Obligation]:
    """All obligations of the given functions, sorted by location then ID.
    IDs are unique: functions are already deduplicated by (USR, hash)."""
    obligations = [o for fn in functions for o in for_function(fn)]
    obligations.sort(key=lambda o: (*o.key(), o.id))
    ids = [o.id for o in obligations]
    if len(ids) != len(set(ids)):
        dup = next(i for i, n in Counter(ids).items() if n > 1)
        raise AssertionError(f"duplicate obligation id {dup}")
    return obligations
