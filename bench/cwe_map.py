"""Which tool warnings count as reporting a given Juliet CWE.

This mapping is a judgment call, so it is explicit, versioned and published
next to the numbers. Results also include an "any warning" metric that does
not depend on it.
"""

from __future__ import annotations

import re

from bench.model import ToolWarning

MAPPING_VERSION = "1"

# cppcheck reports a CWE id per finding; accept the matching CWE family.
CPPCHECK_CWES: dict[str, set[int]] = {
    "CWE121": {119, 120, 121, 122, 125, 126, 127, 129, 131, 193, 786, 787, 788, 805, 806},
    "CWE415": {415},
    "CWE416": {416, 825},
    "CWE457": {457, 824, 908},
}

# Clang Static Analyzer: (checker regex, message regex).
CSA_RULES: dict[str, list[tuple[str, str]]] = {
    "CWE121": [
        (r"(alpha\.)?security\.ArrayBound(V2)?", r".*"),
        (r"(alpha\.)?unix\.cstring\.OutOfBounds", r".*"),
        (r"cplusplus\.PlacementNew", r".*"),
    ],
    "CWE415": [
        (r"unix\.Malloc|cplusplus\.NewDelete", r"released memory|double"),
    ],
    "CWE416": [
        (r"unix\.Malloc|cplusplus\.NewDelete", r"after it is (freed|released)"),
        (r"cplusplus\.InnerPointer", r".*"),
    ],
    "CWE457": [
        (r"core\.uninitialized\..*", r".*"),
        (r"core\.UndefinedBinaryOperatorResult", r".*"),
        (r"core\.CallAndMessage", r"uninitiali[sz]ed|garbage"),
    ],
}


def matches(tool: str, cwe: str, w: ToolWarning) -> bool:
    if tool == "cppcheck":
        return w.cwe is not None and w.cwe in CPPCHECK_CWES.get(cwe, set())
    if tool == "csa":
        return any(
            re.fullmatch(rule, w.rule) and re.search(msg, w.message)
            for rule, msg in CSA_RULES.get(cwe, [])
        )
    raise KeyError(f"no CWE mapping for tool {tool!r}")
