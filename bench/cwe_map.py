"""Which tool warnings count as reporting a given Juliet CWE.

This mapping is a judgment call, so it is explicit, versioned and published
next to the numbers. Results also include an "any warning" metric that does
not depend on it.
"""

from __future__ import annotations

import re

from bench.model import ToolWarning

MAPPING_VERSION = "3"

# Tools that report CWE ids (cppcheck, CodeQL, ESBMC) are matched by CWE family.
CWE_FAMILIES: dict[str, set[int]] = {
    "CWE121": {119, 120, 121, 122, 125, 126, 127, 129, 131, 193, 786, 787, 788, 805, 806},
    "CWE415": {415},
    "CWE416": {416, 825},
    "CWE457": {457, 824, 908},
}

# SV-COMP valid-memsafety = valid-deref + valid-free + valid-memtrack.
# (Uninitialised reads are not part of it.)
MEMSAFETY = "MEMSAFETY"
CWE_FAMILIES[MEMSAFETY] = (
    CWE_FAMILIES["CWE121"] | CWE_FAMILIES["CWE415"] | CWE_FAMILIES["CWE416"]
    | {122, 124, 401, 476, 590, 761, 762, 763}
)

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
    MEMSAFETY: [
        (r"(alpha\.)?security\.ArrayBound(V2)?", r".*"),
        (r"(alpha\.)?unix\.cstring\.OutOfBounds", r".*"),
        (r"core\.NullDereference", r".*"),
        (r"unix\.Malloc|cplusplus\.NewDelete(Leaks)?|unix\.MismatchedDeallocator", r".*"),
        (r"core\.StackAddressEscape", r".*"),
    ],
    "CWE457": [
        (r"core\.uninitialized\..*", r".*"),
        (r"core\.UndefinedBinaryOperatorResult", r".*"),
        (r"core\.CallAndMessage", r"uninitiali[sz]ed|garbage"),
    ],
}


# Infer bug types (default checkers).
INFER_TYPES: dict[str, set[str]] = {
    "CWE121": {"BUFFER_OVERRUN_L1", "BUFFER_OVERRUN_L2", "BUFFER_OVERRUN_L3",
               "BUFFER_OVERRUN_S2", "BUFFER_OVERRUN_U5", "INFERBO_ALLOC_IS_NEGATIVE"},
    "CWE415": {"USE_AFTER_FREE", "PULSE_USE_AFTER_FREE", "DOUBLE_FREE", "USE_AFTER_DELETE"},
    "CWE416": {"USE_AFTER_FREE", "PULSE_USE_AFTER_FREE", "USE_AFTER_DELETE",
               "USE_AFTER_LIFETIME", "VECTOR_INVALIDATION"},
    "CWE457": {"UNINITIALIZED_VALUE", "PULSE_UNINITIALIZED_VALUE", "PULSE_UNINITIALIZED_CONST"},
}
INFER_TYPES[MEMSAFETY] = (
    INFER_TYPES["CWE121"] | INFER_TYPES["CWE415"] | INFER_TYPES["CWE416"]
    | {"NULLPTR_DEREFERENCE", "NULL_DEREFERENCE", "MEMORY_LEAK_C", "PULSE_MEMORY_LEAK_C",
       "STACK_VARIABLE_ADDRESS_ESCAPE", "PULSE_UNFREED_MEMORY"}
)

# ESBMC: violations inside its libc models carry no CWE tag; classify by message.
_ESBMC_MESSAGES: list[tuple[str, int]] = [
    (r"invalidated dynamic object freed|double free", 415),
    (r"free\(\)|operand of free", 590),
    (r"forgotten memory", 401),
    (r"null pointer|NULL", 476),
    (r"invalidated dynamic object|accessed expired variable", 416),
    (r"array bounds|out of bounds|memory segment|upper bound|lower bound", 787),
]


def esbmc_cwes(message: str, reported: list[int]) -> set[int]:
    cwes = set(reported)
    if not cwes:
        for pattern, cwe in _ESBMC_MESSAGES:
            if re.search(pattern, message, re.I):
                cwes = {cwe}
                break
    # v3: ESBMC reports a second `delete` of the same object as
    # "dereference failure: invalidated dynamic object" tagged CWE-416/825 (on
    # Juliet CWE415 all 630 such reports sit on a `delete` line). Freeing or
    # dereferencing an invalidated object covers both CWE-415 and CWE-416.
    if re.search(r"invalidated dynamic object", message, re.I):
        cwes |= {415, 416}
    return cwes


def in_family(cwe: str, reported: set[int]) -> bool:
    return bool(reported & CWE_FAMILIES.get(cwe, set()))


def matches(tool: str, cwe: str, w: ToolWarning) -> bool:
    if tool in ("cppcheck", "codeql"):
        return w.cwe is not None and w.cwe in CWE_FAMILIES.get(cwe, set())
    if tool == "infer":
        return w.rule in INFER_TYPES.get(cwe, set())
    if tool == "csa":
        return any(
            re.fullmatch(rule, w.rule) and re.search(msg, w.message)
            for rule, msg in CSA_RULES.get(cwe, [])
        )
    raise KeyError(f"no CWE mapping for tool {tool!r}")
