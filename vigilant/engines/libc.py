"""
vigilant/engines/libc.py
────────────────────────
Which library functions may appear in a call cone that is proven safe.

Everything here is measured, not assumed (2026-12-25, ESBMC 8.8.0): each name
has a violation through it in tests/data/libc/probes.c or
tests/data/soundness/libc.c. ESBMC's own models are used where they catch
every probe; stubs/libc.c replaces those that do not. A function that is in
none of these sets makes its whole cone UNKNOWN.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

# Next to the package in a source tree; an installed package needs the variable.
STUBS = Path(__file__).resolve().parents[2] / "stubs" / "libc.c"
if not STUBS.is_file():
    STUBS = Path(os.environ.get("VIGILANT_STUBS", STUBS))

# Modelled with their memory-safety checks by both engines.
MODELLED = frozenset({
    "malloc", "calloc", "realloc", "free", "alloca", "__builtin_alloca",
    "memcpy", "memmove", "memset", "strlen", "strcpy",
})

# ... by ESBMC only.
ESBMC_MODELLED = MODELLED | {
    "atoi", "fgets", "fread", "memchr", "memcmp", "read", "strcasecmp", "strcat", "strchr",
    "strcmp", "strcspn", "strdup", "strncat", "strncmp", "strncpy", "strpbrk", "strrchr",
    "strspn", "strstr", "strtol", "wcscat", "wcschr", "wcscmp", "wcscpy", "wcslen", "wcsncpy",
    "wmemcpy", "wmemset", "__builtin_va_start", "__builtin_va_end",
}

# ESBMC treats these by name whatever the program defines, so stubs/libc.c
# defines them under another one.
RENAMED = {n: f"__vx_{n}" for n in (
    "sscanf", "fscanf", "scanf", "swscanf", "sprintf", "snprintf", "vsprintf", "vsnprintf",
    "realloc")}

# Defined in stubs/libc.c, which checks every pointer argument.
STUBBED = frozenset(RENAMED) | {
    "accept", "atof", "bind", "connect", "fclose", "fopen", "fwrite", "inet_addr", "open",
    "perror", "recv", "send", "strtod", "strtof", "time", "unlink", "write",
}
# Also there, but with nothing to check, or in the case of `__ctype_b_loc`
# (what glibc's isdigit() and friends expand to) under the macros' names.
STUBBED_VALUES = frozenset({
    "__ctype_b_loc", "__errno_location", "close", "feof", "ferror", "fflush", "fgetc", "getc",
    "listen", "lseek", "lseek64", "socket", "strerror", "fileno", "localeconv",
    "__ctype_tolower_loc", "__ctype_toupper_loc",
})
# What a model assumes beyond the C standard; shown on every verdict that uses it.
MODEL_LIMITS = {
    "localeconv": "its strings are shorter than 16 characters",
    "strerror": "its messages are shorter than 64 characters",
}
# Write nothing, but with optimisation on glibc defines them in <ctype.h>, and
# these definitions call the two functions above.
USES_STUBS = frozenset({"tolower", "toupper"})
CTYPE = frozenset({"isalnum", "isalpha", "iscntrl", "isdigit", "isgraph", "islower", "isprint",
                   "ispunct", "isspace", "isupper", "isxdigit"})

# Models that read the arguments behind a va_list.
VA_LIST_MODELS = frozenset({"vsnprintf", "vsprintf"})

# Write no program memory: their only effect on the program is an arbitrary
# return value (or not returning). Recorded as an assumption on every verdict
# whose cone calls them. printf with %n does write: the frontend marks calls
# whose format is not a literal without it ("format-may-write", a blocker).
NO_WRITE = frozenset({
    "__VERIFIER_assume", "__VERIFIER_error", "abort", "exit", "_Exit", "__assert_fail",
    "printf", "puts", "putchar", "rand", "fprintf", "wprintf", "putwchar", "fputs", "fputc",
    "srand", "fabs", "tolower", "toupper", "htons", "htonl", "ntohs", "ntohl", "iswxdigit",
    "__builtin_isnan", "__builtin_isinf_sign", "__builtin_nanf", "__builtin_expect",
})
NO_WRITE_PREFIXES = ("__VERIFIER_nondet_",)

IKOS_ALLOWED = MODELLED
ESBMC_ALLOWED = ESBMC_MODELLED | STUBBED | STUBBED_VALUES | {"__builtin_constant_p"}
# A `call:NAME` obligation outside this set is never proven: the engine does
# not check all of NAME's arguments.
ESBMC_CHECKED_CALLS = ESBMC_MODELLED | STUBBED


# Which value it has depends on the optimiser, so ESBMC gets any: its own answer
# is 0 unless the argument is a constant, and hides the other branch.
CONSTANT_P = "__builtin_constant_p"
CONSTANT_P_MODEL = (f"-D{CONSTANT_P}(x)=(__extension__({{ extern int __vx_nd_int(void); "
                    "__vx_nd_int(); }))")


def writes_nothing(name: str) -> bool:
    return name in NO_WRITE or name.startswith(NO_WRITE_PREFIXES)


def needs_stubs(external: tuple[str, ...]) -> bool:
    return any(e in STUBBED or e in STUBBED_VALUES or e in USES_STUBS for e in external)


def stub_args() -> list[str]:
    """ESBMC arguments that go with stubs/libc.c. Its loops over a string end
    with the string, so they may run longer than the bound: else a file name of 9
    characters cuts every path at `fopen`. ESBMC numbers the loops of a function
    by where they end, so the outer one is last."""
    loops = [f"libc.c@{f}:{i}:80" for f, n in (
        ("vx_format", 7), ("vx_scan", 4), ("vx_wscan", 4),
        ("vx_string", 1), ("vx_wstring", 1), ("vx_length", 1)) for i in range(n)]
    return [*(f"-D{a}={b}" for a, b in sorted(RENAMED.items())),
            "--unwindsetname", ",".join(loops)]


def stubs_hash() -> str:
    try:
        return hashlib.sha256(STUBS.read_bytes()).hexdigest()[:16]
    except OSError:
        return "missing"
