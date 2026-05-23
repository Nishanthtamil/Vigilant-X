"""
tests/test_backends.py
────────────────────────
Tests for the backend registry and language routing.

IMPORTANT: The routing was updated in the architectural improvement:
- .java now routes to JoernBackend (Joern has a Java frontend)
- .js/.ts/.tsx/.jsx/.mjs now route to JoernBackend (Joern fuzzy parser)
- .py still routes to BanditBackend
- .go still routes to GosecBackend
- .rb still routes to BrakemanBackend
- .rs still routes to RustBackend

The previous SemgrepJSBackend and SpotBugsBackend are still available
as fallback implementations inside their respective backends, but are
no longer the primary route for those extensions.
"""
from vigilant.ingestion.backends import (
    get_backend,
    BanditBackend,
    JoernBackend,
    GosecBackend,
    BrakemanBackend,
    RustBackend,
    SemgrepSecurityBackend,
    SemgrepJSBackend,
    SpotBugsBackend,
)


# ── C/C++ ─────────────────────────────────────────────────────────────────────

def test_cpp_uses_joern():
    assert isinstance(get_backend(".cpp"), JoernBackend)
    assert isinstance(get_backend(".cc"), JoernBackend)
    assert isinstance(get_backend(".c"), JoernBackend)
    assert isinstance(get_backend(".h"), JoernBackend)
    assert isinstance(get_backend(".hpp"), JoernBackend)


# ── Python ────────────────────────────────────────────────────────────────────

def test_python_uses_bandit():
    assert isinstance(get_backend(".py"), BanditBackend)


# ── Java — now routes to Joern (Java frontend) ────────────────────────────────

def test_java_uses_joern():
    """
    Java now uses JoernBackend which has a Java CPG frontend.
    SpotBugsBackend is still available but is no longer the primary route.
    The JoernBackend.build() method handles .java files natively.
    """
    assert isinstance(get_backend(".java"), JoernBackend)


# ── JavaScript / TypeScript — now routes to Joern (fuzzy parser) ─────────────

def test_js_uses_joern():
    """
    JS/TS now uses JoernBackend which has a fuzzy JavaScript/TypeScript parser.
    This gives better inter-procedural analysis than Semgrep pattern matching
    because it feeds the same Neo4j graph and Z3 pipeline.
    SemgrepJSBackend is still available as a class but not the primary route.
    """
    assert isinstance(get_backend(".js"), JoernBackend)
    assert isinstance(get_backend(".jsx"), JoernBackend)
    assert isinstance(get_backend(".mjs"), JoernBackend)
    assert isinstance(get_backend(".cjs"), JoernBackend)


def test_ts_uses_joern():
    assert isinstance(get_backend(".ts"), JoernBackend)
    assert isinstance(get_backend(".tsx"), JoernBackend)


# ── Go ────────────────────────────────────────────────────────────────────────

def test_go_uses_gosec():
    assert isinstance(get_backend(".go"), GosecBackend)


# ── Ruby ──────────────────────────────────────────────────────────────────────

def test_ruby_uses_brakeman():
    assert isinstance(get_backend(".rb"), BrakemanBackend)


# ── Rust ──────────────────────────────────────────────────────────────────────

def test_rust_uses_rust_backend():
    assert isinstance(get_backend(".rs"), RustBackend)


# ── PHP / Kotlin ──────────────────────────────────────────────────────────────

def test_php_uses_semgrep():
    assert isinstance(get_backend(".php"), SemgrepSecurityBackend)


def test_kotlin_uses_semgrep():
    assert isinstance(get_backend(".kt"), SemgrepSecurityBackend)


# ── Unknown extension fallback ────────────────────────────────────────────────

def test_unknown_extension_falls_back_to_joern():
    """Unknown extensions fall back to JoernBackend as the most capable default."""
    assert isinstance(get_backend(".xyz"), JoernBackend)
    assert isinstance(get_backend(".zig"), JoernBackend)


# ── Joern supported extensions ────────────────────────────────────────────────

def test_joern_backend_supported_extensions_includes_all_languages():
    """
    JoernBackend must declare support for all the languages it now handles.
    This test ensures the supported_extensions list was updated when
    _EXT_MAP was changed.
    """
    exts = JoernBackend().supported_extensions()
    required = [
        ".cpp", ".cc", ".c", ".h", ".hpp",   # C/C++
        ".java",                               # Java
        ".js", ".jsx", ".mjs", ".cjs",         # JavaScript
        ".ts", ".tsx",                         # TypeScript
    ]
    for ext in required:
        assert ext in exts, (
            f"JoernBackend.supported_extensions() must include {ext}. "
            f"Got: {exts}"
        )


# ── Backward-compat: SemgrepJSBackend and SpotBugsBackend still importable ────

def test_semgrep_js_backend_still_importable():
    """
    SemgrepJSBackend must still be importable for any code that references it
    directly (e.g. type hints, explicit instantiation in tests).
    """
    backend = SemgrepJSBackend()
    assert ".js" in backend.supported_extensions()


def test_spotbugs_backend_still_importable():
    """SpotBugsBackend must still be importable as a fallback class."""
    backend = SpotBugsBackend()
    assert ".java" in backend.supported_extensions()
