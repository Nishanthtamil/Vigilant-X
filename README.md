# Vigilant-X

A proof-first verifier for C/C++ (in development).

The goal: every reported bug ships with a crash that was replayed under
sanitizers, and every "safe" verdict ships with a machine-checked proof and a
written list of its assumptions. Everything else is reported as `UNKNOWN`.

## Status

**Phase 0: reset and measure.** The previous AI-driven pipeline (Z3 models
not tied to program semantics, LLM-written SMT, LLM deep scan, Joern/Neo4j)
has been removed because it could produce false proofs. The verification
frontend and engines (IKOS, ESBMC) are not implemented yet, so `vigilant-x
review` currently verifies nothing and reports 0% coverage.

No precision, recall or speed numbers are claimed. Numbers will appear in
[BENCHMARKS.md](BENCHMARKS.md) only once the benchmark harness produces them,
with the date and corpus.

## Design

- Binding rules: [CLAUDE.md](CLAUDE.md)
- Architecture and reasoning: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)

Pipeline: `compile_commands.json` → Clang AST facts and per-function hashes →
proof obligations → IKOS (T0) → ESBMC (T1) → caller escalation (T2) →
sanitizer witness replay → SARIF / PR comment with coverage and assumptions.

## Verdicts

| Verdict | Meaning |
| --- | --- |
| `VERIFIED_BUG` | Concrete input crashed under ASan/UBSan, matching kind + location |
| `CANDIDATE` | Engine trace that has not replayed (hidden by default) |
| `PROVEN_SAFE` | Discharged by a sound engine; assumptions attached |
| `BOUNDED_SAFE` | No violation up to bound k; never called "proven" |
| `UNKNOWN` | Timeout, unsupported construct, or not attempted |
| `API_PRECONDITION` | Crashes only if a public API is misused (off by default) |

## Development

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check vigilant tests bench && mypy vigilant bench && pytest -m "not integration"
```

Replay sandbox image (Docker): `docker build --target sandbox -t vigilant-x-sandbox:latest .`

## Licence

MIT (see `pyproject.toml`). Third-party engines run as separate processes.
