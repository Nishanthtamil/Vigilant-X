# Vigilant-X

A proof-first verifier for C/C++ (in development).

The goal: every reported bug ships with a crash that was replayed under
sanitizers, and every "safe" verdict ships with a machine-checked proof and a
written list of its assumptions. Everything else is reported as `UNKNOWN`.

## Status

**Phase 5: ship and publish (next).** The gates of Phases 0-4 are met; results and coverage are in [BENCHMARKS.md](BENCHMARKS.md). `vigilant-x obligations` reads a
`compile_commands.json`, extracts AST facts with a Clang LibTooling helper,
builds the call graph and lists every proof obligation with a stable ID.
`vigilant-x verify` then runs IKOS (T0) and ESBMC (T1) per function and gives
each obligation a verdict with its assumptions. It then searches from
`main` (with ESBMC) and from the project's own `LLVMFuzzerTestOneInput` fuzz
targets (with libFuzzer) for a crash, replays it under ASan/UBSan (Clang and GCC) and reports a
`VERIFIED_BUG` only if the crash matches an obligation's kind and location.
Other engine traces stay `CANDIDATE` and are hidden by default. Replay needs a
`main` or a fuzz target, and 64-bit C, and runs the program, so it only works in the Docker image
(use `docker run --network none`). Undecided checks are judged again in
their calling contexts (`--closed-program` if the sources are the whole program),
`--contracts FILE` states what callbacks supplied by a library's user promise
(verdicts that rest on a promise nobody could check are counted apart),
public functions are also judged on valid pointer arguments, listed apart and
never counted as safe (`--no-preconditions` turns this off),
and `--since REV --store DB` limits a run to what a change can affect.
`vigilant-x review` is not wired to the
engines yet and still reports 0% coverage. IKOS ships only in the Docker image
(`docker/`), so run `verify` there.

Numbers appear only in [BENCHMARKS.md](BENCHMARKS.md), produced by the
benchmark harness with the date and corpus.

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
# Native AST-facts helper (needs Clang/LLVM 18 dev packages)
cmake -S vigilant/native -B vigilant/native/build -G Ninja \
  -DCMAKE_CXX_COMPILER=clang++-18 -DLLVM_DIR=/usr/lib/llvm-18/lib/cmake/llvm
cmake --build vigilant/native/build
ruff check vigilant tests bench && mypy vigilant bench && pytest -m "not integration"
```

List the obligations of a CMake project:

```bash
cmake -S <repo> -B <repo>/build -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
vigilant-x obligations -p <repo>/build --root <repo> --out obligations.json
```

Pinned toolchain image (Clang 18, ESBMC with Z3/Bitwuzla, IKOS):
`docker build -f docker/Dockerfile -t vigilant-x:dev .`. Licences of the
bundled tools: [THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES).

## Licence

MIT (see `pyproject.toml`). Third-party engines run as separate processes.
