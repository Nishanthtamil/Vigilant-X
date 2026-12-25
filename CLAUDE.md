# CLAUDE.md — Vigilant-X

Read this file fully at the start of every session. The full design is in
`docs/ARCHITECTURE.md`; this file is the short, binding version.

## Mission

Vigilant-X is a **proof-first verifier for C/C++**, not an AI code reviewer.
Every reported bug ships with a crash that was replayed under sanitizers.
Every "safe" verdict ships with a machine-checked proof and a written list of
its assumptions. Everything else is `UNKNOWN`. C/C++ only until Phase 5's gate
is met (see Roadmap).

## Non-negotiable rules

1. **Evidence or silence.** Never surface a finding as a bug unless witness
   replay (stage 4) reproduced a sanitizer crash matching the obligation's kind
   and source location. Solver traces that do not replay are `CANDIDATE` and are
   hidden by default.
2. **AI never decides truth.** An LLM must never write a formula or constraint,
   choose or change a verdict, rank or suppress findings, or label anything a
   false positive. AI may only *propose* invariants, preconditions, stubs or
   fixes, and every proposal must be re-verified by an engine before it has any
   effect. With AI switched off, every verdict must be identical.
3. **Semantics come from the compiler.** All analysis starts from
   `compile_commands.json`. No regex parsing of C/C++, no fuzzy parsers. If the
   project cannot be built, report 0% coverage loudly; never fall back to
   guessing silently.
4. **Don't build solvers.** Engines are external tools run as separate
   processes: IKOS (T0), ESBMC (T1). Never link them into Vigilant-X. Never
   hand-write Z3 models of vulnerability classes that are not derived from the
   program's actual semantics.
5. **Assumptions are output.** Loop bounds, havoc'd library calls, trusted
   contracts and "single-threaded semantics" are recorded on each verdict and
   shown in reports.
6. **Deterministic.** Same commit + same config = same verdicts. Results are
   cached by content hash. No randomness without a fixed seed.
7. **No unmeasured claims.** README, docs and PR text may only state numbers
   produced by the benchmark harness, with the date and corpus.

## Verdicts (the only statuses that exist)

| Verdict | Meaning |
| --- | --- |
| `VERIFIED_BUG` | Concrete input crashed under ASan/UBSan, matching kind + location |
| `CANDIDATE` | Engine trace that has not replayed (hidden by default) |
| `PROVEN_SAFE` | Discharged by a sound engine; assumptions attached |
| `BOUNDED_SAFE` | No violation up to bound k; never call this "proven" |
| `UNKNOWN` | Timeout, unsupported construct, or not attempted |
| `API_PRECONDITION` | Crashes only if a public API is misused (off by default) |

## Pipeline (one-line summary)

Frontend (compile DB → Clang AST, call graph, per-function hashes) →
Obligations (bounds, null, UAF, double-free, signed overflow, shift,
div-by-zero, uninit read, contracts; dirty cone only) →
Engine funnel (T0 IKOS → T1 ESBMC → T2 caller escalation) →
Witness replay (Clang+ASan/UBSan and GCC) → Report (SARIF codeFlows, PR
comment with the crashing test, coverage line with assumptions).

## Target layout

```
vigilant/
  frontend/       compile DB loading, call graph, hashing (Python)
  native/         C++ LibTooling helper: AST facts → JSON (only C++ code we write)
  obligations/    obligation model + generators, stable IDs
  engines/        base.py (Engine protocol), ikos.py, esbmc.py
  contracts/      precondition inference, assume-guarantee, escalation
  replay/         counterexample → test harness → sandbox run → match
  store/          SQLite evidence store keyed by content hash
  report/         SARIF, PR comment, coverage summary
  ai/             optional, off by default; proposals only
stubs/            libc/POSIX models with memory-safety contracts
bench/            benchmark harness, corpora manifests, baseline runners
docker/           pinned toolchain image (Clang, ESBMC+Z3/Bitwuzla, IKOS)
```

Existing modules to keep and move: `models.py`, `communication/sarif_writer.py`,
`communication/pr_commenter.py`, `suppression.py`, `cli.py`,
`validation/sandbox_runner.py` (becomes `replay/`), `validation/klee_runner.py`
(optional).

## Roadmap and current phase

**Current phase: 5** (update this line when a gate is met, with the date and a
link to the evidence). Phase 0 gate met 2026-12-06: all five baselines on
Juliet and the SV-COMP MemSafety subset are in [BENCHMARKS.md](BENCHMARKS.md),
commit `b50ca1a`. Phase 1 gate met 2026-12-10: identical
obligation sets over zlib, cJSON and tinyxml2, commit `a3bc5ef`. Phase 2 gate
met 2026-12-25: no wrong verdict on the SV-COMP MemSafety subset, commit
`8b66de3`; most obligations there are still `UNKNOWN` (see BENCHMARKS.md).
Phase 3 gate met 2026-12-25: CVE-2019-11834 and CVE-2019-11835 verified in
cJSON 1.7.10, and no false replay report on the Juliet C sample, commit
`dce3f22`. Phase 4 gate met 2026-12-25: candidate-to-verified ratio and median
PR time are in BENCHMARKS.md, commit `4874d26`. Two Phase 4 work items are
still open and not covered by that gate: precondition inference and IKOS
invariants as ESBMC assumes.

| Phase | Work | Exit gate (must be met, with evidence, before moving on) |
| --- | --- | --- |
| 0 Reset and measure | Delete the items below; build `bench/`; run baselines | Baseline numbers for CSA, cppcheck, Infer, CodeQL (OSS only), ESBMC-alone on Juliet + SV-COMP MemSafety subset, committed to BENCHMARKS.md |
| 1 Frontend + obligations | Compile DB ingest, `native/` helper, call graph, obligation IDs, SQLite store, Docker image | Identical obligation sets on two runs over 3 OSS projects |
| 2 First proofs | IKOS T0 + ESBMC T1 per function, new verdict lattice end to end | Zero wrong verdicts on the SV-COMP MemSafety subset |
| 3 Witness replay | Trace → concrete test → ASan/UBSan, kind+location match | First verified real CVE; 100% replay precision on Juliet |
| 4 Composition + incremental | Contract inference, caller escalation, IKOS invariants as ESBMC assumes, dirty-cone PR mode | Candidate-to-verified ratio and PR P50 time measured and published |
| 5 Ship + publish | Self-hosted Docker runner + GitHub Action, SARIF codeFlows, PR comments, public comparison | Results public. Only then may other languages start |
| 6 Optional AI lane | Invariant/fix proposals, solver-checked; explanations for verified bugs | Verdicts identical with AI off |

### Phase 0 deletions

- `vigilant/analysis/concolic_engine.py` Z3 vulnerability models (the UAF and
  double-free models are trivially satisfiable and produce false proofs)
- The LLM-generated SMT-LIB path (`z3.parse_smt2_string` on model output)
- LLM deep scan as a finder (may return later only as an opt-in hints lane)
- Joern + Neo4j ingestion, Celery/Redis worker
- Root patch scripts: `update_*.py`, `fix_concolic.py`, `apply_concolic.py`,
  `new_deep_scan.py`
- README claims not backed by measurements ("10x better", "zero-noise",
  "all tests pass")

## Engineering conventions

- Python ≥ 3.11 orchestrator; type hints everywhere; `ruff` + `mypy` clean.
- Every engine implements one protocol: obligation in → verdict + evidence +
  assumptions out, with a hard time budget. A timeout returns `UNKNOWN`, never
  an exception that fails the run.
- Toolchain versions are pinned in `docker/`; record tool versions in every
  stored verdict.
- Tests: unit tests for each module; `bench/` regression gates (Juliet,
  SV-COMP subset) run in CI. A soundness regression (a `PROVEN_SAFE` that a
  fuzzer or replay crashes) blocks merging and becomes a permanent test.
- Commits are small and per-phase; reference the phase in the message.

## Licensing and commercial constraints

Vigilant-X will be sold to companies (self-hosted first, hosted later).
- Third-party engines run as separate processes and ship as separate binaries
  in the Docker image, with a `THIRD_PARTY_LICENSES` file.
- ESBMC: build with Z3 or Bitwuzla only. **Never MathSAT** (research-only
  licence). IKOS is NOSA 1.3 (provide source location when redistributing).
- CodeQL is used only for benchmarking on open-source code. Never bundle it or
  call it from Vigilant-X.
- Customer code must not leave the customer's machine; the AI lane is off by
  default and must support a local model.
- The project's own licence (MIT today vs open-core or source-available) is an
  open owner decision. Do not change `LICENSE` without explicit instruction.

## When unsure

Prefer `UNKNOWN` over a guess, a smaller claim over a bigger one, and ask the
owner before any change to verdict semantics, the licence, or the roadmap gates.