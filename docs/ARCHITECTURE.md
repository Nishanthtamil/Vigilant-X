# Vigilant-X 2.0 — Architecture for a Proof-First C/C++ Verifier

Status: agreed design, November 2026. `CLAUDE.md` holds the binding rules;
this document explains the reasoning.

## 1. Thesis

Rebuild Vigilant-X as an evidence engine for C/C++. Every reported bug comes
with a replayable crash. Every "safe" verdict comes with a machine-checked proof
and its assumptions. No tool on the market offers both on a pull request.

Three decisions carry the design:

1. **Orchestrate the best solvers; don't build one.** IKOS (sound abstract
   interpretation) discharges most checks cheaply. ESBMC (bounded model checking
   + k-induction, Clang front-end, C/C++ up to C++20) handles the rest.
   Sanitizer replay confirms every bug. Our own work is the layer between them:
   obligations, harnesses, contracts, caching and evidence.
2. **Compositional and incremental.** Verify function by function against
   inferred contracts, cache by content hash, and re-verify only the changed
   cone on a PR. This is what fits free CI and beats whole-database tools on PR
   latency.
3. **AI proposes, the solver disposes.** AI never produces a verdict, so it can
   never create a false proof, and its cost stays bounded and cacheable.

Positioning: *CodeQL tells you where a bug might be. Vigilant-X shows you the
crash, or proves there isn't one, and tells you exactly what it assumed.*

## 2. What "gold standard" means

Full soundness and completeness for real C++ is impossible (undecidable; inline
asm, unmodelled libraries, concurrency). The goal is **sound under stated
assumptions, zero false bug reports, explicit UNKNOWN for the rest**.

| Tool | Proof of absence | Concrete witness | Gap we exploit |
| --- | --- | --- | --- |
| CodeQL | No | No (a path) | Unsound by design; humans triage; paid on private code |
| AI reviewers (CodeRabbit etc.) | No | No | Non-deterministic, unverifiable, cost grows with code |
| Infer | No | No | No witness; limited modern C++ |
| Clang Static Analyzer, cppcheck | No | Partial | Shallow interprocedural reach |
| IKOS, Frama-C, Astrée | Yes | No | False alarms; need entry points/annotations; not PR-native |
| CBMC, ESBMC | Bounded (k-induction: unbounded) | Yes | Don't scale to whole programs; need harnesses |

The provers don't scale and aren't PR tools; the scaling tools prove nothing.
Vigilant-X sits in that gap.

## 3. Pipeline

```mermaid
flowchart TD
  A[1 Frontend<br/>compile_commands.json → Clang AST,<br/>call graph, per-function hashes] --> B[2 Obligations<br/>bounds, null, UAF, double-free, overflow,<br/>shift, div0, uninit, contracts · dirty cone only]
  B --> C{3 Engine funnel}
  C --> T0[T0 IKOS<br/>sound abstract interpretation] --> T1[T1 ESBMC<br/>BMC + k-induction per function] --> T2[T2 Caller escalation<br/>lift candidate up to k callers]
  T0 -. proven .-> S[PROVEN_SAFE]
  T1 -. proven / bounded .-> S
  T2 --> D[4 Witness replay<br/>Clang+ASan/UBSan and GCC<br/>crash must match kind + location]
  D -- match --> V[VERIFIED_BUG]
  D -- no match --> K[CANDIDATE, hidden]
  V --> E[5 Report<br/>SARIF codeFlows · PR comment with test ·<br/>coverage + assumptions]
  S --> E
```

**1. Frontend.** Load `compile_commands.json` (CMake, or Bear for Make and
Autotools). A small C++ LibTooling helper emits AST facts as JSON: functions,
call sites (class-hierarchy analysis for virtual calls), memory operations,
arithmetic, locals. Hash each function's normalised AST + compile flags. Each
engine receives the source plus that translation unit's compile command (not
shared bitcode), so each tool's pinned LLVM version doesn't constrain the
others. Flags an engine does not take, such as `-O2`, still define macros:
these are read from Clang and passed on, so that every stage sees the same
`#if` branches. `_FORTIFY_SOURCE` and sanitizers are left out for all of them,
and the verdict says so.

**2. Obligations.** One obligation per check site: in-bounds access, null
dereference, use-after-free, double-free, mismatched `new[]`/`delete`, signed
overflow, invalid shift, division by zero, uninitialised read, user
`assert`/contract clauses. ID = `(function hash, location, kind)`. On a PR only
the dirty cone gets new work: the changed functions, plus every function whose
callee contract changed. Everything else comes from the cache.

**3. Engine funnel**, cheapest first, each with a time budget:
- **T0 IKOS** over a generated per-function harness. A discharge is
  `PROVEN_SAFE`.
- **T1 ESBMC** per function, inputs nondeterministic but constrained by the
  inferred precondition. k-induction upgrades a bounded result to unbounded
  where possible. Output: proof or counterexample trace.
- **T2 escalation**: a function-level counterexample is only a candidate. It is
  lifted to callers until it reaches an entry point or is ruled out (see 5.1).

**4. Witness replay.** Concrete values from the trace become a small C/C++
test that calls the entry point. Compile it with Clang `-O0` + ASan/UBSan and
with GCC, run it in the Docker sandbox, and require that the crash matches the
obligation's kind and location. Match → `VERIFIED_BUG`; otherwise `CANDIDATE`.
The entry point is `main`, or a fuzz target the project ships
(`LLVMFuzzerTestOneInput`). For fuzz targets libFuzzer proposes the inputs, with
a fixed seed and number of runs; the same replay and match decide. Finding no
crash is never evidence of safety. A symbol that no linked unit defines gets an
unmapped address, so reaching it is a replay error and not a bug.

**5. Report.** SARIF 2.1.0 with `codeFlows` from the trace; an inline PR comment
with the crashing test attached; a coverage line, e.g. "412 checks: 398 proven
safe, 2 verified bugs, 12 unknown (assumptions: 3 unmodelled calls, loop
bound 8)".

**Storage.** SQLite keyed by content hash (functions, contracts, verdicts,
evidence, tool versions), persisted between CI runs as a cache entry.

## 4. Verdict lattice

| Verdict | Meaning | Shown on PR | Counts as |
| --- | --- | --- | --- |
| `VERIFIED_BUG` | Crash replayed under sanitizers | Yes, error | True finding |
| `CANDIDATE` | Trace that doesn't replay yet | Opt-in | Neither |
| `PROVEN_SAFE` | Sound engine discharge, assumptions listed | As coverage | Proof |
| `BOUNDED_SAFE` | No violation up to k | As coverage, labelled bounded | Partial proof |
| `UNKNOWN` | Timeout / unsupported | As coverage gap | Nothing |
| `API_PRECONDITION` | Crash only under public-API misuse | Off by default | Contract finding |

## 5. Hard problems and answers

1. **Function-level verification lies.** Verifying `parse(buf, len)` in
   isolation finds `len > sizeof(buf)` even if no caller passes it. Answer:
   assume-guarantee contracts. Infer preconditions from what callers establish
   (IKOS invariants at call sites are sound facts), verify the body under them,
   and turn "caller meets precondition" into an obligation in the caller.
   Candidates escalate one caller level at a time (default k = 3) until they
   reach an entry point (bug) or are ruled out. Recursion: fixpoint over the
   strongly connected component, falling back to a havoc contract.
2. **Libraries have no `main`.** Their own fuzz targets are entry points: a
   crash from one is a bug by the authors' own standard. Beyond those,
   public-API misuse gets its own verdict, `API_PRECONDITION`, off by default.
   Users can write contracts once (attribute or YAML, the successor of
   `code_law/`), which then act as an assumption for the callee and an
   obligation at every call site.
   Done for callbacks the user of a library supplies through a struct field,
   such as an allocator (`verify --contracts FILE`, `contracts/callbacks.py`):
   the contract is a promise about the callback, and every implementation in the
   project must be proven to keep it. A verdict that depends on a callback
   nobody could check is counted apart from the others.
   Inferred so far (`contracts/preconditions.py`): every pointer argument of a
   public function points to one valid object of its own, or to `len` of them in
   `(buf, len)`. The user of a library
   cannot be checked, so this changes no verdict: the check stays `CANDIDATE` or
   `UNKNOWN`, and "safe if the precondition holds" is listed and counted apart.
3. **Loops.** IKOS runs with a domain that relates variables (`i <= n - 1`),
   which proves walks over arrays of unknown length by itself. Loops that no
   engine closes stay `BOUNDED_SAFE`. The plan was to inject IKOS invariants into
   ESBMC as `assume`s for k-induction. Not built, for want of a gain (measured
   2026-12-28): ESBMC's own intervals as assumes proved nothing more on 14
   SV-COMP programs and 8 functions of zlib, and k-induction judges a function
   as a whole, so one open check blocks it. Relational facts as assumes are
   untested. Where the bound times out, a run at a small one still looks for
   violations; what it does not find is not called safe.
4. **STL, libc, third-party code.** ESBMC's C++ operational models, plus our
   stub library for libc/POSIX where each stub carries a memory-safety contract
   (e.g. `memcpy` requires both ranges valid for `n` bytes). Unmodelled calls are
   havoc'd and recorded as an assumption. Inline asm gives `UNKNOWN`.
5. **Builds that don't build.** Accept the customer's own compile database. No
   build means 0% coverage, reported loudly. A degraded lint mode (clang-tidy +
   Clang Static Analyzer) may run, labelled as not verified.
6. **Concurrency.** Out of scope for v1. Every verdict carries the
   "single-threaded semantics" assumption; TSan is optional in replay.
7. **Our glue is the weakest link.** Nightly: fuzz every `PROVEN_SAFE`
   function's harness with libFuzzer for a fixed budget, and treat any crash as
   a soundness bug in Vigilant-X that becomes a regression test. Cross-check a
   sample of obligations with two engines; disagreement fails CI. Juliet and
   SV-COMP stay as regression gates.
8. **Cost on free CI.** The funnel plus the cache: a PR touches tens of
   functions, not thousands. Budgets: IKOS ~5 s per function, ESBMC 30–60 s per
   obligation, parallel across cores. Timeout = `UNKNOWN`. A nightly sharded
   baseline fills the cache.
9. **Per-function harnesses start from an arbitrary state.** Measured
   2026-12-10 on ESBMC 8.8: `--function f` keeps globals at their static
   initialisers, so `int g = 0; int f(void) { int a[2] = {0}; return a[g]; }`
   verifies even though another function may set `g = 5` first. A per-function
   proof built that way would be false. The harness therefore assigns
   nondeterministic values to every non-`const` global used by the function or
   anything it can call (the frontend emits globals per function; the call
   graph gives the closure). `const` globals keep their initialisers: changing
   them is itself undefined behaviour. Mutable `static` locals cannot be reached
   from a harness, so their functions get `UNKNOWN` until a transformation
   handles them.

## 6. Role of AI

Off the critical path: switch it off and every verdict stays the same.

| Use | Runs when | Checked by | Cost control |
| --- | --- | --- | --- |
| Invariant / precondition proposals | Only on `UNKNOWN` / `BOUNDED_SAFE` | ESBMC must prove the proposal; otherwise discarded | N calls per PR; cache by hash |
| Library stub drafts | Once per unmodelled function | Human review, then committed to `stubs/` | One-time |
| Fix suggestions | Only on `VERIFIED_BUG` | Re-verify + replay must stop crashing | One per real bug |
| Explanations | Only on `VERIFIED_BUG` | Text only, built from the trace | Small, cached |

AI may never write a formula, choose a verdict, rank or suppress findings, or
declare a false positive. Off by default for customers; local-model option.

## 7. Benchmarks and credibility

Build the harness before the engine.

| Corpus | Tests | Caveat |
| --- | --- | --- |
| SV-COMP MemSafety, NoOverflows (C) | Soundness and precision vs ground truth | Small programs |
| NIST Juliet (CWE121/122/415/416/457/476/190) | Per-class bad/good pairs; regression gate | Synthetic; never the headline |
| Reproducible real CVEs (OSS-Fuzz-derived sets such as ARVO, or Magma) | Recall on real code | Per-project builds; start with 20–50 |
| Replayed PR history of 3–5 OSS projects | Latency, cache hit rate, noise per PR | Partial ground truth |

Baselines on the same runner: CodeQL default C/C++ suite (open-source corpora
only, per its licence), Infer, Clang Static Analyzer, cppcheck, IKOS alone,
ESBMC alone. Published metrics: `VERIFIED_BUG` precision (target 100%), recall
on real CVEs, share proven safe, share unknown, P50/P95 PR time, cost per PR.
Targets are set after the Phase 0 baseline, not before.

## 8. Roadmap

| Phase | Work | Exit gate |
| --- | --- | --- |
| 0 Reset and measure | Delete false-proof Z3 code, LLM-SMT, deep-scan-as-finder, Joern/Neo4j, Celery, patch scripts; build `bench/`; baselines | Baseline numbers published in BENCHMARKS.md |
| 1 Frontend and obligations | Compile DB ingest, C++ helper, call graph, obligation IDs, SQLite store, pinned Docker image | Identical obligations on two runs of 3 OSS projects |
| 2 First proofs | IKOS T0 + ESBMC T1 per function; new verdict lattice | Zero wrong verdicts on SV-COMP MemSafety subset |
| 3 Witness replay | Trace → test → ASan/UBSan, kind + location match | First verified real CVE; 100% replay precision |
| 4 Composition and incremental | Contract inference, escalation, invariants into ESBMC, dirty-cone PR mode | Candidate-to-verified ratio and PR P50 measured |
| 5 Ship and publish | Self-hosted runner + GitHub Action, SARIF codeFlows, PR comments, public comparison | Results public; only then start other languages |
| 6 Optional AI lane | Solver-checked proposals; explanations | Verdicts identical with AI off |

## 9. Risks

| Risk | Mitigation |
| --- | --- |
| ESBMC fails on some real C++ (heavy templates, exceptions, coroutines) | Pluggable engines; per-construct coverage metric; upstream reports; LLVM-IR backend (SeaHorn/KLEE) later |
| Weak contract inference floods candidates | Replay gate keeps them off the PR; track candidate-to-verified ratio |
| IKOS's pinned LLVM can't parse newer C++ | T0 is an optimisation; ESBMC alone stays correct |
| Free CI time limits on big repos | Nightly sharded baseline; PRs only run the dirty cone |
| Scope creep to other languages | Hard rule: none before Phase 5's gate |

## 10. Commercial decisions

Vigilant-X will be sold to companies and teams once results justify it.

- **Product shape:** self-hosted Docker image / runner first (customer code
  never leaves their machine), hosted service later. GitHub first, then GitLab
  and Jenkins.
- **What companies buy:** CWE and CERT C/C++ mapped findings, an exportable
  evidence pack per release (proofs, assumptions, replay tests). MISRA-style
  checks are a later add-on.
- **Selling point:** CodeQL requires a paid GitHub Code Security licence on
  private code; Vigilant-X runs there and adds proofs and replayed crashes.
- **Third-party licences:** ESBMC Apache-2.0 (ship with Z3 or Bitwuzla, never
  MathSAT, which is research-only); IKOS NOSA 1.3 (commercial use allowed;
  redistribute under NOSA with source location); Clang/LLVM Apache-2.0 with LLVM
  exception. All run as separate processes; list them in
  `THIRD_PARTY_LICENSES`. CodeQL is benchmark-only on open-source code.
- **Own licence (open decision):** MIT allows anyone to resell the engine.
  Choose open-core or source-available before accepting outside contributions.
- Have the final image's licence bundle reviewed before the first paid
  contract.