Vigilant-X 2.0 — Architecture for a Proof-First C/C++ Verifier
Nov 26, 2026 · @nishanth
TL;DR
Rebuild Vigilant-X as an evidence engine for C/C++: every reported bug ships with a replayable crash, and every "safe" verdict ships with a machine-checked proof plus a written list of its assumptions. Nobody in the market offers both on a pull request today. That two-sided evidence is the moat, not "more AI" or "more rules".
Three decisions carry the whole design:
1.  Don't build a solver; orchestrate the best ones. Use IKOS (sound abstract interpretation, NASA) to discharge most safety checks cheaply, ESBMC (bounded model checking plus k-induction, Clang front-end, C++20) for what remains, and sanitizer replay to confirm every bug. Our original work is the layer that glues them: obligations, harnesses, contracts, caching and evidence.
2.  Compositional and incremental, or nothing. Verify function by function against inferred contracts, cache every result by content hash, and on a PR re-verify only the changed cone. This is what makes it fit free CI and beat CodeQL on PR latency.
3.  AI proposes, the solver disposes. An LLM may suggest a loop invariant, a precondition or a fix, and the solver must re-check each one. AI never produces a verdict, so it can never create a false proof, and its cost stays bounded and cacheable.
Positioning, in one line: CodeQL tells you where a bug might be. Vigilant-X shows you the crash, or proves there isn't one, and tells you exactly what it assumed.
Reality check: what "gold standard" can mean
"Beat everyone at everything" is not winnable, and claiming it costs credibility (the current README is the example). "Best at proving memory safety and undefined-behaviour (UB) freedom for C/C++ on every PR, with evidence" is winnable. A verifier for real-world C++ also cannot be fully sound and complete: the problem is undecidable, and real code has inline asm, unmodelled libraries and concurrency. So the honest goal is sound under stated assumptions, with no false bug reports, and an explicit UNKNOWN for everything else.
Tool
What it does
Proof of absence?
Concrete bug witness?
Weakness we exploit
CodeQL
Datalog-style queries over a code database; dataflow and taint
No
No (a path, not an execution)
Unsound by design; false positives triaged by humans; heavy full-database rebuilds
CodeRabbit and other AI reviewers
LLM review of the diff
No
No
Non-deterministic, unverifiable, cost grows with code size
Infer (Meta)
Compositional separation-logic analysis
No (bug finder)
No
No witness; limited modern C++
Clang Static Analyzer, cppcheck, clang-tidy
Path-sensitive or pattern checks
No
Partial (a path)
Shallow interprocedural reach
IKOS, Frama-C, Astrée
Sound abstract interpretation
Yes
No
Many false alarms; need annotations or whole-program entry points; not PR-native
CBMC, ESBMC
Bounded model checking
Bounded (unbounded with k-induction)
Yes (counterexample trace)
Do not scale to whole programs; need harnesses
The gap in the market: the provers do not scale and are not PR tools, and the scaling tools prove nothing. Vigilant-X 2.0 sits in that gap. It uses provers where they are strong (per function), adds composition so they scale, and converts their output into evidence a developer trusts in about 30 seconds.
ESBMC is a sound choice of core engine: it now uses a Clang front-end for C (up to C23) and C++ (up to C++20), and it placed 2nd in ReachSafety at SV-COMP 2026. IKOS is still maintained (v3.5 is current) and is built for detecting and proving the absence of runtime errors in C and C++. SeaHorn is strong but compiles against LLVM 14 and is not an out-of-the-box tool, so it is a later optional backend, not the core.
Audit of the current code
The current code is an AI analyser with a Z3 veneer. Its "proofs" do not constrain the real program. Example: the use-after-free model in concolic_engine.py asserts alloc < free < access over three free integers, which is always satisfiable. So every free/delete sink comes out PROVEN. About a third of the code survives.
Component
Verdict
Why
Pydantic models, SARIF writer, PR commenter, suppression, CLI shell
Keep
Sound plumbing; the SARIF writer gains codeFlows for witness traces
Sandbox runner (Docker + ASan/UBSan)
Keep, repurpose
Becomes the witness-replay stage, the final arbiter of every bug report
KLEE runner, LibFuzzer
Keep, demote
Optional: test generation and seeding from counterexamples
code_law YAML rules
Rewrite
Becomes a property spec format (what to prove), not prompts
Taint tracker
Rewrite
Becomes the obligation generator over the Clang AST and LLVM IR
Z3 models in concolic_engine.py
Delete
Not tied to program semantics; produce false proofs
LLM-generated SMT-LIB (parse_smt2_string path)
Delete
An LLM writing the formula means the LLM decides the verdict
LLM deep scan as a primary finder
Delete from core
May return later as an opt-in "hints" lane, never labelled proven
Joern + Neo4j
Delete from core
Joern's C++ parsing is fuzzy, not semantic; Neo4j is heavy on free tiers. Replaced by Clang + SQLite
Celery + Redis worker
Delete for now
A GitHub Action is the free deployment; add a queue only for a hosted service later
Root patch scripts (update_*.py, fix_concolic.py, apply_concolic.py)
Delete
String-surgery scaffolding
README claims ("10x better", "zero-noise", "all tests pass")
Rewrite
Replace with measured numbers only (see Benchmarks)
Design principles
1.  Evidence or silence. Only two verdicts are ever shown as facts: VERIFIED_BUG (a concrete input crashed under sanitizers) and PROVEN_SAFE (an engine discharged the check, with its assumptions listed). Everything else is UNKNOWN, reported as a coverage number, not as a finding.
2.  Semantics come from the compiler, not from parsing. No compile database means no proof. We read compile_commands.json (CMake, or Bear for Make and Autotools), so macros, templates, overloads and #ifdefs are exactly what the real build sees.
3.  Obligations are the unit of work. Every load, store, free, signed arithmetic op, shift, division and read of a local becomes a proof obligation with a stable ID. Engines consume obligations; reports summarise them.
4.  Cheapest engine first. It is a funnel: a fast sound analysis discharges most obligations in seconds, and only the residue reaches the model checker.
5.  Compositional by default. Each function is verified against contracts (preconditions it assumes, postconditions it guarantees). This is what scales to millions of lines and to incremental PRs.
6.  Assumptions are first-class output. Unrolling bounds, unmodelled library calls, a trusted precondition, the absence of concurrency: each one is recorded on the verdict it supports, and shown on the report.
7.  Deterministic and reproducible. Same commit plus same config gives the same verdicts, and the toolchain is pinned in one Docker image. Results are content-addressed and cached.
8.  Engines are pluggable. One Engine interface (obligation in, verdict and evidence out), so CBMC, SeaHorn or KLEE can join later as a portfolio, and engines can cross-check each other.
Target architecture
A PR runs through five stages. Each stage only ever narrows the set of open obligations, and only stage 4 can create a bug report.
Obligations drain through the funnel. Proofs exit as coverage, and only traces that replay under sanitizers reach the PR as bugs.
1. Frontend. Load compile_commands.json and parse every translation unit with Clang (libclang or LibTooling through a small C++ helper). From that, build the call graph (with class-hierarchy analysis for virtual calls), a symbol table, and a per-function content hash of the function's normalised AST plus its compile flags. Each engine gets the source plus that unit's compile command, not a shared bitcode file. That decouples us from each tool's pinned LLVM version.
2. Obligations. Walk each function and emit checks: in-bounds access, null dereference, use-after-free and double-free, mismatched new[]/delete, signed overflow, invalid shift, division by zero, uninitialised read, and user assert/contract clauses. Each check gets an ID of (function hash, source location, kind). Only functions in the PR's dirty cone (changed functions plus anyone whose callee contract changed) get new work; the rest comes from cache.
3. Funnel of engines, cheapest first, each with a time budget:
• T0, IKOS: interval, octagon or polyhedra abstract interpretation over a generated per-function harness. Anything it proves is PROVEN_SAFE (sound). In practice this should clear the large majority of array and arithmetic checks.
• T1, ESBMC: bounded model checking per function, with nondeterministic inputs constrained by the inferred precondition. k-induction can upgrade a bounded "no bug up to k" into an unbounded proof. The result is either a proof or a counterexample trace.
• T2, escalation: a counterexample at function level is only a candidate. We lift it to the callers (next section) until it either reaches an entry point or a caller's context rules it out.
4. Witness replay. Turn the counterexample's concrete values into a small C/C++ test that calls the entry point. Compile it twice (Clang -O0 with ASan+UBSan, and GCC), run it in the existing Docker sandbox, and check that the crash matches the obligation (kind and location). Only then is the verdict VERIFIED_BUG. If it doesn't replay, it stays CANDIDATE and is hidden by default.
5. Report. SARIF with codeFlows from the trace, an inline PR comment that says "this input crashes it: here is the 12-line test", the replay test as a downloadable file, and a coverage line: "412 checks: 398 proven safe, 2 verified bugs, 12 unknown (assumptions: 3 unmodelled calls, loop bound 8)".
Verdict lattice (replaces the current six statuses):
Verdict
Meaning
Shown on PR
Counts as
VERIFIED_BUG
Crash replayed under sanitizers
Yes, as an error
True finding
CANDIDATE
Solver trace that doesn't replay yet
Opt-in
Neither
PROVEN_SAFE
Discharged by a sound engine, assumptions listed
As coverage
Proof
BOUNDED_SAFE
No violation up to bound k
As coverage, labelled bounded
Partial proof
UNKNOWN
Timeout or unsupported construct
As coverage gap
Nothing
Storage: SQLite keyed by content hash (functions, contracts, verdicts, evidence), stored between runs as a GitHub Actions cache entry. There is no server to run and nothing to pay for.
The hard problems, stress-tested
The hardest problem is not the solver. It is the gap between "this function can crash" and "this program can crash". Each item below states the attack on the design, then the answer.
1. Function-level verification lies. Attack: verify parse(buf, len) alone with nondeterministic inputs and ESBMC will find len > sizeof(buf) every time, even though no caller ever passes it. That is exactly the false positive that kills trust. Answer: assume-guarantee contracts. Infer each function's precondition from what its callers actually establish, using IKOS invariants at call sites as sound facts. Verify the body under that precondition, and turn "each caller meets the precondition" into an obligation of its own, in the caller. Candidates escalate one caller level at a time (k = 3 by default) until they reach an entry point (a bug) or are ruled out (discharged). Recursion is handled by computing the strongly connected component to a fixpoint, falling back to a havoc contract.
2. Libraries have no main. Attack: for a library, every public function is an entry point, and its "bugs" may be documented misuse ("caller must pass a valid pointer"). Answer: a separate verdict class, API_PRECONDITION: "crashes if called with X". It is off by default and enabled per API. Users can write the contract once (a small attribute or a YAML spec, which is the new code_law), and it then becomes both an assumption and a check on every caller in the repo.
3. Loops and bounds. Attack: bounded model checking proves nothing past the bound. Answer: IKOS invariants are sound, so they can be injected into ESBMC as assumes. That strengthens k-induction enough to turn many bounded results into unbounded PROVEN_SAFE. Loops it still can't close are reported as BOUNDED_SAFE (k=…), never as proven.
4. The STL, libc and third-party code. Attack: std::vector, memcpy and OpenSSL aren't in the repo. Answer: use ESBMC's C++ operational models, plus our own stub library for libc and POSIX, each stub carrying its own memory-safety contract (for example, memcpy requires both ranges to be valid for n bytes). Any call we can't model becomes havoc (any return value, any write to its arguments), and that fact is recorded on the verdict as an assumption. Inline asm gives UNKNOWN.
5. Builds that don't build. Attack: half of real C/C++ projects won't build in our image. Answer: accept the user's own compile database and headers from their CI. If there is still no build, fail loudly with a coverage of 0%, never a silent fallback to guessing. A degraded lint mode (clang-tidy plus the Clang Static Analyzer) may run, but it is labelled as not verified.
6. Concurrency. Attack: data races and lock bugs. Answer: out of scope for v1, and stated as an assumption ("single-threaded semantics") on every verdict. TSan can optionally run in replay. This is a credibility choice: no other tool proves race freedom on PRs either.
7. Our own glue is the weakest link. Attack: a bug in the harness generator can make a false proof. Answer: build in self-checks. (a) Replay every PROVEN_SAFE function's harness under libFuzzer for a fixed budget in nightly runs; any crash is a soundness bug in us, and it becomes a regression test. (b) Run two engines on a sample of obligations; disagreement fails CI. (c) Keep the SV-COMP and Juliet suites as regression gates.
8. Cost on free CI. Attack: model checking is slow. Answer: the funnel plus the cache. A typical PR touches tens of functions, not thousands. Each obligation gets a hard time budget (IKOS about 5 s per function, ESBMC 30 to 60 s per obligation) and work runs in parallel across runner cores. Running out of time gives UNKNOWN, never a failed build. The full-repo baseline runs once, nightly, and fills the cache.
Role of AI: proposes, solver disposes
AI is off the critical path of truth: switch it off and every verdict stays the same. It only turns some UNKNOWNs into proofs and makes reports friendlier. Its cost scales with the number of unresolved obligations, not with code size, and it is cached by content hash, so the same function is never paid for twice.
Use
When it runs
How it is checked
Cost control
Loop invariant or precondition suggestions
Only on UNKNOWN or BOUNDED_SAFE after the engines finish
Injected as a candidate and must be proven by ESBMC (k-induction); rejected if not
At most N calls per PR; free-tier model (Groq or local)
Library stub drafts
Once per unmodelled external function
Reviewed by a human, then committed to the stub library
One-time cost
Fix suggestion
Only on VERIFIED_BUG
The patch is applied and the obligation re-verified, and the replay test must stop crashing; shown only if both hold
One call per real bug
Plain-language explanation
Only on VERIFIED_BUG
Text only; built from the trace, makes no claims
Small prompt, cached
What AI may never do: write the formula, choose the verdict, rank or suppress findings, or decide that something is a false positive. That rules out the current design's core loop.
Benchmarks and credibility
Build the harness before the engine: "gold standard" is a measured claim, and the numbers must be public, reproducible and run against competitors on the same machine.
Corpus
What it tests
Why it is in
Caveat
SV-COMP MemSafety and NoOverflows (C)
Soundness and precision against ground truth
The field's accepted yardstick; directly comparable with ESBMC and CBMC results
Small programs; no PR workflow
NIST Juliet (CWE121/122/415/416/457/476/190)
Bad/good pairs per bug class
Already in the repo; a cheap regression gate
Synthetic and saturated; never headline it
Real reproducible CVEs (OSS-Fuzz-derived sets such as ARVO, or Magma)
Recall on real code, with crash ground truth
The claim people actually care about
Needs per-project builds; start with 20 to 50 cases
Replayed PR history of 3 to 5 OSS C/C++ projects
Latency, cache hit rate, noise per PR
Proves the PR experience
Ground truth is partial
Baselines (same corpus, same runner): CodeQL default C/C++ suite, Infer, Clang Static Analyzer, cppcheck, plus IKOS alone and ESBMC alone. The last two show what the composition layer adds.
Published metrics: precision of VERIFIED_BUG (target 100%; any miss is a bug in us), recall on real CVEs, the share of obligations proven safe, the share left UNKNOWN, P50 and P95 PR time, and cost per PR (target $0 on free runners).
Set these targets only after the Phase 0 baseline run. Today's BENCHMARKS.md targets (precision ≥ 0.95, recall ≥ 0.85) are guesses.
Roadmap
Phases run in order, and a phase is done only when its gate is met, not when its code is written. Phase 0 comes first on purpose: measure before building, so every later claim has a number behind it.
Phases 2 and 3 together are the first moment Vigilant-X does something no AI reviewer can do: show a crash it proved. Phase 4 is the hardest engineering and the real moat.
Risks and open decisions
Risk
Likelihood
Impact
Mitigation
ESBMC chokes on some C++ in real projects (heavy templates, exceptions, coroutines)
High
Many UNKNOWNs
Pluggable engine interface; per-construct coverage metric; report upstream; LLVM-IR backend (SeaHorn or KLEE) as a second path
Contract inference too weak, so false candidates flood in
Medium
Trust loss
Replay gate means they are never shown as bugs; measure the candidate-to-verified ratio per release
IKOS's pinned LLVM version doesn't parse new C++ standards
Medium
T0 skipped, slower runs
T0 is an optimisation, not a dependency; ESBMC alone stays correct
Free runner time limits on big repos
Medium
Incomplete baseline
Nightly sharded baseline; PR runs only the dirty cone
Scope creep to other languages before C/C++ is proven
High
Nothing finished
Hard rule: no new language until Phase 5's exit criteria are published
Open decisions for you:
[ ] Licence: IKOS is NOSA 1.3 and ESBMC is Apache-2.0. Ship them as separate tools in the Docker image (fine) rather than linking them in. Confirm you're happy keeping Vigilant-X under MIT. ( I actually planning on selling it like code rabbit of this gets successful and good results)
[ ] Primary target user for v1: an OSS maintainer (a GitHub Action, free) or embedded/safety teams (MISRA-adjacent, who will pay later). This decides which checks get priority.(I am planning for selling to some companies and teams based on the results)
[ ] Rename the verdict statuses now (breaking change), or keep backward-compatible aliases.
[x] Keep the Python orchestrator (fast to iterate) and write only the Clang frontend in C++? Recommended: yes.
Decisions taken: selling to companies
Vigilant-X will be sold to companies and teams, CodeRabbit-style, once the benchmarks back it. That keeps the architecture as it is but shifts four priorities.
Area
Change because we sell
Phase
Licence of Vigilant-X
MIT lets anyone resell the engine. Decide before outside contributions: open-core (MIT core, proprietary hosted service and enterprise features), or a source-available licence (BSL or similar). Third-party tools stay as separate processes either way
Before Phase 5
Third-party tools
ESBMC (Apache-2.0), IKOS (NOSA 1.3), Clang and LLVM: commercial use allowed. Ship ESBMC with Z3 or Bitwuzla only: MathSAT is research-only. CodeQL is benchmark-only, on open-source code; never bundled. Keep a THIRD_PARTY_LICENSES file in the image
Phase 1
Customer code is private
A self-hosted runner or Docker image is the default product, so code never leaves the customer. The hosted app comes later. The AI lane is off by default, with a local-model option
Phase 5
What companies buy
Reports mapped to CWE and CERT C/C++ IDs, an exportable evidence pack per release (proofs, assumptions, replay tests), and GitLab and Jenkins integrations after GitHub. MISRA-style rule checks are a later add-on, not v1
Phase 5 and later
Selling point to test with the first customers: CodeQL needs a paid GitHub Code Security licence on private code. Vigilant-X runs on private code and adds proofs and replayed crashes.
Agreed: the orchestrator stays in Python, and only the Clang frontend helper is written in C++. Still open: renaming the verdict statuses (recommended: rename now, since nobody depends on the old ones yet).
Not legal advice: have the final image's licence bundle reviewed before the first paid contract.