# S14 — Formal Verification, Proofs & State-Machine Specialist

**Thesis:**
1. The biggest quality leap is one small TLA+ model of the overlay core: CAS, epoch, taint closure, lease and drain. TLC checks it for safety and liveness. The same model validates real `bp_overlay_events` traces. Together these replace example-based concurrency tests, which check one interleaving at a time.
2. The least-moving-parts path is a single `tla2tools.jar` (run in a pinned Java Docker image, since Java is `unverified` on every host) plus a roughly 60-line real-Postgres interleaving enumerator. No Quint, Apalache, KLEE or herd7 is needed.
3. SMT and model checkers go only where they beat enumeration: Z3 for the integer envelope arithmetic, GenMC or CBMC for lock-free C++ ordering and index wraparound.

Scope notes:
- `~/dev/blueprint-forge` is not present on this host (cj-spark). File-level claims come from the W1-A census only.
- Column and table names such as `bp_overlay_events` fields and the RLS policy bodies are `unverified`.
- The sketches in section 3 are not run.

## Master Proposal Table

| ID | Proposed Addition / Mechanism | Concrete Failure Class Caught | Upstream Tool / Repo / Standard | Exact Command / Harness / Workflow Design | Measurable Target Metric | Counter-Metric (Noise/FP/Gaming/Maint) | Cost/Host Prereq | Replaces Weak/Prose Check? | Estimated Custom LOC & New Moving Parts | What Gets Deleted / Replaced | Tier (NOW/NEXT/DEFER_WITH_REASON) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| S14-01 | TLA+ model `OverlayCore.tla`: ingest with cross-plane CAS (epoch, logical_seq, expected_dep_shas), reverse-transitive taint and retraction, epoch rotation, lease expiry. TLC checks safety. | Two commits at one (epoch, seq); a dependent left untainted after its dep is retracted; seq regression after rotation; stale-epoch write accepted | tlaplus/tlaplus (TLC); Lamport, *Specifying Systems* | `docker run --rm -v $PWD/specs:/w -w /w eclipse-temurin:17-jre java -cp tla2tools.jar tlc2.TLC -workers auto -config OverlayCore.cfg OverlayCore.tla` (jar pinned by sha256) | 0 invariant violations at Facts=3, MaxSeq=4, 2 epochs. Distinct states recorded in CI. Every action fires at least once (`-coverage`) | Model/impl divergence (mitigated by S14-02). Spec rot. State-explosion timeouts, so cap runtime at 5 min | NEEDS_INSTALL: jar download plus Docker image pull. Docker verified on all 3 hosts; Java `unverified` | Partly. Replaces hand-ordered "one interleaving" concurrency assertions in `tests/invariants.test.ts` and `tests/pg-overlay.test.ts` | ~150 TLA lines + 1 cfg. New moving part: 1 jar, 1 Docker image | Subsumed single-schedule race cases (count `unverified`) | NOW |
| S14-02 | Trace validation: dump `bp_overlay_events` from the ephemeral-PG test run, generate `TraceData.tla`, and have TLC check the trace is an accepted behavior of S14-01. A stuck index means the implementation diverged from the spec. | Implementation takes a transition the spec forbids (for example commits at a stale `expected_dep_shas`). Spec drift away from code | Cirstea, Kuppe, Loillier, Merz, "Validating Traces of Distributed Programs Against TLA+ Specifications" (2024) | SQL export to a TLA sequence, then TLC with `Replay` action and `INVARIANT NotAllConsumed`. A violation of that invariant means the trace is accepted | 100% of events from all 180 existing tests' event logs accepted. 0 unexplained deadlocks at a stuck index | Inverted exit semantics: any other violation also exits 12, so parse the invariant name. Trace only covers exercised paths | Needs S14-01. Reuses the existing live-PG test fixtures | Yes. Replaces "model matches code" prose and review | ~40 LOC (SQL + TS emitter). 1 generated file, no new service | Nothing deleted. Pays for itself by turning model drift into a failing build | NOW |
| S14-03 | Liveness and fairness properties: `hold = provisional ~> resolved`, drain loop terminates, no permanent limbo (leases, provisional holds, quarantine) | Facts stuck forever in provisional or limbo. Drain loop starved by a retracting writer | TLC liveness (`WF_vars`, `SF_vars`, `~>`) | Same cfg with `PROPERTY NoLimbo DrainTerminates`. Arrivals bounded by `MaxSeq`. Explicit `Done` stutter so Tick exhaustion is not reported as deadlock | 0 liveness violations. Each fairness assumption is mapped to a real enabling condition (a cron or loop in the repo) | Fairness is assumed, not proven. Unjustified WF makes properties pass trivially (see S14-04) | Same as S14-01. Liveness checking is slower, so keep Facts at 2 or 3 | Yes. Replaces the "no permanent limbo" prose in `docs/ROADMAP.md` | ~40 TLA lines | Roadmap prose claim replaced by a checked property | NOW |
| S14-04 | **[RARE]** Spec-vacuity and fairness-canary suite. Each action must be reachable. Dropping the CAS guard must violate an invariant. Dropping WF on Drain must violate liveness. | Invariants that pass because the guard is unreachable. Liveness that passes only because of an unjustified fairness assumption (fairness-vacuous liveness) | TLC `-coverage`; spec mutation by the harness (not code mutation, which is S15's) | `specs/canary.sh`: sed-generated spec variants, each expected to exit 12 or 13 | 100% of canary variants fail as expected. 100% of actions covered | Canary fails only because the sed edit broke syntax. Check the violated property name, not just the exit code | Local only. ~10 s per variant | Replaces trust in "TLC said 0 errors" | ~30 LOC shell. 0 new parts | Nothing. This is the control that makes S14-01 and S14-03 trustworthy | NOW |
| S14-05 | **[RARE]** Real-Postgres interleaving enumerator. Two sessions run a competing CAS ingest, taint and retract in every ordering, with blocked steps handled as in `isolationtester`. | Cross-plane check-then-write TOCTOU. Lost update under READ COMMITTED. Both writers win. Taint missed when a retraction races an ingest | PostgreSQL `src/test/isolation` semantics (reimplemented, since the binary is not in the Ubuntu packages, `unverified`); Jepsen Elle (DEFER) | Bun test: enumerate C(2k,k) schedules (k=4 gives 70). Per schedule use a fresh DB, then check S14-01 invariants on the final state | 100% of schedules end in a spec-legal state: exactly one winner, seq +1, taint closure holds | Serialization failures and deadlocks are legal outcomes (retry), not failures. Wall-clock timeout flakiness (use a 200 ms pending threshold) | psql 16.14 on spark, 16.16 on machub (verified). Reuses the existing ephemeral PG | Yes. Replaces single-ordering race tests | ~60 LOC TS. 0 new parts | Hand-written race tests (count `unverified`) | NOW |
| S14-06 | **[RARE]** Lease clock-hazard check. Add a `Tick` and skew action to the model. A SQL and TS audit flags `now()` used for expiry inside long transactions. | `now()` is frozen at transaction start in Postgres, so an expired lease looks live inside a long transaction. Mixed app-clock and DB-clock expiry | PostgreSQL docs 9.9 (`now()` vs `clock_timestamp()`) | Test: `BEGIN; SELECT pg_sleep(lease+1); <expiry query>` must show expired. `rg "now\(\)" migrations packages` reviewed by hand | 0 expiry comparisons using txn-start `now()` in multi-statement transactions | Over-flags legitimate `now()` uses such as audit timestamps. Whether the repo does this is `unverified` | Local, seconds | Yes. Replaces the "inline UTC lease expiry" assertion with a hostile-time test | ~25 LOC | Nothing | NOW |
| S14-07 | Exhaustive finite-domain tables. Enumerate the full input product for `policy.ts` decisions and `schemas/receipt-truth-table.json`, and assert totality, disjointness, determinism and monotonicity. | Rows with no outcome. Two rows matching (order-dependent result). Adding evidence downgrades a verdict | Plain `bun test` (no solver, because the domain is finite) | `for (const combo of product(enumA, enumB, ...))` with assertions. Exits non-zero with the missing combo | 100% of combos map to exactly one outcome. Product size is logged | Cartesian blow-up when integers sneak in (route those to S14-08). Hidden "default" branch hides gaps, so assert the default is never hit | Local, seconds | Yes. Replaces sampled examples | ~50 LOC | Example cases subsumed in `tests/invariants.test.ts` (est. 40 to 80 lines, `unverified`) | NOW |
| S14-08 | **[RARE]** Z3 proofs over integer arithmetic: the `_prefix`-first 70% tail-truncation survival and budget arithmetic in `envelope.ts`, plus a logical_seq 2^53 and string-compare check. | Small envelopes where the prefix is more than 30% of the payload and does not survive truncation. Rounding off-by-one. A bigint or string `logical_seq` compared lexicographically or as a JS double | Z3Prover/z3, `uv pip install z3-solver` | `uv run --with z3-solver python proofs/envelope.py`, which asserts UNSAT of the "prefix lost" negation over declared size bounds | UNSAT for all in-bounds sizes, or a printed minimal counterexample that becomes a regression test | Encoding drift from the TS code (mitigated by keeping the SMT constants in a shared JSON). Bounds chosen to make it pass | uv verified on all hosts. z3-solver wheels for aarch64 and macOS arm64 `unverified` | Yes. Replaces the "70% survival" example tests | ~60 LOC Python. 1 pip dep | Nothing, but prunes boundary example tests if subsumed | NEXT |
| S14-09 | **[RARE]** Catalog-level RLS assertions run against the live ephemeral PG: relrowsecurity, relforcerowsecurity, policies with `USING` but no `WITH CHECK`, SECURITY DEFINER functions, BYPASSRLS roles. | Table owner silently bypasses RLS (no FORCE). `INSERT` or `UPDATE` into another tenant's rows (missing `WITH CHECK`). SECURITY DEFINER leak | PostgreSQL docs (CREATE POLICY, `pg_policies`, `pg_class`) | One SQL query asserted to return 0 rows, plus a differential test as non-owner role | 0 offending catalog rows. Cross-tenant read and write attempt returns 0 rows or errors | A pass proves policy shape, not semantics. Whether RLS is used at all (vs DB-per-tenant only) is `unverified` | Local | Yes. Replaces the "RLS rules" prose | ~20 LOC SQL. 0 new parts | Nothing | NOW |
| S14-10 | Schema lint for unbounded types and unitless numbers: `maxLength`, `maxItems` required on strings and arrays, integer fields named `ttl`, `timeout`, `lease`, `window` or `budget` need a `_ms`, `_s` or `_bytes` suffix. | Unbounded payloads. Seconds-vs-millis bugs | stoplightio/spectral (custom ruleset YAML) | `npx @stoplight/spectral-cli lint schemas/*.json -r .spectral.yaml` | 0 violations on `schemas/*.json`. Rule count at most 6 | Alert fatigue on legitimately unbounded fields. Rename churn. Keep an explicit allowlist with reasons | Node verified on all hosts. Spectral package `unverified` | Yes. Replaces the "bounded types" review prose | ~30 YAML lines. 1 npm dev dep | Nothing | NEXT |
| S14-11 | Weasel-word and missing-failure-branch lint for acceptance criteria in `docs/ROADMAP.md` and `AGENTS.md` only. | "Appropriately", "robust", "fast" (undefined thresholds). Criteria with no stated failure behavior | errata-ai/vale (`existence` rule) | `vale --config .vale.ini docs/ROADMAP.md` | 0 hits in acceptance-criteria lines | Prose lint has high false-positive rates and invites trivial rewording. A word list is not a spec | Single Go binary. aarch64 build `unverified` | Weakly. Better to convert criteria into tests | ~15 lines config. 1 binary | Nothing | DEFER_WITH_REASON: prose is not an executable spec. S14-01, S14-03 and S14-07 replace the criteria with checks |
| S14-12 | GenMC model checking of the lock-free SPSC core (`wal_spsc_core.cpp`, location `unverified`) under RC11. | Missing release/acquire on tail publish. Lost wakeup. Reordering that only appears on weakly ordered CPUs | MPI-SWS/genmc; Kokologiannakis and Vafeiadis, CAV 2021 | `genmc --rc11 -- -std=c++20 harness.cpp`, with a 2-thread harness of bounded push and pop | 0 errors across all RC11 executions. Executions explored is logged | Harness bounds hide deep bugs. Not all libstdc++ atomics are supported. Needs LLVM | NEEDS_INSTALL: build from source. LLVM and aarch64 support `unverified`. clang++ is MISSING on spark | Yes. Replaces "passes on this CPU" stress runs | ~40 LOC harness. 1 built tool | Nothing | NEXT |
| S14-13 | herd7 litmus cross-check of the two or three publish/consume atomic pairs against the AArch64 model. | A GenMC result that does not hold on the real ARM memory model | herd/herdtools7; Alglave et al., "Herding Cats" (2014) | `herd7 -model aarch64.cat spsc.litmus` | Litmus outcomes match the expected allow/forbid sets | Litmus tests are hand-extracted and drift from the source | NEEDS_INSTALL: OCaml/opam | No | ~20 lines per litmus. 1 toolchain | Nothing | DEFER_WITH_REASON: GenMC checks the source directly. Use herd7 only if GenMC and hardware disagree |
| S14-14 | TSan plus stress run of the SPSC core on spark (aarch64) as the cheap rung before GenMC. | Data races on non-atomic fields. Weak-ordering bugs that surface only on ARM | GCC `-fsanitize=thread` | `g++ -O1 -g -fsanitize=thread -std=c++20 harness.cpp && ./a.out` (gcc 13.3 verified on spark) | 0 TSan reports over N million operations | Not a proof. Passing runs only show that this schedule is race-free. On 6.17 kernels TSan may need `vm.mmap_rnd_bits` lowered (`unverified` for this host) | g++ verified on spark | Replaces ad-hoc stress runs | ~30 LOC harness | Nothing | NOW |
| S14-15 | **[RARE]** CBMC bounded proof of ring-index arithmetic: head/tail uint64 wraparound, power-of-two mask, full/empty distinction when indices wrap. | Index wrap at 2^64 never reached in tests. Off-by-one at full that tests cannot reach in any realistic run | diffblue/cbmc (`--unsigned-overflow-check`, `--bounds-check`) | `cbmc ring_idx.c --unwind 4 --unsigned-overflow-check --bounds-check` with nondeterministic starting indices | VERIFICATION SUCCESSFUL on the extracted index functions | Extraction drift from the C++ source. CBMC `--mm` supports only SC, TSO and PSO, not ARM or C++11 acq/rel, so this covers arithmetic only | NEEDS_INSTALL: `apt install cbmc` on spark (package availability `unverified`) | Yes. Replaces "wraparound is fine" claims | ~40 LOC C extract. 1 apt package | Nothing | NEXT |
| S14-16 | KLEE or angr concolic execution over user C++. | Path-specific input bugs in parsers | klee/klee; angr/angr | n/a | n/a | n/a | MISSING on all hosts. clang++ missing on spark. KLEE needs bitcode, and C++ STL support is limited | No | n/a | Nothing | DEFER_WITH_REASON: S14-12 and S14-15 cover the high-risk code. S15 fuzzing covers input-space bugs at lower cost |

Net-complexity note: S14-01 to S14-06 add one jar and about 350 LOC combined and delete only a few hand-written race tests. They pay for themselves because they remove the "only one interleaving checked" blind spot. S14-04 is the control that stops that new complexity from lying.

## Top 3 Concrete Designs (unrun sketches)

### 1. `specs/OverlayCore.tla` skeleton plus cfg (S14-01, S14-03, S14-04)

```tla
---- MODULE OverlayCore ----
EXTENDS Naturals, FiniteSets
CONSTANTS Facts, MaxSeq, MaxTick
VARIABLES epoch, seq, deps, tainted, retracted, hold, now
vars == <<epoch, seq, deps, tainted, retracted, hold, now>>

Dependents(S) == {g \in Facts : deps[g] \cap S # {}}
Reach(f) == LET RECURSIVE R(_,_)
                R(S,n) == IF n = 0 THEN S ELSE R(S \cup Dependents(S), n-1)
            IN R({f}, Cardinality(Facts))

Ingest(f, ds, expE, expS) ==                 \* CAS on (epoch, seq)
  /\ expE = epoch /\ expS = seq /\ seq < MaxSeq
  /\ ds \subseteq Facts \ {f}
  /\ seq' = seq + 1
  /\ deps' = [deps EXCEPT ![f] = ds]
  /\ tainted' = IF ds \cap (tainted \cup retracted) # {} THEN tainted \cup {f} ELSE tainted
  /\ UNCHANGED <<epoch, retracted, hold, now>>

Retract(f) == /\ f \notin retracted /\ seq < MaxSeq
              /\ retracted' = retracted \cup {f}
              /\ tainted'   = tainted \cup (Reach(f) \ {f})
              /\ seq' = seq + 1
              /\ UNCHANGED <<epoch, deps, hold, now>>
Rotate == /\ epoch' = epoch + 1 /\ seq' = 0 /\ UNCHANGED <<deps, tainted, retracted, hold, now>>
Tick   == /\ now < MaxTick /\ now' = now + 1 /\ UNCHANGED <<epoch, seq, deps, tainted, retracted, hold>>
Drain  == \E f \in Facts : hold[f] = "provisional" /\ hold' = [hold EXCEPT ![f] = "active"]
                          /\ UNCHANGED <<epoch, seq, deps, tainted, retracted, now>>
Done   == now = MaxTick /\ UNCHANGED vars       \* explicit stutter, no false deadlock

Next == (\E f \in Facts, ds \in SUBSET Facts : Ingest(f, ds, epoch, seq))
        \/ (\E f \in Facts : Retract(f)) \/ Rotate \/ Tick \/ Drain \/ Done
Spec == Init /\ [][Next]_vars /\ WF_vars(Drain) /\ WF_vars(Tick)

TaintClosed == \A f \in Facts : (deps[f] \cap (tainted \cup retracted)) # {} => f \in tainted
NoLimbo     == \A f \in Facts : (hold[f] = "provisional") ~> (hold[f] # "provisional")
====
```

```text
# OverlayCore.cfg
SPECIFICATION Spec
CONSTANTS Facts = {f1,f2,f3}  MaxSeq = 4  MaxTick = 3
INVARIANT TaintClosed
PROPERTY NoLimbo
```

Canary (S14-04): `sed` out `WF_vars(Drain)` and expect exit 13 with `NoLimbo` named. Remove `expS = seq` from `Ingest` and expect exit 12 on a seq-uniqueness invariant (add a `SeqUnique` invariant in the full spec). The TLC exit codes (11 deadlock, 12 safety, 13 liveness) are from memory, so check them against `tlc2.TLC` output on first run.

### 2. Trace validation export (S14-02)

```sql
-- column names unverified; adapt to migrations/overlay/*.sql
SELECT format('[op |-> "%s", f |-> "%s", e |-> %s, s |-> %s]',
              event_type, fact_id, epoch_ordinal, logical_seq)
FROM bp_overlay_events ORDER BY epoch_ordinal, logical_seq;
```

```tla
\* Replay.tla: EXTENDS OverlayCore; Trace == <<...generated...>>
VARIABLE i
Replay == i < Len(Trace) /\ LET e == Trace[i+1] IN
            ( (e.op = "ingest" /\ Ingest(e.f, DepsOf(e), e.e, e.s)) \/ (e.op = "retract" /\ Retract(e.f)) )
          /\ i' = i + 1
NotAllConsumed == i # Len(Trace)     \* violation = trace accepted
```

Run: `tlc -config Replay.cfg Replay.tla` with `INVARIANT NotAllConsumed`. PASS means exit 12 with that invariant named in the output. A stuck trace shows as a deadlock (exit 11) at index `i`, which names the first divergent event.

### 3. Real-PG interleaving enumerator (S14-05)

```ts
// tests/interleave.test.ts (sketch)
function* interleave<T>(a: T[], b: T[]): Generator<T[]> {
  if (!a.length) { yield b; return }
  if (!b.length) { yield a; return }
  for (const r of interleave(a.slice(1), b)) yield [a[0], ...r];
  for (const r of interleave(a, b.slice(1))) yield [b[0], ...r];
}
for (const schedule of interleave(txnA, txnB)) {
  const db = await freshEphemeralDb();             // reuse existing fixture
  const pending: Promise<unknown>[] = [];
  for (const step of schedule) {
    const p = step.conn.query(step.sql).catch(e => classify(e)); // 40001/40P01 = legal retry
    const done = await Promise.race([p.then(() => true), sleep(200).then(() => false)]);
    if (!done) pending.push(p);                    // blocked on a lock: continue, as isolationtester does
  }
  await Promise.all(pending);
  assertSpecLegal(await snapshot(db));             // one winner, seq+1, TaintClosed
}
```

This needs no new tools and runs on the existing ephemeral PG 16.

## Honest Caveats & Citations

- **TLA+ and TLC:** tlaplus/tlaplus; Lamport, *Specifying Systems*. Java is not in the W1-B matrix, so it is `unverified` on all hosts. The Docker route (`eclipse-temurin:17-jre`, multi-arch) avoids sudo and is `unverified` on spark. Pin the jar by sha256 as a supply-chain control.
- **Trace validation:** Cirstea, Kuppe, Loillier, Merz, arXiv 2404.16075 (ID from memory, `unverified`). It covers a trace prefix only, so unexercised paths remain unchecked.
- **Quint and Apalache** (informalsystems/quint, apalache-mc/apalache) are deliberately not chosen. Liveness support in Apalache is limited, and the combination adds a second toolchain. Quint, Apalache and TLC are all MISSING on every host.
- **GenMC:** MPI-SWS/genmc, CAV 2021. It needs LLVM and is primarily x86-64 Linux, so its aarch64 build is `unverified`. clang++ is MISSING on spark.
- **CBMC:** diffblue/cbmc. Its weak-memory modes are SC, TSO and PSO only, so it cannot validate ARM or C++11 acquire/release ordering. The Ubuntu 24.04 `cbmc` package is `unverified`.
- **herd7:** herd/herdtools7; Alglave et al., TOPLAS 2014.
- **Z3:** Z3Prover/z3. The `z3-solver` wheel on aarch64 and macOS arm64 is `unverified`.
- **TSan on aarch64:** Linux 6.x kernels with high ASLR entropy can break older TSan runtimes. This host is 6.17, so check `vm.mmap_rnd_bits` before trusting a failure (`unverified`).
- **Postgres:** `now()` is transaction-start time (docs 9.9). Also CREATE POLICY and FORCE ROW LEVEL SECURITY, and the `src/test/isolation` semantics.
- **Elle:** jepsen-io/elle (Kingsbury and Alvaro, VLDB 2020). It is JVM-based and deferred.
- **Spectral and Vale:** stoplightio/spectral, errata-ai/vale. Both packages are `unverified` on these hosts.
- **Fleet limits that do not apply:** `perf_event_paranoid=4`, `unprivileged_bpf_disabled=2`, the `/dev/kvm` ACL and macOS SIP do not block anything proposed here. None of these tools needs perf, BPF, KVM or tracing. `nova-win` is unreachable and is not needed.

## Adversarial Self-Check

**How each check could be gamed, cause fatigue, or give false confidence**
- **S14-01 and S14-03:** Shrinking the constants until TLC finishes fast gives a green result that proves little. Require `Facts >= 3` in CI. Without the S14-04 canaries a vacuous model also passes.
- **S14-02:** Dumping only the happy-path tests' traces proves only that path. Track the share of spec actions the traces exercise. Any non-invariant violation also exits 12, so the harness must check the invariant name.
- **S14-04:** A canary can "fail as expected" because the `sed` edit broke syntax. Assert the specific property name.
- **S14-05:** Treating serialization failures as passes would hide real lost updates. Only the final state is checked, so a transient inconsistent read is not caught.
- **S14-06 and S14-09:** These are static or catalog checks. A pass shows shape, not semantics, and the `now()` grep over-flags audit timestamps.
- **S14-07:** A hidden default branch makes "total" trivially true, so assert the default is never reached. Product size grows with every new enum.
- **S14-08:** Z3 only proves the encoded model. If the constants drift from `envelope.ts`, the proof is false confidence, so share constants from one JSON.
- **S14-10 and S14-11:** Renaming a field to add a suffix satisfies the lint without fixing the unit confusion. Prose lint invites cosmetic rewording.
- **S14-12, S14-14 and S14-15:** Bounded harnesses hide deep bugs, and TSan passing is not proof. Harness extraction can drift from the real source.

**Already covered or not worth building**
- **Already covered (per W1-A):** live-PG tests of cross-plane CAS, inheritance of taint on ingest, `RETRACTS_ERROR` reverse closure, lease expiry, and the mutant zoo and sealed holdouts (Truth 3/4). What is missing is exhaustive interleaving, liveness and model-to-code conformance, which is what S14-01 to S14-05 add.
- **Not worth building:**
  - Quint plus Apalache (limited liveness, second toolchain).
  - Z3 over all of `policy.ts` (finite-domain enumeration is cheaper and exact).
  - Z3 over RLS (catalog assertions are enough).
  - KLEE and angr (toolchain MISSING, low marginal value).
  - herd7 (GenMC covers the source directly).
  - Proving the TypeScript code itself (no verified toolchain).
  - Model-based test generation from TLC state graphs (heavy; S14-02 closes the same gap in the cheaper direction).
