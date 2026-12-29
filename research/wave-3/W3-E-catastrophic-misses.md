# Wave 3-E — Catastrophic-Miss Completeness Critic (`W3-E`)

**Mission question:** *Suppose EVERY surviving item across `S01`–`S25` (all 375 items in `research/wave-2/INDEX-ALL-ITEMS.md`) is implemented and passes with flying colors. What REAL, catastrophic bugs in C++/Native, Postgres/SQLite/Storage, Distributed/Automations, Agentic Software/Multi-Agent Coordination, or Verification Epistemology could STILL slip through undetected?*

**Distinct empirical advantage of this audit:** Almost every Wave-2 specialist report (`S01`, `S04`, `S10`, `S14`, `S16`, `S19`, `S23`, `S24`, `S25`) ran on hosts where `~/dev/blueprint-forge` was absent and worked solely from the `W1-A` file census. This Wave-3 critic inspected the live `blueprint-forge@45a23d0` source files directly (`migrations/`, `packages/`, `forge/`, `benchmarks/`, `schemas/`, `scripts/`, `tests/`), cross-checked all 375 items in `research/wave-2/INDEX-ALL-ITEMS.md`, and caught **11 live defects or structural blind spots already present in `blueprint-forge` today** alongside **15 genuinely novel catastrophic-miss mechanisms (`W3E-01`..`W3E-15`)** that slip past all 375 Wave-2 proposals.

---

## Executive Summary: Live Catastrophic Defects Found in `blueprint-forge@45a23d0` Today

Before looking at future domains, live code inspection revealed real defects that **pass the existing 180-test suite AND survive S01–S25**:

1. **Shared-Spec Lease-Erasure-to-`FRESH` Bug (survives `S15-01` differential fuzz!):** Both `packages/overlay/src/store.ts:74,151-155` and `packages/overlay/src/pg-store.ts:163-165,339-342` delete mismatched leases on re-ingest and return `node.state` (`"FRESH"`) whenever `verification_leases` count is `0`. Re-ingesting a `LEASE_EXPIRED_UNVERIFIED` node with an unverified new `dep_closure_sha` **silently deletes its expired lease and promotes it to `FRESH` with zero leases** — and because both stores share the bug, `S15-01` reports `PASS`.
2. **Multi-Statement `READ COMMITTED` Torn Reads in `PgOverlayStore`:** `packages/overlay/src/pg-store.ts:154-185` (`getEffectiveStateTx`, `getNode`) runs 3–4 separate `SELECT`s under default `READ COMMITTED` (fresh MVCC snapshot per statement), enabling torn `OverlayNode` responses (old `canonical_sha256` paired with new `state`) and false `FRESH`/`LEASE_EXPIRED_UNVERIFIED` flips under concurrent re-ingest.
3. **Uninvalidated `approval_pauses` on Ancestor Content Change:** `packages/overlay/src/pg-store.ts:539-550` invalidates `PENDING` `approval_pauses` during `retractError()`, but `ingestNodeTx()` (`packages/overlay/src/pg-store.ts:352-377`) taints reverse dependents with `ANCESTOR_MODIFIED` **without invalidating `approval_pauses`**.
4. **Cross-Database Split-Plane Unfenced Skew (`bp_overlay` vs `bp_fact_index`):** `migrations/fact-index/0001_init.sql:1-42` has zero `(overlay_epoch_uuid, synced_logical_seq)` watermark; `packages/fact-index/src/pg-fact-index.ts:52` runs `TRUNCATE ... CASCADE` (`ACCESS EXCLUSIVE` reader blackout); `S02-08`'s proposed single-DB `REPEATABLE READ` cannot physically span two separate Postgres databases.
5. **Dummy Overlay Cursors in Live Pipelines:** `packages/ingest/src/cli.ts:132` hardcodes `overlay_cursor: { overlay_epoch_uuid: "bp-ingest", logical_seq: 0 }` and `scripts/run_phase0_spike.py:130` hardcodes `"00000000-0000-0000-0000-000000000000"`; moreover `packages/query-plane/src/retriever.ts:6-9` (`OverlayReader`) is synchronous in-memory only and is not wired to async `PgOverlayStore` (`packages/overlay/src/pg-store.ts:102`).
6. **Process-Group Orphan Leaks on Subprocess Timeout (5 live sites):** `forge/truth1-static/scip-clang-adapter.ts:328,642`, `packages/ingest/src/codebase-intake.ts:57,62`, `packages/ingest/src/repo-intake.ts:57`, and `scripts/run_phase0_spike.py:100` all use bare `spawnSync`/`subprocess.run` with `timeout`, which kills only the direct child PID, reparenting grandchildren (`cc1plus`, `ld`, `go` helpers, test binaries) as live orphans holding RAM/FDs/locks.
7. **Invisible SQLite Generated Columns & Unverified Runtime FK Enforcement:** `packages/ingest/src/db-intake.ts:143` queries `pragma_table_info(?)` (silently omitting all `GENERATED ALWAYS AS` virtual/stored columns) and `db-intake.ts:144` certifies `pragma_foreign_key_list(?)` without checking `PRAGMA foreign_key_check` or whether app connections enable `PRAGMA foreign_keys = ON`.
8. **Clean-Clone Reproducibility Masking:** `forge/truth3-formal/verification-harness.ts:309-315` post-hoc rewrites `workdir` bytes to `"/build"` *before* hashing, masking real `-ffile-prefix-map` path leaks and falsifying `REPRODUCIBLE` receipts (and shifting ELF/Mach-O offsets when `workdir.length !== 6`).
9. **Unverified Mutant-Zoo `ub_dependent` Escape Hatch:** `forge/truth3-formal/verification-harness.ts:198-200` excludes caller-flagged `ub_dependent: true` mutants from the denominator with zero sanitizer proof, allowing arbitrary `kill_rate` inflation to `1.0`.
10. **Self-Declared `independent_family` Boolean Without Author Tracking:** `migrations/overlay/0001_init.sql:147-148`, `packages/decision-cards/src/card.ts:104-105`, and `packages/overlay/src/pg-store.ts:624` accept `independent_family: true` without storing `author_model_family` or enforcing `critic_model_family <> author_model_family` (seen in `tests/pg-overlay.test.ts:138`).
11. **Synthetic Hardcoded Benchmark Mirage & Linker-Flag Drop:** `benchmarks/run_quality_benchmark.ts:47-120` averages static hardcoded booleans without executing any arm (`tests/benchmark.test.ts:5-17` passes unconditionally); `forge/truth1-static/closure-hash.ts:173-219` drops `-O*` (affecting `__OPTIMIZE__`) and all `-Wl,*` symbol-visibility/interposition linker flags (`-Wl,-Bsymbolic`, `-Wl,--version-script`, `-Wl,-flat_namespace`); `packages/overlay/src/pg-store.ts:241-277` executes $2 \times |Ancestors|$ sequential SQL round-trips while holding the global `overlay_epoch FOR UPDATE` lock (invisible at `S14-01`'s `Facts=3`).

---

## 1. Gap Verification Audit (Proving Each `W3E-*` Is Uncovered by `S01`–`S25`)

Every proposed mechanism below is audited against its closest S-items from `research/wave-2/INDEX-ALL-ITEMS.md` (all 375 items) to verify that the catastrophic gap remains wide open even if all 375 S-items pass 100%.

| W3E ID | Domain | Closest S-Items Checked | Exact Catastrophic Gap Left Open Even If Closest S-Items Pass 100% |
|---|---|---|---|
| **W3E-01** | C++ / Native | `S16-01` (optimizer matrix), `S16-02` (ASan/UBSan/TSan), `S03-14` (WASM view detachment) | Zero S-items cover **C++20/23 coroutines** or **non-owning view (`std::string_view`/`std::span`) dangling lifetimes**. Coroutines whose `await_ready()` is `true` in unit-test fast paths never suspend during `S16-02`, so lambda-capture and reference-parameter UAF across `co_await` never fires; HALO (`-fcoro-elide`) shifts UAF across `-O0`/`-O2`; `S16-02` omits `detect_stack_use_after_return=1`, `-Wdangling-gsl`, and guard-paged frame poisoning. |
| **W3E-02** | C++ / Native | `S16-08` (`-flto -Wodr`, `nm`), `S16-09` (link-order SIOF), `S03-08` (libstdc++ dual ABI), `S18-07` (`abidiff`) | `S16-08`'s `-flto -Wodr` only checks a single LTO link unit and ASan `detect_odr_violation=2` only checks global *variables*, NOT prebuilt `.so`/`.dylib` pairs exporting divergent `STB_WEAK`/inline/template *functions* that silently hijack each other under Linux ELF global interposition (`RTLD_GLOBAL`) while working on macOS Mach-O two-level namespaces. `S16-09` tests static *constructor* init order, NOT `dlclose()` / `atexit()` / `thread_local` *destructor* unload crashes (Linux unmaps pages → SIGSEGV; macOS `dyld` ignores `dlclose` on TLS images). Live code `closure-hash.ts:173-219` also drops all `-Wl,*` namespace/version-script flags. |
| **W3E-03** | C++ / Native | `S14-12` (GenMC SPSC), `S14-13` (herd7 SPSC), `S14-14` (TSan SPSC), `S14-15` (CBMC wrap), `S25-09` (SPSC orders), `S04-16` (GPU memory, deferred) | All concurrency checks in `S14`/`S25` target a **non-recycling SPSC ring in CPU cache-coherent RAM**. Even if all pass, two native classes escape: (a) **pointer-recycling ABA & Safe-Memory-Reclamation (hazard-pointer/epoch) UAF** in MPSC/MPMC structures (bounded executions rarely recycle node addresses without a fixed-2-slot allocator), and (b) **Inner-Shareable vs Outer-Shareable/System barrier mismatch** (`std::atomic_thread_fence(seq_cst)` emits AArch64 `dmb ish`, which provides zero ordering against DMA, MMIO, GB10 unified-memory accelerators, or non-temporal `STNP` stores). |
| **W3E-04** | Postgres / Storage | `S02-08` (single-DB `REPEATABLE READ` linearizability), `S04-10` (Hermitage on CAS), `S14-05` (2-session CAS/retract), `S19-01` (SQL invariant pack) | `S02-08` assumes retrieval and overlay share one DB where `REPEATABLE READ` applies — **physically impossible** because `bp_overlay` and `bp_fact_index` are separate databases (`migrations/overlay/0001_init.sql:2`, `migrations/fact-index/0001_init.sql:2`) with zero watermark table, and `PgFactIndex.rebuildFromSnapshots` (`pg-fact-index.ts:52`) runs `TRUNCATE ... CASCADE` (`ACCESS EXCLUSIVE` reader blackout). Live `PgOverlayStore.getNode`/`getEffectiveStateTx` (`pg-store.ts:154-185`) executes 3–4 separate `SELECT`s in `READ COMMITTED` (torn reads across statements), and `ingestNodeTx` (`pg-store.ts:352-377`) omits `approval_pauses` invalidation on ancestor modification. |
| **W3E-05** | Postgres / Storage | `S24-06` (cross-tenant pool canary for `SET ROLE`/`search_path`), `S11-06` (generic-plan flip after 5 `PREPARE`s), `S09-03`/`S09-07`/`S23-10` (advisory locks) | `S24-06` tests *cross-tenant* bleed only; `S11-06` tests plan optimality only. Neither catches **intra-tenant** pool hazards on `Bun.SQL` (`pg-store.ts:95`, `pg-fact-index.ts:44`, `db-intake.ts:44`): (a) leaked session-scoped `pg_advisory_lock()` remaining held on an idle pooled backend and **silently granting re-entrant lock acquisition** to an unrelated worker on that connection (total mutual-exclusion defeat!), (b) `ERROR 0A000: cached plan must not change result type` / `42P05` prepared-statement poisoning under `Bun.SQL` default `prepare: true` across expand-contract DDL (`S19-14`) or PgBouncer/Neon transaction pooling, and (c) sticky session GUCs / un-dropped temp tables / aborted `25P02` connections. |
| **W3E-06** | SQLite / Storage | `S01-08` (`mode=ro`, no `immutable=1`, single txn, `table_xinfo`), `S01-09` (SQLite >=3.51.3 floor), `S03-11` (`STRICT`/affinity) | `S01-08` proposes `table_xinfo` (live `db-intake.ts:143` still uses `pragma_table_info`, dropping generated columns) and notes `PRAGMA foreign_keys` reflects the intake connection, then stops. Three catastrophic failures slip past: (a) **false FK certification** when live DBs already contain orphan rows (`PRAGMA foreign_key_check` never run) or target app code never executes `PRAGMA foreign_keys = ON; PRAGMA busy_timeout >= 5000;` per connection; (b) **WAL checkpoint starvation DoS** when a long-lived `mode=ro` reader pins the `-shm` read mark, growing `-wal` to `ENOSPC`; (c) **cross-host/container bind-mount corruption** when Docker/VirtioFS (`W1-B`) opens a host-mounted SQLite WAL file, breaking `-shm` mmap coherence and POSIX locks silently. |
| **W3E-07** | Postgres / Storage | `S23-04` (`pg_dump -Fc` + `age` backup), `S04-09` (`amcheck` for collation only), `S18-03` (TS RFC 8785 JCS), `S18-16` (`\u0000` in PG) | (a) Postgres 16 defaults to **`data_checksums = off`**, leaving silent heap/TOAST page bitrot undetected (`S04-09` only checks btree collation via `bt_index_check`, never `verify_heapam` or cluster checksums); (b) **TS `canonicalJson` (`closure-hash.ts:75`) ↔ PG `jsonb` (`0001_init.sql:50,111`) canonical-hash drift**: PG `jsonb` stores arbitrary-precision `numeric` (`1.00` ≠ JS `1`), collapses duplicate keys last-wins, and orders keys by `(byte_len, codepoint)` rather than UTF-16, causing silent SHA-256 mismatch on round-trip; (c) `S23-04` never verifies **independent off-host key escrow** (a lost primary `~/.age` key turns encrypted backups into noise). |
| **W3E-08** | Distributed / Automations | `S21-04` (card `render_sha256` binding), `S17-12` (signed DSSE receipts), `S18-15` (git tag TOCTOU), `PgOverlayStore.commitWithCrossPlaneCas` (overlay-write CAS) | **Verification-to-Execution TOCTOU chasm:** `S21-04` protects human card clicks; `commitWithCrossPlaneCas` protects writes to `bp_overlay`. **Nothing** enforces atomically at the *code/infra execution sink* (`git commit`/`git push`, SQL migration apply, deploy) that the `(overlay_epoch_uuid, read_seq, base_tree_sha, read_set)` receipt certified `FRESH` at $t_0$ is STILL un-retracted, un-tainted, lease-valid, and hold-free at $t_1$. Live `cli.ts:132` and `run_phase0_spike.py:130` even emit dummy static cursors disconnected from `bp_overlay`. |
| **W3E-09** | Distributed / Automations | `S23-08` (Docker/systemd caps), `S19-06` (`prlimit` FD ceiling), `S07-01` (DB fencing tokens) | Live code calls bare `spawnSync`/`subprocess.run` with `timeout` in 5 sites (`scip-clang-adapter.ts:328,642`, `codebase-intake.ts:57,62`, `repo-intake.ts:57`, `run_phase0_spike.py:100`). On POSIX timeout, only the direct child PID receives `SIGKILL` — **grandchildren (`cc1plus`, `ld`, `go` helpers, shell subcommands, test binaries) survive reparented to PID 1**, leaking RAM, CPU, sockets, SQLite/flock locks, and deleted tmpdir inodes outside Docker/systemd (`S23-08`) and without touching DB fences (`S07-01`). |
| **W3E-10** | Distributed / Automations | `S07-04` (jittered *error* retries), `S07-07` (priority lane), `S23-10` (fair Forge slots), `S19-08` (single-dep outage) | `S07-04` jitters retries *after* failure; it does NOT prevent a **synchronized lease-expiry cliff**: batch-ingesting $N$ nodes at $T_0$ gives all $N$ identical `expires_at = T_0 + TTL` (`0001_init.sql:92-101`), flipping 100% of a repo to `409 LEASE_EXPIRED_UNVERIFIED` in the same second and triggering an $N$-way re-verification blackout storm. Also unaddressed: **multi-host partition-heal reconciliation** when `macbook-pro`/`machub` run offline `bp-ingest` while partitioned from `spark` PG primary. |
| **W3E-11** | Agentic / Multi-Agent | `envelope.ts:62` (`_prefix`-first truncation), `S10-07` (needle eval), `S10-10` (compaction recall *eval*), `S05-07` (audit-only `InstructionsLoaded`) | `envelope.ts:62` protects MCP transport tail truncation, and `S10-10` is an offline benchmark eval. Neither provides a **runtime actuation brake** after an agent harness compacts/summarizes conversation history 15 turns later and drops `non_omittable_risks` or `409 BLOCKED` errors from live context. Nor does `mcp.ts:442-488` detect **intra-turn multi-call snapshot skew** when sequential tool calls omit `snapshot` and read incompatible `logical_seq` states in one turn. |
| **W3E-12** | Agentic / Multi-Agent | `S10-11` (sequential A→B handoff), `S20-11` (unit tests on first-parent merge), `S09-07` (concurrent DB writes), `S01-10`/`S20-04` (migration numbering) | **Concurrent multi-agent semantic merge conflicts across disjoint files:** Agent A edits File X (changing a contract/lock-order/stack-size/postcondition) and Agent B edits disjoint File Y (assuming File X's old contract). Both isolated worktrees pass 100% of tests; `git merge` has zero textual conflict; `S20-11` only runs existing unit tests (which miss emergent cross-module bugs like ABBA deadlock or caller-callee postcondition skew). Zero S-items track each agent's **Blueprint Read-Set** and block merges when $\text{ReadSet}(A) \cap \text{BlastRadius}(\text{WriteSet}(B)) \neq \emptyset$. |
| **W3E-13** | Agentic / Multi-Agent | `S25-10` (common-mode evidence roots), `S15-15` (DEFER: N-version cross-check), `S21-10` (steelman parity), `S22-12` (oracle-family FCR) | Live `decision_receipts` (`0001_init.sql:147-148`, `card.ts:104-105`, `pg-store.ts:624`) treats `independent_family` as an **unverified caller boolean** with no `author_model_family` column. Deeper still: **different vendor names ≠ independent errors** — frontier LLMs share training corpora and sycophancy priors, yielding high conditional miss correlation $P(\text{B misses} \mid \text{A misses})$ on subtle bugs, amplified when the critic reads the author's PR rationale. Neither `S25-10` nor `S22-12` measures empirical pairwise false-negative correlation or strips author rationale before blind review. |
| **W3E-14** | Verification Epistemology | `S15-01` (memory vs PG differential fuzz), `S15-08` (`.skip` anti-cheat), `S20-08` (sentinel mutants), `S25-07` (SQL vs Datalog) | **Shared-spec differential blindness & proof-harness self-corruption:** Differential fuzzing (`S15-01`) passes 100% when BOTH implementations share the same bug — proven LIVE right now by the **Lease-Erasure-to-`FRESH` bug** in both `store.ts:74,151-155` and `pg-store.ts:163-165,339-342`. Three more live proof-harness flaws also pass all 375 items: unverified `ub_dependent` mutant exclusion (`verification-harness.ts:198-200`), post-hoc `workdir` byte scrubbing masking non-reproducible builds (`verification-harness.ts:309-315`), and hardcoded synthetic scores in `benchmarks/run_quality_benchmark.ts:47-120`. |
| **W3E-15** | Verification Epistemology | `S04-01/02` (assumption registry), `S14-01/02/04` (TLA+, trace replay, spec vacuity), `S14-15` (CBMC), `S11-05` (complexity fit) | **Specification-to-Reality Chasm & Small-Scope Hypothesis Failure:** (a) Formal specs (`OverlayCore.tla`, `tri-agent.ts` Markdown anchors, `GenMC`) embed unenumerated environmental axioms that `S14-02` happy-path traces never falsify — zero structural rule forbids "free axioms" unlinked to a live `VERIFIED_ON_TARGET` probe; (b) Bounded proofs (`S14-01` at `Facts=3`, `S14-15` at `--unwind 4`) silently miss **threshold/scale-cliff bugs** like live `hasIneligibleAncestorTx` (`pg-store.ts:241-277`) running $2|Ancestors|$ sequential SQL queries under the global `overlay_epoch FOR UPDATE` lock or `MAX_BLAST_LISTED = 100` (`mcp.ts:69`) silently truncating blast-radius handles. |

---

## 2. Master Proposal Table (`W3E-01`..`W3E-15`)

Exact 12-column schema required by the Wave 3 mission. Every live `blueprint-forge` path is verified at `45a23d0`; unprobed external tools/host capabilities are explicitly marked `unverified` or `NEEDS_INSTALL`.

| ID | Proposed Addition / Mechanism | Concrete Failure Class Caught | Upstream Tool / Repo / Standard | Exact Command / Harness / Workflow Design | Measurable Target Metric | Counter-Metric (Noise/FP/Gaming/Maint) | Cost/Host Prereq | Estimated Custom LOC & New Moving Parts | What Gets Deleted / Replaced | Replaces Weak/Prose Check? | Tier (NOW/NEXT/DEFER_WITH_REASON) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| **W3E-01** | **C++20/23 Coroutine Forced-Suspension Clobbering, Guard-Page Frame Poisoning & Non-Owning View Lifetime Gate.** Static Clang lifetime diagnostics + deterministic `ForceSuspendAwaiter` harness + `mmap`/`mprotect(PROT_NONE)` coroutine-frame allocator + caller-stack scribble run at `-O0` and `-O2` with `detect_stack_use_after_return=1`. | Fast-path `await_ready()==true` hides capturing-lambda coroutine UAF and dangling reference/view (`std::string_view`/`std::span`) parameters in unit tests; HALO (`-fcoro-elide`) shifts UAF between `-O0` and `-O2`; ASan misses stack-return UAF without `detect_stack_use_after_return=1`. | Clang `-Wdangling`, `-Wdangling-gsl`, `-Wreturn-stack-address`, `-Wdangling-field`; LLVM ASan `detect_stack_use_after_return=1`; ISO C++20 `[dcl.fct.def.coroutine]`; `clang-tidy` `cppcoreguidelines-avoid-capturing-lambda-coroutines` (`MISSING` per `W1-B`). | Add `-Wdangling -Wdangling-gsl -Wreturn-stack-address -Werror=dangling` to `extractWithClang` (`scip-clang-adapter.ts:636`) and `run_phase0_spike.py:82`; run coroutine targets with a test header overriding `promise_type::operator new/delete` (`mprotect(PROT_NONE)` on delete) and forcing `await_ready()=false` + stack scribble before resume at `-O0` and `-O2`. | 100% kill rate on 6 seeded lifetime mutants (capturing-lambda coro, ref-arg coro, dangling `string_view`, invalidated `span`, HALO-masked UAF, stack-use-after-return); 0 lifetime warnings on clean targets. | `mprotect` per frame hits `vm.max_map_count` on high-churn tests (scope to coroutine-test lane, reuse guard-page pool); Clang `-Wdangling-gsl` false positives on custom owning wrappers require `[[gsl::Owner]]` annotations. | Apple `clang++` 21 (`macbook-pro`), 16 (`machub`); `g++` 13.3 (`spark` — `-Wdangling-gsl` is Clang-only; `clang++` `MISSING` on `spark`). `clang-tidy` `NEEDS_INSTALL`. | ~95 LOC (C++ test header + TS flag wiring); 0 new services. | Ad-hoc single-flag `-O1` ASan run in `run_phase0_spike.py:82-92` for lifetime/coro checks. | Yes: replaces implicit assumption that ASan on fast-path tests catches async lifetime bugs. | **NEXT** (add `-Wdangling` flags NOW; full coro harness when first C++20 coroutine target is ingested) |
| **W3E-02** | **Cross-DSO Dynamic Symbol Interposition, Weak-Symbol Inline-Function Hijack & `dlclose`/TLS Teardown Matrix (ELF vs Mach-O) + Linker Flags in `closure-hash.ts`.** Preserve `-Wl,-Bsymbolic*`/`--version-script`/`-flat_namespace` in `normalizeArgv`; diff `STB_WEAK`/`STB_GLOBAL` dynamic symbols across loaded DSO pairs; run `dlopen(RTLD_GLOBAL/LOCAL)` + worker TLS + `dlclose()` unload matrix on both Linux (`spark`) and macOS (`macbook-pro`). | Prebuilt `.so` A silently hijacks `.so` B's `STB_WEAK`/inline/template function under Linux ELF global interposition while passing macOS two-level namespace; `dlclose()` unmaps code/vtable referenced by `atexit`/TLS destructors → SIGSEGV on Linux while macOS `dyld` silently ignores `dlclose`; `closure-hash.ts:173-219` ignores `-Wl,*` ABI flags. | ELF `DT_SYMBOLIC` / `STV_HIDDEN` / `STB_WEAK`; Mach-O `-twolevel_namespace`; `nm -D`/`readelf --dyn-syms` (`spark`), `nm -gU`/`dyld_info` (`macbook-pro`); `dlopen(3)`/`dlclose(3)`. | (1) Extend `normalizeArgv` (`closure-hash.ts:173-219`) to retain `-O*` (`__OPTIMIZE__`) and `-Wl,-Bsymbolic*,-z,defs,--version-script*,-flat_namespace,-twolevel_namespace`; (2) `scripts/dso-interpose-audit.sh <dir-of-dsos>`: flag any mangled symbol defined in $\ge 2$ DSOs without version-script scoping or `DT_SYMBOLIC`; (3) compile 2-DSO + `thread_local` + `dlclose` torture harness on `spark` and `macbook-pro` under ASan. | 0 unversioned cross-DSO duplicate `STB_GLOBAL`/`STB_WEAK` symbols across target DSO sets; 100% catch of seeded weak-symbol hijack and `dlclose`-after-TLS mutants on Linux; 100% hash invalidation on `-Wl,-Bsymbolic` or `-O2` flip in `closure-hash.ts`. | Legitimate C++ stdlib/allocator weak symbols (`operator new`, `__cxa_*`, RTTI typeinfo) appear in multiple DSOs — maintain a small audited ABI-runtime allowlist (`<= 15` patterns) and report allowlist size. | `g++` + `readelf`/`nm` on `spark`; `clang++` + `nm` on `macbook-pro`/`machub`; 0 installs. | ~25 LOC TS (`closure-hash.ts`) + ~80 LOC shell/C++ harness; 0 services. | Drops silent discarding of `-Wl,*` and `-O*` flags in `closure-hash.ts:173-219`. | Yes: replaces single-TU `-fsyntax-only` ABI assumptions (`scip-clang-adapter.ts:652`). | **NEXT** (pull `-Wl,*`/`-O*` fix in `closure-hash.ts` into NOW; full DSO matrix when multi-DSO C++ targets land) |
| **W3E-03** | **Fixed-Slot Allocator-Recycling ABA / SMR Torture & Inner-vs-Outer-Shareable DMA/MMIO Barrier Audit.** Wire a deterministic 2-slot freelist allocator into lock-free harnesses to force pointer-reuse ABA; audit disassembly of `dma_mmio_seam`-tagged targets asserting `dsb osh`/`dsb sy` (not bare `dmb ish`) around MMIO/DMA/non-temporal (`STNP`) descriptors. | Lock-free MPSC/MPMC pointer-reuse ABA and hazard-pointer/epoch UAF that never trigger when allocators return fresh addresses; C++ `memory_order_seq_cst` emits `dmb ish` (Inner Shareable CPU-only), silently failing to order against Outer-Shareable DMA, PCIe, GB10 GPU unified memory, or `STNP` non-temporal stores. | ARM Architecture Reference Manual (AArch64 `DMB ISH` vs `DSB OSH/SY`, `STNP`); Hazard Pointers (Michael 2004); `objdump -d` (`spark`) / `otool -tV` (`macbook-pro`); `genmc` (`NEEDS_INSTALL`). | (1) Link lock-free MPSC/MPMC fixtures against a 2-slot recycling slab (`tests/native/aba_slab.hpp`) under TSan (`spark`) and GenMC; (2) `scripts/dma-barrier-audit.py`: parse `objdump -d` on objects carrying `bp_dma_seam` annotation and fail if a `volatile`/MMIO/`stnp` store is fenced only by `dmb ish` with no `dsb osh`/`dsb sy` or kernel DMA-sync call. | 100% detection of seeded 2-slot ABA and `dmb ish`-only DMA mutants; 0 false passes on non-coherent descriptor publishes. | Disassembly heuristics can miss inlined wrapper fences or false-positive on normal RAM stores — require explicit `BP_DMA_SEAM` marker macro so audit scopes strictly to device-facing functions. | `objdump` (`spark`), `otool` (`macbook-pro`); `genmc` `NEEDS_INSTALL`; no MPSC/DMA/GPU code exists in `blueprint-forge` today (`W1-A`). | ~90 LOC (C++ slab + Python disasm checker); 0 services. | Nothing today; prevents false certainty from SPSC-only `S14-12`/`S25-09` proofs. | Yes: replaces assumption that RC11/CPU-memory proofs cover DMA/ABA. | **DEFER_WITH_REASON:** Zero MPSC/MPMC or DMA/MMIO/GPU code exists in `blueprint-forge` today (`W1-A`); promote to `NOW` the moment the first multi-producer lock-free or GB10/CUDA/DMA seam enters scope. |
| **W3E-04** | **Multi-Statement `READ COMMITTED` Torn-Read / Uninvalidated-Pause Fix & Cross-Database (`bp_overlay` ↔ `bp_fact_index`) Epoch-Watermark Fence + Zero-Blackout Shadow Rebuild.** Upgrade multi-statement overlay reads to single-CTE `REPEATABLE READ`; invalidate `approval_pauses` inside `ingestNodeTx` on `contentChanged`; add `fact_sync_watermark(overlay_epoch_uuid, synced_logical_seq)` + shadow-table atomic swap in `bp_fact_index` + per-hit `dep_closure_sha` cross-plane verification. | **LIVE BUGS:** (1) `pg-store.ts:154-185` runs 3–4 `SELECT`s in `READ COMMITTED`, returning torn `OverlayNode` (`canonical_sha256` from seq $N$ + `state` from seq $N+1$); (2) `pg-store.ts:352-377` taints dependents on `contentChanged` without invalidating `PENDING` `approval_pauses`; (3) `bp_overlay` and `bp_fact_index` are separate DBs (`0001_init.sql:2`), so `S02-08` `REPEATABLE READ` cannot span them, `TRUNCATE CASCADE` (`pg-fact-index.ts:52`) blackouts readers, and stale `fact_edges` get stamped `FRESH` by new overlay cursors. | PostgreSQL 16 MVCC (`REPEATABLE READ`), `ALTER TABLE ... RENAME` atomic catalog swap inside one txn; `packages/overlay/src/pg-store.ts:154-185,352-377`; `packages/fact-index/src/pg-fact-index.ts:46-91`. | See **Executable Design 1** (§3A): (1) rewrite `getEffectiveStateTx`/`getNode` as one SQL CTE in `REPEATABLE READ READ ONLY`; (2) add `approval_pauses` invalidation SQL in `ingestNodeTx` `if (contentChanged)`; (3) add `migrations/fact-index/0002_watermark.sql` storing `(overlay_epoch_uuid, synced_logical_seq)` and replace `TRUNCATE` in `rebuildFromSnapshots` with build-into-shadow + transactional swap; (4) cross-DB query plane checks `fact.overlay_epoch_uuid == overlay.overlay_epoch_uuid` and `fact.dep_closure_sha == overlay.dep_closure_sha`, failing closed with `FACT_INDEX_SKEW` otherwise. | 0 torn `OverlayNode` reads across 500 concurrent `getNode` + `ingestNode`/`attachLease` races; 0 `PENDING` `approval_pauses` surviving ancestor `contentChanged`; 0 reader lock waits (`pg_locks` `ACCESS EXCLUSIVE` > 50 ms) during `rebuildFromSnapshots`; 100% `FACT_INDEX_SKEW` rejection when `bp_fact_index` lags `bp_overlay` epoch or `dep_closure_sha`. | Shadow-table swap temporarily doubles `bp_fact_index` disk footprint during rebuild and requires unique constraint/index names per swap; verify disk headroom (`S23-13`) and reject swap if watermark regresses. | Ephemeral PG16 (already running in `tests/pg-overlay.test.ts`); 0 installs. | ~110 LOC TS + ~35 LOC SQL migration + ~70 LOC race test; 0 new services. | Replaces 3-query `getEffectiveStateTx` (`pg-store.ts:154-175`) and `TRUNCATE ... CASCADE` (`pg-fact-index.ts:52`). | Yes: replaces prose claim that two separate DBs stay linearizable and zero-downtime rebuildable. | **NOW** |
| **W3E-05** | **Intra-Tenant Connection-Pool Contamination, Re-Entrant Advisory-Lock Defeat & Transaction-Pooler (`Bun.SQL`/PgBouncer) `0A000` Prepared-Statement Crash Harness.** Static SQL rule banning session-level `pg_advisory_lock*` / bare `SET` / non-`ON COMMIT DROP` temp tables + live `Bun.SQL` pool-reuse torture harness across online DDL (`ALTER TABLE ADD COLUMN`) and cancelled transactions. | Session-scoped `pg_advisory_lock()` leaked after timeout/error stays held by idle pooled connection and **silently allows re-entrant acquisition by an unrelated request** (defeating mutual exclusion!); `Bun.SQL` default `prepare: true` (`pg-store.ts:95`, `pg-fact-index.ts:44`, `db-intake.ts:44`) throws `0A000: cached plan must not change result type` or `42P05` across expand-contract DDL (`S19-14`) or PgBouncer/Neon transaction pooling; sticky `SET` GUCs or aborted `25P02` connections poison pool reuse. | PostgreSQL `pg_locks` (`locktype='advisory'`), `pg_prepared_statements`, `SQLSTATE 0A000`/`42P05`/`25P02`; PgBouncer transaction-pooling protocol constraints; `Bun.SQL` (`prepare: false` option, exact option name `unverified` on Bun 1.5 — verify before wiring). | See **Executable Design 3** (§3C): (1) ast/regex gate banning `pg_advisory_(try_)?lock\(` (allowing only `pg_advisory_xact_*`), session `SET ` (allowing only `SET LOCAL`), and `CREATE TEMP TABLE` without `ON COMMIT DROP`; (2) live test with pool `max: 2`: run queries, apply additive `ALTER TABLE ... ADD COLUMN` mid-flight, force client abort mid-tx, then assert `SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND pid <> pg_backend_pid()` == 0, `0` `0A000`/`25P02` errors on next 100 pooled queries, and both `prepare: true` and transaction-pooler (`prepare: false`) modes pass. | 0 banned session-state SQL calls in repo; 0 leaked advisory locks, temp tables, or non-default GUCs after 200 faulted pooled requests; 0 `0A000`/`42P05` crashes during live additive DDL. | Disabling prepared statements globally (`prepare: false`) adds parse overhead on hot paths — benchmark via `S11-01` and require explicit opt-in `poolMode: "transaction_pooler" | "direct"` rather than blind degradation; allow explicit `DISCARD ALL` only where direct connections are guaranteed. | Ephemeral PG16 + Bun 1.5; 0 installs (optional PgBouncer container for `NEXT`). | ~80 LOC TS test + ~15 LOC static lint; 0 new services. | Replaces implicit assumption that `new SQL(url)` is safe under pool reuse and online DDL. | Yes: closes gap left by `S24-06` (cross-tenant only) and `S11-06` (plan cache perf only). | **NOW** |
| **W3E-06** | **SQLite Runtime FK-Enforcement & Orphan Audit (`foreign_key_check`), WAL Checkpoint-Starvation DoS Guard & Cross-Mount/VirtioFS Lock Boundary Preflight.** Switch `db-intake.ts:143` to `pragma_table_xinfo`; run bounded `PRAGMA foreign_key_check` & `PRAGMA quick_check` + static check for app `PRAGMA foreign_keys=ON` / `busy_timeout`; enforce reader-lease timeout + `-wal` frame ratio alarm; reject shared WAL access over Docker VirtioFS/NFS/SMB mounts. | **LIVE BUG:** `db-intake.ts:143` uses `pragma_table_info`, silently hiding `GENERATED ALWAYS AS` columns; `db-intake.ts:144` certifies FKs that SQLite disables by default per connection (orphan rows already in DB go undetected!); long-lived `mode=ro` reader pins `-shm` read mark → unbounded `-wal` growth → `ENOSPC` outage; containerized `bp-ingest` on macOS Docker VirtioFS (`W1-B`) corrupts host-open SQLite WAL files via broken cross-kernel `-shm`/POSIX locks. | SQLite `pragma_table_xinfo`, `PRAGMA foreign_key_check`, `PRAGMA quick_check`, `PRAGMA wal_checkpoint(PASSIVE)`, SQLite "How To Corrupt An SQLite Database File" §2.1 (network/cross-VM FS); POSIX `statfs`/`df -T`. | See **Executable Design 3** (§3C): (1) replace `pragma_table_info` with `pragma_table_xinfo` in `db-intake.ts:143`; (2) inside `ingestSqliteSchema` (under `BEGIN DEFERRED` + `busy_timeout=2000` + wall-time cap), run `PRAGMA foreign_key_check` (row count only, zero row values!) and emit `SQLITE_FK_ORPHANS_PRESENT` block if `> 0`; (3) add a WAL-starvation test holding a `mode=ro` txn while writer commits 2,000 frames asserting `-wal` size breach triggers reader-timeout abort and checkpoint recovery; (4) preflight `statfs`/mount type refusing direct WAL open on `virtiofs`/`nfs`/`cifs`/`9p`/`fuse.*` unless snapshotted via `VACUUM INTO` / `sqlite3_backup` on the owning host first. | 100% of generated/virtual SQLite columns captured in `schema_sha256`; 100% detection of seeded FK-orphan SQLite fixtures (0 row contents leaked); `-wal` checkpoint recovers within 1 reader lease under starvation test; 100% fail-closed block on cross-VM VirtioFS/NFS live WAL fixture. | `PRAGMA foreign_key_check` scans entire tables — on multi-GB SQLite DBs it can block or stall writers; enforce `timeout_ms` budget (e.g. 2 s) and degrade to `SQLITE_FK_CHECK_TIMED_OUT` (`UNOBSERVED`, never `PASS`), and cap `ingestSqliteSchema` read-txn duration to `< 5 s` so `bp-ingest` itself never starves checkpoints. | `bun:sqlite` + `sqlite3` (verified on all 3 hosts per `W1-B`, note floor `>= 3.51.3` still fails on current fleet `3.43`–`3.51.0`!). | ~75 LOC TS (`db-intake.ts` + tests); 0 new services. | Replaces `pragma_table_info` at `packages/ingest/src/db-intake.ts:143` and untested FK presence certification. | Yes: replaces "FK exists in DDL ⇒ referential integrity holds" false assumption. | **NOW** |
| **W3E-07** | **Postgres 16 Silent Heap/TOAST Bitrot (`data_checksums=off`), TS `canonicalJson` ↔ PG `jsonb` Hash-Drift Guard & Clean-Room `age` Escrow Decryption Canary.** Assert `SHOW data_checksums = 'on'` + periodic `pg_amcheck --heapallindexed`; enforce raw-JCS canonical hash invariance across Postgres `jsonb` round-trips; verify clean-room backup decryption using an independent off-host escrow key. | PG 16 defaults to `data_checksums = off`, letting silent disk/heap/TOAST bitrot corrupt `payload_json`/`typed_payload_json` undetected; TS `canonicalJson` (`closure-hash.ts:75`) and PG `jsonb` (`0001_init.sql:50,111`) disagree on numeric formatting (`1.00`, `1e2`, `>2^53`), duplicate keys, and key ordering (`(len, codepoint)` vs UTF-16), breaking `canonical_sha256` verification after DB round-trip; `S23-04` backups encrypted with `age` become permanently unreadable if the primary host's key is lost. | PostgreSQL 16 `initdb --data-checksums`, `pg_amcheck` (`amcheck` contrib, `verify_heapam`), `jsonb` type semantics (PG docs §8.14); RFC 8785 JCS; `age` encryption (`spark`). | (1) Startup/CI preflight: `SELECT current_setting('data_checksums')` must be `'on'` on durable overlay clusters (`initdb --data-checksums` in ephemeral test bootstrap) + weekly `pg_amcheck --heapallindexed`; (2) Property test round-tripping edge JSON payloads (`1.0`, `-0`, `1e20`, `9007199254740993`, `{"a":1,"a":2}`, surrogate/non-BMP keys) through TS `canonicalJson` → PG `jsonb` → TS `canonicalJson` asserting either byte-identical SHA-256 or explicit ingress rejection (hash raw canonical `text`/`bytea` before `jsonb` cast); (3) Clean-room container decrypting latest `age` dump using escrow key with zero primary-host mounts. | 100% of durable overlay DBs report `data_checksums = on`; 0 `canonical_sha256` round-trip mismatches across 1,000 edge JSON payloads (duplicate keys / non-finite / precision-loss numbers rejected at ingress); 100% clean-room escrow decrypt pass on backup drills. | Enabling `data_checksums` adds ~1–2% CPU overhead (negligible vs corruption) and requires `pg_checksums --enable` offline on existing clusters; banning duplicate/precision-loss JSON numbers at ingress can reject sloppy third-party S1 feeds unless normalized before hashing — keep raw bytes in `untrusted_quote_env` and hash canonicalized `typed_payload_json`. | PG16 (`spark`/`machub`), `age` (`spark`); `amcheck` availability `unverified` per `S04-09`. | ~65 LOC TS/SQL + ~25 LOC shell escrow check; 0 new services. | Replaces silent assumption that PG `jsonb` round-trips preserve TS `canonicalJson` hashes and that PG16 detects storage bitrot by default. | Yes | **NOW** (`data_checksums` + `jsonb` hash guard NOW; escrow canary paired with `S23-04` in NEXT) |
| **W3E-08** | **Verification-to-Execution TOCTOU Receipt Gate (`bp-gate verify-receipt`) & Eradicating Dummy Overlay Cursors.** Replace hardcoded dummy cursors (`cli.ts:132`, `run_phase0_spike.py:130`) with real bound `overlay_epoch` cursors (or explicit `UNBOUND_LOCAL_SNAPSHOT`); add an atomic pre-actuation gate for `git commit`/`git push`/migration/deploy hooks verifying receipt freshness, `base_tree_sha`, zero read-set taints/expiries, and zero active `PAUSE_CONSUMERS` holds at execution time $t_1$. | Agent verifies contract `FRESH` at $t_0$; between $t_0$ and $t_1$ (`git push` / `psql -f` / deploy), a retraction, `PROVISIONAL_HOLD`, lease expiry, or concurrent commit invalidates the blueprint — yet the agent executes the mutation unblocked because receipts are never re-checked at the actuator sink. Live `cli.ts:132` emits `overlay_epoch_uuid: "bp-ingest", logical_seq: 0`, defeating epoch checks completely. | Git `pre-commit` / `pre-receive` hooks; `git push --force-with-lease`; `bp_overlay` `overlay_epoch`, `bp_overlay_nodes`, `provisional_holds` (`migrations/overlay/0001_init.sql`, `0002_operational_tables.sql`). | See **Executable Design 2** (§3B): (1) reject `"bp-ingest"` and all-zero UUID cursors in `verifyActuationReceipt()`; (2) `bp-gate verify-receipt --receipt receipt.json --repo . --overlay-url $URL` runs ONE `REPEATABLE READ READ ONLY` transaction checking: `git rev-parse HEAD^{tree} == receipt.base_tree_sha`, `overlay_epoch.overlay_epoch_uuid == receipt.epoch`, every `(node_id, canonical_sha256, dep_closure_sha)` in `receipt.read_set` still has `effective_state IN ('FRESH','SUSPECTED')` and matching SHAs, and `provisional_holds` has 0 `ACTIVE`/`ESCALATED_EXPIRED` `PAUSE_CONSUMERS` rows covering any read-set claim. | 100% rejection of commits/applies when any read-set node is retracted, modified, lease-expired, epoch-rotated, or provisionally held between $t_0$ and $t_1$; 0 dummy cursors accepted by any gate; gate p95 latency `< 50 ms`. | High commit velocity on unrelated files can trip `base_tree_sha` checks and cause false-positive retry churn — allow scoping tree check to `receipt.read_set` file paths + negative-dep probe paths (`S01-11`/`S25-02`) while still requiring exact `overlay_epoch_uuid` and read-set SHA equality. | Ephemeral/live PG16 + Git + Bun; 0 installs. | ~130 LOC TS (`bp-gate` + `cli.ts` fix); 0 new services. | Deletes dummy static cursors in `packages/ingest/src/cli.ts:132` and `scripts/run_phase0_spike.py:130`. | Yes: replaces "agent checked the blueprint earlier" prose with an atomic sink gate. | **NOW** |
| **W3E-09** | **POSIX Process-Group (`setsid`/`kill(-pgid)`) Orphan & Inherited-FD Leak Quarantine on Subprocess Timeout.** Replace bare `spawnSync`/`subprocess.run` across all 5 live spawn sites with `spawnIsolatedGroup()` (`detached: true` / `start_new_session=True`, explicit `kill(-pgid, SIGKILL)` on timeout/signal, `O_CLOEXEC` FD hygiene) plus a live grandchild-orphan regression test. | **LIVE BUG IN 5 SITES** (`scip-clang-adapter.ts:328,642`, `codebase-intake.ts:57,62`, `repo-intake.ts:57`, `run_phase0_spike.py:100`): timeout kills only the direct child PID; grandchildren (`cc1plus`, `ld`, `go`, `sh -c` children, test runners) survive reparented to PID 1, burning RAM/CPU, holding open pipes/ports/SQLite WAL locks/Postgres backends, and pinning deleted temp dirs. | POSIX `setsid(2)` / `setpgid(2)` / `kill(-pgid, SIGKILL)`; Linux `PR_SET_PDEATHSIG` / cgroup v2 `cgroup.kill` (optional); Python `subprocess.Popen(start_new_session=True, close_fds=True)` + `os.killpg`. | See **Executable Design 3** (§3C): centralize all subprocess execution in `packages/shared/src/spawn-isolated.ts` using `Bun.spawn` / `node:child_process` `spawn(..., { detached: true })` + deadline timer executing `process.kill(-child.pid, "SIGKILL")` (falling back to `child.kill("SIGKILL")` if EPERM) + `rmSync` only AFTER group exit; add regression test spawning a script that forks a `sleep 60` grandchild holding a temp lockfile, timing out at 200 ms, and asserting `kill(grandchildPid, 0)` throws `ESRCH` and `/dev/fd` count delta == 0. | 0 surviving grandchild PIDs across 100 forced timeout kills on both macOS (`macbook-pro`) and Linux (`spark`); 0 leaked open file descriptors; 0 bare `spawnSync`/`subprocess.run` calls outside the isolated helper (enforced by ast-grep / lint). | A grandchild that explicitly calls `setsid()` escapes process-group `kill(-pgid)` — on Linux (`spark`) wrap untrusted targets in `systemd-run --user --scope` / Docker `--init` (`S23-08`) so `cgroup.kill` reaps session-escaping descendants too; note this limitation in the helper docstring. | Bun/Node + Python 3 on `macbook-pro`, `spark`, `machub`; 0 installs. | ~85 LOC TS + ~20 LOC Python (`run_phase0_spike.py`) + ~45 LOC test; 0 new services. | Replaces 5 bare `spawnSync`/`subprocess.run` call sites (`scip-clang-adapter.ts:328,642`, `codebase-intake.ts:57,62`, `repo-intake.ts:57`, `run_phase0_spike.py:100`). | Yes: replaces illusion that `spawnSync({ timeout })` terminates spawned toolchains cleanly. | **NOW** |
| **W3E-10** | **Synchronized Lease-Expiry Cliff Stampede Defense (Deterministic TTL Jitter + Proactive Early Renewal) & Multi-Host Partition-Heal Reconciliation.** Jitter `verification_leases.expires_at` deterministically by node ID (`0.85..1.00 × TTL`), add a 75%-TTL background renewal queue, and add `bp-ingest reconcile` for reconciling offline local bundles after a tailnet/host partition heals. | Batch ingest of $N$ nodes at $T_0$ sets identical `expires_at = T_0 + TTL` (`0001_init.sql:92-101`), causing 100% simultaneous `409 LEASE_EXPIRED_UNVERIFIED` blackout and an $N$-way re-verification stampede exhausting Forge slots (`S23-10`); offline local ingest/verification on `macbook-pro`/`machub` during partition has no deterministic merge/invalidation path when reconnecting to `spark` PG primary. | AWS Architecture Blog "Timeouts, retries, and backoff with jitter" (applied to *lease expiry*, not just error retry); RFC 5861 stale-while-revalidate concept (adapted fail-closed: renew *before* expiry, never serve *after*); `bp_overlay` `verification_leases`. | (1) In `attachLease` (`pg-store.ts:187`), compute `effective_ttl = ttl * (0.85 + 0.15 * uint32(sha256(node_id)[0..4])/2^32)` (capped at `<= requested_ttl`, never extending past policy max!) + renewal sweeper enqueueing leases at `remaining < 0.25 * ttl`; (2) Virtual-clock test seeding 1,000 nodes at $T_0$ and stepping across $[T_0, T_0 + 2\cdot\text{TTL}]$ verifying peak concurrent expired fraction `< 10%` and 0 blackout intervals; (3) `bp-ingest reconcile --bundle local.json --overlay-url $PRIMARY` diffs `(tree_sha, dep_closure_sha)` against primary without mutating `overlay_epoch_uuid` and re-queues only diverged nodes. | Peak concurrent expired-lease spike `< 10%` of corpus (vs 100% cliff without jitter); 0 unscheduled blackout seconds under normal Forge capacity; 100% of partitioned offline bundles reconcile with 0 silent overwrites or lost retractions. | Shortening TTL by up to 15% increases baseline re-verification compute by ~8% — track `reverify_compute_ratio` counter-metric; never let jitter *extend* a lease beyond its security TTL cap. | PG16 + Bun; relies on `S07-01` job ledger for proactive renewal lane. | ~65 LOC TS (`pg-store.ts` + renewal query + reconcile CLI) + ~50 LOC test; 0 new services. | Replaces unjittered bulk `expires_at` assignment and manual post-outage re-ingest notes. | Yes: closes thundering-herd expiry gap left by error-only jitter (`S07-04`). | **NEXT** |
| **W3E-11** | **Post-MCP Context-Compaction Risk-Amnesia Gate (Server-Side Monotone Session-Taint Accumulator, Sticky Ack Token & Intra-Turn `X-Blueprint-Session-Drift`).** Persist per-`session_id` monotone `(accumulated_risks, blocked_nodes, pinned_cursor, read_set)` in `bp_overlay` (outside the LLM context window), return an HMAC-signed `ack_token` on every `bp_*` response, emit `X-Blueprint-Session-Drift` if the session's earlier reads went stale mid-turn, and require echoing the current `ack_token` + risk set at actuation hooks. | Even when `_prefix` survives MCP tail truncation (`envelope.ts:62`) and agents pass `S10-10` recall evals, live harness context compaction 15 turns later silently strips `non_omittable_risks` (`schema_drop`, `abi_break`, `money`) or `409 BLOCKED` warnings — letting the agent proceed blindly with destructive edits. Also closes **intra-turn multi-call snapshot skew** when sequential MCP calls omit `snapshot` (`mcp.ts:442-488`) and read incompatible `logical_seq` states. | HMAC-SHA256 (`node:crypto`); MCP session `_meta` extension (`mcp.ts:505`); `bp_overlay` `session_taint_ledger` table; Claude Code / Antigravity `PreToolUse` hook architecture. | See **Executable Design 2** (§3B): (1) add `session_taint_ledger` + `session_read_set` tables (`migrations/overlay/0003_session_taint.sql`); (2) on every `bp_*` call with `session_id`, auto-pin first call's `overlay_cursor` if caller omitted `snapshot`, union any returned `non_omittable_risks` / `FAIL_CLOSED` blocks monotonically into the ledger, check if any prior read-set node mutated (emitting `X-Blueprint-Session-Drift` + forcing re-read), and return `ack_token = HMAC(secret, session_id \|\| epoch \|\| sorted_risks \|\| blocked_count)`; (3) actuating hook rejects any mutation unless `ack_token` verifies against current DB ledger AND `blocked_count == 0` (or explicit human override). | 0% risk-amnesia bypass across 100 simulated post-compaction tool calls (compacted prompt omits all risks; actuator still blocks 100% until risks re-acknowledged or human pause resolved); 100% detection of intra-turn mid-session node retraction/modification. | Agents in long multi-task sessions can accumulate unrelated risks from an earlier sub-task ("sticky taint bloat") — support explicit `bp_session_reset` gated on clean `git status` and zero pending holds, and track false-block rate per session. | PG16 + `packages/query-plane/src/mcp.ts` (also requires wiring async `PgOverlayStore` into `QueryPlaneDeps`); 0 installs. | ~140 LOC TS + ~30 LOC SQL + ~60 LOC test; 0 new services. | Replaces reliance on LLM memory surviving context compaction and optional per-call `snapshot` discipline. | Yes: converts `S10-10` offline recall metric into a mechanical fail-closed runtime brake. | **NOW** |
| **W3E-12** | **Multi-Agent Concurrent Semantic Merge Conflict Detector (Cross-Branch Blueprint Read-Set / Blast-Radius Write-Set OCC).** Record each agent worktree/branch's Blueprint Read-Set (`{(logical_node_id, dep_closure_sha, contract_sha256)}`) during its session; at merge/integration time, intersect Branch A's Read-Set against the transitive `bp_overlay_edges` blast radius of Branch B's Write-Set (and vice versa), failing closed with `SEMANTIC_READ_WRITE_CONFLICT` even when `git merge` has zero textual conflicts. | Two parallel agents (swarm / pool) read the same `FRESH` base commit, edit **disjoint files** (Agent A modifies a contract/lock-order/alignment/postcondition in File X; Agent B relies on the old contract in File Y), both pass 100% of their isolated tests, `git merge` succeeds cleanly, and `S20-11` unit tests miss the emergent cross-module defect (ABBA deadlock, stack budget overflow, violated postcondition). | Software Transactional Memory / Optimistic Concurrency Control (Kung & Robinson 1981); `bp_overlay_edges` reverse-transitive CTE (`pg-store.ts:515-535`); `git diff --name-only <merge-base>..<head>`. | See **Executable Design 2** (§3B): (1) persist `(branch_id, logical_node_id, contract_sha256, dep_closure_sha)` from `bp_get_contract`/`bp_blast_radius`/`bp_search_contracts` into `session_read_set`; (2) `bp-gate check-merge --branch-a A --branch-b B --base $MB` maps each branch's modified files/symbols to `WriteSet` node IDs, expands via `bp_overlay_edges` (`DEPENDS_ON`/`IMPLEMENTS_SEAM`), and computes `(ReadSet(A) ∩ BlastRadius(WriteSet(B))) ∪ (ReadSet(B) ∩ BlastRadius(WriteSet(A)))`; non-empty intersection exits `1` listing exact conflicting node IDs and requiring re-verification on the merged tree. | 100% detection of seeded disjoint-file semantic conflicts (lock-order inversion, struct-alignment assumption break, API postcondition change) that produce 0 git merge conflicts; `< 5%` false-conflict rate on truly orthogonal branches (verified against semantic-only edges, never `LEXICAL_CANDIDATE`). | Over-broad `bp_search_contracts` top-10 results can bloat `ReadSet` with irrelevant hits and cause false merge blocks — include only contracts actually opened (`bp_get_contract`/`bp_get_handle`) or explicitly cited in the branch's receipt, NOT raw search snippets, and exclude `LEXICAL_CANDIDATE` edges. | PG16 + Git + Bun; 0 installs. | ~100 LOC TS + ~25 LOC SQL (shared with `W3E-11`) + ~55 LOC test; 0 new services. | Nothing deleted; closes the multi-agent parallel-edit blind spot left open by `git merge` and `S20-11`. | Yes: replaces assumption that clean `git merge` + per-branch green tests imply semantic compatibility. | **NOW** |
| **W3E-13** | **Empirical Cross-Family Critic Error-Correlation Audit (Yule's $Q$ / Conditional Miss), Rationale-Stripped Blind-Diff Protocol & `decision_receipts` Self-Family `CHECK`.** Add `author_model_family` + DB `CHECK` preventing self-family `independent_family=true`; mechanically strip author prose/PR rationale before critic review; measure pairwise conditional miss rate $P(\text{B misses} \mid \text{A misses})$ on subtle seeded bugs and bar correlated classes from "dual-LLM sign-off" (forcing a non-LLM mechanical oracle). | **LIVE BUG:** `decision_receipts` (`0001_init.sql:147-148`, `card.ts:104-105`, `pg-store.ts:624`) accepts caller-asserted `independent_family: true` with zero check against the author's model family. Deeper failure: distinct vendor models (Claude/Gemini/GPT) share training priors and sycophancy bias — silently missing the exact same subtle bugs (e.g., PG `READ COMMITTED` multi-query reads, SQLite `pragma_table_info`), especially when anchored by the author's persuasive rationale. | Knight & Leveson (1986) correlated-failure analysis; Yule's $Q$ / conditional false-negative rate; PostgreSQL `CHECK` constraints (`migrations/overlay/0001_init.sql:136-151`); existing mutant zoo (`verification-harness.ts:171-225`). | (1) `migrations/overlay/0004_critic_independence.sql`: add `author_model_family text NOT NULL` + `CONSTRAINT distinct_critic_family CHECK (NOT independent_family OR lower(critic_model_family) <> lower(author_model_family))`; (2) `scripts/strip-rationale.ts`: strip commit bodies, PR descriptions, and `// fixed ...` comments before piping diffs to blind critics; (3) quarterly eval running two distinct model families independently over 30 subtle real-bug fixtures (from mutant zoo + escaped defects), computing pairwise $P(\text{B misses} \mid \text{A misses})$ — any defect class with conditional miss `> 0.50` is tagged `REQUIRES_MECHANICAL_ORACLE` in policy. | 0 self-family `independent_family=true` receipts allowed in DB (constraint-enforced); 100% of blind-critic inputs pass rationale-stripped lint; empirical correlation table published per defect class with Wilson 95% CIs. | Stripping helpful architectural context can increase critic false positives (flagging intentional tradeoffs as bugs) — pass *only* verified contract envelopes (`_prefix` + handles), never author persuasion prose; note paid multi-family API eval runs require Carter's explicit spend approval (Hard Stop) unless run on local models. | PG16 for DB `CHECK` (NOW, 0 cost); multi-family model runs require local models (`spark` `:11439`) or Carter's yes for paid APIs. | ~15 LOC SQL + ~40 LOC rationale stripper + ~60 LOC correlation scorer; 0 new services. | Replaces unverified `independent_family` boolean trust in `card.ts:104-105` and `pg-store.ts:624`. | Yes: replaces "different vendor name ⇒ independent verification" folklore with measured independence. | **NEXT** (pull the 15-line `decision_receipts` `CHECK` constraint into **NOW**; full empirical correlation matrix in NEXT pending subtle-bug corpus & model budget) |
| **W3E-14** | **Shared-Spec Differential Blindness & Proof-Harness Self-Integrity Gate.** Add independent monotonic-trust property invariants (catching shared bugs across `OverlayStore` & `PgOverlayStore`), require sanitizer proof for `ub_dependent` mutant exclusions, remove post-hoc `workdir` byte scrubbing in clean-clone checks, and ban hardcoded static benchmark score tables via an Execution-Witness Rule. | **4 LIVE EPISTEMOLOGICAL BUGS PASSING ALL 375 S-ITEMS:** (1) Both `store.ts:74,151-155` and `pg-store.ts:163-165,339-342` wipe expired leases on re-ingest and promote unverified nodes to `FRESH` — passing `S15-01` differential fuzz 100%; (2) `verification-harness.ts:198-200` drops `ub_dependent: true` mutants with zero UB proof; (3) `verification-harness.ts:309-315` scrubs `workdir` bytes *before* hashing, certifying non-reproducible builds as `REPRODUCIBLE`; (4) `benchmarks/run_quality_benchmark.ts:47-120` averages hardcoded synthetic booleans while `tests/benchmark.test.ts` reports `"measurably beats"`. | Property-based monotonic-trust invariants (independent of implementation); reproducible-builds.org raw-digest verification; `packages/overlay/src/{store,pg-store}.ts`; `forge/truth3-formal/verification-harness.ts`; `benchmarks/run_quality_benchmark.ts`. | See **Executable Design 1** (§3A): (1) fix lease-erasure bug (`ingestNode` changing `dep_closure_sha` on a previously leased node — or any node requiring verification — transitions to `LEASE_EXPIRED_UNVERIFIED`/`RAW`, never `FRESH` with `0` leases) AND add standalone property test asserting monotonic trust independent of `OverlayStore == PgOverlayStore`; (2) require `ub_proof_sha` + non-zero UBSan stderr digest before `runMutantZoo` excludes a mutant, and fail closed when `baseline_bug_candidates.length > 0`; (3) delete `replaceBytesSeq`/`split(workdir).join("/build")` in `verifyCleanCloneReproducibility` (`verification-harness.ts:309-315`) and test with two *different-length* `workdir` prefixes so leaked paths always fail; (4) require `execution_witness: { cmd_exit, artifact_sha256, wall_ms > 0 }` on every benchmark task row (rejecting static tables). | 0 transitions from `LEASE_EXPIRED_UNVERIFIED` or changed `dep_closure_sha` to `FRESH` without a matching valid lease; 100% catch of seeded non-reproducible embedded-path artifact in `verifyCleanCloneReproducibility`; 0 unproved `ub_dependent` exclusions; 0 synthetic-table benchmarks passing `tests/benchmark.test.ts`. | Tightening `0 leases => not FRESH` breaks existing fixtures that call `ingestNode()` and expect immediate `FRESH` (`tests/pg-overlay.test.ts:40`) — distinguish `RAW_INGESTED` vs `LEASED_FRESH` or track `had_prior_lease` / `requires_lease` explicitly so migration is clean and non-gaming; removing `workdir` scrubbing breaks any caller that failed to pass `-ffile-prefix-map` (intended!). | Bun + PG16; 0 installs. | ~95 LOC TS fixes + ~80 LOC self-integrity tests; 0 new services. | **Deletes** `replaceBytesSeq` masking (`verification-harness.ts:258-278,309-315`) and hardcoded synthetic scores (`benchmarks/run_quality_benchmark.ts:47-120` once real runner `S10-01` lands; immediately marks them `SYNTHETIC_NOT_MEASURED`). | Yes: replaces circular "A == B" and "harness scrubbed the diff" false proofs. | **NOW** |
| **W3E-15** | **Zero-Free-Axiom Formal-Spec Grounding Ledger & Small-Scope Boundary Extrapolation Stress Matrix.** Require every environmental `AXIOM`/`ASSUME` in TLA+/Z3/formal specs (`S14`) and `SPEC_DERIVED` contracts (`tri-agent.ts`) to carry a foreign key to a live `VERIFIED_ON_TARGET` assumption probe (`S04-01`), AND auto-pair every bounded model check (`N_verified`) with a threshold-crossing scale/boundary stress test ($N_{\text{crit}}$). | Formal proof + code match 100% while the real world violates an implicit spec axiom ("free axiom" chasm); bounded model checking (`S14-01` `Facts=3`, `S14-15` `--unwind 4`) misses **small-scope hypothesis failures** at scale thresholds — proven LIVE in `pg-store.ts:241-277` (`hasIneligibleAncestorTx` running $2\|Ancestors\|$ sequential queries under global `overlay_epoch FOR UPDATE` lock!) and `mcp.ts:69` (`MAX_BLAST_LISTED = 100` truncating blast-radius handles). | Small-Scope Hypothesis critiques (Jackson, *Software Abstractions*); Assurance Cases ISO/IEC 15026-2 (explicit claim-evidence-context links); PostgreSQL `max_locks_per_transaction` (default 64); `packages/overlay/src/pg-store.ts:241-277`; `packages/query-plane/src/mcp.ts:69`. | (1) Add `spec_axioms` manifest schema + lint: every `*.tla` / `*.smt2` / `SPEC_DERIVED` contract must list `axioms: [{ id, assumption_id }]` validated against `bp_overlay.assumption` (`S04-01`); any unmapped or non-`VERIFIED_ON_TARGET` axiom downgrades the receipt from `ORACLE_VERIFIED` to `CONDITIONAL_ON_UNPROVEN_AXIOM`; (2) Refactor `hasIneligibleAncestorTx` (`pg-store.ts:241-277`) from N+1 BFS loop into a single recursive CTE `FOR SHARE` query; (3) Stress test crossing $N_{\text{crit}}$: 1,000-node ancestor DAG ingest under concurrent reader/writer, `>100` blast-radius dependents (`MAX_BLAST_LISTED`), and `logical_seq` boundary `2^53 - 2` → `2^53 + 2`. | 0 formal proofs marked `ORACLE_VERIFIED` with unmapped or `UNTESTED_PREMISE` axioms; 1,000-node ancestor ingest executes in $\le 3$ SQL statements (`< 50 ms`, 0 lock-table exhaustion vs 2,000+ sequential queries today); 100% of `>100`-dependent blast-radius truncations surface exact omitted count and never drop a `FAIL_CLOSED` dependent's risk/taint flag. | Over-enumerating trivial axioms (e.g., "integer addition commutes") creates bureaucratic noise — restrict mandatory axiom links to *environmental boundaries* (OS, FS, DBMS isolation/locks, hardware memory model, external HTTP/protocol semantics, scale bounds). | PG16 + Bun; links into `S04-01` and `S14-01` schemas. | ~65 LOC TS/SQL (single-CTE ancestor check + axiom manifest lint) + ~60 LOC $N_{\text{crit}}$ stress test; 0 new services. | Replaces N+1 BFS `hasIneligibleAncestorTx` loop (`packages/overlay/src/pg-store.ts:241-277`) and ungrounded "TLC 0 errors ⇒ safe in prod" claims. | Yes: closes the spec-to-reality and small-scope extrapolation gaps. | **NEXT** (pull the `hasIneligibleAncestorTx` N+1 CTE fix into **NOW**; axiom-FK lint lands alongside `S04-01`/`S14-01`) |

---

## 3. Top 3 Concrete Executable Designs (Runnable TODAY on `blueprint-forge`)

All three designs below target the live `blueprint-forge@45a23d0` repo paths and exports directly, contain zero hardcoded credentials (reading `process.env.BP_TEST_OVERLAY_URL` / `process.env.BP_TEST_FACT_URL`), and use only Bun 1.5 + Postgres 16 + stdlib already verified on the fleet (`W1-B`).

### 3A. Executable Design 1 (`W3E-14` + `W3E-04`): Live Reproducer of the 3 Silent Overlay/Harness Bugs + Single-CTE `REPEATABLE READ` & Cross-DB Watermark Fix

**1) Standalone reproducer test runnable TODAY (`bun test` against `blueprint-forge@45a23d0`)** proving that BOTH `OverlayStore` and `PgOverlayStore` pass differential agreement while silently promoting an expired unverified node to `FRESH`, leaving `approval_pauses` uninvalidated on `contentChanged`, and masking clean-clone path leaks:

```ts
// Proposed file: tests/gauntlet/w3e-epistemology-and-pg-bugs.test.ts
import { describe, expect, test } from "bun:test";
import { SQL } from "bun";
import { OverlayStore } from "../../packages/overlay/src/store.ts";
import { PgOverlayStore } from "../../packages/overlay/src/pg-store.ts";
import { verifyCleanCloneReproducibility } from "../../forge/truth3-formal/verification-harness.ts";

const mkNode = (id: string, sha: string, deps: Array<{ to_node_id: string; precision: "COMPILER_EXACT" }> = []) => ({
  logical_node_id: id,
  repo_id: "w3e-probe",
  git_commit_sha: sha,
  dep_closure_sha: `closure-${sha}`,
  ir_schema_version: "1.0.0",
  canonical_sha256: `sha256:${sha.replace(/[^0-9a-f]/g, "a").padEnd(64, "0").slice(0, 64)}`,
  is_confirmed: true,
  source_time: "2026-12-29T12:00:00Z",
  deps,
  closure_complete: true,
});

describe("W3E-14 & W3E-04: Live Catastrophic-Miss Probes", () => {
  test("W3E-14a: shared-spec bug — re-ingest wipes expired lease and promotes to FRESH in BOTH stores", async () => {
    const now = Date.parse("2026-12-29T12:00:00Z");
    const mem = new OverlayStore(() => now);
    mem.ingestNode(mkNode("n1", "aaaa"), "ingester");
    mem.attachLease("n1", {
      level: "ORACLE_VERIFIED",
      isolation: "MICROVM_ISOLATED",
      toolchain_sha: "tc1",
      env_hw_profile_sha: "hw1",
      dep_closure_sha: "closure-aaaa",
      expires_at_ms: now - 1_000, // already expired!
    });
    expect(mem.getEffectiveState("n1")).toBe("LEASE_EXPIRED_UNVERIFIED");

    // Re-ingest with a brand-new UNVERIFIED closure hash:
    mem.ingestNode(mkNode("n1", "bbbb"), "ingester");
    // TODAY THIS FAILS THE INVARIANT (mem returns "FRESH" with 0 leases — AND pg-store.ts does too!):
    // Monotonic-trust invariant: a modified closure after lease expiry MUST NOT be FRESH without a new lease!
    expect(mem.getEffectiveState("n1")).not.toBe("FRESH");
  });

  test("W3E-14b: clean-clone harness MUST reject a build that leaks ctx.workdir bytes", async () => {
    // A broken compiler ignoring -ffile-prefix-map embeds ctx.workdir verbatim into binary output:
    const receipt = await verifyCleanCloneReproducibility(async (ctx) =>
      Buffer.from(`ELF_MOCK_PATH=${ctx.workdir}/ring.cpp\0`),
    );
    // TODAY THIS RETURNS "REPRODUCIBLE" because verification-harness.ts:313 scrubs ctx.workdir!
    expect(receipt.state).toBe("NON_REPRODUCIBLE");
  });

  test("W3E-04: ancestor contentChanged MUST invalidate pending approval_pauses on dependent", async () => {
    const url = process.env.BP_TEST_OVERLAY_URL;
    if (!url) throw new Error("UNKNOWN: set BP_TEST_OVERLAY_URL to run live PG16 probe");
    const store = new PgOverlayStore({ connectionUrl: url });
    const raw = new SQL(url);
    try {
      await store.ingestNode(mkNode("w3e-parent", "1111"), "ingester");
      const child = await store.ingestNode(
        mkNode("w3e-child", "2222", [{ to_node_id: "w3e-parent", precision: "COMPILER_EXACT" }]),
        "ingester",
      );
      await store.createApprovalPause({
        decision_id: `w3e-dec-${Date.now()}`,
        approved_ir_schema_version: "1.0.0",
        approved_contract_sha256: child.canonical_sha256,
        risk: "R2",
        non_omittable_risks: ["abi_break"],
      });
      // Mutate parent -> taints w3e-child (ANCESTOR_MODIFIED):
      await store.ingestNode(mkNode("w3e-parent", "3333"), "ingester");
      const pending = (await raw`
        SELECT count(*)::int AS cnt FROM approval_pauses
        WHERE approved_contract_sha256 = ${child.canonical_sha256} AND status = 'PENDING'
      `) as Array<{ cnt: number }>;
      // TODAY pending[0].cnt === 1 (BUG in pg-store.ts:352-377)! Must be 0 after fix:
      expect(pending[0]!.cnt).toBe(0);
    } finally {
      await raw.close();
      await store.close();
    }
  });
});
```

**2) Exact SQL fix for `W3E-04` (single-CTE `REPEATABLE READ` read + cross-DB `bp_fact_index` watermark table):**

```sql
-- A) Single-statement atomic effective-state + node read inside BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY
-- Replaces the 4-statement READ COMMITTED torn read in packages/overlay/src/pg-store.ts:154-185:
WITH n AS (
  SELECT * FROM bp_overlay_nodes WHERE logical_node_id = $1
),
l AS (
  SELECT
    count(*) AS total_leases,
    bool_or(dep_closure_sha = n.dep_closure_sha AND clock_timestamp() < expires_at) AS has_live_lease
  FROM verification_leases vl
  JOIN n ON n.logical_node_id = vl.logical_node_id
)
SELECT
  n.*,
  CASE
    WHEN n.state IN ('DISPUTED','PROVISIONAL_HOLD','STALE','TAINTED_PENDING_REVERIFY',
                     'CLOSURE_INCOMPLETE_UNVERIFIED','LEASE_EXPIRED_UNVERIFIED','RETRACTED_NO_REPLACEMENT')
      THEN n.state
    WHEN l.total_leases > 0 AND NOT COALESCE(l.has_live_lease, false)
      THEN 'LEASE_EXPIRED_UNVERIFIED'::trust_state
    ELSE n.state
  END AS effective_state
FROM n CROSS JOIN l;

-- B) Additive migration migrations/fact-index/0002_watermark.sql (cross-DB fence):
CREATE TABLE IF NOT EXISTS fact_sync_watermark (
  id                 smallint PRIMARY KEY CHECK (id = 1),
  overlay_epoch_uuid uuid NOT NULL,
  synced_logical_seq bigint NOT NULL CHECK (synced_logical_seq >= 0),
  rebuilt_at         timestamptz NOT NULL DEFAULT now()
);
-- Shadow rebuild loads into fact_nodes_next / fact_edges_next, updates fact_sync_watermark,
-- and swaps names atomically in one transaction (zero long-held ACCESS EXCLUSIVE TRUNCATE blackout).
```

---

### 3B. Executable Design 2 (`W3E-08` + `W3E-11` + `W3E-12`): Server-Side Sticky-Taint Session Ledger, Pre-Actuation TOCTOU Receipt Gate & Cross-Branch Read-Set/Write-Set OCC

**1) Additive Overlay Migration (`migrations/overlay/0003_session_taint_and_readsets.sql`):**

```sql
-- Server-side monotone session risk accumulator (survives LLM context compaction)
-- and per-session / per-branch Blueprint Read-Set for TOCTOU & multi-agent OCC checks.
CREATE TABLE IF NOT EXISTS session_taint_ledger (
  session_id             text PRIMARY KEY,
  branch_id              text,
  pinned_epoch_uuid      uuid NOT NULL,
  pinned_logical_seq     bigint NOT NULL CHECK (pinned_logical_seq >= 0),
  accumulated_risks      text[] NOT NULL DEFAULT '{}',
  blocked_node_ids       text[] NOT NULL DEFAULT '{}',
  updated_at             timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS session_read_set (
  session_id             text NOT NULL REFERENCES session_taint_ledger(session_id) ON DELETE CASCADE,
  logical_node_id        text NOT NULL,
  seen_canonical_sha256  text NOT NULL,
  seen_dep_closure_sha   text NOT NULL,
  seen_overlay_seq       bigint NOT NULL,
  PRIMARY KEY (session_id, logical_node_id)
);
CREATE INDEX IF NOT EXISTS idx_session_read_set_node ON session_read_set (logical_node_id);
```

**2) Executable TypeScript Receipt Gate + Cross-Branch OCC Checker (runnable TODAY with `bun` against live `bp_overlay`):**

```ts
// Proposed file: packages/overlay/src/actuation-gate.ts
import { createHmac, timingSafeEqual } from "node:crypto";
import { spawnSync } from "node:child_process";
import { SQL } from "bun";
import { FAIL_CLOSED_STATES, type TrustState } from "./types.ts";

export interface ActuationReceipt {
  session_id: string;
  base_tree_sha: string;
  overlay_epoch_uuid: string;
  read_seq: number;
  acknowledged_risks: string[];
  ack_token: string;
}

const ZERO_UUID = "00000000-0000-0000-0000-000000000000";

export function computeAckToken(
  secret: string,
  sessionId: string,
  epochUuid: string,
  risks: readonly string[],
  blockedCount: number,
): string {
  const payload = JSON.stringify([sessionId, epochUuid, [...new Set(risks)].sort(), blockedCount]);
  return createHmac("sha256", secret).update(payload).digest("hex");
}

/**
 * Atomic pre-actuation TOCTOU + post-compaction risk-amnesia gate (W3E-08 + W3E-11).
 * Call from git pre-commit / pre-receive / migration-apply / PreToolUse hooks.
 */
export async function verifyActuationReceipt(params: {
  overlayUrl: string;
  repoRoot: string;
  hmacSecret: string;
  receipt: ActuationReceipt;
}): Promise<{ ok: true } | { ok: false; code: string; detail: string }> {
  const { receipt } = params;
  // Reject dummy / unbound cursors (catches cli.ts:132 and run_phase0_spike.py:130!)
  if (!receipt.overlay_epoch_uuid || receipt.overlay_epoch_uuid === "bp-ingest" || receipt.overlay_epoch_uuid === ZERO_UUID) {
    return { ok: false, code: "UNBOUND_EPOCH_CURSOR", detail: "receipt carries dummy overlay_epoch_uuid" };
  }

  const tree = spawnSync("git", ["rev-parse", "HEAD^{tree}"], { cwd: params.repoRoot, encoding: "utf8", timeout: 5_000 });
  if (tree.status !== 0 || tree.stdout.trim() !== receipt.base_tree_sha) {
    return { ok: false, code: "BASE_TREE_DRIFT", detail: `expected tree ${receipt.base_tree_sha}, got ${tree.stdout.trim()}` };
  }

  const sql = new SQL(params.overlayUrl);
  try {
    return await sql.begin(async (tx) => {
      await tx.unsafe("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY");
      const ep = (await tx`SELECT overlay_epoch_uuid::text AS ep, logical_seq FROM overlay_epoch WHERE id = 1`) as Array<{ ep: string; logical_seq: string | number }>;
      if (ep.length === 0 || ep[0]!.ep !== receipt.overlay_epoch_uuid) {
        return { ok: false as const, code: "EPOCH_ROTATED_TOCTOU", detail: "overlay_epoch_uuid changed since read" };
      }

      const ledger = (await tx`
        SELECT accumulated_risks, blocked_node_ids FROM session_taint_ledger WHERE session_id = ${receipt.session_id}
      `) as Array<{ accumulated_risks: string[]; blocked_node_ids: string[] }>;
      if (ledger.length === 0) {
        return { ok: false as const, code: "SESSION_LEDGER_MISSING", detail: "no server-side session ledger" };
      }
      const { accumulated_risks, blocked_node_ids } = ledger[0]!;
      if (blocked_node_ids.length > 0) {
        return { ok: false as const, code: "UNRESOLVED_BLOCKED_READS", detail: `blocked: ${blocked_node_ids.join(",")}` };
      }

      // Mechanical post-compaction risk-amnesia check: every server-recorded risk must be echoed + signed!
      const expectedTok = computeAckToken(params.hmacSecret, receipt.session_id, receipt.overlay_epoch_uuid, accumulated_risks, 0);
      const gotBuf = Buffer.from(receipt.ack_token, "utf8");
      const expBuf = Buffer.from(expectedTok, "utf8");
      if (gotBuf.length !== expBuf.length || !timingSafeEqual(gotBuf, expBuf)) {
        return { ok: false as const, code: "COMPACTION_RISK_AMNESIA", detail: `ack_token mismatch; required risks=[${accumulated_risks.sort().join(",")}]` };
      }

      // Re-verify EVERY node in session_read_set against live overlay + inline clock_timestamp() leases!
      const drifted = (await tx`
        SELECT r.logical_node_id, n.state, n.canonical_sha256, n.dep_closure_sha,
               EXISTS (
                 SELECT 1 FROM verification_leases l
                 WHERE l.logical_node_id = r.logical_node_id
                   AND l.dep_closure_sha = n.dep_closure_sha
                   AND clock_timestamp() >= l.expires_at
               ) AS lease_expired
        FROM session_read_set r
        LEFT JOIN bp_overlay_nodes n ON n.logical_node_id = r.logical_node_id
        WHERE r.session_id = ${receipt.session_id}
      `) as Array<{ logical_node_id: string; state: TrustState | null; canonical_sha256: string | null; dep_closure_sha: string | null; lease_expired: boolean }>;

      for (const d of drifted) {
        if (!d.state || FAIL_CLOSED_STATES.has(d.state) || d.lease_expired) {
          return { ok: false as const, code: "READ_SET_INVALIDATED_TOCTOU", detail: `${d.logical_node_id} now ${d.lease_expired ? "LEASE_EXPIRED_UNVERIFIED" : (d.state ?? "MISSING")}` };
        }
      }

      // Block if any active PAUSE_CONSUMERS provisional hold exists:
      const holds = (await tx`
        SELECT count(*)::int AS cnt FROM provisional_holds
        WHERE mode = 'PAUSE_CONSUMERS' AND status IN ('ACTIVE', 'ESCALATED_EXPIRED')
      `) as Array<{ cnt: number }>;
      if ((holds[0]?.cnt ?? 0) > 0) {
        return { ok: false as const, code: "ACTIVE_PROVISIONAL_HOLD", detail: `${holds[0]!.cnt} consumer-pausing hold(s) active` };
      }
      return { ok: true as const };
    });
  } finally {
    await sql.close();
  }
}

/**
 * Multi-Agent Cross-Branch Semantic OCC (W3E-12):
 * Fails closed if Branch A's Blueprint Read-Set intersects the semantic blast radius of Branch B's Write-Set!
 */
export async function checkCrossBranchSemanticConflict(
  overlayUrl: string,
  sessionA: string,
  branchBWrittenNodeIds: readonly string[],
): Promise<{ conflict: boolean; overlapping_nodes: string[] }> {
  if (branchBWrittenNodeIds.length === 0) return { conflict: false, overlapping_nodes: [] };
  const sql = new SQL(overlayUrl);
  try {
    const rows = (await sql`
      WITH RECURSIVE blast(node_id) AS (
        SELECT unnest(${[...branchBWrittenNodeIds]}::text[])
        UNION
        SELECT e.from_node_id
        FROM bp_overlay_edges e
        JOIN blast b ON e.to_node_id = b.node_id
        WHERE e.kind IN ('DEPENDS_ON', 'IMPLEMENTS_SEAM')
          AND e.precision_tier <> 'LEXICAL_CANDIDATE'
      )
      SELECT DISTINCT r.logical_node_id
      FROM session_read_set r
      JOIN blast b ON b.node_id = r.logical_node_id
      WHERE r.session_id = ${sessionA}
      ORDER BY r.logical_node_id ASC
    `) as Array<{ logical_node_id: string }>;
    const overlapping = rows.map((r) => r.logical_node_id);
    return { conflict: overlapping.length > 0, overlapping_nodes: overlapping };
  } finally {
    await sql.close();
  }
}
```

---

### 3C. Executable Design 3 (`W3E-09` + `W3E-05` + `W3E-06`): Process-Group Orphan Reaper + Pool-Contamination & SQLite Live-Guard Probes

Runnable TODAY via `bun test` on `macbook-pro` or `spark` with zero installs:

```ts
// Proposed file: packages/shared/src/spawn-isolated.ts + tests/gauntlet/w3e-os-pool-sqlite.test.ts
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Database } from "bun:sqlite";

/**
 * Drop-in process-group-isolated replacement for bare spawnSync in
 * scip-clang-adapter.ts:328,642, codebase-intake.ts:57,62, and repo-intake.ts:57 (W3E-09).
 */
export async function spawnIsolatedGroup(
  cmd: string,
  args: readonly string[],
  opts: { cwd?: string; timeoutMs: number; maxOutputBytes?: number },
): Promise<{ status: number | null; timedOut: boolean; stdout: string; stderr: string }> {
  const maxBytes = opts.maxOutputBytes ?? 16 * 1024 * 1024;
  return await new Promise((resolve) => {
    const child = spawn(cmd, [...args], {
      cwd: opts.cwd,
      detached: true, // creates new PGID == child.pid via setsid()
      stdio: ["ignore", "pipe", "pipe"],
    });
    let out = "";
    let err = "";
    let timedOut = false;
    const append = (cur: string, chunk: Buffer) => (cur.length < maxBytes ? cur + chunk.toString("utf8") : cur);
    child.stdout?.on("data", (d: Buffer) => { out = append(out, d); });
    child.stderr?.on("data", (d: Buffer) => { err = append(err, d); });

    const killGroup = () => {
      if (child.pid !== undefined) {
        try { process.kill(-child.pid, "SIGKILL"); } catch { try { child.kill("SIGKILL"); } catch {} }
      }
    };
    const timer = setTimeout(() => { timedOut = true; killGroup(); }, opts.timeoutMs);
    child.on("close", (code) => {
      clearTimeout(timer);
      if (timedOut) killGroup(); // second sweep in case a grandchild forked just before SIGKILL
      resolve({ status: code, timedOut, stdout: out, stderr: err });
    });
    child.on("error", (e) => {
      clearTimeout(timer);
      killGroup();
      resolve({ status: null, timedOut, stdout: out, stderr: `${err}\n${e.message}` });
    });
  });
}

// --- Live probe 1 (W3E-09): prove grandchild orphan is reaped on timeout ---
export async function probeNoGrandchildOrphan(): Promise<{ grandchildPid: number; aliveAfterTimeout: boolean }> {
  const dir = mkdtempSync(join(tmpdir(), "w3e-pgid-"));
  const pidFile = join(dir, "grandchild.pid");
  try {
    // Parent shell spawns background grandchild (`sleep 30`), records its PID, and waits:
    await spawnIsolatedGroup("sh", ["-c", `sleep 30 & echo $! > "${pidFile}"; wait`], { timeoutMs: 250 });
    const gcPid = Number(readFileSync(pidFile, "utf8").trim());
    let alive = false;
    try { process.kill(gcPid, 0); alive = true; } catch (e) { alive = (e as NodeJS.ErrnoException).code !== "ESRCH"; }
    return { grandchildPid: gcPid, aliveAfterTimeout: alive };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// --- Live probe 2 (W3E-06): prove pragma_table_info drops GENERATED columns & foreign_key_check catches orphans ---
export function probeSqliteHiddenGenAndOrphans(): { tableInfoCols: number; tableXinfoCols: number; orphanFkRows: number } {
  const dir = mkdtempSync(join(tmpdir(), "w3e-sqlite-"));
  const dbPath = join(dir, "probe.db");
  try {
    const w = new Database(dbPath);
    // Default PRAGMA foreign_keys is OFF in SQLite!
    w.run("CREATE TABLE parents(id INTEGER PRIMARY KEY)");
    w.run("CREATE TABLE children(id INTEGER PRIMARY KEY, pid INTEGER REFERENCES parents(id), tag TEXT GENERATED ALWAYS AS ('p-' || pid) VIRTUAL)");
    w.run("INSERT INTO children(id, pid) VALUES (1, 999)"); // orphan inserted silently while FK=OFF!
    w.close();

    const ro = new Database(dbPath, { readonly: true });
    try {
      // db-intake.ts:143 uses pragma_table_info -> returns 2 cols (MISSES `tag`!):
      const info = ro.query("SELECT name FROM pragma_table_info('children')").all();
      const xinfo = ro.query("SELECT name FROM pragma_table_xinfo('children')").all();
      const orphans = ro.query("PRAGMA foreign_key_check").all();
      return { tableInfoCols: info.length, tableXinfoCols: xinfo.length, orphanFkRows: orphans.length };
    } finally {
      ro.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
```

**Live probe 3 (`W3E-05` + `W3E-07`) — shell/SQL check runnable TODAY against live PG16:**

```bash
# 1) Static SQL pool-hazard gate (W3E-05): fail on session advisory locks, bare SET, or sticky temp tables
! grep -rnE 'pg_advisory_(try_)?lock\(|CREATE\s+TEMP(ORARY)?\s+TABLE(?![^;]*ON\s+COMMIT\s+DROP)' migrations/ packages/

# 2) PG16 cluster checksum & leaked advisory-lock check (W3E-07 + W3E-05)
psql "$BP_TEST_OVERLAY_URL" -v ON_ERROR_STOP=1 -Atc "
  SELECT 'data_checksums=' || current_setting('data_checksums');
  SELECT 'leaked_advisory_locks=' || count(*) FROM pg_locks WHERE locktype = 'advisory';
"
```

---

## 4. Adversarial Self-Check & Prioritization Verdict

Every new check can itself become theater, alert fatigue, or bloat. Here is how each `W3E-*` item can fail or be gamed, its anti-gaming guard, and its strict tier justification:

| ID | How This `W3E-*` Item Could Be Gamed / Cause Noise / Add Bloat | Anti-Gaming & Complexity Guard | Final Tier & Justification |
|---|---|---|---|
| **W3E-01** | Developers disable `-Wdangling` via pragmas or skip the forced-suspension allocator because `mprotect` exhausts `vm.max_map_count`. | Count `diagnostic ignored` pragmas in CI; pool guard-paged allocations in coroutine tests only. | **NEXT** — no first-party C++20 coroutines in `blueprint-forge` yet; add `-Wdangling` flags immediately on next Touch. |
| **W3E-02** | Cross-DSO duplicate-symbol allowlist grows unboundedly until it ignores real user libraries; `dlclose` tests flake under macOS `dyld` no-op behavior. | Cap allowlist to `<= 15` runtime symbols (`__cxa_*`, `operator new`); run unload-SIGSEGV assertions explicitly on Linux (`spark`) and record macOS `dyld` retention as a documented platform asymmetry. | **NEXT** — pull the ~25-LOC `-Wl,*`/`-O*` fix in `closure-hash.ts` into **NOW**; defer full DSO matrix until multi-DSO targets exist. |
| **W3E-03** | Disassembly regex misses macro-wrapped barriers or false-positives on ordinary RAM accesses. | Require explicit `BP_DMA_SEAM` marker on MMIO/DMA functions; test against planted `dmb ish` mutant. | **DEFER_WITH_REASON** — zero MPSC/MPMC or DMA/GPU code in `blueprint-forge` today (`W1-A`). |
| **W3E-04** | Adding shadow-table swap in `PgFactIndex` adds DDL complexity (`fact_nodes_next` naming collisions); `FACT_INDEX_SKEW` triggers spurious blocks during benign async lag. | Use a single deterministic swap transaction with `lock_timeout = '2s'`; expose bounded grace lag only for read-only search (never for `bp_blast_radius` or `approval_pauses`). | **NOW** — closes **3 verified live bugs** in `pg-store.ts` and `pg-fact-index.ts` with ~145 LOC net. |
| **W3E-05** | Disabling prepared statements globally slows hot queries; static grep misses dynamically constructed SQL strings. | Pair static lint with the live `pg_locks`/`pg_prepared_statements` runtime probe across additive DDL; keep `prepare: true` on direct pools unless transaction-pooler mode is configured and tested. | **NOW** — prevents silent mutual-exclusion defeat and `0A000` outages on `Bun.SQL` pools (~95 LOC). |
| **W3E-06** | `PRAGMA foreign_key_check` stalls large multi-GB SQLite DBs; VirtioFS detection varies across Linux/macOS kernels. | Cap `foreign_key_check` with a 2 s wall-time deadline returning `UNOBSERVED` (never `PASS`) on timeout; detect mount type via explicit allowlist (`apfs`, `ext4`, `xfs`, `tmpfs`) rather than brittle denylist. | **NOW** — fixes a **live bug** (`db-intake.ts:143` omitting generated columns) + catches silent FK/WAL corruption (~75 LOC). |
| **W3E-07** | Requiring `data_checksums=on` breaks developer ephemeral Docker images initialized without `--data-checksums`; `jsonb` strictness rejects third-party S1 feeds with trailing `.0`. | Pass `POSTGRES_INITDB_ARGS="--data-checksums"` in test/prod containers; normalize S1 feeds into canonical form before hashing `typed_payload_json` while keeping raw bytes in `untrusted_quote_env`. | **NOW** — catches silent storage bitrot and `canonical_sha256` hash drift across PG `jsonb` (~65 LOC). |
| **W3E-08** | Strict `HEAD^{tree}` equality causes retry churn in high-velocity monorepos where unrelated commits land every minute. | Scope file-tree check to `receipt.read_set` paths + negative-dep probe paths while strictly enforcing `overlay_epoch_uuid`, read-set node SHAs, and zero `PAUSE_CONSUMERS` holds. | **NOW** — deletes 2 live dummy cursors (`cli.ts:132`, `run_phase0_spike.py:130`) and closes the core verification-to-execution TOCTOU chasm (~130 LOC). |
| **W3E-09** | A grandchild that calls `setsid()` escapes `kill(-pgid)`; double-wrapping slows short `git` calls. | On Linux (`spark`), run untrusted targets in cgroup/Docker (`S23-08`); keep `spawnIsolatedGroup` lightweight (~85 LOC) and assert zero bare `spawnSync` leaks. | **NOW** — fixes **5 live orphan-leak sites** across `scip-clang-adapter.ts`, `codebase-intake.ts`, `repo-intake.ts`, and `run_phase0_spike.py`. |
| **W3E-10** | Jittering TTL downward raises baseline re-verification load; reconcile CLI can create merge complexity before multi-host writes even exist. | Bound jitter to `[0.85, 1.00] × TTL` (never above policy max) and report `reverify_compute_ratio`. | **NEXT** — depends on `S07-01` background job ledger for proactive renewal and multi-host workflow demand. |
| **W3E-11** | Long multi-task agent sessions accumulate stale risks from completed sub-tasks ("sticky taint bloat"), prompting operators to disable the hook. | Add explicit `bp_session_reset` gated on clean git worktree + zero unresolved `409` blocks; log false-block rate per session; wire async `PgOverlayStore` into `QueryPlaneDeps` first. | **NOW** — converts passive compaction eval (`S10-10`) into the only runtime brake against post-compaction risk amnesia (~170 LOC). |
| **W3E-12** | Logging all top-10 `bp_search_contracts` snippets into `session_read_set` creates high false-conflict rates between unrelated agent branches. | Record ONLY contracts explicitly read (`bp_get_contract`/`bp_get_handle`) or cited in the receipt, and traverse ONLY semantic edges (`precision_tier <> 'LEXICAL_CANDIDATE'`). | **NOW** — reuses `W3E-11`'s `session_read_set` table (~100 LOC extra) to catch silent multi-agent semantic merge bugs. |
| **W3E-13** | Stripping too much context causes noisy critic FPs; measuring correlation on easy synthetic bugs makes correlated models look independent. | Feed critics verified contract envelopes (never author persuasion prose); measure correlation strictly on *hard* subtle bugs where at least one frontier model failed. | **NEXT** (DB `CHECK` on `decision_receipts` is **NOW**, 15 LOC SQL; empirical multi-family correlation eval is **NEXT** pending subtle-bug corpus & spend approval). |
| **W3E-14** | Fixing `0 leases => not FRESH` breaks existing unit tests that call `ingestNode()` without `attachLease()`; deleting synthetic benchmarks leaves Phase 4 benchmark empty until `S10-01` runs. | Distinguish `RAW_INGESTED` vs `LEASE_REQUIRED` (or fail closed whenever a prior lease existed or `dep_closure_sha` changed without a new lease); immediately label `DEFAULT_BENCHMARK_TASKS` as `SYNTHETIC_NOT_MEASURED` until `S10-01` real execution witnesses replace it. | **NOW** — directly fixes **4 verified live epistemological bugs** in `store.ts`, `pg-store.ts`, `verification-harness.ts`, and `benchmarks/run_quality_benchmark.ts`. |
| **W3E-15** | Mandatory axiom tagging degenerates into checkbox theater ("axiom: math works"); $N_{\text{crit}}$ stress tests slow CI if run on every commit. | Scope axiom FKs strictly to external boundary assumptions (OS/FS/DB/HW/protocol); run $N_{\text{crit}}$ stress nightly while fixing the live `hasIneligibleAncestorTx` N+1 lock convoy (`pg-store.ts:241-277`) **NOW**. | **NEXT** (`hasIneligibleAncestorTx` single-CTE refactor is **NOW**; axiom-FK compiler lint lands alongside `S04-01` + `S14-01`). |

### Summary Tier Rollup (`W3E-01`..`W3E-15`)
- **`NOW` (9 items, ~990 net LOC, 0 new services, deletes broken live code):** `W3E-04`, `W3E-05`, `W3E-06`, `W3E-07`, `W3E-08`, `W3E-09`, `W3E-11`, `W3E-12`, `W3E-14` (plus 3 tiny **NOW** surgical fixes pulled from `NEXT` items: `-Wl,*`/`-O*` in `closure-hash.ts` from `W3E-02`, `decision_receipts` `author_model_family` `CHECK` from `W3E-13`, and single-CTE `hasIneligibleAncestorTx` from `W3E-15`).
- **`NEXT` (5 items):** `W3E-01`, `W3E-02`, `W3E-10`, `W3E-13`, `W3E-15`.
- **`DEFER_WITH_REASON` (1 item):** `W3E-03` (zero MPSC/DMA/GPU targets in `blueprint-forge` today).
