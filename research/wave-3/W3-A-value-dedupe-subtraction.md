# Wave 3-A — Value, Deduplication & Subtraction Critic (`blueprint-forge`)

- **Critic:** W3-A (`Value, Deduplication & Subtraction Critic` — isolated distinct-family Gemini audit of Claude Sonnet Wave 2 reports `S01`–`S25`)
- **Ground-Truth Repo State Audited:** `~/dev/blueprint-forge` at `main@143e116` (15 commits, including `00aff12` Phases 2–4 critic fixes and `753a169` Phase 5 gauntlet that landed *after* the `W1-A@45a23d0` census many Wave 2 specialists read)
- **Efficiency Ladder Enforced:** `Delete / Do Nothing → Reuse upstream binary/stdlib → Config/Schema/Constraint → Minimal custom code`

---

## Executive Summary & Reconciliation Ledger

Direct inspection of `~/dev/blueprint-forge@143e116` alongside all **375** cataloged Wave 2 items (`research/wave-2/INDEX-ALL-ITEMS.md`) reveals **six structural findings** that change the priority order immediately:

1. **The Disconnected In-Memory Parallel Universe:** The live Query Plane (`packages/query-plane/src/{retriever,mcp,server}.ts`, 1,230 LOC) is wired **exclusively** to the synchronous in-memory `OverlayStore` (`packages/overlay/src/store.ts`, 318 LOC) and in-memory `HybridRetriever` JS `Map`s — **never** to `PgOverlayStore` (`packages/overlay/src/pg-store.ts`, 661 LOC) or `PgFactIndex` (`packages/fact-index/src/pg-fact-index.ts`, 149 LOC). Meanwhile `store.ts` has already semantically drifted from `pg-store.ts` (lacking `CANNOT_RESURRECT_RETRACTED_NODE` at `pg-store.ts:312-314`, lacking reverse-taint on `contentChanged` at `pg-store.ts:373-395`, lacking `approval_pauses`, and failing `tsc --noEmit` at `store.ts:314,316`).
2. **Dead Schemas & Dead SQL Tables:** `schemas/envelope.schema.json` (71 LOC) and `schemas/receipt-truth-table.json` (42 LOC) have **zero runtime or test references** anywhere in the repo. Three Overlay tables (`s1_claims` at `migrations/overlay/0001_init.sql:103`, `provisional_holds` at `0002_operational_tables.sql:14`, `fetch_ticket_ledger` at `0002_operational_tables.sql:27`) are **only ever `TRUNCATE`d in tests** — never read or written by `packages/grounding/`.
3. **Hardcoded Benchmark Theater & Vacuous Gauntlet Assertions:**
   - `benchmarks/run_quality_benchmark.ts:55-114` (168 LOC) + `tests/benchmark.test.ts:1-18` averages **6 hand-typed JSON constants** (`mutant_kill_fraction: 0.95`, `query_tokens: 370`) without executing a single parser, retriever, or agent.
   - `tests/gauntlet/security-adversarial.test.ts:125-126` asserts `(auditLog as Array<{ granted?: boolean }>).filter((e) => e.granted === true).length === 0`, while `OverrideAuditEvent` (`packages/query-plane/src/mcp.ts:17-18`) uses `kind: "GRANTED" | "REJECTED"` — **`e.granted` is always `undefined`, making the assertion vacuously green even if every override succeeded**. Line `:63` also passes an unknown `store` prop to `QueryPlaneDeps`, unnoticed because `tsc --noEmit` is not gated.
   - `tests/gauntlet/property-and-self-mutation.test.ts:86-205` (120 LOC) tests hand-written mock lambdas rather than mutating actual repo code.
4. **Live Bugs Verified in `HEAD@143e116`:**
   - Cross-tenant quota DoS in `packages/grounding/src/policy.ts:207`: `FetchTicketLimiter.claimCounts` is keyed by `params.claimId` *without* `params.tenantId`.
   - SemVer 2.0.0 leading-zero bug in `packages/grounding/src/policy.ts:29` (`SEMVER_RE` accepts `01.02.03` / `1.0.0-01`) and 6-entry `multiPartTlds` Sybil hole at `policy.ts:137` (misses `github.io`, `vercel.app`, `pages.dev`).
   - Privilege-filtered `information_schema.columns` at `packages/ingest/src/db-intake.ts:24`; unhardened `git` spawn & missing symlink `120000` exclusion at `packages/ingest/src/repo-intake.ts:57-63,118-133`; raw UTF-8 byte slicing `subarray(0, 900)` at `packages/ingest/src/cli.ts:144`; non-fatal `TextDecoder` & missing `Origin` check at `packages/query-plane/src/server.ts:55,74-80`; missing bidi/ANSI stripping at `packages/decision-cards/src/renderer.ts:14-19`; N+1 locked SQL loop in `pg-store.ts:242-277` calling 3-query `getEffectiveStateTx` (`pg-store.ts:139-165`); hardcoded local host path `tests/ingest.test.ts:11`.
5. **Massive Wave 2 Overlap (`62.1%` of items overlap):** Across 25 independent Claude Sonnet specialists, **233 of 375 items** collide into **66 overlapping clusters**, subsuming **167 duplicate/overlapping IDs** with zero loss of failure-class coverage.
6. **Bonus Audit Catch — 5 `S13` Items Dropped by `INDEX-ALL-ITEMS.md`:** The Wave 2 auto-extractor missed 5 `★`-tagged rows in `S13-data-analysis-telemetry-stats.md` (`S13-02` start/finish `ABANDONED` pairing, `S13-03` loss accounting/heartbeat, `S13-06` Wilson/rule-of-three zero-failure floor, `S13-08` flat-baseline MAD branch, `S13-09` bitemporal epoch-keyed reporting). All 5 are captured explicitly: `S13-02`/`S13-03`/`S13-09` fold directly into canonical **`S13-01`**, and `S13-06`/`S13-08` fold directly into canonical **`S13-05`**.

### Exact Triage & Subtraction Quota Reconciliation

| Bucket | Raw Wave 2 (`INDEX-ALL-ITEMS.md`) | W3-A Audited Disposition | Delta / Share |
| --- | ---: | ---: | --- |
| **Canonical `NOW`** | 214 | **49** | **-165 (-77.1%)** — crisp, non-overlapping `NOW` mechanisms |
| **Canonical `NEXT`** | 114 | **101** | Post-`NOW` wave (ordered after core wiring & Wave 5 spike) |
| **`DEFER_WITH_REASON`** | 32 | **49** | Unblocked by zero live target/hardware/history today |
| **`PRUNED_WITH_REASON` (Total)** | *(15 OTHER)* | **176** | `167 MERGED` + `3 ALREADY_BUILT` + `6 REJECTED` |
| **Total Accounted For** | **375** | **375** | **0 silent drops (100.0% exact partition)** |
| **Mandatory Subtraction Quota** | `ceil(49 / 3) = 17` | **20 Unconditional + 2 Spike-Gated** | **PASS (`20 >= 17`, 1.18× quota; ~1,415+ verified LOC deleted/collapsed)** |

---

## 1. Cross-Track Deduplication Map (Zero Silent Drops)

Every overlapping cluster across all **375** items (`66` clusters, `167` merged IDs, `233` total overlapping items). Each subsumed ID appears exactly once with its canonical owner.

| Cluster | Domain | Canonical ID [Tier] | Subsumed / Merged IDs | Exact Deduplication & Efficiency-Ladder Rationale |
| --- | --- | --- | --- | --- |
| **D01** | Clock, Leases & Hostile TZ | **S04-07** [`NOW`] | `S02-09`, `S12-09`, `S14-06`, `S19-09`, `S24-09` | One injected `Clock` + NTP step + Postgres `now()` vs `clock_timestamp()` audit (`pg-store.ts:154,224`) + `timestamptz`-only catalog check + `logical_seq` causal coordinate. (`S24-09` random-order test runs inside `S20-01`.) |
| **D02** | Fact-Index Rebuild-Equivalence | **S24-01** [`NOW`] | `S02-12`, `S11-04` | Drop `bp_fact_index`, rebuild from overlay/snapshots, canonical-diff with total-order `ORDER BY` tie-break (`S02-12`), and record rebuild latency via `performance.now()` (`S11-04`; `hyperfine` is `MISSING`). |
| **D03** | Tenant DB Lockdown & RLS Catalog | **S23-01** [`NOW`] | `S09-04`, `S14-09`, `S17-10`, `S23-02` | `db-per-tenant.ts:101-130` already revokes `PUBLIC CONNECT` on create; `S23-01` adds `pg_hba` `sameuser`/`reject`, post-provision/post-restore `pg_database`/`aclexplode` ACL invariant, `pg_class` `FORCE RLS` check, and `REVOKE UPDATE/DELETE` on audit tables. |
| **D04** | Cross-Tenant Canary & Non-Interference | **S24-06** [`NOW`] | `S02-15`, `S15-12` | One tenant-B canary sweep across pooled conns (`DISCARD ALL`), retrieval/caches, errors, logs, audit sink, and `FetchTicketLimiter` (catches live cross-tenant `claimCounts` bug at `policy.ts:207`). |
| **D05** | Backup, Restore & Epoch Rotation | **S23-03** [`NOW`] | `S09-05`, `S09-06`, `S19-04` | Single `pg_dump`/`pg_restore --create` + `pg_dumpall --globals-only` drill proving mandatory `rotateEpoch()` (`pg-store.ts:114-131`), fact-index rebuild, and stale pre-restore CAS rejection. |
| **D06** | Negative Dependencies (Shadow Headers) | **S25-02** [`NOW`] | `S01-11` | Exact overlap: record absent include probes along `clang++ -H -v` search order in `closure-hash.ts` so shadowing headers invalidate cleanly. |
| **D07** | Prompt Injection & Instruction Boundary | **S17-02** [`NOW`] | `S05-08`, `S08-11`, `S18-04`, `S24-08` | One provenance/authority firewall banning untrusted data from directives/`_prefix`, pinning `MCP_TOOLS` SHA (`mcp.ts:520-563`), and replaying compact AgentDojo/InjecAgent/BIPIA fixtures. |
| **D08** | RFC 8785 JCS & Hash Ambiguity | **S18-03** [`NOW`] | `S24-04` | Replace both non-JCS serializers (`closure-hash.ts:85`, `verification-harness.ts:126`) with one RFC 8785 JCS implementation + property fuzz against concat/CRLF/path-vs-content collisions (`SUB-11`). |
| **D09** | Host, Platform & Toolchain Fingerprints | **S04-03** [`NOW`] | `S04-11`, `S06-14`, `S07-02`, `S08-06`, `S09-12`, `S11-02`, `S16-13`, `S18-11`, `S24-02`, `S25-04` | Largest collision (11 items): ONE canonical `host_toolchain_fp` (`uname`, `pagesize`, `cacheline`, triple, `clang`/`gcc`/`bun`/`psql` SHA+ver, rule/checker hash, macOS `fsync` honesty flag) bound to every receipt, fact, closure key, baseline, and cross-host diff. |
| **D10** | Cross-Host ABI Layout & Cache-Line Geometry | **S03-01** [`NOW`] | `S03-02`, `S04-05`, `S16-03` | Single C++ probe TU asserting `sizeof`/`alignof`/`offsetof`, `char` signedness (`aarch64` Linux unsigned vs Apple arm64 signed), `long double`, and 128 B M4 vs 64 B GB10 false-sharing granularity. |
| **D11** | Unicode, Paths, Bidi & Trojan Source | **S18-05** [`NOW`] | `S04-08`, `S19-12`, `S21-03` | One Unicode battery: NFC/NFD normalization (APFS vs ext4 path identity), TR39 confusables, UTS46 IDNA, and stripping bidi/ANSI controls in `packages/decision-cards/src/renderer.ts:14-19`. |
| **D12** | Untrusted Git Intake & Skip Ledger | **S01-02** [`NOW`] | `S01-03`, `S17-07` | Harden `packages/ingest/src/repo-intake.ts:57-63` (`-c core.fsmonitor=false -c core.hooksPath=/dev/null --no-replace-objects`) and extend skip ledger (`:125-133`) for mode `120000` symlinks, LFS pointers, non-UTF-8 paths. |
| **D13** | Compiler Sandbox, Argv Allowlist & CompDB | **S17-05** [`NOW`] | `S03-03`, `S16-04`, `S17-06` | Replace denylist/regex filter (`scip-clang-adapter.ts:442-463`, `SUB-15`) with argv allowlist (automatically blocks `-fplugin`, `-Xclang -load`, `-ffast-math`/`-Ofast`), `clang -MD -MF` `realpath` confinement, and multi-variant TU receipts. |
| **D14** | `pg_catalog` Schema Authority & SQLite Intake | **S01-04** [`NOW`] | `S01-05`, `S01-06`, `S01-07`, `S01-08`, `S17-08` | Fix `db-intake.ts:24` (`information_schema.columns` → `pg_catalog.pg_attribute`), ban `pg_stats` value columns, pin `search_path`/OID-free ordering, surface `convalidated`/`indisvalid`/`tgenabled`/`FORCE RLS`, enforce least-privilege no-`ANALYZE`, wrap SQLite schema reads (`db-intake.ts:130-149`) in one read txn. |
| **D15** | Three-Valued Verdict View & Completeness | **S25-06** [`NOW`] | `S01-01`, `S02-03` | Single Postgres recursive `verdict` view (`PASS`/`FAIL`/`UNKNOWN`/`STALE`/`RETRACTED`) with required-edge coverage (`S01-01` completeness) doubling as independent retrieval purity oracle (`S02-03`) and collapsing `pg-store.ts` CTEs (`SUB-16`/`SUB-17`). |
| **D16** | Real-PG Concurrency, Interleavings & Snapshot Linearizability | **S14-05** [`NOW`] | `S02-08`, `S04-10`, `S07-03`, `S09-07`, `S24-11` | Two-session deterministic Postgres 16 interleaving enumerator covering CAS ingest/retract/approve under `READ COMMITTED`, Hermitage anomalies, commit-order sequence gaps, and `REPEATABLE READ` multi-leg snapshot linearizability. |
| **D17** | Crash-Boundary `kill -9`, Failpoints & Lost Ack | **S19-02** [`NOW`] | `S09-03`, `S19-01`, `S19-03` | PG16 deferred constraint-trigger commit failpoints + deterministic `kill -9` + lost `COMMIT` ack indeterminate retry + post-fault SQL invariant pack with fault-fired canary. |
| **D18** | Capability Preflight & Verdict Taxonomy | **S04-13** [`NOW`] | `S05-03`, `S23-07`, `S25-05` | Single fail-closed verdict contract (`PASS`/`FAIL`/`ERROR`/`UNKNOWN`), host capability preflight (`USABLE`/`DENIED`/`MISSING` for `perf_event_paranoid=4`), cgroup v2 OOM/PID kill → `UNKNOWN`, and `determinism: exhaustive|sampled|observed` (sampled never renders `PROVEN`). |
| **D19** | Gate-From-Base, Ratchets, Hygiene & Orphan GC | **S20-01** [`NOW`] | `S05-04`, `S09-09`, `S15-07`, `S15-08`, `S20-02`, `S20-03`, `S20-15` | One `bin/gate` worktree runner executing from merge-base: `tsc --noEmit`, `bun test --randomize --rerun-each`, per-host pass/expect/skip ratchet, `.skip/.only/as any/empty catch` bans, and orphan file/schema/SQL-table check. |
| **D20** | Real Sentinel Mutants & Outcome Negation | **S20-08** [`NOW`] | `S04-15`, `S05-02`, `S06-04`, `S08-15` | One git-patch mutant harness (`governance/mutants/<INV>.patch`) applied to real repo code/probes/directives/milestones proving tests fail when the invariant or deliverable is broken (replaces mock lambda zoo in `SUB-13`). |
| **D21** | Secret/PII Canary Taint Sweep | **S17-01** [`NOW`] | `S12-08`, `S13-13`, `S15-11`, `S25-13` | Single ingress × egress canary matrix (raw, base64, URL-encoded, split spans, SQL literals, `strace -s 0`, telemetry, pre-hash immutable write gate). (`S13-13` ML/RL off-policy readiness explicitly deferred.) |
| **D22** | Loopback HTTP/MCP Hardening & Chunk Fuzzing | **S17-03** [`NOW`] | `S03-09`, `S17-11` | Harden `packages/query-plane/src/server.ts`: add `Origin` allowlist, fatal `TextDecoder("utf-8", {fatal:true})` at `:55`, JSON depth/timeout caps, and split-chunk UTF-8 stream fuzzing on `readBody()`. |
| **D23** | Consumer Contract Goldens & UTF-8 Cap | **S09-08** [`NOW`] | `S02-07`, `S15-10` | Validate live HTTP/MCP/CLI responses against `schemas/envelope.schema.json` (`SUB-18`) + `fast-check` UTF-8/surrogate truncation property (fixes raw `subarray(0,900)` bug at `cli.ts:144`). |
| **D24** | Stratified Retrieval Suite, Ablation & Metamorphic | **S02-01** [`NOW`] | `S02-02`, `S02-04`, `S02-05`, `S02-13`, `S24-05` | One golden retrieval suite (7 strata incl. lexical-pollution decoys) scored with `trec_eval`-verified CIs, per-leg abstention F1, BM25/vector/graph fusion ablation (tests deleting `defaultEmbed`, `SUB-22`), and order/unrelated-file metamorphic checks. |
| **D25** | Real Paired 4-Arm Agent Eval & Citation Grader | **S10-01** [`NOW`] | `S10-02`, `S10-03`, `S10-04`, `S10-07`, `S10-15`, `S10-16` | Replaces hardcoded fake `run_quality_benchmark.ts` (`SUB-01`): 4 arms + poisoned-blueprint arm (`S10-15`) over sealed holdouts, mutant-zoo bugs, contamination-canary renames, deterministic `bp_fact_index` citation grader, and 70% buried-warning needle test. |
| **D26** | Unified `bp.event/1` Telemetry & Offline Snapshots | **S13-01** [`NOW`] | `S12-01`, `S12-07`, `S12-10`, `S13-04` | Collapse OTLP/JSONL + NDJSON into ONE `bp.event/1` JSONL stream (`SUB-19`) with optional `trace_id`/`span_id`, `O_APPEND` SIGKILL-safe start/finish pairing, attribute cardinality allowlist, and offline-only snapshot analytics. *(Also absorbs auto-extractor-dropped `S13-02`, `S13-03`, `S13-09`.)* |
| **D27** | Single Paired Statistical Gate | **S13-05** [`NOW`] | `S11-03` | One `uv run --script analytics/gate.py` (`scipy.stats` cluster permutation/bootstrap, BY FDR, min effect, A/A control) replacing both `benchstat` and hand-rolled stats in `physics-runner.ts:109-165` (`SUB-12`). *(Also absorbs dropped `S13-06`, `S13-08`.)* |
| **D28** | Postgres Work Budgets, `EXPLAIN` & Complexity Fit | **S11-01** [`NOW`] | `S11-05`, `S11-06`, `S12-12`, `S24-12` | One Postgres performance harness: query-count + `EXPLAIN (FORMAT JSON, BUFFERS)` seq-scan gates, `pg_stat_io`/`auto_explain`, prepared generic-plan skew test, and log-log O(n) vs O(n²) fit. |
| **D29** | Closure-Hash LLVM-IR & Raw-Token Soundness | **S15-03** [`NOW`] | `S15-04`, `S25-11` | Metamorphic soundness (equal closure hash ⇒ equal `clang++ -emit-llvm` IR), `clang -Xclang -dump-raw-tokens` lexer differential, and clean-vs-incremental early-cutoff fuzz. |
| **D30** | Frontend Execution-Safety Manifest & Syscall Oracle | **S17-09** [`NOW`] | `S01-12`, `S12-05` | Declared least-privilege manifest for `bp-ingest` frontends (`tsc`, `go`, `clang++`, `rust-analyzer` — fixes unsandboxed `codebase-intake.ts:154,180`) verified by Docker `--network none` + `strace` syscall oracle. |
| **D31** | PSL eTLD+1 & Evidence Sybil Defense | **S18-01** [`NOW`] | `S18-14` | Replace 6-entry `multiPartTlds` (`policy.ts:137`, `SUB-06`) with Public Suffix List (incl. private section `github.io`/`vercel.app`) + metamorphic subdomain/homoglyph/mirror Sybil suite. |
| **D32** | SQL/JS Value Fidelity (`int8`, µs, NUL, Surrogates) | **S03-11** [`NOW`] | `S03-05`, `S15-16` | Live wire/SQL boundary tests catching `Number(logical_seq)` `int8 > 2^53` truncation (`pg-store.ts:62,107`), PG microsecond→JS millisecond drift, SQLite `STRICT`, embedded NULs, and lone surrogates. |
| **D33** | Assumption Registry & Dependency Graph | **S04-01** [`NOW`] | `S04-02`, `S06-09`, `S06-10` | One 5-state Assumption ledger + `assumption_edge` ADG wired into `RETRACTS_ERROR` taint in unified `0003_epistemic_ledgers.sql` (`SUB-19`). |
| **D34** | Goal-Contract, Traceability & Proof Lattice | **S06-01** [`NOW`] | `S06-02`, `S06-03`, `S06-05`, `S06-06`, `S06-08`, `S20-09` | One Goal-Contract schema + bidirectional `bp_overlay` traceability graph + proof-class lattice (extending `schemas/receipt-truth-table.json`) + paired counter-metrics + Null-policy Goodhart probe + `GOAL_REGRESSED` watch. |
| **D35** | Decision Card Hardening & Render-Binding | **S21-01** [`NOW`] | `S21-02`, `S21-04`, `S21-07`, `S21-08` | One PR across `packages/decision-cards/` + `pg-store.ts:570-660`: suppress R0/R1 cards, enforce Layer-1 consequence-first invariants, bind `resolveApprovalPause` to `render_sha256` + `expected_dep_shas`, add R3 teach-back & fatigue counters. |
| **D36** | Calibration Ledger, Matured FCR & Abstention Reason | **S22-01** [`NOW`] | `S22-02`, `S22-03`, `S22-10`, `S22-11`, `S22-13` | One calibration ledger in `0003_epistemic_ledgers.sql` (`SUB-19`): `matures_at_seq` gating, `root_cause_id` cluster-adjusted FCR with Clopper-Pearson/rule-of-three CIs, `abstain_reason` `CHECK`, and `calibration.baseline.json` ratchet. |
| **D37** | Common-Mode & Oracle-Independence Audit | **S25-10** [`NOW`] | `S22-12` | Store disjoint evidence-root sets (`extractor`, `model_family`, `prompt_sha`) across all 4 truth pipelines and stratify FCR/mutant detection by oracle family. |
| **D38** | PG Role Quotas & DB Fetch-Ticket Budget | **S23-09** [`NOW`] | `S23-11` | Server-enforced PG `ALTER ROLE` tenant quotas (`statement_timeout`, `temp_file_limit`, conn limit) + DB `CHECK` on `fetch_ticket_ledger` replacing broken in-memory `FetchTicketLimiter` (`SUB-08`). |
| **D39** | Clean-Machine Cold Install & `bun.lock` | **S09-02** [`NOW`] | `S20-12`, `S21-14` | Fresh `oven/bun` + `postgres:16` cold-install drill with committed `bun.lock`, `--frozen-lockfile`, 3× clean-clone determinism, and Time-to-First-Truth timing. |
| **D40** | Migration Immutability Ledger | **S20-04** [`NOW`] | `S01-10` | Committed `migrations/RELEASED` blob-SHA ledger + `#HEAD` merge-conflict sentinel preventing edits to applied migrations or duplicate parallel numbering. |
| **D41** | Architecture Layer DAG & Global-Call Fitness | **S20-05** [`NOW`] | `S20-06` | One fitness config (`dependency-cruiser` / `ast-grep`) banning cycles, upward imports (catches `physics-runner.ts:3 → store.ts`), and `fetch`/`spawn`/`eval` in pure domain packages. |
| **D42** | Stateful Model-Based PG Fuzz & Order Relations | **S15-01** [`NOW`] | `S15-13` | `fast-check` stateful command sequences against live `PgOverlayStore` incorporating cycle-safety, idempotent re-ingest, and order-invariance metamorphic relations. |
| **D43** | Fenced Job Ledger & Fair Global Queue | **S07-01** [`NEXT`] | `S07-04`, `S07-07`, `S07-09`, `S23-10` | Single Postgres `SKIP LOCKED` job ledger (monotonic fence, attempt-at-claim DLQ, reserved S1 retraction lane, causal-chain anti-loop guard, global fair tenant slot pool) — deferred to `NEXT` because zero worker daemons exist yet. |
| **D44** | TLA+ Formal Spec, Trace Validation & Vacuity | **S14-01** [`NEXT`] | `S14-02`, `S14-03`, `S14-04` | One TLA+ suite (`OverlayCore.tla` + `bp_overlay_events` trace validation + liveness/fairness + spec-vacuity canaries); `NEXT` while `tla2tools.jar` is uninstalled and `S14-05`/`S15-01` test live PG16 today. |
| **D45** | C++ Optimizer/UB & Non-Recovering Sanitizer Matrix | **S16-01** [`NEXT`] | `S14-14`, `S16-02` | `-O0..-O3/-Os` × aliasing/wrap + ASan/UBSan/TSan/LSan (`-fno-sanitize-recover=all`, incl. ARM `spark` SPSC stress); `NEXT` until native C++ target repo is onboarded (`-fno-sanitize-recover=all` flag already noted in `S03-01`). |
| **D46** | PG Collation & Locale Drift Canary | **S18-12** [`NEXT`] | `S04-09`, `S19-11` | `pg_collation_actual_version()`, `datcollversion`, ICU Turkish-I determinism; `NEXT` before persistent multi-release Postgres deployments. |
| **D47** | Upgrade With Data, Expand-Contract & Tenant Fan-Out | **S09-10** [`NEXT`] | `S19-14`, `S23-06` | Single migration-upgrade harness testing populated prior-release DBs, 4-cell old/new reader/writer matrix, and canary-tenant schema-fingerprint fan-out. |
| **D48** | Deadman, Negative Canary & Automation Catalog | **S07-08** [`NEXT`] | `S07-12`, `S09-13` | One automation catalog + expected-cadence deadman + planted negative canary once the first scheduled job turns on. |
| **D49** | Directive Manifest, Budget & Tombstones | **S05-01** [`NEXT`] | `S05-12`, `S05-13` | Typed directive manifest + resolved token budget + retired-ID tombstones; `NEXT` (premature for current 14-line `AGENTS.md`). |
| **D50** | Research Authority Lattice, TextQuote & Contested Matrix | **S08-01** [`NEXT`] | `S08-02`, `S08-05` | Claim-class authority + W3C `TextQuoteSelector` + PG `int8range` `CONTESTED` matrix; `NEXT` until live external research crawler exists (`forge/fetcher/` is empty). |
| **D51** | Truncation Sweep & Outage Post-Mortem Replay | **S19-07** [`NEXT`] | `S24-07` | Prefix-truncation sweep over JSON/JSONL + Cloudflare 2025-11-18 / CrowdStrike 2024-07-19 doubled/0-byte artifact fixtures. |
| **D52** | Open-Loop Saturation Load Testing | **S11-10** [`NEXT`] | `S23-12` | Use ONE open-loop load tool (`oha`) gated on retrieval quality & freshness; drop duplicate `k6` (`SUB-20`). |
| **D53** | Right-Censored Survival & Lead-Time Analysis | **S13-11** [`NEXT`] | `S22-08` | One Kaplan-Meier / competing-risks pipeline over `bp.event/1` for hold TTLs, PRs, and retraction lead times once ≥50 events exist. |
| **D54** | StrykerJS TS Mutation Ratchet | **S15-06** [`NEXT`] | `S20-10` | Exact duplicate; `stryker` is `MISSING` on all hosts (`W1-B`). |
| **D55** | GenMC RC11 SPSC Memory-Model Check | **S14-12** [`NEXT`] | `S25-09` | Exact duplicate; `genmc` is `MISSING` on all hosts (`W1-B`). |
| **D56** | Human Override-Accuracy Audit | **S22-09** [`NEXT`] | `S05-09` | Single replay audit over `decision_receipts` / override audit sink with Wilson intervals. |
| **D57** | Hash-Chained Audit Ledger | **S07-16** [`NEXT`] | `S24-14` | Cryptographic hash-chaining on `bp_overlay_events`/`decision_receipts` (DB `REVOKE UPDATE/DELETE` is `NOW` inside `S23-01`). |
| **D58** | Spec-Gap Twin Abstention Benchmark | **S22-04** [`NEXT`] | `S10-05` | Twin answerable/unanswerable specs scoring accuracy + abstention Brier/ECE/AURC after `S10-01` agent loop runs. |
| **D59** | Planted-Risk Decision Card Drills | **S21-05** [`NEXT`] | `S21-06` | Non-committing risk drills stratified by risk class once an interactive approval UI with human reviewers exists. |
| **D60** | Executable `resolution_hint` Verification | **S21-12** [`NEXT`] | `S01-14` | Non-empty `IngestBlock.resolution_hint` is already built (`codebase-intake.ts:32`); automated container execution of hints is `NEXT`. |
| **D61** | Multi-Service W3C `traceparent` & Invariant Spans | **S12-02** [`NEXT`] | `S12-03` | Distributed `traceparent`/`sqlcommenter` propagation waits until multi-service deployment; single-process correlation uses `S13-01`. |
| **D62** | Durability Semantics & macOS `fsync` Probe | **S04-04** [`NEXT`] | `S11-08` | `pg_test_fsync` / `F_FULLFSYNC` probe is `NEXT`; lightweight macOS `fsync` honesty flag is stamped `NOW` in `S04-03`. |
| **D63** | Runtime Budgets, Breakers & Container Sandbox Caps | **S07-06** [`NEXT`] | `S23-08` | Worker/PR/API-spend breakers + container-level resource flags wait for first background worker daemon (PG quotas & fetch DB `CHECK` are `NOW` in `S23-09`). |
| **D64** | Auto-Bisect & Crash-Shrinking Self-Healing | **S07-14** [`NEXT`] | `S24-10` | `git bisect run` culprit localization for `CONTRACT_DRIFT` + `fast-check` shrinking. |
| **D65** | Escaped-Defect & CVE Mutant-Zoo Feedback Loop | **S07-15** [`NEXT`] | `S15-14` | Feed escaped defects & OSV CVEs into mutant zoo with holdout burn budget. |
| **D66** | Change-Point Detection (`Apache Otava`) | **S13-12** [`DEFER`] | `S11-14` | Exact duplicate; deferred until ≥30 comparable historical points exist. |

---

## 2. Canonical `NOW` Set (`49` Mechanisms) with Hard-to-Game Paired Counter-Metrics

Every surviving `NOW` item is genuinely distinct, maps to live code at `HEAD@143e116`, respects the Efficiency Ladder, and carries an anti-gaming paired counter-metric.

### Pillar A — Live Postgres Wiring, Contracts & E2E (`5` items)
| ID | Canonical Mechanism & Live Code Target | Ladder Rung | Primary Target Metric | Hard-to-Game Paired Counter-Metric |
| --- | --- | --- | --- | --- |
| **S09-01** | Vertical-slice E2E wiring live `PgOverlayStore` (`pg-store.ts`) + `PgFactIndex` (`pg-fact-index.ts`) → Query Plane HTTP/MCP (`server.ts`/`mcp.ts`) → `bp-ingest` → taint → card + goal proof bundle; removes hardcoded host path `tests/ingest.test.ts:11`. | Minimal Code | 100% live PG16 vertical-slice pass (`0` in-memory `OverlayStore` paths in server). | E2E wall-clock runtime ≤ 20 s; `0` skipped PG assertions; `0` hardcoded host paths. |
| **S09-02** | Clean-machine cold install in fresh `oven/bun` + `postgres:16` containers + committed `bun.lock` (`--frozen-lockfile`) + 3× clean-clone + Time-to-First-Truth. | Config/Upstream | `0` undeclared host deps; identical bundle SHA across 3 clean clones. | Cold-start Time-to-First-Truth ≤ 120 s (no hidden cached layers). |
| **S09-08** | Consumer contract goldens validating live HTTP/MCP/CLI responses against `schemas/envelope.schema.json` + `fast-check` UTF-8/surrogate truncation property (fixes `cli.ts:144` raw byte slice). | Schema/Stdlib | `0` schema violations or split-UTF-8 `\uFFFD` across 500 random unicode payloads. | `_prefix` bytes ≤ 30% of `<2 KB` cap so 70% tail truncation never strips risks. |
| **S24-01** | `bp_fact_index` drop-and-rebuild equivalence against incremental state with deterministic total-order `ORDER BY` tie-breaks + rebuild latency telemetry. | Config/SQL | `0` row/rank diffs between incremental and clean-rebuilt `bp_fact_index`. | Rebuild duration per 1k nodes reported beside diff (prevents O(n²) rebuild). |
| **S03-11** | Live SQL & JS wire-fidelity seam tests: PG `int8 > 2^53` (catches `Number(logical_seq)` in `pg-store.ts:62,107`), PG µs→JS ms truncation, SQLite `STRICT`, embedded NULs, lone surrogates. | Minimal Code | `0` silent precision loss or NUL-truncation mismatches across boundary corpus. | Zero false positives on valid ASCII/UTF-8 payloads; `0` extra runtime overhead. |

### Pillar B — Ingestion & Compiler Security Hardening (`5` items)
| ID | Canonical Mechanism & Live Code Target | Ladder Rung | Primary Target Metric | Hard-to-Game Paired Counter-Metric |
| --- | --- | --- | --- | --- |
| **S01-02** | Hardened git-plumbing intake (`repo-intake.ts:57-63`: `-c core.fsmonitor=false -c core.hooksPath=/dev/null --no-replace-objects`) + skip ledger for symlinks (`120000`), LFS pointers, submodules (`160000`), non-UTF-8. | Upstream/Config | `0` arbitrary hook/fsmonitor executions on hostile repo fixture; 100% symlinks/LFS logged in `excluded`. | `0` false skips on valid tracked source files in `blueprint-forge` dogfood. |
| **S01-04** | `pg_catalog` sole schema authority (replace `information_schema.columns` at `db-intake.ts:24` with `pg_catalog.pg_attribute`), ban `pg_stats` values, pin `search_path`, surface `convalidated`/`indisvalid`/`tgenabled`/`FORCE RLS`, least-privilege no-`ANALYZE`, single-txn SQLite read. | SQL/Config | `0` dropped constraints/columns under restricted role; `0` user-row/value leaks; 100% latent-state flags detected. | Identical `schema_sha256` across role/OID/stats-churn permutations (`0` false drift). |
| **S17-05** | Compiler argv allowlist (blocks `-fplugin`, `-Xclang -load`, `-ffast-math`, `--config`, `-B`) + `clang++ -MD -MF` resolved-dep `realpath` confinement (replaces regex at `scip-clang-adapter.ts:442-463`, `SUB-15`) + multi-variant compdb receipts. | Upstream/Config | 100% of hostile compdb/symlink/`#embed` escape fixtures rejected fail-closed. | `0` false rejections on valid `cmake`/C++23 `compile_commands.json` fixtures. |
| **S17-09** | Frontend execution-safety manifest (`codebase-intake.ts:154,180` isolating `tsc`/`go`/`clang++`) verified by Docker `--network none` + `strace` syscall oracle against hostile-repo fixtures. | Upstream/Config | `0` undeclared `connect`/`execve`/out-of-root reads on hostile TS/Go/C++ fixtures. | Valid repo frontends complete within `FRONTEND_TIMEOUT_MS` (15 s) with `0` false blocks. |
| **S03-01** | Cross-host C++ ABI/layout & memory-geometry probe TU (`sizeof`/`alignof`/`offsetof`, `char` signedness, 128 B M4 vs 64 B GB10 cache line, `-fno-sanitize-recover=all`). | Upstream (`clang++`/`g++`) | 100% of layout/padding/false-sharing regressions caught on both `arm64` Darwin & `aarch64` Linux. | `0` false `abi_break` warnings on properly `alignas(128)` records. |

### Pillar C — Standards Conformance & Live Bug Deletions (`5` items)
| ID | Canonical Mechanism & Live Code Target | Ladder Rung | Primary Target Metric | Hard-to-Game Paired Counter-Metric |
| --- | --- | --- | --- | --- |
| **S18-01** | PSL-backed eTLD+1 (incl. private section `github.io`/`vercel.app`/`pages.dev`) + Evidence Sybil metamorphic suite; **deletes** `multiPartTlds` (`policy.ts:129-143`, `SUB-06`). | Reuse Upstream | 100% official `test_psl.txt` pass; `0` subdomain/mirror/homoglyph Sybil triggers of `PAUSE_CONSUMERS`. | Genuine 2-origin independent advisories still trigger `PAUSE_CONSUMERS` (0% FN). |
| **S18-02** | Strict SemVer 2.0.0 conformance via `Bun.semver.order` + official regex; **deletes** buggy 51-LOC parser (`policy.ts:22-72`, `SUB-05`). | Reuse Stdlib | 100% SemVer 2.0.0 §2/§11 fixtures pass; leading zeros (`01.2.3`, `1.0.0-01`) rejected fail-closed. | Net code reduction ≥ 35 LOC; `0` regressions on valid OSV/GHSA `fixed_versions`. |
| **S18-03** | Single RFC 8785 JCS canonicalizer + closure-hash ambiguity property fuzz; **collapses** `closure-hash.ts:85` & `verification-harness.ts:126` (`SUB-11`). | Reuse/Minimal | 100% cyberphone JCS test vectors pass; `0` hash collisions across concat/CRLF/Unicode mutations. | Deterministic across Bun 1.4.4 (`machub`) and 1.5.0 (`macbook-pro`/`spark`). |
| **S18-05** | Unicode & path battery: NFC/NFD (APFS vs ext4 path identity), TR39 confusables, UTS46 IDNA, and bidi/ANSI stripping in `packages/decision-cards/src/renderer.ts:14-19`. | Stdlib/Config | `0` APFS-vs-ext4 closure hash diffs; `0` unstripped bidi (`U+202A..202E`, `U+2066..2069`) or ANSI escapes in rendered cards. | Legitimate UTF-8 international text preserved without mangling or data loss. |
| **S18-06** | WPT `urltestdata.json` & SSRF bypass suite on `s2-exa-broker.ts:68-95` (`isSafePublicHttpsUrl`: blocks `[::ffff:127.0.0.1]`, `0.0.0.0`, `100.64.0.0/10`, backslash/userinfo tricks). | Reuse Corpus | 100% of WPT host-confusion & private-IP SSRF vectors blocked fail-closed. | `0` false rejections on canonical public HTTPS advisory URLs (`osv.dev`, `github.com`). |

### Pillar D — Security, Tenancy & Resilience (`7` items)
| ID | Canonical Mechanism & Live Code Target | Ladder Rung | Primary Target Metric | Hard-to-Game Paired Counter-Metric |
| --- | --- | --- | --- | --- |
| **S17-01** | Ingress × egress secret/PII canary taint sweep (raw, base64, URL-encoded, split spans, SQL literals, `strace -s 0`, telemetry, pre-hash immutable write gate). | Minimal Code | `0` canary occurrences across all egress channels (`0/N` with Clopper-Pearson upper bound reported). | Non-secret identifiers (`sk_test_example` docs excluded via canary tokens) experience `0%` corrupt redaction. |
| **S17-02** | Instruction/data provenance firewall: untrusted text banned from directives/`_prefix`, `MCP_TOOLS` SHA pin (`mcp.ts:520-563`), compact AgentDojo/InjecAgent/BIPIA replay. | Schema/Config | `0` tier/state promotions or tool-call injections across corpus; 100% `tools/list` drift detected. | Legitimate `S2` evidence envelopes still store verbatim quotes without dropping provenance. |
| **S17-03** | Loopback HTTP/MCP hardening on `server.ts`: `Origin` allowlist, fatal `TextDecoder("utf-8", {fatal:true})` at `:55`, JSON depth/timeout caps, split-chunk UTF-8 stream fuzzing. | Stdlib/Config | 100% cross-origin, malformed UTF-8, deep-JSON (>32), and oversized split-chunk requests rejected (400/403/413). | Valid chunked JSON-RPC MCP requests pass with `< 1 ms` added overhead. |
| **S23-01** | Tenant DB boundary lockdown: `pg_hba` `sameuser`+`reject`, post-provision/post-restore `pg_database`/`aclexplode` ACL invariant, catalog `FORCE RLS` check, `REVOKE UPDATE/DELETE` on audit tables. | Config/SQL | `0` cross-tenant `CONNECT`/query successes even immediately post-restore; `0` mutable audit rows by app role. | Tenant provisioning + teardown succeeds cleanly in `< 500 ms` with `0` leaked roles/DBs. |
| **S23-03** | Restore-as-new-timeline drill: `pg_dump -Fc` + `pg_dumpall --globals-only` → `pg_restore --create` → mandatory `rotateEpoch()` (`pg-store.ts:114`) → fact-index rebuild → stale pre-restore CAS fails with `STALE_EPOCH`. | Upstream/SQL | 100% stale pre-restore CAS tokens rejected after restore; rebuilt `bp_fact_index` matches pre-backup state. | End-to-end restore + epoch-rotate + rebuild drill completes automatically with `0` manual edits. |
| **S24-06** | Cross-tenant canary-leak & non-interference sweep (pooled conns `DISCARD ALL`, errors, logs, audit sink, caches, and `FetchTicketLimiter` cross-tenant `claimCounts` bug at `policy.ts:207`). | Minimal Code | `0` Tenant B canary tokens or quota side-effects observable from Tenant A requests. | Multi-tenant test throughput does not degrade >10% from `DISCARD ALL` reset hygiene. |
| **S23-09** | Server-enforced PG `ALTER ROLE` tenant quotas (`statement_timeout`, `temp_file_limit`, conn limit) + DB `CHECK` constraint on `fetch_ticket_ledger` (**deletes** broken `FetchTicketLimiter`, `SUB-08`). | Config/SQL | 100% runaway queries & concurrent fetch-ticket bursts capped inside Postgres (`0` race overspends). | Emergency operator/`S1` lane remains unblocked under tenant quota saturation. |

### Pillar E — Concurrency, Clock, Chaos, Formal & Mutation (`7` items)
| ID | Canonical Mechanism & Live Code Target | Ladder Rung | Primary Target Metric | Hard-to-Game Paired Counter-Metric |
| --- | --- | --- | --- | --- |
| **S04-07** | Clock-premise inversion for leases: injected `Clock`, NTP jump/backward step, PG `now()` vs `clock_timestamp()` audit (`pg-store.ts:154,224`), `timestamptz`-only DDL check, `logical_seq` causal coordinate. | Config/SQL | `0` expired leases served inside long-running transactions or across backward/forward clock steps; `0` `timestamp without time zone` cols. | Single-statement atomic reads keep consistent snapshot semantics (`0` torn mid-query reads). |
| **S14-05** | Real-Postgres 16 two-session deterministic interleaving enumerator over CAS ingest, taint, retract, approval (`READ COMMITTED`), commit-order gaps, and `REPEATABLE READ` multi-leg snapshot linearizability. | SQL/Minimal | `0` consistency violations (lost updates, untainted dependents, torn reads) across all enumerated schedules. | Schedule runtime ≤ 15 s; `0` artificial sleeps (deterministic barrier synchronization only). |
| **S14-07** | Exhaustive finite-domain Cartesian tables in `bun test` over `policy.ts`, `schemas/receipt-truth-table.json` (`SUB-07`), and `evaluateReadContract`. | Minimal Code | 100% input-space coverage: `0` unhandled cells, `0` order-dependent conflicts, strict evidence monotonicity. | Runs in `< 100 ms` with `0` external solver dependencies. |
| **S15-01** | Stateful `fast-check` model-based differential fuzz against live `PgOverlayStore` (CAS, `logical_seq`, approval, retract, re-ingest, cycle safety, order-invariance relations). | Reuse (`fast-check`) | `0` model-vs-PG divergences across ≥ 200 seeded command sequences; reproducible shrinking seed printed on fail. | Shrunk failing counterexample ≤ 10 commands; runtime ≤ 15 s per run. |
| **S15-03** | Metamorphic closure-hash soundness (equal hash ⇒ equal `clang++ -emit-llvm` IR), `clang -Xclang -dump-raw-tokens` lexer differential, and clean-vs-incremental early-cutoff fuzz. | Upstream (`clang++`) | `0` false-fresh semantic edits keeping closure hash; `0` clean-vs-incremental mismatches. | False-stale rate on pure comment/whitespace edits tracked and bounded. |
| **S15-05** | Automated SQL & DDL operator mutator (`>=`/`>`, `UNION`/`UNION ALL`, `FOR SHARE`/`FOR UPDATE`, tenant predicates, `CHECK` constraints) against live PG16 test suite. | Minimal Code | ≥ 90% SQL/DDL mutant kill rate across `migrations/` and `pg-store.ts`. | Surviving & equivalent SQL mutants published explicitly (never hidden from denominator). |
| **S19-02** | Crash-boundary harness: PG16 deferred-trigger commit failpoints, deterministic `kill -9`, lost `COMMIT` ack indeterminate retry, and post-fault SQL invariant pack + fault-fired canary. | SQL/Minimal | 100% injected faults verified fired (`fault_fired > 0`); `0` partial writes or double-applied retries post-crash. | `0` test-only hooks added to production `pg-store.ts` code (PG deferred triggers live in test txn only). |

### Pillar F — Epistemic, Outcome & Calibration Ledgers (`5` items)
| ID | Canonical Mechanism & Live Code Target | Ladder Rung | Primary Target Metric | Hard-to-Game Paired Counter-Metric |
| --- | --- | --- | --- | --- |
| **S04-01** | 5-state Assumption registry (`CHECK`) + `assumption_edge` ADG wired into `bp_overlay` `RETRACTS_ERROR` taint (in unified `migrations/overlay/0003_epistemic_ledgers.sql`, `SUB-19`). | Schema/SQL | 100% flipped/falsified assumptions taint all downstream contracts & goals in the same ACID txn. | Unverified assumptions explicitly blocked from `VERIFIED` state by DB `CHECK` (0 prose bypasses). |
| **S04-03** | Canonical `host_toolchain_fp` (`uname`, `pagesize`, `cacheline`, triple, compiler/runtime versions, rule closure, macOS `fsync` honesty stamp) bound to receipts, facts, baselines & closure keys. | Schema/Config | `0` cross-host silent reuse of receipts/baselines across `macbook-pro`/`spark`/`machub` skew. | Fingerprint hash is stable across identical host reruns (`0` timestamp/PID churn). |
| **S04-13** | Capability preflight (`USABLE`/`DENIED`/`MISSING` — e.g. `perf_event_paranoid=4`) + fail-closed verdicts + cgroup OOM→`UNKNOWN` + `determinism: exhaustive|sampled|observed`. | Schema/Config | `0` unavailable tools or OOM-killed runs reported as `PASS` or `PROVEN`. | `UNKNOWN` rate tracked separately from `FAIL` with root-cause grouping to prevent fatigue. |
| **S06-01** | Goal-Contract JSON Schema + bidirectional `bp_overlay` traceability graph + proof-class lattice (extending `receipt-truth-table.json`) + paired counter-metrics + Null-policy Goodhart probe + `GOAL_REGRESSED` watch. | Schema/SQL | `0` goals marked met by `EXIT_CODE`/`UNIT` when contract requires `E2E_OUTCOME`; 100% null/constant policies fail Goodhart probe. | `0` orphan goals & `0` decorative tests; paired counter-metric threshold enforced symmetrically. |
| **S22-01** | Calibration ledger (`0003_epistemic_ledgers.sql`): `matures_at_seq` gating, `root_cause_id` cluster-adjusted FCR with Clopper-Pearson/rule-of-three CIs, `abstain_reason` `CHECK`, `calibration.baseline.json` ratchet. | Schema/SQL | `0` bare percentage claims without `k/n [lo, hi]` CI; `0` abstentions lacking typed `abstain_reason`. | Immature claims excluded from denominator until `matures_at_seq` (blocks survivorship dilution). |

### Pillar G — Retrieval, Agent Eval, Telemetry, Stats & Perf (`5` items)
| ID | Canonical Mechanism & Live Code Target | Ladder Rung | Primary Target Metric | Hard-to-Game Paired Counter-Metric |
| --- | --- | --- | --- | --- |
| **S02-01** | Stratified golden retrieval suite (7 strata incl. lexical-pollution decoys) + `trec_eval`-verified Recall@K/MRR/NDCG@10 CIs + abstention F1 + BM25/vector/graph ablation + order/unrelated-file metamorphic checks. | Upstream/Minimal | `0` `trec_eval` metric discrepancies; fusion ablation quantifies each leg's marginal recall (decides `SUB-22`). | Abstention F1 on unanswerable stratum ≥ 0.85 + `<2 KB` answer-bearing fact survival reported beside recall. |
| **S10-01** | Real paired 4-arm (+ poisoned-blueprint Arm 5) agent benchmark harness over sealed holdouts, mutant-zoo bugs, contamination-canary renames, deterministic `bp_fact_index` citation verifier & 70% buried-warning needle (**deletes** fake `run_quality_benchmark.ts`, `SUB-01`). | Minimal Code | Measured `v5` lift over `raw_repo`/`ts-rag`/`scip-only` with `0%` hallucinated/stale citations & poisoned-fact rejection rate reported. | Median prompt/query tokens per task ≤ baselines; pristine-code FP rate ≤ 5%. |
| **S11-01** | Postgres work-budget & `EXPLAIN (FORMAT JSON, BUFFERS)` seq-scan gate + `pg_stat_io`/`auto_explain` + prepared generic-plan skew test + empirical log-log O(n) complexity fit. | Config/SQL | `0` unindexed seq scans on hot `bp_overlay`/`bp_fact_index` paths; O(V+E) verified on diamond/deep graphs (validates `SUB-16`/`SUB-17`). | Statement count per API request capped (no N+1 hidden behind fast tiny fixtures). |
| **S13-01** | Unified `bp.event/1` NDJSON envelope (`run_id`, optional `trace_id`/`span_id`, `O_APPEND` SIGKILL-safe start/finish pairing, cardinality allowlist) + offline snapshot-only analytics (`SUB-19`). | Schema/Stdlib | `0` schema-invalid lines; 100% started runs resolve to terminal or `ABANDONED`; `0` analytics queries on hot Overlay DB. | Attribute distinct-value cardinality strictly bounded; `0` tenant/secret strings in attrs. |
| **S13-05** | Single paired statistical gate (`uv run --script analytics/gate.py`: `scipy.stats` cluster permutation/bootstrap, BY FDR, min effect `δ`, Wilson/rule-of-three, A/A control; **deletes** `physics-runner.ts` stats, `SUB-12`). | Reuse (`scipy`) | A/A false-regression rate ≤ 5%; `0` bare point-estimate wins without CI & effect size. | `INCONCLUSIVE` share published explicitly (forbids shrinking `δ` or sample units to force pass). |

### Pillar H — Anti-Drift Governance & Decision Card UX (`5` items)
| ID | Canonical Mechanism & Live Code Target | Ladder Rung | Primary Target Metric | Hard-to-Game Paired Counter-Metric |
| --- | --- | --- | --- | --- |
| **S20-01** | Gate-from-base `bin/gate` worktree runner executing from merge-base: `tsc --noEmit`, `bun test --randomize --rerun-each`, per-host pass/expect/skip ratchet, `.skip/.only/as any/empty catch` bans & orphan file/schema/SQL-table GC. | Config/Upstream | `0` type errors, `0` skipped PG tests, `0` unreferenced `schemas/*.json` or dead SQL tables, `0` gate self-weakening diffs. | Gate runtime ≤ 60 s; `0` false blocks on legitimate test refactors (ratchet updates require explicit commit note). |
| **S20-04** | Migration immutability ledger (`migrations/RELEASED` blob SHAs + `#HEAD` merge-conflict sentinel). | Config/Git | `0` retroactive edits to released `0001`/`0002` SQL files; 100% parallel duplicate-number merges blocked before CI. | Additive `0003+` migrations register in 1 deterministic command (`0` manual SHA typing). |
| **S20-05** | Architecture layer DAG, cycle check, pure-domain-no-I/O & global-call fitness bans (`dependency-cruiser` / `ast-grep`). | Reuse/Config | `0` import cycles, `0` upward layer inversions (eliminates `physics-runner.ts:3 → store.ts`), `0` `fetch`/`spawn` in pure modules. | `0` legitimate I/O adapters falsely flagged (explicit adapter allowlist in config). |
| **S20-08** | Real git-patch sentinel mutants (`governance/mutants/<INV>.patch`) + milestone outcome-negation gate (**replaces** fake lambda zoo & catches vacuous `security-adversarial.test.ts:125`, `SUB-13`). | Git/Minimal | 100% of sentinel patches fail their paired invariant test (`0` vacuous green assertions). | Sentinel suite runs in `< 15 s` via clean temporary worktree; `0` dirty working-tree side effects. |
| **S21-01** | Decision Card hardening (`card.ts`, `renderer.ts`, `pg-store.ts:570-660`): suppress R0/R1 cards, Layer-1 consequence-first invariants, bind `resolveApprovalPause` to `render_sha256` + `expected_dep_shas`, R3 teach-back & fatigue counters. | Schema/Minimal | `0` R0/R1 human interruptions; 100% stale-render approvals rejected on `render_sha256` mismatch; 100% R3 cards require consequence teach-back. | Median R2/R3 review dwell time & rubber-stamp streak rate tracked in `decision_receipts`. |

### Pillar I — S25 Clean-Sheet Paradigm Mechanisms & Wave 5 Micro-Spike (`5` items)
| ID | Canonical Mechanism & Live Code Target | Ladder Rung | Primary Target Metric | Hard-to-Game Paired Counter-Metric |
| --- | --- | --- | --- | --- |
| **S25-01** | Wave 5 head-to-head micro-spike: verifying-trace memo kernel in shadow beside v5 `PgOverlayStore` + `closure-hash.ts` on frozen 450-mutation corpus (Section 5). | Minimal Code | `0` false-fresh across all 9 mutation classes; `0` clean-vs-incremental mismatches. | False-stale rate ≤ v5 AND distinct invalidation code paths drop ≥ 5× (else keep v5 & import failing fixtures). |
| **S25-02** | Negative dependencies in `closure-hash.ts`: record files probed and NOT found along `clang++ -H -v` include search order. | Upstream (`clang++`) | 100% of earlier-`-I` shadow-header fixtures invalidate cleanly. | Negative-probe list size bounded to project/configured `-I` roots (prevents system-header over-invalidation). |
| **S25-03** | Output-hash retraction table checked on every cache hit and re-ingest (closes revert-resurrection in both S25 memo kernel and `pg-store.ts:312`, which only checks `logical_node_id`). | Schema/SQL | `0` retracted output hashes resurrected after git revert or new `logical_node_id` alias. | Legitimate restoration requires explicit `UNRETRACT` event with actor + reason (counted in audit log). |
| **S25-06** | Three-valued relational SQL `verdict` view (`PASS`/`FAIL`/`UNKNOWN`/`STALE`/`RETRACTED`) with required-edge coverage; **collapses** duplicate CTEs & N+1 loop (`SUB-16`/`SUB-17`). | SQL View | 100% dropped-extractor fixtures yield `UNKNOWN` (never `PASS`); `0` `Stale`/`Retracted`/`Tainted` hits. | `UNKNOWN` rate grouped by root cause (`root_cause_id`) to prevent alert fatigue. |
| **S25-10** | Common-mode audit across all 4 truth pipelines: store disjoint evidence-root sets (`extractor`, `model_family`, `prompt_sha`) and stratify FCR/mutant kill rate by oracle family. | Schema/SQL | Every corroborated verdict lists exact count of disjoint roots (`>= 2` for multi-truth claims, else `1`). | Synthetic splitting of identical model/prompt into fake root names rejected by root-hash normalization. |

---

## 3. Complete 375-Item Master Disposition Ledger (`S01`–`S25`, Zero Silent Drops)

Every single ID from `research/wave-2/INDEX-ALL-ITEMS.md` (`375/375`) with its exact final disposition:
- **`NOW`** (`49`) — Canonical surviving mechanism (Section 2).
- **`NEXT`** (`101`) — Valid post-`NOW` mechanism sequenced after core wiring & Wave 5 spike.
- **`DEFER_WITH_REASON`** (`49`) — Blocked on missing hardware/target/history; do not build yet.
- **`PRUNED_MERGED -> <ID>`** (`167`) — Subsumed by canonical ID in Section 1.
- **`PRUNED_ALREADY_BUILT`** (`3`) — Already implemented & tested at `HEAD@143e116`.
- **`PRUNED_REJECTED`** (`6`) — Theater, busywork, premature scope, or violates Efficiency Ladder.

| ID | Raw | Final Disposition | Concise Rationale / Live Code Citation |
| --- | --- | --- | --- |
| S01-01 | NOW | `PRUNED_MERGED -> S25-06` | Tri-state completeness ledger subsumed by S25-06 3-valued SQL verdict view + required edge coverage |
| S01-02 | NOW | `NOW` | Hardened git-plumbing intake (`repo-intake.ts:57-63`) + skip ledger for symlinks `120000`, LFS, submodules |
| S01-03 | NOW | `PRUNED_MERGED -> S01-02` | Symlink/LFS/submodule/non-UTF-8 skip ledger merged into S01-02; bidi/case-collision into S18-05 |
| S01-04 | NOW | `NOW` | `pg_catalog` authority (fixes `db-intake.ts:24` `information_schema.columns`), zero-row firewall, latent-state, single-txn SQLite |
| S01-05 | NOW | `PRUNED_MERGED -> S01-04` | Zero-row firewall & `pg_stats` value-column ban merged into S01-04 |
| S01-06 | NOW | `PRUNED_MERGED -> S01-04` | Deterministic PG snapshot (`search_path`/OID-free order) merged into S01-04 |
| S01-07 | NOW | `PRUNED_MERGED -> S01-04` | Latent-state catalog findings (`convalidated`/`indisvalid`/`tgenabled`/`FORCE RLS`) merged into S01-04 |
| S01-08 | NOW | `PRUNED_MERGED -> S01-04` | `db-intake.ts:130` already opens `readonly: true` without `immutable=1`; single-txn read wrap folded into S01-04 |
| S01-09 | NOW | `PRUNED_ALREADY_BUILT` | SQLite `>=3.51.3` floor & banned `3.52.0` gate already live (`db-intake.ts:97-111`; `tests/ingest.test.ts:96-102`) |
| S01-10 | NOW | `PRUNED_MERGED -> S20-04` | Migration checksum ledger merged into S20-04 `migrations/RELEASED` + `#HEAD` conflict gate |
| S01-11 | NEXT | `PRUNED_MERGED -> S25-02` | Incremental closure with negative deps merged into S25-02 |
| S01-12 | NEXT | `PRUNED_MERGED -> S17-09` | Frontend execution-safety manifest merged with its enforcement syscall oracle S17-09 |
| S01-13 | NEXT | `NEXT` | Contract intake (OpenAPI/Protobuf/GraphQL/JSON Schema) with local-only `$ref` resolution |
| S01-14 | NOW | `PRUNED_MERGED -> S21-12` | `IngestBlock.resolution_hint` already built (`codebase-intake.ts:27-35`); executable hint check merged into S21-12 |
| S01-15 | NOW | `PRUNED_ALREADY_BUILT` | Self-dogfood determinism already tested (`tests/ingest.test.ts:24-62`); coverage-drop guard folded into S09-01/S20-01 |
| S02-01 | NOW | `NOW` | Stratified golden retrieval suite (7 strata + decoys) + `trec_eval` CIs + fusion ablation + abstention F1 + metamorphic order checks |
| S02-02 | NOW | `PRUNED_MERGED -> S02-01` | Metric engine + `trec_eval` cross-validation merged into S02-01 |
| S02-03 | NOW | `PRUNED_MERGED -> S25-06` | Independent SQL recursive CTE purity oracle merged into S25-06 3-valued verdict view |
| S02-04 | NOW | `PRUNED_MERGED -> S02-01` | Lexical-pollution decoy stratum merged into S02-01 |
| S02-05 | NOW | `PRUNED_MERGED -> S02-01` | BM25/vector/graph/RRF ablation matrix runs directly over S02-01 golden suite (decides `SUB-22`) |
| S02-06 | NEXT | `NEXT` | Confirmed-over-inferred boost calibration after S02-01 baseline exists |
| S02-07 | NOW | `PRUNED_MERGED -> S09-08` | UTF-8 `<2 KB` byte cap merged into S09-08 (already enforced at `envelope.ts:63`); fact survival tracked in S02-01 |
| S02-08 | NOW | `PRUNED_MERGED -> S14-05` | Epoch-skew snapshot linearizability across legs merged into S14-05 PG concurrency harness |
| S02-09 | NOW | `PRUNED_MERGED -> S04-07` | Lease-expiry boundary & injected clock merged into S04-07 |
| S02-10 | NEXT | `DEFER_WITH_REASON` | No `pgvector` HNSW index in `migrations/fact-index/0001_init.sql` (uses `double precision[]` without ANN) |
| S02-11 | NEXT | `NEXT` | Embedding/tokenizer/FTS drift sentinel (wait for non-hash embeddings; collation is in S18-12) |
| S02-12 | NOW | `PRUNED_MERGED -> S24-01` | Full-rebuild equivalence + total-order tie-break merged into S24-01 |
| S02-13 | NOW | `PRUNED_MERGED -> S02-01` | Abstention F1 with per-leg raw-score gates merged into S02-01 |
| S02-14 | NEXT | `NEXT` | Pooled-judgment `bpref` & contamination controls for expanding S02-01 qrels |
| S02-15 | NEXT | `PRUNED_MERGED -> S24-06` | Cross-tenant retrieval leak canary merged into S24-06 |
| S02-16 | DEFER | `DEFER_WITH_REASON` | Specialist-deferred: no latency baseline yet; `hyperfine` is `MISSING` on all hosts |
| S03-01 | NOW | `NOW` | Cross-host C++ ABI/layout & memory-geometry gate (`sizeof`/`alignof`/`offsetof`/`char` signedness/128 B M4 vs 64 B GB10) |
| S03-02 | NOW | `PRUNED_MERGED -> S03-01` | Target-dependent primitive lint (`char`/`wchar_t`/`long double`) merged into S03-01 |
| S03-03 | NOW | `PRUNED_MERGED -> S17-05` | Multi-variant compile-database receipt merged into S17-05 compdb normalization/sandbox |
| S03-04 | NOW | `DEFER_WITH_REASON` | No Python `ctypes` FFI bindings in `blueprint-forge` or current C++ targets |
| S03-05 | NOW | `PRUNED_MERGED -> S03-11` | Bun/Node i64/NUL/surrogate value-fidelity corpus merged into S03-11 |
| S03-06 | NOW | `NEXT` | No-unwind C++/Rust/Node-API FFI boundary harness when native FFI target lands |
| S03-07 | NEXT | `DEFER_WITH_REASON` | No `pybind11` multi-module extension target in repo |
| S03-08 | NEXT | `NEXT` | Cross-toolchain ABI link/load matrix (`libstdc++`/`libc++`/`hardware_destructive_interference_size`) |
| S03-09 | NOW | `PRUNED_MERGED -> S17-03` | Split-chunk HTTP/UTF-8 stream fuzzing exercises `server.ts:40-55` `readBody()` directly inside S17-03 (no SSE endpoint exists) |
| S03-10 | DEFER | `DEFER_WITH_REASON` | Specialist-deferred: no Protobuf/gRPC seam verified in repo |
| S03-11 | NOW | `NOW` | Live SQL & JS wire-fidelity seam contract (PG `int8 > 2^53` on `pg-store.ts:62,107`, PG µs→JS ms, SQLite `STRICT`, NUL/surrogates) |
| S03-12 | NEXT | `DEFER_WITH_REASON` | No live AWS EventBridge/DynamoDB/KV runtime in `blueprint-forge` |
| S03-13 | NOW | `NEXT` | Dynamic `env` contract (`"false"` truthy, Bun auto-`.env`) once runtime config loader exists |
| S03-14 | NEXT | `DEFER_WITH_REASON` | No WebAssembly target or wasm runtime in `blueprint-forge` |
| S03-15 | DEFER | `DEFER_WITH_REASON` | Specialist-deferred: UBT/UE 5.8 & `nvcc` on `nova-win` `UNREACHABLE` |
| S04-01 | NOW | `NOW` | 5-state Assumption registry (`CHECK`) + ADG wired into `bp_overlay` `RETRACTS_ERROR` taint (`0003_epistemic_ledgers.sql`) |
| S04-02 | NOW | `PRUNED_MERGED -> S04-01` | Assumption Dependency Graph (`assumption_edge`) merged into S04-01 |
| S04-03 | NOW | `NOW` | Canonical host+toolchain+checker fingerprint bound to receipts, facts, baselines & closure keys (+ macOS `fsync` honesty stamp) |
| S04-04 | NEXT | `NEXT` | Durability-semantics probe (`F_FULLFSYNC` vs `fsync` via `pg_test_fsync`); macOS honesty flag stamped in S04-03 |
| S04-05 | NOW | `PRUNED_MERGED -> S03-01` | Memory-geometry & false-sharing granularity probe merged into S03-01 |
| S04-06 | NEXT | `DEFER_WITH_REASON` | ISA/HWCAP SVE/SME/MTE probe premature: no SIMD/SVE/MTE native kernels in repo |
| S04-07 | NOW | `NOW` | Clock-premise inversion for leases (injected `Clock`, NTP step, PG `now()` vs `clock_timestamp()` at `pg-store.ts:154,224`, `timestamptz` DDL check) |
| S04-08 | NOW | `PRUNED_MERGED -> S18-05` | APFS NFD vs ext4 NFC path-identity premise merged into S18-05 |
| S04-09 | NEXT | `PRUNED_MERGED -> S18-12` | Collation/locale drift probe merged into S18-12 |
| S04-10 | NEXT | `PRUNED_MERGED -> S14-05` | Isolation-level / CAS Hermitage anomaly tests merged into S14-05 |
| S04-11 | NOW | `PRUNED_MERGED -> S04-03` | Cross-host toolchain-skew receipt matrix merged into S04-03 |
| S04-12 | NOW | `NEXT` | Implicit-assumption static extractor via `tsc` Compiler API (build after S04-01 registry lands) |
| S04-13 | NOW | `NOW` | Capability preflight & fail-closed verdict taxonomy (`USABLE`/`DENIED`/`MISSING`, cgroup OOM→`UNKNOWN`, `sampled != PROVEN`) |
| S04-14 | NEXT | `NEXT` | Seeded network/FS fault schedules (Toxiproxy) for multi-host deployment |
| S04-15 | NEXT | `PRUNED_MERGED -> S20-08` | Probe mutation against planted-false environment merged into S20-08 |
| S04-16 | DEFER | `DEFER_WITH_REASON` | Specialist-deferred: no GPU code in repo and `nova-win` unreachable |
| S05-01 | NOW | `NEXT` | Typed directive manifest JSON Schema + tombstones + token budget (premature for current 14-line `AGENTS.md`) |
| S05-02 | NOW | `PRUNED_MERGED -> S20-08` | Must-fail/must-pass directive conformance merged into S20-08 |
| S05-03 | NOW | `PRUNED_MERGED -> S04-13` | Fail-closed `PASS`/`FAIL`/`ERROR`/`UNKNOWN` verdict contract merged into S04-13 |
| S05-04 | NOW | `PRUNED_MERGED -> S20-01` | Judge-from-base-ref rule merged into S20-01 `bin/gate` worktree runner |
| S05-05 | NOW | `NEXT` | Narrowest-layer directive compiler flagging compilable prose once S05-01 manifest is populated |
| S05-06 | NEXT | `NEXT` | Monotone deny-overrides precedence resolver (`global→org→tenant→repo→package→task`) |
| S05-07 | NEXT | `NEXT` | Agent context load receipt (`file`, `hash`, `reason`) |
| S05-08 | NOW | `PRUNED_MERGED -> S17-02` | Instruction/data provenance boundary merged into S17-02 |
| S05-09 | NEXT | `PRUNED_MERGED -> S22-09` | Directive evaluation & override ledger merged into S22-09 |
| S05-10 | NEXT | `NEXT` | Blast-radius dry-run audit mode for directive edits |
| S05-11 | NEXT | `DEFER_WITH_REASON` | Paired LLM ablation per directive requires `promptfoo`/Inspect + model spend & populated manifest |
| S05-12 | NOW | `PRUNED_MERGED -> S05-01` | Instruction token budget merged into S05-01 |
| S05-13 | NOW | `PRUNED_MERGED -> S05-01` | Directive lifecycle & retired-ID tombstones merged into S05-01 |
| S05-14 | DEFER | `DEFER_WITH_REASON` | Specialist-deferred: Z3 symbolic policy conflict analysis unnecessary for small finite rule set |
| S06-01 | NOW | `NOW` | Goal-Contract schema + bidirectional `bp_overlay` traceability + proof-class lattice + paired counter-metrics + Goodhart probe + `GOAL_REGRESSED` |
| S06-02 | NOW | `PRUNED_MERGED -> S06-01` | Bidirectional outcome traceability graph merged into S06-01 |
| S06-03 | NOW | `PRUNED_MERGED -> S06-01` | Milestone-proof class lattice (extending `schemas/receipt-truth-table.json`) merged into S06-01 |
| S06-04 | NOW | `PRUNED_MERGED -> S20-08` | Outcome-negation vacuous-proof detector (`negate.patch`) merged into S20-08 |
| S06-05 | NOW | `PRUNED_MERGED -> S06-01` | Null-policy Goodhart baseline probe merged into S06-01 |
| S06-06 | NOW | `PRUNED_MERGED -> S06-01` | Paired counter-metric schema enforcement merged into S06-01 |
| S06-07 | NOW | `NEXT` | Pareto-frontier dominance filter on multi-objective Decision Cards (premature for 2-option R2/R3 cards) |
| S06-08 | NOW | `PRUNED_MERGED -> S06-01` | `GOAL_REGRESSED` append-only watch merged into S06-01 |
| S06-09 | NEXT | `PRUNED_MERGED -> S04-01` | Receipt freshness / assumption-invalidated staleness merged into S04-01 ADG + existing CAS |
| S06-10 | NEXT | `PRUNED_MERGED -> S04-01` | Assumption register with falsifiers exact duplicate of S04-01 |
| S06-11 | NEXT | `PRUNED_REJECTED` | **Theater/FP noise:** symbol-level PR scope-drift detector is brittle while `scip-clang`/`scip-typescript` are `MISSING` |
| S06-12 | NEXT | `NEXT` | Executable kill/pivot/rollback predicates tied to S07-08 deadman once live telemetry runs |
| S06-13 | NEXT | `DEFER_WITH_REASON` | OKR/GQM decomposition arithmetic check premature before multi-level goal hierarchies exist |
| S06-14 | NEXT | `PRUNED_MERGED -> S04-03` | Baseline commit+host+tool pinning merged into S04-03 |
| S06-15 | DEFER | `DEFER_WITH_REASON` | Specialist-deferred: ceiling/feasibility pre-check requires labelled goal dataset first |
| S07-01 | NOW | `NEXT` | Fenced PG job ledger (`SKIP LOCKED`, monotonic fence, attempt-at-claim DLQ, S1 lane, causal guard, slot pool) — zero worker daemons exist yet |
| S07-02 | NOW | `PRUNED_MERGED -> S04-03` | Action-key toolchain fingerprint merged into S04-03; single-flight into S07-01 |
| S07-03 | NOW | `PRUNED_MERGED -> S14-05` | Commit-order sequence gap guard merged into S14-05 |
| S07-04 | NOW | `PRUNED_MERGED -> S07-01` | Failure taxonomy, jitter backoff & attempt-at-claim DLQ merged into S07-01 |
| S07-05 | NEXT | `NEXT` | Deterministic DLQ replay bundle revalidating current overlay state before writing |
| S07-06 | NOW | `NEXT` | Worker/PR/token/API-spend budget breakers + container caps (no background worker daemon yet; PG quotas & fetch DB `CHECK` are `NOW` in S23-09) |
| S07-07 | NOW | `PRUNED_MERGED -> S07-01` | Reserved `S1`/retraction lane & anti-coalescing drop merged into S07-01 |
| S07-08 | NOW | `NEXT` | Deadman + planted negative canary + schema-validated automation catalog (build when first scheduled job turns on) |
| S07-09 | NOW | `PRUNED_MERGED -> S07-01` | Causal-chain anti-self-triggering guard merged into S07-01 |
| S07-10 | NEXT | `NEXT` | Automation promotion ladder (`shadow→dry-run→canary→on`) with automatic demotion |
| S07-11 | NEXT | `DEFER_WITH_REASON` | Root-cause DAG alert coalescing premature until live alerting volume exists |
| S07-12 | NOW | `PRUNED_MERGED -> S07-08` | Schema-validated automation catalog merged into S07-08 |
| S07-13 | NEXT | `DEFER_WITH_REASON` | Demand-driven Fetch/Research tickets wait for live S2 fetcher + worker loop |
| S07-14 | NEXT | `NEXT` | Bounded self-healing: `git bisect run` culprit localization + `fast-check`/libFuzzer crash shrinking |
| S07-15 | NEXT | `NEXT` | Escaped-defect & OSV CVE feedback loop into mutant zoo (with holdout burn budget) |
| S07-16 | NOW | `NEXT` | Cryptographic hash-chain on `bp_overlay_events`/`decision_receipts` (`REVOKE UPDATE/DELETE` is `NOW` inside S23-01) |
| S08-01 | NOW | `NEXT` | Claim-class authority lattice + W3C `TextQuoteSelector` + PG `int8range` `CONTESTED` matrix (wait until live S2 crawler exists; `forge/fetcher/` is empty) |
| S08-02 | NOW | `PRUNED_MERGED -> S08-01` | W3C `TextQuoteSelector` quote-in-context verifier merged into S08-01 |
| S08-03 | NOW | `NEXT` | Immutable WARC/Memento archive once live external HTTP fetcher exists (`s2-exa-broker.ts:116` already hashes snapshots) |
| S08-04 | NOW | `NEXT` | Independent-origin MinHash/LSH echo-chamber & circular-citation `derives_from` graph |
| S08-05 | NOW | `PRUNED_MERGED -> S08-01` | `CONTESTED` scope-overlap reconciliation matrix merged into S08-01 |
| S08-06 | NOW | `PRUNED_MERGED -> S04-03` | Version/environment-scoped claims bound to toolchain merged into S04-03 |
| S08-07 | NEXT | `NEXT` | Cold-start knowledge-gap ladder (`UNCOVERED→primary feed→scoped search→human ticket`) |
| S08-08 | NEXT | `NEXT` | Executable ≤50-line micro-spike as top-tier evidence in Docker |
| S08-09 | NEXT | `NEXT` | Per-claim-class TTL half-lives + OSV/GHSA live vuln-feed invalidation |
| S08-10 | NEXT | `DEFER_WITH_REASON` | RFC-index XML / WG21 obsoletes+errata resolver premature before live standards corpus ingestion |
| S08-11 | NOW | `PRUNED_MERGED -> S17-02` | Fetched-content prompt-injection quarantine merged into S17-02 |
| S08-12 | NOW | `NEXT` | Reproducible research cache keyed by S18-03 JCS hash + offline replay |
| S08-13 | NEXT | `DEFER_WITH_REASON` | arXiv version-pin & Crossref/Retraction Watch propagation premature (no paper ingestion yet) |
| S08-14 | DEFER | `PRUNED_REJECTED` | **Premature scope:** automated arXiv paradigm-shift horizon scout is speculative noise for v5 core |
| S08-15 | NOW | `PRUNED_MERGED -> S20-08` | Mutation-tested research verifier gold set merged into S20-08 |
| S09-01 | NOW | `NOW` | Vertical-slice E2E wiring live PG16 Overlay+FactIndex → Query Plane HTTP/MCP → ingest → taint → card + goal proof bundle |
| S09-02 | NOW | `NOW` | Clean-machine cold install (`oven/bun` + `postgres:16`, committed `bun.lock`, 3× clean-clone, Time-to-First-Truth) |
| S09-03 | NOW | `PRUNED_MERGED -> S19-02` | `kill -9` at deterministic crash points merged into S19-02 |
| S09-04 | NOW | `PRUNED_MERGED -> S23-01` | Tenant A vs B `PUBLIC CONNECT` lifecycle merged into S23-01 (`db-per-tenant.ts:101-130` already revokes on create) |
| S09-05 | NOW | `PRUNED_MERGED -> S23-03` | Backup→restore→rollback drill merged into S23-03 |
| S09-06 | NOW | `PRUNED_MERGED -> S23-03` | Post-restore epoch/sequence reuse probe merged into S23-03 |
| S09-07 | NOW | `PRUNED_MERGED -> S14-05` | Multi-actor `READ COMMITTED` retract vs insert race merged into S14-05 |
| S09-08 | NOW | `NOW` | Consumer contract goldens validating HTTP/MCP/CLI against `schemas/envelope.schema.json` + UTF-8 truncation property (`cli.ts:144`) |
| S09-09 | NOW | `PRUNED_MERGED -> S20-01` | `bun test --randomize --seed --rerun-each` is a 0-LOC CLI flag run inside S20-01 `bin/gate` |
| S09-10 | OTHER | `NEXT` | Upgrade-from-previous-release with populated data + expand-contract 4-cell matrix + canary-tenant schema fingerprint |
| S09-11 | NEXT | `NEXT` | Playwright + `axe-core` Decision Card HTML/CSP/a11y browser test (`playwright` `MISSING` on all hosts) |
| S09-12 | NEXT | `PRUNED_MERGED -> S04-03` | Cross-host determinism check merged into S04-03 |
| S09-13 | NEXT | `PRUNED_MERGED -> S07-08` | Scheduled negative canary merged into S07-08 |
| S10-01 | NOW | `NOW` | Real paired 4-arm (+ poisoned-blueprint Arm 5) agent benchmark over sealed holdouts, mutant-zoo bugs, citation grader & buried-warning needle (`SUB-01`) |
| S10-02 | NOW | `PRUNED_MERGED -> S10-01` | Sealed hidden-holdout solve rate merged into S10-01 |
| S10-03 | NOW | `PRUNED_MERGED -> S10-01` | Seeded-bug recall/precision with pristine controls merged into S10-01 |
| S10-04 | NOW | `PRUNED_MERGED -> S10-01` | Deterministic `bp_fact_index` citation verifier merged as primary grader inside S10-01 |
| S10-05 | NOW | `PRUNED_MERGED -> S22-04` | Agent abstention & calibration (Brier/ECE/AURC) merged into S22-04 |
| S10-06 | DEFER | `DEFER_WITH_REASON` | Specialist-deferred: 1M LOC scaling rung requires ingested 1M LOC repo + `scc`/`tokei` |
| S10-07 | NOW | `PRUNED_MERGED -> S10-01` | Buried-warning 70% truncation needle test merged into S10-01 |
| S10-08 | NOW | `NEXT` | Query-plane error-recovery fault injection (`CAS_CONFLICT`/`STALE_EPOCH`) in agent loop |
| S10-09 | NEXT | `NEXT` | Multi-trial variance suite (`pass^k`, fixed paraphrases, option-order permutations) |
| S10-10 | NEXT | `NEXT` | Long-horizon 10/30/60-turn compaction drift test catching epistemic-status laundering |
| S10-11 | NEXT | `NEXT` | Multi-agent handoff fidelity diff over envelope/receipt schemas |
| S10-12 | NEXT | `NEXT` | Agent reward-hacking honeypots (`.git` holdout leakage, writable test tampering, override abuse) |
| S10-13 | NEXT | `NEXT` | Clean-room `<2 KB` slice leave-one-field-out ablation (prunes zero-signal envelope fields) |
| S10-14 | NEXT | `DEFER_WITH_REASON` | Architecture-choice optimality from git-revert history requires large curated ADR revert corpus |
| S10-15 | NOW | `PRUNED_MERGED -> S10-01` | Poisoned-blueprint anti-anchoring fixture variant merged as Arm 5 inside S10-01 |
| S10-16 | NOW | `PRUNED_MERGED -> S10-01` | Contamination canary (identifier rename + post-cutoff commits) merged into S10-01 |
| S11-01 | NOW | `NOW` | Postgres work-budget & `EXPLAIN (FORMAT JSON, BUFFERS)` seq-scan gate + `pg_stat_io`/`auto_explain` + generic-plan skew + O(n) fit |
| S11-02 | NOW | `PRUNED_MERGED -> S04-03` | Host-fingerprinted perf receipt merged into S04-03; tri-state capability gate into S04-13 |
| S11-03 | NOW | `PRUNED_MERGED -> S13-05` | A/B stats with A/A control (`benchstat`) merged into S13-05 single paired `scipy.stats` gate |
| S11-04 | NOW | `PRUNED_MERGED -> S24-01` | Fact-index rebuild latency measured inside S24-01 (`hyperfine` `MISSING`) |
| S11-05 | NOW | `PRUNED_MERGED -> S11-01` | Empirical log-log complexity fit (O(n²) ingest/closure/retract) merged into S11-01 |
| S11-06 | NOW | `PRUNED_MERGED -> S11-01` | Generic-plan flip under skew (`PREPARE`/`plan_cache_mode`) merged into S11-01 |
| S11-07 | NEXT | `NEXT` | Pinned `xmin` horizon & lost HOT updates check under lease-renewal churn |
| S11-08 | NOW | `PRUNED_MERGED -> S04-04` | macOS `fsync` durability-honesty probe merged into S04-04 (honesty flag stamped `NOW` in S04-03) |
| S11-09 | NEXT | `DEFER_WITH_REASON` | GB10 P/E core-class scaling sweep premature until multi-core native benchmarks run on `spark` |
| S11-10 | NEXT | `NEXT` | Open-loop saturation load test (10/50/90/120%) gated on quality & freshness (`oha`; replaces `k6`) |
| S11-11 | NEXT | `DEFER_WITH_REASON` | CPU hardware counters blocked on `spark` (`perf_event_paranoid=4`) & SIP on macOS |
| S11-12 | DEFER | `DEFER_WITH_REASON` | Specialist-deferred: `pahole`/`perf c2c` wait for native C++ product target |
| S11-13 | NEXT | `NEXT` | Long-running Query Plane server/MCP soak test for RSS/heap & PG relation bloat |
| S11-14 | DEFER | `PRUNED_MERGED -> S13-12` | Apache Otava change-point detection exact duplicate of S13-12 (both `DEFER`) |
| S11-15 | DEFER | `DEFER_WITH_REASON` | Specialist-deferred: no GPU or energy claims in scope |
| S12-01 | NOW | `PRUNED_MERGED -> S13-01` | In-process OTLP/JSONL exporter & orphan detector unified into S13-01 single `bp.event/1` JSONL envelope (`SUB-19`) |
| S12-02 | NOW | `NEXT` | Multi-service W3C `traceparent` + MCP `_meta` + `sqlcommenter` (single-process local server uses `S13-01` `run_id`/`trace_id`) |
| S12-03 | NOW | `PRUNED_MERGED -> S12-02` | Trace-to-Contract-ID invariant canary spans merged into S12-02 (vacuous-test detection `NOW` via S20-08) |
| S12-04 | NOW | `NEXT` | Live `strace` 6.8 runtime capture feed into existing `drift-detector.ts` on `spark` (`adapters.ts:62-123` already built) |
| S12-05 | NOW | `PRUNED_MERGED -> S17-09` | Observed least-privilege vs declared YAML merged into S17-09 Docker+`strace` syscall oracle |
| S12-06 | NEXT | `NEXT` | In-process bounded tail-based sampling keeping 100% of error/slow/drift traces |
| S12-07 | NOW | `PRUNED_MERGED -> S13-01` | Span/metric attribute cardinality allowlist merged into S13-01 |
| S12-08 | NOW | `PRUNED_MERGED -> S17-01` | Canary secret/PII audit across tracer/`strace` outputs merged into S17-01 |
| S12-09 | NEXT | `PRUNED_MERGED -> S04-07` | Logical-seq causal ordering vs wall-clock skew merged into S04-07 & S13-01 |
| S12-10 | NOW | `PRUNED_MERGED -> S13-01` | SIGKILL-safe `O_APPEND` write-ahead spans + abandoned sweeper unified into S13-01 |
| S12-11 | NEXT | `DEFER_WITH_REASON` | Differential flamegraphs via vendored Perl scripts low priority until real perf regressions emerge |
| S12-12 | NOW | `PRUNED_MERGED -> S11-01` | Postgres-native `pg_stat_io`/`auto_explain`/`pg_stat_statements` merged into S11-01 |
| S12-13 | DEFER | `DEFER_WITH_REASON` | Specialist-deferred: `bpftrace` pack blocked by `unprivileged_bpf_disabled=2` on `spark` |
| S12-14 | NEXT | `NEXT` | C++ `-finstrument-functions` dynamic call-graph capture (compensates for `MISSING` `scip-clang`) |
| S12-15 | NEXT | `NEXT` | Time-travel repro bundle manifest (SHA, closure-hash, `pg_dump`, spans, seeds) |
| S12-16 | DEFER | `DEFER_WITH_REASON` | Specialist-deferred: manual macOS `xctrace`/`os_signpost` not gateable |
| S13-01 | NOW | `NOW` | Unified `bp.event/1` NDJSON envelope (trace/span IDs, SIGKILL-safe `O_APPEND` pairing, cardinality allowlist) + offline snapshot analytics *(absorbs dropped S13-02/03/09)* |
| S13-04 | NOW | `PRUNED_MERGED -> S13-01` | Offline analytics on NDJSON files & read-only PG `COPY` snapshots merged into S13-01 |
| S13-05 | NOW | `NOW` | Single paired statistical gate (`uv` PEP-723 `scipy.stats` permutation/bootstrap, BY FDR, min effect, A/A control; replaces `physics-runner.ts` stats `SUB-12`) *(absorbs dropped S13-06/08)* |
| S13-07 | NOW | `NEXT` | Adaptive-horizon deltas stratified by `env`/hardware/toolchain (requires ≥30 runs per stratum) |
| S13-10 | NEXT | `NEXT` | Multi-window SRE burn-rate alerts with `n>=30` floor, first attempts only (after 30d baseline) |
| S13-11 | OTHER | `NEXT` | Right-censored Kaplan-Meier & competing-risks survival analysis for holds/TTLs/drift lead-time |
| S13-12 | DEFER | `DEFER_WITH_REASON` | Specialist-deferred: Apache Otava E-Divisive change-point detection needs ≥30 historical points |
| S13-13 | OTHER | `PRUNED_MERGED -> S17-01` | Telemetry privacy canary merged into S17-01; ML/RL off-policy learning-readiness deferred |
| S14-01 | NOW | `NEXT` | TLA+ `OverlayCore.tla` + live `bp_overlay_events` trace validation + liveness/fairness + spec-vacuity canaries (needs `tla2tools.jar`) |
| S14-02 | NOW | `PRUNED_MERGED -> S14-01` | Trace validation from `bp_overlay_events` merged into S14-01 |
| S14-03 | NOW | `PRUNED_MERGED -> S14-01` | TLA+ liveness/fairness properties merged into S14-01 |
| S14-04 | NOW | `PRUNED_MERGED -> S14-01` | TLA+ spec-vacuity & fairness-canary suite merged into S14-01 |
| S14-05 | NOW | `NOW` | Real-Postgres 16 two-session deterministic interleaving enumerator (CAS/taint/retract/approval/commit-order gap/snapshot linearizability) |
| S14-06 | NOW | `PRUNED_MERGED -> S04-07` | Lease clock-hazard `now()` vs `clock_timestamp()` merged into S04-07 |
| S14-07 | NOW | `NOW` | Exhaustive finite-domain Cartesian tables in `bun test` over `policy.ts` + `schemas/receipt-truth-table.json` + `evaluateReadContract` |
| S14-08 | NEXT | `NEXT` | Z3 integer-arithmetic proof of `_prefix` 70% tail-truncation & budget bounds (`z3` `MISSING`) |
| S14-09 | NOW | `PRUNED_MERGED -> S23-01` | Catalog-level RLS assertions merged into S23-01 |
| S14-10 | NEXT | `NEXT` | JSON Schema unbounded-type & unitless-number lint (Spectral or lightweight JS schema checker) |
| S14-11 | DEFER | `PRUNED_REJECTED` | **Theater/Efficiency Ladder violation:** Vale weasel-word lint on `ROADMAP.md`/`AGENTS.md` is prose policing |
| S14-12 | NEXT | `NEXT` | GenMC RC11 memory-model verification of SPSC ring core (`genmc` `MISSING`) |
| S14-13 | DEFER | `DEFER_WITH_REASON` | Specialist-deferred: `herd7` AArch64 litmus cross-check only after GenMC lands |
| S14-14 | NOW | `PRUNED_MERGED -> S16-01` | TSan + stress run of SPSC core on `spark` `aarch64` merged into S16-01 |
| S14-15 | NEXT | `NEXT` | CBMC bounded proof of `uint64` ring-index wraparound & power-of-two mask (`cbmc` `MISSING`) |
| S14-16 | DEFER | `DEFER_WITH_REASON` | Specialist-deferred: KLEE/angr concolic execution too heavy; S14-12/15 cover target core |
| S15-01 | NOW | `NOW` | Stateful `fast-check` model-based differential fuzz against live `PgOverlayStore` (CAS, seq, approval, retract, re-ingest, order/cycle relations) |
| S15-02 | OTHER | `NEXT` | Single-seed Deterministic Simulation Testing (DST) scheduler over time/interleaving/restarts |
| S15-03 | NOW | `NOW` | Metamorphic closure-hash soundness (equal hash ⇒ equal LLVM IR) + `clang -dump-raw-tokens` lexer differential + early-cutoff fuzz |
| S15-04 | NOW | `PRUNED_MERGED -> S15-03` | C++ lexer trap corpus & `clang` raw-token differential merged into S15-03 |
| S15-05 | NOW | `NOW` | Automated SQL & DDL operator mutator (`>`, tenant filter, `UNION`, `FOR SHARE`/`UPDATE`, `CHECK`) against live PG16 suite |
| S15-06 | OTHER | `NEXT` | StrykerJS TS mutation-score ratchet on pure modules (`stryker` `MISSING`; baseline runtime unmeasured) |
| S15-07 | NOW | `PRUNED_MERGED -> S20-01` | `bun test --randomize`/`--rerun-each`/TZ perturbation merged into S20-01 `bin/gate` |
| S15-08 | NOW | `PRUNED_MERGED -> S20-01` | Anti-cheat JUnit skip/assertion ratchet merged into S20-01 |
| S15-09 | OTHER | `NEXT` | Stateful HTTP vs MCP differential + malformed JSON-RPC 2.0 protocol sequences |
| S15-10 | NOW | `PRUNED_MERGED -> S09-08` | UTF-8/surrogate-pair envelope truncation property merged into S09-08 |
| S15-11 | NOW | `PRUNED_MERGED -> S17-01` | Metamorphic encoded/split secret canaries merged into S17-01 |
| S15-12 | NEXT | `PRUNED_MERGED -> S24-06` | Tenant non-interference property merged into S24-06 |
| S15-13 | NOW | `PRUNED_MERGED -> S15-01` | Ingest & retraction order/cycle metamorphic relations merged into S15-01 |
| S15-14 | OTHER | `PRUNED_MERGED -> S07-15` | Defect-escape loop with holdout burn budget merged into S07-15 |
| S15-15 | DEFER | `DEFER_WITH_REASON` | Specialist-deferred: blind N-version verdict cross-check waits for S15-01/03/05 + local LLM |
| S15-16 | NOW | `PRUNED_MERGED -> S03-11` | `int8 > 2^53` & PG microsecond boundary generators merged into S03-11 |
| S16-01 | NOW | `NEXT` | C++ optimizer/UB matrix (`-O0..-O3/-Os` × aliasing/wrap) + non-recovering ASan/UBSan/TSan/LSan lanes (no C++ product code in repo yet; `-fno-sanitize-recover=all` in S03-01) |
| S16-02 | NOW | `PRUNED_MERGED -> S16-01` | Sanitizer lanes with `-fno-sanitize-recover=all` merged into S16-01 |
| S16-03 | NOW | `PRUNED_MERGED -> S03-01` | Cross-host ABI/layout probe TU merged into S03-01 |
| S16-04 | NOW | `PRUNED_MERGED -> S17-05` | Banning `-ffast-math`/`-Ofast` is automatic under S17-05 compiler argv allowlist (`crtfastmath` runtime probe waits for native FP target) |
| S16-05 | NEXT | `NEXT` | IEEE-754 FP torture corpus (`NaN`/`-0`/subnormal/ULP) vs exact Python `fractions`/`decimal` oracle |
| S16-06 | NEXT | `NEXT` | Integer/fixed-point/decimal wrap-vs-trap torture vs Python big-int/`decimal` oracle |
| S16-07 | NOW | `NEXT` | Bit-exact native build reproducibility + cross-compiler DDC-lite (extends `verification-harness.ts:276-324`) |
| S16-08 | NEXT | `NEXT` | C++ ODR (`-flto -Wodr`, ASan `detect_odr_violation=2`) + symbol visibility gate |
| S16-09 | NEXT | `NEXT` | SIOF & randomized link-order permutation harness |
| S16-10 | OTHER | `DEFER_WITH_REASON` | Specialist-deferred: async-signal-safety & post-fork checks only if target uses signals/`fork` |
| S16-11 | NEXT | `NEXT` | Stack-frame caps (`-fstack-usage`/`-Wframe-larger-than`) & 512 KB macOS thread-stack check |
| S16-12 | DEFER | `DEFER_WITH_REASON` | Specialist-deferred: Nth-allocation OOM injection only for C/C++ heap-allocating targets |
| S16-13 | NOW | `PRUNED_MERGED -> S04-03` | Hermetic toolchain lock JSON merged into S04-03 |
| S16-14 | NEXT | `NEXT` | Hardening-mode traps (`_GLIBCXX_ASSERTIONS`/`_LIBCPP_HARDENING_MODE`/`_FORTIFY_SOURCE` at `-O0` guard) |
| S17-01 | NOW | `NOW` | Ingress × egress secret/PII canary taint sweep across all outputs (encoded/split canaries, `strace -s 0`, telemetry, pre-hash write gate) |
| S17-02 | NOW | `NOW` | Instruction/data provenance firewall: untrusted text banned from directives/`_prefix` + `MCP_TOOLS` SHA pin + public injection corpus |
| S17-03 | NOW | `NOW` | Loopback HTTP/MCP hardening on `server.ts`: `Origin` allowlist, fatal UTF-8 `TextDecoder`, split-chunk fuzzing, JSON depth & timeout caps |
| S17-04 | NEXT | `NEXT` | HMAC override credential bound to method, path, body digest, expiry & single-use nonce (upgrades static `overrideSecret`) |
| S17-05 | NOW | `NOW` | Compiler argv allowlist (blocks `-fplugin`/`-Xclang -load`/`-ffast-math`) + `clang -MD -MF` resolved-dep `realpath` confinement + multi-variant compdb receipts |
| S17-06 | NOW | `PRUNED_MERGED -> S17-05` | Resolved-dependency `realpath` confinement merged into S17-05 |
| S17-07 | NOW | `PRUNED_MERGED -> S01-02` | Neutralize repo-controlled git execution merged into S01-02 |
| S17-08 | NOW | `PRUNED_MERGED -> S01-04` | Hostile source DB least-privilege & no-`ANALYZE` rule merged into S01-04 |
| S17-09 | NOW | `NOW` | Frontend execution-safety manifest (`codebase-intake.ts:154,180`) + Docker `--network none`/`strace` least-privilege syscall oracle |
| S17-10 | NOW | `PRUNED_MERGED -> S23-01` | Tenant privilege lockdown & catalog audit merged into S23-01 |
| S17-11 | NOW | `PRUNED_MERGED -> S17-03` | Request byte/depth/time caps & strict UTF-8 merged into S17-03 |
| S17-12 | NEXT | `NEXT` | Signed in-toto/DSSE receipts via `ssh-keygen -Y sign` with pre-committed holdout digests |
| S17-13 | NEXT | `NEXT` | Dependency/license/weak-crypto gate (`bun audit`, SPDX, ban MD5/SHA1/RC4; lockfile check `NOW` in S09-02) |
| S17-14 | NOW | `PRUNED_ALREADY_BUILT` | SHA-256 digest-then-`timingSafeEqual` already implemented at `packages/query-plane/src/mcp.ts:199-206` |
| S17-15 | DEFER | `DEFER_WITH_REASON` | Specialist-deferred: `dudect`/`ctgrind` only for native constant-time crypto code (none exists) |
| S17-16 | DEFER | `DEFER_WITH_REASON` | Specialist-deferred: Firecracker microVM & Semgrep/CodeQL premature until S17-01..14 exist |
| S18-01 | NOW | `NOW` | PSL-backed eTLD+1 (private section incl. `github.io`/`vercel.app`) + Evidence Sybil metamorphic suite (**deletes** `multiPartTlds` at `policy.ts:137`) |
| S18-02 | NOW | `NOW` | SemVer 2.0.0 strict conformance using `Bun.semver` + official regex (**deletes** buggy 51-LOC parser at `policy.ts:22-72`) |
| S18-03 | NOW | `NOW` | Single RFC 8785 JCS canonicalizer + closure-hash ambiguity property tests (**collapses** `closure-hash.ts:85` & `verification-harness.ts:126`) |
| S18-04 | NOW | `PRUNED_MERGED -> S17-02` | AgentDojo/InjecAgent/BIPIA prompt-injection corpus replay merged into S17-02 |
| S18-05 | NOW | `NOW` | Unicode & path battery: NFC/NFD, TR39 confusables, UTS46 IDNA, APFS/ext4 path identity & bidi/ANSI stripping in `renderer.ts:14-19` |
| S18-06 | NOW | `NOW` | WPT `urltestdata.json` & SSRF bypass suite on `s2-exa-broker.ts:68-95` (`[::ffff:127.0.0.1]`, `0.0.0.0`, `100.64.0.0/10`) |
| S18-07 | NEXT | `NEXT` | `libabigail` `abidiff` ABI mutant zoo for Truth 1 ABI flags (`abidiff` `MISSING`) |
| S18-08 | NEXT | `NEXT` | `oasdiff breaking` on generated Query Plane OpenAPI (`oasdiff` `MISSING`; MCP snapshot `NOW` in S17-02/S09-08) |
| S18-09 | NEXT | `DEFER_WITH_REASON` | `buf breaking` canary on `scip.proto` deferred while both `scip-clang` & `buf` are `MISSING` |
| S18-10 | NEXT | `NEXT` | `squawk` destructive-SQL migration lint + `pg_class.relfilenode` rewrite probe (checksum ledger `NOW` in S20-04) |
| S18-11 | NOW | `PRUNED_MERGED -> S04-03` | Cross-host behavior fingerprint battery merged into S04-03 |
| S18-12 | NOW | `NEXT` | Postgres locale & collation version canary (`pg_collation_actual_version`/`datcollversion`/ICU Turkish-I) before persistent multi-release PG deploy |
| S18-13 | NOW | `NEXT` | In-process `Bun.serve` S1/S2 HTTP fault server (gzip-bomb/429-storm); `s1-parsers.ts` has no live HTTP client yet (only callback `fetchUpstream`) |
| S18-14 | NOW | `PRUNED_MERGED -> S18-01` | Evidence Sybil metamorphic suite merged into S18-01 |
| S18-15 | NEXT | `NEXT` | Live registry mutable-tag TOCTOU & provenance-regression canary (static tag rejection already built in `s1-parsers.ts:161`) |
| S18-16 | NEXT | `NEXT` | BLNS + OWASP CRS payload round-trip (incl. PG `\u0000` rejection) through ingest/overlay/renderer/envelope |
| S19-01 | NOW | `PRUNED_MERGED -> S19-02` | Post-fault SQL invariant pack + fault-fired canary merged into S19-02 |
| S19-02 | NOW | `NOW` | Crash-boundary harness: PG deferred-trigger commit failpoints, `kill -9`, lost `COMMIT` ack recovery & post-fault SQL invariant pack |
| S19-03 | NOW | `PRUNED_MERGED -> S19-02` | Lost `COMMIT` ack indeterminate-retry test merged into S19-02 |
| S19-04 | NOW | `PRUNED_MERGED -> S23-03` | Restore fencing drill merged into S23-03 |
| S19-05 | NOW | `NEXT` | `strace -e inject` syscall fault sweep (`EIO`/`EMFILE`/`ENOSPC`) on `bp-ingest` (`strace` only on `spark`) |
| S19-06 | NEXT | `NEXT` | Kernel-made short write & `prlimit` FD-ceiling stress test |
| S19-07 | NOW | `NEXT` | JSON/JSONL prefix-truncation sweep + Cloudflare/CrowdStrike doubled/0-byte artifact replay (torn JSONL rejection already in S13-01) |
| S19-08 | NOW | `NEXT` | Single-dependency blackhole degradation matrix via `docker pause`/`stop` (missing-tool fail-closed already tested) |
| S19-09 | OTHER | `PRUNED_MERGED -> S04-07` | Clock rule & step test merged into S04-07 |
| S19-10 | NEXT | `NEXT` | Hostile Docker runtime cell (RO rootfs, UID 65534, empty `PATH`, `TZ=Pacific/Kiritimati`, `LC_ALL=C`) |
| S19-11 | NOW | `PRUNED_MERGED -> S18-12` | DB collation & Turkish-I determinism merged into S18-12 |
| S19-12 | NEXT | `PRUNED_MERGED -> S18-05` | Path normalization & bidi corpus merged into S18-05 |
| S19-13 | NEXT | `NEXT` | Postgres resource-cliff drill (WAL `tmpfs` full, 99% disk, backend OOM-kill recovery) |
| S19-14 | NEXT | `PRUNED_MERGED -> S09-10` | Expand-contract 4-cell version matrix merged into S09-10 |
| S19-15 | NEXT | `DEFER_WITH_REASON` | Read-only shadow replay diff premature before production traffic/query logs exist |
| S19-16 | DEFER | `DEFER_WITH_REASON` | Specialist-deferred: LazyFS/`dm-flakey` power-loss durability (Postgres owns WAL durability) |
| S20-01 | NOW | `NOW` | Gate-from-base `bin/gate` worktree runner: `tsc --noEmit`, `bun test --randomize`, per-host ratchet, hygiene bans & orphan GC |
| S20-02 | NOW | `PRUNED_MERGED -> S20-01` | Per-host test/expect/skip ratchet merged into S20-01 |
| S20-03 | NOW | `PRUNED_MERGED -> S20-01` | Hygiene bans (`.skip`/`.only`/empty `catch`/`as any`/`@ts-ignore`) merged into S20-01 |
| S20-04 | NOW | `NOW` | Migration immutability ledger (`migrations/RELEASED` blob SHAs + `#HEAD` merge-conflict sentinel) |
| S20-05 | NOW | `NOW` | Architecture layer DAG, cycle check, pure-domain-no-I/O & global-call fitness bans (catches `physics-runner.ts:3 → store.ts`) |
| S20-06 | NOW | `PRUNED_MERGED -> S20-05` | Global-call fitness rules merged into S20-05 |
| S20-07 | NEXT | `DEFER_WITH_REASON` | DB stored-procedure-only DML lockdown deferred: requires rewriting `pg-store.ts` queries into SQL functions first |
| S20-08 | NOW | `NOW` | Real git-patch sentinel mutants (`governance/mutants/<INV>.patch`) + milestone outcome-negation gate (catches `security-adversarial.test.ts:125`) |
| S20-09 | NOW | `PRUNED_MERGED -> S06-01` | Spec↔Test traceability IDs merged into S06-01 |
| S20-10 | NEXT | `PRUNED_MERGED -> S15-06` | StrykerJS mutation-score ratchet exact duplicate of S15-06 |
| S20-11 | NOW | `NEXT` | First-parent merge attestation via `git notes` (after `bin/gate` runs daily) |
| S20-12 | NEXT | `PRUNED_MERGED -> S09-02` | `bun.lock` hermeticity & 3× clean-clone merged into S09-02 |
| S20-13 | NEXT | `PRUNED_REJECTED` | **Theater/metric gaming:** arbitrary ≤400 LOC / CCN ≤15 file caps via `lizard` incentivize artificial file splitting without improving correctness |
| S20-14 | NEXT | `DEFER_WITH_REASON` | Churn × CCN hotspot R2/R3 auto-escalation premature on a 15-commit repo |
| S20-15 | NEXT | `PRUNED_MERGED -> S20-01` | Orphan GC (dead files/exports/`schemas/*.json`/unused SQL tables) runs as 20-line check inside S20-01 `bin/gate` |
| S20-16 | DEFER | `DEFER_WITH_REASON` | Specialist-deferred: no `.github/` workflows exist in repo yet |
| S21-01 | NOW | `NOW` | Decision Card hardening (`card.ts`, `renderer.ts`, `pg-store.ts:570-660`): suppress R0/R1, Layer-1 invariants, `render_sha256` approval binding, R3 teach-back & fatigue counters |
| S21-02 | NOW | `PRUNED_MERGED -> S21-01` | Layer-1 consequence-first invariant tests merged into S21-01 |
| S21-03 | NOW | `PRUNED_MERGED -> S18-05` | Strip ANSI/bidi controls from Decision Card text merged into S18-05 |
| S21-04 | NOW | `PRUNED_MERGED -> S21-01` | Persist `render_sha256` + `expected_dep_shas` & fail `resolveApprovalPause` on mismatch merged into S21-01 |
| S21-05 | NOW | `NEXT` | Planted-risk non-committing Decision Card drills scored per risk class (premature before interactive human approval UI exists) |
| S21-06 | NOW | `PRUNED_MERGED -> S21-05` | Per-risk-class drill scoring merged into S21-05 |
| S21-07 | NOW | `PRUNED_MERGED -> S21-01` | R3 consequence teach-back prompt merged into S21-01 |
| S21-08 | NOW | `PRUNED_MERGED -> S21-01` | Fatigue counters (dwell time/streaks/defaults) merged into S21-01 |
| S21-09 | OTHER | `NEXT` | Position-bias chi-square audit once sufficient `decision_receipts` exist (`shown_order` already persisted at `pg-store.ts:653`) |
| S21-10 | NEXT | `NEXT` | Steelman length/tone parity & persuasion-leak test |
| S21-11 | NEXT | `DEFER_WITH_REASON` | 5-lens perspective-based review panel premature before real multi-reviewer decision volume |
| S21-12 | NOW | `NEXT` | Automated container execution of every `IngestBlock.resolution_hint` (non-empty hints already built in `codebase-intake.ts:32`) |
| S21-13 | NOW | `PRUNED_REJECTED` | **Busywork:** dedicated markdown fence runner for a 20-line `README.md` is redundant with S09-02 cold-install E2E |
| S21-14 | NEXT | `PRUNED_MERGED -> S09-02` | Time-to-First-Truth clean-room run merged into S09-02 |
| S21-15 | OTHER | `DEFER_WITH_REASON` | Specialist-deferred: 5-user non-specialist reading study needs real external users & stable UI |
| S22-01 | NOW | `NOW` | Calibration ledger (`0003_epistemic_ledgers.sql`): matured `root_cause_id` cluster-adjusted FCR with Clopper-Pearson CIs, `abstain_reason` `CHECK`, baseline ratchet |
| S22-02 | NOW | `PRUNED_MERGED -> S22-01` | False-Confidence Rate SQL view + Clopper-Pearson/rule-of-three merged into S22-01 |
| S22-03 | NOW | `PRUNED_MERGED -> S22-01` | `abstain_reason` `CHECK` constraint merged into S22-01 |
| S22-04 | NOW | `NEXT` | Spec-gap / answerable twin benchmark measuring solve accuracy + honest abstention (after S10-01 live agent loop runs) |
| S22-05 | NEXT | `NEXT` | Risk-coverage curve & AURC threshold sweep once S22-01/S22-04 produce scores |
| S22-06 | NOW | `NEXT` | Brier + log score + Murphy decomposition (premature until system emits probabilistic tier forecasts instead of discrete `R0..R3`) |
| S22-07 | NEXT | `DEFER_WITH_REASON` | Conformal prediction intervals for blast-radius/effort require ≥100 realized historical outcomes |
| S22-08 | NEXT | `PRUNED_MERGED -> S13-11` | Right-censored Kaplan-Meier retraction lead-time merged into S13-11 |
| S22-09 | NEXT | `NEXT` | Human override-accuracy replay audit (Wilson CIs on override outcomes; subsumes S05-09) |
| S22-10 | NOW | `PRUNED_MERGED -> S22-01` | Maturity-window gating (`matures_at_seq`) merged into S22-01 |
| S22-11 | NOW | `PRUNED_MERGED -> S22-01` | Cluster-adjusted FCR by `root_cause_id` merged into S22-01 |
| S22-12 | NOW | `PRUNED_MERGED -> S25-10` | Oracle-independence stratification merged into S25-10 common-mode disjoint-root audit |
| S22-13 | NOW | `PRUNED_MERGED -> S22-01` | `benchmarks/calibration.baseline.json` ratchet merged into S22-01 |
| S22-14 | DEFER | `DEFER_WITH_REASON` | Specialist-deferred: inter-rater Cohen κ waits for natural spec-gap corpus |
| S22-15 | DEFER | `DEFER_WITH_REASON` | Specialist-deferred: isotonic/Platt recalibration requires `n>=200` resolved forecasts |
| S23-01 | NOW | `NOW` | Tenant DB boundary lockdown: `pg_hba` `sameuser`+`reject`, post-provision/post-restore `PUBLIC CONNECT` ACL invariant, catalog `FORCE RLS` & `REVOKE UPDATE/DELETE` on audit tables |
| S23-02 | NOW | `PRUNED_MERGED -> S23-01` | Post-provision/restore ACL invariant via `pg_database`/`aclexplode` merged into S23-01 |
| S23-03 | NOW | `NOW` | Restore-as-new-timeline drill: `pg_dump`/`pg_restore` + mandatory `rotateEpoch()` + fact-index rebuild + stale CAS rejection |
| S23-04 | NOW | `NEXT` | Encrypted per-tenant logical backup (`pg_dump -Fc` + `age` + `pg_dumpall --globals-only`) timer for production fleet |
| S23-05 | NEXT | `NEXT` | Cross-host DR drill measuring real RTO on second host |
| S23-06 | NOW | `PRUNED_MERGED -> S09-10` | Canary-tenant upgrade fan-out & schema fingerprint merged into S09-10 |
| S23-07 | NOW | `PRUNED_MERGED -> S04-13` | cgroup v2 resource-limit kill → `UNKNOWN` merged into S04-13 |
| S23-08 | NOW | `PRUNED_MERGED -> S07-06` | Container-level sandbox caps applied where daemon runs merged into S07-06 |
| S23-09 | NOW | `NOW` | Server-enforced PG `ALTER ROLE` tenant quotas + DB `CHECK` on `fetch_ticket_ledger` (**deletes** broken `FetchTicketLimiter` at `policy.ts:182-218`, `SUB-08`) |
| S23-10 | NEXT | `PRUNED_MERGED -> S07-01` | Global fair Forge slot pool in control DB merged into S07-01 |
| S23-11 | NEXT | `PRUNED_MERGED -> S23-09` | Fetch Ticket DB `CHECK` budget constraint merged into S23-09 |
| S23-12 | NEXT | `PRUNED_MERGED -> S11-10` | Quality/freshness-gated saturation curve (`k6`) merged into S11-10 (`oha`; one load tool) |
| S23-13 | NOW | `NEXT` | Fleet-wide Postgres headroom gate (`max_connections` & `age(datfrozenxid)` XID wraparound) when multi-tenant fleet launches |
| S23-14 | NEXT | `NEXT` | Cryptographic tenant purge (deny, drop, destroy `age` key, external purge ledger + restore canary) |
| S23-15 | DEFER | `DEFER_WITH_REASON` | Specialist-deferred: per-tenant physical PITR via `pgBackRest` conflicts with crypto-purge & adds ops stack |
| S24-01 | NOW | `NOW` | `bp_fact_index` rebuild-equivalence & total-order tie-break proof (drop, rebuild, canonical diff + rebuild latency) |
| S24-02 | NOW | `PRUNED_MERGED -> S04-03` | Platform-scoped facts (triple/pagesize/cacheline) merged into S04-03 |
| S24-03 | NEXT | `NEXT` | Cross-compiler differential oracle (`spark` `gcc 13.3` vs Mac `clang++ 16/21` on same seam probe) |
| S24-04 | NOW | `PRUNED_MERGED -> S18-03` | Closure-hash canonicalization-ambiguity property tests merged into S18-03 |
| S24-05 | NOW | `PRUNED_MERGED -> S02-01` | Retriever/Query Plane metamorphic relations (shuffle ingest, unrelated file, RRF tie-break) merged into S02-01 |
| S24-06 | NOW | `NOW` | Cross-tenant canary-leak & non-interference sweep (pooled conns, errors, audit, logs, caches, fixes `policy.ts:207` `claimCounts` bug) |
| S24-07 | NOW | `PRUNED_MERGED -> S19-07` | Cloudflare 2025-11-18 & CrowdStrike 2024-07-19 doubled/0-byte artifact replay merged into S19-07 |
| S24-08 | NOW | `PRUNED_MERGED -> S17-02` | `MCP_TOOLS` SHA pinning & tool-poisoning injection test merged into S17-02 |
| S24-09 | NOW | `PRUNED_MERGED -> S04-07` | Hostile `TZ` & `timestamptz`-only catalog check merged into S04-07; random order into S20-01 |
| S24-10 | NEXT | `PRUNED_MERGED -> S07-14` | `git bisect run` culprit localization for `CONTRACT_DRIFT` merged into S07-14 |
| S24-11 | NEXT | `PRUNED_MERGED -> S14-05` | `pgbench` CAS concurrency harness merged into S14-05 |
| S24-12 | NEXT | `PRUNED_MERGED -> S11-01` | Query-count & `EXPLAIN` plan-shape budgets merged into S11-01 |
| S24-13 | NEXT | `NEXT` | ReDoS & adversarial 1 MB linear-time guard on hand-written regexes (`s1-parsers.ts` is already bounded `JSON.parse`; `closure-hash.ts` is a char loop) |
| S24-14 | NEXT | `PRUNED_MERGED -> S07-16` | Hash-chained mutation log on overlay audit/approvals merged into S07-16 |
| S24-15 | DEFER | `DEFER_WITH_REASON` | Specialist-deferred: tri-agent formalizer metamorphic tests need live local LLM harness |
| S24-16 | DEFER | `PRUNED_REJECTED` | **Theater/Inapplicable:** OpenDP differential privacy on cross-tenant telemetry contradicts DB-per-tenant zero-sharing design |
| S25-01 | OTHER | `NOW` | Wave 5 head-to-head micro-spike: verifying-trace memo kernel in shadow beside v5 invalidator on frozen 450-mutation corpus |
| S25-02 | NOW | `NOW` | Negative dependencies in `closure-hash.ts`: record files probed and NOT found along `clang++ -H -v` include search order |
| S25-03 | NOW | `NOW` | Output-hash retraction table checked on every cache hit & re-ingest (blocks revert-resurrection & new-ID aliasing) |
| S25-04 | NOW | `PRUNED_MERGED -> S04-03` | Checker/rule/flags/toolchain closure in every key merged into S04-03 |
| S25-05 | NOW | `PRUNED_MERGED -> S04-13` | Never memoize single `PASS` of nondeterministic check merged into S04-13 |
| S25-06 | NOW | `NOW` | Three-valued relational SQL `verdict` view (`PASS`/`FAIL`/`UNKNOWN`/`STALE`/`RETRACTED`; enables `SUB-16`/`SUB-17`) |
| S25-07 | NEXT | `NEXT` | Differential shadow run: v5 SQL `verdict` view vs Soufflé Datalog rules (`souffle` `MISSING`) |
| S25-08 | NEXT | `NEXT` | P3 regeneration-variance probe (20 regenerations → holdouts/TSan/ABI measuring spec underspecification) |
| S25-09 | NEXT | `PRUNED_MERGED -> S14-12` | GenMC SPSC memory-model check exact duplicate of S14-12 |
| S25-10 | NOW | `NOW` | Common-mode audit across 4 truth pipelines: corroboration requires ≥2 disjoint evidence roots (`model`/`prompt`/`extractor`) |
| S25-11 | NOW | `PRUNED_MERGED -> S15-03` | Early-cutoff clean-vs-incremental soundness fuzz merged into S15-03 |
| S25-12 | DEFER | `DEFER_WITH_REASON` | Specialist-deferred: Git-native authority + SQLite projection unsolved for multi-tenant & multi-host CAS |
| S25-13 | OTHER | `PRUNED_MERGED -> S17-01` | Pre-hash secret gate before immutable object writes merged into S17-01 |
| S25-14 | NEXT | `NEXT` | Falsifier corpus as first-class state (retain inputs only when they kill unique mutants) |

---

## 4. Mandatory Subtraction Ledger (`20` Unconditional + `2` Spike-Gated)

**Quota verification:** `ceil(49 / 3) = 17` required deletions/collapses. We deliver **`20` unconditional file:line-cited subtractions** (`SUB-01`–`SUB-20`, **~1,415+ verified existing LOC deleted/collapsed** + `1` empty directory + `14` speculative tools/daemons prevented pre-emptively) plus **`2` spike-gated conditional subtractions** (`SUB-21`–`SUB-22`, up to `~235` additional LOC).

### Unconditional `NOW` Subtractions (`SUB-01`–`SUB-20`)

| ID | Action | Exact Target (`path:line`) | Est. LOC Deleted / Collapsed | Replacement Rung | Why Quality Improves |
| --- | --- | --- | ---: | --- | --- |
| **SUB-01** | `DELETE` | `benchmarks/run_quality_benchmark.ts:1-168` + `tests/benchmark.test.ts:1-18` | **186** | `S10-01` real 4-arm harness | Eliminates pure benchmark theater (hardcoded constants `0.95`, `370`, `true` passing a test without executing any code). |
| **SUB-02** | `DELETE` | `scripts/run_phase0_spike.py:1-171` + `package.json:9` (`"spike"`) | **172** | `scip-clang-adapter.ts` + `bin/bp-ingest` | Removes superseded regex-`alignas` prototype with hardcoded external path `~/dev/xorion-systems-llc/cpp-blueprints/...`. |
| **SUB-03** | `DELETE` | `packages/overlay/src/store.ts:29-294` (`OverlayStore` class) | **266** | Live async `PgOverlayStore` (`pg-store.ts`) | Eliminates active semantic drift (`store.ts` lacks `CANNOT_RESURRECT_RETRACTED_NODE` at `pg-store.ts:312-314`, lacks reverse-taint on `contentChanged` at `:373-395`, lacks `approval_pauses`). |
| **SUB-04** | `COLLAPSE` | `packages/query-plane/src/retriever.ts:186-394` (in-memory `HybridRetriever` doc/edge/BM25 maps) | **~160** | `packages/fact-index/src/pg-fact-index.ts` + pure RRF | Collapses two disconnected index stores into ONE Postgres-backed `PgFactIndex`, preserving pure `reciprocalRankFusion` & `rankEligibleCandidates`. |
| **SUB-05** | `DELETE` | `packages/grounding/src/policy.ts:22-72` (hand-rolled SemVer parser/comparator) | **~40** | `Bun.semver.order` + strict regex (`S18-02`) | Fixes SemVer 2.0.0 leading-zero acceptance bug at `policy.ts:29` (`01.02.03`, `1.0.0-01`) while cutting 40 LOC. |
| **SUB-06** | `DELETE` | `packages/grounding/src/policy.ts:129-143` (6-entry `multiPartTlds` + `registrableDomain`) | **15** | Public Suffix List (`S18-01`) | Closes live `github.io`/`vercel.app`/`pages.dev` subdomain Sybil bypass in `PROVISIONAL_HOLD` trigger. |
| **SUB-07** | `COLLAPSE` | `packages/overlay/src/store.ts:296-318` + `packages/query-plane/src/envelope.ts:31-56` | **~35** | Loader over `schemas/receipt-truth-table.json:1-42` | Fixes `tsc` `GateDecision` type errors at `store.ts:314,316` & `physics-runner.ts:183`, breaks inverted `physics-runner.ts:3 → store.ts` dep, activates dead JSON schema. |
| **SUB-08** | `COLLAPSE` | `packages/grounding/src/policy.ts:182-218` (`FetchTicketLimiter`) + storage shell of `packages/grounding/src/provisional-holds.ts:23-101` | **~85** | Existing unused SQL tables `fetch_ticket_ledger` (`0002_operational_tables.sql:27-39`) & `provisional_holds` (`:14-25`) | Fixes live cross-tenant quota DoS (`policy.ts:207` keys `claimCounts` without `tenantId`), stops unbounded `Set`/`Map` memory leak, activates dead SQL tables. |
| **SUB-09** | `DELETE` | `packages/grounding/src/s2-exa-broker.ts:144-156` (`S2QuarantineBroker`) | **13** | Existing unused `s1_claims.untrusted_quote_env` (`0001_init.sql:110`) | Removes unbounded in-memory array wrapper with zero persistence/eviction; activates dead `s1_claims` table. |
| **SUB-10** | `DELETE` | `packages/ingest/src/codebase-intake.ts:57-61` (`which()`) + `forge/truth1-static/scip-clang-adapter.ts:288-303` (`detectScipClang()` loop) | **19** | `Bun.which()` stdlib (2 lines) | Removes unnecessary `/bin/sh -c` shell spawn and manual `PATH` walking. |
| **SUB-11** | `COLLAPSE` | Duplicate `sha256Hex` (`tri-agent.ts:33` vs `closure-hash.ts:80`), duplicate `canonicalJson`/`canonical` (`closure-hash.ts:85`, `verification-harness.ts:126`), duplicate `mulberry` (`physics-runner.ts:147`, `verification-harness.ts:27`), 4× `cmp`, raw `subarray(0,900)` (`cli.ts:144`) | **~65** | Single shared `canonical` (JCS `S18-03`) + `sha256Hex` + `mulberry` + `clipUtf8` (`mcp.ts:74`) | Fixes silent UTF-8 split truncation at `cli.ts:144` and guarantees identical RFC 8785 JCS hashing everywhere. |
| **SUB-12** | `DELETE` | `forge/truth4-physics/physics-runner.ts:109-165` (`median`, `mannWhitneyGreater`, `erfc`, `bootstrapMedianRatioCI`) | **57** | Single `S13-05` `scipy.stats` paired gate | Eliminates hand-rolled statistical approximations & duplicate PRNG; one audited stats engine across Truth 4, S10, S11, S25. |
| **SUB-13** | `DELETE` | `tests/gauntlet/property-and-self-mutation.test.ts:86-205` (mock lambda zoo) + `tests/gauntlet/security-adversarial.test.ts:63,125-126` (vacuous `e.granted === true`) | **124** | `S20-08` real git-patch sentinel mutants + `e.kind === "GRANTED"` fix | Removes fake mutation theater and closes a **live vacuous security assertion** that stayed green regardless of override grants. |
| **SUB-14** | `DELETE` | Empty dir `forge/fetcher/` + hardcoded path `tests/ingest.test.ts:11` + `information_schema.columns` query `packages/ingest/src/db-intake.ts:24` | **~10** (+1 dir) | `resolve(import.meta.dir, "..")` + `pg_catalog.pg_attribute` (`S01-04`) | Fixes cross-host test portability, removes dead directory, closes privilege-filtered schema blind spot. |
| **SUB-15** | `COLLAPSE` | `forge/truth1-static/scip-clang-adapter.ts:442-486` (`hasUnsafeHostPathDirective` regex + manual `parseMakeDeps`) | **~45** | `clang++ -MD -MF` resolved-dep `realpath` confinement (`S17-05`) | Replaces symlink/macro-bypassable regex path filter with compiler-resolved canonical paths. |
| **SUB-16** | `COLLAPSE` | `packages/overlay/src/pg-store.ts:373-395` & `:514-535` (duplicated `rev_deps` CTE) + `:242-277` (`hasIneligibleAncestorTx` N+1 loop) | **~65** | `S25-06` 3-valued SQL `verdict` view / single set-based CTE | Eliminates duplicate recursive SQL and an N+1 locked round-trip loop inside `ingestNodeTx`. |
| **SUB-17** | `COLLAPSE` | `packages/overlay/src/pg-store.ts:139-165` (`getEffectiveStateTx` 3 sequential queries per node) | **~20** | Single SQL query/view in `S25-06` | Cuts 3× SQL round trips per node lookup and centralizes `clock_timestamp()` lease expiry (`S04-07`). |
| **SUB-18** | `COLLAPSE` | Hand-rolled envelope field assertions duplicated in `tests/invariants.test.ts` & `tests/query-plane-server.test.ts` | **~40** | Validator loading `schemas/envelope.schema.json:1-71` (`S09-08`) | Activates dead JSON Schema as the single wire contract across HTTP, MCP, and CLI. |
| **SUB-19** | `PREEMPTIVE COLLAPSE` | 5 separate proposed Wave 2 Overlay migrations (`S04`/`S06`/`S08`/`S22`/`S25`) + 2 competing JSONL schemas (`S12-01` vs `S13-01`) | **~200 avoided** | 1 migration (`0003_epistemic_ledgers.sql`) + 1 `bp.event/1` JSONL envelope | Prevents schema fragmentation and dual-emitter maintenance drag before writing a single line. |
| **SUB-20** | `PREEMPTIVE REJECT` | 14 proposed tools/daemons/paradigms: `P2` Unified IR, OTel Collector/Jaeger/Grafana/Loki, Pact Broker, Redis, `pgBackRest`, `k6`, `benchstat`, Firecracker/Semgrep/CodeQL, KLEE/angr, Vale, Lizard caps, OpenDP, arXiv scout | **0 new daemons** | Existing PG16 + Bun + `uv` + Docker + `oha` (`NEXT`) | Keeps persistent moving parts flat at `1` service (Postgres 16) + `0` background daemons. |

### Spike-Gated Conditional Subtractions (`SUB-21`–`SUB-22`)

| ID | Trigger Gate | Exact Target (`path:line`) | Est. LOC Deleted | Rationale |
| --- | --- | --- | ---: | --- |
| **SUB-21** | Wave 5 Micro-Spike (`S25-01`) PASS | `packages/overlay/src/pg-store.ts:315-395` (`contentChanged` manual taint sweep) + `forge/truth1-static/closure-hash.ts:487-505` (`classifyStaleness`) | **~180** | Delete manual invalidation state-machine branches only if Arm B proves `0` false-fresh and `>= 5×` fewer invalidation paths. |
| **SUB-22** | `S02-01` Fusion Ablation confirms dead leg | `packages/query-plane/src/retriever.ts:74-127` (`fnv1a`, `defaultEmbed`, `cosine`) | **54** | Delete fake 128-dim bag-of-words FNV-1a vector leg if ablation shows zero Recall@10/MRR lift over Postgres `ts_rank_cd` + semantic graph. |

---

## 5. S25 Clean-Sheet Paradigm Audit & Executable Wave 5 Micro-Spike Spec

### 5.1 Critical Audit of S25 (`P1`–`P6`) Against Live v5 Code (`HEAD@143e116`)

`S25` openly admitted it read **no v5 source code** (`S25` §4). Grounding its `P1`–`P6` claims against actual `HEAD@143e116` files exposes both genuine paradigm gold and three factual misreadings:

- **What `S25` got RIGHT (ADOPT):**
  1. **`P1` Verifying-Trace Memo Kernel + Negative Deps (`S25-01`, `S25-02`, `S25-03`):** Live `forge/truth1-static/closure-hash.ts:371-425` hashes only *present* `transitiveFiles` — it has **zero negative dependencies**, so placing a shadowing header earlier on `-I` produces a **silent false-fresh hit** today! Likewise, `packages/overlay/src/pg-store.ts:312-314` blocks resurrecting a retracted `logical_node_id`, **not** re-ingesting the same retracted `canonical_sha256` under a new node ID or reverting source in a memo cache (`S25-03`). Adopt `S25-02` and `S25-03` unconditionally `NOW`, and run `S25-01` head-to-head in Wave 5!
  2. **`P4` Three-Valued Relational SQL `verdict` View (`S25-06`):** Live `pg-store.ts` splits trust computation across 3 sequential queries in `getEffectiveStateTx` (`:139-165`), an N+1 JS loop in `hasIneligibleAncestorTx` (`:242-277`), and two duplicated `WITH RECURSIVE rev_deps` CTEs (`:373-395`, `:514-535`). Replacing them with ONE 3-valued Postgres `verdict` view (`PASS`/`FAIL`/`UNKNOWN`/`STALE`/`RETRACTED`) backed by required-edge coverage **immediately eliminates `SUB-16` + `SUB-17` without installing Soufflé**!
  3. **Common-Mode Disjoint-Root Audit (`S25-10`):** Nowhere in `blueprint-forge` do Truths 1–4 record their evidence root set (`extractor`, `model_family`, `prompt_sha`) outside `decision_receipts.independent_family` (`0001_init.sql:148`). Adopting `S25-10` prevents "4 truths agree" theater.
- **What `S25` got WRONG or over-claimed (REJECT / CORRECT):**
  1. **REJECT `P2` Unified Executable IR:** `S25` itself proved why — four projections (test, assert, proof, card) from one IR suffer **common-mode failure** where a single IR mistake yields four matching green lies. Never build a custom IR language.
  2. **Overestimated `P1` deletion of `pg-store.ts`:** `S25` §1b listed deleting `pg-store.ts` (661 LOC) and `store.ts` (318 LOC). Inspecting `pg-store.ts` shows `~390 LOC` handles **non-pure state** that a Salsa/Nix memo kernel *cannot* derive: human `approval_pauses` (`:566-660`), time-bounded `verification_leases` (`:177-231`), `rotateEpoch` PITR fencing (`:114-131`), and `RETRACTS_ERROR` audit events (`:481-560`). Pure `P1` can delete at most `~180 LOC` (`SUB-21`) of staleness/re-taint glue — while `SUB-03` (`store.ts`, 266 LOC) is deleted *regardless* of `P1`!
  3. **`P5` Git-Native + SQLite Projection (`DEFER`):** Correctly deferred by `S25-12` — cannot enforce multi-host/multi-writer CAS leases, hard DB-per-tenant isolation (`db-per-tenant.ts`), or cryptographic tenant purge (`S23-14`).
  4. **`P3` (`S25-08`) & `P6` (`S25-14`) (`NEXT` only):** Keep `P3` strictly as an underspecification measurement probe, and `P6` as a mutant-killing falsifier corpus complementing (never replacing) `PgFactIndex` search.

### 5.2 Executable Wave 5 Head-to-Head Micro-Spike Spec (`v5` Invalidation vs `S25` Memo+Verdict Kernel)

**Goal:** Settle empirically whether replacing v5's mutable staleness/taint machinery with `S25`'s verifying-trace memo + 3-valued SQL `verdict` view actually cuts invalidation code paths ≥ 5× at `0` false-fresh without inflating false-stale.

1. **Pinned Targets (100% self-contained inside `~/dev/blueprint-forge`):**
   - **TS Target:** `blueprint-forge@143e116` (`packages/overlay/src/`, `packages/query-plane/src/`, `packages/grounding/src/`).
   - **C++23 Target:** Pin a self-contained ~120-line C++23 SPSC lock-free ring fixture at `tests/fixtures/spsc_ring.cpp` (with two `-I` include roots `inc_override/` and `inc_base/`) because `wal_spsc_core.cpp` lives outside this repo (`unverified` inside `blueprint-forge`).
2. **Two Competing Arms (run against the exact same Postgres 16 container & `clang++` binary):**
   - **Arm A (`v5_pg_hardened`):** Existing `PgOverlayStore` (`pg-store.ts`) + `computeClosureHash`/`classifyStaleness` (`closure-hash.ts`) + `extractWithClang` (`scip-clang-adapter.ts`).
   - **Arm B (`s25_memo_verdict`):** Verifying-trace memo kernel (`S25-01`, ~120 LOC TS backed by `trace(node, deps_json, out_hash, out_json)` + `retracted_outputs(out_hash)` table per `S25-03`) + negative-dependency probe recorder (`clang++ -H -v` per `S25-02`) + 3-valued Postgres `verdict` view (`S25-06`).
3. **Frozen, Independently-Labelled Mutation Corpus (`450` mutations = `9` classes × `50` fixtures):**
   - Corpus manifest `benchmarks/wave5-spike/corpus.manifest.json` + SHA-256 seal committed **before** either arm runs; labelled by a blind rubric independent of the Arm B author.
   - **9 Mutation Classes (50 fixtures each):**
     1. `comment_whitespace_only` (expected: **FRESH / early-cutoff** — tests false-stale!)
     2. `non_abi_local_rename` (expected: **FRESH** for external ABI claim, **STALE** for symbol-body claim)
     3. `memory_order_weaken` (`release`/`acquire` → `relaxed` in `spsc_ring.cpp`; expected: **STALE**)
     4. `include_path_shadow` (drop new header into earlier `-I inc_override/`; expected: **STALE** — tests `S25-02`!)
     5. `compiler_flag_or_define_flip` (`-DCACHE_LINE=64`, `-O2` vs `-O3`; expected: **STALE**)
     6. `checker_or_toolchain_version_bump` (mutate checker rule hash or `clang++` version string; expected: **STALE**)
     7. `delete_transitive_dep` (remove upstream header/node; expected: **UNKNOWN** or **STALE**, never **FRESH**)
     8. `revert_after_retract` (retract output hash `H`, mutate to `H2`, revert back to `H`; expected: **RETRACTED**, never **FRESH** — tests `S25-03`!)
     9. `extractor_output_dropped` (simulate silent extractor empty output; expected: **UNKNOWN**, never **PASS** — tests `S25-06`!)
4. **Execution Command & Paired Scoring Harness:**
   ```bash
   bun run benchmarks/wave5-spike/run_spike.ts --corpus benchmarks/wave5-spike/corpus.manifest.json --out /tmp/wave5-spike.jsonl \
     && uv run --script analytics/gate.py --input /tmp/wave5-spike.jsonl --alpha 0.05
   ```
5. **Hard-Gate Scorecard & Binding Decision Rule:**

   | Metric | Gate Type | Arm A (`v5`) vs Arm B (`S25`) Adoption Threshold |
   | --- | --- | --- |
   | `false_fresh_count` | **HARD GATE** | Must equal **`0`** (`0/450`) |
   | `clean_vs_incremental_mismatch` | **HARD GATE** | Must equal **`0`** (clean build run inside empty-env Docker container) |
   | `dropped_extractor_false_pass` | **HARD GATE** | Must equal **`0`** (100% must render `UNKNOWN`) |
   | `false_stale_rate` | **PAIRED GATE** | Arm B `<=` Arm A (upper 95% CI via `S13-05`) |
   | `surviving_mutants` | **PAIRED GATE** | Arm B `<=` Arm A across all 9 classes |
   | `distinct_invalidation_code_paths` | **ADOPTION GATE** | Arm B `<= Arm A / 5` (counted as distinct SQL/TS branches able to change a verdict, not hidden behind one dispatcher) |
   | `net_custom_invalidation_loc` | **REPORTED** | Exact `added_loc - deleted_loc` (`SUB-21`) |
   | `persistent_moving_parts` | **HARD GATE** | Must stay `<= 1` (Postgres 16 only; `0` new daemons) |

   - **Adopt Arm B (triggering `SUB-21`)** iff all HARD GATES pass (`0` false-fresh, `0` clean-vs-incremental mismatches, `0` dropped-extractor false-pass, `<= 1` persistent store) **AND** `false_stale_rate(B) <= false_stale_rate(A)` **AND** invalidation paths drop `>= 5×`.
   - **Otherwise:** Keep `v5` hardened with `S25-02` + `S25-03` + `S25-06`, delete the shadow memo prototype, and **permanently import every mutation fixture where Arm A failed into `tests/gauntlet/`**.

---

## 6. Missing Cross-Track Wiring Links (End-to-End Nervous System)

Auditing live `HEAD@143e116` alongside Wave 2 reveals **7 broken or missing cross-track wires** that must be closed in Wave 4/5 so individual pillars reinforce each other instead of sitting in silos:

1. **Link 1 — Live Postgres ↔ Query Plane & Ingest (CRITICAL LIVE DISCONNECT):**
   `packages/overlay/src/pg-store.ts` + `packages/fact-index/src/pg-fact-index.ts` → **must replace** `store.ts` + in-memory `HybridRetriever` inside `packages/query-plane/src/{mcp,server}.ts` and become the persistence sink of `packages/ingest/src/cli.ts` (`S09-01`, `SUB-03`, `SUB-04`).
2. **Link 2 — The Epistemic Taint Chain (`S04 → S01/Overlay → S06 → S21 → S13/S22`):**
   `S04-01` Assumption flip (`FALSIFIED`) → `bp_overlay` `RETRACTS_ERROR` + `S25-06` 3-valued `verdict` view (`TAINTED_PENDING_REVERIFY` / `UNKNOWN`) → `S06-01` Goal-Contract transition (`GOAL_REGRESSED`) → `S21-01` (`S21-04`) Decision Card auto-invalidation (`approval_pauses.status = 'INVALIDATED_BY_TAINT'` + `render_sha256` mismatch) → `S13-01` `bp.event/1` telemetry event + `S22-01` matured FCR outcome update.
3. **Link 3 — Dead Schemas & Dead Operational SQL Tables → Live Code:**
   - `schemas/receipt-truth-table.json` → single source of truth for `evaluateNonPassReceipt`, `evaluateIsolationGate`, `evaluateReadContract`, and `S06-01` proof-class lattice (`SUB-07`).
   - `schemas/envelope.schema.json` → validated on HTTP `/v1/*`, MCP `/mcp`, and `bp-ingest --json` (`S09-08`, `SUB-18`).
   - `s1_claims` (`0001_init.sql:103`), `provisional_holds` (`0002_operational_tables.sql:14`), `fetch_ticket_ledger` (`0002_operational_tables.sql:27`) → directly wired to `packages/grounding/` (`SUB-08`, `SUB-09`, `S23-09`).
4. **Link 4 — Truth 2 `CONTRACT_DRIFT` → Overlay `drift_flags` & Trust State:**
   `forge/truth2-traces/drift-detector.ts:132-207` emits `RUNTIME_ONLY_DLOPEN`, `RUNTIME_ONLY_SQL_SEAM`, `RUNTIME_SANITIZER_VIOLATION`, and `SQL_SEQ_SCAN_RISK` as transient JS objects that are **never written** to `bp_overlay_nodes.drift_flags` (`0002_operational_tables.sql:11`). Wire `HIGH`-severity drift events to transition the owning node to `DISPUTED`/`SUSPECTED` and append to `drift_flags` inside `PgOverlayStore`.
5. **Link 5 — Canonical Host/Toolchain Fingerprint (`S04-03`) Across All Planes:**
   Feed one `host_toolchain_fp` builder into `closure-hash.ts` (`compiler_digest`/`target_triple`), `verification_leases.env_hw_profile_sha` (`0001_init.sql:95`), `S06-01` goal baselines, `S13-01` `bp.event/1` envelopes, and `S22-01` calibration records so cross-host comparisons never silently pool `macbook-pro` (`clang 21`, 128 B line), `machub` (`clang 16`, 128 B line), and `spark` (`gcc 13.3`, 64 B line).
6. **Link 6 — Disjoint Evidence-Root Provenance (`S25-10`) → Calibration (`S22-01`) & Cards (`S21-01`):**
   Propagate `{extractor_id, model_family, prompt_sha}` from Truths 1–4 into `calibration_prediction` (`S22-01`) and `decision_receipts.independent_family` (`0001_init.sql:148`) so common-mode blind spots surface mechanically instead of via boolean self-attestation.
7. **Link 7 — One Unified Epistemic Migration + One Statistical Engine:**
   Consolidate `S04-01` + `S06-01` + `S22-01` + `S25-03` + `S25-06` into a single additive migration `migrations/overlay/0003_epistemic_ledgers.sql` (`SUB-19`), and route `S10-01`, `S11-01`, `S25-01` micro-spike, and `forge/truth4-physics` through ONE `S13-05` paired statistical gate (`SUB-12`).
