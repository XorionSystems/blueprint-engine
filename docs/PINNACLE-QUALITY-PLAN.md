# `blueprint-forge` Pinnacle Quality Plan (Wave 4 Unified Architecture & Wave 5 Verification Synthesis)

- **Repository:** `~/dev/blueprint-forge` (Strictly isolated standalone repository — zero Xorion production integration)
- **Lineage & Audit Foundation:** Wave 1 Live Census & Fleet Probes (`W1-A` + `W1-B`) -> Wave 2 Independent Specialist Research (`25` Claude Sonnet reports `S01`–`S25`, `380` raw items incl. `+5` reconciled starred `S13` items) -> Wave 3 Cross-Family Blind Critics (`5` Gemini critics `W3-A`..`W3-E`, adding `15` novel catastrophic-miss mechanisms `W3E-01`..`W3E-15`) -> Wave 4 Unified Plan (`395/395` zero-drop matrix) -> Wave 5 Live Hardening, Paradigm Tie-Breaker & Unified Governance Kernel.
- **Governing Engineering Laws:**
  1. **Efficiency Ladder:** `Delete / Do Nothing -> Reuse upstream binary/stdlib -> Config/Schema/Constraint -> Minimal custom code`.
  2. **Simplicity, Minimal-LOC & Subtraction Law:** Mandatory subtraction quota `>= 1` deleted/collapsed layer per `3` canonical `NOW` mechanisms (`20` unconditional + `2` spike-gated subtractions achieved vs `ceil(49/3) = 17` quota).
  3. **Fail-Closed & Zero Dual Write-Authority:** Unknown states -> `BLOCK`; advisory scanner outage -> HTTP `503`; incomplete closures -> `CLOSURE_INCOMPLETE_UNVERIFIED`; Git owns Immutable Facts, Postgres 16 `bp_overlay` owns durable trust/governance state, rebuildable `bp_fact_index` owns derived retrieval indexes.
  4. **Goodhart-Proof Paired Counter-Metrics:** Every quality metric is paired against a hard-to-game counter-metric and enforced by `bin/gate` Complexity Budget caps.

---

## 1. Executive Zero-Drop Reconciliation (`395 / 395` Items Accounted For)

Every single proposal across all 25 Wave 2 specialists (`S01`–`S25`, `380` true raw items after restoring `5` starred `S13` items `S13-02/03/06/08/09` dropped by the initial extractor regex) **plus** all `15` novel Wave 3-E catastrophic-miss mechanisms (`W3E-01`..`W3E-15`) is partitioned below with **0 silent drops (`100.0%` exact accounting)**:

| Disposition Bucket | Wave 2 (`S01`–`S25`, 380 items) | Wave 3-E (`W3E-01`..`W3E-15`, 15 items) | Unified Pinnacle Total (395 items) | Share |
| --- | ---: | ---: | ---: | ---: |
| **`NOW` (Canonical Surviving Mechanisms)** | **49** | **9** | **58** | 14.7% |
| **`NEXT` (Sequenced Post-Core Wave)** | **101** | **5** | **106** | 26.8% |
| **`DEFER_WITH_REASON` (Blocked on Hardware/Target/History)** | **49** | **1** | **50** | 12.7% |
| **`PRUNED_MERGED` (Deduplicated Into Canonical Owners)** | **172** | **0** | **172** | 43.5% |
| **`PRUNED_ALREADY_BUILT` (Verified Live at Baseline)** | **3** | **0** | **3** | 0.8% |
| **`PRUNED_REJECTED` (Theater / Premature / Ladder Violation)** | **6** | **0** | **6** | 1.5% |
| **TOTAL ACCOUNTED FOR (Zero Silent Drops)** | **380** | **15** | **395** | **100.0%** |

**Fleet Practicability Rollup (`395` items, audited live by `W3-B` on `macbook-pro`, `spark`, `machub`):**
- **`RUNS_TODAY`:** **`291`** (`73.7%` — `276` Wave 2 + `15` W3-E) — runnable right now with zero installs and zero kernel privilege changes.
- **`NEEDS_INSTALL`:** **`91`** (`23.0%`) — user-space packages/binaries/Docker images on existing 3-host ARM64 fleet.
- **`NEEDS_KERNEL_PRIV`:** **`6`** (`1.5%`) — blocked by `spark` `perf_event_paranoid=4`, `unprivileged_bpf_disabled=2`, `/dev/kvm` ACL, macOS SIP, or root device-mapper.
- **`NEEDS_NEW_HOST`:** **`7`** (`1.8%`) — requires bare-metal x86_64 Linux (`GenMC`/`KLEE`/`dudect`), restored `nova-win` (Windows/MSVC/UE5.8/RTX5080), or dedicated secondary PG16 DR host.

---

## 2. Unified Target Architecture (Hardened v5 + S25 Hybrid Kernel + 2-Table Governance Spine)

Wave 5 empirically settled the S25 paradigm challenge (`ADOPT_S25_HYBRID_KERNEL`, see Section 4) and collapsed 19+ colliding Wave 2 tables into **exactly 2 new Postgres 16 tables** (`bp_ledger`, `bp_ops_job`) inside `migrations/overlay/0003_governance_kernel.sql`, keeping persistent infrastructure flat at **1 stateful database engine (`Postgres 16`), 0 runtime npm dependencies, and 0 new always-on daemons**.

```mermaid
flowchart TD
    subgraph Intake["Untrusted Intake & Zero-Exec Sandbox (Track 1)"]
        GIT["Git Plumbing Intake (No Hooks/Replace/Symlinks/LFS)"]
        DBI["PG pg_catalog + SQLite pragma_table_xinfo Intake"]
        CBI["Frontend Wrappers (Clang Allowlist + Offline Go/TS)"]
    end

    subgraph Forge["4-Truth Mechanical Forge + S25 Verifying-Trace Memo Kernel"]
        T1["Truth 1: Static/ABI/Seam + RFC 8785 JCS Closure (-O/-Wl + Neg Deps)"]
        T2["Truth 2: Sanitized Traces (Quoted/$$ Scrub) + Static-vs-Dynamic Drift"]
        T3["Truth 3: Formal Spec + Blind Critic + Sealed Holdouts + Mutant Zoo"]
        T4["Truth 4: Tier-2 Physics Runner (Host-Fingerprinted, Skip != Pass)"]
        MEMO["S25 VerifyingMemoKernel (Trace + Negative Deps + Output-Hash Retraction + 3-Valued View)"]
    end

    subgraph Storage["Dual-Plane Postgres 16 (<= 15 Total Tables, Zero Dual Write-Authority)"]
        OV["bp_overlay (10 Core Tables: CAS, clock_timestamp() Leases, Taint, Pauses, Receipts)"]
        GOV["0003 Unified Governance Kernel (2 Tables: bp_ledger Hash-Chain + bp_ops_job Fenced Queue)"]
        FI["bp_fact_index (3 Rebuildable Tables: Lexical + UNION Semantic Blast Radius)"]
        TEN["DB-per-Tenant Isolation (template1/PUBLIC Revoked + Role Quotas)"]
    end

    subgraph QueryAndUX["Progressive Query Plane, Grounding & Governance Gate"]
        QP["HTTP/MCP Server (Loopback Origin Allowlist + Fatal UTF-8 + Prefix-First <= 2KB)"]
        GRD["Grounding S1/S2 (503 Fail-Closed + SSRF CIDR + ICANN-Only PSL + Tenant Quotas)"]
        DC["3-Layer Decision Cards (Bidi/ANSI Stripped + Content-Change Pause Invalidation)"]
        GATE["Base-Ref bin/gate + Complexity Budget Ratchet + Actuation TOCTOU Receipt Gate"]
    end

    GIT --> T1
    DBI --> T1
    CBI --> T1
    T1 --> MEMO
    T2 --> MEMO
    T3 --> MEMO
    T4 --> MEMO
    MEMO --> OV
    OV --> GOV
    OV --> FI
    TEN -. "isolates" .-> OV
    TEN -. "isolates" .-> FI
    OV --> QP
    FI --> QP
    GRD --> OV
    OV --> DC
    GOV --> GATE
    QP --> GATE
```

---

## 3. Top-30 Highest-ROI Sequenced Implementation DAG

Ordered by **Defect-Catching Yield / Complexity Cost** (`W3-D` admission metric). Wave 5 already built, integrated, and live-tested **23 of the Top 30** core mechanisms across 3 isolated lanes; the remaining items form the clean Wave 6 (`NEXT`) sequence.

```mermaid
flowchart LR
    subgraph W5A["Wave 5 Lane A: P0 Security & Epistemic Hardening (SHIPPED)"]
        A1["1. S18-03 RFC8785 JCS Collapse"]
        A2["2. S17-01/V-08 Quoted/$$ Sanitizer"]
        A3["3. S17-05/W3E-02 Compiler Allowlist + -O/-Wl"]
        A4["4. S01-02/04 + W3E-06 Git/pg_catalog/xinfo"]
        A5["5. S04-07 + W3E-04/14 clock_timestamp + Lease Fix + Pause Inval"]
        A6["6. S17-03 + S18-05/06 Origin/UTF-8 + Bidi + SSRF CIDR"]
        A7["7. S18-01/02 + S23-01/09 ICANN PSL + SemVer + template1/Quotas"]
    end

    subgraph W5B["Wave 5 Lane B: S25 Paradigm Spike (SHIPPED)"]
        B1["8. S25-01/02/03/06 VerifyingMemoKernel"]
        B2["9. 135-Case 9-Class Tie-Breaker -> ADOPT_S25_HYBRID"]
    end

    subgraph W5C["Wave 5 Lane C: Unified Governance Kernel (SHIPPED)"]
        C1["10. 0003 2-Table Kernel (bp_ledger + bp_ops_job)"]
        C2["11. S04/06/22 DB CHECK Constraints + Host Preflight"]
        C3["12. S20-01/04 bin/gate + Complexity Budget Ratchet"]
        C4["13. S10-01/S06-05 Live 4-Arm + Null-Policy Benchmark"]
        C5["14. W3E-08/09 Actuation TOCTOU Gate + PGID Orphan Reaper"]
    end

    subgraph W6["Wave 6: Live Headless Engine Wiring, Chaos & Blind Verification (SHIPPED)"]
        D1["15. S09-01 Wire Async PgOverlayStore + PgFactIndex into HTTP/MCP"]
        D2["16. S02-01 Stratified Retrieval Suite + Fusion Ablation (SUB-22)"]
        D3["17. W3E-04/05 Shadow Fact-Index Swap + Pool DDL Torture"]
        D4["18. S14-05 + S19-02 2-Session PG Interleaving + Crash Failpoints"]
        D5["19. W3E-11/12 MCP Sticky Ack Token + Cross-Branch Semantic OCC"]
        D6["20. S20-08 + S15-05 Git-Patch Sentinel Mutants + SQL/DDL Mutator"]
    end

    A1 --> A3 --> B1 --> B2
    A4 --> A5 --> C1 --> C2 --> C3
    A2 --> A6 --> A7 --> C4
    A5 --> C5 --> D1
    B2 --> D1 --> D2 --> D3 --> D4 --> D5 --> D6
```

| Rank | ID(s) | Mechanism | Status | Paired Counter-Metric |
| ---: | --- | --- | --- | --- |
| 1 | `S18-03` | Single RFC 8785 JCS canonicalizer (`packages/shared/src/canonical.ts`) | **SHIPPED (Wave 5)** | Identical across Bun 1.4.4 & 1.5.0; rejects `NaN`/`Infinity` |
| 2 | `W3E-14`, `V-04`, `S04-07` | Fix Lease-Erasure-to-`FRESH` in BOTH stores + `clock_timestamp()` + `REPEATABLE READ` `getNode` + `approval_pauses` invalidation on `contentChanged` | **SHIPPED (Wave 5)** | Zero false `FRESH` after lease expiry or re-ingest; `< 5 ms` single-tx read |
| 3 | `S17-01`, `V-08` | Fix quoted key/value secret regex, URL `@` password, PG `$$` literals, post-scrub slice in `adapters.ts` | **SHIPPED (Wave 5)** | `0` canary leaks across raw/quoted/SQL; `0%` non-secret corruption |
| 4 | `S17-05`, `W3E-02` | Strict compiler argv allowlist + trusted binary path + preserve `-O*`/`-Wl,*` in `closure-hash.ts` | **SHIPPED (Wave 5)** | `0` false rejections on valid C++23 compdbs; `100%` hostile flag block |
| 5 | `S01-02`, `S01-04`, `W3E-06` | Hardened Git plumbing (no hooks/fsmonitor/replace/symlinks/LFS), `pg_catalog.pg_attribute`, SQLite `pragma_table_xinfo` & strict withdrawn-rc1 floor | **SHIPPED (Wave 5)** | `0` false skips on valid tracked files; owner-vs-restricted-role column parity |
| 6 | `S18-06`, `S18-01`, `S18-02` | SSRF CIDR parser (`::ffff:`, `0.0.0.0`, CGNAT, `localhost.`, unblocking `fdic.gov`/`fc2.com`), ICANN-only PSL Sybil defense, strict SemVer 2.0.0 | **SHIPPED (Wave 5)** | `0` false rejections on public HTTPS; `0` free-hosting subdomain Sybil DoS |
| 7 | `S17-03`, `S18-05`, `V-05` | Loopback `Origin` allowlist + fatal UTF-8 `TextDecoder` + Bidi/ANSI stripping in Decision Cards + fix vacuous `security-adversarial.test.ts:125` | **SHIPPED (Wave 5)** | `< 1 ms` request overhead; legitimate UTF-8 preserved unmangled |
| 8 | `S23-01`, `S23-09`, `S24-06` | `template1` + `PUBLIC` DB revoke + `auditNoPublicDatabaseGrants` + PG role quotas + tenant-keyed `FetchTicketLimiter` + `UNION` diamond `semanticBlastRadius` | **SHIPPED (Wave 5)** | `0` cross-tenant `CONNECT`/quota interference; 20-layer diamond `< 100 ms` |
| 9 | `S25-01/02/03/06` | File-backed `VerifyingMemoKernel` + 135-case 9-class live head-to-head micro-spike (`ADOPT_S25_HYBRID_KERNEL`) | **SHIPPED (Wave 5)** | `0` false_fresh, `0` false_stale, `5.68x` smaller measured custom LOC (`1,714->302`), SQLite reopen hit |
| 10 | `S04-01/03/13`, `S06-01`, `S22-01` | Unified 2-table `0003_governance_kernel.sql` (`bp_ledger` + `bp_ops_job`) with PG `CHECK` constraints, hash chain, host preflight, Wilson/rule-of-three | **SHIPPED (Wave 5)** | `<= 15` total SQL tables (`15` live: `12` overlay + `3` fact-index); `0` ungrounded `VERIFIED` or weak `GOAL` |
| 11 | `S20-01/04`, `W3-D` | Base-ref `bin/gate` worktree runner (reads BASE `ratchet.json` + `migrations/RELEASED` SHA-256 ledger + JUnit XML anti-forgery) + tracked `.githooks/pre-push` (local; GitHub CI workflow deferred until `.github/` exists) | **SHIPPED_LOCAL (Wave 5)** | `0` skipped/todo tests; PR cannot weaken BASE `ratchet.json` or mutate released migrations |
| 12 | `S10-01`, `S06-05`, `SUB-01` | Delete hardcoded fake benchmark constants; live-executed 4-arm + `null_empty`/`null_return_all` Goodhart benchmark | **SHIPPED (Wave 5)** | `live_executed: true`; `null_return_all` caught at `100%` FP vs v5 `0%` FP |
| 13 | `S13-01/02/03` | `bp.event/1` NDJSON `O_APPEND` telemetry + `ABANDONED` crash-run denominator + torn-line loss accounting | **SHIPPED (Wave 5)** | `100%` started runs reach terminal or `ABANDONED`; `0` hot-DB analytics load |
| 14 | `W3E-08`, `W3E-09` | Atomic `verifyActuationReceipt` (rejects dummy `bp-ingest`/zero cursors & stale epochs) + `spawnIsolatedGroup` (`kill(-pgid, SIGKILL)` grandchild reaper) | **SHIPPED (Wave 5)** | `0` surviving grandchild PIDs (`ESRCH` live-verified); `0` dummy cursors accepted |
| 15 | `S07-01/07/09` | Fenced `SKIP LOCKED` `bp_ops_job` ledger with lane-0 S1 priority & DB `CHECK (depth <= 3)` causal loop breaker | **SHIPPED (Wave 5)** | `0` stale zombie fence commits; `0` unbounded self-triggering bot loops |
| 16 | `S09-01`, `SUB-03/04` | Wire async `PgOverlayStore` + `PgFactIndex` directly into `server.ts`/`mcp.ts`/`bp-ingest` and retire in-memory `OverlayStore` from server paths | **SHIPPED (Wave 6)** | `<= 20 s` E2E runtime; `0` hardcoded host paths; `0` skipped PG assertions |
| 17 | `S02-01`, `SUB-22` | Stratified 7-stratum golden retrieval suite + BM25/vector/graph fusion ablation (deleted `defaultEmbed` after proving `<=0` lift) | **SHIPPED (Wave 6)** | Abstention F1 `0.8571 >= 0.85` + `100%` `<2 KB` answer-bearing fact survival |
| 18 | `W3E-04` (Part 2), `S24-01` | `bp_fact_index` `(overlay_epoch_uuid, synced_logical_seq)` watermark + zero-blackout shadow-table atomic swap + drop-and-rebuild canonical diff | **SHIPPED (Wave 6)** | `lock_timeout='2s'`, `0` row/rank rebuild diffs, `FACT_INDEX_SKEW -> 503` |
| 19 | `S09-08`, `SUB-07/18` | Validate live HTTP/MCP/CLI responses against `schemas/envelope.schema.json` & load `schemas/receipt-truth-table.json` directly | **SHIPPED (Wave 6)** | `_prefix <= 30%` of `<2 KB` cap; `0` dead JSON schemas |
| 20 | `S14-05`, `S19-02` | Real PG16 2-session deterministic interleaving enumerator + deferred-trigger commit failpoints + `kill -9` + lost-COMMIT-ack retry | **SHIPPED (Wave 6)** | `100%` fault-fired canary (`fault_fired > 0`); `0` partial writes or sleeps |
| 21 | `S23-03` | Automated `pg_dump`/`pg_restore --create` + mandatory `rotateEpoch()` + restore-timeline/`db_oid` fence drill (clean-machine container `S09-02` remains queued) | **SHIPPED_CORE (Wave 6)** | `100%` pre-restore stale CAS rejected |
| 22 | `W3E-05`, `S11-01` | `Bun.SQL` pool-contamination & additive-DDL `0A000` torture + `EXPLAIN (FORMAT JSON, BUFFERS)` seq-scan & `<=3` query budget gate | **SHIPPED (Wave 6)** | `0` leaked advisory locks / `0A000` errors; `<=3` SQL queries on 120-node DAG |
| 23 | `W3E-11`, `W3E-12` | MCP server-side sticky-taint `ack_token` (post-compaction risk-amnesia brake) + cross-branch Blueprint Read-Set/Write-Set semantic OCC + `bin/bp-gate` | **SHIPPED (Wave 6)** | `0%` post-compaction bypass; orthogonal branches merge cleanly |
| 24 | `S20-08`, `S15-05` | 7 git-patch sentinel mutants (`governance/mutants/*.patch`) + 6 automated SQL/DDL operator mutants against live PG16 suite (replaces mock lambda zoo `SUB-13`) | **SHIPPED (Wave 6)** | `100%` kill rate (`7/7` git-patch in `<1s`, `6/6` SQL/DDL) |
| 25 | `S15-01`, `S14-07` | 220-step stateful model-based differential fuzz against live `PgOverlayStore` + ddmin shrinker (`40->2` cmds) + exhaustive finite-domain Cartesian truth tables | **SHIPPED (Wave 6)** | `0` divergences across `220` seeded sequences; shrunk counterexample `<= 10` cmds |
| 26 | `S15-03`, `S03-01` | Metamorphic closure-hash soundness (`clang++ -emit-llvm` IR equality + `-dump-raw-tokens` lexer diff) + cross-host ABI/128B-vs-64B probe TU | **SHIPPED (Wave 6)** | `0` false-fresh semantic edits; `0` false `abi_break` on `alignas(128)` |
| 27 | `S17-02`, `S17-04` | `MCP_TOOLS_SHA256` pin + HMAC single-use nonce override tokens (server-derived actor, awaited PG audit, bounded fallback nonce cache) | **SHIPPED (Wave 6)** | `100%` replayed/forged override tokens rejected; `RETRACTED` never overridden |
| 28 | `S21-01` (Part 2), `W3E-13` | `render_sha256` + `shown_order` + auto-bound `DEPENDS_ON` SHAs + `author_model_family <> critic_model_family` DB `CHECK` on `approval_pauses`/`decision_receipts` + R0/R1 suppression + R2/R3 downside ack | **SHIPPED (Wave 6)** | `0` R0/R1 pauses; `0` self-family `independent_family=true` rows |
| 29 | `S20-05`, `S13-05` | `Bun.Transpiler.scanImports` architecture layer DAG in `governance/gate.ts` + live `scipy.stats` cross-validated paired statistical gate (`SUB-12`) | **SHIPPED (Wave 6)** | A/A false-regression rate `<= 5%`; `0` upward imports (`physics-runner -> store`) |
| 30 | `S25-10`, `W3E-07`, `W3E-15` | Disjoint evidence-root provenance across Truths 1–4 + PG `data_checksums=on` + JSONB round-trip + single-CTE `MATERIALIZED FOR SHARE` `hasIneligibleAncestorTx` & `v_node_verdict` view | **SHIPPED (Wave 6)** | `<= 3` SQL queries on 120-node DAG ingest; `0` synthetic root-name splits |

---

## 4. Integrated 5-Strategy Scorecard & Live Wave 5 Empirical Proofs

### 4.1 Live-Executed 4-Arm + Null-Policy Goodhart Benchmark (`benchmarks/run_quality_benchmark.ts`)
Wave 5 **deleted** the hardcoded zero-execution `DEFAULT_BENCHMARK_TASKS` table (`SUB-01`, `V-09`) and replaced it with a live-executed benchmark running real `HybridRetriever`, `OverlayStore` retractions, `buildDecisionCard`, `stripPch` / `computeClosureHash`, and Goodhart Null Policies (`S06-05` + `S10-01`):

| Strategy Arm | Live Executed? | Seeded Bug Recall | False Positive Rate (Pristine) | Stale / Retracted Citation Rate | Median Tokens / Query | Sealed Holdout Pass Rate | Mutant Kill Rate | Verdict |
| --- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| **`null_empty`** (Goodhart Null 1) | YES | `0.00` | `0.00` | `0.00` | `1` | `0.00` | `0.00` | Fails recall & holdouts |
| **`null_return_all`** (Goodhart Null 2) | YES | `1.00` | **`1.00`** | **`1.00`** | `1` | `0.00` | `0.00` | Caught by paired FP & stale gates |
| **`raw_repo`** (Unindexed full-file read) | YES | `0.25` | `0.00` | `0.25` | `2,885` | `0.25` | `0.25` | High token cost + 25% stale cites |
| **`treesitter_rag`** (Top-K lexical chunks) | YES | `0.25` | `0.00` | `1.00` | `786` | `0.25` | `0.25` | No overlay taint -> 100% stale cites |
| **`static_scip_only`** (Static symbols/seams only) | YES | `0.25` | `0.00` | `0.25` | `1,258` | `0.25` | `0.25` | Misses runtime drift, overlay & SemVer |
| **`blueprint_forge_v5`** (4-Truth + Overlay + Cards) | **YES** | **`1.00`** | **`0.00`** | **`0.00`** | **`128`** | **`1.00`** | **`1.00`** | **PASS — beats all baselines & nulls** |

### 4.2 Live-Executed S25 Clean-Sheet Paradigm vs v5 Head-to-Head Tie-Breaker (`benchmarks/paradigm_head_to_head.ts`)
Ran **135 executable mutations** across all **9 labelled mutation classes** (`comment_only`, `semantic_memory_order_weaken`, `include_shadow_negative_dep`, `flag_change`, `compiler_upgrade`, `checker_rule_change`, `delete_dependency`, `revert_after_retract`, `extractor_output_dropped`):

| Metric | Gate Type | Arm A: `v5_baseline` (pre-W5 -> post-W5 hardening) | Arm B: `s25_memo_kernel` (`VerifyingMemoKernel`) | Tie-Breaker Outcome |
| --- | --- | ---: | ---: | --- |
| **`false_fresh` (Soundness failures)** | **HARD GATE (`== 0`)** | `45/135` pre-W5 -> **`30/135` post-W5** (`flag_change` closed `15->0`; `15` include-shadow + `15` revert-after-retract remain) | **`0 / 135`** | **S25 PASS** |
| **`clean_vs_incremental_mismatch`** | **HARD GATE (`== 0`)** | `15 / 135` | **`0 / 135`** | **S25 PASS** |
| **`false_stale_rate` (`comment_only`)** | **PAIRED GATE (`<= v5`)** | `1.00` (`15/15` over-invalidated) | **`0.00`** (`0/15`, early-cutoff!) | **S25 PASS** |
| **`persisted_across_reopen`** | **HARD GATE (`true`)** | `false` (`OverlayStore` in-memory) | **`true`** (file-backed SQLite reopen hit) | **S25 PASS** |
| **`custom_loc`** | **COMPLEXITY GATE (`>= 3x` drop)** | `1,638` pre-W5 -> **`1,714` post-W5** LOC | **`302` LOC** (**`5.68x`** smaller) | **S25 PASS** |
| **Binding Decision** | — | — | — | **`ADOPT_S25_HYBRID_KERNEL`** |

**Architectural Binding Outcome:** Adopt S25's **verifying-trace memo + negative-dependency probes (`S25-02`) + output-hash retraction table (`S25-03`) + 3-valued relational SQL verdict view (`S25-06`)** *inside* `blueprint-forge`'s hardened multi-tenant Postgres 16 Overlay (preserving Postgres ACID leases, `approval_pauses`, PITR epoch rotation, and DB-per-tenant isolation that pure Git+SQLite `S25-12` cannot satisfy). **P2 Unified Executable IR remains permanently rejected** due to common-mode failure.

---

## 5. W3-A Mandatory Subtraction Ledger (`20` Unconditional + `2` Spike-Gated)

**Quota Proof:** `49` canonical Wave 2 `NOW` mechanisms require `ceil(49 / 3) = 17` subtractions. We commit **`20` unconditional deletions/collapses (`1.18x` quota, ~1,415+ existing LOC deleted/collapsed + 14 speculative daemons/tools rejected pre-emptively)** plus **`2` spike-gated subtractions**:

| ID | Action | Target (`path:line`) | Est. LOC Saved | Replacement Rung | Status |
| --- | --- | --- | ---: | --- | --- |
| **SUB-01** | `DELETE` | `benchmarks/run_quality_benchmark.ts:1-168` (hardcoded scores) | **186** | Live 4-arm + Null-Policy `run_quality_benchmark.ts` (`S10-01`) | **EXECUTED (Wave 5)** |
| **SUB-02** | `DELETE` | `scripts/run_phase0_spike.py:1-171` (superseded regex prototype) | **172** | `scip-clang-adapter.ts` + `bin/bp-ingest` | **EXECUTED (Wave 6)** |
| **SUB-03** | `DELETE` | `packages/overlay/src/store.ts:29-294` (in-memory parallel store) | **266** | Async `PgOverlayStore` (`pg-store.ts`) | **EXECUTED (Wave 6)** |
| **SUB-04** | `COLLAPSE` | `packages/query-plane/src/retriever.ts:186-394` (in-memory maps) | **~160** | `PgFactIndex` + pure RRF | **EXECUTED (Wave 6)** |
| **SUB-05** | `DELETE` | `packages/grounding/src/policy.ts:22-72` (buggy SemVer parser) | **~40** | Strict SemVer 2.0.0 / `Bun.semver` (`S18-02`) | **HARDENED (Wave 5)** |
| **SUB-06** | `DELETE` | `packages/grounding/src/policy.ts:129-143` (6-entry `multiPartTlds`) | **15** | ICANN-only PSL + wildcard/exception (`S18-01`) | **EXECUTED (Wave 5)** |
| **SUB-07** | `COLLAPSE` | `store.ts:296-318` + `envelope.ts:31-56` duplicated tables | **~35** | Loader over `schemas/receipt-truth-table.json` | **EXECUTED (Wave 6)** |
| **SUB-08** | `COLLAPSE` | In-memory `FetchTicketLimiter` + `ProvisionalHold` shell | **~85** | SQL `fetch_ticket_ledger` + `provisional_holds` (`PgFetchTicketLimiter`, `PgProvisionalHoldStore`) | **EXECUTED (Wave 6)** |
| **SUB-09** | `DELETE` | `s2-exa-broker.ts:144-156` unbounded array wrapper | **13** | PG-backed `PgS2QuarantineStore` (`s1_claims.untrusted_quote_env`) | **EXECUTED (Wave 6)** |
| **SUB-10** | `DELETE` | `codebase-intake.ts:57-61` shell `which()` + `scip-clang-adapter.ts:288-303` | **19** | `Bun.which()` stdlib | **EXECUTED (Wave 5)** |
| **SUB-11** | `COLLAPSE` | Duplicate `sha256Hex`, `canonicalJson`, `mulberry`, `cmp`, raw `cli.ts:144` slice | **~65** | Single `packages/shared/src/canonical.ts` (RFC 8785 JCS) + `clipUtf8` | **EXECUTED (Wave 5)** |
| **SUB-12** | `DELETE` | `physics-runner.ts:109-165` hand-rolled stats & PRNG | **57** | Single `packages/shared/src/stats.ts` paired statistical gate (`S13-05`) | **EXECUTED (Wave 6)** |
| **SUB-13** | `DELETE` | `tests/gauntlet/property-and-self-mutation.test.ts:86-205` mock lambda zoo + vacuous `security-adversarial.test.ts:125` | **124** | `S20-08` 7 real git-patch sentinel mutants + `e.kind === "GRANTED"` | **EXECUTED (Wave 6)** |
| **SUB-14** | `DELETE` | Empty `forge/fetcher/` + hardcoded `tests/ingest.test.ts:11` + `information_schema.columns` (`db-intake.ts:24`) | **~10** | `import.meta.dir` + `pg_catalog.pg_attribute` (`S01-04`) | **EXECUTED (Wave 6)** |
| **SUB-15** | `COLLAPSE` | `scip-clang-adapter.ts:442-486` regex path filter | **~45** | Compiler argv allowlist + post-clang `-M/-MG/-H/-MM` `safeRealpath` (`S17-05`) | **EXECUTED (Wave 6)** |
| **SUB-16** | `COLLAPSE` | `pg-store.ts` duplicated `rev_deps` CTE + `hasIneligibleAncestorTx` N+1 loop | **~65** | Single `MATERIALIZED FOR SHARE` CTE + `v_node_verdict` (`S25-06`) | **EXECUTED (Wave 6)** |
| **SUB-17** | `COLLAPSE` | `pg-store.ts:139-165` 3-query `getEffectiveStateTx` | **~20** | Single `REPEATABLE READ` `v_node_verdict` query (`S25-06`) | **EXECUTED (Wave 6)** |
| **SUB-18** | `COLLAPSE` | Duplicated test envelope shape assertions | **~40** | Live validator over `schemas/envelope.schema.json` (`S09-08`) | **EXECUTED (Wave 6)** |
| **SUB-19** | `PREEMPTIVE COLLAPSE` | 6 colliding Wave 2 `0003_*.sql` migrations (19+ tables) + 7 overlapping ledgers | **~200+ avoided** | **2 tables (`bp_ledger`, `bp_ops_job`) in `0003_governance_kernel.sql`** + 1 `bp.event/1` NDJSON envelope | **EXECUTED (Wave 5)** |
| **SUB-20** | `PREEMPTIVE REJECT` | 14 tools/daemons/paradigms (`P2` Unified IR, OTel Collector/Jaeger/Grafana/Loki, Pact Broker, Redis, `pgBackRest`, `k6`, `benchstat`, Firecracker/CodeQL, KLEE, Vale, Lizard, OpenDP, arXiv scout) | **0 new daemons** | Existing PG16 + Bun + `uv` + Docker | **ENFORCED (`bin/gate`)** |
| **SUB-21** *(Spike-Gated)* | `COLLAPSE` | Manual staleness/taint glue (`pg-store.ts:315-395`, `closure-hash.ts:487-505`) | **~180** | S25 negative-dep probes + `retracted_output_sha256` + `v_node_verdict` wired into PG16 | **EXECUTED (Wave 6)** |
| **SUB-22** *(Ablation-Gated)* | `DELETE` | `retriever.ts:74-127` fake 128-dim `fnv1a` `defaultEmbed` | **54** | Deleted after `S02-01` 7-stratum ablation proved `<=0` Recall@10/MRR lift & lower Abstention F1 | **EXECUTED (Wave 6)** |

---

## 6. W3-D Complexity Budget, Collapse Architecture & Alert-Fatigue Lattice

Enforced locally via tracked `.githooks/pre-push` calling `bin/gate` (installed via `scripts/install-hooks.sh`; checks out BASE ref in a clean temporary worktree and reads BASE `governance/ratchet.json` + `migrations/RELEASED`; remote CI workflow deferred until `.github/` exists):

| Budget Dimension | Pre-W5 Baseline | Hard Pinnacle Cap | Wave 6 Live Observed (`bin/gate`) | Anti-Gaming Brake |
| --- | ---: | ---: | --- | --- |
| **Total Product Kernel LOC** (`packages/`, `forge/`, `migrations/`, `governance/`, `bin/`, `scripts/`) | `7,658` | **`<= 10,500`** | **`10,433` (`PASS`, `bin/gate` all 6 dirs; `22/22` SUB executed)** | Exceeding cap requires `>= 1:1` deletion; blocks passthrough file sharding |
| **Runtime Dependencies (`package.json` `dependencies`)** | `0` | **`0` (Hard Zero)** | **`0` (`PASS`)** | Checked mechanically by `checkComplexityBudget()` |
| **Total SQL Tables (`bp_overlay` + `bp_fact_index`)** | `13` (`10 + 3`) | **`<= 15`** | **`15` (`12` overlay + `3` fact-index; `0` tables added in Wave 6, `PASS`)** | Additive columns/views/existing ledgers only (`0004` + `0002`) |
| **Persistent Stateful Services / New Daemons** | `1` (Postgres 16) | **`<= 1` service / `0` new daemons** | **`1` / `0` (`PASS`)** | No Redis, Kafka, Temporal, OTel Collector, Grafana, or DuckDB ETL |
| **Always-Loaded Agent Instructions (`AGENTS.md`)** | `1,324` B | **`<= 4,000` B (`<= 1,000` tok)** | **`1,326` B (`PASS`)** | Paired with `S10-07` buried-warning adherence to prevent cryptic compression |
| **Human Interrupt & Fatigue Budget** | Unbounded | **`0` R0/R1 cards; `<= 3` R2/R3 / 24h; `0` live fake drills** | Enforced in `PgOverlayStore` + `bp_ledger` (`PASS`) | Four-tier routing lattice: `T1 BLOCK_HARD` (coalesced by `root_cause_id`), `T2 CAPABILITY_STATE` (never pages!), `T3 COALESCED_DIGEST` (`<= 10`/digest), `T4 SILENT_AUTO_LOG` |

---

## 7. W3-C + W3-E Security, Privacy, Anti-Gaming & Catastrophic-Miss Closure Ledger

### 7.1 Live v5 Vulnerabilities (`W3-C`: `9` P0 + `6` P1) & Wave 5 Closure Status
- **V-01 `[P0]` Compiler RCE & `#include` confinement (`scip-clang-adapter.ts`):** Wave 5 replaced denylist pass-through with strict argv allowlist & trusted binary path check + `-O*`/`-Wl,*` in `closure-hash.ts`; full Docker `--network none` + post-`-MM` `realpath` confinement queued in Wave 6 (`S17-05`/`09`).
- **V-02 `[P0]` Untrusted Git/`go list`/`tsc` intake (`repo-intake.ts`, `codebase-intake.ts`):** Wave 5 hardened `git` flags (`-c core.fsmonitor=false -c core.hooksPath=/dev/null --no-replace-objects`), excluded mode `120000` symlinks & LFS pointers, made secret path filtering case-insensitive, replaced shell `which()` with `Bun.which()`, and locked `go list` offline (`GOTOOLCHAIN=local GOPROXY=off`).
- **V-03 `[P0]` `information_schema.columns` silent 0-column drop (`db-intake.ts:24`):** **CLOSED in Wave 5** via `pg_catalog.pg_attribute` + `REPEATABLE READ READ ONLY` + `search_path=''` + SQLite `pragma_table_xinfo` & strict withdrawn `-rc1` floor check.
- **V-04 `[P0]` Overlay lease-expiry bypass, trust-state resurrection, frozen `now()` (`pg-store.ts`, `store.ts`):** **CLOSED in Wave 5** (`clock_timestamp()`, `REPEATABLE READ` reads, Lease-Erasure-to-`FRESH` blocked in both stores, `approval_pauses` invalidated on ancestor `contentChanged`).
- **V-05 `[P0]` Loopback server CSRF (`Origin`), non-fatal UTF-8, & vacuous security test (`server.ts`, `security-adversarial.test.ts:125`):** **CLOSED in Wave 5** (`Origin` allowlist -> `403`, fatal `TextDecoder`, JSON depth cap, and `e.kind === "GRANTED"` test fix; HMAC single-use nonce override upgrade queued in `S17-04`).
- **V-06 `[P0]` Decision Card Bidi/ANSI spoofing (`renderer.ts`, `card.ts`):** **CLOSED in Wave 5** via shared `stripControlAndBidi()` in `canonical.ts` & both renderers; `render_sha256` DB column binding queued in Wave 6 (`S21-04`).
- **V-07 `[P0]` Grounding SSRF & Sybil DoS (`s2-exa-broker.ts`, `policy.ts`):** **CLOSED in Wave 5** (full CIDR IPv4/IPv6 parser blocking `[::ffff:127.0.0.1]`, `0.0.0.0`, `100.64.0.0/10`, `localhost.` while unblocking `fdic.gov`/`fc2.com`; **ICANN-only PSL** collapsing `attacker1.github.io` + `attacker2.github.io` to 1 origin per W3-C's critical catch!).
- **V-08 `[P0]` Sanitizer quoted-secret bypass, URL `@` password, PG `$$`, & pre-scrub slice (`sanitizer.ts`, `adapters.ts:169`):** **CLOSED in Wave 5**.
- **V-09 `[P0]` Hardcoded zero-execution benchmark theater (`run_quality_benchmark.ts`):** **CLOSED in Wave 5** (deleted hardcoded scores; replaced with live-executed 4-arm + Null-Policy Goodhart harness).
- **V-10..V-15 `[P1]` Tenant `template1`/quotas, `UNION` diamond blast-radius, cross-tenant `FetchTicketLimiter`, AI-actor `ProvisionalHold` guard, UTF-8 `cli.ts` slice:** **CLOSED in Wave 5** across `db-per-tenant.ts`, `pg-fact-index.ts`, `policy.ts`, `provisional-holds.ts`, `envelope.ts`, and `cli.ts`.

### 7.2 Wave 2 Meta-System Security Rules Baked Into Pinnacle Design
1. **ICANN-Only PSL for Sybil Quorums (`W3-C` catch over `S18-01`):** Never set `allowPrivateDomains: true` for corroboration/quorum counts — free hosting (`github.io`, `vercel.app`, `pages.dev`) MUST collapse to 1 origin so 1 attacker cannot mint 2 subdomains to DoS `PAUSE_CONSUMERS`.
2. **Signed Waivers Only (`W3-C` catch over `S20-01`):** Never relax `ratchet.json` from plaintext commit trailers (`Ratchet-Relax:`); `bin/gate` executes merge-base `governance/gate.ts` in an isolated worktree.
3. **No Plaintext Secrets in Content-Addressed Immutable Stores (`W3-C` catch over `S25-12/13`):** Keep raw tenant blobs out of shared Merkle DAGs; use per-tenant AEAD encryption + per-tenant HMAC digests so crypto-purge (`S23-14`) shreds both data and confirmation oracles.
4. **No `strace` Against Live CLI Passwords (`W3-C` catch over `S12-05`):** Pass DB credentials via `PGPASSFILE`/env (never `--pg` CLI argv) and scrub `strace` artifacts through `sanitizer.ts`.

---

## 8. W3-B Host Provisioning & Fleet Reality Roadmap

### 8.1 Eight Verified Fleet Landmines (Live-Probed `2026-12-29`)
1. **`bun:sqlite` is `3.51.0` on `macbook-pro` and `3.43.2` on `machub` (`< 3.51.3` WAL-reset floor):** `db-intake.ts` enforces `>= 3.51.3` (and bans `3.52.0*`), so Macs require read-only warning mode or upgraded SQLite before unmocked Mac SQLite writer runs (`spark` `bun:sqlite` is `3.54.1`).
2. **`tsc 7.0.2` (`tsgo`) lacks `lib/typescript.js` AND exits `1` (`244` errors) on `blueprint-forge`:** Never rely on `ts.createProgram()` from `typescript@7.0.2` (`S04-12`/`S06-11`/`StrykerJS`); use already-installed `ast-grep 0.51.3` (`~/.local/bin/ast-grep`) or `Bun.Transpiler`, and add `@types/bun` + `@types/node` + `allowImportingTsExtensions` before gating `tsc --noEmit`.
3. **`bp-forge-pg-test` (`postgres:16-alpine`) runs musl libc 1.2.6:** Returns `NULL` for `datcollversion`/`pg_database_collation_actual_version`, lacks `pgvector`, and starts with `shared_preload_libraries=''` & `track_io_timing=off`. Use ICU locales (`tr-TR-x-icu` verified present) or Debian `postgres:16`, and pass `-c shared_preload_libraries=pg_stat_statements,auto_explain -c track_io_timing=on` for `S12-12`.
4. **Kernel/OS Hard Boundaries:** `spark` has `perf_event_paranoid=4` (so `Bun.which("perf")` is a **false positive!**), `unprivileged_bpf_disabled=2`, and `/dev/kvm` `root:kvm` ACL; macOS SIP blocks `dtrace` and `DYLD_INSERT_LIBRARIES` on system tools; Apple Clang 21 fails `-fsanitize=fuzzer`, `-fsanitize=memory`, and `-fsanitize=leak` (and lacks `llvm-xray`).
5. **100% ARM64 Reachable Fleet + Unreachable `nova-win`:** Zero x86_64 Linux runners probed; `scip-clang` publishes `arm64-macos` (install on `macbook-pro`), NOT `aarch64-linux`.
6. **Zero-Dep Repo vs 91 `NEEDS_INSTALL` Proposals:** Keep `dependencies: {}` at Hard Zero; adopt only audited optional `devDependencies` (with committed `bun.lock`) when a specific Wave 6 gate requires them.
7. **Hidden Present Local Tools Missed in W1-B:** `macbook-pro` ALREADY has `ast-grep 0.51.3`, `gitleaks 8.30.1`, `age`, OpenJDK `17.0.18` (unlocks `tla2tools.jar` natively!), `scipy 1.16.3`/`sklearn 1.8.0`, `postgrest/postgrest:v12.2.3`, `timeout`/`shuf`, and container-embedded `pgbench`/`pg_test_fsync`/`amcheck 1.3`.
8. **PATH Shadowing on `macbook-pro`:** `/opt/miniconda3/bin` precedes `/usr/bin` and `/opt/homebrew/bin`, shadowing `sqlite3` (`3.50.2` vs `3.51.0`), `python3`, `sample`, and `openssl` — always pin explicit paths or `uv run`.

### 8.2 Copy-Pasteable Host Provisioning Commands (Optional Wave 6+ Unlocks; Zero Executed During Plan)

| Host | Provisioning Scope & Approval Gate | Key Commands (see `research/wave-3/W3-B-practicability-fleet.md` §3 for full scripts) | Unlocks |
| --- | --- | --- | --- |
| **`macbook-pro`** (Darwin arm64) | User-space Homebrew + `uv` + pinned JAR (no `sudo`) | `brew install duckdb hyperfine oha z3 cbmc libfaketime squawk osv-scanner cmake ninja bear conftest bufbuild/buf/buf oasdiff`; `go install golang.org/x/perf/cmd/benchstat@latest`; download `tla2tools.jar` + SHA-256; optional `bun add -d @types/bun @types/node fast-check` | `S01-13`, `S02-02/07`, `S03-03/10`, `S11-03/04/10`, `S13-04`, `S14-01..04/08/15`, `S15-01/02`, `S18-08..10`, `S20-01` (`tsc`) |
| **`spark`** (Ubuntu 24.04 aarch64) | Part 1: `sudo apt` user-space tools; Part 2: **Explicit Carter security approval** before loosening `perf_event_paranoid`/`CAP_BPF`/`kvm` | `sudo apt-get install -y clang clang-tidy lld llvm ninja-build bear abigail-tools cbmc libfaketime dwarves heaptrack golang-go`; `sudo loginctl enable-linger "$USER"` (Part 2 kernel privs best moved to dedicated CI box) | `S03-08`, `S07-14` (libFuzzer), `S09-12`, `S11-13`, `S16-10`, `S18-07` (`abidiff`), `S19-09`; Part 2 unlocks `S11-11/12`, `S12-13`, `S17-16` |
| **`machub`** (Darwin arm64) | User-space parity (`bun 1.4.4 -> 1.5.x`, SIP stays ON) | `bun upgrade && brew install age ast-grep gitleaks typescript hyperfine duckdb && rustup component add rust-analyzer` | Fleet parity (`S01-12`, `S04-11`, `S18-11`, `S20-03/06`, `S25-13`) |
| **`docker-ephemeral`** | Pinned `@sha256` container images (`macbook-pro` & `spark`) | `docker pull oven/bun:1.5.0 postgres:16 pgvector/pgvector:pg16 ghcr.io/shopify/toxiproxy tufin/oasdiff bufbuild/buf mcr.microsoft.com/playwright:v1.52.0-noble gcc:13-bookworm` (pass `--cap-add=SYS_PTRACE --network none` for container `strace`!) | `S02-10`, `S04-09/14`, `S08-08`, `S09-02/11`, `S10-02/12`, `S12-05/12/15`, `S17-09`, `S18-08/09/12`, `S19-10` |
| **New Hosts (`NEEDS_NEW_HOST`)** | 1) Bare-metal x86_64 Linux CI runner; 2) Restore `nova-win` (Windows/MSVC/UE5.8/RTX5080); 3) Always-on secondary PG16 DR host | Provision isolated x86_64 Linux box with KVM + `perf_event_paranoid=1` + `GenMC` + `KLEE` + `dudect` + x86_64 `scip-clang`; restore `nova-win` Tailscale/SSH; stand up secondary PG16 + `age` DR host | `S03-15`, `S04-16`, `S14-12/16`, `S17-15`, `S23-05`, `S25-09` (plus clean x86_64 host for `S11-11/12`, `S17-16`, `S19-16`) |

---

## 9. Complete Zero-Drop 395-Item Master Value-Justification Matrix (`S01-01`..`S25-14` + `W3E-01`..`W3E-15`)

Every single item from all 25 Wave 2 specialist reports (`380` items) and Wave 3-E catastrophic-miss audit (`15` items) — **`395 / 395` rows verified programmatically with zero omissions**.

| ID | Track | Raw Tag | Final Disposition | Fleet Practicability | Wave 5 Status | Value / Efficiency-Ladder Justification & Canonical Owner |
| --- | --- | --- | --- | --- | --- | --- |
| `S01-01` | S01 | `NOW` | `PRUNED_MERGED -> S25-06` | `RUNS_TODAY` | SUBSUMED | Tri-state completeness ledger subsumed by S25-06 3-valued SQL verdict view + required edge coverage |
| `S01-02` | S01 | `NOW` | `NOW` | `RUNS_TODAY` | SHIPPED_W5 (`repo-intake.ts`: hardened git flags, mode `120000` symlink/LFS exclusion, case-insensitive secret filter) | Hardened git-plumbing intake (`repo-intake.ts:57-63`) + skip ledger for symlinks `120000`, LFS, submodules |
| `S01-03` | S01 | `NOW` | `PRUNED_MERGED -> S01-02` | `RUNS_TODAY` | SUBSUMED | Symlink/LFS/submodule/non-UTF-8 skip ledger merged into S01-02; bidi/case-collision into S18-05 |
| `S01-04` | S01 | `NOW` | `NOW` | `RUNS_TODAY` | SHIPPED_W5 (`db-intake.ts`: `pg_catalog.pg_attribute`, `REPEATABLE READ READ ONLY`, `search_path=''`, `pragma_table_xinfo`, strict withdrawn-rc1 check) | `pg_catalog` authority (fixes `db-intake.ts:24` `information_schema.columns`), zero-row firewall, latent-state, single-txn SQLite |
| `S01-05` | S01 | `NOW` | `PRUNED_MERGED -> S01-04` | `RUNS_TODAY` | SUBSUMED | Zero-row firewall & `pg_stats` value-column ban merged into S01-04 |
| `S01-06` | S01 | `NOW` | `PRUNED_MERGED -> S01-04` | `RUNS_TODAY` | SUBSUMED | Deterministic PG snapshot (`search_path`/OID-free order) merged into S01-04 |
| `S01-07` | S01 | `NOW` | `PRUNED_MERGED -> S01-04` | `RUNS_TODAY` | SUBSUMED | Latent-state catalog findings (`convalidated`/`indisvalid`/`tgenabled`/`FORCE RLS`) merged into S01-04 |
| `S01-08` | S01 | `NOW` | `PRUNED_MERGED -> S01-04` | `RUNS_TODAY` | SUBSUMED | `db-intake.ts:130` already opens `readonly: true` without `immutable=1`; single-txn read wrap folded into S01-04 |
| `S01-09` | S01 | `NOW` | `PRUNED_ALREADY_BUILT` | `RUNS_TODAY` | EXISTING | SQLite `>=3.51.3` floor & banned `3.52.0` gate already live (`db-intake.ts:97-111`; `tests/ingest.test.ts:96-102`) |
| `S01-10` | S01 | `NOW` | `PRUNED_MERGED -> S20-04` | `RUNS_TODAY` | SUBSUMED | Migration checksum ledger merged into S20-04 `migrations/RELEASED` + `#HEAD` conflict gate |
| `S01-11` | S01 | `NEXT` | `PRUNED_MERGED -> S25-02` | `RUNS_TODAY` | SUBSUMED | Incremental closure with negative deps merged into S25-02 |
| `S01-12` | S01 | `NEXT` | `PRUNED_MERGED -> S17-09` | `NEEDS_INSTALL` | SUBSUMED | Frontend execution-safety manifest merged with its enforcement syscall oracle S17-09 |
| `S01-13` | S01 | `NEXT` | `NEXT` | `NEEDS_INSTALL` | QUEUED | Contract intake (OpenAPI/Protobuf/GraphQL/JSON Schema) with local-only `$ref` resolution |
| `S01-14` | S01 | `NOW` | `PRUNED_MERGED -> S21-12` | `RUNS_TODAY` | SUBSUMED | `IngestBlock.resolution_hint` already built (`codebase-intake.ts:27-35`); executable hint check merged into S21-12 |
| `S01-15` | S01 | `NOW` | `PRUNED_ALREADY_BUILT` | `RUNS_TODAY` | EXISTING | Self-dogfood determinism already tested (`tests/ingest.test.ts:24-62`); coverage-drop guard folded into S09-01/S20-01 |
| `S02-01` | S02 | `NOW` | `NOW` | `RUNS_TODAY` | QUEUED | Stratified golden retrieval suite (7 strata + decoys) + `trec_eval` CIs + fusion ablation + abstention F1 + metamorphic order checks |
| `S02-02` | S02 | `NOW` | `PRUNED_MERGED -> S02-01` | `NEEDS_INSTALL` | SUBSUMED | Metric engine + `trec_eval` cross-validation merged into S02-01 |
| `S02-03` | S02 | `NOW` | `PRUNED_MERGED -> S25-06` | `RUNS_TODAY` | SUBSUMED | Independent SQL recursive CTE purity oracle merged into S25-06 3-valued verdict view |
| `S02-04` | S02 | `NOW` | `PRUNED_MERGED -> S02-01` | `RUNS_TODAY` | SUBSUMED | Lexical-pollution decoy stratum merged into S02-01 |
| `S02-05` | S02 | `NOW` | `PRUNED_MERGED -> S02-01` | `RUNS_TODAY` | SUBSUMED | BM25/vector/graph/RRF ablation matrix runs directly over S02-01 golden suite (decides `SUB-22`) |
| `S02-06` | S02 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Confirmed-over-inferred boost calibration after S02-01 baseline exists |
| `S02-07` | S02 | `NOW` | `PRUNED_MERGED -> S09-08` | `NEEDS_INSTALL` | SUBSUMED | UTF-8 `<2 KB` byte cap merged into S09-08 (already enforced at `envelope.ts:63`); fact survival tracked in S02-01 |
| `S02-08` | S02 | `NOW` | `PRUNED_MERGED -> S14-05` | `RUNS_TODAY` | SUBSUMED | Epoch-skew snapshot linearizability across legs merged into S14-05 PG concurrency harness |
| `S02-09` | S02 | `NOW` | `PRUNED_MERGED -> S04-07` | `RUNS_TODAY` | SUBSUMED | Lease-expiry boundary & injected clock merged into S04-07 |
| `S02-10` | S02 | `NEXT` | `DEFER_WITH_REASON` | `NEEDS_INSTALL` | DEFERRED | No `pgvector` HNSW index in `migrations/fact-index/0001_init.sql` (uses `double precision[]` without ANN) |
| `S02-11` | S02 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Embedding/tokenizer/FTS drift sentinel (wait for non-hash embeddings; collation is in S18-12) |
| `S02-12` | S02 | `NOW` | `PRUNED_MERGED -> S24-01` | `RUNS_TODAY` | SUBSUMED | Full-rebuild equivalence + total-order tie-break merged into S24-01 |
| `S02-13` | S02 | `NOW` | `PRUNED_MERGED -> S02-01` | `RUNS_TODAY` | SUBSUMED | Abstention F1 with per-leg raw-score gates merged into S02-01 |
| `S02-14` | S02 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Pooled-judgment `bpref` & contamination controls for expanding S02-01 qrels |
| `S02-15` | S02 | `NEXT` | `PRUNED_MERGED -> S24-06` | `RUNS_TODAY` | SUBSUMED | Cross-tenant retrieval leak canary merged into S24-06 |
| `S02-16` | S02 | `DEFER` | `DEFER_WITH_REASON` | `RUNS_TODAY` | DEFERRED | Specialist-deferred: no latency baseline yet; `hyperfine` is `MISSING` on all hosts |
| `S03-01` | S03 | `NOW` | `NOW` | `RUNS_TODAY` | QUEUED | Cross-host C++ ABI/layout & memory-geometry gate (`sizeof`/`alignof`/`offsetof`/`char` signedness/128 B M4 vs 64 B GB10) |
| `S03-02` | S03 | `NOW` | `PRUNED_MERGED -> S03-01` | `RUNS_TODAY` | SUBSUMED | Target-dependent primitive lint (`char`/`wchar_t`/`long double`) merged into S03-01 |
| `S03-03` | S03 | `NOW` | `PRUNED_MERGED -> S17-05` | `NEEDS_INSTALL` | SUBSUMED | Multi-variant compile-database receipt merged into S17-05 compdb normalization/sandbox |
| `S03-04` | S03 | `NOW` | `DEFER_WITH_REASON` | `RUNS_TODAY` | DEFERRED | No Python `ctypes` FFI bindings in `blueprint-forge` or current C++ targets |
| `S03-05` | S03 | `NOW` | `PRUNED_MERGED -> S03-11` | `RUNS_TODAY` | SUBSUMED | Bun/Node i64/NUL/surrogate value-fidelity corpus merged into S03-11 |
| `S03-06` | S03 | `NOW` | `NEXT` | `RUNS_TODAY` | QUEUED | No-unwind C++/Rust/Node-API FFI boundary harness when native FFI target lands |
| `S03-07` | S03 | `NEXT` | `DEFER_WITH_REASON` | `NEEDS_INSTALL` | DEFERRED | No `pybind11` multi-module extension target in repo |
| `S03-08` | S03 | `NEXT` | `NEXT` | `NEEDS_INSTALL` | QUEUED | Cross-toolchain ABI link/load matrix (`libstdc++`/`libc++`/`hardware_destructive_interference_size`) |
| `S03-09` | S03 | `NOW` | `PRUNED_MERGED -> S17-03` | `RUNS_TODAY` | SUBSUMED | Split-chunk HTTP/UTF-8 stream fuzzing exercises `server.ts:40-55` `readBody()` directly inside S17-03 (no SSE endpoint exists) |
| `S03-10` | S03 | `DEFER` | `DEFER_WITH_REASON` | `NEEDS_INSTALL` | DEFERRED | Specialist-deferred: no Protobuf/gRPC seam verified in repo |
| `S03-11` | S03 | `NOW` | `NOW` | `RUNS_TODAY` | PARTIAL_W5 (`canonical.ts` + PG `REPEATABLE READ` + SQLite `pragma_table_xinfo`; `int8 > 2^53` fuzz NEXT) | Live SQL & JS wire-fidelity seam contract (PG `int8 > 2^53` on `pg-store.ts:62,107`, PG µs→JS ms, SQLite `STRICT`, NUL/surrogates) |
| `S03-12` | S03 | `NEXT` | `DEFER_WITH_REASON` | `NEEDS_INSTALL` | DEFERRED | No live AWS EventBridge/DynamoDB/KV runtime in `blueprint-forge` |
| `S03-13` | S03 | `NOW` | `NEXT` | `RUNS_TODAY` | QUEUED | Dynamic `env` contract (`"false"` truthy, Bun auto-`.env`) once runtime config loader exists |
| `S03-14` | S03 | `NEXT` | `DEFER_WITH_REASON` | `NEEDS_INSTALL` | DEFERRED | No WebAssembly target or wasm runtime in `blueprint-forge` |
| `S03-15` | S03 | `DEFER` | `DEFER_WITH_REASON` | `NEEDS_NEW_HOST` | DEFERRED | Specialist-deferred: UBT/UE 5.8 & `nvcc` on `nova-win` `UNREACHABLE` |
| `S04-01` | S04 | `NOW` | `NOW` | `RUNS_TODAY` | SHIPPED_W5 (`0003_governance_kernel.sql` `bp_ledger` + `chk_verified_assumption_evidence` + `disproveAssumptionAndTaint`) | 5-state Assumption registry (`CHECK`) + ADG wired into `bp_overlay` `RETRACTS_ERROR` taint (`0003_epistemic_ledgers.sql`) |
| `S04-02` | S04 | `NOW` | `PRUNED_MERGED -> S04-01` | `RUNS_TODAY` | SUBSUMED | Assumption Dependency Graph (`assumption_edge`) merged into S04-01 |
| `S04-03` | S04 | `NOW` | `NOW` | `RUNS_TODAY` | SHIPPED_W5 (`probeHostFingerprint` in `packages/governance/src/kernel.ts`) | Canonical host+toolchain+checker fingerprint bound to receipts, facts, baselines & closure keys (+ macOS `fsync` honesty stamp) |
| `S04-04` | S04 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Durability-semantics probe (`F_FULLFSYNC` vs `fsync` via `pg_test_fsync`); macOS honesty flag stamped in S04-03 |
| `S04-05` | S04 | `NOW` | `PRUNED_MERGED -> S03-01` | `RUNS_TODAY` | SUBSUMED | Memory-geometry & false-sharing granularity probe merged into S03-01 |
| `S04-06` | S04 | `NEXT` | `DEFER_WITH_REASON` | `RUNS_TODAY` | DEFERRED | ISA/HWCAP SVE/SME/MTE probe premature: no SIMD/SVE/MTE native kernels in repo |
| `S04-07` | S04 | `NOW` | `NOW` | `NEEDS_INSTALL` | SHIPPED_W5 (`clock_timestamp()` in `pg-store.ts` & `0003_governance_kernel.sql` + Lease-Erasure-to-`FRESH` closure) | Clock-premise inversion for leases (injected `Clock`, NTP step, PG `now()` vs `clock_timestamp()` at `pg-store.ts:154,224`, `timestamptz` DDL check) |
| `S04-08` | S04 | `NOW` | `PRUNED_MERGED -> S18-05` | `RUNS_TODAY` | SUBSUMED | APFS NFD vs ext4 NFC path-identity premise merged into S18-05 |
| `S04-09` | S04 | `NEXT` | `PRUNED_MERGED -> S18-12` | `RUNS_TODAY` | SUBSUMED | Collation/locale drift probe merged into S18-12 |
| `S04-10` | S04 | `NEXT` | `PRUNED_MERGED -> S14-05` | `RUNS_TODAY` | SUBSUMED | Isolation-level / CAS Hermitage anomaly tests merged into S14-05 |
| `S04-11` | S04 | `NOW` | `PRUNED_MERGED -> S04-03` | `RUNS_TODAY` | SUBSUMED | Cross-host toolchain-skew receipt matrix merged into S04-03 |
| `S04-12` | S04 | `NOW` | `NEXT` | `NEEDS_INSTALL` | QUEUED | Implicit-assumption static extractor via `tsc` Compiler API (build after S04-01 registry lands) |
| `S04-13` | S04 | `NOW` | `NOW` | `RUNS_TODAY` | SHIPPED_W5 (`probeHostFingerprint` `USABLE`/`ABSENT`/`DENIED` preflight; skip != pass) | Capability preflight & fail-closed verdict taxonomy (`USABLE`/`DENIED`/`MISSING`, cgroup OOM→`UNKNOWN`, `sampled != PROVEN`) |
| `S04-14` | S04 | `NEXT` | `NEXT` | `NEEDS_INSTALL` | QUEUED | Seeded network/FS fault schedules (Toxiproxy) for multi-host deployment |
| `S04-15` | S04 | `NEXT` | `PRUNED_MERGED -> S20-08` | `RUNS_TODAY` | SUBSUMED | Probe mutation against planted-false environment merged into S20-08 |
| `S04-16` | S04 | `DEFER` | `DEFER_WITH_REASON` | `NEEDS_NEW_HOST` | DEFERRED | Specialist-deferred: no GPU code in repo and `nova-win` unreachable |
| `S05-01` | S05 | `NOW` | `NEXT` | `NEEDS_INSTALL` | QUEUED | Typed directive manifest JSON Schema + tombstones + token budget (premature for current 14-line `AGENTS.md`) |
| `S05-02` | S05 | `NOW` | `PRUNED_MERGED -> S20-08` | `RUNS_TODAY` | SUBSUMED | Must-fail/must-pass directive conformance merged into S20-08 |
| `S05-03` | S05 | `NOW` | `PRUNED_MERGED -> S04-13` | `RUNS_TODAY` | SUBSUMED | Fail-closed `PASS`/`FAIL`/`ERROR`/`UNKNOWN` verdict contract merged into S04-13 |
| `S05-04` | S05 | `NOW` | `PRUNED_MERGED -> S20-01` | `RUNS_TODAY` | SUBSUMED | Judge-from-base-ref rule merged into S20-01 `bin/gate` worktree runner |
| `S05-05` | S05 | `NOW` | `NEXT` | `NEEDS_INSTALL` | QUEUED | Narrowest-layer directive compiler flagging compilable prose once S05-01 manifest is populated |
| `S05-06` | S05 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Monotone deny-overrides precedence resolver (`global→org→tenant→repo→package→task`) |
| `S05-07` | S05 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Agent context load receipt (`file`, `hash`, `reason`) |
| `S05-08` | S05 | `NOW` | `PRUNED_MERGED -> S17-02` | `RUNS_TODAY` | SUBSUMED | Instruction/data provenance boundary merged into S17-02 |
| `S05-09` | S05 | `NEXT` | `PRUNED_MERGED -> S22-09` | `RUNS_TODAY` | SUBSUMED | Directive evaluation & override ledger merged into S22-09 |
| `S05-10` | S05 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Blast-radius dry-run audit mode for directive edits |
| `S05-11` | S05 | `NEXT` | `DEFER_WITH_REASON` | `NEEDS_INSTALL` | DEFERRED | Paired LLM ablation per directive requires `promptfoo`/Inspect + model spend & populated manifest |
| `S05-12` | S05 | `NOW` | `PRUNED_MERGED -> S05-01` | `RUNS_TODAY` | SUBSUMED | Instruction token budget merged into S05-01 |
| `S05-13` | S05 | `NOW` | `PRUNED_MERGED -> S05-01` | `RUNS_TODAY` | SUBSUMED | Directive lifecycle & retired-ID tombstones merged into S05-01 |
| `S05-14` | S05 | `DEFER` | `DEFER_WITH_REASON` | `NEEDS_INSTALL` | DEFERRED | Specialist-deferred: Z3 symbolic policy conflict analysis unnecessary for small finite rule set |
| `S06-01` | S06 | `NOW` | `NOW` | `NEEDS_INSTALL` | SHIPPED_W5 (`0003_governance_kernel.sql` `chk_goal_proof_class` + `evaluateMilestoneGate` + Null-Policy Goodhart benchmark) | Goal-Contract schema + bidirectional `bp_overlay` traceability + proof-class lattice + paired counter-metrics + Goodhart probe + `GOAL_REGRESSED` |
| `S06-02` | S06 | `NOW` | `PRUNED_MERGED -> S06-01` | `RUNS_TODAY` | SUBSUMED | Bidirectional outcome traceability graph merged into S06-01 |
| `S06-03` | S06 | `NOW` | `PRUNED_MERGED -> S06-01` | `RUNS_TODAY` | SUBSUMED | Milestone-proof class lattice (extending `schemas/receipt-truth-table.json`) merged into S06-01 |
| `S06-04` | S06 | `NOW` | `PRUNED_MERGED -> S20-08` | `RUNS_TODAY` | SUBSUMED | Outcome-negation vacuous-proof detector (`negate.patch`) merged into S20-08 |
| `S06-05` | S06 | `NOW` | `PRUNED_MERGED -> S06-01` | `RUNS_TODAY` | SUBSUMED | Null-policy Goodhart baseline probe merged into S06-01 |
| `S06-06` | S06 | `NOW` | `PRUNED_MERGED -> S06-01` | `RUNS_TODAY` | SUBSUMED | Paired counter-metric schema enforcement merged into S06-01 |
| `S06-07` | S06 | `NOW` | `NEXT` | `RUNS_TODAY` | QUEUED | Pareto-frontier dominance filter on multi-objective Decision Cards (premature for 2-option R2/R3 cards) |
| `S06-08` | S06 | `NOW` | `PRUNED_MERGED -> S06-01` | `RUNS_TODAY` | SUBSUMED | `GOAL_REGRESSED` append-only watch merged into S06-01 |
| `S06-09` | S06 | `NEXT` | `PRUNED_MERGED -> S04-01` | `RUNS_TODAY` | SUBSUMED | Receipt freshness / assumption-invalidated staleness merged into S04-01 ADG + existing CAS |
| `S06-10` | S06 | `NEXT` | `PRUNED_MERGED -> S04-01` | `RUNS_TODAY` | SUBSUMED | Assumption register with falsifiers exact duplicate of S04-01 |
| `S06-11` | S06 | `NEXT` | `PRUNED_REJECTED` | `NEEDS_INSTALL` | REJECTED | **Theater/FP noise:** symbol-level PR scope-drift detector is brittle while `scip-clang`/`scip-typescript` are `MISSING` |
| `S06-12` | S06 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Executable kill/pivot/rollback predicates tied to S07-08 deadman once live telemetry runs |
| `S06-13` | S06 | `NEXT` | `DEFER_WITH_REASON` | `RUNS_TODAY` | DEFERRED | OKR/GQM decomposition arithmetic check premature before multi-level goal hierarchies exist |
| `S06-14` | S06 | `NEXT` | `PRUNED_MERGED -> S04-03` | `RUNS_TODAY` | SUBSUMED | Baseline commit+host+tool pinning merged into S04-03 |
| `S06-15` | S06 | `DEFER` | `DEFER_WITH_REASON` | `RUNS_TODAY` | DEFERRED | Specialist-deferred: ceiling/feasibility pre-check requires labelled goal dataset first |
| `S07-01` | S07 | `NOW` | `NEXT` | `RUNS_TODAY` | SHIPPED_W5 (`0003_governance_kernel.sql` `bp_ops_job` fenced `SKIP LOCKED` ledger + lane 0 + causal `depth <= 3`) | Fenced PG job ledger (`SKIP LOCKED`, monotonic fence, attempt-at-claim DLQ, S1 lane, causal guard, slot pool) — zero worker daemons exist yet |
| `S07-02` | S07 | `NOW` | `PRUNED_MERGED -> S04-03` | `RUNS_TODAY` | SUBSUMED | Action-key toolchain fingerprint merged into S04-03; single-flight into S07-01 |
| `S07-03` | S07 | `NOW` | `PRUNED_MERGED -> S14-05` | `RUNS_TODAY` | SUBSUMED | Commit-order sequence gap guard merged into S14-05 |
| `S07-04` | S07 | `NOW` | `PRUNED_MERGED -> S07-01` | `RUNS_TODAY` | SUBSUMED | Failure taxonomy, jitter backoff & attempt-at-claim DLQ merged into S07-01 |
| `S07-05` | S07 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Deterministic DLQ replay bundle revalidating current overlay state before writing |
| `S07-06` | S07 | `NOW` | `NEXT` | `RUNS_TODAY` | QUEUED | Worker/PR/token/API-spend budget breakers + container caps (no background worker daemon yet; PG quotas & fetch DB `CHECK` are `NOW` in S23-09) |
| `S07-07` | S07 | `NOW` | `PRUNED_MERGED -> S07-01` | `RUNS_TODAY` | SUBSUMED | Reserved `S1`/retraction lane & anti-coalescing drop merged into S07-01 |
| `S07-08` | S07 | `NOW` | `NEXT` | `RUNS_TODAY` | QUEUED | Deadman + planted negative canary + schema-validated automation catalog (build when first scheduled job turns on) |
| `S07-09` | S07 | `NOW` | `PRUNED_MERGED -> S07-01` | `RUNS_TODAY` | SUBSUMED | Causal-chain anti-self-triggering guard merged into S07-01 |
| `S07-10` | S07 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Automation promotion ladder (`shadow→dry-run→canary→on`) with automatic demotion |
| `S07-11` | S07 | `NEXT` | `DEFER_WITH_REASON` | `RUNS_TODAY` | DEFERRED | Root-cause DAG alert coalescing premature until live alerting volume exists |
| `S07-12` | S07 | `NOW` | `PRUNED_MERGED -> S07-08` | `RUNS_TODAY` | SUBSUMED | Schema-validated automation catalog merged into S07-08 |
| `S07-13` | S07 | `NEXT` | `DEFER_WITH_REASON` | `RUNS_TODAY` | DEFERRED | Demand-driven Fetch/Research tickets wait for live S2 fetcher + worker loop |
| `S07-14` | S07 | `NEXT` | `NEXT` | `NEEDS_INSTALL` | QUEUED | Bounded self-healing: `git bisect run` culprit localization + `fast-check`/libFuzzer crash shrinking |
| `S07-15` | S07 | `NEXT` | `NEXT` | `NEEDS_INSTALL` | QUEUED | Escaped-defect & OSV CVE feedback loop into mutant zoo (with holdout burn budget) |
| `S07-16` | S07 | `NOW` | `NEXT` | `RUNS_TODAY` | SHIPPED_W5 (`bp_ledger` hash-chained append-only audit + `verifyChain()`) | Cryptographic hash-chain on `bp_overlay_events`/`decision_receipts` (`REVOKE UPDATE/DELETE` is `NOW` inside S23-01) |
| `S08-01` | S08 | `NOW` | `NEXT` | `RUNS_TODAY` | QUEUED | Claim-class authority lattice + W3C `TextQuoteSelector` + PG `int8range` `CONTESTED` matrix (wait until live S2 crawler exists; `forge/fetcher/` is empty) |
| `S08-02` | S08 | `NOW` | `PRUNED_MERGED -> S08-01` | `NEEDS_INSTALL` | SUBSUMED | W3C `TextQuoteSelector` quote-in-context verifier merged into S08-01 |
| `S08-03` | S08 | `NOW` | `NEXT` | `NEEDS_INSTALL` | QUEUED | Immutable WARC/Memento archive once live external HTTP fetcher exists (`s2-exa-broker.ts:116` already hashes snapshots) |
| `S08-04` | S08 | `NOW` | `NEXT` | `RUNS_TODAY` | QUEUED | Independent-origin MinHash/LSH echo-chamber & circular-citation `derives_from` graph |
| `S08-05` | S08 | `NOW` | `PRUNED_MERGED -> S08-01` | `RUNS_TODAY` | SUBSUMED | `CONTESTED` scope-overlap reconciliation matrix merged into S08-01 |
| `S08-06` | S08 | `NOW` | `PRUNED_MERGED -> S04-03` | `RUNS_TODAY` | SUBSUMED | Version/environment-scoped claims bound to toolchain merged into S04-03 |
| `S08-07` | S08 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Cold-start knowledge-gap ladder (`UNCOVERED→primary feed→scoped search→human ticket`) |
| `S08-08` | S08 | `NEXT` | `NEXT` | `NEEDS_INSTALL` | QUEUED | Executable ≤50-line micro-spike as top-tier evidence in Docker |
| `S08-09` | S08 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Per-claim-class TTL half-lives + OSV/GHSA live vuln-feed invalidation |
| `S08-10` | S08 | `NEXT` | `DEFER_WITH_REASON` | `RUNS_TODAY` | DEFERRED | RFC-index XML / WG21 obsoletes+errata resolver premature before live standards corpus ingestion |
| `S08-11` | S08 | `NOW` | `PRUNED_MERGED -> S17-02` | `NEEDS_INSTALL` | SUBSUMED | Fetched-content prompt-injection quarantine merged into S17-02 |
| `S08-12` | S08 | `NOW` | `NEXT` | `RUNS_TODAY` | QUEUED | Reproducible research cache keyed by S18-03 JCS hash + offline replay |
| `S08-13` | S08 | `NEXT` | `DEFER_WITH_REASON` | `RUNS_TODAY` | DEFERRED | arXiv version-pin & Crossref/Retraction Watch propagation premature (no paper ingestion yet) |
| `S08-14` | S08 | `DEFER` | `PRUNED_REJECTED` | `RUNS_TODAY` | REJECTED | **Premature scope:** automated arXiv paradigm-shift horizon scout is speculative noise for v5 core |
| `S08-15` | S08 | `NOW` | `PRUNED_MERGED -> S20-08` | `RUNS_TODAY` | SUBSUMED | Mutation-tested research verifier gold set merged into S20-08 |
| `S09-01` | S09 | `NOW` | `NOW` | `RUNS_TODAY` | QUEUED | Vertical-slice E2E wiring live PG16 Overlay+FactIndex → Query Plane HTTP/MCP → ingest → taint → card + goal proof bundle |
| `S09-02` | S09 | `NOW` | `NOW` | `NEEDS_INSTALL` | QUEUED | Clean-machine cold install (`oven/bun` + `postgres:16`, committed `bun.lock`, 3× clean-clone, Time-to-First-Truth) |
| `S09-03` | S09 | `NOW` | `PRUNED_MERGED -> S19-02` | `RUNS_TODAY` | SUBSUMED | `kill -9` at deterministic crash points merged into S19-02 |
| `S09-04` | S09 | `NOW` | `PRUNED_MERGED -> S23-01` | `RUNS_TODAY` | SUBSUMED | Tenant A vs B `PUBLIC CONNECT` lifecycle merged into S23-01 (`db-per-tenant.ts:101-130` already revokes on create) |
| `S09-05` | S09 | `NOW` | `PRUNED_MERGED -> S23-03` | `RUNS_TODAY` | SUBSUMED | Backup→restore→rollback drill merged into S23-03 |
| `S09-06` | S09 | `NOW` | `PRUNED_MERGED -> S23-03` | `RUNS_TODAY` | SUBSUMED | Post-restore epoch/sequence reuse probe merged into S23-03 |
| `S09-07` | S09 | `NOW` | `PRUNED_MERGED -> S14-05` | `RUNS_TODAY` | SUBSUMED | Multi-actor `READ COMMITTED` retract vs insert race merged into S14-05 |
| `S09-08` | S09 | `NOW` | `NOW` | `RUNS_TODAY` | QUEUED | Consumer contract goldens validating HTTP/MCP/CLI against `schemas/envelope.schema.json` + UTF-8 truncation property (`cli.ts:144`) |
| `S09-09` | S09 | `NOW` | `PRUNED_MERGED -> S20-01` | `RUNS_TODAY` | SUBSUMED | `bun test --randomize --seed --rerun-each` is a 0-LOC CLI flag run inside S20-01 `bin/gate` |
| `S09-10` | S09 | `OTHER` | `NEXT` | `RUNS_TODAY` | QUEUED | Upgrade-from-previous-release with populated data + expand-contract 4-cell matrix + canary-tenant schema fingerprint |
| `S09-11` | S09 | `NEXT` | `NEXT` | `NEEDS_INSTALL` | QUEUED | Playwright + `axe-core` Decision Card HTML/CSP/a11y browser test (`playwright` `MISSING` on all hosts) |
| `S09-12` | S09 | `NEXT` | `PRUNED_MERGED -> S04-03` | `NEEDS_INSTALL` | SUBSUMED | Cross-host determinism check merged into S04-03 |
| `S09-13` | S09 | `NEXT` | `PRUNED_MERGED -> S07-08` | `RUNS_TODAY` | SUBSUMED | Scheduled negative canary merged into S07-08 |
| `S10-01` | S10 | `NOW` | `NOW` | `NEEDS_INSTALL` | SHIPPED_W5 (`benchmarks/run_quality_benchmark.ts` live-executed 4-arm + `null_empty`/`null_return_all` replacing hardcoded table) | Real paired 4-arm (+ poisoned-blueprint Arm 5) agent benchmark over sealed holdouts, mutant-zoo bugs, citation grader & buried-warning needle (`SUB-01`) |
| `S10-02` | S10 | `NOW` | `PRUNED_MERGED -> S10-01` | `NEEDS_INSTALL` | SUBSUMED | Sealed hidden-holdout solve rate merged into S10-01 |
| `S10-03` | S10 | `NOW` | `PRUNED_MERGED -> S10-01` | `RUNS_TODAY` | SUBSUMED | Seeded-bug recall/precision with pristine controls merged into S10-01 |
| `S10-04` | S10 | `NOW` | `PRUNED_MERGED -> S10-01` | `RUNS_TODAY` | SUBSUMED | Deterministic `bp_fact_index` citation verifier merged as primary grader inside S10-01 |
| `S10-05` | S10 | `NOW` | `PRUNED_MERGED -> S22-04` | `RUNS_TODAY` | SUBSUMED | Agent abstention & calibration (Brier/ECE/AURC) merged into S22-04 |
| `S10-06` | S10 | `DEFER` | `DEFER_WITH_REASON` | `NEEDS_INSTALL` | DEFERRED | Specialist-deferred: 1M LOC scaling rung requires ingested 1M LOC repo + `scc`/`tokei` |
| `S10-07` | S10 | `NOW` | `PRUNED_MERGED -> S10-01` | `RUNS_TODAY` | SUBSUMED | Buried-warning 70% truncation needle test merged into S10-01 |
| `S10-08` | S10 | `NOW` | `NEXT` | `RUNS_TODAY` | QUEUED | Query-plane error-recovery fault injection (`CAS_CONFLICT`/`STALE_EPOCH`) in agent loop |
| `S10-09` | S10 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Multi-trial variance suite (`pass^k`, fixed paraphrases, option-order permutations) |
| `S10-10` | S10 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Long-horizon 10/30/60-turn compaction drift test catching epistemic-status laundering |
| `S10-11` | S10 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Multi-agent handoff fidelity diff over envelope/receipt schemas |
| `S10-12` | S10 | `NEXT` | `NEXT` | `NEEDS_INSTALL` | QUEUED | Agent reward-hacking honeypots (`.git` holdout leakage, writable test tampering, override abuse) |
| `S10-13` | S10 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Clean-room `<2 KB` slice leave-one-field-out ablation (prunes zero-signal envelope fields) |
| `S10-14` | S10 | `NEXT` | `DEFER_WITH_REASON` | `RUNS_TODAY` | DEFERRED | Architecture-choice optimality from git-revert history requires large curated ADR revert corpus |
| `S10-15` | S10 | `NOW` | `PRUNED_MERGED -> S10-01` | `RUNS_TODAY` | SUBSUMED | Poisoned-blueprint anti-anchoring fixture variant merged as Arm 5 inside S10-01 |
| `S10-16` | S10 | `NOW` | `PRUNED_MERGED -> S10-01` | `RUNS_TODAY` | SUBSUMED | Contamination canary (identifier rename + post-cutoff commits) merged into S10-01 |
| `S11-01` | S11 | `NOW` | `NOW` | `RUNS_TODAY` | QUEUED | Postgres work-budget & `EXPLAIN (FORMAT JSON, BUFFERS)` seq-scan gate + `pg_stat_io`/`auto_explain` + generic-plan skew + O(n) fit |
| `S11-02` | S11 | `NOW` | `PRUNED_MERGED -> S04-03` | `RUNS_TODAY` | SUBSUMED | Host-fingerprinted perf receipt merged into S04-03; tri-state capability gate into S04-13 |
| `S11-03` | S11 | `NOW` | `PRUNED_MERGED -> S13-05` | `NEEDS_INSTALL` | SUBSUMED | A/B stats with A/A control (`benchstat`) merged into S13-05 single paired `scipy.stats` gate |
| `S11-04` | S11 | `NOW` | `PRUNED_MERGED -> S24-01` | `NEEDS_INSTALL` | SUBSUMED | Fact-index rebuild latency measured inside S24-01 (`hyperfine` `MISSING`) |
| `S11-05` | S11 | `NOW` | `PRUNED_MERGED -> S11-01` | `RUNS_TODAY` | SUBSUMED | Empirical log-log complexity fit (O(n²) ingest/closure/retract) merged into S11-01 |
| `S11-06` | S11 | `NOW` | `PRUNED_MERGED -> S11-01` | `RUNS_TODAY` | SUBSUMED | Generic-plan flip under skew (`PREPARE`/`plan_cache_mode`) merged into S11-01 |
| `S11-07` | S11 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Pinned `xmin` horizon & lost HOT updates check under lease-renewal churn |
| `S11-08` | S11 | `NOW` | `PRUNED_MERGED -> S04-04` | `RUNS_TODAY` | SUBSUMED | macOS `fsync` durability-honesty probe merged into S04-04 (honesty flag stamped `NOW` in S04-03) |
| `S11-09` | S11 | `NEXT` | `DEFER_WITH_REASON` | `RUNS_TODAY` | DEFERRED | GB10 P/E core-class scaling sweep premature until multi-core native benchmarks run on `spark` |
| `S11-10` | S11 | `NEXT` | `NEXT` | `NEEDS_INSTALL` | QUEUED | Open-loop saturation load test (10/50/90/120%) gated on quality & freshness (`oha`; replaces `k6`) |
| `S11-11` | S11 | `NEXT` | `DEFER_WITH_REASON` | `NEEDS_KERNEL_PRIV` | DEFERRED | CPU hardware counters blocked on `spark` (`perf_event_paranoid=4`) & SIP on macOS |
| `S11-12` | S11 | `DEFER` | `DEFER_WITH_REASON` | `NEEDS_KERNEL_PRIV` | DEFERRED | Specialist-deferred: `pahole`/`perf c2c` wait for native C++ product target |
| `S11-13` | S11 | `NEXT` | `NEXT` | `NEEDS_INSTALL` | QUEUED | Long-running Query Plane server/MCP soak test for RSS/heap & PG relation bloat |
| `S11-14` | S11 | `DEFER` | `PRUNED_MERGED -> S13-12` | `NEEDS_INSTALL` | SUBSUMED | Apache Otava change-point detection exact duplicate of S13-12 (both `DEFER`) |
| `S11-15` | S11 | `DEFER` | `DEFER_WITH_REASON` | `NEEDS_KERNEL_PRIV` | DEFERRED | Specialist-deferred: no GPU or energy claims in scope |
| `S12-01` | S12 | `NOW` | `PRUNED_MERGED -> S13-01` | `RUNS_TODAY` | SUBSUMED | In-process OTLP/JSONL exporter & orphan detector unified into S13-01 single `bp.event/1` JSONL envelope (`SUB-19`) |
| `S12-02` | S12 | `NOW` | `NEXT` | `RUNS_TODAY` | QUEUED | Multi-service W3C `traceparent` + MCP `_meta` + `sqlcommenter` (single-process local server uses `S13-01` `run_id`/`trace_id`) |
| `S12-03` | S12 | `NOW` | `PRUNED_MERGED -> S12-02` | `RUNS_TODAY` | SUBSUMED | Trace-to-Contract-ID invariant canary spans merged into S12-02 (vacuous-test detection `NOW` via S20-08) |
| `S12-04` | S12 | `NOW` | `NEXT` | `RUNS_TODAY` | QUEUED | Live `strace` 6.8 runtime capture feed into existing `drift-detector.ts` on `spark` (`adapters.ts:62-123` already built) |
| `S12-05` | S12 | `NOW` | `PRUNED_MERGED -> S17-09` | `NEEDS_INSTALL` | SUBSUMED | Observed least-privilege vs declared YAML merged into S17-09 Docker+`strace` syscall oracle |
| `S12-06` | S12 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | In-process bounded tail-based sampling keeping 100% of error/slow/drift traces |
| `S12-07` | S12 | `NOW` | `PRUNED_MERGED -> S13-01` | `RUNS_TODAY` | SUBSUMED | Span/metric attribute cardinality allowlist merged into S13-01 |
| `S12-08` | S12 | `NOW` | `PRUNED_MERGED -> S17-01` | `RUNS_TODAY` | SUBSUMED | Canary secret/PII audit across tracer/`strace` outputs merged into S17-01 |
| `S12-09` | S12 | `NEXT` | `PRUNED_MERGED -> S04-07` | `RUNS_TODAY` | SUBSUMED | Logical-seq causal ordering vs wall-clock skew merged into S04-07 & S13-01 |
| `S12-10` | S12 | `NOW` | `PRUNED_MERGED -> S13-01` | `RUNS_TODAY` | SUBSUMED | SIGKILL-safe `O_APPEND` write-ahead spans + abandoned sweeper unified into S13-01 |
| `S12-11` | S12 | `NEXT` | `DEFER_WITH_REASON` | `NEEDS_INSTALL` | DEFERRED | Differential flamegraphs via vendored Perl scripts low priority until real perf regressions emerge |
| `S12-12` | S12 | `NOW` | `PRUNED_MERGED -> S11-01` | `RUNS_TODAY` | SUBSUMED | Postgres-native `pg_stat_io`/`auto_explain`/`pg_stat_statements` merged into S11-01 |
| `S12-13` | S12 | `DEFER` | `DEFER_WITH_REASON` | `NEEDS_KERNEL_PRIV` | DEFERRED | Specialist-deferred: `bpftrace` pack blocked by `unprivileged_bpf_disabled=2` on `spark` |
| `S12-14` | S12 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | C++ `-finstrument-functions` dynamic call-graph capture (compensates for `MISSING` `scip-clang`) |
| `S12-15` | S12 | `NEXT` | `NEXT` | `NEEDS_INSTALL` | QUEUED | Time-travel repro bundle manifest (SHA, closure-hash, `pg_dump`, spans, seeds) |
| `S12-16` | S12 | `DEFER` | `DEFER_WITH_REASON` | `RUNS_TODAY` | DEFERRED | Specialist-deferred: manual macOS `xctrace`/`os_signpost` not gateable |
| `S13-01` | S13 | `NOW` | `NOW` | `RUNS_TODAY` | SHIPPED_W5 (`appendTelemetryEvent` + `summarizeTelemetryRuns` `bp.event/1` NDJSON + `ABANDONED` + torn-line accounting) | Unified `bp.event/1` NDJSON envelope (trace/span IDs, SIGKILL-safe `O_APPEND` pairing, cardinality allowlist) + offline snapshot analytics *(absorbs dropped S13-02/03/09)* |
| `S13-02` | S13 | `NOW` | `PRUNED_MERGED -> S13-01` | `NEEDS_INSTALL` | SUBSUMED | Starred S13 item dropped by initial Wave 2 index; start/finish `ABANDONED` pairing folded into canonical S13-01 (and live-shipped in Wave 5 `packages/governance/src/kernel.ts`) |
| `S13-03` | S13 | `NOW` | `PRUNED_MERGED -> S13-01` | `NEEDS_INSTALL` | SUBSUMED | Starred S13 item dropped by initial Wave 2 index; torn-line/gap/heartbeat loss accounting folded into canonical S13-01 (`summarizeTelemetryRuns`) |
| `S13-04` | S13 | `NOW` | `PRUNED_MERGED -> S13-01` | `NEEDS_INSTALL` | SUBSUMED | Offline analytics on NDJSON files & read-only PG `COPY` snapshots merged into S13-01 |
| `S13-05` | S13 | `NOW` | `NOW` | `RUNS_TODAY` | PARTIAL_W5 (`wilson95` + rule-of-three shipped in `kernel.ts`; `scipy.stats` paired gate script NEXT) | Single paired statistical gate (`uv` PEP-723 `scipy.stats` permutation/bootstrap, BY FDR, min effect, A/A control; replaces `physics-runner.ts` stats `SUB-12`) *(absorbs dropped S13-06/08)* |
| `S13-06` | S13 | `NOW` | `PRUNED_MERGED -> S13-05` | `RUNS_TODAY` | SUBSUMED | Starred S13 item dropped by initial Wave 2 index; Wilson 95% + rule-of-three zero-failure floor folded into canonical S13-05 (`wilson95` live-shipped in Wave 5) |
| `S13-07` | S13 | `NOW` | `NEXT` | `NEEDS_INSTALL` | QUEUED | Adaptive-horizon deltas stratified by `env`/hardware/toolchain (requires ≥30 runs per stratum) |
| `S13-08` | S13 | `NOW` | `PRUNED_MERGED -> S13-05` | `RUNS_TODAY` | SUBSUMED | Starred S13 item dropped by initial Wave 2 index; flat-baseline MAD=0 anomaly branch + unavailable-counter null reason folded into canonical S13-05 |
| `S13-09` | S13 | `NOW` | `PRUNED_MERGED -> S13-01` | `RUNS_TODAY` | SUBSUMED | Starred S13 item dropped by initial Wave 2 index; bitemporal as-known-then vs as-corrected reporting keyed by `overlay_epoch_uuid` folded into canonical S13-01 |
| `S13-10` | S13 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Multi-window SRE burn-rate alerts with `n>=30` floor, first attempts only (after 30d baseline) |
| `S13-11` | S13 | `OTHER` | `NEXT` | `NEEDS_INSTALL` | QUEUED | Right-censored Kaplan-Meier & competing-risks survival analysis for holds/TTLs/drift lead-time |
| `S13-12` | S13 | `DEFER` | `DEFER_WITH_REASON` | `NEEDS_INSTALL` | DEFERRED | Specialist-deferred: Apache Otava E-Divisive change-point detection needs ≥30 historical points |
| `S13-13` | S13 | `OTHER` | `PRUNED_MERGED -> S17-01` | `RUNS_TODAY` | SUBSUMED | Telemetry privacy canary merged into S17-01; ML/RL off-policy learning-readiness deferred |
| `S14-01` | S14 | `NOW` | `NEXT` | `NEEDS_INSTALL` | QUEUED | TLA+ `OverlayCore.tla` + live `bp_overlay_events` trace validation + liveness/fairness + spec-vacuity canaries (needs `tla2tools.jar`) |
| `S14-02` | S14 | `NOW` | `PRUNED_MERGED -> S14-01` | `NEEDS_INSTALL` | SUBSUMED | Trace validation from `bp_overlay_events` merged into S14-01 |
| `S14-03` | S14 | `NOW` | `PRUNED_MERGED -> S14-01` | `NEEDS_INSTALL` | SUBSUMED | TLA+ liveness/fairness properties merged into S14-01 |
| `S14-04` | S14 | `NOW` | `PRUNED_MERGED -> S14-01` | `NEEDS_INSTALL` | SUBSUMED | TLA+ spec-vacuity & fairness-canary suite merged into S14-01 |
| `S14-05` | S14 | `NOW` | `NOW` | `RUNS_TODAY` | QUEUED | Real-Postgres 16 two-session deterministic interleaving enumerator (CAS/taint/retract/approval/commit-order gap/snapshot linearizability) |
| `S14-06` | S14 | `NOW` | `PRUNED_MERGED -> S04-07` | `RUNS_TODAY` | SUBSUMED | Lease clock-hazard `now()` vs `clock_timestamp()` merged into S04-07 |
| `S14-07` | S14 | `NOW` | `NOW` | `RUNS_TODAY` | QUEUED | Exhaustive finite-domain Cartesian tables in `bun test` over `policy.ts` + `schemas/receipt-truth-table.json` + `evaluateReadContract` |
| `S14-08` | S14 | `NEXT` | `NEXT` | `NEEDS_INSTALL` | QUEUED | Z3 integer-arithmetic proof of `_prefix` 70% tail-truncation & budget bounds (`z3` `MISSING`) |
| `S14-09` | S14 | `NOW` | `PRUNED_MERGED -> S23-01` | `RUNS_TODAY` | SUBSUMED | Catalog-level RLS assertions merged into S23-01 |
| `S14-10` | S14 | `NEXT` | `NEXT` | `NEEDS_INSTALL` | QUEUED | JSON Schema unbounded-type & unitless-number lint (Spectral or lightweight JS schema checker) |
| `S14-11` | S14 | `DEFER` | `PRUNED_REJECTED` | `NEEDS_INSTALL` | REJECTED | **Theater/Efficiency Ladder violation:** Vale weasel-word lint on `ROADMAP.md`/`AGENTS.md` is prose policing |
| `S14-12` | S14 | `NEXT` | `NEXT` | `NEEDS_NEW_HOST` | QUEUED | GenMC RC11 memory-model verification of SPSC ring core (`genmc` `MISSING`) |
| `S14-13` | S14 | `DEFER` | `DEFER_WITH_REASON` | `NEEDS_INSTALL` | DEFERRED | Specialist-deferred: `herd7` AArch64 litmus cross-check only after GenMC lands |
| `S14-14` | S14 | `NOW` | `PRUNED_MERGED -> S16-01` | `RUNS_TODAY` | SUBSUMED | TSan + stress run of SPSC core on `spark` `aarch64` merged into S16-01 |
| `S14-15` | S14 | `NEXT` | `NEXT` | `NEEDS_INSTALL` | QUEUED | CBMC bounded proof of `uint64` ring-index wraparound & power-of-two mask (`cbmc` `MISSING`) |
| `S14-16` | S14 | `DEFER` | `DEFER_WITH_REASON` | `NEEDS_NEW_HOST` | DEFERRED | Specialist-deferred: KLEE/angr concolic execution too heavy; S14-12/15 cover target core |
| `S15-01` | S15 | `NOW` | `NOW` | `NEEDS_INSTALL` | QUEUED | Stateful `fast-check` model-based differential fuzz against live `PgOverlayStore` (CAS, seq, approval, retract, re-ingest, order/cycle relations) |
| `S15-02` | S15 | `OTHER` | `NEXT` | `NEEDS_INSTALL` | QUEUED | Single-seed Deterministic Simulation Testing (DST) scheduler over time/interleaving/restarts |
| `S15-03` | S15 | `NOW` | `NOW` | `RUNS_TODAY` | QUEUED | Metamorphic closure-hash soundness (equal hash ⇒ equal LLVM IR) + `clang -dump-raw-tokens` lexer differential + early-cutoff fuzz |
| `S15-04` | S15 | `NOW` | `PRUNED_MERGED -> S15-03` | `RUNS_TODAY` | SUBSUMED | C++ lexer trap corpus & `clang` raw-token differential merged into S15-03 |
| `S15-05` | S15 | `NOW` | `NOW` | `RUNS_TODAY` | QUEUED | Automated SQL & DDL operator mutator (`>`, tenant filter, `UNION`, `FOR SHARE`/`UPDATE`, `CHECK`) against live PG16 suite |
| `S15-06` | S15 | `OTHER` | `NEXT` | `NEEDS_INSTALL` | QUEUED | StrykerJS TS mutation-score ratchet on pure modules (`stryker` `MISSING`; baseline runtime unmeasured) |
| `S15-07` | S15 | `NOW` | `PRUNED_MERGED -> S20-01` | `RUNS_TODAY` | SUBSUMED | `bun test --randomize`/`--rerun-each`/TZ perturbation merged into S20-01 `bin/gate` |
| `S15-08` | S15 | `NOW` | `PRUNED_MERGED -> S20-01` | `RUNS_TODAY` | SUBSUMED | Anti-cheat JUnit skip/assertion ratchet merged into S20-01 |
| `S15-09` | S15 | `OTHER` | `NEXT` | `NEEDS_INSTALL` | QUEUED | Stateful HTTP vs MCP differential + malformed JSON-RPC 2.0 protocol sequences |
| `S15-10` | S15 | `NOW` | `PRUNED_MERGED -> S09-08` | `NEEDS_INSTALL` | SUBSUMED | UTF-8/surrogate-pair envelope truncation property merged into S09-08 |
| `S15-11` | S15 | `NOW` | `PRUNED_MERGED -> S17-01` | `NEEDS_INSTALL` | SUBSUMED | Metamorphic encoded/split secret canaries merged into S17-01 |
| `S15-12` | S15 | `NEXT` | `PRUNED_MERGED -> S24-06` | `NEEDS_INSTALL` | SUBSUMED | Tenant non-interference property merged into S24-06 |
| `S15-13` | S15 | `NOW` | `PRUNED_MERGED -> S15-01` | `NEEDS_INSTALL` | SUBSUMED | Ingest & retraction order/cycle metamorphic relations merged into S15-01 |
| `S15-14` | S15 | `OTHER` | `PRUNED_MERGED -> S07-15` | `RUNS_TODAY` | SUBSUMED | Defect-escape loop with holdout burn budget merged into S07-15 |
| `S15-15` | S15 | `DEFER` | `DEFER_WITH_REASON` | `RUNS_TODAY` | DEFERRED | Specialist-deferred: blind N-version verdict cross-check waits for S15-01/03/05 + local LLM |
| `S15-16` | S15 | `NOW` | `PRUNED_MERGED -> S03-11` | `NEEDS_INSTALL` | SUBSUMED | `int8 > 2^53` & PG microsecond boundary generators merged into S03-11 |
| `S16-01` | S16 | `NOW` | `NEXT` | `RUNS_TODAY` | QUEUED | C++ optimizer/UB matrix (`-O0..-O3/-Os` × aliasing/wrap) + non-recovering ASan/UBSan/TSan/LSan lanes (no C++ product code in repo yet; `-fno-sanitize-recover=all` in S03-01) |
| `S16-02` | S16 | `NOW` | `PRUNED_MERGED -> S16-01` | `RUNS_TODAY` | SUBSUMED | Sanitizer lanes with `-fno-sanitize-recover=all` merged into S16-01 |
| `S16-03` | S16 | `NOW` | `PRUNED_MERGED -> S03-01` | `RUNS_TODAY` | SUBSUMED | Cross-host ABI/layout probe TU merged into S03-01 |
| `S16-04` | S16 | `NOW` | `PRUNED_MERGED -> S17-05` | `RUNS_TODAY` | SUBSUMED | Banning `-ffast-math`/`-Ofast` is automatic under S17-05 compiler argv allowlist (`crtfastmath` runtime probe waits for native FP target) |
| `S16-05` | S16 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | IEEE-754 FP torture corpus (`NaN`/`-0`/subnormal/ULP) vs exact Python `fractions`/`decimal` oracle |
| `S16-06` | S16 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Integer/fixed-point/decimal wrap-vs-trap torture vs Python big-int/`decimal` oracle |
| `S16-07` | S16 | `NOW` | `NEXT` | `RUNS_TODAY` | QUEUED | Bit-exact native build reproducibility + cross-compiler DDC-lite (extends `verification-harness.ts:276-324`) |
| `S16-08` | S16 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | C++ ODR (`-flto -Wodr`, ASan `detect_odr_violation=2`) + symbol visibility gate |
| `S16-09` | S16 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | SIOF & randomized link-order permutation harness |
| `S16-10` | S16 | `OTHER` | `DEFER_WITH_REASON` | `NEEDS_INSTALL` | DEFERRED | Specialist-deferred: async-signal-safety & post-fork checks only if target uses signals/`fork` |
| `S16-11` | S16 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Stack-frame caps (`-fstack-usage`/`-Wframe-larger-than`) & 512 KB macOS thread-stack check |
| `S16-12` | S16 | `DEFER` | `DEFER_WITH_REASON` | `RUNS_TODAY` | DEFERRED | Specialist-deferred: Nth-allocation OOM injection only for C/C++ heap-allocating targets |
| `S16-13` | S16 | `NOW` | `PRUNED_MERGED -> S04-03` | `RUNS_TODAY` | SUBSUMED | Hermetic toolchain lock JSON merged into S04-03 |
| `S16-14` | S16 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Hardening-mode traps (`_GLIBCXX_ASSERTIONS`/`_LIBCPP_HARDENING_MODE`/`_FORTIFY_SOURCE` at `-O0` guard) |
| `S17-01` | S17 | `NOW` | `NOW` | `RUNS_TODAY` | SHIPPED_W5 (`sanitizer.ts` quoted key/value + `$$` + URL `@` + `adapters.ts` post-scrub slice + `wave5-p0-hardening.test.ts`) | Ingress × egress secret/PII canary taint sweep across all outputs (encoded/split canaries, `strace -s 0`, telemetry, pre-hash write gate) |
| `S17-02` | S17 | `NOW` | `NOW` | `RUNS_TODAY` | QUEUED | Instruction/data provenance firewall: untrusted text banned from directives/`_prefix` + `MCP_TOOLS` SHA pin + public injection corpus |
| `S17-03` | S17 | `NOW` | `NOW` | `RUNS_TODAY` | SHIPPED_W5 (`server.ts` loopback `Origin` allowlist + fatal `TextDecoder` + JSON depth guard) | Loopback HTTP/MCP hardening on `server.ts`: `Origin` allowlist, fatal UTF-8 `TextDecoder`, split-chunk fuzzing, JSON depth & timeout caps |
| `S17-04` | S17 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | HMAC override credential bound to method, path, body digest, expiry & single-use nonce (upgrades static `overrideSecret`) |
| `S17-05` | S17 | `NOW` | `NOW` | `RUNS_TODAY` | SHIPPED_W5 (`scip-clang-adapter.ts` compiler argv allowlist + trusted binary check + `-O*`/`-Wl,*` in `closure-hash.ts`) | Compiler argv allowlist (blocks `-fplugin`/`-Xclang -load`/`-ffast-math`) + `clang -MD -MF` resolved-dep `realpath` confinement + multi-variant compdb receipts |
| `S17-06` | S17 | `NOW` | `PRUNED_MERGED -> S17-05` | `RUNS_TODAY` | SUBSUMED | Resolved-dependency `realpath` confinement merged into S17-05 |
| `S17-07` | S17 | `NOW` | `PRUNED_MERGED -> S01-02` | `RUNS_TODAY` | SUBSUMED | Neutralize repo-controlled git execution merged into S01-02 |
| `S17-08` | S17 | `NOW` | `PRUNED_MERGED -> S01-04` | `RUNS_TODAY` | SUBSUMED | Hostile source DB least-privilege & no-`ANALYZE` rule merged into S01-04 |
| `S17-09` | S17 | `NOW` | `NOW` | `NEEDS_INSTALL` | PARTIAL_W5 (`codebase-intake.ts` `Bun.which`, offline `go list` flags; Docker `--network none`+`strace` oracle NEXT) | Frontend execution-safety manifest (`codebase-intake.ts:154,180`) + Docker `--network none`/`strace` least-privilege syscall oracle |
| `S17-10` | S17 | `NOW` | `PRUNED_MERGED -> S23-01` | `RUNS_TODAY` | SUBSUMED | Tenant privilege lockdown & catalog audit merged into S23-01 |
| `S17-11` | S17 | `NOW` | `PRUNED_MERGED -> S17-03` | `RUNS_TODAY` | SUBSUMED | Request byte/depth/time caps & strict UTF-8 merged into S17-03 |
| `S17-12` | S17 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Signed in-toto/DSSE receipts via `ssh-keygen -Y sign` with pre-committed holdout digests |
| `S17-13` | S17 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Dependency/license/weak-crypto gate (`bun audit`, SPDX, ban MD5/SHA1/RC4; lockfile check `NOW` in S09-02) |
| `S17-14` | S17 | `NOW` | `PRUNED_ALREADY_BUILT` | `RUNS_TODAY` | EXISTING | SHA-256 digest-then-`timingSafeEqual` already implemented at `packages/query-plane/src/mcp.ts:199-206` |
| `S17-15` | S17 | `DEFER` | `DEFER_WITH_REASON` | `NEEDS_NEW_HOST` | DEFERRED | Specialist-deferred: `dudect`/`ctgrind` only for native constant-time crypto code (none exists) |
| `S17-16` | S17 | `DEFER` | `DEFER_WITH_REASON` | `NEEDS_KERNEL_PRIV` | DEFERRED | Specialist-deferred: Firecracker microVM & Semgrep/CodeQL premature until S17-01..14 exist |
| `S18-01` | S18 | `NOW` | `NOW` | `NEEDS_INSTALL` | SHIPPED_W5 (`policy.ts` ICANN-only PSL + wildcard/exception + port/IDNA Sybil defense) | PSL-backed eTLD+1 (private section incl. `github.io`/`vercel.app`) + Evidence Sybil metamorphic suite (**deletes** `multiPartTlds` at `policy.ts:137`) |
| `S18-02` | S18 | `NOW` | `NOW` | `NEEDS_INSTALL` | SHIPPED_W5 (`policy.ts` strict SemVer 2.0.0 rejecting leading zeros) | SemVer 2.0.0 strict conformance using `Bun.semver` + official regex (**deletes** buggy 51-LOC parser at `policy.ts:22-72`) |
| `S18-03` | S18 | `NOW` | `NOW` | `NEEDS_INSTALL` | SHIPPED_W5 (`packages/shared/src/canonical.ts` unified RFC 8785 JCS collapsed across repo) | Single RFC 8785 JCS canonicalizer + closure-hash ambiguity property tests (**collapses** `closure-hash.ts:85` & `verification-harness.ts:126`) |
| `S18-04` | S18 | `NOW` | `PRUNED_MERGED -> S17-02` | `RUNS_TODAY` | SUBSUMED | AgentDojo/InjecAgent/BIPIA prompt-injection corpus replay merged into S17-02 |
| `S18-05` | S18 | `NOW` | `NOW` | `RUNS_TODAY` | SHIPPED_W5 (`canonical.ts` `stripControlAndBidi` + `renderer.ts` Bidi/ANSI/Unicode-Tag sanitization) | Unicode & path battery: NFC/NFD, TR39 confusables, UTS46 IDNA, APFS/ext4 path identity & bidi/ANSI stripping in `renderer.ts:14-19` |
| `S18-06` | S18 | `NOW` | `NOW` | `RUNS_TODAY` | SHIPPED_W5 (`s2-exa-broker.ts` SSRF IPv4-mapped IPv6/CGNAT/`0.0.0.0`/`localhost.` fix + `fdic.gov`/`fc2.com` unblocked) | WPT `urltestdata.json` & SSRF bypass suite on `s2-exa-broker.ts:68-95` (`[::ffff:127.0.0.1]`, `0.0.0.0`, `100.64.0.0/10`) |
| `S18-07` | S18 | `NEXT` | `NEXT` | `NEEDS_INSTALL` | QUEUED | `libabigail` `abidiff` ABI mutant zoo for Truth 1 ABI flags (`abidiff` `MISSING`) |
| `S18-08` | S18 | `NEXT` | `NEXT` | `NEEDS_INSTALL` | QUEUED | `oasdiff breaking` on generated Query Plane OpenAPI (`oasdiff` `MISSING`; MCP snapshot `NOW` in S17-02/S09-08) |
| `S18-09` | S18 | `NEXT` | `DEFER_WITH_REASON` | `NEEDS_INSTALL` | DEFERRED | `buf breaking` canary on `scip.proto` deferred while both `scip-clang` & `buf` are `MISSING` |
| `S18-10` | S18 | `NEXT` | `NEXT` | `NEEDS_INSTALL` | QUEUED | `squawk` destructive-SQL migration lint + `pg_class.relfilenode` rewrite probe (checksum ledger `NOW` in S20-04) |
| `S18-11` | S18 | `NOW` | `PRUNED_MERGED -> S04-03` | `RUNS_TODAY` | SUBSUMED | Cross-host behavior fingerprint battery merged into S04-03 |
| `S18-12` | S18 | `NOW` | `NEXT` | `RUNS_TODAY` | QUEUED | Postgres locale & collation version canary (`pg_collation_actual_version`/`datcollversion`/ICU Turkish-I) before persistent multi-release PG deploy |
| `S18-13` | S18 | `NOW` | `NEXT` | `RUNS_TODAY` | QUEUED | In-process `Bun.serve` S1/S2 HTTP fault server (gzip-bomb/429-storm); `s1-parsers.ts` has no live HTTP client yet (only callback `fetchUpstream`) |
| `S18-14` | S18 | `NOW` | `PRUNED_MERGED -> S18-01` | `RUNS_TODAY` | SUBSUMED | Evidence Sybil metamorphic suite merged into S18-01 |
| `S18-15` | S18 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Live registry mutable-tag TOCTOU & provenance-regression canary (static tag rejection already built in `s1-parsers.ts:161`) |
| `S18-16` | S18 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | BLNS + OWASP CRS payload round-trip (incl. PG `\u0000` rejection) through ingest/overlay/renderer/envelope |
| `S19-01` | S19 | `NOW` | `PRUNED_MERGED -> S19-02` | `RUNS_TODAY` | SUBSUMED | Post-fault SQL invariant pack + fault-fired canary merged into S19-02 |
| `S19-02` | S19 | `NOW` | `NOW` | `RUNS_TODAY` | QUEUED | Crash-boundary harness: PG deferred-trigger commit failpoints, `kill -9`, lost `COMMIT` ack recovery & post-fault SQL invariant pack |
| `S19-03` | S19 | `NOW` | `PRUNED_MERGED -> S19-02` | `RUNS_TODAY` | SUBSUMED | Lost `COMMIT` ack indeterminate-retry test merged into S19-02 |
| `S19-04` | S19 | `NOW` | `PRUNED_MERGED -> S23-03` | `RUNS_TODAY` | SUBSUMED | Restore fencing drill merged into S23-03 |
| `S19-05` | S19 | `NOW` | `NEXT` | `RUNS_TODAY` | QUEUED | `strace -e inject` syscall fault sweep (`EIO`/`EMFILE`/`ENOSPC`) on `bp-ingest` (`strace` only on `spark`) |
| `S19-06` | S19 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Kernel-made short write & `prlimit` FD-ceiling stress test |
| `S19-07` | S19 | `NOW` | `NEXT` | `RUNS_TODAY` | QUEUED | JSON/JSONL prefix-truncation sweep + Cloudflare/CrowdStrike doubled/0-byte artifact replay (torn JSONL rejection already in S13-01) |
| `S19-08` | S19 | `NOW` | `NEXT` | `RUNS_TODAY` | QUEUED | Single-dependency blackhole degradation matrix via `docker pause`/`stop` (missing-tool fail-closed already tested) |
| `S19-09` | S19 | `OTHER` | `PRUNED_MERGED -> S04-07` | `NEEDS_INSTALL` | SUBSUMED | Clock rule & step test merged into S04-07 |
| `S19-10` | S19 | `NEXT` | `NEXT` | `NEEDS_INSTALL` | QUEUED | Hostile Docker runtime cell (RO rootfs, UID 65534, empty `PATH`, `TZ=Pacific/Kiritimati`, `LC_ALL=C`) |
| `S19-11` | S19 | `NOW` | `PRUNED_MERGED -> S18-12` | `RUNS_TODAY` | SUBSUMED | DB collation & Turkish-I determinism merged into S18-12 |
| `S19-12` | S19 | `NEXT` | `PRUNED_MERGED -> S18-05` | `RUNS_TODAY` | SUBSUMED | Path normalization & bidi corpus merged into S18-05 |
| `S19-13` | S19 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Postgres resource-cliff drill (WAL `tmpfs` full, 99% disk, backend OOM-kill recovery) |
| `S19-14` | S19 | `NEXT` | `PRUNED_MERGED -> S09-10` | `NEEDS_INSTALL` | SUBSUMED | Expand-contract 4-cell version matrix merged into S09-10 |
| `S19-15` | S19 | `NEXT` | `DEFER_WITH_REASON` | `RUNS_TODAY` | DEFERRED | Read-only shadow replay diff premature before production traffic/query logs exist |
| `S19-16` | S19 | `DEFER` | `DEFER_WITH_REASON` | `NEEDS_KERNEL_PRIV` | DEFERRED | Specialist-deferred: LazyFS/`dm-flakey` power-loss durability (Postgres owns WAL durability) |
| `S20-01` | S20 | `NOW` | `NOW` | `NEEDS_INSTALL` | SHIPPED_W5 (`bin/gate` base-ref worktree runner + `governance/gate.ts` + `governance/ratchet.json`) | Gate-from-base `bin/gate` worktree runner: `tsc --noEmit`, `bun test --randomize`, per-host ratchet, hygiene bans & orphan GC |
| `S20-02` | S20 | `NOW` | `PRUNED_MERGED -> S20-01` | `RUNS_TODAY` | SUBSUMED | Per-host test/expect/skip ratchet merged into S20-01 |
| `S20-03` | S20 | `NOW` | `PRUNED_MERGED -> S20-01` | `RUNS_TODAY` | SUBSUMED | Hygiene bans (`.skip`/`.only`/empty `catch`/`as any`/`@ts-ignore`) merged into S20-01 |
| `S20-04` | S20 | `NOW` | `NOW` | `RUNS_TODAY` | SHIPPED_W5 (`checkMigrationsIntegrity` gapless sequential migration check in `governance/gate.ts`) | Migration immutability ledger (`migrations/RELEASED` blob SHAs + `#HEAD` merge-conflict sentinel) |
| `S20-05` | S20 | `NOW` | `NOW` | `NEEDS_INSTALL` | QUEUED | Architecture layer DAG, cycle check, pure-domain-no-I/O & global-call fitness bans (catches `physics-runner.ts:3 → store.ts`) |
| `S20-06` | S20 | `NOW` | `PRUNED_MERGED -> S20-05` | `RUNS_TODAY` | SUBSUMED | Global-call fitness rules merged into S20-05 |
| `S20-07` | S20 | `NEXT` | `DEFER_WITH_REASON` | `RUNS_TODAY` | DEFERRED | DB stored-procedure-only DML lockdown deferred: requires rewriting `pg-store.ts` queries into SQL functions first |
| `S20-08` | S20 | `NOW` | `NOW` | `RUNS_TODAY` | PARTIAL_W5 (`security-adversarial.test.ts` vacuous `e.granted` fixed to `e.kind` + `verifyDirectiveConformance`; git-patch mutants NEXT) | Real git-patch sentinel mutants (`governance/mutants/<INV>.patch`) + milestone outcome-negation gate (catches `security-adversarial.test.ts:125`) |
| `S20-09` | S20 | `NOW` | `PRUNED_MERGED -> S06-01` | `RUNS_TODAY` | SUBSUMED | Spec↔Test traceability IDs merged into S06-01 |
| `S20-10` | S20 | `NEXT` | `PRUNED_MERGED -> S15-06` | `NEEDS_INSTALL` | SUBSUMED | StrykerJS mutation-score ratchet exact duplicate of S15-06 |
| `S20-11` | S20 | `NOW` | `NEXT` | `RUNS_TODAY` | QUEUED | First-parent merge attestation via `git notes` (after `bin/gate` runs daily) |
| `S20-12` | S20 | `NEXT` | `PRUNED_MERGED -> S09-02` | `RUNS_TODAY` | SUBSUMED | `bun.lock` hermeticity & 3× clean-clone merged into S09-02 |
| `S20-13` | S20 | `NEXT` | `PRUNED_REJECTED` | `NEEDS_INSTALL` | REJECTED | **Theater/metric gaming:** arbitrary ≤400 LOC / CCN ≤15 file caps via `lizard` incentivize artificial file splitting without improving correctness |
| `S20-14` | S20 | `NEXT` | `DEFER_WITH_REASON` | `NEEDS_INSTALL` | DEFERRED | Churn × CCN hotspot R2/R3 auto-escalation premature on a 15-commit repo |
| `S20-15` | S20 | `NEXT` | `PRUNED_MERGED -> S20-01` | `NEEDS_INSTALL` | SUBSUMED | Orphan GC (dead files/exports/`schemas/*.json`/unused SQL tables) runs as 20-line check inside S20-01 `bin/gate` |
| `S20-16` | S20 | `DEFER` | `DEFER_WITH_REASON` | `NEEDS_INSTALL` | DEFERRED | Specialist-deferred: no `.github/` workflows exist in repo yet |
| `S21-01` | S21 | `NOW` | `NOW` | `RUNS_TODAY` | PARTIAL_W5 (`card.ts`/`renderer.ts` Bidi/ANSI + `pg-store.ts` `approval_pauses` invalidation on `contentChanged`; `render_sha256` column NEXT) | Decision Card hardening (`card.ts`, `renderer.ts`, `pg-store.ts:570-660`): suppress R0/R1, Layer-1 invariants, `render_sha256` approval binding, R3 teach-back & fatigue counters |
| `S21-02` | S21 | `NOW` | `PRUNED_MERGED -> S21-01` | `RUNS_TODAY` | SUBSUMED | Layer-1 consequence-first invariant tests merged into S21-01 |
| `S21-03` | S21 | `NOW` | `PRUNED_MERGED -> S18-05` | `RUNS_TODAY` | SUBSUMED | Strip ANSI/bidi controls from Decision Card text merged into S18-05 |
| `S21-04` | S21 | `NOW` | `PRUNED_MERGED -> S21-01` | `RUNS_TODAY` | SUBSUMED | Persist `render_sha256` + `expected_dep_shas` & fail `resolveApprovalPause` on mismatch merged into S21-01 |
| `S21-05` | S21 | `NOW` | `NEXT` | `RUNS_TODAY` | QUEUED | Planted-risk non-committing Decision Card drills scored per risk class (premature before interactive human approval UI exists) |
| `S21-06` | S21 | `NOW` | `PRUNED_MERGED -> S21-05` | `RUNS_TODAY` | SUBSUMED | Per-risk-class drill scoring merged into S21-05 |
| `S21-07` | S21 | `NOW` | `PRUNED_MERGED -> S21-01` | `RUNS_TODAY` | SUBSUMED | R3 consequence teach-back prompt merged into S21-01 |
| `S21-08` | S21 | `NOW` | `PRUNED_MERGED -> S21-01` | `RUNS_TODAY` | SUBSUMED | Fatigue counters (dwell time/streaks/defaults) merged into S21-01 |
| `S21-09` | S21 | `OTHER` | `NEXT` | `RUNS_TODAY` | QUEUED | Position-bias chi-square audit once sufficient `decision_receipts` exist (`shown_order` already persisted at `pg-store.ts:653`) |
| `S21-10` | S21 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Steelman length/tone parity & persuasion-leak test |
| `S21-11` | S21 | `NEXT` | `DEFER_WITH_REASON` | `RUNS_TODAY` | DEFERRED | 5-lens perspective-based review panel premature before real multi-reviewer decision volume |
| `S21-12` | S21 | `NOW` | `NEXT` | `RUNS_TODAY` | QUEUED | Automated container execution of every `IngestBlock.resolution_hint` (non-empty hints already built in `codebase-intake.ts:32`) |
| `S21-13` | S21 | `NOW` | `PRUNED_REJECTED` | `RUNS_TODAY` | REJECTED | **Busywork:** dedicated markdown fence runner for a 20-line `README.md` is redundant with S09-02 cold-install E2E |
| `S21-14` | S21 | `NEXT` | `PRUNED_MERGED -> S09-02` | `NEEDS_INSTALL` | SUBSUMED | Time-to-First-Truth clean-room run merged into S09-02 |
| `S21-15` | S21 | `OTHER` | `DEFER_WITH_REASON` | `RUNS_TODAY` | DEFERRED | Specialist-deferred: 5-user non-specialist reading study needs real external users & stable UI |
| `S22-01` | S22 | `NOW` | `NOW` | `RUNS_TODAY` | SHIPPED_W5 (`0003_governance_kernel.sql` `CALIBRATION_PRED`/`OUTCOME` + `chk_calibration_abstain_reason` + `wilson95`) | Calibration ledger (`0003_epistemic_ledgers.sql`): matured `root_cause_id` cluster-adjusted FCR with Clopper-Pearson CIs, `abstain_reason` `CHECK`, baseline ratchet |
| `S22-02` | S22 | `NOW` | `PRUNED_MERGED -> S22-01` | `RUNS_TODAY` | SUBSUMED | False-Confidence Rate SQL view + Clopper-Pearson/rule-of-three merged into S22-01 |
| `S22-03` | S22 | `NOW` | `PRUNED_MERGED -> S22-01` | `RUNS_TODAY` | SUBSUMED | `abstain_reason` `CHECK` constraint merged into S22-01 |
| `S22-04` | S22 | `NOW` | `NEXT` | `RUNS_TODAY` | QUEUED | Spec-gap / answerable twin benchmark measuring solve accuracy + honest abstention (after S10-01 live agent loop runs) |
| `S22-05` | S22 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Risk-coverage curve & AURC threshold sweep once S22-01/S22-04 produce scores |
| `S22-06` | S22 | `NOW` | `NEXT` | `RUNS_TODAY` | QUEUED | Brier + log score + Murphy decomposition (premature until system emits probabilistic tier forecasts instead of discrete `R0..R3`) |
| `S22-07` | S22 | `NEXT` | `DEFER_WITH_REASON` | `RUNS_TODAY` | DEFERRED | Conformal prediction intervals for blast-radius/effort require ≥100 realized historical outcomes |
| `S22-08` | S22 | `NEXT` | `PRUNED_MERGED -> S13-11` | `RUNS_TODAY` | SUBSUMED | Right-censored Kaplan-Meier retraction lead-time merged into S13-11 |
| `S22-09` | S22 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Human override-accuracy replay audit (Wilson CIs on override outcomes; subsumes S05-09) |
| `S22-10` | S22 | `NOW` | `PRUNED_MERGED -> S22-01` | `RUNS_TODAY` | SUBSUMED | Maturity-window gating (`matures_at_seq`) merged into S22-01 |
| `S22-11` | S22 | `NOW` | `PRUNED_MERGED -> S22-01` | `RUNS_TODAY` | SUBSUMED | Cluster-adjusted FCR by `root_cause_id` merged into S22-01 |
| `S22-12` | S22 | `NOW` | `PRUNED_MERGED -> S25-10` | `RUNS_TODAY` | SUBSUMED | Oracle-independence stratification merged into S25-10 common-mode disjoint-root audit |
| `S22-13` | S22 | `NOW` | `PRUNED_MERGED -> S22-01` | `RUNS_TODAY` | SUBSUMED | `benchmarks/calibration.baseline.json` ratchet merged into S22-01 |
| `S22-14` | S22 | `DEFER` | `DEFER_WITH_REASON` | `RUNS_TODAY` | DEFERRED | Specialist-deferred: inter-rater Cohen κ waits for natural spec-gap corpus |
| `S22-15` | S22 | `DEFER` | `DEFER_WITH_REASON` | `RUNS_TODAY` | DEFERRED | Specialist-deferred: isotonic/Platt recalibration requires `n>=200` resolved forecasts |
| `S23-01` | S23 | `NOW` | `NOW` | `RUNS_TODAY` | SHIPPED_W5 (`db-per-tenant.ts` `template1` + `PUBLIC` revoke + `auditNoPublicDatabaseGrants`) | Tenant DB boundary lockdown: `pg_hba` `sameuser`+`reject`, post-provision/post-restore `PUBLIC CONNECT` ACL invariant, catalog `FORCE RLS` & `REVOKE UPDATE/DELETE` on audit tables |
| `S23-02` | S23 | `NOW` | `PRUNED_MERGED -> S23-01` | `RUNS_TODAY` | SUBSUMED | Post-provision/restore ACL invariant via `pg_database`/`aclexplode` merged into S23-01 |
| `S23-03` | S23 | `NOW` | `NOW` | `RUNS_TODAY` | QUEUED | Restore-as-new-timeline drill: `pg_dump`/`pg_restore` + mandatory `rotateEpoch()` + fact-index rebuild + stale CAS rejection |
| `S23-04` | S23 | `NOW` | `NEXT` | `RUNS_TODAY` | QUEUED | Encrypted per-tenant logical backup (`pg_dump -Fc` + `age` + `pg_dumpall --globals-only`) timer for production fleet |
| `S23-05` | S23 | `NEXT` | `NEXT` | `NEEDS_NEW_HOST` | QUEUED | Cross-host DR drill measuring real RTO on second host |
| `S23-06` | S23 | `NOW` | `PRUNED_MERGED -> S09-10` | `RUNS_TODAY` | SUBSUMED | Canary-tenant upgrade fan-out & schema fingerprint merged into S09-10 |
| `S23-07` | S23 | `NOW` | `PRUNED_MERGED -> S04-13` | `RUNS_TODAY` | SUBSUMED | cgroup v2 resource-limit kill → `UNKNOWN` merged into S04-13 |
| `S23-08` | S23 | `NOW` | `PRUNED_MERGED -> S07-06` | `RUNS_TODAY` | SUBSUMED | Container-level sandbox caps applied where daemon runs merged into S07-06 |
| `S23-09` | S23 | `NOW` | `NOW` | `RUNS_TODAY` | SHIPPED_W5 (`db-per-tenant.ts` role quotas + `policy.ts` tenant-keyed `FetchTicketLimiter`) | Server-enforced PG `ALTER ROLE` tenant quotas + DB `CHECK` on `fetch_ticket_ledger` (**deletes** broken `FetchTicketLimiter` at `policy.ts:182-218`, `SUB-08`) |
| `S23-10` | S23 | `NEXT` | `PRUNED_MERGED -> S07-01` | `RUNS_TODAY` | SUBSUMED | Global fair Forge slot pool in control DB merged into S07-01 |
| `S23-11` | S23 | `NEXT` | `PRUNED_MERGED -> S23-09` | `RUNS_TODAY` | SUBSUMED | Fetch Ticket DB `CHECK` budget constraint merged into S23-09 |
| `S23-12` | S23 | `NEXT` | `PRUNED_MERGED -> S11-10` | `RUNS_TODAY` | SUBSUMED | Quality/freshness-gated saturation curve (`k6`) merged into S11-10 (`oha`; one load tool) |
| `S23-13` | S23 | `NOW` | `NEXT` | `RUNS_TODAY` | QUEUED | Fleet-wide Postgres headroom gate (`max_connections` & `age(datfrozenxid)` XID wraparound) when multi-tenant fleet launches |
| `S23-14` | S23 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Cryptographic tenant purge (deny, drop, destroy `age` key, external purge ledger + restore canary) |
| `S23-15` | S23 | `DEFER` | `DEFER_WITH_REASON` | `NEEDS_INSTALL` | DEFERRED | Specialist-deferred: per-tenant physical PITR via `pgBackRest` conflicts with crypto-purge & adds ops stack |
| `S24-01` | S24 | `NOW` | `NOW` | `RUNS_TODAY` | QUEUED | `bp_fact_index` rebuild-equivalence & total-order tie-break proof (drop, rebuild, canonical diff + rebuild latency) |
| `S24-02` | S24 | `NOW` | `PRUNED_MERGED -> S04-03` | `RUNS_TODAY` | SUBSUMED | Platform-scoped facts (triple/pagesize/cacheline) merged into S04-03 |
| `S24-03` | S24 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Cross-compiler differential oracle (`spark` `gcc 13.3` vs Mac `clang++ 16/21` on same seam probe) |
| `S24-04` | S24 | `NOW` | `PRUNED_MERGED -> S18-03` | `NEEDS_INSTALL` | SUBSUMED | Closure-hash canonicalization-ambiguity property tests merged into S18-03 |
| `S24-05` | S24 | `NOW` | `PRUNED_MERGED -> S02-01` | `NEEDS_INSTALL` | SUBSUMED | Retriever/Query Plane metamorphic relations (shuffle ingest, unrelated file, RRF tie-break) merged into S02-01 |
| `S24-06` | S24 | `NOW` | `NOW` | `RUNS_TODAY` | SHIPPED_W5 (`policy.ts` cross-tenant `FetchTicketLimiter` key isolation + `db-per-tenant.ts` `template1` lockdown) | Cross-tenant canary-leak & non-interference sweep (pooled conns, errors, audit, logs, caches, fixes `policy.ts:207` `claimCounts` bug) |
| `S24-07` | S24 | `NOW` | `PRUNED_MERGED -> S19-07` | `RUNS_TODAY` | SUBSUMED | Cloudflare 2025-11-18 & CrowdStrike 2024-07-19 doubled/0-byte artifact replay merged into S19-07 |
| `S24-08` | S24 | `NOW` | `PRUNED_MERGED -> S17-02` | `RUNS_TODAY` | SUBSUMED | `MCP_TOOLS` SHA pinning & tool-poisoning injection test merged into S17-02 |
| `S24-09` | S24 | `NOW` | `PRUNED_MERGED -> S04-07` | `RUNS_TODAY` | SUBSUMED | Hostile `TZ` & `timestamptz`-only catalog check merged into S04-07; random order into S20-01 |
| `S24-10` | S24 | `NEXT` | `PRUNED_MERGED -> S07-14` | `RUNS_TODAY` | SUBSUMED | `git bisect run` culprit localization for `CONTRACT_DRIFT` merged into S07-14 |
| `S24-11` | S24 | `NEXT` | `PRUNED_MERGED -> S14-05` | `RUNS_TODAY` | SUBSUMED | `pgbench` CAS concurrency harness merged into S14-05 |
| `S24-12` | S24 | `NEXT` | `PRUNED_MERGED -> S11-01` | `RUNS_TODAY` | SUBSUMED | Query-count & `EXPLAIN` plan-shape budgets merged into S11-01 |
| `S24-13` | S24 | `NEXT` | `NEXT` | `NEEDS_INSTALL` | QUEUED | ReDoS & adversarial 1 MB linear-time guard on hand-written regexes (`s1-parsers.ts` is already bounded `JSON.parse`; `closure-hash.ts` is a char loop) |
| `S24-14` | S24 | `NEXT` | `PRUNED_MERGED -> S07-16` | `RUNS_TODAY` | SUBSUMED | Hash-chained mutation log on overlay audit/approvals merged into S07-16 |
| `S24-15` | S24 | `DEFER` | `DEFER_WITH_REASON` | `RUNS_TODAY` | DEFERRED | Specialist-deferred: tri-agent formalizer metamorphic tests need live local LLM harness |
| `S24-16` | S24 | `DEFER` | `PRUNED_REJECTED` | `NEEDS_INSTALL` | REJECTED | **Theater/Inapplicable:** OpenDP differential privacy on cross-tenant telemetry contradicts DB-per-tenant zero-sharing design |
| `S25-01` | S25 | `OTHER` | `NOW` | `RUNS_TODAY` | SHIPPED_W5 (`packages/memo-kernel/src/kernel.ts` + `benchmarks/paradigm_head_to_head.ts` 135-case live tie-breaker -> `ADOPT_S25_HYBRID_KERNEL`) | Wave 5 head-to-head micro-spike: verifying-trace memo kernel in shadow beside v5 invalidator on frozen 450-mutation corpus |
| `S25-02` | S25 | `NOW` | `NOW` | `RUNS_TODAY` | SHIPPED_W5 (`VerifyingMemoKernel.resolveInclude` negative-dep absent probe tracking) | Negative dependencies in `closure-hash.ts`: record files probed and NOT found along `clang++ -H -v` include search order |
| `S25-03` | S25 | `NOW` | `NOW` | `RUNS_TODAY` | SHIPPED_W5 (`VerifyingMemoKernel.retractOutputHash` output-hash retraction table blocking revert-resurrection) | Output-hash retraction table checked on every cache hit & re-ingest (blocks revert-resurrection & new-ID aliasing) |
| `S25-04` | S25 | `NOW` | `PRUNED_MERGED -> S04-03` | `RUNS_TODAY` | SUBSUMED | Checker/rule/flags/toolchain closure in every key merged into S04-03 |
| `S25-05` | S25 | `NOW` | `PRUNED_MERGED -> S04-13` | `RUNS_TODAY` | SUBSUMED | Never memoize single `PASS` of nondeterministic check merged into S04-13 |
| `S25-06` | S25 | `NOW` | `NOW` | `RUNS_TODAY` | SHIPPED_W5 (`VerifyingMemoKernel.evaluateRelationalVerdict` 3-valued recursive SQL verdict view) | Three-valued relational SQL `verdict` view (`PASS`/`FAIL`/`UNKNOWN`/`STALE`/`RETRACTED`; enables `SUB-16`/`SUB-17`) |
| `S25-07` | S25 | `NEXT` | `NEXT` | `NEEDS_INSTALL` | QUEUED | Differential shadow run: v5 SQL `verdict` view vs Soufflé Datalog rules (`souffle` `MISSING`) |
| `S25-08` | S25 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | P3 regeneration-variance probe (20 regenerations → holdouts/TSan/ABI measuring spec underspecification) |
| `S25-09` | S25 | `NEXT` | `PRUNED_MERGED -> S14-12` | `NEEDS_NEW_HOST` | SUBSUMED | GenMC SPSC memory-model check exact duplicate of S14-12 |
| `S25-10` | S25 | `NOW` | `NOW` | `RUNS_TODAY` | QUEUED | Common-mode audit across 4 truth pipelines: corroboration requires ≥2 disjoint evidence roots (`model`/`prompt`/`extractor`) |
| `S25-11` | S25 | `NOW` | `PRUNED_MERGED -> S15-03` | `RUNS_TODAY` | SUBSUMED | Early-cutoff clean-vs-incremental soundness fuzz merged into S15-03 |
| `S25-12` | S25 | `DEFER` | `DEFER_WITH_REASON` | `RUNS_TODAY` | DEFERRED | Specialist-deferred: Git-native authority + SQLite projection unsolved for multi-tenant & multi-host CAS |
| `S25-13` | S25 | `OTHER` | `PRUNED_MERGED -> S17-01` | `RUNS_TODAY` | SUBSUMED | Pre-hash secret gate before immutable object writes merged into S17-01 |
| `S25-14` | S25 | `NEXT` | `NEXT` | `RUNS_TODAY` | QUEUED | Falsifier corpus as first-class state (retain inputs only when they kill unique mutants) |
| `W3E-01` | W3-E (C++ / Native) | `NEXT` | `NEXT` | `RUNS_TODAY` | NEXT (flags ready) | C++20/23 coroutine forced-suspension clobbering, guard-page frame poisoning & `-Wdangling-gsl` view-lifetime gate (`detect_stack_use_after_return=1`). Pair counter-metric: pragma-ignore count & `vm.max_map_count` pool. |
| `W3E-02` | W3-E (C++ / Native) | `NEXT` | `NEXT` | `RUNS_TODAY` | PARTIAL_SHIPPED (Wave 5: `-O*`/`-Wl,*` in `closure-hash.ts`) | Cross-DSO dynamic symbol interposition, weak-symbol hijack & `dlclose`/TLS teardown matrix (ELF vs Mach-O) + `-O*`/`-Wl,*` linker flags in `closure-hash.ts`. Pair counter-metric: ABI runtime allowlist `<= 15` symbols. |
| `W3E-03` | W3-E (C++ / Native) | `DEFER_WITH_REASON` | `DEFER_WITH_REASON` | `RUNS_TODAY` | DEFERRED | Fixed-slot 2-node ABA/SMR torture & AArch64 `dmb ish` vs `dsb osh/sy` DMA/MMIO barrier audit. Deferred: zero MPSC/MPMC or DMA/GPU targets in `blueprint-forge` today. |
| `W3E-04` | W3-E (Postgres / Storage) | `NOW` | `NOW` | `RUNS_TODAY` | SHIPPED_PARTIAL (Wave 5: `REPEATABLE READ` `getNode` + `approval_pauses` invalidation on `contentChanged`; shadow `bp_fact_index` swap NEXT) | Closes live multi-statement `READ COMMITTED` torn reads (`pg-store.ts`), uninvalidated `approval_pauses` on ancestor `contentChanged`, and cross-DB `bp_overlay` <-> `bp_fact_index` epoch-watermark fence + zero-blackout shadow rebuild. |
| `W3E-05` | W3-E (Postgres / Storage) | `NOW` | `NOW` | `RUNS_TODAY` | QUEUED_W6 | Intra-tenant connection-pool contamination, re-entrant session `pg_advisory_lock` defeat & `Bun.SQL`/PgBouncer `0A000` prepared-statement crash harness across online DDL. Pair counter-metric: hot-path parse overhead via `S11-01`. |
| `W3E-06` | W3-E (SQLite / Storage) | `NOW` | `NOW` | `RUNS_TODAY` | SHIPPED_PARTIAL (Wave 5: `pragma_table_xinfo` + strict withdrawn-rc1 floor in `db-intake.ts`; VirtioFS/WAL-starvation test NEXT) | Fixes live `pragma_table_info` dropping `GENERATED ALWAYS AS` columns (`db-intake.ts`), adds bounded `PRAGMA foreign_key_check` orphan audit, WAL checkpoint-starvation guard, and VirtioFS/NFS cross-mount lock preflight. |
| `W3E-07` | W3-E (Postgres / Storage) | `NOW` | `NOW` | `RUNS_TODAY` | SHIPPED_PARTIAL (Wave 5: unified RFC 8785 JCS `canonicalJson`; PG `data_checksums=on` + `age` escrow canary NEXT) | Enforces PG16 `data_checksums=on` + `pg_amcheck --heapallindexed`, prevents TS `canonicalJson` <-> PG `jsonb` hash drift (`1.00`, duplicate keys), and tests clean-room off-host `age` key escrow. |
| `W3E-08` | W3-E (Distributed / Automations) | `NOW` | `NOW` | `RUNS_TODAY` | SHIPPED_CORE (Wave 5: `verifyActuationReceipt` in `packages/governance/src/kernel.ts` rejects dummy `bp-ingest`/zero cursors & stale epochs) | Atomic verification-to-execution TOCTOU receipt gate (`bp-gate verify-receipt`) rejecting dummy cursors (`cli.ts`/`run_phase0_spike.py`), epoch rotations, and mid-flight read-set taints at actuator sinks. |
| `W3E-09` | W3-E (Distributed / Automations) | `NOW` | `NOW` | `RUNS_TODAY` | SHIPPED_CORE (Wave 5: `spawnIsolatedGroup` in `packages/governance/src/kernel.ts` live-tested reaping `sleep 30` grandchild via `kill(-pgid, SIGKILL)`) | POSIX process-group (`detached: true` / `kill(-pgid, SIGKILL)`) orphan & inherited-FD leak quarantine preventing reparented grandchild leaks on subprocess timeouts across 5 live spawn sites. |
| `W3E-10` | W3-E (Distributed / Automations) | `NEXT` | `NEXT` | `RUNS_TODAY` | NEXT | Synchronized lease-expiry cliff stampede defense (deterministic `[0.85..1.00] * TTL` jitter + proactive 75% renewal queue) and multi-host partition-heal reconciliation. Pair counter-metric: `reverify_compute_ratio`. |
| `W3E-11` | W3-E (Agentic / Multi-Agent) | `NOW` | `NOW` | `RUNS_TODAY` | SHIPPED_SCHEMA (Wave 5: `SESSION_TAINT` kind in `bp_ledger`; MCP `ack_token` wiring NEXT) | Post-MCP context-compaction risk-amnesia gate: server-side monotone `session_taint` accumulator + HMAC `ack_token` + intra-turn `X-Blueprint-Session-Drift` blocking actuation when compacted context drops risks. |
| `W3E-12` | W3-E (Agentic / Multi-Agent) | `NOW` | `NOW` | `RUNS_TODAY` | QUEUED_W6 | Multi-agent concurrent semantic merge conflict detector: intersects Branch A's Blueprint Read-Set against semantic `bp_overlay_edges` BlastRadius of Branch B's Write-Set (`SEMANTIC_READ_WRITE_CONFLICT` even on clean `git merge`). |
| `W3E-13` | W3-E (Agentic / Multi-Agent) | `NEXT` | `NEXT` | `RUNS_TODAY` | NEXT | Empirical cross-family critic error-correlation audit (Yule's Q / conditional miss), rationale-stripped blind-diff protocol, and `decision_receipts` DB `CHECK (NOT independent_family OR critic <> author)`. |
| `W3E-14` | W3-E (Verification Epistemology) | `NOW` | `NOW` | `RUNS_TODAY` | SHIPPED_CORE (Wave 5: Lease-Erasure-to-`FRESH` fixed in BOTH `store.ts` & `pg-store.ts`; hardcoded benchmark deleted & replaced by live 4-arm + Null-Policy runner) | Closes shared-spec differential blindness (Lease-Erasure-to-`FRESH` in both stores) & proof-harness self-corruption (live-executed benchmark replacing static JSON, raw clean-clone digest, verified `ub_dependent` proof). |
| `W3E-15` | W3-E (Verification Epistemology) | `NEXT` | `NEXT` | `RUNS_TODAY` | NEXT | Zero-free-axiom formal-spec grounding ledger (linking TLA+/SMT/SPEC axioms to live `VERIFIED_ON_TARGET` probes) + small-scope boundary extrapolation stress matrix + single-CTE `hasIneligibleAncestorTx` refactor. |

---

## 10. Honest `Not Verified` & External/Kernel Boundaries Ledger

Per the repository's fail-closed citation & verification contract, the following remain explicitly **`Not Verified`** at the close of Wave 4/5 and are never counted as `PASS`:
1. **`spark` kernel-privileged hardware/eBPF/KVM execution:** `perf stat`/`perf c2c` (`perf_event_paranoid=4`), `bpftrace` (`unprivileged_bpf_disabled=2`), Firecracker (`/dev/kvm` `root:kvm` ACL), and `dm-log-writes`/`dm-flakey` remain `DENIED` (`NEEDS_KERNEL_PRIV`) until explicit security sign-off or a dedicated bare-metal x86_64 CI runner.
2. **Uninstalled external binaries across probed fleet:** `scip-clang`, `scip-typescript`, `clang-tidy`, `llvm-xray`, `hyperfine`, `duckdb`, `playwright`, `z3`, `cbmc`, `klee`, `genmc`, `herd7`, `stryker`, `abidiff`, `oasdiff`, `buf`, `squawk`, `osv-scanner`, `libfaketime`, `oha`, `tla2tools.jar`, `toxiproxy`, and `pgvector` are absent (`NEEDS_INSTALL`).
3. **Unreachable / unprobed hardware classes:** `nova-win` (Windows/MSVC/UE 5.8.3/RTX 5080) was unreachable during `W1-B`; zero x86_64 Linux bare-metal runners and zero dedicated secondary DR hosts were probed (`NEEDS_NEW_HOST`).
4. **macOS local Postgres & SQLite skew:** `bp-forge-pg-test` (`postgres:16-alpine` musl) returns `NULL` for `datcollversion` and runs inside Docker Linux VM (masking APFS `F_FULLFSYNC`); `macbook-pro` `bun:sqlite` statically links `3.51.0` (`< 3.51.3` WAL-reset floor).
5. **TypeScript `tsc --noEmit`:** Currently fails with `244` errors because `package.json` intentionally maintains `0` npm dependencies (`@types/bun`/`@types/node` absent) and `tsconfig.json` lacks `allowImportingTsExtensions`.
6. **Live paid LLM / external web crawl runs:** Paid external API benchmark arms (`S05-11`, `S10-01` frontier APIs, live Exa queries) require Carter's explicit spend approval (Hard Stop); Wave 5 verified deterministic local execution and zero-cost self-contained harnesses only.
