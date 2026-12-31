# blueprint-forge Phased Roadmap (Phases 0–5 + Track 1 `bp-ingest`)

Standalone v5 architecture (**4-Truth Mechanical Forge + Fast Progressive Agent Query Plane**), strictly isolated in `~/dev/blueprint-forge` until every Phase 0–5 exit gate returns `PASS` under distinct-family blind review.

## Completed & In-Flight Phases
- **Phase 0 (PASS):** Standalone repo initialized + `scripts/run_phase0_spike.py` compiles/runs `wal_spsc_core.cpp` under Apple Clang 21 `-std=c++23 -O1 -fsanitize=address,undefined` and emits a `< 2 KB` (`1,476 B`) prefix-safe slice.
- **Phase 1 (PASS — cross-family blind reviewed & hardened):**
  - Live Postgres 16 dual-plane core (`bp_overlay` + separate rebuildable `bp_fact_index`), `PgOverlayStore` (`FOR SHARE`/`FOR UPDATE`, `(overlay_epoch_uuid, logical_seq)` CAS, `UNION` reverse-transitive `RETRACTS_ERROR`, taint-on-ingest, inline UTC lease expiry, approval pause eligibility check).
  - Single-schema HTTP/JSON + MCP Query Plane (`packages/query-plane/src/{envelope,retriever,mcp,server}.ts`), authenticated overrides + mandatory audit sink, prefix-first 70% tail-truncation survival, `bp_blast_radius` prefix escalation.
  - Truth 1 Static/ABI/Seam Forge (`packages/forge/truth1-static/`): per-TU closure hash, PCH-disabled `compile_commands.json` path-rebased preset, live `clang++` AST/macro/`alignas` extractor, fail-closed `scip-clang` adapter, 10-seam extractor + dynamic oracle.
- **Phase 2 (Merged):** Truth 2 Dynamic Trace Fusion (`packages/forge/truth2-traces/`): strict allowlist redactor (`0` PII/secret leaks), OTel/strace/EXPLAIN/sanitizer adapters, Static-vs-Dynamic `CONTRACT_DRIFT` union detector (never deletes cold paths).
- **Phase 3 (Merged):** Truth 3/4 Formal, Verification & Physics (`packages/forge/truth3-formal/`, `packages/forge/truth4-physics/`): anchored `SPEC_DERIVED` validator, allowlist feedback firewall (`iterations 2..N` → `BLOCKED_NEEDS_SPEC`), deterministic differential shims (`FLAKY_DEFECT`), sealed hidden holdouts, red-team mutant zoo + pristine-code sanity rejection (`BASELINE_BUG_CANDIDATE`), bounded witness check (`WITNESS_UNKNOWN`), 3× clean-clone receipt, `perf stat` Tier-2 runner (`BUDGET_PENDING_RUNNER`).
- **Phase 4 (In Progress):** Deterministic `S1` parsers (`503` fail-closed), quarantined `S2` Exa broker + prompt-injection firewall, `PROVISIONAL_HOLD` SLA manager, 3-layer Decision Card Markdown/HTML renderer, physical DB-per-tenant Postgres 16 provisioner, and Market-Beating Quality Benchmark Harness.

## Track 1 — First-Class DB / Repo / Codebase Ingestion (`packages/ingest/` + CLI `bp-ingest`)
Unified, deterministic, fail-closed intake pipeline wrapping real frontends thinly (zero duplicated compiler/SQL parsers):
1. **Repo & Git Intake (`packages/ingest/src/repo-intake.ts`):**
   - Captures immutable `(repo_id, commit_sha, tree_sha)` via `git rev-parse` / `git ls-tree`.
   - Enforces `.gitignore`, file-size ceiling, binary exclusion, and digest-pinned zero-execution dependency lockfile manifest (`package-lock.json`, `bun.lock`, `Cargo.lock`, `go.sum`, `uv.lock`, `CMakeLists.txt`).
2. **Database Schema & Migration Intake (`packages/ingest/src/db-intake.ts`):**
   - **Postgres read-only introspection** via `pg_catalog` / `information_schema` (tables, columns, PK/FK/CHECK constraints, indexes, triggers, views, RLS policies, extensions — **strictly schema & `pg_stats` shape only, zero customer rows**).
   - **SQLite read-only introspection** via `bun:sqlite` (`sqlite_master`, `PRAGMA table_info`, `foreign_key_list`, `index_list`, `journal_mode`, SQLite version floor `>= 3.51.3` and banned `3.52.0` fail-closed guard!).
   - **SQL Migration directory verifier:** checks immutable numeric prefixes, detects duplicate migration prefixes (like `004_*`), and computes canonical schema hashes.
3. **Codebase Frontend Wrappers (`packages/ingest/src/codebase-intake.ts`):**
   - Thin wrappers over real installed frontends: `clang++`/`scip-clang` (PCH-disabled preset), `tsc` / Bun TS transpiler AST, `go/packages` (`go list -json`), `rust-analyzer`, plus strict JSON/YAML/OpenAPI/Protobuf/GraphQL/JSON Schema structural parsers.
   - Fails closed to `CLOSURE_INCOMPLETE_UNVERIFIED` or `SEAM_COVERAGE_INCOMPLETE` with **one concrete actionable resolution hint** per block (no alert fatigue).
4. **Unified CLI & Idempotent Persistence (`packages/ingest/src/cli.ts` + `bin/bp-ingest`):**
   - Running `bp-ingest` twice on the same commit produces identical hashes and DB rows (idempotent!).
   - Dogfoods `~/dev/blueprint-forge` itself (repo + `bp_overlay` + `bp_fact_index` schemas) end to end.

## Phase 5 — Exhaustive Break-Everything Verification & Dogfooding Gauntlet (`tests/gauntlet/`)
Treat `blueprint-forge` itself as untrusted, high-stakes software and try to break every layer:
1. **Differential Compiler/Lexer Fuzzing (`tests/gauntlet/fuzz-lexer-clang.test.ts`):**
   - Fuzzes pathological C++ (digit separators, raw strings, trigraphs/line continuations, macro `#include`, `#embed`, nested `alignas`, diamond templates, PCH) and JS/TS (template literals, dynamic routes/env, prototype keys) and verifies zero fail-open misses against live `clang++`.
2. **Property-Based & Self-Mutation Testing (`tests/gauntlet/property-and-self-mutation.test.ts`):**
   - Seeded property-based generators (hundreds of randomized cases) across CAS, SemVer solver, eTLD+1 hold trigger, `FetchTicketLimiter`, and Decision Card shuffle.
   - Automated **self-mutation harness** injecting targeted real faults directly into core policy/gate functions and verifying the test suite kills `>= 90%` (reporting exact surviving mutants and killing them!).
3. **Concurrency, Crash, Diamond-Graph & Restart Stress (`tests/gauntlet/chaos-pg16.test.ts`):**
   - Multi-worker concurrent `RETRACTS_ERROR` vs ingest vs lease expiry vs `resolveApprovalPause` vs `rotateEpoch` against live Postgres 16.
   - Forced rollback / mid-transaction failure check; 20-layer diamond graph (2^20 = 1,048,576 paths) proving O(V+E) `UNION` CTE completes in milliseconds without blowup.
   - Clock-skew boundary tests and Postgres connection/container restart survival for `approval_pauses`.
4. **Security & Adversarial Corpus (`tests/gauntlet/security-adversarial.test.ts`):**
   - Prompt-injection corpus through `S1` prose, `S2` Exa quotes, commit messages, and file paths.
   - Auth-spoofing & header-injection on overrides/HTTP/MCP; CSRF & DNS-rebinding on `127.0.0.1`; `@file`/`#include`/`#embed` path traversal; secret/PII redaction corpus (`0` leaks); huge/chunked/multi-byte UTF-8 DoS bodies.
5. **End-to-End Self-Dogfooding (`tests/gauntlet/dogfood-e2e.test.ts`):**
   - Ingest `~/dev/blueprint-forge` itself (repo + `bp_overlay` + `bp_fact_index` schemas) → emit `< 2 KB` progressive slice → query semantic blast radius → inject deliberate seeded defect → propagate taint → generate 3-layer Decision Card → fix → re-ingest & re-verify green!
6. **Cross-Family Blind Critic Sign-Off:**
   - Final isolated critic (distinct model family via Claude) audits all gauntlet code & live test output and must return `VERDICT: PASS` with zero unfixed `[P0]`/`[P1]` breaks.
