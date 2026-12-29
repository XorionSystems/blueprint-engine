# Wave 1-A — Ground-Truth Repository State Census (`blueprint-forge@45a23d0`)

- **Repo root:** `~/dev/blueprint-forge` (`main@45a23d0`)
- **Tracked files:** `52` | **Total lines:** `10869` | **Total bytes:** `456920`
- **Verified test suite baseline:** `bun test` -> `180 pass, 0 fail, 2004 expect() calls` across 9 test files (including live ephemeral Postgres 16 `bp_overlay` + `bp_fact_index` + DB-per-tenant isolation + self-dogfood `bp-ingest`).

## Tracked File Map
| File | Lines | Bytes |
| --- | ---: | ---: |
| `.gitignore` | 16 | 137 |
| `AGENTS.md` | 14 | 1324 |
| `LICENSE` | 21 | 1072 |
| `README.md` | 20 | 2055 |
| `benchmarks/run_quality_benchmark.ts` | 168 | 9292 |
| `bin/bp-ingest` | 3 | 122 |
| `docs/ROADMAP.md` | 48 | 7145 |
| `forge/truth1-static/closure-hash.ts` | 506 | 17703 |
| `forge/truth1-static/scip-clang-adapter.ts` | 678 | 23866 |
| `forge/truth1-static/seam-extractor.ts` | 227 | 10071 |
| `forge/truth2-traces/adapters.ts` | 175 | 6612 |
| `forge/truth2-traces/drift-detector.ts` | 191 | 6466 |
| `forge/truth2-traces/sanitizer.ts` | 186 | 6305 |
| `forge/truth3-formal/tri-agent.ts` | 188 | 8255 |
| `forge/truth3-formal/verification-harness.ts` | 266 | 9895 |
| `forge/truth4-physics/physics-runner.ts` | 196 | 8244 |
| `migrations/fact-index/0001_init.sql` | 42 | 1767 |
| `migrations/overlay/0001_init.sql` | 151 | 6326 |
| `migrations/overlay/0002_operational_tables.sql` | 39 | 1868 |
| `package.json` | 11 | 208 |
| `packages/decision-cards/src/card.ts` | 108 | 3850 |
| `packages/decision-cards/src/renderer.ts` | 88 | 5149 |
| `packages/fact-index/src/pg-fact-index.ts` | 149 | 5320 |
| `packages/grounding/src/policy.ts` | 204 | 7401 |
| `packages/grounding/src/provisional-holds.ts` | 85 | 3127 |
| `packages/grounding/src/s1-parsers.ts` | 203 | 7938 |
| `packages/grounding/src/s2-exa-broker.ts` | 128 | 4551 |
| `packages/ingest/src/cli.ts` | 184 | 8532 |
| `packages/ingest/src/codebase-intake.ts` | 235 | 12255 |
| `packages/ingest/src/db-intake.ts` | 218 | 11582 |
| `packages/ingest/src/repo-intake.ts` | 159 | 6214 |
| `packages/overlay/src/pg-store.ts` | 661 | 25833 |
| `packages/overlay/src/store.ts` | 318 | 11435 |
| `packages/overlay/src/types.ts` | 124 | 3116 |
| `packages/query-plane/src/envelope.ts` | 110 | 3920 |
| `packages/query-plane/src/mcp.ts` | 664 | 27591 |
| `packages/query-plane/src/retriever.ts` | 394 | 15026 |
| `packages/query-plane/src/server.ts` | 172 | 8628 |
| `packages/tenancy/src/db-per-tenant.ts` | 132 | 5177 |
| `schemas/envelope.schema.json` | 71 | 2500 |
| `schemas/receipt-truth-table.json` | 42 | 1854 |
| `scripts/run_phase0_spike.py` | 171 | 6344 |
| `tests/benchmark.test.ts` | 18 | 898 |
| `tests/ingest.test.ts` | 152 | 7590 |
| `tests/invariants.test.ts` | 483 | 18299 |
| `tests/pg-overlay.test.ts` | 281 | 11519 |
| `tests/phase4-grounding-tenancy.test.ts` | 384 | 17537 |
| `tests/query-plane-server.test.ts` | 858 | 41025 |
| `tests/truth1-static.test.ts` | 487 | 23427 |
| `tests/truth2-traces.test.ts` | 144 | 6050 |
| `tests/truth3-4-formal-physics.test.ts` | 283 | 14190 |
| `tsconfig.json` | 13 | 309 |

## Recent Commit History
```text
45a23d0 merge: integrate Track 1 first-class DB/repo/codebase ingestion and bp-ingest CLI
c2f1c4c feat(ingest): add first-class DB/repo/codebase ingestion pipeline and bp-ingest CLI
a34f69e merge: integrate Phase 4 grounding, decision cards, and DB-per-tenant isolation
81903ed feat(bench): add Phase 4 market-beating quality benchmark harness
6f56ae1 feat(phase4): add S1 parsers, S2 broker, provisional holds, card renderer, and DB-per-tenant isolation
e42fe1c docs: add Track 1 bp-ingest and Phase 5 gauntlet to roadmap
aaae612 merge: integrate Lane D Truth 3/4 tri-agent formalizer, mutant zoo, holdouts, and physics
0f94219 feat(truth2): add sanitized runtime trace adapters and static-vs-dynamic drift detector
4354833 feat(truth3-4): add tri-agent formalizer, mutant zoo, holdouts, and physics runner
89ff05c merge: close Phase 1 Lane B critic P0/P1/P2 findings
5727fc2 fix(truth1): close P0/P1/P2 critic findings on lexer, clang sandbox, PCH rebase, and ABI flags
783594b merge: close Phase 1 Lane A critic P0/P1/P2 findings
7369ed3 fix(query-plane): close P0/P1/P2 critic findings on override auth, blast-radius prefix, and parity
faef106 fix(overlay): close Claude critic P1/P2 findings on approval eligibility, re-ingest, and CTE
a787f21 merge: integrate Lane A Query Plane HTTP/MCP server and hybrid RRF retriever
```

## Existing Coverage vs Known Gaps (Baseline for Wave 2 Specialists)
- **Implemented & tested:** Two-plane Postgres 16 DDL (`bp_overlay` + rebuildable `bp_fact_index`), cross-plane CAS (`overlay_epoch_uuid`, `logical_seq`, `expected_dep_shas`), reverse-transitive `UNION` `RETRACTS_ERROR` + taint inheritance on ingest, inline UTC lease expiry, HTTP/JSON + MCP single-schema Query Plane (`_prefix`-first 70% tail-truncation survival, hybrid RRF, authenticated overrides + audit sink), Truth 1 (`closure-hash`, PCH-disabled `compile_commands.json`, live `clang++` AST/macro/`alignas`, fail-closed `scip-clang`, 10-seam extractor + dynamic oracle), Truth 2 (allowlist trace sanitizer `0` secret leaks, OTel/strace/EXPLAIN/sanitizer adapters, union `CONTRACT_DRIFT`), Truth 3/4 (anchored `SPEC_DERIVED`, allowlist feedback firewall, deterministic shims, sealed holdouts, mutant zoo + pristine-code rejection, bounded witness check, 3× clean-clone receipt, `perf stat` Tier-2 gate), Phase 4 (`S1` deterministic parsers `503` fail-closed, `S2` Exa broker + negation + prompt-injection firewall, `PROVISIONAL_HOLD` SLA, Decision Card Markdown/CSP-HTML renderer, live DB-per-tenant Postgres 16 provisioner, quality benchmark harness), Track 1 (`packages/ingest/` + `bin/bp-ingest` CLI).
- **Not yet implemented / gaps for Wave 2+5:** First-class Assumption ledger & executable falsification probes (`S04`); compiled Directive precedence/ablation/bypass engine (`S05`); Goal-Contract bidirectional traceability & Goodhart audits (`S06`); bounded Automation/self-healing/deadman orchestration (`S07`); Deep Research authority/circular-citation/contested-reconciliation engine (`S08`); full vertical-slice E2E & Playwright/crash-resume/upgrade-rollback suites (`S09`); real multi-turn Agent Cognitive Eval suite (`S10`); coordinated-omission open-loop load/Roofline/soak perf harness (`S11`); live OTel W3C `traceparent`/eBPF/differential-flamegraph pipeline (`S12`); DuckDB/Parquet analytical telemetry + FDR/CUSUM/survival/ML-readiness pipeline (`S13`); executable `Quint`/Z3/CBMC formal specs (`S14`); DST + `fast-check` + self-mutation testing on `blueprint-forge` itself (`S15`); Phase 5 Break-Everything & Dogfooding Gauntlet (`tests/gauntlet/`).
