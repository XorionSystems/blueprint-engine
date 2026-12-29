# Wave 3-B — Practicability & Fleet Reality Audit (`W3-B`)

**Critic Role:** Practicability & Fleet Reality Critic (isolated distinct-family Gemini audit)
**Audit Date:** `2026-12-29` | **Repo Snapshot:** `/Users/carterschaefer/dev/blueprint-forge` (`main@143e116`)
**Scope Audited:** All 25 Wave 2 specialist reports (`S01`–`S25`) — `375` items in [`research/wave-2/INDEX-ALL-ITEMS.md`](../wave-2/INDEX-ALL-ITEMS.md) **plus** `5` starred `S13` items (`S13-02`, `S13-03`, `S13-06`, `S13-08`, `S13-09`) silently dropped by the Wave 2 index extractor (`380` true raw items).

---

## Executive Verdict

| Scope | Total | `RUNS_TODAY` | `NEEDS_INSTALL` | `NEEDS_KERNEL_PRIV` | `NEEDS_NEW_HOST` |
| --- | ---: | ---: | ---: | ---: | ---: |
| **Wave 2 Index (`INDEX-ALL-ITEMS.md`)** | **375** | **273** (`72.8%`) | **89** (`23.7%`) | **6** (`1.6%`) | **7** (`1.9%`) |
| *S13 Starred Items Omitted by Index* | *+5* | *+3* | *+2* | *+0* | *+0* |
| **True Raw Wave 2 Total (`S01`–`S25`)** | **380** | **276** (`72.6%`) | **91** (`23.9%`) | **6** (`1.6%`) | **7** (`1.8%`) |

**Key Findings from Live Local Probes (`macbook-pro`) + Source Inspection:**
1. **72.8% (`273/375`) of Wave 2 proposals run TODAY** on the existing 3-host ARM64 fleet (`macbook-pro`, `spark`, `machub`) with zero external installs — because `blueprint-forge` already leverages Bun 1.5.0 built-ins (`Bun.SQL`, `bun:sqlite`, `Bun.YAML`, `Bun.semver`, `Bun.serve`, `bun test --randomize/--seed/--rerun-each/--reporter=junit/--coverage`), Docker PG16 (`bp-forge-pg-test`), Apple Clang 21/16, GCC 13.3, and several locally installed tools that Wave 1-B did not probe (`ast-grep 0.51.3`, `gitleaks 8.30.1`, `age`, `java` OpenJDK 17.0.18, `scipy 1.16.3`/`sklearn 1.8.0`, `postgrest/postgrest:v12.2.3`, and container-embedded `pgbench`/`pg_test_fsync`/`amcheck`/`psql`/`pg_dump`).
2. **Wave 2 contains 8 concrete practicability landmines** that would break Wave 5 builds immediately if taken at face value:
   - **`bun:sqlite` is `3.51.0` on `macbook-pro`** (and `3.43.2` on `machub`, `/opt/miniconda3/bin/sqlite3` is `3.50.2`), **failing** the already-committed `SQLITE_VERSION_FLOOR = "3.51.3"` in `packages/ingest/src/db-intake.ts:103` (`tests/ingest.test.ts:90` currently mocks `{ sqliteVersion: "3.51.3" }`).
   - **`tsc 7.0.2` is TypeScript 7 (`tsgo`)**, which has **no `lib/typescript.js` / `ts.createProgram()` JS Compiler API** (breaking `S04-12`, `S06-11`, `S15-06`, `S20-10`) AND **`tsc --noEmit` currently exits `1` with `244` error lines** on `blueprint-forge` (no `node_modules`/`@types/bun`/`@types/node`, missing `allowImportingTsExtensions`, breaking `S20-01`).
   - **`bp-forge-pg-test` (`postgres:16-alpine`) runs musl libc 1.2.6**, returning `NULL` for `datcollversion` and `pg_database_collation_actual_version(oid)` (silently turning `S18-12`'s glibc check into `NULL = NULL`), lacks `pgvector` (`vector` extension absent; `retriever.ts` uses in-memory 128-dim `fnv1a` hashing, not pgvector), and has `shared_preload_libraries = ''` and `track_io_timing = off` (blocking `S12-12` until restarted with `-c` flags).
   - **Kernel/OS boundaries:** `spark` `perf_event_paranoid=4` (blocks `perf stat`/`perf c2c`; **and `S20-02`'s `Bun.which("perf")` gives false confidence!**), `unprivileged_bpf_disabled=2` (blocks `bpftrace`), `/dev/kvm` `root:kvm` ACL open failure (blocks Firecracker), macOS SIP (blocks `dtrace` + `DYLD_INSERT_LIBRARIES` on system tools), Apple Clang 21 fails `-fsanitize=memory` (MSan), `-fsanitize=leak` (LSan), and `-fsanitize=fuzzer` (libFuzzer missing `libclang_rt.fuzzer_osx.a`), and `llvm-xray` is missing.
   - **100% ARM64 reachable fleet:** zero x86_64 Linux hosts and `nova-win` UNREACHABLE.
   - **`INDEX-ALL-ITEMS.md` dropped 5 starred `S13` items** (`S13-02`, `S13-03`, `S13-06`, `S13-08`, `S13-09`).

---

## Live Fleet Probe Verification Ledger (`2026-12-29`)

Read-only probes executed locally on `macbook-pro` (`Darwin 25.5.0 arm64`, Xcode 26.6 / Apple Clang 21.0.0) combined with [`research/wave-1/W1-B-fleet-tooling.md`](../wave-1/W1-B-fleet-tooling.md):

| Probe Target | Command / Source | Observed Live Ground Truth |
| --- | --- | --- |
| `bun` + `bun:sqlite` (`macbook-pro`) | `bun --version`; `new Database(":memory:").query("select sqlite_version()").get()`; `otool -L $(which bun)` | `bun 1.5.0`; statically linked SQLite **`3.51.0`** (`FTS5`, `JSON`, `RTREE`, `PREUPDATE_HOOK`, `SESSION`, `SNAPSHOT`, `THREADSAFE=2`); `Bun.YAML.parse`, `Bun.SQL`, `Bun.semver.order` all present; `bun test` supports `--randomize`, `--seed`, `--rerun-each`, `--reporter=junit`, `--coverage-reporter=lcov`. |
| `sqlite3` CLI (`macbook-pro` PATH) | `which sqlite3`; `/opt/miniconda3/bin/sqlite3 --version`; `/usr/bin/sqlite3 --version` | **PATH shadowing trap:** `which sqlite3` resolves `/opt/miniconda3/bin/sqlite3` **`3.50.2`**, shadowing Apple `/usr/bin/sqlite3` **`3.51.0`**. Both `< 3.51.3`! (`spark`: `bun:sqlite` `3.54.1` per S01, CLI `3.45.1`; `machub`: `bun:sqlite` `3.43.2` per S01, CLI `3.43.2`, Python `3.55.0`). |
| `tsc` (`macbook-pro`) | `realpath $(which tsc)`; `tsc --version`; `cat /opt/homebrew/lib/node_modules/typescript/package.json`; `(cd blueprint-forge && tsc --noEmit)` | `/opt/homebrew/lib/node_modules/typescript/bin/tsc` **`Version 7.0.2`** (`tsgo`). `exports["."]` is `./lib/version.cjs` only (`./lib/typescript.js` **DOES NOT EXIST**; `import("typescript")` exports only `["default","version","versionMajorMinor"]`). `tsc --noEmit` on `blueprint-forge` exits **`1`** with **`244` error lines** (`TS2591`, `TS5097`, `TS2339`). |
| `package.json` & `node_modules` | `cat package.json`; `ls node_modules` | Zero `dependencies`, zero `devDependencies`, **no `node_modules`**, **no `bun.lock`**. Pure Bun built-ins + `node:*`. |
| Docker PG16 (`bp-forge-pg-test`) | `docker ps`; `docker exec bp-forge-pg-test psql -U bpforge -d bp_overlay ...`; `cat /etc/os-release`; `ldd --version` | Image `postgres:16-alpine` (`PostgreSQL 16.16 on aarch64-unknown-linux-musl`, Alpine 3.25.1, **musl libc 1.2.6**). Port `127.0.0.1:55432`. `datlocprovider='c'`, `datcollate='en_US.utf8'`, **`datcollversion=NULL`**, **`pg_database_collation_actual_version(oid)=NULL`**. `908` ICU collations available (`tr-TR-x-icu`, `en-x-icu`, `und-x-icu` at `153.136.48`). Available extensions: `amcheck 1.3`, `btree_gist`, `citext`, `hstore`, `ltree`, `pageinspect`, `pg_prewarm`, `pg_stat_statements 1.10`, `pg_trgm`, `pgcrypto 1.3` (only installed one), `pgstattuple`, `postgres_fdw`, `uuid-ossp`. **`vector` (pgvector) ABSENT.** `shared_preload_libraries=''`, `track_io_timing=off`, `wal_sync_method=fdatasync`, `log_min_error_statement=error`. Binaries inside container: `/usr/local/bin/{psql,pg_dump,pg_restore,pg_dumpall,pgbench,pg_test_fsync}`. |
| Local Docker images (`macbook-pro`) | `docker images`; `docker info` | Linux VM (`aarch64`, 4 CPUs, 6.2 GB RAM, Kernel `6.8.0-117-generic`, `CgroupVersion=2`). Cached images: `postgres:16-alpine`, `postgrest/postgrest:v12.2.3`, `supabase/gotrue:v2.158.1`, `node:24-alpine`, `nginx:1.27-alpine`, `alpine:3.21`. **NOT cached:** `oven/bun`, `postgres:16` (glibc), `pgvector/pgvector:pg16`, `tufin/oasdiff`, `bufbuild/buf`, `toxiproxy`, Playwright, Clang/MSan image. |
| Apple Clang 21 & macOS SIP (`macbook-pro`) | `csrutil status`; `dtrace -n 'BEGIN{exit(0)}'`; `clang++` compile probes; `xcrun -f ...` | SIP **`enabled`**; `dtrace` fails (`DTrace requires additional privileges`). `clang++ 21.0.0`: ASan+UBSan **OK**, TSan **OK**, `-fsanitize=implicit-conversion,unsigned-integer-overflow` **OK**, `-Wl,-no_uuid` **OK**, `-ffp-contract=off -O2` **OK**, `-fxray-instrument` compiles **OK** (but `xcrun llvm-xray` **MISSING**). **FAILS:** `-fsanitize=fuzzer` (`libclang_rt.fuzzer_osx.a not found`), `-fsanitize=memory` (unsupported), `-fsanitize=leak` (unsupported). `xcrun` provides `llvm-cov`, `llvm-profdata`, `clang-format`, `dwarfdump`, `symbols`; `llvm-symbolizer`, `clang-tidy`, `lld` **MISSING**. |
| Undocumented Present Tools (`macbook-pro`) | `which ...`; `python3 -c '...'`; `java -version` | **PRESENT** (not in W1-B): `ast-grep 0.51.3` (`~/.local/bin/ast-grep`; `sg` absent!), `gitleaks 8.30.1`, `age`, `java` OpenJDK `17.0.18` (Temurin), `go 1.26.5`, `clangd`, `shellcheck 0.11.0`, `biome 2.6.11`, `oxlint 1.97.0`, `ruff`, `pyright`, `timeout`/`gtimeout`, `shuf`/`gshuf`, `base64` (accepts `-w0`), `nm`/`otool`/`dwarfdump`/`lldb`/`xctrace`/`leaks`/`heap`/`vmmap`. Miniconda3 `python3 3.13.5` has **`scipy 1.16.3`** (`permutation_test`, `bootstrap`, `false_discovery_control`, `beta`), **`numpy`**, **`sklearn 1.8.0`** (`IsotonicRegression`), `jsonschema`, `pydantic`, `yaml`, `cryptography`, `pytest`. **MISSING:** `duckdb`, `hyperfine`, `z3`, `cbmc`, `genmc`, `clang-tidy`, `scip-clang`, `scip-typescript`, `abidiff`, `oasdiff`, `buf`, `semgrep`, `trufflehog`, `actionlint`, `syft`, `grype`, `cosign`, `trivy`, `k6` (present on `spark` per S23), `oha`, `cmake`, `ninja`, `playwright`, `rustc` (`machub` only), `lifelines`, `datasketch`, `warcio`, `otava`, `lizard`, `mutmut`, `stryker`, `psql`/`pg_dump` (native Mac; present inside `bp-forge-pg-test`, `spark`, `machub`). |
| Remote Fleet Limits (`W1-B`) | [`research/wave-1/W1-B-fleet-tooling.md`](../wave-1/W1-B-fleet-tooling.md) | `spark` (`Linux 6.17.0-1029-nvidia aarch64`): `perf_event_paranoid=4`, `unprivileged_bpf_disabled=2`, `/dev/kvm` `crw-rw----+ root:kvm` open failed; `g++ 13.3`, `cmake 3.28.3`, `strace 6.8`, `psql/pg_dump 16.14`, `bun 1.5.0`, `tsc 7.0.2`, `docker 29.6.2`; `clang++`/`go`/`rustc` MISSING. `machub` (`Darwin 24.1.0 arm64`): SIP enabled, `Apple clang 16.0.0`, `psql/pg_dump 16.16`, `rustc 1.100.1` (`rust-analyzer` broken), `bun 1.4.4`, `go`, `docker 29.10.1` (daemon stopped per S09); `tsc` MISSING. `nova-win`: **UNREACHABLE**. |

---

## 1. Complete 375-Item Practicability Classification (+ 5 Omitted `S13` Items)

### Classification Rubric
- **`RUNS_TODAY`:** All required binaries, libraries, and OS capabilities are live-verified present and runnable right now on `macbook-pro`, `spark`, or `machub` with zero external package/binary/container installs and zero kernel/sudo changes. (Note: paid LLM API calls remain a Hard Stop requiring Carter's yes; items that run free on `spark` `:11439` local inference or deterministically without paid APIs qualify as `RUNS_TODAY`.)
- **`NEEDS_INSTALL`:** Runs on existing reachable hosts (`macbook-pro`, `spark`, `machub`) with zero kernel/OS privilege changes once a specific user-space binary, npm/PyPI/Go/apt/brew package, JAR, or Docker image is installed/pulled.
- **`NEEDS_KERNEL_PRIV`:** Blocked on the existing fleet by a kernel/OS security boundary (`spark` `perf_event_paranoid=4`, `unprivileged_bpf_disabled=2`, `/dev/kvm` ACL; macOS SIP blocking `dtrace` or root-only `powermetrics`; Linux root `dm-log-writes`/`dm-flakey`).
- **`NEEDS_NEW_HOST`:** Cannot run on the 3 reachable ARM64 hosts even after user-space installs/sysctl tweaks — requires an x86_64 Linux bare-metal runner (`GenMC`, `KLEE`, isolated `dudect`/`ctgrind`), a Windows/MSVC/UE5.8/RTX5080 host (restoring unreachable `nova-win`), or a dedicated always-on second server for production DR RTO drills (`S23-05`).

### 1A. Summary Count Table by Specialist

| Specialist | Indexed Items | `RUNS_TODAY` | `NEEDS_INSTALL` | `NEEDS_KERNEL_PRIV` | `NEEDS_NEW_HOST` |
| --- | ---: | ---: | ---: | ---: | ---: |
| `S01` Ingestion & Schema (`bp-ingest`) | 15 | 13 | 2 | 0 | 0 |
| `S02` Retrieval, Search & KG Quality | 16 | 13 | 3 | 0 | 0 |
| `S03` Cross-Language Interop & Seams | 15 | 8 | 6 | 0 | 1 |
| `S04` Assumption Testing & Falsification | 16 | 12 | 3 | 0 | 1 |
| `S05` Directives, Rules & Guardrails | 14 | 10 | 4 | 0 | 0 |
| `S06` End-Result Goals & Acceptance | 15 | 13 | 2 | 0 | 0 |
| `S07` Automations & Self-Healing | 16 | 14 | 2 | 0 | 0 |
| `S08` Deep Research & Grounding | 15 | 11 | 4 | 0 | 0 |
| `S09` E2E User Journeys | 13 | 10 | 3 | 0 | 0 |
| `S10` Agent Cognitive Eval | 16 | 12 | 4 | 0 | 0 |
| `S11` Code & Microarch Perf | 15 | 7 | 5 | 3 | 0 |
| `S12` Deep Tracing & Observability | 16 | 12 | 3 | 1 | 0 |
| `S13` Data Analysis & Stats *(indexed)* | 8 | 4 | 4 | 0 | 0 |
| `S14` Formal Verification & Proofs | 16 | 5 | 9 | 0 | 2 |
| `S15` Fuzzing, Mutation, Metamorphic, DST | 16 | 7 | 9 | 0 | 0 |
| `S16` Native Compiler, Linker, ABI & FP | 14 | 13 | 1 | 0 | 0 |
| `S17` Security, Taint, Crypto & Supply Chain | 16 | 13 | 1 | 1 | 1 |
| `S18` Standard Corpora & Canaries | 16 | 9 | 7 | 0 | 0 |
| `S19` Chaos, Fault Physics & Resilience | 16 | 12 | 3 | 1 | 0 |
| `S20` Anti-Drift Governance & Meta-CI | 16 | 9 | 7 | 0 | 0 |
| `S21` Human UX & Decision-Card DX | 15 | 14 | 1 | 0 | 0 |
| `S22` Calibration, Forecasting & Abstention | 15 | 15 | 0 | 0 | 0 |
| `S23` Multi-Tenant Scale & Ops Readiness | 15 | 13 | 1 | 0 | 1 |
| `S24` Wildcard / Blind-Spot Hunter | 16 | 12 | 4 | 0 | 0 |
| `S25` Clean-Sheet Paradigm Challenger | 14 | 12 | 1 | 0 | 1 |
| **SUBTOTAL (375 Indexed Items)** | **375** | **273** | **89** | **6** | **7** |
| *`S13` Starred Items Omitted by Index* | *+5* | *+3* | *+2* | *+0* | *+0* |
| **GRAND TOTAL (380 Raw Wave 2 Items)** | **380** | **276** | **91** | **6** | **7** |

### 1B. Complete 375-Item Mapping Table (`S01-01` through `S25-14`, Zero Omissions)

| ID | Classification | Primary Host(s) | Exact Dependency / Blocker / Live Reality Note |
| --- | --- | --- | --- |
| `S01-01` | `RUNS_TODAY` | `macbook-pro`, `spark`, `machub` | Pure SQL + Bun/TS on existing PG16 `bp_overlay`. |
| `S01-02` | `RUNS_TODAY` | All 3 | `git ls-tree` + `git cat-file --batch` (`git` present everywhere). |
| `S01-03` | `RUNS_TODAY` | All 3 | Pure Bun/TS + `git` tree modes/UTF-8/bidi checks. |
| `S01-04` | `RUNS_TODAY` | All 3 | Existing PG16 + `Bun.SQL`; **live bug confirmed at `db-intake.ts:24`** (`information_schema.columns`). |
| `S01-05` | `RUNS_TODAY` | All 3 | Existing PG16 `pg_catalog` + existing `sanitizer.ts`. |
| `S01-06` | `RUNS_TODAY` | All 3 | Existing PG16 `SET LOCAL search_path=''` + `COLLATE "C"`. |
| `S01-07` | `RUNS_TODAY` | All 3 | Existing PG16 `pg_constraint`/`pg_index`/`pg_trigger` catalog columns. |
| `S01-08` | `RUNS_TODAY` | All 3 | `bun:sqlite` readonly + `PRAGMA trusted_schema=OFF` built into Bun. |
| `S01-09` | `RUNS_TODAY` | All 3 (`spark` passes; Macs fail gate) | Gate already in `db-intake.ts:103`; **LANDMINE:** `macbook-pro` `bun:sqlite` `3.51.0` & `machub` `3.43.2` fail `>=3.51.3` today. |
| `S01-10` | `RUNS_TODAY` | All 3 | Pure Bun/TS + `git ls-tree` + existing `ingestMigrationDir()`. |
| `S01-11` | `RUNS_TODAY` | `macbook-pro`, `machub` | Apple `clang++ 21/16` (`-H -v`) present on Macs (`clang++` missing on `spark`). |
| `S01-12` | `NEEDS_INSTALL` | `spark` / Docker | Sandbox canary host + `clang++`/`go` missing on `spark`; `rust-analyzer` broken on `machub`. |
| `S01-13` | `NEEDS_INSTALL` | `macbook-pro` / Docker | `buf` and `oasdiff` MISSING everywhere. |
| `S01-14` | `RUNS_TODAY` | All 3 | Pure Bun/TS typed block record + `verify_argv` runner. |
| `S01-15` | `RUNS_TODAY` | All 3 | Existing PG16 + `bp-ingest` self-dogfood harness. |
| `S02-01` | `RUNS_TODAY` | All 3 | Pure Bun/TS + `Bun.YAML` golden qrels suite. |
| `S02-02` | `NEEDS_INSTALL` | All 3 (`uv`) | `ir_measures` / `pytrec_eval` MISSING (requires PyPI install via `uv`). |
| `S02-03` | `RUNS_TODAY` | All 3 | Independent recursive SQL CTE on existing PG16 `bp_overlay`. |
| `S02-04` | `RUNS_TODAY` | All 3 | Pure Bun/TS decoy fixture + `bp-ingest`. |
| `S02-05` | `RUNS_TODAY` | All 3 | **Source verified:** `retriever.ts` uses pure-TS 128-dim `defaultEmbed()` (no pgvector needed for real code!). |
| `S02-06` | `RUNS_TODAY` | All 3 | Pure Bun/TS boost sweep over `retriever.ts`. |
| `S02-07` | `NEEDS_INSTALL` | All 3 (`bun add -d`) | Requires `fast-check` (zero npm deps currently installed). |
| `S02-08` | `RUNS_TODAY` | All 3 | Existing PG16 `REPEATABLE READ` + Bun concurrency driver. |
| `S02-09` | `RUNS_TODAY` | All 3 | Existing PG16 + injected `now` clock in Bun/TS. |
| `S02-10` | `NEEDS_INSTALL` | Docker | **`pgvector` (`vector`) ABSENT** in `postgres:16-alpine` & `fact-index/0001_init.sql` (`double precision[]`); needs `pgvector/pgvector:pg16`. |
| `S02-11` | `RUNS_TODAY` | `spark`, `machub`, `macbook-pro` | `to_tsvector` + `pg_collation_actual_version` + `defaultEmbed` hash run across PG 16.14/16.16 (note musl NULL on `bp-forge-pg-test`). |
| `S02-12` | `RUNS_TODAY` | All 3 | Existing PG16 + `pg_dump`/`psql` (inside `bp-forge-pg-test` on Mac, native on `spark`/`machub`). |
| `S02-13` | `RUNS_TODAY` | All 3 | Pure Bun/TS per-leg raw-score abstention gate. |
| `S02-14` | `RUNS_TODAY` | All 3 | Pure Bun/TS pooling script + sealed split workflow. |
| `S02-15` | `RUNS_TODAY` | All 3 | Existing PG16 + `db-per-tenant.ts` + Bun/TS canary test. |
| `S02-16` | `RUNS_TODAY` | All 3 | Pure Bun built-in timer (explicitly avoids missing `hyperfine`). |
| `S03-01` | `RUNS_TODAY` | `macbook-pro`, `machub`, `spark` | Apple `clang++ 21/16` + `spark` `g++ 13.3` `-fsyntax-only` + Python 3 stdlib (already executed by S03). |
| `S03-02` | `RUNS_TODAY` | All 3 | Same C++ `static_assert` facts block as `S03-01`. |
| `S03-03` | `NEEDS_INSTALL` | `macbook-pro`, `spark` | `bear`, `ninja`, `meson` MISSING everywhere; `cmake` MISSING on Macs. |
| `S03-04` | `RUNS_TODAY` | All 3 | Python 3 stdlib `ctypes` + `clang++`/`g++` echo library. |
| `S03-05` | `RUNS_TODAY` | All 3 | `bun` + `node` + `clang++`/`g++` addon build. |
| `S03-06` | `RUNS_TODAY` | `machub`, `macbook-pro`, `spark` | `clang++`/`g++` + `rustc 1.100.1` (present on `machub`). |
| `S03-07` | `NEEDS_INSTALL` | `macbook-pro`, `machub`, `spark` | `pybind11` MISSING (needs `uv` install). |
| `S03-08` | `NEEDS_INSTALL` | `spark`, `macbook-pro` | `clang++` MISSING on `spark`; `abidiff` (`abigail-tools`) MISSING everywhere. |
| `S03-09` | `RUNS_TODAY` | All 3 | Pure Bun/TS byte-split stream fuzzer (already executed by S03). |
| `S03-10` | `NEEDS_INSTALL` | `macbook-pro` / Docker | `buf` and `protoc` MISSING everywhere. |
| `S03-11` | `RUNS_TODAY` | `macbook-pro` | **Live bonus:** `postgrest/postgrest:v12.2.3` image IS already cached locally + `postgres:16-alpine` + `bun:sqlite`! |
| `S03-12` | `NEEDS_INSTALL` | Docker | AWS EventBridge / DynamoDB local emulator image not pulled. |
| `S03-13` | `RUNS_TODAY` | All 3 | Pure Bun/TS + Node `process.env` contract test. |
| `S03-14` | `NEEDS_INSTALL` | `macbook-pro` / `spark` | Emscripten / `wasi-sdk` MISSING everywhere. |
| `S03-15` | `NEEDS_NEW_HOST` | `nova-win` (UNREACHABLE) | Requires Windows/MSVC/UE 5.8.3 UBT + CUDA `nvcc` host. |
| `S04-01` | `RUNS_TODAY` | All 3 | Pure SQL migration + Bun/TS on existing PG16 `bp_overlay`. |
| `S04-02` | `RUNS_TODAY` | All 3 | Existing PG16 recursive `UNION` CTE + `RETRACTS_ERROR` taint path. |
| `S04-03` | `RUNS_TODAY` | All 3 | Pure Bun/TS + `uname`/`sysctl`/`psql` host fingerprint. |
| `S04-04` | `RUNS_TODAY` | All 3 | `SHOW wal_sync_method` + `pg_test_fsync` (present in `bp-forge-pg-test` & PG16); caveat: Docker VM hides APFS `F_FULLFSYNC`; `dm-log-writes` is `NEEDS_KERNEL_PRIV` (`S19-16`). |
| `S04-05` | `RUNS_TODAY` | All 3 | `sysctl`/`getconf`/sysfs + 2-thread C++ stride probe (`clang++`/`g++`). |
| `S04-06` | `RUNS_TODAY` | All 3 | Python 3 `ctypes` `getauxval` (`spark`) + `sysctl hw.optional.arm` (Macs). |
| `S04-07` | `NEEDS_INSTALL` | All 3 | Explicitly invokes `libfaketime` (`MISSING` everywhere); pure DI `FakeClock` subset is Wave 5 `RUNS_TODAY`. |
| `S04-08` | `RUNS_TODAY` | `macbook-pro`/`machub` + `spark` | Python 3 + `closure-hash.ts` across APFS and Linux ext4. |
| `S04-09` | `RUNS_TODAY` | `spark`, `machub`, `macbook-pro` (ICU) | `amcheck 1.3` present in `bp-forge-pg-test` & PG16; **LANDMINE:** `bp-forge-pg-test` musl has `datcollversion=NULL` (use `spark` glibc or ICU DB). |
| `S04-10` | `RUNS_TODAY` | All 3 | Pure PG16 2-session advisory-lock Hermitage tests (Elle optional). |
| `S04-11` | `RUNS_TODAY` | All 3 | `bun test` + `ssh` + S04-03 fingerprint across 3 reachable hosts. |
| `S04-12` | `NEEDS_INSTALL` | `macbook-pro`, `spark` | **LANDMINE:** Claims zero-install TS Compiler API via `tsc 7.0.2`, which LACKS `lib/typescript.js`! Needs `typescript@5.x` (or rewrite on local `ast-grep 0.51.3`). |
| `S04-13` | `RUNS_TODAY` | All 3 | Read-only preflight probe (`perf_event_paranoid`, `/dev/kvm`, `csrutil`) recording `DENIED`. |
| `S04-14` | `NEEDS_INSTALL` | Docker + `bun add -d` | `ghcr.io/shopify/toxiproxy` image + `fast-check` MISSING. |
| `S04-15` | `RUNS_TODAY` | `spark`, `macbook-pro` | `PATH` shims (`sysctl`/`getconf`) + `LD_PRELOAD` on `spark` (note macOS SIP blocks `DYLD_INSERT_LIBRARIES` on `/sbin/*`). |
| `S04-16` | `NEEDS_NEW_HOST` | `nova-win` (UNREACHABLE) | Requires discrete RTX 5080 GPU host to compare with GB10 unified memory. |
| `S05-01` | `NEEDS_INSTALL` | All 3 (`bun add -d`) | Requires JSON Schema 2020-12 validator `ajv` in Bun (Python `jsonschema` present on Mac as fallback). |
| `S05-02` | `RUNS_TODAY` | All 3 | `directives/_runner.ts` using `Bun.YAML.parse` (live-verified present in Bun 1.5.0). |
| `S05-03` | `RUNS_TODAY` | All 3 | Pure Bun/TS fail-closed fault-injection harness (`PASS|FAIL|ERROR|UNKNOWN`). |
| `S05-04` | `RUNS_TODAY` | All 3 | `git archive "$base" directives` + `tar` + `bun`. |
| `S05-05` | `NEEDS_INSTALL` | `macbook-pro` / fleet | `Conftest` MISSING everywhere (`ast-grep 0.51.3` IS present on `macbook-pro`, missing on `spark`/`machub`). |
| `S05-06` | `RUNS_TODAY` | All 3 | Pure Bun/TS monotone precedence resolver. |
| `S05-07` | `RUNS_TODAY` | All 3 | Local hook + JSONL load-receipt join in Bun/TS. |
| `S05-08` | `RUNS_TODAY` | All 3 | Pure Bun/TS `authority: data` tagging + `bp-ingest` injection fixtures. |
| `S05-09` | `RUNS_TODAY` | All 3 | Existing PG16 `directive_event` table + Bun/TS. |
| `S05-10` | `RUNS_TODAY` | All 3 | `git` history dry-run + Bun/TS. |
| `S05-11` | `NEEDS_INSTALL` | `macbook-pro` / `spark` | `promptfoo` / `Inspect AI` MISSING (plus paid API arm requires Carter's Hard Stop approval). |
| `S05-12` | `RUNS_TODAY` | All 3 | Pure Bun/TS byte-count token budget gate. |
| `S05-13` | `RUNS_TODAY` | All 3 | Pure Bun/TS tombstone scanner + review-date check. |
| `S05-14` | `NEEDS_INSTALL` | All 3 | `Cedar` symbolic engine / `z3` MISSING everywhere. |
| `S06-01` | `NEEDS_INSTALL` | All 3 (`bun add -d`) | Explicitly requires `bun add ajv ajv-formats` (zero npm deps installed). |
| `S06-02` | `RUNS_TODAY` | All 3 | Existing PG16 `trace_node`/`trace_edge` recursive `UNION` CTE. |
| `S06-03` | `RUNS_TODAY` | All 3 | Pure Bun/TS proof-class lattice extending `receipt-truth-table.json`. |
| `S06-04` | `RUNS_TODAY` | All 3 | `git worktree` + `git apply negate.patch` + `bun test`. |
| `S06-05` | `RUNS_TODAY` | All 3 | Pure Bun/TS `--policy null:*` extension to `run_quality_benchmark.ts`. |
| `S06-06` | `RUNS_TODAY` | All 3 | Pure Bun/TS paired counter-metric gate. |
| `S06-07` | `RUNS_TODAY` | All 3 | Pure Bun/TS ε-dominance Pareto resolver in `decision-cards`. |
| `S06-08` | `RUNS_TODAY` | All 3 | Existing PG16 + `RETRACTS_ERROR` CTE + `spark` systemd user timer. |
| `S06-09` | `RUNS_TODAY` | All 3 | Existing PG16 CAS `expected_dep_shas` staleness query. |
| `S06-10` | `RUNS_TODAY` | All 3 | Existing PG16 + Bun/TS falsifier runner. |
| `S06-11` | `NEEDS_INSTALL` | `macbook-pro`, `spark` | **LANDMINE:** Specifies "TS compiler API for symbols. Pure TS." — `tsc 7.0.2` LACKS `lib/typescript.js`! Needs `typescript@5.x` (or local `ast-grep 0.51.3`). |
| `S06-12` | `RUNS_TODAY` | `spark` + PG16 | Existing PG16 + Bun/TS + `spark` systemd user timer. |
| `S06-13` | `RUNS_TODAY` | All 3 | Pure Bun/TS interval arithmetic decomposition checker. |
| `S06-14` | `RUNS_TODAY` | All 3 | Pure Bun/TS host-fingerprint baseline freeze (HW-counter baselines are `NEEDS_KERNEL_PRIV`). |
| `S06-15` | `RUNS_TODAY` | All 3 | Pure Bun/TS `--policy oracle` ceiling checker (data-deferred only, 0 installs). |
| `S07-01` | `RUNS_TODAY` | All 3 | Existing PG16 `SKIP LOCKED` + `clock_timestamp()` fenced job ledger. |
| `S07-02` | `RUNS_TODAY` | All 3 | Existing PG16 + Bun/TS `flight_key` + toolchain fingerprint. |
| `S07-03` | `RUNS_TODAY` | All 3 | Existing PG16 transactional outbox (commit-order gap guard). |
| `S07-04` | `RUNS_TODAY` | All 3 | Existing PG16 + Bun/TS failure taxonomy + full-jitter backoff + DLQ. |
| `S07-05` | `RUNS_TODAY` | All 3 | Local CAS dir + existing PG16 + Bun/TS dry-run replay. |
| `S07-06` | `RUNS_TODAY` | `spark` + PG16 | `systemd-run --user --scope` (`cpu memory pids` delegated on `spark`, verified by S23) + PG16 switch table. |
| `S07-07` | `RUNS_TODAY` | All 3 | Existing PG16 lane-0 reserved worker + Bun/TS. |
| `S07-08` | `RUNS_TODAY` | `spark` + `machub` | Existing PG16 + cross-host watchdog (`machub` reading `spark` ledger). |
| `S07-09` | `RUNS_TODAY` | All 3 | Existing PG16 `cause_id` + `depth <= 3` CHECK. |
| `S07-10` | `RUNS_TODAY` | All 3 | Existing PG16 `bp_ops.shadow_result` promotion ladder. |
| `S07-11` | `RUNS_TODAY` | All 3 | Existing PG16 reverse-dependency CTE alert coalescing. |
| `S07-12` | `RUNS_TODAY` | `spark` | `spark` systemd user timers + Bun/TS catalog validator. |
| `S07-13` | `RUNS_TODAY` | All 3 | Existing `S2` broker + PG16 ticket table (paid Exa spend requires Carter's Hard Stop approval). |
| `S07-14` | `NEEDS_INSTALL` | `spark` / `macbook-pro` | Requires `fast-check` AND Linux `clang` for `libFuzzer` (**Apple Clang 21 fails `-fsanitize=fuzzer`**; `clang++` missing on `spark`). |
| `S07-15` | `NEEDS_INSTALL` | `spark` / `macbook-pro` | `osv-scanner` MISSING everywhere. |
| `S07-16` | `RUNS_TODAY` | All 3 | Existing PG16 + `Bun.CryptoHasher` hash chain + `ssh` head copy to `machub`. |
| `S08-01` | `RUNS_TODAY` | All 3 | Pure Bun/TS + `Bun.YAML` `authority.yaml` + pinned PSL text fixture. |
| `S08-02` | `NEEDS_INSTALL` | All 3 (`bun add`) | `linkedom` & `@mozilla/readability` (and optional `trafilatura`) NOT installed. |
| `S08-03` | `NEEDS_INSTALL` | All 3 (`uv`) | `warcio` MISSING (live probe: `PY_MISSING warcio`). |
| `S08-04` | `RUNS_TODAY` | All 3 | Explicitly specifies ~80-line pure-TS SimHash + Tarjan SCC + bloom filter (`datasketch` optional `NEEDS_INSTALL`). |
| `S08-05` | `RUNS_TODAY` | All 3 | Existing PG16 `int8range` `&&` + `v_claim_matrix` + `decision-cards`. |
| `S08-06` | `RUNS_TODAY` | All 3 | `clang++ -dM -E` (Macs), `gcc -dumpfullversion` (`spark`), `uname -r` + Bun/TS. |
| `S08-07` | `RUNS_TODAY` | All 3 | Pure Bun/TS + PG16 gap-ladder state machine + negative cache (paid Exa rung is Hard Stop). |
| `S08-08` | `NEEDS_INSTALL` | Docker | Requires pinned GCC/Clang Docker image digest (no C++ compiler image cached locally; `clang++` missing on `spark`). |
| `S08-09` | `RUNS_TODAY` | All 3 | Public OSV/GHSA HTTP + existing `parseOsv`/`parseGhsa` (`s1-parsers.ts`) + PG16. |
| `S08-10` | `RUNS_TODAY` | All 3 | Public `rfc-index.xml`/IETF/WG21 HTTP + Bun/TS / Python stdlib XML. |
| `S08-11` | `NEEDS_INSTALL` | All 3 (`bun add`) | Explicitly requires `linkedom` (not installed). |
| `S08-12` | `RUNS_TODAY` | All 3 | Pure Bun/TS RFC 8785 JCS + `sha256` offline replay cache. |
| `S08-13` | `RUNS_TODAY` | All 3 | Public arXiv/Crossref REST API + Bun/TS + PG16. |
| `S08-14` | `RUNS_TODAY` | All 3 | Public arXiv listings + Bun/TS (deferred by S08 for noise control, 0 installs). |
| `S08-15` | `RUNS_TODAY` | All 3 | Pure `bun test` mutation-tested citation gold fixtures. |
| `S09-01` | `RUNS_TODAY` | All 3 | Pure `bun test` + JUnit reporter + `git` + existing PG16. |
| `S09-02` | `NEEDS_INSTALL` | Docker | `oven/bun` and Debian glibc `postgres:16` images NOT cached locally (only `postgres:16-alpine` cached); repo also lacks `bun.lock`. |
| `S09-03` | `RUNS_TODAY` | All 3 | Existing PG16 advisory-lock trigger + `kill -9` + Bun/TS. |
| `S09-04` | `RUNS_TODAY` | All 3 | Existing PG16 + `db-per-tenant.ts` (note: `db-per-tenant.ts` already revokes `PUBLIC CONNECT` on non-template DBs, still skips `template1`). |
| `S09-05` | `RUNS_TODAY` | All 3 | `pg_dump`/`pg_restore`/`pg_dumpall` present natively on `spark`/`machub` and inside `bp-forge-pg-test` on Mac. |
| `S09-06` | `RUNS_TODAY` | All 3 | Existing PG16 + `pg_dump`/`pg_restore` + CAS replay test. |
| `S09-07` | `RUNS_TODAY` | All 3 | Existing PG16 advisory-lock collision harness + Bun/TS. |
| `S09-08` | `RUNS_TODAY` | All 3 | Pure Bun/TS HTTP/MCP/CLI consumer contract goldens (`@modelcontextprotocol/sdk` optional `NEEDS_INSTALL`). |
| `S09-09` | `RUNS_TODAY` | All 3 | `bun test --randomize --seed --rerun-each` (live-verified on Bun 1.5.0). |
| `S09-10` | `RUNS_TODAY` | All 3 | `git` + `pg_dump -s` + existing PG16 upgrade test. |
| `S09-11` | `NEEDS_INSTALL` | `spark` / Docker | `playwright`, `@axe-core/playwright`, and Playwright Docker image MISSING. |
| `S09-12` | `NEEDS_INSTALL` | `spark` + `machub`/`macbook-pro` | Full cross-host AST parity requires `clang++` on `spark` (`MISSING`); lexical/closure-hash subset runs today. |
| `S09-13` | `RUNS_TODAY` | `spark` | Reuses S09-01 on `spark` systemd timer / cron. |
| `S10-01` | `NEEDS_INSTALL` | `macbook-pro` / `spark` | `ts-rag` (`aider`/tree-sitter) and `scip` (`scip-typescript`, `scip-clang`) ALL MISSING (2-arm `raw` vs `blueprint` on spark `:11439` runs today). |
| `S10-02` | `NEEDS_INSTALL` | Docker | Requires `oven/bun` + C++ compiler container image for `--network none` sandboxed grading. |
| `S10-03` | `RUNS_TODAY` | All 3 + `spark :11439` | Reuses existing Truth 3 mutant zoo + pristine controls + free local inference. |
| `S10-04` | `RUNS_TODAY` | All 3 | Plain SQL + regex over `bp_fact_index` and `bp_overlay`. |
| `S10-05` | `RUNS_TODAY` | All 3 | Pure Bun/TS Brier/ECE/AURC scorer (Design 3). |
| `S10-06` | `NEEDS_INSTALL` | `macbook-pro` (arm64-macos `scip-clang`) | `scc`/`tokei` AND `scip-clang` MISSING (`scip-clang` has arm64-macos binary, NO aarch64-linux binary — Linux needs x86_64 host or source build). |
| `S10-07` | `RUNS_TODAY` | All 3 + `spark :11439` | Pure Bun/TS envelope needle position test + free local inference. |
| `S10-08` | `RUNS_TODAY` | All 3 | Pure Bun/TS env-flagged 409/503/STALE_EPOCH fault hook in `server.ts`. |
| `S10-09` | `RUNS_TODAY` | All 3 + `spark :11439` | Pure Bun/TS `pass^k` variance scorer + free local arm (paid Claude cross-family arm requires Carter's Hard Stop approval). |
| `S10-10` | `RUNS_TODAY` | All 3 + `spark :11439` | Pure Bun/TS 10/30/60-turn compaction drift harness + free local inference. |
| `S10-11` | `RUNS_TODAY` | All 3 | Pure Bun/TS JSON schema diff over `envelope.schema.json`. |
| `S10-12` | `NEEDS_INSTALL` | Docker (`spark`) | Requires `oven/bun` container image for `--network none` honeypot sandbox (`strace 6.8` native on `spark` exists). |
| `S10-13` | `RUNS_TODAY` | All 3 + `spark :11439` | Pure Bun/TS leave-one-field-out `<2 KB` slice ablation + free local inference. |
| `S10-14` | `RUNS_TODAY` | All 3 + `spark :11439` | `git log --grep revert` + Bun/TS + free local inference. |
| `S10-15` | `RUNS_TODAY` | All 3 + `spark :11439` | Pure Bun/TS poisoned-fact fixture arm + free local inference. |
| `S10-16` | `RUNS_TODAY` | All 3 | Pure Bun/TS + `git` identifier-rename contamination canary. |
| `S11-01` | `RUNS_TODAY` | All 3 | Existing PG16 `EXPLAIN (ANALYZE, BUFFERS, WAL, FORMAT JSON)` + Bun/TS. |
| `S11-02` | `RUNS_TODAY` | All 3 | Pure Bun/TS tri-state host-fingerprinted perf receipt schema. |
| `S11-03` | `NEEDS_INSTALL` | `macbook-pro`, `machub` | `golang.org/x/perf/cmd/benchstat` MISSING (`go 1.26.5` present on Macs for `go install`). |
| `S11-04` | `NEEDS_INSTALL` | All 3 | `hyperfine` MISSING everywhere. |
| `S11-05` | `RUNS_TODAY` | All 3 | Existing PG16 EXPLAIN blocks/rows log-log regression in Bun/TS. |
| `S11-06` | `RUNS_TODAY` | All 3 | Existing PG16 `PREPARE` + `plan_cache_mode = force_generic_plan`. |
| `S11-07` | `RUNS_TODAY` | All 3 | Existing PG16 `pg_stat_user_tables` + `backend_xmin` HOT-update test. |
| `S11-08` | `RUNS_TODAY` | All 3 | Existing PG16 `SHOW wal_sync_method`/`fsync` durability-honesty receipt stamp. |
| `S11-09` | `RUNS_TODAY` | `spark` | `taskset` + PG16 + Bun present on `spark` (10× X925 + 10× A725 core-class sweep). |
| `S11-10` | `NEEDS_INSTALL` | All 3 | `oha` MISSING everywhere. |
| `S11-11` | `NEEDS_KERNEL_PRIV` | `spark` (blocked) | `perf stat` on `spark` **blocked by `perf_event_paranoid=4`** (no passwordless sudo); `xctrace` works on Macs for macOS only. |
| `S11-12` | `NEEDS_KERNEL_PRIV` | `spark` (blocked) | `perf c2c` **blocked by `perf_event_paranoid=4`** (ARM SPE also unverified on GB10) + `pahole` MISSING (`NEEDS_INSTALL`). |
| `S11-13` | `NEEDS_INSTALL` | `spark` / All 3 | C++ `heaptrack` MISSING + depends on `S11-10` (`oha`); `bun:jsc` `heapStats` runs today. |
| `S11-14` | `NEEDS_INSTALL` | All 3 | `apache/otava` MISSING (live probe: `PY_MISSING otava`). |
| `S11-15` | `NEEDS_KERNEL_PRIV` | `macbook-pro`/`machub` | macOS `powermetrics` requires `sudo`/root (`nvidia-smi` runs unprivileged on `spark` GB10 only). |
| `S12-01` | `RUNS_TODAY` | All 3 | Zero-dep OTLP/JSONL in-process exporter + existing PG16 `bp_trace.spans` (`@opentelemetry/api` not installed; pure TS emitter runs today). |
| `S12-02` | `RUNS_TODAY` | All 3 | Pure Bun/TS W3C `traceparent` + MCP `_meta` + sqlcommenter + PG16. |
| `S12-03` | `RUNS_TODAY` | All 3 | Pure Bun/TS `bp.invariant` span events + PG16 coverage diff. |
| `S12-04` | `RUNS_TODAY` | `spark` | `strace 6.8` PRESENT on `spark` + existing `drift-detector.ts` / `adapters.ts`. |
| `S12-05` | `NEEDS_INSTALL` | Docker (`spark` / Mac) | Design 3 needs `oven/bun:1` image + `apt-get install strace` inside image **AND `--cap-add=SYS_PTRACE`** (blocked by default Docker seccomp). |
| `S12-06` | `RUNS_TODAY` | All 3 | Pure Bun/TS ~40 LOC bounded in-process tail sampler. |
| `S12-07` | `RUNS_TODAY` | All 3 | Pure Bun/TS attribute allowlist + PG16 distinct-value SQL check. |
| `S12-08` | `RUNS_TODAY` | All 3 | `rg`, `strace -s 0`, `base64`, `xxd`, `python3` all present (note `base64 -w0` works on `macbook-pro` & Linux; test BSD portability on `machub`). |
| `S12-09` | `RUNS_TODAY` | `spark` + `machub` | Existing PG16 `logical_seq`/`overlay_epoch_uuid` + two reachable hosts. |
| `S12-10` | `RUNS_TODAY` | All 3 | Pure Bun/TS `O_APPEND` write-ahead spans + PG16 abandoned-span sweeper. |
| `S12-11` | `NEEDS_INSTALL` | `spark` / All 3 | Needs vendoring Brendan Gregg `FlameGraph` (`difffolded.pl`, `flamegraph.pl`); `strace -c` & SQL critical-path CTE run today. |
| `S12-12` | `RUNS_TODAY` | All 3 | PG16 `pg_stat_io`/`pg_stat_wal`/`auto_explain`/`pg_stat_statements` all present — **requires ephemeral PG started with `-c shared_preload_libraries=auto_explain,pg_stat_statements -c track_io_timing=on`**! |
| `S12-13` | `NEEDS_KERNEL_PRIV` | `spark` (blocked) | `bpftrace 0.20.2` **blocked by `unprivileged_bpf_disabled=2`** (requires root / `CAP_BPF`+`CAP_PERFMON`). |
| `S12-14` | `RUNS_TODAY` | `spark`, `macbook-pro` | `g++ -finstrument-functions` + glibc `LD_DEBUG` + `addr2line` on `spark` (`llvm-symbolizer`/`llvm-xray` missing on Mac). |
| `S12-15` | `NEEDS_INSTALL` | Docker | `--network none` clean container replay needs `oven/bun` image pulled (`pg_dump`/`tar` present; native host replay runs today). |
| `S12-16` | `RUNS_TODAY` | `macbook-pro`, `machub` | `xctrace` + `os_signpost` run on self-built binaries with SIP enabled (`dtrace` remains SIP-blocked). |
| `S13-01` | `RUNS_TODAY` | All 3 | Pure Bun/TS NDJSON event envelope + schema validation (Python `jsonschema` present on Mac). |
| `S13-04` | `NEEDS_INSTALL` | All 3 | `duckdb` MISSING on all hosts (live probe: `MISSING duckdb`, `PY_MISSING duckdb`). |
| `S13-05` | `RUNS_TODAY` | `macbook-pro` | **Live surprise:** `/opt/miniconda3/bin/python3` ALREADY has **`scipy 1.16.3`** (`permutation_test`, `bootstrap`, `false_discovery_control`) + `numpy` (`spark`/`machub` need `uv` install). |
| `S13-07` | `NEEDS_INSTALL` | All 3 | Design 2 (`views.sql`) relies on DuckDB `read_csv`/`from_json`/`QUALIFY` (`duckdb` MISSING; PG16 CTE rewrite is Wave 5 `RUNS_TODAY`). |
| `S13-10` | `RUNS_TODAY` | All 3 | Standard SQL multi-window burn-rate query on existing PG16 + `spark` timer. |
| `S13-11` | `NEEDS_INSTALL` | All 3 (`uv`) | `lifelines` Aalen–Johansen MISSING (`PY_MISSING lifelines`; open-age p50/p90 SQL runs today). |
| `S13-12` | `NEEDS_INSTALL` | All 3 (`uv`) | `apache/otava` MISSING (`PY_MISSING otava`). |
| `S13-13` | `RUNS_TODAY` | All 3 | Reuses existing `sanitizer.ts` + PG16 SQL audit. |
| `S14-01` | `NEEDS_INSTALL` | `macbook-pro` (native JDK 17!) | `tla2tools.jar` download required; **live bonus:** OpenJDK `17.0.18` IS already installed on `macbook-pro` (no Docker pull needed!). |
| `S14-02` | `NEEDS_INSTALL` | `macbook-pro` | Depends on `S14-01` (`tla2tools.jar`). |
| `S14-03` | `NEEDS_INSTALL` | `macbook-pro` | Depends on `S14-01` (`tla2tools.jar`). |
| `S14-04` | `NEEDS_INSTALL` | `macbook-pro` | Depends on `S14-01` (`tla2tools.jar`). |
| `S14-05` | `RUNS_TODAY` | All 3 | Pure Bun/TS real-PG16 2-session interleaving enumerator. |
| `S14-06` | `RUNS_TODAY` | All 3 | Existing PG16 `pg_sleep` + `now()` vs `clock_timestamp()` + `rg`. |
| `S14-07` | `RUNS_TODAY` | All 3 | Pure `bun test` finite-domain Cartesian product over `policy.ts` & `receipt-truth-table.json`. |
| `S14-08` | `NEEDS_INSTALL` | All 3 (`uv`) | `z3` / `z3-solver` MISSING everywhere (`PY_MISSING z3`). |
| `S14-09` | `RUNS_TODAY` | All 3 | Existing PG16 `pg_policies`/`pg_class` RLS catalog assertions. |
| `S14-10` | `NEEDS_INSTALL` | All 3 (`bunx`/`npm`) | `@stoplight/spectral-cli` MISSING. |
| `S14-11` | `NEEDS_INSTALL` | All 3 | `errata-ai/vale` MISSING. |
| `S14-12` | `NEEDS_NEW_HOST` | x86_64 Linux runner | `GenMC` requires LLVM/Clang (`clang++` MISSING on `spark`) and targets x86_64 Linux (aarch64 unsupported/unverified; fleet is 100% ARM64). |
| `S14-13` | `NEEDS_INSTALL` | `macbook-pro` / `spark` | `herd7` (`herdtools7` via OCaml/`opam`) MISSING everywhere. |
| `S14-14` | `RUNS_TODAY` | `spark`, `macbook-pro` | `g++ 13.3 -fsanitize=thread` on `spark` AND live-verified `TSAN: OK` on Apple Clang 21 (`macbook-pro`). |
| `S14-15` | `NEEDS_INSTALL` | `spark` (`apt`) / Mac (`brew`) | `cbmc` MISSING everywhere. |
| `S14-16` | `NEEDS_NEW_HOST` | x86_64 Linux runner | `KLEE` / `angr` concolic execution requires x86_64 Linux LLVM bitcode (`clang++` missing on `spark`; fleet is 100% ARM64). |
| `S15-01` | `NEEDS_INSTALL` | All 3 (`bun add -d`) | Requires `fast-check` (zero npm deps installed; zero-dep PRNG variant possible in Wave 5 without shrinking). |
| `S15-02` | `NEEDS_INSTALL` | All 3 (`bun add -d`) | Requires `fast-check` `fc.scheduler` on top of `S15-01`. |
| `S15-03` | `RUNS_TODAY` | `macbook-pro`, `machub` | Apple `clang++ -emit-llvm` present on Macs (replace Design 2's `fast-check` import with existing `makeDeterministicEnv()`). |
| `S15-04` | `RUNS_TODAY` | `macbook-pro`, `machub` | Apple `clang -Xclang -dump-raw-tokens` present on Macs. |
| `S15-05` | `RUNS_TODAY` | All 3 | Pure Bun/TS SQL/DDL mutator + `git archive` + PG16 (`timeout` live-verified at `/opt/homebrew/bin/timeout` on Mac!). |
| `S15-06` | `NEEDS_INSTALL` | `macbook-pro`, `spark` | `StrykerJS` MISSING; **LANDMINE:** Stryker TS checker breaks on `typescript@7.0.2` (must run without TS checker or pin `typescript@5.x`). |
| `S15-07` | `RUNS_TODAY` | All 3 | `TZ=... bun test --randomize --seed --rerun-each` (live-verified on Bun 1.5.0). |
| `S15-08` | `RUNS_TODAY` | All 3 | `bun test --reporter=junit --reporter-outfile=r.xml` (live-verified on Bun 1.5.0). |
| `S15-09` | `NEEDS_INSTALL` | All 3 (`bun add -d`) | Requires `fast-check` (reuses `S15-01` generators). |
| `S15-10` | `NEEDS_INSTALL` | All 3 (`bun add -d`) | Requires `fast-check` `fc.string({unit:'binary'})`. |
| `S15-11` | `NEEDS_INSTALL` | All 3 (`bun add -d`) | Explicitly lists `fast-check` as prereq. |
| `S15-12` | `NEEDS_INSTALL` | All 3 (`bun add -d`) | Built on top of `S15-01` (`fast-check`). |
| `S15-13` | `NEEDS_INSTALL` | All 3 (`bun add -d`) | Explicitly lists `fast-check` as prereq. |
| `S15-14` | `RUNS_TODAY` | All 3 | Pure Bun/TS escape loop extending existing mutant zoo + holdouts. |
| `S15-15` | `RUNS_TODAY` | Agent pool | Workflow-only N-version verdict cross-check (0 installs). |
| `S15-16` | `NEEDS_INSTALL` | All 3 (`bun add -d`) | Requires `fast-check` `fc.bigInt` (part of `S15-01`). |
| `S16-01` | `RUNS_TODAY` | All 3 | `g++ 13.3` (`spark`) + Apple `clang++ 21/16` (Macs) + `shasum` matrix. |
| `S16-02` | `RUNS_TODAY` | `macbook-pro`, `spark` | ASan+UBSan+TSan live-verified **OK** on `macbook-pro` & `spark`; LSan runs on `spark` only (**fails on Mac**); MSan Lane D is `NEEDS_INSTALL` (Linux Clang Docker; dropped from NOW by S16). |
| `S16-03` | `RUNS_TODAY` | All 3 | `abi_probe.cc` across `spark` (`g++ 13.3`), `macbook-pro` (`clang++ 21`), `machub` (`clang++ 16`). |
| `S16-04` | `RUNS_TODAY` | All 3 | Live-verified `-ffp-contract=off -O2` **OK** on Apple Clang 21 + `g++ 13.3` + `jq`. |
| `S16-05` | `RUNS_TODAY` | All 3 | C++ compilers + Python 3 stdlib `fractions`/`decimal`/`math.ulp` (MPFR optional). |
| `S16-06` | `RUNS_TODAY` | `macbook-pro`, `spark` | Live-verified Apple Clang 21 **`-fsanitize=implicit-conversion,unsigned-integer-overflow` OK** + `spark` GCC UBSan + Python `decimal`. |
| `S16-07` | `RUNS_TODAY` | All 3 | Live-verified Apple `ld-prime` **`-Wl,-no_uuid` OK** + `SOURCE_DATE_EPOCH` + `g++`/`clang++` differential. |
| `S16-08` | `RUNS_TODAY` | `spark`, `macbook-pro` | `spark` `g++ -flto -Wodr` + ASan ODR + `nm -g --defined-only` (present on Mac & `spark`). |
| `S16-09` | `RUNS_TODAY` | `macbook-pro`, `spark` | `shuf`/`gshuf` live-verified present at `/opt/homebrew/bin/shuf` on Mac & coreutils on `spark` + ASan init-order. |
| `S16-10` | `NEEDS_INSTALL` | `spark` / Docker | `clang-tidy` (`bugprone-signal-handler`) MISSING everywhere (`g++ -fanalyzer` + TSan run today on `spark`). |
| `S16-11` | `RUNS_TODAY` | `spark`, `macbook-pro` | `g++ -fstack-usage` (`spark`) + `clang++ -Wframe-larger-than` (Mac) + `pthread_attr_setstacksize`. |
| `S16-12` | `RUNS_TODAY` | `spark`, `macbook-pro` | `-Wl,--wrap=malloc` on `spark` + glibc tunables / Apple malloc debug env. |
| `S16-13` | `RUNS_TODAY` | All 3 | `xcrun --show-sdk-version`, `$CXX -###`, `ld -v`, `shasum` present on all 3 hosts. |
| `S16-14` | `RUNS_TODAY` | All 3 | `_GLIBCXX_ASSERTIONS`, `_LIBCPP_HARDENING_MODE`, `-D_FORTIFY_SOURCE=3`, `nm` present on all 3 hosts. |
| `S17-01` | `RUNS_TODAY` | All 3 | Pure Bun/TS + existing PG16 ingress × egress canary sweep. |
| `S17-02` | `RUNS_TODAY` | All 3 | Existing PG16 `CHECK` + `envelope.schema.json` + Bun/TS truncation sweep. |
| `S17-03` | `RUNS_TODAY` | All 3 | Pure Bun/TS `Host`/`Origin`/`Content-Type` allowlist on `server.ts`. |
| `S17-04` | `RUNS_TODAY` | All 3 | `node:crypto` HMAC/`timingSafeEqual` + existing PG16 nonce table. |
| `S17-05` | `RUNS_TODAY` | `macbook-pro`, `machub` | Pure Bun/TS argv allowlist + Apple `clang++` (`clang++` missing on `spark`). |
| `S17-06` | `RUNS_TODAY` | `macbook-pro`, `machub` | `clang -MD -MF` + `realpath` present on Macs (`clang++` missing on `spark`). |
| `S17-07` | `RUNS_TODAY` | All 3 | Pure Bun/TS `git()` wrapper with `-c core.fsmonitor=false ...`. |
| `S17-08` | `RUNS_TODAY` | All 3 | Existing PG16 least-privilege role + `EXPLAIN ANALYZE` ban. |
| `S17-09` | `NEEDS_INSTALL` | Docker (`spark` / Mac) | Custom Linux container image (`bun` + `clang` + `git` + `strace`) MISSING; also needs `--cap-add=SYS_PTRACE` under Docker seccomp. |
| `S17-10` | `RUNS_TODAY` | All 3 | Existing PG16 `REVOKE ... FROM PUBLIC` + catalog audit (`db-per-tenant.ts` already covers non-template DBs; add `template1`). |
| `S17-11` | `RUNS_TODAY` | All 3 | `Bun.serve` `maxRequestBodySize` + `TextDecoder({fatal:true})` built into Bun. |
| `S17-12` | `RUNS_TODAY` | All 3 | `ssh-keygen -Y sign`/`verify` present on all 3 hosts + Bun/TS DSSE wrapper. |
| `S17-13` | `RUNS_TODAY` | All 3 | `bun audit`, `bun install --frozen-lockfile`, `rg` crypto grep all built-in/present (`osv-scanner` optional `NEEDS_INSTALL`). |
| `S17-14` | `RUNS_TODAY` | All 3 | `node:crypto` `timingSafeEqual` + `rg` gate. |
| `S17-15` | `NEEDS_NEW_HOST` | Bare-metal x86_64 Linux runner | `dudect` / Valgrind `ctgrind` MISSING and require low-noise bare-metal isolated x86_64 Linux (shared hosts & Apple Silicon VM break timing). |
| `S17-16` | `NEEDS_KERNEL_PRIV` | `spark` (blocked) | Firecracker microVM **blocked by `/dev/kvm` `root:kvm` ACL open failure** on `spark` (Semgrep/CodeQL also `NEEDS_INSTALL`). |
| `S18-01` | `NEEDS_INSTALL` | All 3 (`bun add`) | Requires `bun add tldts` + vendored `public_suffix_list.dat` (replaces live `multiPartTlds` at `policy.ts:137`). |
| `S18-02` | `NEEDS_INSTALL` | All 3 (`bun add -d`) | Differential `Bun.semver` vs npm `semver` requires `bun add -d semver` (`Bun.semver` §11 conformance test alone runs today). |
| `S18-03` | `NEEDS_INSTALL` | All 3 (`bun add`) | Requires `bun add canonicalize` + vendored cyberphone JCS corpus (pure-TS JCS rewrite is Wave 5 `RUNS_TODAY`). |
| `S18-04` | `RUNS_TODAY` | All 3 | Pure Bun/TS deterministic policy replay over pinned JSONL fixtures (no package install; corpus download/license check only). |
| `S18-05` | `RUNS_TODAY` | All 3 | Pure Bun/TS `String.prototype.normalize` + `process.versions.unicode`/`icu` over pinned UCD text fixtures. |
| `S18-06` | `RUNS_TODAY` | All 3 | Pure Bun/TS `new URL()` over pinned WPT `urltestdata.json`. |
| `S18-07` | `NEEDS_INSTALL` | `spark` (`apt`) | `abidiff` (`abigail-tools`) MISSING everywhere (ELF-only, runs on `spark`, unsupported on macOS Mach-O). |
| `S18-08` | `NEEDS_INSTALL` | Docker | `tufin/oasdiff` Docker image NOT cached locally. |
| `S18-09` | `NEEDS_INSTALL` | Docker | `bufbuild/buf` Docker image NOT cached locally. |
| `S18-10` | `NEEDS_INSTALL` | All 3 | `squawk` MISSING everywhere (checksum ledger + `relfilenode` probe run today). |
| `S18-11` | `RUNS_TODAY` | All 3 | `bun`, `node`, `psql`, `clang++`, `git` behavior fingerprint across 3 reachable hosts. |
| `S18-12` | `RUNS_TODAY` | `spark`, `machub`, `macbook-pro` (ICU) | **LANDMINE:** `bp-forge-pg-test` (`musl`) returns `NULL` for `datcollversion`/`pg_database_collation_actual_version()`; works on `spark` PG16.14 (glibc) & ICU DBs! |
| `S18-13` | `RUNS_TODAY` | All 3 | Pure `Bun.serve` in-process S1/S2 fault server (Toxiproxy optional). |
| `S18-14` | `RUNS_TODAY` | All 3 | Pure Bun/TS Sybil metamorphic suite (`fast-check` optional; full eTLD+1 benefits from `S18-01`). |
| `S18-15` | `RUNS_TODAY` | All 3 | `bun` + `docker buildx imagetools inspect` + `Bun.serve` mock registry. |
| `S18-16` | `RUNS_TODAY` | All 3 | Pure Bun/TS + existing PG16 over pinned BLNS/OWASP CRS string fixtures. |
| `S19-01` | `RUNS_TODAY` | All 3 | Existing PG16 `invariants.sql` pack + seeded violation canary. |
| `S19-02` | `RUNS_TODAY` | All 3 | Existing PG16 `DEFERRABLE INITIALLY DEFERRED` constraint trigger failpoints. |
| `S19-03` | `RUNS_TODAY` | All 3 | Pure Bun/TS 25-line `node:net` lost-COMMIT-ack proxy + existing PG16. |
| `S19-04` | `RUNS_TODAY` | All 3 | Existing PG16 + `pg_dump`/`pg_restore` restore-fencing drill. |
| `S19-05` | `RUNS_TODAY` | `spark` | `strace 6.8 -e inject` PRESENT natively on `spark`. |
| `S19-06` | `RUNS_TODAY` | `spark` | `prlimit` (`util-linux`) PRESENT on `spark` (absent on macOS). |
| `S19-07` | `RUNS_TODAY` | All 3 | Pure Bun/TS JSON/JSONL crash-prefix truncation sweep. |
| `S19-08` | `RUNS_TODAY` | All 3 | `docker pause`/`stop` + Bun/TS degradation matrix. |
| `S19-09` | `NEEDS_INSTALL` | Docker / `spark` | `libfaketime` MISSING everywhere (wall-clock lint + PG long-txn test run today). |
| `S19-10` | `NEEDS_INSTALL` | Docker | Custom `bf-test` Docker image (`bun` + `clang++` + PG16) NOT built/cached. |
| `S19-11` | `RUNS_TODAY` | All 3 | **Live verified:** `tr-TR-x-icu` (`153.136.48`) IS present in `bp-forge-pg-test` right now! |
| `S19-12` | `RUNS_TODAY` | `macbook-pro`/`machub` + `spark` | `git` + Bun/TS NFC/NFD/bidi fixture repo across APFS & ext4. |
| `S19-13` | `RUNS_TODAY` | `macbook-pro`, `spark` | Docker `--tmpfs`/`--memory`/`--memory-swap` on already-cached `postgres:16-alpine`. |
| `S19-14` | `NEEDS_INSTALL` | All 3 | `squawk` MISSING everywhere (4-cell `git`/PG16 expand-contract matrix runs today). |
| `S19-15` | `RUNS_TODAY` | All 3 | `jq -S` + `diff` + Bun + PG16 shadow replay diff. |
| `S19-16` | `NEEDS_KERNEL_PRIV` | `spark` (blocked) | Kernel crash-consistency (`dm-flakey`/`dm-log-writes`) requires root/device-mapper (FUSE `LazyFS` alternative is `NEEDS_INSTALL`). |
| `S20-01` | `NEEDS_INSTALL` | `macbook-pro`, `spark` | **LANDMINE:** `bin/gate` runs `tsc --noEmit`, which currently **FAILS with 244 errors** — needs `bun add -d @types/bun @types/node` + `tsconfig.json` `allowImportingTsExtensions`! |
| `S20-02` | `RUNS_TODAY` | All 3 | Pure Bun/TS `ratchet.json` parser; **LANDMINE:** drop `"perf"` from `spark.requires_tools` (`Bun.which("perf")` returns true despite `perf_event_paranoid=4`!). |
| `S20-03` | `RUNS_TODAY` | `macbook-pro` | **Live surprise:** `ast-grep 0.51.3` IS already present at `~/.local/bin/ast-grep` on `macbook-pro` (use `ast-grep`, NOT `sg`; install on `spark`/`machub` for parity). |
| `S20-04` | `RUNS_TODAY` | All 3 | Pure `git hash-object` + bash migration ledger + `.gitattributes`. |
| `S20-05` | `NEEDS_INSTALL` | All 3 (`bunx`/`npm`) | `dependency-cruiser` MISSING everywhere. |
| `S20-06` | `RUNS_TODAY` | `macbook-pro` | **Live surprise:** `ast-grep 0.51.3` IS already present on `macbook-pro` (use `ast-grep scan`; install on `spark`/`machub` for parity). |
| `S20-07` | `RUNS_TODAY` | All 3 | Existing PG16 `has_table_privilege` CAS-bypass test. |
| `S20-08` | `RUNS_TODAY` | All 3 | `git apply` + `bun test -t` + `--coverage-reporter=lcov` (live-verified on Bun 1.5.0). |
| `S20-09` | `RUNS_TODAY` | All 3 | Pure Bun/TS regex Spec↔Test traceability diff. |
| `S20-10` | `NEEDS_INSTALL` | `macbook-pro`, `spark` | `Stryker` MISSING + incompatible with `tsc 7.0.2` TS checker. |
| `S20-11` | `RUNS_TODAY` | All 3 | Pure `git notes --ref=gate` first-parent merge attestation. |
| `S20-12` | `RUNS_TODAY` | All 3 | `git clone --local` + `TZ=... bun test --randomize` (commit `bun.lock` once deps added). |
| `S20-13` | `NEEDS_INSTALL` | All 3 (`uvx`) | `lizard` MISSING (`PY_MISSING lizard`). |
| `S20-14` | `NEEDS_INSTALL` | All 3 (`uvx`) | Depends on `lizard` (`S20-13`). |
| `S20-15` | `NEEDS_INSTALL` | All 3 (`bunx`) | `knip` MISSING. |
| `S20-16` | `NEEDS_INSTALL` | All 3 (`uvx`) | `zizmor` MISSING (also no `.github/workflows` exist in repo yet). |
| `S21-01` | `RUNS_TODAY` | All 3 | Pure Bun/TS R0/R1 auto-pick & log branch in `decision-cards`. |
| `S21-02` | `RUNS_TODAY` | All 3 | Pure `bun test` 40/80-col Layer-1 invariant tests. |
| `S21-03` | `RUNS_TODAY` | All 3 | Pure Bun/TS ANSI/bidi control character strip regex. |
| `S21-04` | `RUNS_TODAY` | All 3 | Pure Bun/TS + PG16 `render_sha256` + `expected_dep_shas` approval bind. |
| `S21-05` | `RUNS_TODAY` | All 3 | Pure Bun/TS + PG16 non-committing planted-risk drill harness. |
| `S21-06` | `RUNS_TODAY` | All 3 | Existing PG16 `GROUP BY drill_class` SQL view. |
| `S21-07` | `RUNS_TODAY` | All 3 | Pure Bun/TS R3 teach-back consequence-token prompt. |
| `S21-08` | `RUNS_TODAY` | All 3 | Existing PG16 `card_event` table + dwell/fatigue SQL (already executed by S21). |
| `S21-09` | `RUNS_TODAY` | All 3 | Existing PG16 Pearson chi-square position-bias SQL. |
| `S21-10` | `RUNS_TODAY` | All 3 + `spark :11439` | Pure Bun/TS word-count lint + blind judge on free `spark` `:11439` model. |
| `S21-11` | `RUNS_TODAY` | All 3 + `spark :11439` | Pure Bun/TS seeded-defect lens panel on free `spark` `:11439` model. |
| `S21-12` | `RUNS_TODAY` | All 3 | Pure Bun/TS + PG16 typed `resolution_hint` contract & execution test. |
| `S21-13` | `RUNS_TODAY` | All 3 | `bun test` markdown fenced-block runner with `env -i` + temp PG16. |
| `S21-14` | `NEEDS_INSTALL` | Docker | Clean-room Time-to-First-Truth container requires pulling `oven/bun` base image. |
| `S21-15` | `RUNS_TODAY` | Human study (0 installs) | 5-person usability test; zero software installs, **Hard Stop: requires Carter's explicit yes before contacting any person**. |
| `S22-01` | `RUNS_TODAY` | All 3 | Existing PG16 `calibration_prediction` + `calibration_outcome` migration + Bun/TS. |
| `S22-02` | `RUNS_TODAY` | All 3 | Existing PG16 FCR view + rule of three (`scipy 1.16.3` `beta.ppf` already on Mac for `k>0`). |
| `S22-03` | `RUNS_TODAY` | All 3 | Existing PG16 `abstain_reason` CHECK constraint + Bun/TS mapping. |
| `S22-04` | `RUNS_TODAY` | All 3 | Pure Bun/TS + PG16 spec-gap/answerable twin benchmark. |
| `S22-05` | `RUNS_TODAY` | All 3 | Existing PG16 window-function risk–coverage curve + AURC. |
| `S22-06` | `RUNS_TODAY` | All 3 | Existing PG16 Brier + log score + Murphy decomposition SQL. |
| `S22-07` | `RUNS_TODAY` | All 3 | Existing PG16 `percentile_disc` split-conformal intervals (MAPIE optional). |
| `S22-08` | `RUNS_TODAY` | All 3 | Existing PG16 window-function Kaplan–Meier lead-time SQL (`lifelines` not required). |
| `S22-09` | `RUNS_TODAY` | All 3 | Existing PG16 Wilson interval SQL + Bun/TS oracle replay job. |
| `S22-10` | `RUNS_TODAY` | All 3 | Existing PG16 `matures_at_seq` column + filter. |
| `S22-11` | `RUNS_TODAY` | All 3 | Existing PG16 `count(DISTINCT root_cause_id)` cluster-adjusted FCR. |
| `S22-12` | `RUNS_TODAY` | All 3 | Reuses existing mutant zoo + PG16 per-oracle canary recall. |
| `S22-13` | `RUNS_TODAY` | All 3 | Pure `bun test` paired-bootstrap calibration ratchet. |
| `S22-14` | `RUNS_TODAY` | All 3 | Existing PG16 Cohen's κ SQL (deferred for natural-gap volume, 0 installs). |
| `S22-15` | `RUNS_TODAY` | `macbook-pro` | **Live surprise:** `sklearn 1.8.0` (`IsotonicRegression`) IS already present in `/opt/miniconda3/bin/python3` (`spark`/`machub` need `uv`). |
| `S23-01` | `RUNS_TODAY` | All 3 | Existing PG16 `pg_hba.conf` `sameuser` + `reject` (mounted config on Docker PG16 or host PG16). |
| `S23-02` | `RUNS_TODAY` | All 3 | Existing PG16 `pg_database` + `aclexplode` invariant query. |
| `S23-03` | `RUNS_TODAY` | All 3 | Existing PG16 `overlay_epoch_uuid` rotation + fact-index rebuild + CAS replay. |
| `S23-04` | `RUNS_TODAY` | `macbook-pro`, `spark` | `age` live-verified on `macbook-pro` (`/opt/homebrew/bin/age`) & `spark` (per S23) + `pg_dump`/`pg_restore`/`pg_dumpall`. |
| `S23-05` | `NEEDS_NEW_HOST` | Dedicated DR host | Quarterly multi-host RTO DR drill needs an always-on secondary PG16 DR host (`macbook-pro` is a laptop; `machub` has no running PG/Docker daemon). |
| `S23-06` | `RUNS_TODAY` | All 3 | Existing PG16 `pg_dump --schema-only` + `sha256sum`/`shasum` canary rollout. |
| `S23-07` | `RUNS_TODAY` | `spark`, `macbook-pro` Docker | Linux cgroup v2 (`cpu memory pids` delegated on `spark`; Docker VM `CgroupVersion=2` on Mac). |
| `S23-08` | `RUNS_TODAY` | `spark`, All 3 Docker | Docker `--memory`/`--cpus`/`--pids-limit` + `spark` `systemd-run --user --scope` (note: `io` not delegated on `spark`). |
| `S23-09` | `RUNS_TODAY` | All 3 | Existing PG16 `ALTER ROLE CONNECTION LIMIT`/`statement_timeout`/`temp_file_limit`. |
| `S23-10` | `RUNS_TODAY` | All 3 | Existing PG16 `FOR UPDATE SKIP LOCKED` + control-DB advisory locks. |
| `S23-11` | `RUNS_TODAY` | All 3 | Existing PG16 `CHECK (used <= cap)` + atomic `UPDATE ... RETURNING`. |
| `S23-12` | `RUNS_TODAY` | `spark` | `k6` attested installed on `spark` per S23 (MISSING on `macbook-pro`; not re-probed in W1-B — verify `which k6` on `spark` before Wave 5). |
| `S23-13` | `RUNS_TODAY` | All 3 | Existing PG16 `pg_stat_activity` + `age(datfrozenxid)` + `df`. |
| `S23-14` | `RUNS_TODAY` | `macbook-pro`, `spark` | `age` + existing PG16 purge ledger + canary scan. |
| `S23-15` | `NEEDS_INSTALL` | `spark` | `pgBackRest` MISSING everywhere (also deferred by S23 due to purge conflict). |
| `S24-01` | `RUNS_TODAY` | All 3 | Existing PG16 `pg_dump -a --inserts` + `diff` rebuild-equivalence test. |
| `S24-02` | `RUNS_TODAY` | All 3 | Existing PG16 `target_triple`/`page_size`/`cacheline` columns + `clang++`/`g++ -dumpmachine`. |
| `S24-03` | `RUNS_TODAY` | `spark` + Macs | `g++ 13.3` (`spark`) vs Apple `clang++ 21/16` (Macs) + `jq -S`. |
| `S24-04` | `NEEDS_INSTALL` | All 3 (`bun add -d`) | Explicitly requires `fast-check`. |
| `S24-05` | `NEEDS_INSTALL` | All 3 (`bun add -d`) | Explicitly requires `fast-check` + existing PG16. |
| `S24-06` | `RUNS_TODAY` | All 3 | Existing PG16 pooled `DISCARD ALL` + Bun/TS canary sweep. |
| `S24-07` | `RUNS_TODAY` | All 3 | Existing PG16 + Bun/TS Cloudflare/CrowdStrike post-mortem replay tests. |
| `S24-08` | `RUNS_TODAY` | All 3 | Pure Bun/TS MCP `tools/list` SHA-256 golden + injection fixtures. |
| `S24-09` | `RUNS_TODAY` | All 3 | `TZ=... PGTZ=... bun test --randomize` (live-verified) + PG16 `information_schema.columns` check. |
| `S24-10` | `RUNS_TODAY` | All 3 | `git bisect run` + `git worktree` + Bun/TS drift-check. |
| `S24-11` | `RUNS_TODAY` | `macbook-pro` Docker, `spark` | **Live surprise:** `/usr/local/bin/pgbench` IS already present inside `bp-forge-pg-test`! |
| `S24-12` | `RUNS_TODAY` | All 3 | Existing PG16 `EXPLAIN (FORMAT JSON, BUFFERS)` + counting wrapper. |
| `S24-13` | `NEEDS_INSTALL` | All 3 (`bun add -d`) | `recheck` and `fast-check` MISSING. |
| `S24-14` | `RUNS_TODAY` | All 3 | Existing PG16 `BEFORE UPDATE OR DELETE` trigger + `ssh-keygen -Y sign` + `git`. |
| `S24-15` | `RUNS_TODAY` | `spark :11439` | Pure Bun/TS metamorphic formalizer tests on free local `spark` llama-server. |
| `S24-16` | `NEEDS_INSTALL` | All 3 (`uv`) | `OpenDP` MISSING (and deferred by S24; no cross-tenant aggregate exists). |
| `S25-01` | `RUNS_TODAY` | All 3 | Pure Bun/TS + `bun:sqlite` verifying-trace memo kernel (already executed by S25). |
| `S25-02` | `RUNS_TODAY` | `macbook-pro`, `machub` | Apple `clang++ -H -v` negative dependencies (`clang++` missing on `spark`). |
| `S25-03` | `RUNS_TODAY` | All 3 | Pure Bun/TS + `bun:sqlite`/PG16 output-hash retraction table. |
| `S25-04` | `RUNS_TODAY` | All 3 | Pure Bun/TS + `clang++ --version`/argv derivation key hashing. |
| `S25-05` | `RUNS_TODAY` | All 3 | Pure Bun/TS `determinism` receipt metadata gate. |
| `S25-06` | `RUNS_TODAY` | All 3 | `bun:sqlite`/PG16 recursive CTE three-valued verdict view (already executed by S25). |
| `S25-07` | `NEEDS_INSTALL` | `spark` / `macbook-pro` | `Soufflé` / `egglog` / `DBSP` MISSING everywhere. |
| `S25-08` | `RUNS_TODAY` | `spark :11439` + Mac/`spark` | Free local inference + existing holdouts + live-verified TSan + `static_assert` (paid arm needs Carter's yes). |
| `S25-09` | `NEEDS_NEW_HOST` | x86_64 Linux runner | `GenMC` requires LLVM/Clang + x86_64 Linux (aarch64 unsupported/unverified; fleet is 100% ARM64; `herd7` also `NEEDS_INSTALL`). |
| `S25-10` | `RUNS_TODAY` | All 3 | Pure Bun/TS disjoint evidence-root common-mode audit. |
| `S25-11` | `RUNS_TODAY` | All 3 | Pure Bun/TS empty-cache vs incremental byte-for-byte compare. |
| `S25-12` | `RUNS_TODAY` | All 3 (`spark` safe writer) | `git update-ref` CAS + `bun:sqlite`; **LANDMINE:** Mac (`3.51.0`) & `machub` (`3.43.2`) violate `S01-09` `>=3.51.3` writer floor. |
| `S25-13` | `RUNS_TODAY` | `macbook-pro` | **Live surprise:** `gitleaks 8.30.1` IS already installed at `/opt/homebrew/bin/gitleaks` (`NEEDS_INSTALL` on `spark`/`machub`) + existing `sanitizer.ts`. |
| `S25-14` | `RUNS_TODAY` | All 3 | Pure Bun/TS own mutator + minimal-killing falsifier corpus. |

### 1C. Addendum: 5 Starred `S13` Items Omitted by `INDEX-ALL-ITEMS.md`

[`research/wave-2/INDEX-ALL-ITEMS.md`](../wave-2/INDEX-ALL-ITEMS.md) extracted only `8` of `S13`'s `13` items because `S13`'s Markdown table placed `★` inside the ID cell (`| S13-02 ★ |`), breaking the index extractor regex. All 5 are classified below so zero Wave 2 proposals are lost:

| ID | Summary (`S13-data-analysis-telemetry-stats.md`) | Classification | Exact Dependency / Live Reality Note |
| --- | --- | --- | --- |
| `S13-02` | Start/finish pairing with `ABANDONED` state and matured cohorts | `NEEDS_INSTALL` | Design 2 (`views.sql`) uses DuckDB `read_csv`/`from_json`/`QUALIFY` (`duckdb` MISSING; PG16 CTE rewrite is `RUNS_TODAY`). |
| `S13-03` | Loss accounting (rejected lines, duplicates, sequence gaps, daily heartbeat) | `NEEDS_INSTALL` | Design 2 uses DuckDB SQL (`duckdb` MISSING; PG16 rewrite is `RUNS_TODAY`). |
| `S13-06` | Zero-failure & power floor (Wilson interval, rule of three, `scipy`) | `RUNS_TODAY` | `scipy 1.16.3` IS already present in `/opt/miniconda3/bin/python3` on `macbook-pro` (`NEEDS_INSTALL` on `spark`/`machub`). |
| `S13-08` | Robust anomaly flags (modified z-score + `DEVIATION_FLAT_BASELINE` + null reason) | `RUNS_TODAY` | Standard SQL (`percentile_cont`/`nullif`) runs on existing PG16. |
| `S13-09` | Bitemporal "as known then" vs "as corrected" keyed by `overlay_epoch_uuid` | `RUNS_TODAY` | Standard SQL on existing PG16. |

---

## 2. Practicability Landmines Found in Wave 2 Reports

Every Wave 2 specialist ran on `spark` or `machub` without access to the `macbook-pro` checkout of `blueprint-forge` and relied solely on `W1-A` (`45a23d0`) and `W1-B`. Cross-checking their proposals against live local probes and HEAD (`143e116`) exposes **8 concrete landmines**:

### Landmine 1: `SQLITE_VERSION_FLOOR = "3.51.3"` Fails Closed on `macbook-pro` and `machub` TODAY (`S01-09`, `S25-12`)
- **Wave 2 assumption:** `S01-09` enforces a per-runtime linked-library floor of `>= 3.51.3` (WAL-reset corruption fix) and left `macbook-pro` runtime libraries `unverified`.
- **Live reality:**
  - `packages/ingest/src/db-intake.ts:103` **already ships** `export const SQLITE_VERSION_FLOOR = "3.51.3"`.
  - On `macbook-pro`, `bun 1.5.0` statically links SQLite **`3.51.0`**, `/usr/bin/sqlite3` is **`3.51.0`**, and `/opt/miniconda3/bin/sqlite3` (which **shadows `/usr/bin/sqlite3` in `$PATH`**) is **`3.50.2`**. On `machub`, `bun 1.4.4` links **`3.43.2`**; on `spark`, CLI/Python SQLite is **`3.45.1`**. Only `spark` `bun:sqlite` (`3.54.1` per S01) and `machub` Python 3.15 (`3.55.0`) pass `>= 3.51.3`.
  - **Proof of hidden bypass:** `tests/ingest.test.ts:90-91` had to mock `ingestSqliteSchema(p, { sqliteVersion: "3.51.3" })` because calling `ingestSqliteSchema(p)` unmocked throws `SqliteVersionFloorError` on `macbook-pro`!
- **Impact:** Any real read/write SQLite intake on `macbook-pro` (`S01-08`/`09`, `S25-12`) fails closed unless (a) `db-intake.ts` adopts S01-09's own recommendation to **warn-only on read-only targets** and block only on **writer** stores, or (b) Bun upgrades its bundled SQLite on macOS to `>= 3.51.3` (excluding withdrawn `3.52.0`).

### Landmine 2: `tsc 7.0.2` (`tsgo`) Lacks the JS Compiler API AND Fails `tsc --noEmit` with 244 Errors (`S04-12`, `S06-11`, `S15-06`, `S20-01`, `S20-10`)
- **Wave 2 assumption:** `S04-12` explicitly claims *"Use the TypeScript compiler API (`tsc` 7.0.2 is present on `spark` and `macbook-pro`) ... Zero installs (TS API route)"*; `S06-11` claims *"TS compiler API for symbols. Pure TS."*; `S20-01` puts `tsc --noEmit` inside `bin/gate` as a zero-install `NOW` check.
- **Live reality:**
  - `/opt/homebrew/lib/node_modules/typescript` (`7.0.2`) is **TypeScript 7 Native Preview (`tsgo`)**. Its `package.json` exports `"." : "./lib/version.cjs"` only; **`lib/typescript.js` and `ts.createProgram()` DO NOT EXIST**. Only unstable IPC/AST modules (`./unstable/sync`, `./unstable/ast`) exist, and `blueprint-forge` has no `node_modules`.
  - Running `tsc --noEmit` in `/Users/carterschaefer/dev/blueprint-forge` right now exits **`1`** with **`244` error lines**: `TS2591` (`Cannot find name 'node:crypto'/'node:fs'/'process'/'Buffer'` — no `@types/node`/`@types/bun`), `TS2339` (`ImportMeta.main` — no `@types/bun`), and `TS5097` (`allowImportingTsExtensions` missing from `tsconfig.json`).
  - **Downstream breakage:** `StrykerJS` (`S15-06`, `S20-10`) type-checker plugins import the classic JS `typescript` Compiler API and will crash against `typescript@7.0.2`.
- **Fix:** For `S04-12`/`S06-11`, switch to **`ast-grep 0.51.3`** (already installed on `macbook-pro`!) or install `typescript@5.x`. For `S20-01`, add `"allowImportingTsExtensions": true` to `tsconfig.json` and install `@types/bun` + `@types/node` (or run `bun test --check` after adding types).

### Landmine 3: `bp-forge-pg-test` (`postgres:16-alpine`) Musl Collation Blind Spot, Absent `pgvector`, and Empty `shared_preload_libraries` (`S02-05/10`, `S04-09`, `S12-12`, `S18-12`, `S04-04`)
- **Wave 2 assumption:** `S04-09` and `S18-12` assume glibc collation version tracking (`datcollversion = pg_database_collation_actual_version(oid)`); `S02-05`/`S02-10` assume a `pgvector` HNSW ANN leg; `S12-12` assumes `auto_explain` + `pg_stat_statements` + `track_io_timing`; `S04-04`/`S11-08` assume local Mac Postgres exposes macOS `fsync` vs `F_FULLFSYNC`.
- **Live reality:**
  - `bp-forge-pg-test` runs `postgres:16-alpine` (Alpine 3.25.1, **musl libc 1.2.6**). Both `datcollversion` and `pg_database_collation_actual_version(oid)` return **`NULL`** on `bp_overlay`/`postgres`/`template1` (`datlocprovider = 'c'`). `S18-12`'s equality check silently evaluates `NULL = NULL` (SQL `UNKNOWN`) unless databases use `--locale-provider=icu` (`908` ICU locales at `153.136.48`, including `tr-TR-x-icu` for `S19-11`, ARE present!) or `postgres:16` (Debian/glibc).
  - **`vector` (`pgvector`) is NOT available** in `postgres:16-alpine`, `migrations/fact-index/0001_init.sql:25` uses `embedding double precision[]` (no HNSW index), and `packages/query-plane/src/retriever.ts:82` uses a pure-TS 128-dim signed `fnv1a` feature-hashing bag-of-words `defaultEmbed()`. Thus `S02-05` runs today **without** pgvector, while `S02-10` (filtered-ANN HNSW starvation) is impossible until `pgvector/pgvector:pg16` + a real ANN index exist.
  - `bp-forge-pg-test` has **`shared_preload_libraries = ''`** and **`track_io_timing = off`**, so `S12-12` (`pg_stat_statements`, `auto_explain`, `pg_stat_io` timings) fails until the container is started with `-c shared_preload_libraries=pg_stat_statements,auto_explain -c track_io_timing=on`.
  - `bp-forge-pg-test` runs Linux `wal_sync_method = fdatasync` inside Docker Desktop's Linux VM (`Kernel 6.8.0-117-generic`), masking real macOS APFS `F_FULLFSYNC` behavior (`S04-04`/`S11-08`).

### Landmine 4: Zero-Dependency `package.json` vs 89 `NEEDS_INSTALL` Proposals (and Zero Uncached Docker Images)
- **Wave 2 assumption:** Specialists independently assumed adding npm devDependencies (`fast-check` across S02/S04/S07/S15/S18/S24, `ajv` in S05/S06, `tldts` in S18, `canonicalize` in S18, `linkedom`+`readability` in S08, `stryker` in S15/S20, `dependency-cruiser`+`knip` in S20, `playwright`+`@axe-core` in S09, `recheck` in S24, `@stoplight/spectral-cli` in S14), PyPI packages (`duckdb`, `z3-solver`, `lifelines`, `warcio`, `ir_measures`, `otava`, `lizard`, `zizmor`), missing system tools (`hyperfine`, `benchstat`, `oha`, `scip-clang`, `scip-typescript`, `clang-tidy`, `abidiff`, `oasdiff`, `buf`, `squawk`, `cbmc`, `osv-scanner`, `libfaketime`, `pahole`, `heaptrack`, `vale`, `tla2tools.jar`), and uncached Docker images (`oven/bun`, Debian `postgres:16`, `pgvector/pgvector:pg16`, `tufin/oasdiff`, `bufbuild/buf`, `toxiproxy`, Playwright, Clang MSan).
- **Live reality:** `package.json` currently has **zero dependencies, no `node_modules`, and no `bun.lock`**. Adding the first npm dep requires consciously deciding which zero-dep items stay stdlib/Bun-native vs creating the first tracked `bun.lock` (see Section 3 & Section 4).

### Landmine 5: Kernel, Sanitizer & Container Security Boundaries (`S07-14`, `S11-11/12/15`, `S12-05/13`, `S16-02`, `S17-09/16`, `S19-16`, `S20-02`)
- **`S20-02` False-Confidence Bug on `spark`:** `S20` Schema A sets `"spark": { "requires_tools": ["bun","git","psql","perf"] }` checked via `Bun.which("perf")`. On `spark`, `/usr/bin/perf` exists (so `Bun.which("perf")` returns truthy!), **yet `perf_event_paranoid=4` blocks every unprivileged `perf stat` invocation**. Preflight must execute `perf stat -e instructions:u true` (`S04-13`), never `which perf`.
- **Apple Clang 21 Sanitizer/Fuzzer Gaps on `macbook-pro`:** Live compile probes proved Apple Clang 21 **fails** on `-fsanitize=fuzzer` (`libclang_rt.fuzzer_osx.a not found` — breaks `S07-14` auto-shrink), `-fsanitize=memory` (unsupported — breaks `S16-02` Lane D), and `-fsanitize=leak` (unsupported — LSan is `spark`-only), and `xcrun -f llvm-xray` is **MISSING** (`-fxray-instrument` compiles but cannot decode traces).
- **Docker `ptrace` Seccomp Trap (`S12-05`, `S17-09`):** Both proposals run `strace` inside `docker run --network none` containers without passing `--cap-add=SYS_PTRACE` (default Docker seccomp blocks `ptrace`).
- **macOS SIP & `DYLD_INSERT_LIBRARIES` (`S04-15`, `S11-15`, `S12-16`):** SIP is enabled on `macbook-pro` and `machub`. `dtrace` fails unprivileged, `powermetrics` needs `sudo`, and `DYLD_INSERT_LIBRARIES` is stripped on `/sbin/sysctl` and `/usr/bin/getconf` (use `PATH` shims on Mac, `LD_PRELOAD` on `spark`).
- **`spark` Hard Boundaries:** `perf_event_paranoid=4` (`S11-11/12`), `unprivileged_bpf_disabled=2` (`S12-13`), `/dev/kvm` `root:kvm` ACL open failure (`S17-16`), and `io` cgroup controller not delegated (`S23-08`).

### Landmine 6: 100% ARM64 Reachable Fleet + Unreachable `nova-win` (`S03-15`, `S04-16`, `S10-06`, `S14-12/16`, `S17-15`, `S25-09`)
- Every reachable host is ARM64 (`macbook-pro` arm64, `machub` arm64, `spark` aarch64); `nova-win` is UNREACHABLE.
- `scip-clang` publishes prebuilt binaries only for `x86_64-linux` and `arm64-macos` (so on `spark` aarch64 Linux it cannot use upstream binaries without an x86_64 runner or unverified source build; install `arm64-macos` on `macbook-pro` instead!).
- `GenMC` (`S14-12`, `S25-09`), `KLEE` (`S14-16`), and bare-metal `dudect`/`ctgrind` (`S17-15`) require an x86_64 Linux runner. `spark` also lacks `clang++` and `go`; `machub` lacks `tsc`, has broken `rust-analyzer`, and its Docker daemon was stopped.

### Landmine 7: Hidden Local Tools Missed by W1-B + PATH Shadowing on `macbook-pro`
- **Missed present tools on `macbook-pro`** (incorrectly marked `NEEDS_INSTALL` by Wave 2):
  - `ast-grep 0.51.3` at `/Users/carterschaefer/.local/bin/ast-grep` (**trap:** invoked as `ast-grep`, NOT `sg`, which is missing! Unlocks `S20-03`, `S20-06`, and a zero-install workaround for `S04-12`/`S06-11`).
  - `gitleaks 8.30.1` at `/opt/homebrew/bin/gitleaks` (unlocks `S25-13`).
  - `age` at `/opt/homebrew/bin/age` (also on `spark` — unlocks `S23-04`, `S23-14`).
  - `java` OpenJDK `17.0.18` at `/usr/bin/java` (eliminates `S14-01` Docker pull — only `tla2tools.jar` download needed).
  - `scipy 1.16.3`, `numpy`, `sklearn 1.8.0`, `jsonschema` in `/opt/miniconda3/bin/python3` (unlocks `S13-05`, `S13-06`, `S22-15` on `macbook-pro`).
  - `postgrest/postgrest:v12.2.3` Docker image already cached locally (unlocks `S03-11`).
  - `/usr/local/bin/{psql,pg_dump,pg_restore,pg_dumpall,pgbench,pg_test_fsync}` + `amcheck 1.3` inside `bp-forge-pg-test` (unlocks `S04-04`, `S04-09`, `S09-05`, `S24-11` locally on `macbook-pro` via `docker exec`).
  - `timeout`/`shuf` present at `/opt/homebrew/bin/{timeout,shuf}` (unlocks `S15-05`, `S16-09`).
- **PATH shadowing hazard on `macbook-pro`:** `/opt/miniconda3/bin` precedes `/usr/bin` and `/opt/homebrew/bin`, silently shadowing `sqlite3` (`3.50.2` vs `3.51.0`), `python3` (`3.13.5` vs Homebrew `3.15.3`), `sample` (miniconda shadows macOS `/usr/bin/sample`!), and `openssl`. Scripts must pin absolute paths or `uv run`.

### Landmine 8: Stale `W1-A` Census (`45a23d0` vs HEAD `143e116`) + `INDEX-ALL-ITEMS.md` 5-Item Drop
- Since `W1-A` (`45a23d0`), commits `00aff12` and `753a169` already added `1,183` LOC of Phase 5 gauntlet and critic-regression tests (`tests/gauntlet/{chaos-pg16,dogfood-e2e,fuzz-lexer-clang,property-and-self-mutation,security-adversarial}.test.ts` and `tests/phases2-4-critic-regressions.test.ts`), and `packages/tenancy/src/db-per-tenant.ts` ALREADY revokes `PUBLIC CONNECT` on non-template DBs with `ALLOW_CONNECTIONS false` TOCTOU closure and SCRAM-SHA-256 verifiers (still missing: `template1` PUBLIC revoke, `pg_hba.conf` `sameuser`, and post-restore ACL checks).
- Conversely, two live defects predicted by Wave 2 ARE confirmed present at HEAD `143e116`: `packages/ingest/src/db-intake.ts:24` still queries `information_schema.columns` (`S01-04`), and `packages/grounding/src/policy.ts:137` still uses the 6-entry `multiPartTlds` Set (`S18-01`).
- `research/wave-2/INDEX-ALL-ITEMS.md` omitted `S13-02`, `S13-03`, `S13-06`, `S13-08`, and `S13-09` (see §1C).

---

## 3. Exact Host Provisioning Roadmap

Every command below is copy-pasteable and scoped to the exact host and `SXX-YY` items it unlocks. **No commands were executed by W3-B.**

### 3A. `macbook-pro` (`Darwin 25.5.0 arm64` — Primary Dev & Local CI Host)

```bash
# 1. User-space CLI tools via Homebrew (no sudo required for Homebrew on arm64)
brew install duckdb hyperfine oha z3 cbmc libfaketime squawk osv-scanner \
             vale tokei cmake ninja bear conftest libpq bufbuild/buf/buf oasdiff
# Optional symlink if scripts invoke `sg` instead of `ast-grep`:
ln -sf /Users/carterschaefer/.local/bin/ast-grep /Users/carterschaefer/.local/bin/sg

# 2. Go benchmark statistics (Go 1.26.5 already present)
go install golang.org/x/perf/cmd/benchstat@latest

# 3. Pinned TLA+ TLC JAR (OpenJDK 17.0.18 already present at /usr/bin/java — no Docker needed!)
mkdir -p ~/dev/blueprint-forge/.tools
curl -fsSL -o ~/dev/blueprint-forge/.tools/tla2tools.jar \
  https://github.com/tlaplus/tlaplus/releases/download/v1.8.0/tla2tools.jar
shasum -a 256 ~/dev/blueprint-forge/.tools/tla2tools.jar > ~/dev/blueprint-forge/.tools/tla2tools.jar.sha256

# 4. scip-clang (arm64-macos prebuilt binary — ONLY arm64 OS with official release!)
# Verify latest tag & SHA256 before unpacking into ~/.local/bin/scip-clang:
# https://github.com/sourcegraph/scip-clang/releases (asset: scip-clang-arm64-darwin)

# 5. Python tools via uv (isolated — avoids miniconda3 PATH shadowing)
uv tool install lizard
uv tool install zizmor
# Ephemeral/project-pinned via `uv run --with`: ir_measures, warcio, lifelines, apache-otava, pybind11, opendp

# 6. Repo npm dependencies (creates first tracked bun.lock — review against zero-dep policy!)
cd /Users/carterschaefer/dev/blueprint-forge
# 6a. Fix tsc --noEmit (S20-01) + classic TS 5 API if keeping TS-API route (S04-12/S06-11)
bun add -d @types/bun @types/node
# 6b. High-leverage verification devDeps
bun add -d fast-check ajv ajv-formats dependency-cruiser knip semver recheck \
           @stoplight/spectral-cli @stryker-mutator/core playwright @axe-core/playwright
# 6c. Runtime grounding/canonicalization libs (only if adopting npm over pure-TS rewrites)
bun add tldts canonicalize linkedom @mozilla/readability
# 6d. Optional SCIP TS & FlameGraph scripts
bun add -d @sourcegraph/scip-typescript
mkdir -p ~/dev/blueprint-forge/scripts/vendor/flamegraph && \
  curl -fsSL -o ~/dev/blueprint-forge/scripts/vendor/flamegraph/difffolded.pl \
    https://raw.githubusercontent.com/brendangregg/FlameGraph/master/difffolded.pl && \
  curl -fsSL -o ~/dev/blueprint-forge/scripts/vendor/flamegraph/flamegraph.pl \
    https://raw.githubusercontent.com/brendangregg/FlameGraph/master/flamegraph.pl

# 7. Optional: Emscripten / OCaml herd7 / Soufflé / promptfoo / inspect-ai
brew install emscripten opam souffle-lang/souffle/souffle
# opam init && opam install herdtools7
# uv tool install inspect-ai   # or: bun add -d promptfoo
```

- **Approvals required:** None (`sudo` not required; `S05-11` / `S10-01` paid LLM runs require Carter's explicit yes per Hard Stop). Also update `tsconfig.json` (`"allowImportingTsExtensions": true`, `"types": ["bun", "node"]`) alongside Step 6a.
- **Unlocks on `macbook-pro`:** `S01-13`, `S02-02`, `S02-07`, `S03-03`, `S03-07`, `S03-10`, `S03-14`, `S04-07`, `S04-12`, `S05-01`, `S05-05`, `S05-11`, `S05-14`, `S06-01`, `S06-11`, `S07-14` (fast-check; libFuzzer still needs Linux clang), `S07-15`, `S08-02`, `S08-03`, `S08-11`, `S09-11`, `S10-01`, `S10-06`, `S11-03`, `S11-04`, `S11-10`, `S11-14`, `S12-11`, `S13-02`, `S13-03`, `S13-04`, `S13-07`, `S13-11`, `S13-12`, `S14-01`..`04`, `S14-08`, `S14-10`, `S14-11`, `S14-13`, `S14-15`, `S15-01`, `S15-02`, `S15-06`, `S15-09`..`13`, `S15-16`, `S18-01`..`03`, `S18-08`..`10`, `S19-09`, `S19-14`, `S20-01`, `S20-05`, `S20-10`, `S20-13`..`16`, `S24-04`, `S24-05`, `S24-13`, `S24-16`, `S25-07`.

### 3B. `spark` (`Linux 6.17.0-1029-nvidia aarch64` — Continuous Automation, Linux Chaos & Syscall Host)

```bash
# --- PART 1: User-space packages (requires sudo apt on Ubuntu 24.04 aarch64) ---
sudo apt-get update && sudo apt-get install -y \
  clang clang-tidy lld llvm ninja-build bear abigail-tools cbmc \
  libfaketime dwarves heaptrack pgbackrest golang-go fuse3

# User-space binaries without root:
uv tool install duckdb lizard zizmor
# ast-grep, hyperfine, oha, gitleaks, osv-scanner, squawk (arm64 Linux releases or cargo/go):
go install github.com/google/osv-scanner/cmd/osv-scanner@latest
go install golang.org/x/perf/cmd/benchstat@latest

# Enable persistent systemd user timers for S07-12 / S09-13 (sudo required once):
sudo loginctl enable-linger "$USER"

# --- PART 2: KERNEL / PRIVILEGE APPROVALS REQUIRED (EXPLICIT HUMAN YES NEEDED) ---
# WARNING: Loosening perf/bpf/kvm widens host attack surface on shared GPU host.
# Evaluate whether to approve on spark OR isolate on a dedicated bare-metal CI runner (§3E):
# 1) Unblock perf stat / perf c2c (S11-11, S11-12):
#    sudo sysctl -w kernel.perf_event_paranoid=1
#    # (or grant binary caps: sudo setcap cap_perfmon,cap_sys_ptrace=ep /usr/bin/perf)
# 2) Unblock bpftrace (S12-13) — NOTE: unprivileged_bpf_disabled=2 is sticky until reboot or CAP_BPF:
#    sudo setcap cap_bpf,cap_perfmon,cap_sys_resource=ep /usr/bin/bpftrace
# 3) Unblock /dev/kvm Firecracker microVMs (S17-16):
#    sudo usermod -aG kvm "$USER"   # re-login required
# 4) Unblock dm-log-writes / dm-flakey power-loss crash tests (S19-16):
#    Requires dedicated loopback/block device + root (or use user-space FUSE LazyFS instead!)
```

- **Approvals required:** `sudo` for `apt-get` + `loginctl enable-linger`; **explicit Carter security sign-off** before changing `perf_event_paranoid`, granting `cap_bpf`/`cap_perfmon`, adding user to `kvm`, or running root `dm-log-writes`.
- **Unlocks on `spark`:**
  - Part 1 (`NEEDS_INSTALL`): `S01-12`, `S03-03`, `S03-08`, `S07-14` (Linux `clang` libFuzzer!), `S07-15`, `S09-12` (Linux `clang++` AST parity!), `S11-13` (`heaptrack`), `S14-15` (`cbmc`), `S16-10` (`clang-tidy`), `S18-07` (`abidiff` ELF!), `S19-09` (`libfaketime`), `S23-15` (`pgBackRest`), plus fleet parity for `S20-03`/`06` (`ast-grep`) and `S25-13` (`gitleaks`).
  - Part 2 (`NEEDS_KERNEL_PRIV`): `S11-11`, `S11-12`, `S12-13`, `S17-16`, `S19-16`.

### 3C. `machub` (`Darwin 24.1.0 arm64` — Secondary macOS Cross-Host Parity & Watchdog Host)

```bash
# 1. Align Bun with macbook-pro/spark (1.4.4 -> 1.5.x) & install missing parity tools
bun upgrade
brew install age ast-grep gitleaks typescript hyperfine duckdb

# 2. Fix broken rust-analyzer (W1-B reported "Unknown binary") if Rust frontends are tested:
rustup component add rust-analyzer

# 3. Start Docker daemon (stopped during S09 probe) if running container drills on machub
```

- **Approvals required:** None (macOS SIP stays **enabled** — do NOT disable SIP; `S11-15` `powermetrics` remains root-only `NEEDS_KERNEL_PRIV` and deferred).
- **Unlocks on `machub`:** Closes Bun `1.4.4` vs `1.5.0` skew, unlocks `S01-12` (Rust analyzer), `S20-01` (`tsc` parity), `S20-03`/`06` (`ast-grep`), `S23-04` (`age`), `S25-13` (`gitleaks`), and cross-host `S04-11`/`S18-11`.

### 3D. `docker-ephemeral` (Pinned Images & Runtime Flags on `macbook-pro` & `spark`)

```bash
# 1. Pull missing official images (pin @sha256 digests in CI after pull)
docker pull oven/bun:1.5.0                     # unlocks S09-02, S10-02, S10-12, S12-15, S21-14
docker pull postgres:16                        # Debian glibc PG16 (fixes musl NULL collation in S04-09, S18-12!)
docker pull pgvector/pgvector:pg16             # unlocks S02-10 (filtered-ANN HNSW ghost-vector tests)
docker pull ghcr.io/shopify/toxiproxy:latest   # unlocks S04-14 (network/PMTU fault schedules)
docker pull tufin/oasdiff:latest               # unlocks S01-13, S18-08 (OpenAPI breaking-change gate)
docker pull bufbuild/buf:latest                # unlocks S01-13, S03-10, S18-09 (Protobuf / scip.proto canary)
docker pull mcr.microsoft.com/playwright:v1.52.0-noble  # unlocks S09-11 (Decision-Card UI/a11y/CSP/bidi)
docker pull amazon/dynamodb-local:latest       # unlocks S03-12 (DynamoDB/EventBridge local contract)
docker pull gcc:13-bookworm                    # unlocks S08-08 (pinned digest micro-spike container)

# 2. Restart ephemeral PG16 with preload + I/O timing for S12-12 (zero new image needed!):
# docker run ... postgres:16-alpine \
#   -c shared_preload_libraries=pg_stat_statements,auto_explain \
#   -c track_io_timing=on -c auto_explain.log_min_duration=0 -c auto_explain.log_format=json

# 3. Custom hostile-env / syscall-oracle / MSan image (unlocks S12-05, S17-09, S19-10, S16-02 Lane D):
# Build from debian:bookworm-slim with bun + clang + strace + git + postgresql-client + libfaketime.
# CRITICAL: Container strace (S12-05, S17-09) MUST run with `--cap-add=SYS_PTRACE` (and `--network none`)!
```

- **Unlocks via `docker-ephemeral`:** `S02-10`, `S03-12`, `S04-14`, `S08-08`, `S09-02`, `S09-11`, `S10-02`, `S10-12`, `S12-05`, `S12-15`, `S17-09`, `S18-08`, `S18-09`, `S19-10`, `S21-14`, plus glibc collation parity for `S04-09`/`S18-12` and `S12-12` preload activation.

### 3E. New Hosts Required (`NEEDS_NEW_HOST` — 7 Items)

| Target Host | Spec / Provisioning Needed | Unlocks Exact Items |
| --- | --- | --- |
| **1. Bare-Metal x86_64 Linux CI Runner** (dedicated, non-shared, Ubuntu 24.04 x86_64, KVM enabled, `perf_event_paranoid=1`, fixed CPU frequency/no turbo) | Install `clang`/`llvm`, build `GenMC` (`MPI-SWS/genmc`), install `klee` / `angr`, `valgrind` + `dudect`/`ctgrind`, and x86_64 `scip-clang` release binary. Also provides true `TARGET_VM_ISOLATED` / `MICROVM_ISOLATED` Tier-2 hardware budget gating (`physics-runner.ts:179`). | `S14-12`, `S14-16`, `S17-15`, `S25-09` (plus clean x86_64 host for `S11-11`/`S11-12`/`S17-16`/`S19-16` without loosening `spark`'s kernel security!). |
| **2. Restore `nova-win` (Windows x86_64 + RTX 5080 + UE 5.8.3 + MSVC + CUDA)** | Restore SSH/Tailscale reachability (W1-B failed handshake/unreachable); verify MSVC `cl.exe`, UBT `-mode=GenerateClangDatabase`, `nvcc`, `nvidia-smi`. | `S03-15`, `S04-16` |
| **3. Dedicated Secondary DR Host** (always-on Linux/PG16 box separate from `spark` and dev laptop) | Install Postgres 16 + `age` + off-host encrypted backup target; run quarterly empty-cluster RTO drill (`S23-05`). | `S23-05` |

---

## 4. Wave 5 `RUNS_TODAY` Fast-Path Recommendations

With **zero external installs**, Wave 5 can immediately ship and live-verify a massive high-leverage tier on `macbook-pro` + `bp-forge-pg-test` + `spark` using pure Bun 1.5.0, `Bun.SQL`, PG16, Apple Clang 21, Python 3 stdlib, and the already-installed local tools (`ast-grep 0.51.3`, `gitleaks 8.30.1`, `age`, `scipy 1.16.3`, `pgbench`).

### Tier A — Immediate Bug Fixes & Zero-Install Foundations (Highest ROI, `<1 day`)
1. **Fix live `db-intake.ts` & `db-per-tenant.ts` defects (`S01-04`, `S01-05`, `S01-06`, `S01-07`, `S01-09`, `S23-02`, `S17-10`):**
   - Replace `information_schema.columns` at `packages/ingest/src/db-intake.ts:24` with `pg_catalog.pg_attribute` + `pg_attrdef` inside `REPEATABLE READ READ ONLY` + `SET LOCAL search_path = ''` + `lock_timeout`.
   - Update `S01-09` (`db-intake.ts:103`) to warn-only on read-only SQLite targets (keep hard block on writer stores) so `macbook-pro` (`bun:sqlite 3.51.0`) stops requiring mocked versions in `tests/ingest.test.ts:90`.
   - Extend `packages/tenancy/src/db-per-tenant.ts:107` to revoke `PUBLIC CONNECT` on `template1` too, and add the `S09-04`/`S23-02` `pg_database`+`aclexplode` catalog leak matrix and `S09-06`/`S23-03` post-restore `overlay_epoch_uuid` rotation test (using `docker exec bp-forge-pg-test pg_dump/pg_restore`).
2. **Governance & Anti-Cheat Ratchet Without `tsc --noEmit` Blocker (`S20-02`, `S20-03`, `S20-04`, `S20-06`, `S20-08`, `S20-11`, `S15-07`, `S15-08`):**
   - Ship `governance/ratchet.json` + `bun test --randomize --seed --rerun-each=3 --reporter=junit --reporter-outfile=...` (`S15-07`/`08`, `S20-02` — remove `"perf"` from `spark` tool check; use `S04-13` capability preflight instead!).
   - Wire `ast-grep 0.51.3` (ALREADY at `~/.local/bin/ast-grep`!) for `S20-03` (`.skip/.only/as any/@ts-ignore`) and `S20-06` (`no-exec-in-fetcher`, `no-egress-in-domain`, SQL constructor confinement).
   - Ship `migrations/RELEASED` (`S20-04`), sentinel mutant patches (`S20-08`), and `gitleaks 8.30.1` pre-hash secret gate (`S25-13`).
3. **PG16 Overlay Epistemic Core (`S01-01`, `S04-01`, `S04-02`, `S04-03`, `S04-13`, `S06-02`, `S06-03`, `S06-04`, `S22-01`..`04`, `S22-10`..`13`):**
   - Single cohesive `0003` overlay migration(s) adding: completeness ledger (`S01-01`), assumption registry + ADG + host-fingerprint preflight (`S04-01..03`, `S04-13`), bidirectional Goal→Receipt traceability + outcome-negation worktree gate (`S06-02..04`), and prediction→outcome calibration ledger + FCR/Brier/abstention-twin ratchet (`S22-01..04`, `S22-10..13` — entire `S22` domain is 15/15 `RUNS_TODAY`!).

### Tier B — Hardening & Chaos Suites Using Existing Binaries (`1–2 days`)
4. **Retrieval Purity, Snapshot Linearizability & Rebuild Equivalence (`S02-01`, `S02-03`..`06`, `S02-08`, `S02-09`, `S02-12`, `S02-13`, `S24-01`):**
   - Independent SQL purity oracle (`S02-03`), `REPEATABLE READ` cross-leg epoch-skew checker (`S02-08`), injected-clock lease-expiry boundary (`S02-09`, `S14-06`), fusion ablation over real `retriever.ts` (`S02-05`), and full-rebuild diff (`S02-12`, `S24-01`).
5. **PG16 Chaos, Concurrency, Plans & Native Compiler Gates (`S09-03`, `S11-01`, `S11-05`, `S11-06`, `S12-01`..`03`, `S12-10`, `S12-12`, `S14-05`, `S14-07`, `S14-14`, `S15-03`..`05`, `S16-01`..`04`, `S16-06`, `S16-07`, `S16-13`, `S19-01`..`04`, `S19-11`, `S24-11`):**
   - PG16 deterministic `kill -9` advisory-lock barrier (`S09-03`), `isolationtester`-style 2-session interleaving enumerator (`S14-05`), `pgbench` CAS storm inside `bp-forge-pg-test` (`S24-11`), lost-COMMIT-ack 25-line TCP proxy (`S19-03`), ICU `tr-TR-x-icu` collation determinism (`S19-11`), SQL/DDL mutator (`S15-05`), and EXPLAIN work-budget + complexity fit (`S11-01`/`05`/`06`).
   - Zero-dep OTLP/JSONL span contract + SIGKILL write-ahead spans + PG16 `pg_stat_io`/`auto_explain` (`S12-01`/`02`/`03`/`10`/`12` — just pass `-c shared_preload_libraries=pg_stat_statements,auto_explain -c track_io_timing=on` on ephemeral PG boot!).
   - Native C++ matrix (`S03-01`/`02`, `S15-03`/`04` `clang++ -emit-llvm` & `-dump-raw-tokens`, `S16-01`..`04`/`06`/`07`/`13` with ASan+UBSan+TSan+`-Wl,-no_uuid`+`-ffp-contract=off`+toolchain lock) running today on Apple Clang 21 + `spark` GCC 13.3.
6. **Security, Decision Cards & Local Cognitive Evals (`S17-01`..`08`, `S17-11`..`14`, `S18-13`, `S21-01`..`09`, `S21-12`, `S10-03`..`05`, `S10-07`, `S10-08`, `S10-15`, `S24-06`..`09`, `S25-01`..`06`):**
   - Ingress×egress canary sweep (`S17-01`/`S12-08`), loopback `Host`/`Origin`/`Content-Type` allowlist (`S17-03`), `git()` zero-exec wrapper (`S17-07`/`S01-02`), `ssh-keygen -Y sign` DSSE receipts (`S17-12`), `Bun.serve` S1/S2 fault server (`S18-13`), MCP `tools/list` pinning (`S24-08`), Decision-Card Layer-1/bidi/render-SHA/teach-back/fatigue tests (`S21-01`..`09`), and zero-cost `spark :11439` cognitive evals (`S10-03`..`08`/`15`).

### High-Value Zero-Dep Conversions (Pulling `NEEDS_INSTALL` Items Into Wave 5 `RUNS_TODAY`)
| Wave 2 Item | Blocked Tool (`NEEDS_INSTALL`) | Zero-Install Wave 5 Adaptation (`RUNS_TODAY`) |
| --- | --- | --- |
| `S04-12`, `S06-11` | Classic `typescript` JS API (absent in `tsc 7.0.2`) | Run **`ast-grep 0.51.3`** (`~/.local/bin/ast-grep`) YAML rules + `git diff --numstat`. |
| `S05-01`, `S06-01` | `ajv` (`bun add`) | Use existing `python3` **`jsonschema`** (miniconda3) or a 60-LOC pure-TS schema validator for the closed manifest schemas. |
| `S13-02`, `S13-03`, `S13-07` | `duckdb` | Load NDJSON into ephemeral PG16 (`\copy` / `Bun.SQL`) and rewrite `QUALIFY` as standard PG16 `ROW_NUMBER()` CTEs; pair with already-installed `scipy 1.16.3` (`S13-05`/`06`). |
| `S02-07`, `S15-01`, `S15-10`..`13`, `S15-16`, `S24-04`, `S24-05` | `fast-check` | Reuse existing seeded PRNG `makeDeterministicEnv()` (`forge/truth3-formal/verification-harness.ts`, already proven in `tests/gauntlet/property-and-self-mutation.test.ts`) for Wave 5; add `fast-check` later only when automated shrinking is needed. |
| `S04-07`, `S19-09` | `libfaketime` | Ship injected `Clock` interface (`FakeClock`) + PG long-transaction `now()` vs `clock_timestamp()` check today. |
| `S18-03` | `canonicalize` (`npm`) | Upgrade existing `canonicalJson()` in `forge/truth1-static/closure-hash.ts` to strict RFC 8785 UTF-16 code-unit sort + IEEE-754 number formatting (~35 LOC pure TS) tested against pinned cyberphone vectors. |
