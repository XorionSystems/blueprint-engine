# S24 — Wildcard / Blind-Spot Hunter (Open-Ended Frontier Discovery)

**Thesis.** The repo's 180 tests mostly check one input at a time. The biggest quality gain left is a few relations that must hold across many inputs: metamorphic, differential and rebuild-equivalence checks, plus replays of public post-mortems.
These need almost no new code: `fast-check`, `pg_dump`, `git bisect run`, `ssh-keygen -Y`, and gcc against clang.
Every claim here about repo internals is `unverified`, because `~/dev/blueprint-forge` does not exist on this host (spark-a81e). I worked from the W1-A file map, not the source.

## 2. Master Proposal Table

| ID | Proposed Addition / Mechanism | Concrete Failure Class Caught | Upstream Tool / Repo / Standard | Exact Command / Harness / Workflow Design | Measurable Target Metric | Counter-Metric (Noise/FP/Gaming/Maint) | Cost/Host Prereq | Replaces Weak/Prose Check? | Estimated Custom LOC & New Moving Parts | What Gets Deleted / Replaced | Tier |
|---|---|---|---|---|---|---|---|---|---|---|---|
| S24-01 | **Rebuild-equivalence of `bp_fact_index`.** Drop the index, rebuild it from overlay and source, then diff against the incrementally maintained copy. | **(Rare)** The "rebuildable" claim is false. The index quietly depends on sequence values, random UUIDs, insertion order or wall-clock defaults. | `pg_dump` and `psql` 16 (spark 16.14, machub 16.16); `ORDER BY` on natural keys | `pg_dump -a --inserts -t 'bp_fact_index.*' A > a.sql`. Rebuild into DB B, run the same dump, and `diff <(sort a.sql) <(sort b.sql)`. The comparison skips surrogate IDs and compares content columns only. | Diff = 0 rows across 3 fixture repos plus the self-dogfood `bp-ingest` run. | A column excluded from the diff to make it pass is gaming. Require an explicit allowlist in the test file. | Spark or machub with PG16 (already available) | Replaces the prose claim "rebuildable" in the ROADMAP/README | ~35 LOC bun test; no new service | If the diff passes, delete any "verify index" prose. | **NOW** |
| S24-02 | **Platform-scoped facts.** A fact must record the target triple, data model, page size and cache-line size it was derived under. `NOT NULL` + `CHECK` on fact rows. | **(Rare)** Facts derived on Darwin arm64 (16 KiB pages, 128 B lines per W1-B) are served as universal truth for a Linux aarch64 target (4 KiB or 64 KiB pages). `sizeof`, `alignof` and false-sharing facts silently differ. | Clang `-dumpmachine`, `-print-target-triple`; C++ `std::hardware_destructive_interference_size`. Whether closure-hash already includes the triple is `unverified`. | A migration adds `target_triple text NOT NULL, page_size int NOT NULL, cacheline int NOT NULL`. The retriever returns `PLATFORM_MISMATCH` instead of the fact when the query context differs. Test: ingest the same header on macbook and spark and assert the facts are distinct rows. | 0 facts served without a matching or explicit `any` platform tag; 100% of seam facts carry a triple. | Over-tagging splits facts that are genuinely platform-independent. Mitigate with a `portable=true` flag set only by the dynamic oracle on 2 hosts. | macbook (Apple clang 21) and spark (g++ 13.3). **NEEDS_INSTALL** `clang++` on spark if triples must be compared with clang. | Replaces implicit "facts are universal" | ~20 SQL + ~30 TS | Nothing deleted. The column cost is justified by blocking wrong-platform ABI answers. | **NOW** |
| S24-03 | **Cross-compiler differential oracle.** Run the same seam probe (`sizeof`/`alignof`/`offsetof`/macros) through gcc on spark and Apple clang on macbook/machub. A mismatch is a finding, not an error. | Compiler-specific extension or ABI divergence that a single-compiler oracle bakes in as truth, such as bitfield layout or `[[no_unique_address]]`. | gcc 13.3 and Apple clang 16/21 (W1-B). Method: Csmith/YARPGen-style differential testing, which does not need the tools themselves. | The probe emits canonical JSON from `-x c++ -std=c++20`. The harness runs it over `ssh spark` and locally, then `jq -S` diffs. | 0 unexplained diffs on the 10 seams. Every diff is classified `IMPL_DEFINED`, `PLATFORM`, or `BUG`. | Platform differences are expected (see S24-02), so the diff must be keyed by triple. Otherwise it is all noise. | Two hosts (both available); no installs | Replaces the single-compiler "dynamic oracle" trust | ~60 LOC script | None. Pays for itself because it adds an independent second oracle. | **NEXT** |
| S24-04 | **Canonicalization-ambiguity property tests for closure-hash.** Distinct inputs must never hash alike through concatenation, ordering, newline or encoding tricks. | **(Rare)** `hash("ab"‖"c") == hash("a"‖"bc")`, path-vs-content swaps, CRLF/LF, NFC/NFD Unicode paths, and unsorted-set ordering. Any of these gives silent cache hits for different closures. | `fast-check` (dev-only); RFC 8785 JCS if JSON is hashed; length-prefix / domain separation | Property: for random `{path,content}[]`, `H(x)==H(y)` iff `canon(x)==canon(y)`. Add targeted generators for adjacent-field boundary shifts. | 0 collisions across 10⁵ runs per CI; all known shift attacks are covered. | Test a hash only through its public API. A test that mirrors the implementation proves nothing. | `bun add -d fast-check` is **NEEDS_INSTALL**, with bun 1.5 compatibility `unverified` | Replaces fixture-only hash tests | ~70 LOC; 1 devDependency | Remove any ad-hoc collision fixtures the property test subsumes. | **NOW** |
| S24-05 | **Metamorphic relations for the retriever and Query Plane.** Relations: shuffling ingest order, adding an unrelated file, or alpha-renaming a symbol must not change the result for an unrelated query. | Order-dependent RRF ties, a blast radius that grows when unrelated files are added, and nondeterministic top-k. | Metamorphic testing (Chen, Cheung & Yiu, 1998); `fast-check` | Build N random mini-repos, ingest in 2 shuffled orders, and compare `set(topk)` and blast radius. A second relation adds an unrelated file `F` and asserts the result is unchanged. | 0 violations over 500 seeds; tie-break determinism is 100%. | Legitimately tie-sensitive results need an explicit stable tiebreak. Do not weaken relations to pass. | Ephemeral PG16 (already used in tests) | Replaces example-based retriever tests | ~120 LOC | Delete duplicated example tests the relation covers. | **NOW** |
| S24-06 | **Tenant canary-leak sweep.** Plant a unique canary string per tenant, then fuzz mixed-tenant requests over pooled connections and grep every output channel. | **(Rare)** Leaks through channels other than the response body: error messages, audit sink, logs, MCP output, and pool connections that keep `SET search_path` or `SET ROLE` state. | Canary tokens; Postgres `DISCARD ALL` / `RESET ROLE`; AgentDojo is cited only for the testing style (`unverified`) | Seed tenants A and B with `CANARY_A_<uuid>` and `CANARY_B_<uuid>`. Interleave 2k random requests with forced errors. Capture stdout, stderr, the audit sink and the HTTP body, then `grep -c CANARY_B` over everything attributed to A. | 0 foreign canaries in any channel; pooled connections verified reset. | A pool of size 1 can hide the bug, so run with pool ≥ 4 and with reuse forced. | Existing PG fixtures | Replaces a "tenant isolation" prose claim with a measured sweep | ~90 LOC | None. Complements the existing isolation test. | **NOW** |
| S24-07 | **Post-mortem replay tests** for Cloudflare 2025-11-18 and CrowdStrike 2024-07-19. | A generated artifact that doubles after a catalog or permission change (duplicate rows when the same table name exists in 2 schemas) and then exceeds a hard limit. A producer with N fields feeding a consumer that expects N+1. | Cloudflare and CrowdStrike public post-mortems. I am confident of their gist but cite no figures from memory. | `db-intake` test: the same table name in schemas `a` and `b`. Assert facts are keyed by schema with no duplicates, and fact count is ≤ a declared budget. Over budget means fail closed and keep the last good index. Also assert every producer's output validates against `envelope.schema.json` and every schema field is consumed. | 0 duplicate fact keys; over-budget input fails closed in 100% of cases. | Budgets that are too tight cause false rejects, so derive them from the fixture × 4. | Existing PG fixtures | Replaces nothing explicitly | ~50 LOC | None. Cheap insurance against a documented outage class. | **NOW** |
| S24-08 | **MCP `tools/list` pinning and injection-fixture test.** Hash the tool names, descriptions and schemas and snapshot them. Add 10 injection strings as grounding content. | Tool-description rug-pulls (a later edit smuggles instructions) and indirect prompt injection from S2 web content into cards or overrides. | MCP spec; Invariant Labs "tool poisoning" write-up (2025, specifics `unverified`); AgentDojo (ETH SPY Lab) | `sha256(canonical(tools/list))` is committed as a golden. A diff requires an explicit golden update. Feed injection fixtures through `s2-exa-broker` and assert they are tagged `untrusted`, escaped in the card, and cannot trigger an override or approval. | 0 side effects from fixtures; golden hash stable. | Goldens get rubber-stamped, so require the commit message to cite the intended description change. | None | Replaces the "grounding is trusted" assumption | ~40 LOC | None. | **NOW** |
| S24-09 | **Time-class matrix.** Run the suite under hostile `TZ` and random order, and assert via SQL that no `timestamp without time zone` exists in the migrations. | Passes only in UTC or in one order. The inline UTC lease expiry is a candidate failure point. | `TZ=` env; PG `information_schema.columns`; `bun test --randomize` (flag name `unverified`) | `for tz in UTC Pacific/Kiritimati America/St_Johns; do TZ=$tz PGTZ=$tz bun test; done`. SQL: `SELECT table_name,column_name FROM information_schema.columns WHERE data_type='timestamp without time zone' AND table_schema LIKE 'bp_%'`. | 0 failing combos; 0 naive-timestamp columns. | Duplicate CI minutes. Run nightly, not per commit. | Existing hosts | Replaces ad-hoc "UTC" comments | ~15 LOC shell + 1 test | None. | **NOW** |
| S24-10 | **Automated culprit localisation.** Wire the drift detector into `git bisect run`. | A `CONTRACT_DRIFT` report with no commit pointer. Humans bisect by hand. | `git bisect run` (git 2.43); `git worktree` | `git bisect start HEAD <known-good>; git bisect run bun run drift-check --fixture X`. The script exits 125 for "cannot test" and 1 for drift. | Culprit found in ≤ ⌈log₂(commits)⌉+1 steps. | A flaky oracle sends bisect to the wrong commit, so require 2 confirming runs per step. | Git only | Replaces manual triage | ~20 LOC | None. | **NEXT** |
| S24-11 | **Concurrency harness for the cross-plane CAS.** Run N parallel ingest, approve and expire workers, then assert end-state invariants in SQL. | Lost updates and write skew in `overlay_epoch_uuid` / `logical_seq` under READ COMMITTED, where the CAS read and write are separate statements. | `pgbench` custom scripts (needs `postgresql-contrib`, `unverified`); Jepsen/Elle is the heavyweight alternative | `pgbench -n -c 16 -T 30 -f cas.sql`. Afterwards run the invariant query: `logical_seq` is gap-free and unique per epoch, and no approved row has stale `expected_dep_shas`. | 0 invariant violations over 10 runs × 30 s. | Passing proves absence only for the interleavings sampled. Vary seeds and client counts. | PG16 on spark; **NEEDS_INSTALL** pgbench if missing | Replaces the single-thread CAS unit tests | ~60 LOC SQL | None. | **NEXT** |
| S24-12 | **Query-count and plan-shape budgets.** Gate on statements per request and on EXPLAIN node types, not wall-clock. | N+1 query regressions, a seq scan after an index is dropped, and a recursive CTE blow-up on reverse-transitive `RETRACTS_ERROR`. | `EXPLAIN (FORMAT JSON, BUFFERS)`; a counting wrapper on the pg client | Each endpoint test asserts `stmtCount <= budget` and walks the plan JSON for `"Node Type":"Seq Scan"` on tables above 10k rows. | 0 budget violations; budgets live in a `budgets.json`. | Plans legitimately vary with table size and stats, so test on a fixed fixture with `ANALYZE` run first. | Existing PG | Replaces untested "fast enough" claims | ~50 LOC | None. | **NEXT** |
| S24-13 | **ReDoS and adversarial-size guard for hand-written parsers** (`s1-parsers.ts`, the closure-hash lexer, seam extractor). | Catastrophic backtracking or quadratic time on a hostile 1 MB input, which stalls the Query Plane event loop. | `recheck` (makenowjust-labs) or `safe-regex2`; `fast-check` | Static: scan regex literals with `recheck`. Dynamic: each parser must handle 1 MB pathological input within a time budget via `AbortSignal.timeout`. | 0 polynomial or exponential regexes; every parser meets the budget. | Timing assertions are flaky under load. Use a generous 5× margin and count steps where possible. | `recheck` is **NEEDS_INSTALL** | Replaces the unaudited regex assumption | ~40 LOC | None. | **NEXT** |
| S24-14 | **Hash-chained mutation log with signed checkpoints.** Make the overlay audit and approval tables append-only, with each row carrying the hash of the previous row. Sign a daily checkpoint. | Silent retroactive edits to approvals or audit rows by a buggy re-ingest or an admin. | RFC 9162 and C2SP tlog-checkpoint (concepts only); `ssh-keygen -Y sign` / `-Y verify` | `BEFORE UPDATE OR DELETE` trigger raises. `row_hash = sha256(prev_hash ‖ canon(row))`. A cron job runs `ssh-keygen -Y sign -n bp-checkpoint` over the head hash and commits it to git. | A tamper test detects 100% of edited rows. | A key held in the same trust domain as the DB adds no independence. Keep the checkpoint in git, outside the DB. | `ssh-keygen` (present on all hosts) | Replaces the plain audit sink | ~45 LOC SQL | The plain audit table is subsumed. | **NEXT** |
| S24-15 | **Metamorphic tests for the tri-agent formalizer.** Paraphrasing a spec, reordering its clauses or swapping agent order must not change the `SPEC_DERIVED` verdict. Negating a clause must flip it. | The formalizer anchors on wording, so a verdict depends on phrasing. | Metamorphic testing; local inference on spark `:11439` (sparky skill) | 20 paraphrases per spec plus a negation per clause. Run on local llama-server, not a paid API. | Verdict stability ≥ 95% across paraphrases; flip rate on negation ≥ 95%. | LLM sampling noise. Fix the seed and temperature, and report a confidence interval. | Spark inference; any paid API needs Carter's yes (Hard Stop) | Replaces the single-phrasing tests | ~100 LOC | None. | **DEFER_WITH_REASON** (needs a stable local model baseline first) |
| S24-16 | **Differential privacy on cross-tenant telemetry** (OpenDP). | Inference of one tenant's data from aggregate metrics. | OpenDP; Google differential-privacy library | None until cross-tenant aggregation exists. | n/a | n/a | n/a | n/a | 0 | Nothing. Do not build. | **DEFER_WITH_REASON** (DB-per-tenant means no cross-tenant aggregate exists today; confirm) |

## 3. Top 3 Concrete Designs

### 3a. S24-01 — Rebuild-equivalence

```bash
# on spark or machub (PG16 present)
createdb bp_a && createdb bp_b
bp-ingest --db bp_a --repo fixtures/mini     # incremental history: ingest, edit, re-ingest
bp-ingest --db bp_b --repo fixtures/mini --rebuild-index   # flag name unverified
for d in a b; do
  pg_dump -a --inserts --column-inserts -n bp_fact_index bp_$d \
   | grep -v -E '^(SET|SELECT pg_catalog)' | sort > /tmp/$d.sql
done
diff /tmp/a.sql /tmp/b.sql && echo PASS
```

If surrogate IDs appear in the diff, normalise them in the test and list the normalised columns in an allowlist.

### 3b. S24-02 — Platform scoping

```sql
ALTER TABLE bp_fact_index.facts
  ADD COLUMN target_triple text NOT NULL DEFAULT 'UNKNOWN',
  ADD COLUMN page_size     int  NOT NULL DEFAULT 0,
  ADD COLUMN cacheline     int  NOT NULL DEFAULT 0,
  ADD COLUMN portable      bool NOT NULL DEFAULT false,
  ADD CONSTRAINT facts_platform_known
    CHECK (portable OR (target_triple <> 'UNKNOWN' AND page_size > 0));
-- Retriever: WHERE portable OR target_triple = $ctx_triple, else return PLATFORM_MISMATCH.
```

Seed values from W1-B: macbook and machub are Darwin arm64 with page size 16384 and cacheline 128. Spark is Linux aarch64; its page size and cacheline were not probed (`unverified`).

### 3c. S24-04 — Closure-hash property test

```ts
import fc from "fast-check";
import { closureHash } from "../forge/truth1-static/closure-hash"; // export name unverified
const file = fc.record({ path: fc.string(), content: fc.string() });
test("injective on canonical form", () =>
  fc.assert(fc.property(fc.array(file), fc.array(file), (x, y) => {
    const same = JSON.stringify(canon(x)) === JSON.stringify(canon(y));
    return (closureHash(x) === closureHash(y)) === same;
  }), { numRuns: 100_000 }));
// plus a targeted shift generator: ["ab","c"] vs ["a","bc"], CRLF/LF, NFC/NFD paths
```

## 4. Honest Caveats & Citations

- **Repo not inspected.** `~/dev/blueprint-forge` is absent on this host, so every statement about closure-hash inputs, `db-intake` queries, migrations or timestamp column types is `unverified`. Each item should begin with a grep to confirm the gap is real.
- **Fleet limits (W1-B).**
  - spark has `perf_event_paranoid=4` and `unprivileged_bpf_disabled=2`, and `/dev/kvm` is not openable, so none of the proposals here rely on perf, bpf or kvm.
  - macOS SIP is enabled.
  - `clang++` is missing on spark, and `clang-tidy`, `scip-clang`, `z3`, `hyperfine` and `valgrind` are missing everywhere.
  - nova-win was unreachable, so nothing here depends on it.
- **NEEDS_INSTALL:** `fast-check`, `recheck`, and `pgbench` (if not shipped with spark's PG16 packages). bun 1.5 compatibility for `fast-check` is `unverified`.
- **Citations.** These are real, but I did not re-fetch them this session. Treat details as `unverified`.
  - Chen, Cheung & Yiu 1998 (metamorphic testing).
  - RFC 9162 and C2SP tlog-checkpoint.
  - Cloudflare's and CrowdStrike's published post-mortems.
  - Invariant Labs' MCP tool-poisoning disclosure.
  - AgentDojo (ETH SPY Lab), `makenowjust-labs/recheck`, and Csmith/YARPGen for the differential-testing method.
  - OpenDP.
- **Spend.** S24-15 must use local inference. Any paid model call is a Hard Stop needing Carter's yes.

## 5. Adversarial Self-Check

**How each check could be gamed, cause fatigue or give false confidence**

- **S24-01:** Quietly widening the diff allowlist hides real nondeterminism. Fix: review the allowlist like code.
- **S24-02:** Marking everything `portable=true` defeats it. Only the dynamic oracle on 2 hosts may set it.
- **S24-03:** Platform diffs are expected, so an unkeyed diff is pure noise. The `IMPL_DEFINED`/`PLATFORM`/`BUG` classification must be mandatory.
- **S24-04 and S24-05:** The tests can mirror the implementation and prove nothing. They must go through the public API.
- **S24-06:** A pool of size 1 hides pooled-state leaks.
- **S24-07 and S24-12:** Budgets that are too tight cause false rejects. Derive them from fixtures and keep them in one file.
- **S24-08:** Golden hashes get rubber-stamped on update. The commit message must cite the intended change.
- **S24-09:** This one is nightly only, to avoid CI cost and alert fatigue.
- **S24-10:** A flaky oracle makes bisect confidently wrong, so require 2 confirming runs.
- **S24-11:** A pass proves only that the sampled interleavings were safe.
- **S24-13:** Timing assertions are flaky under load. Use a wide margin.
- **S24-14:** A signing key in the same trust domain as the database adds no independence.
- **S24-15:** LLM sampling noise can mimic instability. Report a confidence interval.

**Already covered or not worth building**

- **Possibly already covered** (from the W1-A summary, not the source): allowlist trace sanitizer, sealed holdouts, mutant zoo, 3× clean-clone receipt, DB-per-tenant isolation test, and inline UTC lease expiry. S24-06 and S24-09 only extend these.
- **Not built (cost exceeds benefit):**
  - e-graph equivalence checking (`egg`) for RRF or SQL: no second implementation exists to compare.
  - Full Jepsen/Elle: JVM weight, and `pgbench` plus an invariant query catches the same class here.
  - A full Trillian/Rekor transparency log: a hash-chain trigger plus an SSH-signed git checkpoint gives most of the value with no new service.
  - Dynamic program slicing and C-Vise reduction: needs a C++ toolchain on spark, which is missing. Revisit after `clang++` is installed.
  - Mutation testing of the TypeScript code with Stryker: the 2004 expectations already include a C++ mutant zoo, and Bun/Stryker compatibility is `unverified`.
  - Differential privacy (S24-16): no aggregation to protect.
- **Net complexity.** Only S24-02 and S24-14 change production schema. The rest are tests or scripts that can be deleted without affecting runtime. Two devDependencies (`fast-check`, `recheck`) are the entire new footprint.
