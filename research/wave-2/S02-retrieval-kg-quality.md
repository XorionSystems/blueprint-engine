# S02 — Retrieval, Search & Knowledge-Graph Quality Engineer

**Thesis:**
1. The biggest quality leap is an oracle-independent evaluation of retrieval *purity*. An SQL oracle on the overlay computes the truth (stale, retracted, tainted, lease-expired) as of a pinned `(epoch, logical_seq)`. Retrieval is then scored against that oracle, never against the retriever's own flags.
2. Pair this with a stratified golden suite whose sealed split is rotated, so recall and abstention numbers can't be tuned into the corpus.
3. The same harness runs under a churn driver (ingest, retract, lease expiry, epoch rotation) and under a full-rebuild diff. That turns "hybrid RRF works" into a measurable, regression-gated invariant.

**Scope note:** `~/dev/blueprint-forge` is not on this host (spark-a81e), so I could not open `retriever.ts` or `0001_init.sql`. Everything below rests on W1-A. Column names, envelope field names and pgvector or tsvector usage are marked `unverified`. The `retriever.ts` internals (BM25 source, vector leg, boost) are also unverified. Run the first harness task on the host that holds the repo.

## Master Proposal Table

| ID | Proposed Addition / Mechanism | Concrete Failure Class Caught | Upstream Tool / Repo / Standard | Exact Command / Harness / Workflow Design | Measurable Target Metric | Counter-Metric (Noise/FP/Gaming/Maint) | Cost/Host Prereq | Replaces Weak/Prose Check? | Tier |
|---|---|---|---|---|---|---|---|---|---|
| S02-01 | **Stratified golden suite with graded qrels, pinned to a snapshot.** 7 strata: exact symbol, NL concept, error message, arch invariant, cross-repo seam, historical/superseded (`as_of` seq), unanswerable. Each query has graded qrels (0–3), a `must_not` decoy list and a `dev`/`sealed` split. Target ≥40 queries per stratum, ≥25 for unanswerable. | Retrieval regressions invisible to the existing 180 tests, which assert envelope shape and ordering rather than relevance. | BEIR (Thakur et al. 2021) stratified-eval design; TREC qrels format | `bun run bench/retrieval.ts --suite golden/v1 --split dev --snapshot $(cat golden/v1/SNAPSHOT)` | Suite coverage: ≥7 strata, ≥40 queries each, inter-labeler κ ≥ 0.7 on a 20% double-labeled sample | Label rot as the corpus moves → `snapshot` pin plus a `qrels_stale` linter that fails when a qrel fact is retracted or superseded without a re-label | bun only, any host | Yes: replaces `benchmarks/run_quality_benchmark.ts` ad-hoc cases (contents unverified) | NOW |
| S02-02 | **Metric engine with CIs, cross-validated against `trec_eval`.** TS implementation of Recall@K, MRR, NDCG@10 and Abstention F1, with paired bootstrap CIs (10k resamples). A one-time cross-check against `pytrec_eval` or `ir_measures` on a fixture run. | Hand-rolled metric bugs (NDCG gain or log base, MRR on empty qrels) and "improvements" inside noise | `trec_eval`, `pytrec_eval`, `ir_measures`; Järvelin & Kekäläinen 2002 (NDCG); Smucker et al. 2007 (significance tests) | `uv run --with ir_measures python tools/xcheck_metrics.py run.trec qrels.trec` must match the TS output to 1e-9 | NDCG@10, MRR and Recall@K match `trec_eval` to 1e-9 on the fixture. Regression gate: a drop counts only if the paired 95% CI excludes 0 | Gate flakiness: set the minimum detectable effect from the bootstrap and require ≥25 queries per affected stratum | `uv` is available on all 3 hosts. `pytrec_eval` needs a C build (`NEEDS_INSTALL`, `unverified` on arm64). `ir_measures` is pure Python | Yes: replaces eyeballed score tables | NOW |
| S02-03 | **Hard-zero purity oracle:** Stale-Hit@K, Retracted-Hit@K and Tainted-Leak@K. Truth is computed by an independent SQL query on `bp_overlay` as of the query's `(epoch, logical_seq)`: retracted set via a recursive CTE on `RETRACTS_ERROR`, tainted set via taint inheritance, stale via supersession. Every returned fact id is checked against it. | A fact the retriever believes is live but the overlay says is retracted, tainted or superseded. This includes transitive retractions missed by one fusion leg. | Postgres 16 `WITH RECURSIVE ... CYCLE` | See Schema A2. Run it over every query in the suite and every churn step. | Stale-Hit@K = Retracted-Hit@K = Tainted-Leak@K = **0 events**, any K ≤ 50, across 100% of queries (not an average) | Oracle drifts from the retriever's own logic if copied → a different author, a separate SQL file, and a mutation test that injects a leak and proves the oracle catches it | psql 16.14 on spark, 16.16 on machub; DB created via the existing ephemeral-PG harness | Partly: invariants.test.ts covers per-fact flags, and this adds an end-to-end result-set check | NOW |
| S02-04 | **Lexical-Pollution canary corpus.** Plant decoy files carrying the exact query tokens in contexts that must not rank: a vendored copy, generated code, a test fixture, a README quoting the symbol, a comment-only mention, a minified bundle. | BM25 and keyword legs ranking mentions above definitions. A wrong-context hit that is also "confirmed" is the worst case. | Sourcegraph-style symbol-vs-text ranking practice (`unverified` as a citation); canary-token technique | A `golden/decoys/` repo fixture ingested via `bp-ingest`. `must_not.lexical_decoys` lists their fact ids. The metric is the count of decoys in the top-K. | Lexical-Pollution@K = 0 for symbol and error strata. NDCG@10 for the same queries not lower than the pre-decoy baseline (CI-gated) | Overfit to decoy categories → rotate the decoy styles each release with a sealed set. Decoys must be realistic, not obviously fake | bun, repo-local | Yes: replaces the prose claim "definitions outrank mentions" | NOW |
| S02-05 | **Fusion ablation matrix.** BM25 alone, vector alone, graph alone, RRF at k ∈ {10, 30, 60, 100}, weighted RRF, and leg-dropout (each leg removed). Per-stratum results with paired significance. | A leg that adds latency but no recall (a dead leg). A k=60 default never validated on this corpus's very short code-symbol "documents". | Cormack, Clarke & Büttcher, SIGIR 2009 (RRF, k=60 origin); BEIR | `bun run bench/ablate.ts --legs bm25,vec,graph --k 10,30,60,100 --suite golden/v1` | Report ΔNDCG@10 with CI per stratum. Keep k=60 unless another k wins ≥0.02 NDCG@10 at p<0.05 in ≥3 strata | Multiple-comparison inflation → Holm correction, and select on `dev`, confirm once on `sealed` | The vector leg needs pgvector or an external ANN. **`unverified` whether it exists** → `NEEDS_INSTALL` (`pgvector/pgvector:pg16` image, docker is available on all hosts). The embedding model is `unverified` | Yes: replaces the unvalidated "hybrid RRF" claim | NOW |
| S02-06 | **Confirmed-over-inferred boost calibration.** Sweep the boost (0 → 3× in RRF score units) and fit reliability curves per provenance tier. Report ECE of the tier prior against actual relevance. Also test pre-fusion versus post-fusion application. | A boost rescuing a wrong confirmed fact over a right inferred one. Boost applied after rank truncation, so it cannot reorder. | Guo et al. 2017 (ECE/calibration); the existing confirmed/inferred tiers from W1-A | `bun run bench/boost_sweep.ts --boost 0:3:0.25 --by tier` | The chosen boost sits within 1 step of the NDCG@10 optimum. Confirmed-precision@5 ≥ inferred-precision@5 + 0.1. ECE ≤ 0.1 | Overfit to the suite → pick on `dev`, report on `sealed`. A boost that hides a bad leg → run S02-05 first | bun only | Yes: replaces a hand-picked constant | NEXT |
| S02-07 | **`<2 KB` compression fidelity, measured in UTF-8 bytes.** Per-query "answer-bearing fact survival" after `_prefix`-first 70% tail truncation. Also fuzz byte boundaries: multibyte identifiers (CJK, emoji, combining marks) must not split a UTF-8 sequence, and truncated JSON must still parse or be explicitly flagged. **RARE** | Truncation counted in JS string length (UTF-16 code units) instead of bytes, producing envelopes >2 KB or invalid UTF-8. Truncation that drops the one fact the answer needs. | RFC 3629 (UTF-8); RFC 8259 (JSON); the existing `envelope.schema.json` | `bun test tests/compress-fidelity.test.ts` with property-based inputs (`fast-check`, `NEEDS_INSTALL`) | Survival of answer-bearing facts ≥ 0.95 at the 70% tail cut. 100% of envelopes ≤ 2048 **bytes** and valid UTF-8 and valid JSON | Optimising survival by stuffing the `_prefix` → separately cap the prefix share (≤ 40%) and score it | bun, `fast-check` (`NEEDS_INSTALL`, pure JS) | Yes: replaces "survives 70% truncation" shape-only tests | NOW |
| S02-08 | **Epoch-skew snapshot linearizability checker.** Concurrent writers (ingest, retract, lease-expire, epoch-rotate) run beside readers. Each response carries `(epoch_uuid, logical_seq)`. A checker recomputes the oracle *at that seq* and requires the result to be explainable by exactly one snapshot. **RARE** | Fusion legs executed in separate transactions, so BM25 is read at seq N and the graph at N+3. The merged result is a state that never existed ("cross-leg epoch skew"). | Jepsen/Elle history checking (Kingsbury & Alvaro, VLDB 2020); PG `REPEATABLE READ`/snapshot export | See Schema A1. Fix target: all legs inside one `BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY`, or a shared `pg_export_snapshot()`. | 0 non-snapshot-explainable responses in ≥10⁵ read operations over ≥5 min with ≥50 writes/s | The checker passes trivially if the writer is too slow → assert minimum write and rotation counts. Report the interleaving coverage achieved | spark, ephemeral PG 16.14 (`bp_overlay` + `bp_fact_index`). Envelope field names `unverified` | Partly: PG tests cover CAS but not read-side skew | NOW |
| S02-09 | **Lease-expiry boundary and cache-staleness test with an injected clock.** The query accepts a `now` parameter (or the test freezes DB time). Probe at expiry −1 ms, 0, +1 ms. Check the query-result cache and the MCP/HTTP parity path. **RARE** | A lease valid at the start of the request and expired by fusion time. A cached result served after expiry. The `RETRACTS_ERROR`/lease interaction at exactly the boundary (`<` vs `<=`). | PG `clock_timestamp()` vs `now()` semantics (`now()` is transaction-start time) | A table-driven test that sets lease `expires_at = T` and queries at `T±1ms`. Assert HTTP and MCP return identical sets (the existing parity invariant, extended). | 0 expired-lease hits at any probe point. Boundary behaviour is documented and identical on HTTP and MCP | Test flakiness from real clocks → inject the clock, never sleep | Local PG | Yes: replaces the untested "inline UTC lease expiry" claim at query time | NOW |
| S02-10 | **Ghost-vector and filtered-ANN starvation test.** Retract X% (0, 10, 30, 60) of facts and measure Recall@K for the vector leg under post-filter versus pre-filter versus iterative scan. **RARE** | The ANN returns top-K retracted/expired vectors that are then filtered out, leaving fewer than K live results (recall collapse). Or a retracted fact's embedding stays in the index and slips through a code path that skips the filter. | pgvector README (HNSW + `WHERE`; `hnsw.iterative_scan` in ≥0.8, `unverified` on exact version); ACORN, Patel et al. 2024 | `bun run bench/ghost.ts --retract-pct 0,10,30,60 --leg vec` | Recall@10 at 60% retracted ≥ 0.9 × Recall@10 at 0%. Ghost-hit rate = 0. Result count ≥ K whenever ≥K live facts exist | Over-fetch (`LIMIT 10*K`) raising latency → report p95 alongside | pgvector, `NEEDS_INSTALL` via docker. If the vector leg is absent, mark `N/A` and **DEFER** | Yes: replaces a shape-only check | NEXT |
| S02-11 | **Embedding/tokenizer/FTS/collation drift sentinel.** A frozen canary corpus (200 texts) with stored vectors, tokenizations, `to_tsvector` outputs and sort orders. It is re-evaluated per host and per model/PG/ICU/glibc version. A parity check runs spark (PG 16.14) against machub (16.16). | Silent embedding-model or tokenizer swaps. An FTS dictionary or stemmer change across PG minors. A collation version change that corrupts or reorders B-tree ordering. | PG docs: `pg_collation_actual_version()` and `ALTER COLLATION ... REFRESH VERSION`; the model card hash | `psql -c "SELECT to_tsvector('english', text) FROM canary ORDER BY id"` hashed per host. `cos(v_stored, v_now) ≥ 0.9999`. Tokenizer hash equality. | Canary cosine ≥ 0.9999. Tokenization hash identical. FTS hash identical across hosts or the diff is explained. 0 unexplained deltas | A hash that is too sensitive on benign upgrades → a whitelist of reviewed deltas with expiry | psql on both hosts, which differ in minor version (`W1-B`). Embedding runtime `unverified` | Yes: replaces "model pinned in README" | NEXT |
| S02-12 | **Full-rebuild equivalence with a total-order tie-break.** Rebuild `bp_fact_index` from `bp_overlay`, then compare (a) a canonical table-content hash and (b) rank-identical top-K for every golden query. Require a deterministic total order (`score DESC, fact_id ASC`). **RARE** | Ranking ties broken by heap order, so a rebuild reorders results silently. Index drift that survives incremental updates but not a rebuild. | `pg_dump --data-only --inserts`; PG docs on `ORDER BY` stability | See Schema A3. | Table hash identical. Top-K sequences identical for 100% of queries, or the diffs are only inside declared tie groups | Perf cost of a full rebuild → nightly only on the golden snapshot, not per commit | spark: `psql`/`pg_dump` 16.14 | Yes: replaces "rebuildable" as an assertion without proof | NOW |
| S02-13 | **Abstention F1 with per-leg raw-score gates.** RRF outputs are rank-based and bounded (with 3 legs, max ≈ 3/61), so they carry no absolute confidence. Gate abstention on raw per-leg signals (BM25 floor, cosine floor, graph hop reach) and tune the thresholds on `dev` unanswerable queries. **RARE** | Always answering. The fused score cannot separate a top hit for a real query from the best of nothing, so a "no answer" query returns confident junk. | SQuAD 2.0 (Rajpurkar et al. 2018, unanswerable-question F1); selective prediction literature | `bun run bench/abstain.ts --gate bm25:2.1,cos:0.55 --suite golden/v1` | Abstention F1 ≥ 0.85 on unanswerable (dev and sealed). Answerable false-abstain rate ≤ 3% | Threshold tuned on a tiny unanswerable set → ≥25 unanswerable queries with paraphrases. Report precision and recall separately, never F1 only | bun only (raw leg scores must be exposed in a debug envelope, `unverified`) | Yes: replaces "returns empty on no match" | NOW |
| S02-14 | **Pooled-judgment and contamination controls for the suite itself.** (a) Pool judged candidates from all legs at depth 100 plus a random sample so a new leg isn't penalised for unjudged hits. (b) Hold out a sealed split used only at release. (c) Generate queries from paraphrases and error logs, not from the indexed symbol names. (d) Exclude queries mined from the self-dogfood corpus unless tagged. | Pooling bias: a new fusion leg looks worse because its hits were never judged. Self-dogfood overfit: `bp-ingest` indexing blueprint-forge and the suite built from the same repo. | Buckley & Voorhees 2004 (incomplete judgments, bpref); `trec_eval -m bpref`; `truth3` sealed-holdout pattern already in the repo | `bun run bench/pool.ts --depth 100 --sample 20 > pool.jsonl`, then label the unjudged ones | Unjudged@10 ≤ 5% per run. Sealed vs dev NDCG@10 gap ≤ 0.05 | Labeling cost → sample, not exhaustive. Leak of the sealed split → stored outside the repo working tree and read at release only | Human or critic labeling time | Yes: replaces a single static benchmark list | NEXT |
| S02-15 | **Cross-tenant retrieval leak canary.** Tenant B holds unique canary tokens. Queries from tenant A, including via shared query cache, embedding cache and MCP session reuse, must never return them. Test under cache-warm and cache-cold. | A cache keyed on query text alone (no tenant id) serving B's results to A. A shared embedding cache leaking vectors. | The existing `db-per-tenant.ts` isolation tests (they cover DB routing, not caches, `unverified`) | `bun test tests/tenant-cache-leak.test.ts` against two tenant DBs | 0 canary tokens across 10³ cross-tenant queries, both cache states | Passing because caches don't exist → assert the cache is hit, using a counter | Local PG | Partly: extends the tenancy tests | NEXT |
| S02-16 | **Latency and size guardrails reported next to quality** (p50, p95, p99 per leg and fused; envelope bytes). Quality-only gating invites slow, huge answers. | A quality "win" that costs 5× p95, or an envelope over the byte cap | `hyperfine` is `MISSING` on all hosts; use the bun built-in timer instead | Record from the harness, fixed warm-up, N=200 per query class | p95 fused ≤ the existing baseline +20%. Envelope ≤ 2048 B | Noisy shared-host timing → report medians over 5 runs, not single-run gating. Informational on spark if the load is contended | bun, no extra install | No (new) | DEFER_WITH_REASON: no latency baseline yet; first record 2 weeks of baseline data |

## Top 3 Concrete Schemas / Runnable Designs

### A1. Churn-purity harness (S02-08, S02-09, S02-03)

Runs on spark with an ephemeral PG 16.14. The harness needs no tools beyond the `bun` and `psql` already present. Envelope field names `epoch_uuid` and `logical_seq` are `unverified`.

```ts
// bench/churn.ts  (bun)
// writers: ingest / retract / lease-expire / epoch-rotate at fixed rates
// readers: golden queries via HTTP; each response is checked at its own snapshot
import { oracleLive } from "./oracle";            // SQL oracle (A2), never imports the retriever
const MIN = { writes: 50 /*per s*/, rotations: 3, seconds: 300 };

async function readerLoop(q: GoldenQuery) {
  const r = await fetch(`${BASE}/query`, { method: "POST", body: JSON.stringify({ q: q.text, k: 10 }) })
    .then(x => x.json());
  const snap = { epoch: r.epoch_uuid, seq: r.logical_seq };            // unverified field names
  const live = await oracleLive(snap);                                  // set of fact_ids valid AT snap
  const hits = r.results.map((h: any) => h.fact_id);
  const bad = hits.filter((id: string) => !live.has(id));               // stale/retracted/tainted/expired
  record({ q: q.id, snap, bad });                                       // any bad => hard fail
}
// invariants asserted at the end:
//   sum(bad.length) === 0
//   writes/s >= MIN.writes && rotations >= MIN.rotations   (else "vacuous pass" => FAIL)
//   every response maps to exactly one (epoch, seq) snapshot (no cross-leg skew)
```

### A2. Independent purity oracle (S02-03)

Table and column names are `unverified`. Read `migrations/overlay/0001_init.sql` and adapt before running.

```sql
-- oracle_live.sql : fact ids valid at (:epoch, :seq, :now)
WITH RECURSIVE retracted(fact_id) AS (
  SELECT e.target_fact_id FROM bp_overlay.edges e
   WHERE e.kind = 'RETRACTS_ERROR' AND e.logical_seq <= :seq AND e.epoch_uuid = :epoch
  UNION                                                     -- UNION (not ALL) = cycle-safe
  SELECT d.dependent_fact_id FROM bp_overlay.edges d
    JOIN retracted r ON d.depends_on_fact_id = r.fact_id    -- reverse-transitive closure
   WHERE d.logical_seq <= :seq
),
tainted(fact_id) AS (
  SELECT f.fact_id FROM bp_overlay.facts f WHERE f.taint IS NOT NULL
),
superseded(fact_id) AS (
  SELECT s.old_fact_id FROM bp_overlay.supersessions s WHERE s.logical_seq <= :seq
)
SELECT f.fact_id
  FROM bp_overlay.facts f
 WHERE f.logical_seq <= :seq
   AND NOT EXISTS (SELECT 1 FROM retracted  r WHERE r.fact_id = f.fact_id)
   AND NOT EXISTS (SELECT 1 FROM tainted    t WHERE t.fact_id = f.fact_id)
   AND NOT EXISTS (SELECT 1 FROM superseded s WHERE s.fact_id = f.fact_id)
   AND (f.lease_expires_at IS NULL OR f.lease_expires_at > :now);
```

Golden-suite entry:

```yaml
suite_version: 1
snapshot: { epoch_uuid: "<pin>", logical_seq: 0, fact_index_sha: "<pin>" }
queries:
  - id: q-err-0007
    stratum: error_message     # exact_symbol|nl_concept|error_message|arch_invariant|cross_repo_seam|historical|unanswerable
    split: dev                 # dev|sealed
    text: "ECONNRESET during lease renewal"
    as_of: { logical_seq: null }       # set for the historical stratum
    abstain: false
    qrels: [ { fact_id: "f-123", grade: 3, support: confirmed },
             { fact_id: "f-456", grade: 1, support: inferred } ]
    must_not: { stale: [], retracted: ["f-999"], tainted: [], lexical_decoys: ["f-d01"] }
    provenance: { labeled_by: "<id>", reviewed_by: "<id>", date: "2026-12-29" }
```

### A3. Rebuild equivalence (S02-12)

```bash
#!/usr/bin/env bash
set -euo pipefail
# host: spark (psql/pg_dump 16.14). DB names are placeholders. Ephemeral DB only.
H() { psql -qAtX "$1" -c "$2"; }
canon() {  # canonical content hash, excluding volatile columns (serials, built_at)
  for t in $(H "$1" "SELECT tablename FROM pg_tables WHERE schemaname='bp_fact_index' ORDER BY 1"); do
    H "$1" "SELECT md5(string_agg(x::text, E'\n' ORDER BY x::text)) FROM (SELECT * FROM bp_fact_index.$t) x"
  done | md5sum
}
A=$(canon bp_incremental)
bun run bin/bp-ingest rebuild-fact-index --from-overlay bp_overlay --into bp_rebuilt   # CLI shape unverified
B=$(canon bp_rebuilt)
[ "$A" = "$B" ] || { echo "FAIL table-hash mismatch"; exit 1; }
for db in bp_incremental bp_rebuilt; do
  bun run bench/retrieval.ts --db "$db" --suite golden/v1 --emit-topk > "topk.$db.jsonl"
done
diff topk.bp_incremental.jsonl topk.bp_rebuilt.jsonl && echo "PASS rank-identical"
```

Add `ORDER BY score DESC, fact_id ASC` as the final sort at every fusion stage, or this diff will fail on ties. That failure is the point of the test.

## Honest Caveats & Citations

- **Repo not inspected.** The repo is absent on this host, so every statement about `retriever.ts`, the migrations, the envelope fields and the benchmark contents is `unverified`. Ground truth comes only from W1-A.
- **Vector leg unverified.** I could not confirm whether pgvector, embeddings or an external ANN exist. S02-05, S02-10 and S02-11 assume one does. If hybrid means BM25 plus graph only, S02-10 is `N/A` and the embedding part of S02-11 is moot. pgvector and ParadeDB `pg_search` would be `NEEDS_INSTALL` (docker is present on all three hosts).
- **Tooling gaps (W1-B).** `hyperfine`, `duckdb`, `playwright` and `scip-typescript` are `MISSING` everywhere. `nova-win` was unreachable, so nothing here runs there. Windows is `unverified` and not needed.
- **Metric cross-check.** `pytrec_eval` is a C extension; its arm64 build on spark's Python 3.12.3 is `unverified`. `ir_measures` is the fallback.
- **Host variance.** PG minor versions differ (spark 16.14, machub 16.16). That makes S02-11 informative, and it also means a drift alert there may be benign. Whitelist reviewed deltas with an expiry.
- **Not applicable here.** `perf_event_paranoid=4`, `unprivileged_bpf_disabled=2`, macOS SIP and `/dev/kvm` ACL limits don't touch any item above. This is pure SQL and HTTP, with no tracing or sandboxing. Latency profiling (S02-16) deliberately avoids `perf` for that reason.
- **Citations:**
  - Cormack, Clarke & Büttcher, "Reciprocal Rank Fusion outperforms Condorcet and individual Rank Learning Methods", SIGIR 2009.
  - Thakur et al., BEIR, NeurIPS Datasets & Benchmarks 2021.
  - Järvelin & Kekäläinen, "Cumulated gain-based evaluation of IR techniques", TOIS 2002.
  - Smucker, Allan & Carterette, "A comparison of statistical significance tests for IR evaluation", CIKM 2007.
  - Buckley & Voorhees, "Retrieval evaluation with incomplete information", SIGIR 2004.
  - Rajpurkar et al., SQuAD 2.0, ACL 2018.
  - Guo et al., "On Calibration of Modern Neural Networks", ICML 2017.
  - Kingsbury & Alvaro, "Elle: Inferring Isolation Anomalies from Experimental Observations", VLDB 2020.
  - Patel et al., ACORN (filtered ANN), SIGMOD 2024.
  - pgvector README (iterative scan; exact version `unverified`).
  - PostgreSQL docs: `pg_collation_actual_version`, `now()` vs `clock_timestamp()`, `REPEATABLE READ`, `pg_export_snapshot`.
  - RFC 3629; RFC 8259.
  - Version and API details recalled from memory, not re-fetched this session; treat `unverified` until checked.

## Adversarial Self-Check

**Gaming, alert fatigue and false confidence, per item:**
- **Hard-zero gates (S02-03, S02-08, S02-09).**
  - They can pass vacuously: churn too slow, oracle copied from the retriever, or a mutation never injected.
  - Mitigations: minimum write and rotation counts, a separate-author oracle, and a mutation test that must make the gate fail.
  - A single leak fails the whole run, which is intended. Triage cost is high if the oracle is wrong, so the oracle needs its own tests.
- **Averaged metrics (S02-02, S02-05, S02-06, S02-13).**
  - They can be gamed by tuning on a small suite, so selection happens on `dev` and confirmation on `sealed`.
  - Never gate on a point estimate. Gate on the paired CI.
  - With ~40 queries per stratum, small effects are unresolvable. State the minimum detectable effect and don't over-claim.
- **Decoys and canaries (S02-04, S02-15).** Fixed decoys get learned (overfit), so rotate styles. Canaries can pass because the cache is never hit, so assert cache hits.
- **Byte and UTF-8 fuzz (S02-07).** Property tests generate unrealistic inputs and can flag harmless cases. Keep the generators tied to real identifier classes.
- **Drift sentinel (S02-11).** It can alarm on every benign PG minor upgrade. Whitelist reviewed deltas, expire the whitelist, and never auto-fail on a whitelisted delta.
- **Ablation matrix (S02-05).** It risks maintenance burden and p-hacking. Run it per release and on fusion changes, not per commit.
- **Pooling and sealed split (S02-14).** Labeling cost and sealed-set leakage are the risks. Mitigation: store the sealed set out-of-tree, label it once per release, and sample rather than label exhaustively.

**Already covered or not worth building:**
- **Covered per W1-A (not re-inspected):**
  - Cross-plane CAS, reverse-transitive `RETRACTS_ERROR`, taint inheritance and inline lease expiry are all implemented and tested in `pg-overlay.test.ts` and `invariants.test.ts`.
  - HTTP/MCP schema parity and `_prefix`-first 70% truncation survival are tested in `query-plane-server.test.ts`.
  - What I add is end-to-end, result-level and under-concurrency verification, not a duplicate of the unit checks.
- **Not worth building:**
  - An LLM-as-judge for relevance. It adds non-determinism and cost, and it is out of scope (S10).
  - A learned reranker or fusion-weight learner. With ≈40 queries per stratum it would overfit, and the ablation (S02-05) is a cheaper way to learn the same thing.
  - A public leaderboard or the full BEIR corpora. They don't resemble code-fact retrieval.
  - Ingestion-parse correctness (S01) and cognitive agent evals (S10).
- **Deferred:** S02-16 waits for a latency baseline. S02-10 is `N/A` if no vector leg exists.
- **Left open:** whether the existing `benchmarks/run_quality_benchmark.ts` already holds some golden-style cases. I could not read it here. If it does, S02-01 absorbs it rather than adding a second harness.
