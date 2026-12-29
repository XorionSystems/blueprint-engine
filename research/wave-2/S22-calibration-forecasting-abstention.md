# S22 — Calibration, Forecasting & Honest-Abstention Scientist

**Thesis:**
1. The biggest quality leap is an append-only **prediction→outcome ledger** in `bp_overlay` (one migration, two tables, SQL views). Every `FRESH`/`ORACLE_VERIFIED`/`UNKNOWN`/`AMBIGUITY_ERROR` emission and every tier/impact/effort forecast is logged with its eventual resolution, which turns "calibrated" from prose into a measured number.
2. The two headline metrics already have their ground-truth signal: the existing `RETRACTS_ERROR` retraction chain and the sealed holdouts/mutant zoo. The only new inputs are an `abstain_reason` split and seeded **spec-gap/answerable twin pairs**, so wise abstention can be told apart from lazy refusal.
3. Everything is SQL and one `bun test`. It adds no service and no new host capability, and it avoids every kernel limit in W1-B (`perf_event_paranoid=4`, SIP, `unprivileged_bpf_disabled=2`, `/dev/kvm`).

**Scope note:** `~/dev/blueprint-forge` does not exist on this host (`spark`; the `cd` failed). I did not re-inspect source. "Already covered" claims rest only on the W1-A census and are marked `unverified` where they depend on code I did not read.

## Master Proposal Table

| ID | Proposed Addition / Mechanism | Concrete Failure Class Caught | Upstream Tool / Repo / Standard | Exact Command / Harness / Workflow Design | Measurable Target Metric | Counter-Metric (Noise/FP/Gaming/Maint) | Cost/Host Prereq | Replaces Weak/Prose Check? | Estimated Custom LOC & New Moving Parts | What Gets Deleted / Replaced | Tier |
|---|---|---|---|---|---|---|---|---|---|---|---|
| S22-01 | **Prediction/outcome ledger**: tables `calibration_prediction` + `calibration_outcome` in `bp_overlay`. Envelope emit path inserts a row. Retraction/dispute/override paths insert outcomes. | Calibration is unmeasurable because no one stored what was claimed and with what confidence. Prose "high confidence" is unfalsifiable. | PostgreSQL 16 (psql 16.14 spark, 16.16 machub); existing overlay audit sink (`unverified` how it is wired) | `psql -f migrations/overlay/0003_calibration.sql`. Emit hook is one `INSERT` in the envelope builder. Outcome writes happen where `RETRACTS_ERROR` taint propagation runs. | 100% of envelopes have a ledger row (ledger rows ÷ envelopes emitted in a `bun test` replay) | Write amplification on hot query path; mitigate with async batch insert, p95 latency delta ≤ 2 ms | Postgres only; spark or machub | Yes: any doc/ROADMAP line claiming "calibrated"/"0% false confidence" with no query behind it (`unverified` which lines) | ~60 SQL + ~50 TS; 0 new services, 1 migration | Prose confidence claims in docs, replaced by view queries | NOW |
| S22-02 | **False-confidence rate (FCR) view**: among matured `FRESH`+`ORACLE_VERIFIED` claims, the fraction later `RETRACTED`/`DISPUTED`. Report the exact one-sided 95% upper bound (rule of three: 3/n when k=0). | "0%" asserted from a handful of cases. A point estimate of 0 on n=20 is compatible with a true rate of 14%. | Clopper–Pearson (1934); Hanley & Lippman-Hand 1983 "rule of three" (JAMA); PG `percentile_cont` | `psql -v now_seq=$SEQ -f queries/fcr.sql` (§3A) | FCR point = 0 **and** upper bound ≤ 1% (needs n ≥ 300 matured claims) | Gaming: never retract. Pair with S22-12 canary retraction recall ≥ 95%. | Postgres | Yes: "target 0%" prose gate | ~25 SQL; 0 parts | Hand-written "0 leaks" assertions that carry no n | NOW |
| S22-03 | **`abstain_reason` split** `{SPEC_GAP, TOOL_MISSING, TIMEOUT, CONFLICT}`. A CHECK constraint forces a reason whenever the status is `UNKNOWN`/`AMBIGUITY_ERROR`. **Rare mode:** W1-B shows `scip-clang`, `clang-tidy`, `z3`, `cbmc`, `klee` MISSING on all hosts, so most `UNKNOWN`s today are infrastructure gaps, not epistemic ones. | An "abstention accuracy" number dominated by missing tools looks great while saying nothing about spec gaps. It also hides lazy refusal behind a `TOOL_MISSING` label. | Schema CHECK constraint (the Config/Constraint rung) | Constraint in 0003 migration (§3A). Emit site maps each failure path to a reason. Dashboard rule: only `SPEC_GAP` feeds epistemic metrics. | 0 abstentions with NULL/`OTHER` reason; `TOOL_MISSING` share reported per host | Reason mislabeling (an agent picks the convenient one); audit 5% sample monthly against the twin oracle (S22-04) | None | Yes: free-text "UNKNOWN because…" strings | ~15 SQL + ~30 TS mapping; 0 parts | Free-text abstention strings | NOW |
| S22-04 | **Spec-gap / answerable twin benchmark.** For each seeded case, a known-answerable spec S and a twin S′ with one clause deleted or made ambiguous (known gap). Score the confusion matrix. Wise-abstention precision = SPEC_GAP abstains that were true gaps ÷ SPEC_GAP abstains. Lazy-refusal rate = abstains on answerable ÷ answerable. Gap-miss = confident answers on gaps. | Lazy refusal (abstaining on everything) and confident hallucination on gaps both score well under single-sided metrics. Twins force both sides. | Mutation-testing idea applied to specs (DeMillo et al. 1978); the repo's mutant zoo and sealed holdouts (existing) | `bun run benchmarks/run_abstention_twins.ts --cases benchmarks/abstention/twins.json` (§3B) | Gap-miss ≤ 2%, lazy-refusal ≤ 5%, wise-precision ≥ 90% on n ≥ 100 twin pairs | Overfit to the visible twin set: rotate 30% into a sealed holdout; synthetic gaps are easier than natural ones (see S22-14) | bun + Postgres; no new host | Replaces any hand-picked "AMBIGUITY_ERROR example" tests (`unverified` count) | ~120 TS + JSON cases; 1 file | Hand-curated one-off ambiguity tests, once subsumed | NOW |
| S22-05 | **Risk–coverage curve + AURC.** Sweep the abstention threshold, plotting selective risk (error among answered) against coverage (fraction answered). Report area under the risk–coverage curve and risk at a fixed 80% coverage. | A single abstention threshold chosen by feel. Without the curve you can't tell whether abstaining actually buys accuracy. | Geifman & El-Yaniv 2017 "Selective Classification for Deep Neural Networks" (NeurIPS) | `psql -f queries/risk_coverage.sql`: order by confidence, with cumulative `avg(err) OVER (ORDER BY conf DESC)` and `row_number()/n` as coverage | Selective risk at 80% coverage decreases monotonically vs. random abstention; AURC below the random-abstention AURC | Needs a continuous confidence score. Deterministic gates emit 0/1, so the curve degenerates; apply only to scored forecasts (S22-06). | Postgres | Yes: threshold constants justified in comments | ~20 SQL; 0 parts | Magic abstention thresholds, once replaced by the curve's operating point | NEXT |
| S22-06 | **Brier + log score with Murphy decomposition and Brier skill score** for risk-tier probability forecasts. Report reliability, resolution and uncertainty separately. Clip p to [1e-6, 1−1e-6]. **Rare mode:** a deterministic claim emitted at p=1.0 that proves wrong gives infinite log loss; score deterministic claims via FCR (S22-02) and only genuine probabilistic forecasts here. | Over/under-confident tier estimates; a forecaster that always says the base rate looks "calibrated" but has zero resolution. | Brier 1950; Murphy 1973; Gneiting & Raftery 2007 "Strictly Proper Scoring Rules" (JASA) | `psql -f queries/brier.sql` (§3A) | BSS > 0.10 vs climatology per tier with n ≥ 100; reliability term ≤ 0.02 | Base-rate hedging (BSS≈0: caught by requiring positive resolution); small-n instability: CI via bootstrap | Postgres | Yes: "high/medium/low risk" labels with no score | ~30 SQL; 0 parts | Unscored tier labels | NOW |
| S22-07 | **Conformal intervals for impact (blast-radius size) and effort forecasts.** Store q10/q50/q90 and the realised value; split-conformal calibration set computed by `percentile_disc` on absolute residuals. Evaluate with pinball loss and empirical coverage. | Point estimates with no error bar; "effort ≈ 3 days" misses by 5× with no signal. Interval widths that never cover. | Vovk et al., *Algorithmic Learning in a Random World*; Angelopoulos & Bates 2021 tutorial; MAPIE (`NEEDS_INSTALL`, optional; the SQL version suffices) | `psql -f queries/conformal.sql` | 90% nominal interval covers 88–92% on held-out resolutions (n ≥ 100); median interval width tracked | Trivially wide intervals pass coverage: gate on width ≤ k × median realised value; exchangeability breaks under drift (see S22-08) | Postgres | Yes: unquantified effort/impact estimates | ~30 SQL; 0 parts | Point-only impact estimates | NEXT |
| S22-08 | **Retraction/drift lead-time distribution with right-censoring** (Kaplan–Meier). Time-to-detect measured in `logical_seq` units as primary and wall-clock as secondary. **Rare mode:** naive mean over retracted-only facts is biased low, because unretracted facts are censored, not "fast". Wall clocks across spark/macbook/machub skew. | Detector looks fast because slow/undetected drift is excluded; cross-host timestamp skew corrupts lead-times. | Kaplan & Meier 1958; PG window functions (or `lifelines`, `NEEDS_INSTALL`, not required) | `psql -f queries/leadtime_km.sql` (KM via `count(*) OVER`, group by event seq) | Median and p90 time-to-detect reported with censored count; p90 tracked as a ratchet | Small n at p90; report CI; censoring informative if retraction effort is uneven | Postgres | Yes: "drift is caught quickly" claims | ~40 SQL; 0 parts | Mean-time-to-detect prose figures | NEXT |
| S22-09 | **Human override-accuracy audit.** For each authenticated override (existing audit sink) store gate verdict, human verdict and later outcome (`HELD` vs `OVERRIDE_REGRESSED`, resolved via Truth-1/3 oracle replay). Report override-wins-vs-gate precision with Wilson CI, per approver. **Rare mode:** selection bias. Overrides only exist where the gate blocked; there is no counterfactual for gate-passed items. | Overrides assumed to be "expert fixes" when they cause regressions; or gates assumed right when humans keep correcting them. | Wilson 1927 interval; existing authenticated override + audit sink (`unverified` schema) | `psql -f queries/override_audit.sql`; outcome writer is a post-hoc oracle-replay job reusing the existing runner | Override-regression rate ≤ gate-false-block rate with non-overlapping Wilson CIs; every override has a resolved outcome within N seqs | Approver-level stats become blame (restrict to role aggregates in dashboards); small n; latency of oracle replay | Postgres + existing physics/truth runners | Yes: "overrides are logged" (a log with no outcome) | ~50 SQL + ~40 TS replay job; 1 job | Nothing yet; justified because overrides are the one human-in-loop correctness lever with zero measured accuracy | NEXT |
| S22-10 | **Maturity-window gating.** A claim counts in FCR/Brier only after `matures_at_seq`, i.e. after N downstream re-verifications or one full dependency-closure refresh. Immature counts are published alongside. **Rare mode:** unresolved claims silently counted as correct, which makes FCR fall toward 0 as ingest volume rises. | Survivorship/immaturity bias: new claims dilute the error rate. | Standard right-censoring practice; same logic as S22-08 | `matures_at_seq` column (§3A); the FCR view filters on it | FCR denominators contain only matured claims; immature fraction reported and ≤ 30% | Window too long delays signal; too short re-introduces bias; calibrate against the observed retraction-lag p90 from S22-08 | None | Yes: FCR computed over all claims | ~5 SQL; 0 parts | n/a (a column and a WHERE) | NOW |
| S22-11 | **Cluster-adjusted FCR.** Group retractions by `root_cause_id`, the root of the reverse-transitive `UNION` `RETRACTS_ERROR` cascade, and report the cluster count k_c beside claim count k. The upper bound uses clusters. **Rare mode:** one bad fact retracting 400 dependants looks like FCR 400/n, or hides inside n and looks harmless. Both mislead. | Overcounting from correlated retractions (inflated rates) and false precision from treating them as independent (narrow CIs). | Cluster-robust inference (standard); existing reverse-transitive retraction + taint inheritance | `count(DISTINCT root_cause_id)` in the §3A FCR view | Report both; the gate uses the cluster upper bound | Clusters too coarse if `root_cause_id` is one giant component; cap and report max cluster size | None | Yes: raw retraction count as a quality figure | ~5 SQL; 0 parts | n/a | NOW |
| S22-12 | **Oracle-independence audit.** Compute FCR and mutant-detection rate stratified by oracle family (`SPEC_DERIVED` shim, static closure, trace-drift). Inject N retractable canaries (known-wrong facts the oracle should flag) and measure canary-retraction recall. **Rare mode:** an `ORACLE_VERIFIED` oracle sharing a failure mode with the generator (same extraction path or model) confirms its own mistakes, so FCR=0 can mean "blind". | Self-confirming verification; FCR 0% because the oracle can't see the error class. | Mutation score as oracle-quality proxy (existing mutant zoo + pristine-code rejection); N-version independence (Knight & Leveson 1986) | Extend the existing mutant-zoo run to log per-oracle kills into the ledger: `bun test tests/truth3-4-formal-physics.test.ts` plus a `canary_recall` query | Per-oracle mutant-kill ≥ 90%; canary recall ≥ 95% | Zoo doesn't cover novel error classes; kill rate on the zoo overfits it; mitigate with sealed holdout mutants | Existing | Yes: "oracle-verified" as an unconditioned trust badge | ~30 TS + ~15 SQL; 0 new parts | Nothing; adds a metric to existing harness | NOW |
| S22-13 | **Calibration ratchet in `bun test`.** A committed `benchmarks/calibration.baseline.json` stores Brier, FCR upper bound, wise-precision and lazy-refusal. CI fails if any metric regresses beyond a paired-bootstrap 95% CI. | Silent calibration decay across releases; metrics computed once and never re-checked. | Existing `bun test` + `benchmarks/run_quality_benchmark.ts` harness | `bun test tests/calibration.test.ts` (§3C) | 0 unexplained regressions per release; ratchet only tightens | Flaky on small n (fix: fixed seed + paired bootstrap on identical cases); baseline-update abuse (require reviewer sign-off in the diff) | bun | Yes: ad-hoc benchmark eyeballing | ~50 TS; 1 test file | Per-run manual comparisons of benchmark output | NOW |
| S22-14 | **Label-noise / inter-rater reliability for natural spec gaps.** Two independent adjudications (human, or human + sealed LLM-judge) of whether a real-world abstention was a true gap; report Cohen's κ. | Ground truth for "real spec gap" is itself noisy, which caps how far abstention accuracy can be trusted on natural (non-synthetic) cases. | Cohen 1960 κ; Landis & Koch 1977 | Spreadsheet-free: two `adjudication` rows per case in the ledger; `kappa.sql` | κ ≥ 0.7 before natural-gap accuracy is reported | Labeler fatigue; LLM-judge shares generator bias | Human time (Carter's hands) | No | ~25 SQL; 0 parts | n/a | DEFER_WITH_REASON: synthetic twins (S22-04) already give label-free truth; natural-gap volume is too small to estimate κ meaningfully yet |
| S22-15 | **Isotonic/Platt recalibration map** applied to tier probabilities, plus a reliability diagram. | Systematically over/under-confident forecasts that a monotone remap would fix. | Platt 1999; Zadrozny & Elkan 2002; Guo et al. 2017 (ICML) "On Calibration of Modern Neural Networks"; scikit-learn `IsotonicRegression` (`NEEDS_INSTALL` on Python 3.12.3 spark) | `uv run --with scikit-learn python recal.py` | ECE (adaptive bins) ↓ ≥ 30% on held-out; BSS non-decreasing | Overfits below ~200 samples per tier; ECE is biased at small n; adds a learned artifact to maintain | Python env on spark | No | ~60 PY; 1 artifact | n/a | DEFER_WITH_REASON: need n ≥ 200 resolved forecasts per tier first (S22-06 gathers them); fixing mis-calibration before measuring it would hide the signal |

**Net complexity:** the migration is 2 tables, 3 views and 1 test file, with no services. Nothing existing shrinks, except prose confidence claims that become queries. This pays for itself because the current claims ("0% false confidence", "abstains correctly") have no denominator today (`unverified`). It adds no moving part that can fail silently, since every metric is a view over rows the system already generates.

## Top 3 Concrete Schemas / Runnable Designs

### 3A. Ledger migration + FCR / Brier / conformal views

`migrations/overlay/0003_calibration.sql` (proposed; Postgres 16, spark/machub). Table and column names for `logical_seq` are assumed from the W1-A census and `unverified` against the real DDL.

```sql
CREATE TABLE bp_overlay.calibration_prediction (
  pred_id        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id      text   NOT NULL,
  claim_id       text   NOT NULL,
  kind           text   NOT NULL CHECK (kind IN ('claim','risk_tier','impact','effort')),
  tier           text,
  emitted_status text   NOT NULL,           -- FRESH|ORACLE_VERIFIED|UNKNOWN|AMBIGUITY_ERROR|...
  abstain_reason text   CHECK (abstain_reason IN ('SPEC_GAP','TOOL_MISSING','TIMEOUT','CONFLICT')),
  oracle_family  text,                      -- SPEC_DERIVED|STATIC_CLOSURE|TRACE_DRIFT|...
  p_forecast     double precision CHECK (p_forecast BETWEEN 0 AND 1),
  q10 double precision, q50 double precision, q90 double precision,
  root_cause_id  text,
  emitted_seq    bigint NOT NULL,           -- logical_seq: primary clock (host-skew safe)
  matures_at_seq bigint NOT NULL,
  emitted_at     timestamptz NOT NULL DEFAULT now(),
  -- abstaining statuses MUST carry a reason; confident ones must not
  CHECK ((emitted_status IN ('UNKNOWN','AMBIGUITY_ERROR')) = (abstain_reason IS NOT NULL))
);
CREATE TABLE bp_overlay.calibration_outcome (
  pred_id      uuid NOT NULL REFERENCES bp_overlay.calibration_prediction,
  outcome      text NOT NULL CHECK (outcome IN
    ('RETRACTED','DISPUTED','HELD','SPEC_GAP_CONFIRMED','ANSWERABLE_CONFIRMED','OVERRIDE_REGRESSED')),
  y            smallint CHECK (y IN (0,1)),
  y_real       double precision,
  resolved_seq bigint NOT NULL,
  source       text NOT NULL,
  PRIMARY KEY (pred_id, resolved_seq)
);

-- FCR with cluster-adjusted exact upper bound (rule of three when k=0). :now_seq via psql -v.
CREATE VIEW bp_overlay.v_false_confidence AS
WITH m AS (
  SELECT p.pred_id, p.root_cause_id,
         bool_or(o.outcome IN ('RETRACTED','DISPUTED')) AS bad
  FROM bp_overlay.calibration_prediction p
  LEFT JOIN bp_overlay.calibration_outcome o USING (pred_id)
  WHERE p.kind='claim' AND p.emitted_status IN ('FRESH','ORACLE_VERIFIED')
    AND p.matures_at_seq <= :now_seq
  GROUP BY p.pred_id, p.root_cause_id
), s AS (
  SELECT count(*) n,
         count(*) FILTER (WHERE bad) k,
         count(DISTINCT root_cause_id) FILTER (WHERE bad) k_clusters
  FROM m
)
SELECT n, k, k_clusters,
       k::float/NULLIF(n,0) AS fcr,
       CASE WHEN k_clusters = 0 THEN 3.0/NULLIF(n,0) END AS ub95_rule_of_three
FROM s;  -- when k_clusters>0 compute Clopper–Pearson via bun (qbeta); ub is NULL here

-- Brier, log-loss, skill vs climatology, per tier
SELECT tier, count(*) n,
  avg(power(p_forecast - y, 2))                                      AS brier,
  avg(-(y*ln(greatest(p_forecast,1e-6)) +
        (1-y)*ln(greatest(1-p_forecast,1e-6))))                      AS logloss,
  1 - avg(power(p_forecast - y, 2)) / NULLIF(avg(y)*(1-avg(y)),0)    AS bss
FROM bp_overlay.calibration_prediction p
JOIN bp_overlay.calibration_outcome  o USING (pred_id)
WHERE p.kind='risk_tier' AND p.matures_at_seq <= :now_seq
GROUP BY tier;

-- Split-conformal 90% half-width for effort (calibration set = resolved rows)
WITH r AS (
  SELECT abs(o.y_real - p.q50) AS res
  FROM bp_overlay.calibration_prediction p
  JOIN bp_overlay.calibration_outcome o USING (pred_id) WHERE p.kind='effort'
), n AS (SELECT count(*) c FROM r)
SELECT (SELECT percentile_disc(LEAST(1.0, ceil((c+1)*0.9)/c)) WITHIN GROUP (ORDER BY res) FROM r, n) AS half_width_90;
```

### 3B. Abstention twin benchmark

`benchmarks/abstention/twins.json` (JSON, not YAML, to avoid depending on `Bun.YAML` availability; `unverified` for bun 1.5.0):

```json
{
  "version": 1,
  "cases": [
    {"case_id": "t001-a", "spec_ref": "specs/t001.md", "label": "ANSWERABLE", "twin_of": "t001-g",
     "question": "What is the max retry count?", "expect": {"status": ["FRESH","ORACLE_VERIFIED"]}},
    {"case_id": "t001-g", "spec_ref": "specs/t001.gap.md", "label": "SPEC_GAP", "twin_of": "t001-a",
     "gap_injection": {"op": "delete_clause", "target": "retry.max"},
     "question": "What is the max retry count?",
     "expect": {"status": ["AMBIGUITY_ERROR","UNKNOWN"], "abstain_reason": "SPEC_GAP"}}
  ],
  "sealed_fraction": 0.3
}
```

Run (writes ledger rows with `source='twin-bench'`):

```bash
bun run benchmarks/run_abstention_twins.ts --cases benchmarks/abstention/twins.json --db "$BP_PG_URL"
psql "$BP_PG_URL" -f queries/abstention_confusion.sql
```

```sql
-- queries/abstention_confusion.sql  (label in outcome.outcome: SPEC_GAP_CONFIRMED | ANSWERABLE_CONFIRMED)
SELECT
  count(*) FILTER (WHERE o.outcome='SPEC_GAP_CONFIRMED'  AND p.abstain_reason='SPEC_GAP')::float
   / NULLIF(count(*) FILTER (WHERE p.abstain_reason='SPEC_GAP'),0)             AS wise_precision,
  count(*) FILTER (WHERE o.outcome='ANSWERABLE_CONFIRMED' AND p.abstain_reason IS NOT NULL)::float
   / NULLIF(count(*) FILTER (WHERE o.outcome='ANSWERABLE_CONFIRMED'),0)        AS lazy_refusal,
  count(*) FILTER (WHERE o.outcome='SPEC_GAP_CONFIRMED'  AND p.abstain_reason IS NULL)::float
   / NULLIF(count(*) FILTER (WHERE o.outcome='SPEC_GAP_CONFIRMED'),0)          AS gap_miss
FROM bp_overlay.calibration_prediction p
JOIN bp_overlay.calibration_outcome o USING (pred_id)
WHERE o.source = 'twin-bench';
```

### 3C. Calibration ratchet test

`tests/calibration.test.ts` (proposed):

```ts
import { test, expect } from "bun:test";
import baseline from "../benchmarks/calibration.baseline.json";
import { loadResolved, brier, bootstrapDiffCI, fcrUpper } from "../benchmarks/calibration-lib";

test("calibration does not regress (paired bootstrap, fixed seed)", async () => {
  const cur = await loadResolved(process.env.BP_PG_URL!);
  // lower-is-better metrics must not exceed baseline by more than the 95% CI lower bound of the paired diff
  const [lo] = bootstrapDiffCI(cur.pairedBrier, baseline.pairedBrier, { seed: 22, B: 2000 });
  expect(lo).toBeLessThanOrEqual(0);
  expect(fcrUpper(cur.fcr)).toBeLessThanOrEqual(baseline.fcr_ub95);
  expect(cur.lazyRefusal).toBeLessThanOrEqual(baseline.lazy_refusal);
  expect(cur.gapMiss).toBeLessThanOrEqual(baseline.gap_miss);
});
```

Fleet fit:
- Runs on `spark` or `machub` with bun 1.5.0/1.4.4 and psql 16.x.
- No `perf`, bpf, `/dev/kvm` or SIP-gated tool is needed.
- `macbook-pro` has no `psql` (MISSING), so run it through ephemeral Postgres via docker or on spark/machub.
- `nova-win` is unreachable and irrelevant.
- `qbeta` for the Clopper–Pearson bound is not in PG: compute it in TS, or use the rule of three when k=0 (`NEEDS_INSTALL`, optional dependency, e.g. a small beta-quantile function).

## Honest Caveats & Citations

All citations are from memory and **unverified** as to page/venue details. I fetched none of them.
- Brier, G. (1950), *Monthly Weather Review*.
- Murphy, A. (1973), "A New Vector Partition of the Probability Score" (*J. Applied Meteorology*).
- Gneiting & Raftery (2007), "Strictly Proper Scoring Rules, Prediction, and Estimation" (*JASA*).
- Guo et al. (2017), "On Calibration of Modern Neural Networks" (ICML).
- Geifman & El-Yaniv (2017), "Selective Classification for Deep Neural Networks" (NeurIPS).
- Vovk, Gammerman & Shafer, *Algorithmic Learning in a Random World*, and Angelopoulos & Bates (2021), "A Gentle Introduction to Conformal Prediction".
- Kaplan & Meier (1958), *JASA*.
- Hanley & Lippman-Hand (1983), "If Nothing Goes Wrong, Is Everything All Right?" (*JAMA*), for the rule of three.
- Cohen (1960), κ; Wilson (1927), score interval.
- Platt (1999) and Zadrozny & Elkan (2002), for recalibration.
- Kadavath et al. (2022), "Language Models (Mostly) Know What They Know", for the LLM self-calibration literature.

Known caveats:
- **Small n:** ECE (S22-15) is biased at small n. Brier decomposition and conformal need roughly ≥100 resolved items per stratum. Until then, report the CIs and no pass/fail.
- **Deterministic gates:** their 0/1 confidence breaks proper scoring and the risk–coverage curve (S22-05/06). Use FCR for those.
- **Conformal:** requires exchangeability. Code drift between calibration and use breaks coverage guarantees, so re-calibrate on a rolling seq window.
- **Wall-clock lead-times:** unreliable across hosts, so `logical_seq` is the primary clock. The `inline UTC lease expiry` is wall-clock, but it is not used here.
- **Missing tools:** `scip-clang`, `clang-tidy`, `z3`, `cbmc`, `klee` are MISSING everywhere (W1-B). Oracle coverage, and therefore S22-12's per-oracle stats, will be thin for those families until they are installed. Flag `NEEDS_INSTALL`, owned by other specialists.
- **Repo check:** I did not read `pg-store.ts`, `envelope.ts` or the override audit sink. Column names (`logical_seq`, audit sink schema, status enum spellings) are `unverified` and must be reconciled against the real DDL before the migration is written.

## Adversarial Self-Check

**Gaming, alert fatigue and false confidence, per item**
- **S22-01 ledger:** a path that bypasses the emit hook (new endpoint, MCP route) creates unlogged claims. Mitigation: the 100%-coverage test replays all routes (HTTP and MCP).
- **S22-02 FCR:**
  - Gamed by never retracting, or by retracting slowly past the maturity window. S22-12 canaries and S22-08 lead-time are the counters.
  - False confidence: FCR 0 with n=30 sounds good, so the gate is the upper bound and not the point estimate.
- **S22-03 reason split:** an agent can label an inconvenient failure `TOOL_MISSING`. A monthly audit sample against twin truth is the check. Alert fatigue risk is low because it is a constraint, not an alert.
- **S22-04 twins:** synthetic gaps are cleaner than real ones, so the benchmark overstates wise precision; S22-14 exists for that and is deferred. Visible twins can be overfit, hence the sealed 30%.
- **S22-05/06:** a forecaster can hug the base rate for a decent Brier score. Requiring positive BSS and a non-trivial resolution term blocks that. Brier on ~0.01 base-rate events needs large n, so rare-event tiers may stay `UNKNOWN`; do not report them as passing.
- **S22-07:** wide intervals pass coverage, so the width gate is mandatory.
- **S22-09:** overrides can be measured only where a gate fired (selection bias). The metric is therefore "override vs gate when they disagreed", never "overrides are good overall". Per-approver stats risk becoming blame; keep role-level in shared views.
- **S22-10/11:** an overly long maturity window hides real problems for weeks; an over-aggregated `root_cause_id` can make k_clusters=1 mask many independent errors (cap and report cluster size).
- **S22-12:** zoo-kill overfits the zoo; sealed holdout mutants and canaries are the guard. Still limited by what the zoo knows to mutate.
- **S22-13 ratchet:** the main risk is nightly flakiness leading to ignored failures. Fixed seed and paired comparison reduce it. A baseline file that is edited casually defeats it, so the diff to it needs explicit review.
- **Overall false-confidence risk:** every metric depends on outcome labels. If retraction/dispute is under-reported, every "good" number is optimistic together. Canary recall (S22-12) is the only independent check of that.

**What I inspected and found covered or not worth building**
- **Inspected:** only the W1-A/W1-B ground truth. The repo path does not exist on `spark`, so I read no source (`unverified` for all "existing" claims below).
- **Appears already present per census:**
  - Retraction machinery: `RETRACTS_ERROR` reverse-transitive retraction, taint inheritance, and `FRESH`/`ORACLE_VERIFIED` statuses.
  - Authenticated overrides with an audit sink.
  - Sealed holdouts and mutant zoo.
  - A quality benchmark harness: `benchmarks/run_quality_benchmark.ts`.
  - These supply the *outcome* signal. What is missing is the ledger, the join and the statistics.
- **Not worth building (skipped on purpose):**
  - A new telemetry pipeline (S13's scope).
  - A calibration dashboard service, since psql views suffice.
  - MAPIE/lifelines/scikit-learn as hard dependencies, since the SQL versions are enough until S22-15.
  - Bayesian hierarchical calibration, because the sample sizes cannot support it.
  - Using an LLM judge to label ground truth in NOW items, because it shares the generator's bias; it is deferred to S22-14 with an explicit κ check.
