# S13 — Data Analysis, Telemetry Pipelines & Statistical Engineering Specialist

**Thesis:** the biggest gain is an honest denominator: record `run.started` before the work, so crashed, hung and skipped runs cannot disappear from pass rates.
Implement it as NDJSON files, DuckDB SQL and one paired statistical gate with a three-way verdict, with no collector, service or dashboard.
Every report says `INSUFFICIENT_N`, `INCONCLUSIVE` or `UNKNOWN` when the data cannot support a claim.

**Basis:** I did not find `blueprint-forge` on `machub` or in a shallow search of `spark`, `macbook-pro` timed out, and the GitHub name I tried did not resolve. Everything about repo internals comes from the Wave 1 census. Table and field names beyond the census are `unverified`.

## Master Proposal Table

★ marks a rare or counter-intuitive failure mode.

| ID | Proposed Addition / Mechanism | Concrete Failure Class Caught | Upstream Tool / Repo / Standard | Exact Command / Harness / Workflow Design | Measurable Target Metric | Counter-Metric (Noise/FP/Gaming/Maint) | Cost/Host Prereq | Replaces Weak/Prose Check? | Estimated Custom LOC & New Moving Parts | What Gets Deleted / Replaced | Tier (NOW/NEXT/DEFER_WITH_REASON) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| S13-01 | One versioned event envelope, appended to NDJSON, one file per process boot | Unjoinable streams; results compared across different toolchains or hardware | JSON Schema; CloudEvents as naming reference only | Schema in §1; a test validates every emitter fixture | 100% of events valid; 0 null `env`, `toolchain_sha` | Schema churn; high-cardinality `attrs` | Bun only | Ad-hoc logs | ~95 LOC; 1 schema, 1 emitter | Any per-module log format; the Overlay audit sink stays authoritative | NOW |
| S13-02 ★ | Start/finish pairing with `ABANDONED` state and matured cohorts | Crashed or OOM runs vanish, so success rises as reliability falls. Recent windows also look good because only fast runs have finished | Right-censoring practice | `runs` view (§2); cohort ends at `now() - run_deadline` | 100% of starts reach a terminal state | Real long runs marked abandoned; set deadline per run type | None | "Tests passed" with no denominator | ~20 SQL | Success rates computed from finish events | NOW |
| S13-03 ★ | Loss accounting: rejected lines, duplicates, sequence gaps, late arrival, daily synthetic heartbeat | Silent drops; torn lines; a dead emitter read as "no failures" | DuckDB SQL | `rejected`, `seq_gaps` views; heartbeat older than 26h makes the digest `UNKNOWN` | 0 unexplained gaps; p95 ingest lag under 24h | Gaps cannot see tail loss (S13-02 covers runs); heartbeat proves only its own path | One scheduled job | Assumption that no data means healthy | ~30 SQL; 1 cron entry | Nothing; needed to trust every other row | NOW |
| S13-04 | Analytics only on files and read-only snapshots, never the hot Overlay DB | Long scans stalling approvals or lease expiry | DuckDB; Postgres `COPY` | `psql` `BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; SET LOCAL statement_timeout='5s'; COPY (...) TO STDOUT CSV HEADER` | 0 analytics queries on the hot DB outside snapshots | Snapshot staleness; print snapshot time | `NEEDS_INSTALL` DuckDB (via `uv`); `psql` on spark and machub | None | ~20 shell | No projection database or ETL service | NOW |
| S13-05 | Paired gate on the same units: resample by unit, BY correction, minimum effect, three verdicts | Noise accepted as improvement; one lucky metric out of 20; retries counted as independent samples | `scipy.stats` `permutation_test`, `bootstrap`, `false_discovery_control` | `gate.py` (§3); family and δ committed before the run; McNemar (`binomtest` on discordant pairs) for single binary outcomes | False regression calls in A/A replay at or below 5% | Share `INCONCLUSIVE`; do not lower δ or units to clear it | `NEEDS_INSTALL` numpy, scipy | Eyeballed benchmark averages | ~60 Python | Point-estimate pass/fail in `run_quality_benchmark.ts`, if it has one (`unverified`) | NOW |
| S13-06 ★ | Zero-failure and power floor | "30/30, so 100%" (Wilson 95% lower bound is 88.6%); gates that can never fire: 5 paired units give a minimum two-sided p of 0.0625 | Wilson interval; rule of three | Every rate prints `k/n [lo, hi]`. Detecting 90%→95% needs about 435 per arm (unpaired, 80% power, α=.05) | 0 bare percentages in digests | Intervals assume independence; cluster first | scipy | "All green" as proof | ~10 | Bare percentages | NOW |
| S13-07 | Adaptive-horizon deltas, stratified by `env`, hardware and toolchain | Simpson's paradox from host or repo mix shift; tiny-window noise | SQL | Query in §2: 1h to 90d, each against the prior equal window, `INSUFFICIENT_N` under 30 | 0 pooled deltas across differing hardware | Sparse strata; 30 is a display floor, not power | None | Manual trend claims | ~40 SQL | A dashboard | NOW |
| S13-08 ★ | Robust anomaly flags with a flat-baseline branch; unavailable counters are null plus reason | `MAD=0` makes z undefined and the alert silently never fires; blocked `perf` counters recorded as 0 (spark `perf_event_paranoid=4`) | Iglewicz–Hoaglin modified z, cutoff 3.5 | `0.6745*(x-med)/nullif(mad,0)`; emit `DEVIATION_FLAT_BASELINE` when `mad=0 AND x<>med` | Injected step on a constant series is flagged | Flat integer series may be noisy; require a minimum absolute change | None | None | ~15 SQL | Fixed thresholds | NOW |
| S13-09 ★ | Keep "as known then" apart from "as corrected", keyed by overlay epoch | `RETRACTS_ERROR` rewrites past quality; a new `overlay_epoch_uuid` restarts `logical_seq`, so cursor deltas are meaningless | Bitemporal modelling | Events are immutable; retraction is a new event; report both rates; never subtract cursors across epochs | Retraction latency and retracted-pass share reported | Two numbers confuse readers; lead with corrected | None | None | ~30 SQL | In-place updates of history | NOW |
| S13-10 | Burn-rate alerts with an event-count floor, first attempts only | Slow budget burn; retry-until-green hiding flakes; pages on one failure out of one | Google SRE Workbook multiwindow | 1h+5m at 14.4×, 6h+30m at 6×, 3d+6h at 1×; require n≥30; digest only at first | Under 1 false alert a week | Low volume mutes alerts; show muted count | Scheduled job | Raw failure counts | ~35 SQL | Nothing; add only after 30 days of data sets SLOs | NEXT |
| S13-11 | Survival and queue ages: Kaplan–Meier for TTLs; competing risks for holds and PRs; MTTD, MTTR, defect escape | Averaging only closed items (survivor bias); treating rejected or expired as censored biases approval time | `lifelines` (Aalen–Johansen) | Report open-item age p50/p90 now; fit curves at ≥50 events | Oldest open hold age; escape latency p50 | Escapes count only defects found; label as lower bound | `NEEDS_INSTALL` lifelines later | Mean time to close | ~15 now, ~40 later | Closed-only averages | NOW for ages; NEXT for curves |
| S13-12 | Change-point detection plus attribution labelled `CORRELATED_ONLY` | Small lasting shifts; blaming the nearest commit | Apache Otava (incubating, E-Divisive); CUSUM | List commit, dependency and directive changes between the points. Label `CAUSAL_CONFIRMED` only after revert/reapply on pinned hardware flips the metric | Injected 10% shift found within 10 points | False points on autocorrelated data | `NEEDS_INSTALL` Otava; ≥30 points per series | Narrative root-cause | ~40 | Hand-written change detector | DEFER_WITH_REASON: no series history yet; STL also needs two or more full cycles |
| S13-13 | Privacy, retention and learning-readiness audit | Paths, queries or secrets in telemetry; training on data that cannot support counterfactuals | Truth 2 allowlist sanitizer; off-policy evaluation literature | Closed `attrs` keys and canary-secret test; raw 180d (a 90d delta needs 180d), daily counts 400d; readiness query counts labelled decisions with candidates and propensity | 0 canary leaks; readiness reported monthly | Deterministic choices give no overlap, so off-policy estimates stay invalid | None | Prose privacy rule | ~30 | Separate scrubber; reuse `sanitizer.ts` (API `unverified`) | NOW for privacy; DEFER_WITH_REASON for ML/RL: no training in v1 and no added randomisation |

**Net complexity:** this mostly adds code (roughly 350–450 LOC plus tests, two Python libraries, DuckDB, one scheduled job), because there may be nothing to delete. It pays off only if the gate blocks real regressions and loss accounting finds real gaps. If after 90 days neither has happened, delete S13-10 to S13-12 and keep 01–06.

## Top 3 Concrete Schemas / Runnable Designs

### 1. Event envelope (`schemas/telemetry.schema.json`, not yet validated)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["schema","event_id","event_type","producer_id","boot_id","emit_seq","ts_event","env","toolchain_sha","hw_profile_sha","synthetic"],
  "properties": {
    "schema": {"const": "bp.telemetry/1"},
    "event_id": {"type": "string", "description": "hash(run_id, attempt, event_type), so re-sends dedupe"},
    "event_type": {"enum": ["run.started","run.finished","gate.verdict","hold.opened","hold.closed","fact.retracted","heartbeat"]},
    "producer_id": {"type": "string"},
    "boot_id": {"type": "string"},
    "emit_seq": {"type": "integer", "minimum": 1},
    "ts_event": {"type": "string", "format": "date-time"},
    "env": {"enum": ["dev","ci","bench","prod"]},
    "toolchain_sha": {"type": "string"},
    "hw_profile_sha": {"type": "string"},
    "overlay_cursor": {"type": ["object","null"], "additionalProperties": false,
      "required": ["epoch_uuid","logical_seq"],
      "properties": {"epoch_uuid": {"type": "string"}, "logical_seq": {"type": "integer"}}},
    "isolation_tier": {"type": ["string","null"]},
    "model_family": {"type": ["string","null"]},
    "run_id": {"type": ["string","null"]},
    "unit_id": {"type": ["string","null"], "description": "hashed task or repo; the resampling cluster"},
    "attempt": {"type": "integer", "minimum": 1},
    "deadline_s": {"type": ["integer","null"]},
    "outcome": {"enum": ["PASS","FAIL","UNKNOWN",null]},
    "duration_ms": {"type": ["number","null"], "description": "monotonic clock, never a difference of timestamps"},
    "attrs": {"type": "object", "additionalProperties": false,
      "properties": {"check_id": {"type": "string"}, "unavailable_reason": {"type": "string"}, "retracts_event_id": {"type": "string"}}},
    "synthetic": {"type": "boolean"}
  }
}
```

### 2. Views and deltas (`analytics/views.sql`)

Tested on DuckDB 2.0.1 (`machub`, synthetic data) with a shorter column list. The test rejected the torn line, deduped the repeat, found the one-event gap and marked unfinished runs `ABANDONED`.

```sql
CREATE VIEW lines AS SELECT line, filename FROM read_csv('telemetry/*.ndjson',
  columns={'line':'VARCHAR'}, delim=chr(1), quote='', escape='', header=false,
  auto_detect=false, filename=true);
CREATE VIEW rejected AS SELECT * FROM lines WHERE NOT json_valid(line);

CREATE VIEW ev AS
WITH j AS MATERIALIZED (SELECT line FROM lines WHERE json_valid(line)),
t AS (SELECT unnest(from_json(line, '{"event_id":"VARCHAR","event_type":"VARCHAR",
  "producer_id":"VARCHAR","boot_id":"VARCHAR","emit_seq":"BIGINT","ts_event":"TIMESTAMPTZ",
  "env":"VARCHAR","toolchain_sha":"VARCHAR","hw_profile_sha":"VARCHAR","run_id":"VARCHAR",
  "attempt":"INTEGER","outcome":"VARCHAR","duration_ms":"DOUBLE","synthetic":"BOOLEAN"}')) FROM j)
SELECT * FROM t QUALIFY row_number() OVER (PARTITION BY event_id ORDER BY ts_event)=1;

CREATE VIEW seq_gaps AS SELECT producer_id, boot_id,
  max(emit_seq)-min(emit_seq)+1-count(DISTINCT emit_seq) AS missing,
  min(emit_seq)-1 AS head_missing FROM ev GROUP BY ALL;

CREATE VIEW runs AS SELECT s.run_id, s.env, s.toolchain_sha, s.hw_profile_sha, s.ts_event AS started,
  CASE WHEN f.run_id IS NOT NULL THEN f.outcome
       WHEN s.ts_event < now()-INTERVAL 6 HOUR THEN 'ABANDONED' ELSE 'OPEN' END AS outcome
FROM ev s LEFT JOIN ev f ON f.run_id=s.run_id AND f.attempt=s.attempt AND f.event_type='run.finished'
WHERE s.event_type='run.started' AND NOT s.synthetic AND s.attempt=1;
-- attempt=1 was added after the test. 6h stands in for deadline_s.

WITH p AS (SELECT now() - INTERVAL 6 HOUR AS as_of),   -- matured cohorts only
h(horizon,w) AS (VALUES ('1h',INTERVAL 1 HOUR),('6h',INTERVAL 6 HOUR),('24h',INTERVAL 24 HOUR),
  ('7d',INTERVAL 7 DAY),('30d',INTERVAL 30 DAY),('90d',INTERVAL 90 DAY)),
a AS (SELECT horizon, env, hw_profile_sha, toolchain_sha,
  count(*) FILTER (started >= as_of-w) n_cur,
  count(*) FILTER (started >= as_of-w AND outcome='PASS') k_cur,
  count(*) FILTER (started <  as_of-w) n_prev,
  count(*) FILTER (started <  as_of-w AND outcome='PASS') k_prev
  FROM p, h, runs WHERE started < as_of AND started >= as_of-2*w GROUP BY ALL)
SELECT *, CASE WHEN least(n_cur,n_prev) < 30 THEN 'INSUFFICIENT_N'
  ELSE format('{:+.1f}pp', 100.0*(k_cur/n_cur - k_prev/n_prev)) END AS delta FROM a;
```

Grouping by `toolchain_sha` shows each toolchain separately. To measure the effect of a toolchain change, use the paired gate below.

### 3. Paired gate (`analytics/gate.py`)

Input is one difference per unit (candidate minus baseline, higher is better), after averaging repeats within the unit. The function was tested; the command-line wrapper was not.

```python
# /// script
# dependencies = ["numpy", "scipy"]
# ///
import json, sys, numpy as np
from scipy import stats

def gate(families, delta=0.02, alpha=0.05):
    names, ps, info = [], [], []
    for name, d in families.items():
        d = np.asarray(d, float)
        p = 1.0 if np.all(d == 0) else stats.permutation_test(
            (d,), np.mean, permutation_type='samples', n_resamples=20000,
            rng=np.random.default_rng(0)).pvalue
        lo, hi = (d[0], d[0]) if np.ptp(d) == 0 else stats.bootstrap(
            (d,), np.mean, method='percentile', n_resamples=10000,
            rng=np.random.default_rng(0)).confidence_interval
        names.append(name); ps.append(p); info.append((len(d), d.mean(), lo, hi))
    qs = stats.false_discovery_control(ps, method='by')   # valid under any dependence
    out = {}
    for n, q, (k, m, lo, hi) in zip(names, qs, info):
        v = ('INSUFFICIENT_UNITS' if k < 20 else
             'REGRESSION' if q <= alpha and m <= -delta else
             'NO_REGRESSION' if lo > -delta else 'INCONCLUSIVE')
        out[n] = dict(units=k, diff=float(m), ci=[float(lo), float(hi)], q=float(q), verdict=v)
    return out

if __name__ == "__main__":
    r = gate(json.load(sys.stdin)); print(json.dumps(r, indent=2))
    v = {x["verdict"] for x in r.values()}
    sys.exit(1 if "REGRESSION" in v else 2 if v - {"NO_REGRESSION"} else 0)
```

Run with `uv run analytics/gate.py < diffs.json`. Exit 0 is pass, 1 is regression, 2 is unknown.

On synthetic data:

| Input | Result |
|---|---|
| 40 units, real drop of about 0.10 | `REGRESSION` (q=0.0008) |
| 40 units, all zero differences | `NO_REGRESSION` |
| 5 units, drop of 0.5 | `INSUFFICIENT_UNITS` |
| 40 noisy units | `INCONCLUSIVE` |

Digest format, with illustrative values only:

```text
check        24h             7d               n     state
ingest pass  ▁▂▇▇▇ +1.2pp    INSUFFICIENT_N   64    OK
hold age p90 3.1d (open=4)                          CORRELATED_ONLY: toolchain change
telemetry    gaps=0 rejected=0 heartbeat=2h         OK
```

## Honest Caveats & Citations

**Not verified**
- Repo internals, existing emitters, table names and the sanitizer API.
- The Postgres snapshot, burn-rate SQL, Kaplan–Meier, Otava and the JSON Schema.
- Behaviour on `spark` or any Linux host.
- LOC figures are estimates.

**Known limits**
- DuckDB division and NaN behaviour depends on version and settings, so pin the version and keep `nullif`. The test also needed `pytz` to fetch timestamps into Python.
- Cross-host clocks skew. Use monotonic durations, and have the loader stamp `ts_ingest`; late arrival cannot be measured without it.
- NDJSON is read in full on each query. Compact to daily Parquet only once queries exceed a few seconds.
- With `perf_event_paranoid=4`, hardware counters on `spark` are likely unavailable to unprivileged runs. SIP limits DTrace on the Macs. Record `unavailable_reason`.
- Repeated looks at the same data inflate false positives. BY does not fix peeking. Evaluate the gate once per candidate at a preset unit count.

**Sources** (cited from background knowledge, not re-fetched)
- Google, *The Site Reliability Workbook*, "Alerting on SLOs".
- Benjamini & Hochberg 1995; Benjamini & Yekutieli 2001.
- Wang & Ramdas 2022, e-BH, an option if continuous monitoring is needed.
- Kalibera & Jones 2013, "Rigorous Benchmarking in Reasonable Time".
- Matteson & James 2014, E-Divisive; Daly et al. 2020, change-point detection in MongoDB CI.
- Iglewicz & Hoaglin 1993; Cleveland et al. 1990, STL.
- Dudík et al. 2011, doubly robust off-policy evaluation.
- [Apache Otava](https://otava.apache.org), [lifelines](https://lifelines.readthedocs.io), [SciPy stats](https://docs.scipy.org/doc/scipy/reference/stats.html), [DuckDB](https://duckdb.org/docs/).

## Adversarial Self-Check

**Gaming, fatigue and false confidence**

| Item | How it misleads | Guard |
|---|---|---|
| 01 | A valid schema with wrong SHAs | Derive SHAs in the emitter, never from the caller |
| 02 | A huge `deadline_s` hides hangs; skipping `run.started` removes the run | Cap deadlines; start events come from the wrapper, not the job |
| 03 | A green heartbeat while real emitters are dead | Also flag expected producers with no events |
| 04 | A stale snapshot read as current | Print snapshot time |
| 05 | Easy units, many runs per unit, or comparing a build with itself | Commit the unit list; cluster by unit; require differing artifact SHAs |
| 05 | A large δ turns everything into `NO_REGRESSION` | Review δ changes like code |
| 06 | Tight intervals on correlated samples | Cluster before computing |
| 07 | Slicing until one stratum looks good | Fixed strata; show all of them |
| 08, 10 | Alert fatigue | Digest only until 30 days of false-positive data |
| 09 | Quoting only the flattering rate | Always show both |
| 11 | Closing and reopening holds to reset age | Age from the first open |
| 12 | A commit list read as a root cause | `CORRELATED_ONLY` by default |
| 13 | An allowlisted free-text field leaks | No free-text values; canary test |

Telemetry written by the agent being measured can be forged. A verdict that gates a merge should be recomputed by CI from raw results.

**Already covered, according to the census:** receipts and 3× clean-clone replay, the `perf stat` gate, mutant zoo and holdouts, drift detection, trace sanitising, the override audit sink and lease expiry. This design consumes their outputs and does not rebuild them.

**Not worth building now:** Kafka or any streaming layer, a time-series database, OpenTelemetry collectors (S12's scope), Grafana, a custom anomaly model, deep-learning forecasting, bandits or RL, and Parquet compaction before file size calls for it.
