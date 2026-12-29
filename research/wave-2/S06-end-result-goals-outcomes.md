# S06 — End-Result Goals, Targets, Outcomes & Acceptance Specialist

- **Thesis:** Blueprint Forge proves what the code *is* (Truth 1–4), but nothing yet proves it is *the thing the user wanted*. The biggest quality leap is a machine-checked `Goal → … → Outcome Receipt` graph. A milestone counts as done only when a discriminating, fresh, goal-bound receipt exists. Unit tests, `exit 0` and `200` never count as sole proof.
- Most goal failures are not unmet targets. They are vacuous proofs, stale green receipts, moving baselines, unreachable targets, and metrics met by degenerate implementations. Items 04, 05, 09, 12–15 target those directly.
- The delivery vehicle is the existing overlay: a new `0003` migration, the existing reverse-transitive `UNION` taint machinery, the `receipt-truth-table.json` pattern, and Decision Cards. This needs no new host tools beyond `ajv`, installed via `bun add`.

## Master Proposal Table

| ID | Proposed Addition / Mechanism | Concrete Failure Class Caught | Upstream Tool / Repo / Standard | Exact Command / Harness / Workflow Design | Measurable Target Metric | Counter-Metric (Noise/FP/Gaming/Maint) | Cost/Host Prereq | Replaces Weak/Prose Check? | Tier |
|---|---|---|---|---|---|---|---|---|---|
| S06-01 | **Goal-Contract schema (JSON Schema 2020-12)**: North-Star, metric+unit, baseline (sha+host-bound), horizon, owner, `not_doing`, kill/pivot predicates, rollback trigger, paired counter-metric. | Goals written as prose with no number, unit, baseline or exit. | GQM (Basili 1994); JSON Schema 2020-12; OpenSLO as a naming model. | `bun run bin/bp-goal lint goals/*.yaml` (ajv + semantic lint). Schema in §3.1. | 100% of Directives carry a valid `goal_id`. 0 contracts with `TBD`/vacuous fields. | Placeholder-filling ("n/a", "improve"). Measure vacuous-token rate via lint. | `bun add ajv ajv-formats` (NEEDS_INSTALL). Runs on all hosts with bun 1.4–1.5. | Yes: prose "success criteria" in ROADMAP/AGENTS. | NOW |
| S06-02 | **Bidirectional Outcome Traceability Graph** in `bp_overlay` (`trace_node`/`trace_edge`). Typed edges, with the allowed-relation set enforced by a CHECK. Forward reach to a receipt and reverse reach to a goal both use recursive `UNION` CTEs. | Orphan implementation with no goal. Orphan goal with no live proof. "Decorative" tests citing no clause. | ISO/IEC/IEEE 15026-2 assurance cases; GSN Community Standard v3; prior art StrictDoc/Doorstop (`unverified` on details). | Migration + queries in §3.2. `psql -f` on spark/machub; embedded ephemeral PG on macbook (no `psql` there). | 0 orphans in either direction on `ACTIVE` goals. | Edge-spam (linking everything to a goal). Pair with S06-11 attribution audit and an edges-per-node cap. | Postgres 16 (spark/machub `psql`; tests already run live PG). | Yes: manual traceability tables in docs. | NOW |
| S06-03 | **Milestone-proof gate**: proof-class lattice `UNIT < EXIT_CODE < HTTP_STATUS < INTEGRATION < E2E_OUTCOME < LIVE_TELEMETRY`. The first three are banned as sole proof. A milestone needs ≥1 `E2E_OUTCOME` or `LIVE_TELEMETRY` receipt that is fresh, goal-bound and discriminating (S06-04). | "180 pass" or `200` offered as proof the goal is met. | Extends `schemas/receipt-truth-table.json` (existing). DSSE/in-toto for receipt envelopes (optional). | `bun run bin/bp-goal gate --milestone M-3 --json`. Returns `PASS\|FAIL\|UNKNOWN` plus an `observed:` field. Snippet in §3.3. | 0 milestones closed with only banned-class proof. | Receipt-stuffing with a cheap `E2E_OUTCOME` label. Needs a registry of approved proof commands. | Pure TS. | Yes: "tests pass" prose. | NOW |
| S06-04 | **Outcome-negation check ("vacuous-proof" detector).** Per milestone, keep a `negate.patch` that removes or no-ops the delivered capability. The proof must go RED on the negated worktree. | **Rare:** a proof that passes with the feature absent (asserts on setup, the wrong target, or a cached fixture). | Mutation-testing principle (Papadakis et al. 2019, "Mutation Testing Advances"). Reuses the repo's own mutant zoo. Stryker/mutmut/cargo-mutants are MISSING everywhere, so hand-rolled. | `git worktree add ../bf-negate-M3 HEAD && git -C ../bf-negate-M3 apply negate.patch && <proof cmd>`; require non-zero. Remove the worktree after. | Negation-RED rate = 100% of gated milestones. | Maintenance of patches that rot as code moves. Rot-detect: patch must still apply at HEAD, else the gate goes `UNKNOWN`, not `PASS`. | git worktrees only. Any host. | New. | NOW |
| S06-05 | **Null-policy baseline (Goodhart probe).** Run each target metric against degenerate implementations (empty, constant, copy-of-baseline, random). The target must beat the best null by a declared margin. | **Rare:** metric met by a trivial or gaming implementation (e.g. benchmark rewards high recall; "return everything" scores 1.0). | Manheim & Garrabrant 2018, "Categorizing Variants of Goodhart's Law" (arXiv 1803.04585). Skalse et al. 2022, reward hacking. Krakovna et al. specification-gaming list. | Extend `benchmarks/run_quality_benchmark.ts` with `--policy null:{empty,const,echo,random}`. Output `best_null_score`. | `target − best_null ≥ margin` for every goal metric. | A null set too weak (false confidence) or too strong (blocks legitimate goals). Review the null set per goal. | Pure TS. | Yes: "benchmark beats market" assertion. | NOW |
| S06-06 | **Paired counter-metric enforcement.** The contract must name a counter-metric with direction and guard threshold. A goal is `ACHIEVED` only if the primary hit **and** the counter stayed in bounds. | One-sided optimisation, e.g. higher recall with unbounded token or latency cost. | `paired-metrics` skill (local). SRE Workbook error-budget policy. Kohavi et al., guardrail metrics. | `bp-goal gate` evaluates both from the same receipt. A missing counter is `FAIL`. | 100% of goals have a counter. 0 achieved with counter breached. | Counter-metric choice gamed to be loose. Require the counter to be inherited from a shared catalogue. | None. | Yes. | NOW |
| S06-07 | **Pareto-frontier resolver on Decision Cards.** For goal-conflict options, compute the non-dominated set over normalised metric vectors, with ε-dominance and hard constraints as lexicographic tiers. The card shows the frontier and why each dominated option was dropped. | Silent weighted-sum trade-offs. Dominated options offered. Incomparable units summed. | Deb et al. 2002 (NSGA-II) for dominance. Laumanns et al. 2002 (ε-dominance). Python `paretoset` only as an oracle for tests (`unverified` on pin). | New `packages/decision-cards/src/pareto.ts`. `renderer.ts` consumes `frontier[]`. Test against `paretoset` where installed. | 0 dominated options rendered. Frontier equals oracle on a 1,000-case property test. | Frontier explosion (>7 options) makes the card unreadable. Cap with ε-grid and show "N more". | Pure TS. | New. | NOW |
| S06-08 | **`GOAL_REGRESSED` watch.** An append-only receipt ledger keyed `(goal_id, commit)`. A regression beyond tolerance on the primary metric, or a counter breach on two consecutive receipts, flips goal state. Taint propagates to dependent milestones through the existing reverse-transitive CTE. | Tests stay green while the outcome silently degrades. | Existing `RETRACTS_ERROR`/taint-inheritance pattern. Significance testing is out of scope (S13). | Query in §3.2 (`regress_propagate`). Run on each ingest and on a Spark `systemd` timer. | Detection latency ≤ 1 receipt cycle. 100% of dependents tainted (test with a planted regression). | Flapping from noisy metrics. Two-consecutive rule plus a tolerance band. S13 owns real statistics. | PG + timer on spark. | Yes: manual dashboard glance. | NOW |
| S06-09 | **Receipt freshness / assumption-invalidated staleness.** Each receipt has `fresh_until` and `expected_dep_shas`. A change to a dep sha, assumption or baseline demotes the receipt to `STALE`. | **Rare:** a green receipt for a goal whose assumption has since changed. | Existing cross-plane CAS (`expected_dep_shas`, `logical_seq`). SLSA/in-toto "subject digest" idea. | `UPDATE … SET verdict='STALE'` via the reach CTE when a trace node's `content_sha` changes. | 0 `PASS` receipts with a stale dep sha (invariant test). | Over-invalidation causes re-proof fatigue. Scope deps narrowly (clause-level, not repo-level). | PG. | Yes: "re-run before release". | NEXT |
| S06-10 | **Assumption register with falsifiers.** Every assumption needs an observable falsifier, a check-by date and an owner. Unfalsifiable assumptions are rejected. A falsified assumption taints its downstream directives. | Plans resting on untested beliefs. Assumptions that can never be wrong. | Popper (falsifiability). Riskiest-assumption testing (lean practice, `unverified` as a formal standard). | `assumption` node kind plus `falsifier_cmd`. `bp-goal assumptions --due`. | 100% of assumptions have an executable falsifier. 0 overdue. | Trivial falsifiers ("true"). Lint for non-discriminating commands via the S06-04 pattern. | None. | New. | NEXT |
| S06-11 | **Scope-drift / gold-plating detector.** For each PR, compute the unattributed delta: changed symbols or lines with no path to a Directive. Hits on `not_doing` globs or keywords block the PR. `enabler` directives are allowed under a cap. | Gold-plating. Work outside the goal. "Not Doing" items sneaking back. | `git diff --numstat`. TS compiler API for symbols. scip-clang is MISSING, so no SCIP dependency. | `bp-goal drift --base origin/main --head HEAD`. Reports `unattributed_ratio` and `not_doing_hits`. | Unattributed ratio ≤ 10% per PR. 0 `not_doing` hits. | False positives on legitimate refactors. `enabler` directive type with an explicit cap and review. | Pure TS. | Yes: reviewer judgement. | NEXT |
| S06-12 | **Executable kill/pivot/rollback predicates with a dead-man switch.** Predicates are evaluated over receipts on a timer. Missing telemetry past a grace period counts as a breach. A breach forces a `KILL_DUE` Decision Card. | **Rare:** kill criteria never fire because the metric source died. | Basecamp Shape Up "circuit breaker" (`unverified` as formal spec). SRE error-budget policy. | `bp-goal evaluate --due` on a `systemd` timer. Receipt age greater than `max_silence` yields `UNKNOWN→BREACH`. | 100% of active goals evaluated per cycle. 0 silent-source goals. | Alert fatigue. One consolidated card per goal, with dedup and an escalation ladder. | spark timer. | Yes: "review quarterly". | NEXT |
| S06-13 | **Decomposition arithmetic check.** Child targets must compose to the parent via a declared function (`sum`, `product`, `min`, `weighted`). The check proves the parent target is attainable when all children hit theirs. | **Rare:** every child is green but the parent is unattainable (composition error, overlapping children, missing MECE branch). | GQM decomposition. OKR tree practice (`unverified` as standard). | `bp-goal decompose --check G-1`. Pure interval arithmetic over child targets. | 0 trees where `f(children_targets) < parent_target`. | Over-specified compose functions that are wrong but pass. Pair with a live parent receipt (S06-03). | Pure TS. | New. | NEXT |
| S06-14 | **Baseline integrity**: the baseline is pinned to `(commit, host fingerprint, tool versions, data hash)` and frozen by hash. Re-measure on a different host class is rejected. | **Rare:** baseline moved after the fact, or captured on a different architecture or thermal state (macbook 128B cacheline/16K page vs spark). | Benchmarking hygiene. `hyperfine` is MISSING. Use `bun`-native timing. | `bp-goal baseline freeze --goal G-2`. Writes `{host,uname,sha,data_sha}`. The gate compares fingerprints. | 0 goal comparisons across mismatched host classes. | Baseline drift due to OS updates. Re-freeze requires a Decision Card. | Any host. Perf-counter baselines are blocked on spark by `perf_event_paranoid=4` (NEEDS_PRIV). | Yes: "baseline is X" prose. | NEXT |
| S06-15 | **Ceiling / feasibility pre-check.** Before work starts, compute the best achievable score (oracle labels, perfect-retrieval upper bound) and require `target ≤ ceiling × (1−ε)`. | **Rare:** a target above the noise or label ceiling can never be proven. | Benchmark ceiling analysis. Label noise (Northcutt et al. 2021, "Pervasive Label Errors", `unverified` details). | `bench --policy oracle`. The gate fails the contract if the target exceeds the ceiling. | 0 contracts with `target > ceiling`. | A mis-specified oracle gives false feasibility. Pair with the null-policy floor (S06-05). | Pure TS. | New. | DEFER_WITH_REASON: needs labelled goal data first. |

## Top 3 Concrete Schemas / Runnable Designs

### 3.1 Goal-Contract (S06-01, S06-06, S06-12, S06-14)

```yaml
# goals/G-001.yaml
goal_id: G-001
north_star: "Agents answer repo questions grounded in verified facts"
owner: carter
horizon: { start: 2026-12-29, end: 2027-03-31 }
target:
  metric: grounded_answer_rate
  unit: ratio            # ratio | ms | count | usd
  direction: up
  value: 0.92
baseline:
  value: 0.71
  measured_at: { commit: 45a23d0, host_class: spark-aarch64, data_sha: "sha256:…" }
counter_metric:           # required (S06-06)
  metric: p95_latency_ms
  direction: down
  guard: { max: 800 }
not_doing: ["multi-tenant billing", "new retriever backend"]
kill:  { predicate: "target_gap_closed < 0.25 AND elapsed_frac > 0.6", max_silence: P7D }
pivot: { predicate: "counter_breached_consecutive >= 2" }
rollback_trigger: { predicate: "state == 'GOAL_REGRESSED'", action: "open_decision_card" }
assumptions: [A-001, A-002]
```

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "bp://schemas/goal-contract.json",
  "type": "object",
  "required": ["goal_id","north_star","owner","horizon","target","baseline","counter_metric","not_doing","kill","rollback_trigger"],
  "properties": {
    "goal_id": {"pattern": "^G-[0-9]{3,}$"},
    "north_star": {"type": "string", "minLength": 20},
    "target": {"type": "object", "required": ["metric","unit","direction","value"],
      "properties": {"unit": {"enum": ["ratio","ms","count","usd"]}, "direction": {"enum": ["up","down"]}}},
    "baseline": {"type": "object", "required": ["value","measured_at"]},
    "counter_metric": {"type": "object", "required": ["metric","direction","guard"]},
    "not_doing": {"type": "array", "minItems": 1, "items": {"type": "string"}},
    "kill": {"type": "object", "required": ["predicate","max_silence"]}
  },
  "additionalProperties": false
}
```

The semantic lint (beyond the schema) rejects `TBD`/`n/a` values. It also rejects a `target.value` that is not strictly better than `baseline.value` in the stated direction, and it requires a parseable kill predicate.

### 3.2 Traceability graph and regression propagation (S06-02, S06-08, S06-09)

Table and column names are **proposed**. Alignment with `migrations/overlay/0001/0002` is `unverified`, because the repo is not present on this host (see §4).

```sql
-- migrations/overlay/0003_goal_outcome_graph.sql  (proposed)
CREATE TABLE bp_overlay.trace_node (
  node_id     text PRIMARY KEY,
  kind        text NOT NULL CHECK (kind IN
    ('goal','assumption','directive','clause','impl','test','mutant','e2e','telemetry','receipt')),
  content_sha text NOT NULL,
  state       text NOT NULL DEFAULT 'ACTIVE'
);
CREATE TABLE bp_overlay.trace_edge (
  src text NOT NULL REFERENCES bp_overlay.trace_node,
  dst text NOT NULL REFERENCES bp_overlay.trace_node,
  rel text NOT NULL CHECK (rel IN
    ('ASSUMES','DIRECTS','SPECIFIES','IMPLEMENTED_BY','TESTED_BY','MUTATED_BY','PROVEN_BY','OBSERVED_BY','RECEIPTED_BY')),
  PRIMARY KEY (src, dst, rel)
);
CREATE TABLE bp_overlay.outcome_receipt (
  node_id        text PRIMARY KEY REFERENCES bp_overlay.trace_node,
  goal_id        text NOT NULL,
  proof_class    text NOT NULL CHECK (proof_class IN
    ('UNIT','EXIT_CODE','HTTP_STATUS','INTEGRATION','E2E_OUTCOME','LIVE_TELEMETRY')),
  verdict        text NOT NULL CHECK (verdict IN ('PASS','FAIL','UNKNOWN','STALE')),
  negation_red   boolean NOT NULL DEFAULT false,          -- S06-04
  metric_value   double precision,
  counter_value  double precision,
  fresh_until    timestamptz NOT NULL,
  observed       text NOT NULL                            -- raw proof, never "200"/"exit 0" alone
);

-- Goals with no fresh, discriminating, non-banned proof (S06-02/03)
WITH RECURSIVE reach(goal, cur) AS (
  SELECT node_id, node_id FROM bp_overlay.trace_node WHERE kind='goal' AND state='ACTIVE'
  UNION
  SELECT r.goal, e.dst FROM reach r JOIN bp_overlay.trace_edge e ON e.src = r.cur
)
SELECT g.node_id AS goal_without_live_proof
FROM bp_overlay.trace_node g
WHERE g.kind='goal' AND g.state='ACTIVE' AND NOT EXISTS (
  SELECT 1 FROM reach r
  JOIN bp_overlay.outcome_receipt o ON o.node_id = r.cur
  WHERE r.goal = g.node_id AND o.verdict='PASS' AND o.negation_red
    AND o.proof_class IN ('E2E_OUTCOME','LIVE_TELEMETRY') AND o.fresh_until > now());

-- Reverse orphans: impl/test nodes with no path up to any goal
WITH RECURSIVE up(leaf, cur) AS (
  SELECT node_id, node_id FROM bp_overlay.trace_node WHERE kind IN ('impl','test')
  UNION
  SELECT u.leaf, e.src FROM up u JOIN bp_overlay.trace_edge e ON e.dst = u.cur
)
SELECT n.node_id AS orphan FROM bp_overlay.trace_node n
WHERE n.kind IN ('impl','test') AND NOT EXISTS (
  SELECT 1 FROM up u JOIN bp_overlay.trace_node g ON g.node_id=u.cur AND g.kind='goal'
  WHERE u.leaf = n.node_id);

-- GOAL_REGRESSED propagation (S06-08): demote dependent receipts
WITH RECURSIVE down(cur) AS (
  SELECT $1::text
  UNION
  SELECT e.dst FROM down d JOIN bp_overlay.trace_edge e ON e.src = d.cur
)
UPDATE bp_overlay.outcome_receipt o SET verdict='STALE'
WHERE o.node_id IN (SELECT cur FROM down) AND o.verdict='PASS';
```

`UNION` rather than `UNION ALL` dedups `(goal, cur)` pairs, so recursion terminates on cyclic graphs. The reverse-transitive taint design already relies on this.

### 3.3 Milestone-proof gate and outcome-negation harness (S06-03, S06-04)

```ts
// bin/bp-goal gate  (design sketch, pure TS)
type Proof = 'UNIT'|'EXIT_CODE'|'HTTP_STATUS'|'INTEGRATION'|'E2E_OUTCOME'|'LIVE_TELEMETRY';
const BANNED_SOLE: ReadonlySet<Proof> = new Set(['UNIT','EXIT_CODE','HTTP_STATUS']);
const STRONG: ReadonlySet<Proof> = new Set(['E2E_OUTCOME','LIVE_TELEMETRY']);
interface Receipt { proof_class: Proof; verdict: string; negation_red: boolean;
  fresh_until: Date; observed: string; metric?: number; counter?: number }
interface Goal { target: number; dir: 'up'|'down'; counterGuardMax?: number }

export function gate(rs: Receipt[], goal: Goal, now = new Date()) {
  const live = rs.filter(r => r.verdict === 'PASS' && r.fresh_until > now);
  const strong = live.filter(r => STRONG.has(r.proof_class) && r.negation_red);
  if (strong.length === 0) {
    const onlyBanned = live.length > 0 && live.every(r => BANNED_SOLE.has(r.proof_class));
    return { verdict: onlyBanned ? 'FAIL' : 'UNKNOWN',
             observed: `no fresh discriminating E2E/telemetry receipt (${live.length} live, banned-only=${onlyBanned})` };
  }
  const r = strong[0];
  const hit = goal.dir === 'up' ? (r.metric ?? -Infinity) >= goal.target : (r.metric ?? Infinity) <= goal.target;
  const counterOk = goal.counterGuardMax === undefined || (r.counter ?? Infinity) <= goal.counterGuardMax;
  return { verdict: hit && counterOk ? 'PASS' : 'FAIL',
           observed: `metric=${r.metric} target=${goal.target} counter=${r.counter} guardMax=${goal.counterGuardMax}` };
}
```

```bash
# Outcome-negation (S06-04): the proof must go RED when the capability is removed
WT=/home/cjspark/dev/../dev/bf-negate-M3   # absolute path; remove after (destructive-ops rule)
git -C ~/dev/blueprint-forge worktree add "$WT" HEAD
git -C "$WT" apply goals/negations/M-3.negate.patch || { echo "UNKNOWN: patch rot"; exit 3; }
if (cd "$WT" && bun test tests/e2e-m3.test.ts); then echo "FAIL: vacuous proof (green with feature absent)"; RC=1; else echo "PASS: negation RED"; RC=0; fi
git -C ~/dev/blueprint-forge worktree remove --force "$WT"   # ls + confirm clean first
exit $RC
```

Host mapping:
- Bun 1.4–1.5 and git exist on all three reachable hosts.
- Postgres tests run on spark and machub. The macbook has no `psql`, so use the repo's ephemeral PG path (`unverified` how it launches there).
- `ajv` is `NEEDS_INSTALL`.
- `nova-win` is unreachable. Nothing here depends on it.

## 4. Honest Caveats & Citations

- **Repo not inspected.** `~/dev/blueprint-forge` does not exist on this host (spark, `/home/cjspark/dev` has no such directory). All "already covered" statements rest on the W1-A census only. Concrete table names, the `receipt-truth-table.json` shape and the `card.ts` fields are `unverified`. Reconcile the proposed DDL with `migrations/overlay/0001/0002` before merging.
- **Not run.** No design above has been executed, and the SQL has not been run against Postgres. Treat all targets as proposals.
- **Fleet limits that bind this domain:**
  - Linux `perf_event_paranoid=4` on spark blocks unprivileged `perf` counters. Perf-based goal baselines need a sysctl change (NEEDS_PRIV), and I did not verify one is acceptable.
  - `unprivileged_bpf_disabled=2` blocks unprivileged `bpftrace`, so BPF-sourced telemetry for outcome receipts is root-only.
  - `/dev/kvm` is `crw-rw----` for `root:kvm`. The W1-B probe shows an open failure for the current user, so VM-based E2E proofs are unavailable unless added to the `kvm` group.
  - macOS SIP is enabled on macbook and machub, so `dtrace`/`xctrace` are limited for live-telemetry proofs there.
  - `scip-clang` is MISSING everywhere (and has a known no-PCH requirement), so S06-11 avoids SCIP.
  - Stryker, mutmut, cargo-mutants, hyperfine, z3 and OPA are MISSING. Everything here is hand-rolled TS or git.
  - `nova-win` is unreachable, and Windows toolchain details are `unverified`.
- **Citations (real; cited from memory, not re-fetched this session):**
  - Basili et al., "The Goal Question Metric Approach" (1994).
  - Manheim & Garrabrant, "Categorizing Variants of Goodhart's Law" (arXiv 1803.04585, 2018).
  - Strathern 1997 and Campbell 1979, on metric corruption.
  - Skalse et al., "Defining and Characterizing Reward Hacking" (2022).
  - Krakovna et al., DeepMind specification-gaming examples list.
  - Deb et al., NSGA-II (2002).
  - Laumanns et al., ε-dominance (2002).
  - Papadakis et al., "Mutation Testing Advances" (2019).
  - ISO/IEC/IEEE 15026-2:2022 and the GSN Community Standard (SCSC).
  - in-toto/DSSE specs.
  - OpenSLO.
  - Google SRE Workbook, error-budget policy.
  - Kohavi, Tang & Xu, *Trustworthy Online Controlled Experiments* (guardrail metrics).
  - JSON Schema 2020-12.
  - PostgreSQL `WITH RECURSIVE` documentation.
  - Northcutt et al., "Pervasive Label Errors in Test Sets" (2021).
  - Items marked `unverified` above (Shape Up circuit breaker, riskiest-assumption testing, StrictDoc/Doorstop specifics) are informal practices or unchecked details, not standards I confirmed.
- **Scope boundaries.** Statistical rigour for regression and noise (S13) and E2E runner design (S09) are out of scope. S06 only consumes their receipts.

## 5. Adversarial Self-Check

**How each item could be gamed, fatigue people, or give false confidence**
- **01 (schema):** valid-but-meaningless contracts. The semantic lint catches only known placeholders. A wrong but plausible baseline passes (S06-14 narrows this).
- **02 (graph):** edges are cheap, so an agent can link every impl to a goal. S06-11 attribution and an edge-cap ratio audit are the only defence. Without them, the graph measures link hygiene, not truth.
- **03 (gate):** labelling a weak test `E2E_OUTCOME`. Mitigation is a registry of approved proof commands plus S06-04. Residual risk is real.
- **04 (negation):** a `negate.patch` that removes too much makes any proof go RED, which is trivially satisfied. Review the patch for minimality. Rot-prone, hence the `UNKNOWN` on failed apply.
- **05 (null policy):** only as good as the null set. A clever degenerate implementation outside the set slips through. It is not a proof of non-gaming.
- **06–07 (counter-metric, Pareto):** loose guards, or normalisation chosen to favour the preferred option. The frontier is only as honest as the declared metric vectors.
- **08 (`GOAL_REGRESSED`):** noisy metrics cause flapping. The two-consecutive rule delays real detection by one cycle. Real significance testing is S13's job.
- **09 (staleness):** over-narrow dep sets miss real invalidations. Over-broad sets cause re-proof fatigue.
- **10 (assumptions):** trivially true falsifiers.
- **11 (drift):** refactors flagged as drift. The `enabler` escape hatch is itself gameable, hence the cap.
- **12 (kill predicates):** dead-man switch can page on planned maintenance, so it needs a maintenance window field. Kill predicates written to never fire are not detectable mechanically.
- **13–15:** these rely on correctly declared compose functions, hardware fingerprints and oracles. A wrong declaration passes cleanly.
- **Cross-cutting false confidence:** the whole stack assumes the live-telemetry source is itself truthful. If that source is gamed or misconfigured, every upstream check is green and wrong. No item here validates the metric source. Candidate gap for S13.
- **Alert fatigue:** items 08, 09, 10 and 12 all emit cards. Without a single consolidated per-goal card and dedup, volume will train people to ignore them.

**Already covered, or not worth building**
- **Existing and reused:** `receipt-truth-table.json` (extend it, not a replacement). Decision Cards (add the frontier). Reverse-transitive `UNION` taint, CAS and `expected_dep_shas` (reused in 08/09). The mutant zoo and pristine-code rejection (reused in 04). `benchmarks/run_quality_benchmark.ts` (extended in 05). I did not find, from the census alone, any existing goal, outcome or kill-criteria concept. That is `unverified`, since I could not grep the source.
- **Not worth building:**
  - A general OKR product or UI.
  - Formal GSN tooling, since the typed graph with CHECK-enforced edges gives the same obligations at lower cost.
  - A custom mutation-testing engine. Per-milestone negation is cheaper and aimed at the actual failure.
  - A weighted-sum "goal score". It hides the trade-offs the Pareto card is meant to expose.
  - SCIP-based attribution, which is blocked on `scip-clang` and not needed for the PR-level ratio.
- **Deferred with reason:** S06-15 needs labelled ground-truth data per goal, which does not exist yet.
