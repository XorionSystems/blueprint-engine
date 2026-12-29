# S07 — Automations, Continuous Loops, Orchestration & Self-Healing Specialist

**Thesis:** The biggest leap is one Postgres job ledger where a worker's result and its fencing check commit in the same overlay transaction, so a stale, duplicate or replayed run cannot write trusted state.
Every loop must also prove it did real work: a planted canary, an expected item count and a tool identity. Exit 0 with nothing checked is `UNKNOWN`.
Build these two before any self-healing; an autonomous loop on an unproven substrate multiplies bad facts and bot noise.

## Master Proposal Table

All metrics are targets, not measurements. `spark` is the proposed loop host. New code is marked `NEEDS_BUILD`.

| ID | Proposed Addition / Mechanism | Concrete Failure Class Caught | Upstream Tool / Repo / Standard | Exact Command / Harness / Workflow Design | Measurable Target Metric | Counter-Metric (Noise/FP/Gaming/Maint) | Cost/Host Prereq | Replaces Weak/Prose Check? | Tier |
|---|---|---|---|---|---|---|---|---|---|
| S07-01 | Fenced job ledger: DB-time leases, monotonic fence, fence check and result write in one transaction. **Rare:** `now()` is frozen at transaction start, so a lease check can pass after expiry | Zombie worker overwrites newer results after a sleep or stall | Postgres `SKIP LOCKED`; Kleppmann on fencing | Design 1; test: stall A, reap, let B finish, resume A | 0 stale commits in 1,000 forced-expiry trials | Reaped-while-alive rate <1%; lengthening leases hides stalls | spark Postgres 16; `NEEDS_BUILD` | Extends inline lease expiry (its scope is `unverified`) | NOW |
| S07-02 | Input identity = source SHAs + config + **toolchain fingerprint** + extractor version; single-flight per target. **Rare:** A→B→A revert is skipped if dedupe matches any past run | Cache reuse across Apple clang 16 (machub) and 21 (laptop); duplicate runs; reverted state never recomputed | Bazel action-key model | `flight_key` = tenant/kind/target; dedupe only against the latest job for that key | 0 duplicate concurrent runs; 100% of results carry a fingerprint | Recompute spike on each toolchain upgrade; track cache-hit rate | None; `NEEDS_BUILD` | Extends `expected_dep_shas` CAS | NOW |
| S07-03 | **Rare:** commit-order gap guard. A consumer reading `seq > last_seen` permanently skips a lower sequence number that commits later | Lost ingest or retraction events with no error | Postgres sequence semantics; transactional outbox | Insert the job in the same transaction as the source change; consume by row state, never by high-water mark | 0 lost events under 100 concurrent writers with random commit delays | Outbox bloat; watch dead tuples and oldest transaction age | Overlay DB | Audits `logical_seq` use (allocation method `unverified`) | NOW |
| S07-04 | Failure taxonomy, capped full-jitter backoff, DLQ. **Rare:** count the attempt at claim, so a job that OOM-kills its worker still reaches the limit | Poison pill crash-loops forever; retry storms; permanent errors retried | AWS "Exponential Backoff and Jitter" | `transient` retries (max 5, cap 15 min); `permanent` or `tool_missing` goes straight to `dead`; same signature on 3 inputs opens the kind's breaker | No job exceeds `max_attempts`; poison isolated in <30 min | DLQ age and depth; relabelling errors `transient` to keep the DLQ empty | None | Yes: ad hoc retry prose | NOW |
| S07-05 | Deterministic replay bundle that revalidates before writing. **Rare:** a DLQ replay applies an old result to a changed world | Unreproducible failures; stale replay resurrects a retracted fact | Temporal replay concept (not the product) | Store input, SHAs, seed, fingerprint, image digest; replay defaults to dry-run and rechecks CAS and retractions | ≥95% of dead jobs reproduce; 0 replay writes against changed deps | Artifact storage; nondeterminism rate per kind | Content-addressed directory; `NEEDS_BUILD` | New | NEXT |
| S07-06 | Budgets, breakers, kill switch: wall time, CPU, RAM, tasks, tokens, API spend, retries, open draft PRs | Runaway loop, spend burn, host starvation, PR flood | systemd resource control; SRE overload handling | cgroup scope per job; reserve spend before each call, settle after; claim query reads the switch; missing budget row = deny | Halt stops new claims in <5 s and running jobs in <60 s; 0 spend over cap | Legitimate jobs killed; cap raises without a ledger entry | spark; user cgroup delegation `unverified`; paid APIs need Carter's yes | Yes: "don't overspend" prose | NOW |
| S07-07 | Reserved `S1`/retraction lane with its own worker; bulk ageing. **Rare:** latest-wins coalescing silently drops a retraction | Retraction stuck behind nightly fuzzing; retraction deduped away | Priority queues; SRE criticality classes | One worker claims lane 0 only; each retraction gets a unique `flight_key` | p99 retraction start <10 s under 10,000 queued bulk jobs; bulk wait <24 h | Everything labelled emergency; allow only listed kinds in lane 0 | One extra worker | New | NOW |
| S07-08 | Deadman: expected cadence, minimum items, planted canary, auth and clock-skew probe, watchdog on a second host | Green 0-item runs; expired auth returning empty lists; cron missed while asleep; **partial** corpus with plausible count | Healthchecks-style deadman | Design 3; watchdog on machub reads spark's ledger | Silence detected within cadence + 15 min; 100% of injected empty runs flagged | Canary-only special-casing; rotate canaries; false alerts in maintenance | machub awake; Healthchecks.io optional (external) | Yes: replaces exit-code success | NOW |
| S07-09 | **Rare:** causal-chain guard on self-triggering loops | Bot PR triggers ingest, which files another bot PR, indefinitely | Event causation IDs | Carry `cause_id` and `depth`; refuse depth >3 or a repeated `(kind, finding signature)` in one chain | 0 chains deeper than 3; 0 duplicate open bot PRs per signature | Legitimate cascades truncated; surface refusals | Ledger only | New | NOW |
| S07-10 | Promotion ladder: shadow → dry-run → canary → on, with automatic demotion | New automation corrupts overlay or spams on day one | SRE canarying | Manifest `mode`; shadow writes to `bp_ops.shadow_result`, never overlay; canary on one repo | ≥20 non-empty shadow runs and ≥14 days, 0 unexplained diffs before promotion | Padding with trivial runs; require one seeded-defect detection | Extra compute | Yes: "test before enabling" | NEXT |
| S07-11 | Root-cause DAG alert coalescing. **Rare:** an independent second fault hides under a suppressed parent | 200 taint alerts from one bad fact | Alertmanager grouping and inhibition | Group by nearest failed ancestor through the existing reverse-dependency closure; on parent clear, re-evaluate every child | ≤1 open item per root; 0 children still failing but unreported after clear | Suppressed-child count and age; over-broad roots | Overlay DB | Reuses taint propagation | NEXT |
| S07-12 | Schema-validated automation catalog (event, nightly, weekly, demand) with owner, budget, cadence, undo | Orphan cron jobs, no budget, no deadman, irreversible action | systemd timers (`Persistent=true`) | Design 2; CI rejects an entry missing any required field | 100% of running kinds are in the catalog | Boilerplate budgets copied without measurement | spark `loginctl enable-linger`; `NEEDS_BUILD` | Yes: prose runbooks | NOW |
| S07-13 | Demand-driven Fetch/Research tickets | Grounding gaps filled by guesswork or refetched repeatedly | Existing `S2` broker; RFC 9111 validators | Query miss or provisional hold opens a ticket keyed by normalized question; per-day cap, TTL; result enters as provisional | Duplicate fetch <5%; ≥80% closed within TTL | Ticket spam from one caller; closing with low-grade sources | API spend; fetched text is data, never instruction | Extends provisional holds | NEXT |
| S07-14 | Bounded self-healing: auto-bisect and auto-shrink. **Rare:** shrinking slips to a different bug; flaky bisect blames an innocent commit | Slow localization; wrong culprit; wrong minimal repro | `git bisect run`; fast-check; libFuzzer `-minimize_crash=1` | Predicate matches the failure signature; endpoints must agree 5/5; exit 125 for unbuildable or other failure; disposable worktree | ≥90% correct culprit on seeded regressions | Over-narrow signatures give no result; report inconclusive | Linux clang `NEEDS_INSTALL` for libFuzzer | New | NEXT |
| S07-15 | Draft PRs for escaped defects and CVEs: add defect to the mutant zoo | Same defect class escapes twice; unnoticed vulnerable dependency | OSV-Scanner | Nightly scan; PR needs a test that fails before the fix and passes after; draft only, cap 3 open | 100% of confirmed escapes gain a killing mutant; median CVE draft <24 h | Unreachable-CVE noise; tautological tests | `osv-scanner` `NEEDS_INSTALL`; GitHub remote `unverified` | Yes: "remember to add a test" | NEXT |
| S07-16 | Hash-chained audit ledger of every claim, commit, breaker, promotion, switch change | Untraceable bot writes; silent history edits | Certificate Transparency style hash chain | One serialized appender; `hash = sha256(prev ∥ canonical_row)`; role has `INSERT` only; head copied to machub daily | 100% of overlay writes map to a job and fence; chain verifies nightly | Appender contention; payload secrets (store digests only) | Overlay DB | Extends override audit sink | NOW |

## Top 3 Concrete Schemas / Runnable Designs

### 1. Fenced ledger (S07-01/02/04/07), `NEEDS_BUILD`

Not run. It belongs in the overlay database so fence and write are atomic. Check `0002_operational_tables.sql` first and extend any overlapping table. `bp_fact_index` is outside this transaction, so its writes must stay idempotent and rebuildable.

```sql
CREATE SCHEMA bp_ops;
CREATE SEQUENCE bp_ops.fence_seq;

CREATE TABLE bp_ops.switch (scope text PRIMARY KEY, halted boolean NOT NULL);  -- '*' or kind

CREATE TABLE bp_ops.job (
  job_id       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  kind         text NOT NULL,
  flight_key   text NOT NULL,          -- retractions: unique per event, never coalesced
  input_hash   text NOT NULL,
  input        jsonb NOT NULL,
  caps         text[] NOT NULL DEFAULT '{}',  -- e.g. {clang,perf}
  lane         smallint NOT NULL DEFAULT 1 CHECK (lane IN (0,1,2)),
  state        text NOT NULL DEFAULT 'ready'
               CHECK (state IN ('ready','leased','done','dead','superseded')),
  attempts     int NOT NULL DEFAULT 0,
  max_attempts int NOT NULL DEFAULT 5,
  fence        bigint,
  run_after    timestamptz NOT NULL DEFAULT clock_timestamp(),
  lease_until  timestamptz,
  cause_id     bigint REFERENCES bp_ops.job,
  depth        smallint NOT NULL DEFAULT 0 CHECK (depth <= 3)
);
CREATE UNIQUE INDEX one_ready  ON bp_ops.job (flight_key) WHERE state = 'ready';
CREATE UNIQUE INDEX one_leased ON bp_ops.job (flight_key) WHERE state = 'leased';

-- CLAIM (:lanes e.g. '{0}' for the reserved worker)
UPDATE bp_ops.job SET state='leased', fence=nextval('bp_ops.fence_seq'),
       attempts=attempts+1, lease_until=clock_timestamp()+interval '90 seconds'
WHERE job_id = (
  SELECT c.job_id FROM bp_ops.job c
  WHERE c.state='ready' AND c.run_after <= clock_timestamp()
    AND c.lane = ANY(:'lanes'::smallint[]) AND c.caps <@ :'caps'::text[]
    AND NOT EXISTS (SELECT 1 FROM bp_ops.job l
                    WHERE l.flight_key=c.flight_key AND l.state='leased')
    AND NOT EXISTS (SELECT 1 FROM bp_ops.switch s
                    WHERE s.halted AND s.scope IN ('*', c.kind))
  ORDER BY c.lane, c.run_after
  FOR UPDATE SKIP LOCKED LIMIT 1)
RETURNING job_id, fence, input;

-- FENCED COMMIT
BEGIN;
SELECT 1 FROM bp_ops.job
 WHERE job_id=:id AND fence=:fence AND state='leased'
   AND lease_until > clock_timestamp()
 FOR UPDATE;                 -- zero rows: caller MUST ROLLBACK
--   overlay writes here, keeping the existing CAS predicates
UPDATE bp_ops.job SET state='done' WHERE job_id=:id AND fence=:fence;
COMMIT;

-- REAP: run as one transaction, one row at a time
SELECT job_id FROM bp_ops.job
 WHERE state='leased' AND lease_until < clock_timestamp()
 FOR UPDATE SKIP LOCKED LIMIT 1;
UPDATE bp_ops.job j SET
  state = CASE
    WHEN EXISTS (SELECT 1 FROM bp_ops.job r
                 WHERE r.flight_key=j.flight_key AND r.state='ready') THEN 'superseded'
    WHEN j.attempts >= j.max_attempts THEN 'dead'
    ELSE 'ready' END,
  run_after = clock_timestamp()
    + random() * least(900, 5 * power(2, j.attempts)) * interval '1 second'
WHERE j.job_id=:id;
```

Enqueue takes `pg_advisory_xact_lock(hashtextextended(flight_key,0))`, updates an existing `ready` row, and otherwise inserts. It skips only when the **latest** job for that key has the same `input_hash` and is `leased` or `done`. The reaper and enqueue can still collide on `one_ready`; retry that transaction.

### 2. Automation catalog (S07-06/10/12), `NEEDS_BUILD`

```yaml
version: 1
defaults: {mode: shadow, max_attempts: 5, wall_s: 1800, mem: 8G, cpu: 400%, tasks: 512,
           usd_per_day: 0, open_draft_prs: 0}
automations:
  # event-driven
  - {kind: ingest.commit,    trigger: {event: repo.head_changed}, lane: 1, max_silence: null, undo: rebuild_fact_index}
  - {kind: retract.cascade,  trigger: {event: fact.retracted},    lane: 0, max_silence: null, undo: append_compensating_record}
  # nightly (stale scans must still report, hence min_items)
  - {kind: drift.scan,       trigger: {cron: "02:10 UTC"}, lane: 2, max_silence: 26h, min_items: 1, undo: none_read_only}
  - {kind: invariants.full,  trigger: {cron: "02:40 UTC"}, lane: 2, max_silence: 26h, min_items: 180, undo: none_read_only}
  - {kind: deps.cve,         trigger: {cron: "03:30 UTC"}, lane: 2, max_silence: 26h, min_items: 1, undo: close_draft_pr, open_draft_prs: 3}
  # weekly
  - {kind: index.rebuild_diff, trigger: {cron: "Sun 04:00 UTC"}, lane: 2, max_silence: 8d, min_items: 1, undo: discard_shadow_db}
  - {kind: mutants.sweep,      trigger: {cron: "Sun 05:00 UTC"}, lane: 2, max_silence: 8d, min_items: 1, undo: none_read_only}
  # demand-driven
  - {kind: research.ticket,  trigger: {event: grounding.miss}, lane: 1, max_silence: null, undo: expire_hold, usd_per_day: 0}
```

Event kinds have `max_silence: null`, so each needs a synthetic heartbeat event, or a dead trigger looks like a quiet day. `usd_per_day: 0` keeps research disabled until spend is approved.

Per-job containment on `spark` (worker is `NEEDS_BUILD`; verify delegation first):

```bash
systemd-run --user --scope -p MemoryMax=8G -p CPUQuota=400% -p TasksMax=512 \
  -p RuntimeMaxSec=1800 -- bun run packages/ops/src/worker.ts --once
```

`spark` has no `clang++`, so jobs needing `caps:{clang}` must go to machub or wait for `NEEDS_INSTALL`. An unclaimable job must alert after its cadence and never count as a pass.

### 3. Deadman and canary (S07-08), `NEEDS_BUILD`

```sql
CREATE TABLE bp_ops.expectation (
  kind text PRIMARY KEY, max_silence interval NOT NULL, min_items int NOT NULL CHECK (min_items > 0));
CREATE TABLE bp_ops.run (
  job_id bigint PRIMARY KEY, kind text NOT NULL, finished_at timestamptz NOT NULL,
  items_seen int NOT NULL, canary_found boolean NOT NULL, tool_fingerprint text NOT NULL);

-- Any returned row is FAIL. A failed or timed-out query is UNKNOWN, not PASS.
SELECT e.kind,
  CASE WHEN r.job_id IS NULL THEN 'never_ran'
       WHEN r.finished_at < clock_timestamp() - e.max_silence THEN 'silent'
       WHEN r.items_seen < e.min_items THEN 'too_few_items'
       ELSE 'canary_missed' END AS reason
FROM bp_ops.expectation e
LEFT JOIN LATERAL (SELECT * FROM bp_ops.run r WHERE r.kind=e.kind
                   ORDER BY finished_at DESC LIMIT 1) r ON true
WHERE r.job_id IS NULL
   OR r.finished_at < clock_timestamp() - e.max_silence
   OR r.items_seen < e.min_items
   OR NOT r.canary_found;
```

Canary rules:
- Plant a known item behind the same auth, pagination and parser path as real data, placed on the **last** page.
- `items_seen` counts items actually processed, not items listed.
- The watchdog runs on machub and compares its clock with `SELECT clock_timestamp()` from spark, failing above 30 s of skew.
- Test the watchdog weekly by suppressing one canary; an alarm that has never fired is `UNKNOWN`.

## Honest Caveats & Citations

- **Postgres:** [`SKIP LOCKED`](https://www.postgresql.org/docs/16/sql-select.html) gives an inconsistent view by design, suitable for queues only. [`clock_timestamp()` vs `now()`](https://www.postgresql.org/docs/16/functions-datetime.html). Session-level [advisory locks](https://www.postgresql.org/docs/16/explicit-locking.html) misbehave behind transaction-mode poolers; use the `xact` form.
- **Fencing:** [Kleppmann](https://martin.kleppmann.com/2016/02/08/how-to-do-distributed-locking.html). Fencing protects only writes that check the token. Git pushes, PRs and API calls need their own idempotency key or lookup-before-create.
- **Backoff:** [AWS Architecture Blog](https://aws.amazon.com/blogs/architecture/exponential-backoff-and-jitter/). Operations: [Google SRE books](https://sre.google/books/).
- **Containment:** [systemd resource control](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html). Scopes are not a security sandbox. `perf_event_paranoid=4` and `unprivileged_bpf_disabled=2` rule out unprivileged `perf`/eBPF accounting on spark, and `/dev/kvm` access is `unverified`.
- **macOS:** launchd merges missed calendar firings after sleep and does not replay time spent powered off. SIP limits `dtrace`. Apple clang generally lacks the libFuzzer runtime (`unverified` on these hosts).
- **Alerting and deadman:** [Alertmanager](https://prometheus.io/docs/alerting/latest/alertmanager/), [Healthchecks](https://github.com/healthchecks/healthchecks).
- **Self-healing:** [`git bisect run`](https://git-scm.com/docs/git-bisect) treats exit 125 as skip. Heavy skipping can leave several candidate commits. Bug slippage is discussed in Chen et al., "Taming Compiler Fuzzers" (PLDI 2013).
- **CVE scanning:** [OSV-Scanner](https://github.com/google/osv-scanner) coverage depends on lockfiles; vendored C/C++ is a weak spot.
- **Existing constraint:** `scip-clang` is missing on every reachable host, and the PCH-disabled build requirement still applies. Those jobs stay `UNKNOWN`.

## Adversarial Self-Check

### How each could be gamed or mislead

| ID | Gaming, fatigue or false confidence | Guard |
|---|---|---|
| 01 | Tests pass while one write path skips the fence | Deny overlay writes from the worker role outside the fenced function |
| 02 | Fingerprint omits an env var or system header, so reuse looks safe | Periodic forced recompute and diff |
| 03 | Stress test never produces out-of-order commits | Inject a delayed commit deterministically |
| 04 | Errors swallowed and marked `done` | Require an output digest and item count |
| 05 | Replay "reproduces" from cached output | Disable cache during replay |
| 06 | Spend outside the wrapper is invisible | Only the wrapper holds API credentials; reconcile with provider usage |
| 07 | Lane 0 worker is up but wedged | Synthetic retraction probe |
| 08 | Job special-cases the canary | Rotate it and make it indistinguishable |
| 09 | A new root ID resets depth | Also deduplicate by finding signature |
| 10 | Shadow period sees no interesting input | Require seeded-defect detection |
| 11 | One root alert hides an outage's scale | Show suppressed-child count |
| 12 | Catalog says one thing, hosts run another | Diff installed timers against the catalog nightly |
| 13 | Ticket closed on an irrelevant page | Grounding policy still gates promotion |
| 14 | Plausible but wrong culprit is trusted | Revert-and-retest before naming it |
| 15 | Test asserts the patch rather than the behavior | Require red on parent, green on fix, plus independent review |
| 16 | An owner rewrites the whole chain | Off-host head copies; tamper-evident, not tamper-proof |

Alert fatigue overall: allow at most one open item per root signature, and demote a kind to shadow when its dismissal rate exceeds 30% over 20 findings.

### Already covered, or not worth building

**Inspection limit:** the repo was not at `~/dev/blueprint-forge` on machub, a depth-4 search of spark's home returned nothing, `macbook-pro` and `nova-linux` timed out, and `gh` could not resolve `Cschaefer732/blueprint-forge`. I read no source. Coverage below rests on the Wave 1 census, whose summary arrived truncated, and schema integration points are `unverified`.

**Already covered per the census:** cross-plane CAS, retraction and taint closure, inline lease expiry, authenticated override audit, trace sanitizer, mutant zoo, sealed holdouts, 3× clean-clone receipt. The designs above extend these.

**Not worth building:**
- **Temporal, Kafka or Redis:** another stateful service to run, and it would break the single-transaction fence.
- **Redlock or host file locks:** no fence on the overlay write.
- **Auto-merge or auto-deploy of bot fixes:** draft PRs keep the loop reversible.
- **LLM-written root-cause grouping:** non-reproducible; use the dependency graph.
- **Chaos fault injection and research synthesis:** owned by S19 and S08.
