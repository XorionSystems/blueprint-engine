# S23 — Multi-Tenant Scale, Cost-Envelope & Operational-Readiness Architect

1. **Biggest leap:** one `pg_hba.conf` tenant rule, plus one restore-and-isolation drill that runs after every provision, upgrade and restore.
2. Database grants alone are not enough: live tests show cloned and restored databases reopen to other roles, and a restore reissues sequence values.
3. No new service is needed: use Postgres 16, `age`, `k6` and cgroups. Capacity is the last load step where answers and freshness hold, not the first error.

**Evidence limits:** `blueprint-forge` is not on `machub`, `spark` or the GitHub name I tried, and SSH to `macbook-pro` timed out. I read no source, so every claim about current code beyond Wave 1 is `unverified`.

**Live probes (throwaway `postgres:16-alpine` on `spark`; no repo files touched):**

| Check | Observed |
|---|---|
| New role connects to `postgres` and `template1` | Allowed by default; denied after `REVOKE ... FROM PUBLIC` |
| Database cloned from a locked-down template | `datacl` NULL; unrelated role connects |
| `pg_restore` into a pre-created database | `datacl` NULL; unrelated role connects |
| Sequence value issued after a backup | Value `2` issued again after restore |
| `pg_database` read by an unprivileged role | All database names visible |
| `pg_hba` `sameuser` + `reject` | Own database allowed; other tenant, `postgres`, `template1` and a new database rejected |

## Master Proposal Table

LOC figures are estimates.

| ID | Proposed Addition / Mechanism | Concrete Failure Class Caught | Upstream Tool / Repo / Standard | Exact Command / Harness / Workflow Design | Measurable Target Metric | Counter-Metric (Noise/FP/Gaming/Maint) | Cost/Host Prereq | Replaces Weak/Prose Check? | Estimated Custom LOC & New Moving Parts | What Gets Deleted / Replaced | Tier |
|---|---|---|---|---|---|---|---|---|---|---|---|
| S23-01 | Tenant boundary in `pg_hba`: `sameuser` allow, then `reject` for group `bp_tenant` | Tenant reaches another tenant, `postgres`, `template1` or a new database | PG16 `pg_hba.conf` | Design 1; `pg_reload_conf()` | 0 successes across the tenant × other-database connect matrix | Useless if the app connects as a shared owner or superuser; an earlier broad rule shadows it | Control of the cluster's `pg_hba` | Yes: per-database grant discipline | ~4 config lines, ~20 test | Any per-database connect workaround (`unverified`) | NOW |
| S23-02 | ACL invariant after every provision and restore (**rare**) | Template clone and restore silently regain PUBLIC CONNECT | `pg_database`, `aclexplode` | Design 1 query must return 0 rows | 0 tenant databases with PUBLIC grants | Checks grants only, not `pg_hba`; keep S23-01's matrix | None | Yes: "provisioning sets grants" | ~15, none | Nothing; second layer costs one query | NOW |
| S23-03 | Restore is a new timeline: rotate `overlay_epoch_uuid`, rebuild fact index (**rare**) | Rewound `logical_seq` is reissued, so a stale client's compare-and-swap succeeds on different history | Existing CAS; PG sequences | Restore step: rotate before opening connections; replay a pre-restore write token and expect rejection | 100% of pre-restore tokens rejected | A test that only checks the UUID changed proves nothing; replay a real write | Epoch location `unverified` | Yes: "restore succeeded" | ~40, none | Nothing; prevents silent overlay corruption | NOW |
| S23-04 | Per-tenant logical backup, encrypted, with proven restore | Unrestorable, partial or cross-tenant backups; missing roles | `pg_dump -Fc`, `pg_restore`, `age`, `pg_dumpall --globals-only` | Design 2, nightly; restore each tenant into `_drill` on a rotating schedule | Backup age ≤24 h (RPO); every tenant restored every 30 days | Empty restore passes: require canary row, row counts and golden answers. Globals hold password hashes; encrypt | `spark` has `age`; off-host target required | Yes | ~90, one timer | Any ad hoc dump script (`unverified`) | NOW |
| S23-05 | DR drill measuring real RTO on a second host | Same-host backups, missing globals or keys, slow index rebuild | NIST SP 800-34 | Quarterly: empty cluster on another host, restore globals, tenants, rebuild, first correct golden query | RTO ≤60 min per tenant (proposed); record whole-fleet time too | Operator memory inflates success: run from the script only | Second host; `machub` has Docker, no running Postgres | Yes: DR runbook prose | ~40 on top of S23-04 | Manual recovery steps | NEXT |
| S23-06 | Upgrade fan-out: canary tenant, halt on first failure, schema fingerprint | Half-migrated fleet, per-tenant drift | `pg_dump --schema-only`, `sha256sum` | Migrate template, canary, then others serially; compare hashes. Strip `\restrict` and `\unrestrict` lines, which newer 16.x dumps randomize | 1 distinct schema hash after rollout | Hash ignores data backfill; add row invariants | None | Yes | ~60, none | Per-tenant manual migration checks | NOW |
| S23-07 | Resource-limit kill is `UNKNOWN`, never a mutant kill or test failure (**rare**) | OOM, PID cap or timeout under neighbor load inflates mutation score | cgroup v2 `memory.events`, `pids.events` | Read counters and exit cause per run; re-run once alone | 0 verdicts from runs with limit events; `UNKNOWN` <1% | Code that truly leaks memory becomes `UNKNOWN`: compare with solo baseline | Linux (`spark`) | Yes: exit code as verdict | ~40, none | Exit-code-only classification (`unverified`) | NOW |
| S23-08 | Sandbox caps applied where the process really runs (**rare**) | `systemd-run --scope docker run` caps the CLI, not the daemon's container | Docker resource flags; systemd | Containers: `docker run --memory 4g --memory-swap 4g --cpus 4 --pids-limit 512`. Native: `systemd-run --user --scope -p MemoryMax=4G -p CPUQuota=400% -p TasksMax=512` | Deliberate memory and fork bombs contained; neighbor p99 within 10% | `io` is not delegated on `spark`, so disk noise is uncapped | `cpu memory pids` delegated (verified) | Yes: assumed isolation | ~20, none | Any custom watchdog (`unverified`) | NOW |
| S23-09 | Server-enforced tenant query quotas | One tenant exhausts connections or temp disk | `ALTER ROLE` | `CONNECTION LIMIT 8`; role settings for `statement_timeout`, `temp_file_limit` | Flooding tenant leaves others' p99 within 10% | Users can raise their own `statement_timeout`; not a boundary if they run SQL | Superuser for `temp_file_limit` | Yes | ~8 SQL | Matching app-side limiters, if any | NOW |
| S23-10 | Fair Forge queue with one global slot pool in a control database (**rare**) | Big tenant starves others; per-database advisory locks give no global limit because lock scope is one database | `FOR UPDATE SKIP LOCKED`, advisory locks | Round-robin tenants; slot = advisory lock in control database, never in tenant databases | Small tenant's queue wait p95 < 2 job durations | Splitting jobs games fairness; measure slot-seconds | None | Yes | ~80, one control table | No Redis or broker | NEXT |
| S23-11 | Fetch Ticket budget as a database constraint | Concurrent overspend; retry storm burns another tenant's budget | `CHECK`, atomic `UPDATE ... RETURNING` | `CHECK (used <= cap)` per tenant per window; exhaustion returns an explicit ungrounded status | 0 overspend under 100 concurrent requests | Silent exhaustion degrades grounding: count refusals in quality report | Existing ledger shape `unverified` | Yes: in-process counter, if present | ~25 | In-memory budget counter (`unverified`) | NEXT |
| S23-12 | Saturation curve gated on quality and freshness | Retrieval arm times out, partial results, ingest lag, all with HTTP 200 | `k6` constant-arrival-rate | Design 3; step load until golden recall or lag drifts | Admission cap = 70% of last good step | Cached golden queries fake health: rotate them, mix writes; `dropped_iterations` must be 0 | `k6` on `spark`; isolated stack | Yes: error-rate-only load test | ~100, none | Error-rate-only capacity claims | NEXT |
| S23-13 | Fleet-wide Postgres headroom gate | N tenants × pool size passes `max_connections`; one neglected database drives cluster-wide XID wraparound | `pg_stat_activity`, `age(datfrozenxid)` | Per cycle: connections, max XID age across all databases, disk free | Connections <70% of max; XID age <500M; disk >20% free | Alert on sustained breach only | None | Yes | ~30, none | No new monitoring stack | NOW |
| S23-14 | Purge: deny, drop, destroy tenant key, record in ledger outside tenant backups; verify by canary | Restore resurrects a purged tenant; escrow key or logs keep data readable | NIST SP 800-88 cryptographic erase; `age` | Synthetic tenant: purge, then try old-backup decrypt, restore, and canary scan of logs, scratch dirs, control database | Decrypt fails; restore refuses; 0 canary hits | Absence of key copies cannot be proven. Real purge is irreversible and needs explicit authorization | Separate key store | Yes: "tenant deleted" | ~100, ledger table | Manual purge checklist | NEXT |
| S23-15 | Per-tenant physical PITR / WAL archiving | Data loss inside the 24 h window | pgBackRest | None yet. Cluster WAL mixes all tenants and defeats per-tenant key destruction | Revisit if required RPO <24 h | A shared archive keeps purged data until it expires | `NEEDS_INSTALL` | No | 0 | Not added | DEFER_WITH_REASON: conflicts with purge and adds moving parts |

## Top 3 Concrete Schemas / Runnable Designs

### 1. Tenant boundary (rule shape tested; provisioning settings and invariant query not run)

```conf
# pg_hba.conf: place above any broader rule; database name MUST equal role name.
# Repeat as `local` lines if tenants can reach the Unix socket.
hostssl sameuser  +bp_tenant  0.0.0.0/0  scram-sha-256
host    all       +bp_tenant  0.0.0.0/0  reject
host    all       +bp_tenant  ::/0       reject
```

```sql
-- provision (psql variable t = opaque id, never a customer name)
CREATE ROLE :"t" LOGIN IN ROLE bp_tenant CONNECTION LIMIT 8;   -- set password out of band
CREATE DATABASE :"t" TEMPLATE bp_tenant_template;
REVOKE ALL ON DATABASE :"t" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"t" TO :"t";
ALTER ROLE :"t" SET statement_timeout = '15s';
ALTER ROLE :"t" SET temp_file_limit = '2GB';

-- once per cluster
REVOKE CONNECT, TEMPORARY ON DATABASE postgres, template1 FROM PUBLIC;

-- invariant: must return zero rows
SELECT datname FROM pg_database
WHERE datname <> 'template0'
  AND (datacl IS NULL OR EXISTS (SELECT 1 FROM aclexplode(datacl) WHERE grantee = 0));
```

If one tenant needs several login roles, use `samerole` instead of `sameuser` (`unverified` here).

### 2. Backup and restore drill (not run end to end)

```bash
#!/usr/bin/env bash
# usage: drill.sh TENANT AGE_RECIPIENT AGE_IDENTITY_FILE OUTDIR
set -euo pipefail
t=$1; rcpt=$2; key=$3; out=$4
f="$out/$t-$(date -u +%Y%m%dT%H%M%SZ).dump.age"
d="${t}_drill"                        # no tenant role matches this name, so pg_hba blocks it

pg_dump -Fc -d "$t" | age -r "$rcpt" -o "$f.part"
mv "$f.part" "$f"

createdb "$d"                         # fails if it exists; never overwrites
psql -d postgres -v ON_ERROR_STOP=1 -c "REVOKE ALL ON DATABASE \"$d\" FROM PUBLIC"
age -d -i "$key" "$f" | pg_restore --exit-on-error -d "$d"

# Required before PASS (adapters depend on repo code, unverified):
#   1. purge-ledger lookup: refuse if tenant is purged
#   2. rotate overlay_epoch_uuid; replay an old CAS write, expect rejection
#   3. rebuild bp_fact_index; run canary and golden queries
echo "UNKNOWN restore loaded into $d; checks 1-3 not wired"
```

The script deliberately reports `UNKNOWN` until those checks exist. Drill database cleanup is a separate, explicit step.

### 3. Saturation-cliff harness (`k6` is installed on `spark`; script not run)

```js
import http from 'k6/http';
import { Trend, Rate } from 'k6/metrics';

const golden = JSON.parse(open(__ENV.GOLDEN));   // [{tenant, body, expect:[ids]}]
const recall = new Trend('recall'), partial = new Rate('partial');
const RATE = Number(__ENV.RATE);                 // one run per step: 5,10,20,40,80

export const options = {
  scenarios: { s: { executor: 'constant-arrival-rate', rate: RATE, timeUnit: '1s',
                    duration: '5m', preAllocatedVUs: 200, maxVUs: 1000 } },
  thresholds: {
    recall: [`avg>=${__ENV.BASELINE_RECALL}`],
    partial: ['rate==0'],
    dropped_iterations: ['count==0'],
  },
};

export default function () {
  const g = golden[Math.floor(Math.random() * golden.length)];
  const r = http.post(__ENV.URL, JSON.stringify(g.body),
    { headers: { 'content-type': 'application/json', authorization: `Bearer ${__ENV['TOKEN_' + g.tenant]}` } });
  const ok = r.status === 200;
  const ids = ok ? (r.json('results.#.id') || []) : [];   // adapt to envelope schema
  recall.add(g.expect.filter((i) => ids.includes(i)).length / g.expect.length);
  partial.add(!ok || r.json('partial') === true);         // field name unverified
}
```

Run a separate writer that commits a marker and polls until it is queryable. A step passes only if that lag p95 stays within its target (proposed: 30 s).

## Honest Caveats & Citations

- [PostgreSQL 16 `pg_hba.conf`](https://www.postgresql.org/docs/16/auth-pg-hba-conf.html): first match wins, with no fall-through. A connection pooler changes the source address and may change the user, so retest through it.
- [PostgreSQL 16 `CREATE DATABASE`](https://www.postgresql.org/docs/16/sql-createdatabase.html): database-level grants and settings are not copied from the template.
- [`pg_dump`](https://www.postgresql.org/docs/16/app-pgdump.html): roles are cluster globals and are not in a per-database dump. Restoring into a pre-created database does not bring its grants back.
- **Name leakage:** tenant database and role names are visible cluster-wide. Use opaque IDs. If tenant existence is itself secret, one cluster per tenant is required.
- **Shared fate:** DB-per-tenant still shares WAL, shared buffers, autovacuum workers and disk. Quotas reduce noisy neighbors; they do not eliminate them.
- [Docker resource constraints](https://docs.docker.com/engine/containers/resource_constraints/) and [cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html): on `spark`, `io` is not delegated to the user manager. `macbook-pro` and `machub` have no cgroups, so run Forge sandboxes on Linux.
- [`age`](https://github.com/FiloSottile/age): it has no key management. Destroying a key is only as good as your knowledge of its copies.
- [NIST SP 800-88](https://csrc.nist.gov/pubs/sp/800/88/r2/final) covers cryptographic erase. It does not establish GDPR compliance, which needs legal review. Live database files, logs and sandbox scratch space are plaintext unless separately encrypted.
- [`k6` arrival-rate executors](https://grafana.com/docs/k6/latest/using-k6/scenarios/executors/constant-arrival-rate/): open-model load avoids hiding latency when the server slows.
- **Kernel limits:** `perf_event_paranoid=4` and `unprivileged_bpf_disabled=2` rule out unprivileged `perf` or BPF tenant attribution. Nothing above needs them. `scip-clang` and `/dev/kvm` limits do not affect these items.
- **Not verified:** `db-per-tenant.ts` behavior, connection roles and pool sizes, Fetch Ticket storage, epoch and sequence implementation, the response envelope fields, production `pg_hba` and `max_connections`, and encryption at rest. All numeric targets are proposals, not measurements.

## Adversarial Self-Check

**How these can be gamed or create false confidence**

| Item | Way it misleads | Defense |
|---|---|---|
| Connect matrix (01) | Run from a source address that production never uses | Run through the real client path and socket; include a positive control |
| ACL invariant (02) | Green while the app uses a superuser | Also assert the runtime role has no `rolsuper` and belongs to `bp_tenant` |
| Restore drill (04) | Restores an empty or stale database | Canary written just before backup, row floors, golden answers |
| `UNKNOWN` classification (07) | Becomes a bin that hides flaky failures | Cap the rate; never count `UNKNOWN` as a pass |
| Saturation (12) | Easy golden set, warm cache, one dominant tenant | Skewed multi-tenant mix, concurrent writes, per-tenant recall as well as average |
| Purge canary (14) | Misses compressed, encrypted or off-host copies | Report the scanned inventory with the result; call it attestation, not proof |
| Headroom alerts (13) | Fatigue | Page on sustained breach; everything else goes to the drill report |

**Already covered per Wave 1, so not proposed again:** DB-per-tenant isolation tests, rebuildable fact index, cross-plane CAS, lease expiry, authenticated override audit, trace secret sanitizer, clean-clone receipts.

**Not worth building**

- **Kubernetes, a tenant operator, Redis or a message broker:** Postgres and existing host tools cover this scale.
- **A custom backup service or key-management server:** a script, a timer and `age` come first.
- **Citus or schema-per-tenant:** replaces an isolation model already chosen and tested.
- **Per-tenant dashboards:** one pass, fail or unknown line per tenant is enough.
- **Single-tenant microbenchmarks:** S11 owns them.
