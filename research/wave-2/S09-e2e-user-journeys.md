# S09 — End-to-End (E2E) Testing, User-Journey & Real-World Environment Specialist

**Thesis:** Build one journey runner that drives the real binaries, asserts an observed value at every stage, and writes a proof bundle. An unimplemented stage reports `UNKNOWN` and is never stubbed green.
**Largest leap for the fewest parts:** one Postgres trigger on an advisory lock gives deterministic crash and collision points with no production code. One catalog query catches cross-tenant `CONNECT` leaks.
**Limit:** I could not read the source (not on `machub` or `spark`; SSH to `macbook-pro` timed out), so repo-specific names are `unverified`. The Postgres behaviors behind S09-03, 04, 05 and 07 were reproduced on a scratch PostgreSQL 16.16, using toy tables where a schema was needed.

## Master Proposal Table

★ = rare or counter-intuitive failure mode.

| ID | Proposed Addition / Mechanism | Concrete Failure Class Caught | Upstream Tool / Repo / Standard | Exact Command / Harness / Workflow Design | Measurable Target Metric | Counter-Metric (Noise/FP/Gaming/Maint) | Cost/Host Prereq | Replaces Weak/Prose Check? | Estimated Custom LOC & New Moving Parts | What Gets Deleted / Replaced | Tier |
|---|---|---|---|---|---|---|---|---|---|---|---|
| S09-01 | Vertical-slice journey plus goal-linked proof bundle (Design 1) | Modules pass alone but the handoffs break; "done" claimed without evidence | `bun test`, JUnit reporter, git | `bun tests/e2e/journey.ts`: fixture repo + live DB → `bp-ingest` → Forge → Fact/Overlay → HTTP and MCP → scripted agent → card → pause → gate → promote → telemetry → drift → retract → re-verify | Every required stage `PASS` with `observed`; 0 stages skipped silently | Vacuous asserts; track the share of stages with a paired negative case | `spark` (Docker, PG16, bun) | Yes: prose acceptance claims | ~180; 1 script, 1 manifest | Hand-written status claims for these stages. Overlapping happy paths in module tests, only after a parity run | NOW |
| S09-02 | Clean-machine cold install to first truth | Undeclared tool, cached module, `$HOME` config or unpinned dependency makes it work only here | `oven/bun`, `postgres:16` images | Fresh container: `git clone --no-local`, empty `HOME`, `bun install --frozen-lockfile`, then S09-01 through first fact. Second run uses `--network=none` after install | First fact from a clean image; 0 runtime egress | Image cache hides drift: pin digests, rebuild `--no-cache` weekly | `spark`; Docker daemon was not running on `machub` | Yes: README setup prose | ~40 (Dockerfile + script); commit `bun.lock` | README setup steps become the script. No `bun.lock` or CI workflow appears in the census file list | NOW |
| S09-03 | Kill -9 at deterministic crash points (Design 2) ★ | Partial ingest, pause or retract. **A killed client's autocommit write still commits** because the backend survives | PG advisory locks, `client_connection_check_interval` | Test-only trigger blocks the victim; wait for `wait_event='advisory'`; `kill -9`; release; wait for backend exit; compare digests; rerun | For each write boundary: state is pre or post, never between; rerun digest equals clean run | Barrier never hit gives a vacuous pass: require exactly 1 waiter. Volatile-column exclusions can hide real diffs | PG16 | Yes: sleep-based crash tests, if any (`unverified`) | ~90; 0 services | Timing sleeps. Net addition is justified: partial writes are otherwise unobservable | NOW |
| S09-04 | Tenant A vs B adversarial lifecycle (Design 3) ★ | **New databases grant `CONNECT` to `PUBLIC`**, so DB-per-tenant alone does not isolate | PG privilege catalog | Provision A and B through `db-per-tenant.ts`; run catalog matrix; then attack with A's token and role over HTTP, MCP, CLI and SQL for B's ids; grep responses, logs and audit sink for B's canary string | 0 matrix rows; 0 canary hits | Superuser test connections make it meaningless: assert `rolsuper=false`. Catalog names (`pg_database`) stay visible | PG16 | Extends the existing isolation test (its ACL coverage is `unverified`) | ~80 | Hand-picked negative cases that the matrix covers | NOW |
| S09-05 | Backup → restore → rollback drill ★ | **Restore without `--create` drops database ACLs** (reproduced). Roles need `pg_dumpall --globals-only` | `pg_dump`, `pg_restore`, `pg_dumpall` | Seed A/B, dump globals and each DB, restore into an empty cluster, run S09-04 matrix, digest and S09-01 queries | Digest equal; matrix empty; restore time recorded | A same-cluster restore hides missing roles: always use an empty cluster | PG16, `spark` | Yes: "we have backups" | ~50 | Manual restore notes, if any | NOW |
| S09-06 | Post-restore epoch/sequence reuse probe ★ | Restore rewinds `logical_seq` but keeps `overlay_epoch_uuid`; a reissued pair lets a **stale client's CAS succeed on different content** | Fencing-token pattern | Back up; write N; client keeps `(epoch,seq,dep_shas)`; restore; write different N; replay the client's write | Stale write rejected | `expected_dep_shas` may already reject it, so vary only the fields outside the SHAs | PG16 | No existing check known (`unverified`) | ~40 test, ~10 if epoch rotation is needed | Nothing. It pays by closing silent corruption that only shows after recovery | NOW |
| S09-07 | Multi-actor collisions, including retract vs new dependent ★ | **A `READ COMMITTED` recursive retract misses a concurrently inserted edge**; double approve; approve during retract; lease takeover | PG advisory locks; SQL invariants (Elle later) | S09-03 barrier holds writer 1, start writer 2, release; both orders; then 200 seeded random schedules with 2–16 actors | 0 untainted descendants of retracted nodes; exactly 1 CAS winner; 0 unhandled errors | Random schedules give false comfort: keep forced orders as the gate. Count how often writers actually overlapped | PG16 | Upgrades any sequential CAS tests | ~110 | Retry-loop "race" tests, if any | NOW |
| S09-08 | Consumer contract goldens for HTTP, MCP, CLI | Renamed field or changed error/exit code breaks agents while server tests stay green; `_prefix` lost after truncation | JSON Schema, `envelope.schema.json`, official MCP SDK client; Pact as reference only | Record each consumer's requests and required fields; replay against real server and `bp-ingest`; validate; cut responses to 30% and re-assert decision fields | 100% of published operations covered; HTTP and MCP semantically equal | Blind golden updates: require a diff of consumer expectations, never auto-accept | None | Yes: provider-written shape asserts | ~100 + JSON fixtures | Pact broker is never added. Duplicate shape asserts in `query-plane-server.test.ts` | NOW |
| S09-09 | Flake and fixture-drift governance | Order dependence, leaked DB state, retries hiding races, stale fixtures | `bun test --randomize --seed --rerun-each` (listed on 1.4.4) | Nightly `bun test --randomize --seed=$N --rerun-each=10`; any mixed result is filed `FLAKY_DEFECT` with its seed; regenerate fixtures then `git diff --exit-code`; no `--retry` | 0 retries; 0 fixture diff; open flakes have a seed | Quarantine becomes a graveyard: quarantined required tests make the stage `UNKNOWN` | Pin one bun version (fleet has 1.4.4 and 1.5.0) | Yes: "rerun until green" | ~30 | Any retry settings | NOW |
| S09-10 | Upgrade from previous release with data | Migration fine on empty DB, fails or corrupts populated one; old client breaks mid-rollout | git tags, `pg_dump -s` | Install previous commit, seed, apply `migrations/*`, run old-client goldens and S09-01; diff schema against a fresh install; rollback = restore | Empty schema diff; old goldens pass | Tiny seed misses lock and backfill problems: include NULL, tainted, retracted and expired rows | PG16; needs a release tag | Yes: fresh-DB-only migration tests | ~60 | No down-migrations to write or maintain | NEXT (NOW once any real data exists) |
| S09-11 | Decision-card UI: visual, accessibility, CSP, hostile content ★ | Unreadable pause card; script injection; CDN calls; **bidi controls visually reverse what the human approves** (CVE-2021-42574) | Playwright, `@axe-core/playwright` (`NEEDS_INSTALL`) | Chromium/WebKit/Firefox at 375, 768, 1440; block all non-local requests; CSP `default-src 'none'` plus hashes; fixtures: 10k deps, tainted, RTL, emoji, U+202E; screenshot and DOM asserts | 0 serious axe violations; 0 CSP errors and external requests; controls rendered visibly escaped | axe finds only part of accessibility defects; screenshots are noisy across OS: baseline in one container | `spark` + Playwright image. Whether `renderer.ts` emits HTML is `unverified` | Yes: eyeballing | ~120 + 2 dev deps | Manual screenshot review for covered states. If cards are text-only, keep only bidi/width tests | NEXT |
| S09-12 | Cross-host determinism ★ | Same commit yields different closure hash or facts on macOS and Linux (case folding, NFC/NFD paths, locale order, toolchain) | git, `closure-hash.ts` | Same fixture on `machub` and `spark`: paths with `é` in NFC and NFD, case-colliding names, shuffled `LANG`/`TZ`; diff canonical facts | Byte-equal, or a declared toolchain key differs | Excluding too much makes hashes equal but useless: a one-byte source change must alter them | Both hosts; `spark` lacks `clang++` (`NEEDS_INSTALL` for AST parity) | No existing check known (`unverified`) | ~50 | Nothing. It catches false cache hits no single-host test can see | NEXT |
| S09-13 | Scheduled negative canary ★ | Pipeline stays green because **detection silently stopped** (empty extractor, missing tool, zero rows) | Cron/systemd timer | Run S09-01 nightly on a fixture with a planted ABI break, secret and stale dependency; each must be caught; a clean twin must not alert | 3/3 planted detected; 0 clean-twin alerts; heartbeat under 26 h | Code can overfit to the known plants: rotate by seed. One alert per state change | `spark` timer | Yes: "last run was green" | ~40; 1 timer | No staging service is built. Reuses S09-01 | NEXT |

## Top 3 Concrete Designs

### 1. Journey runner and proof bundle (S09-01)

Commands in the manifest are placeholders because I have not seen the `bp-ingest` flags. Each stage prints an observed value, so exit 0 alone never passes.

```ts
// tests/e2e/journey.ts — usage: bun tests/e2e/journey.ts e2e/journey.json
import { $ } from "bun";

type Stage = { id: string; goal: string; cmd?: string[]; expect?: string };
const stages: Stage[] = await Bun.file(Bun.argv[2]).json();
if (!stages.length) throw new Error("empty journey");

const results = [];
let blocked = false;
for (const s of stages) {
  let status = "UNKNOWN";
  let observed = blocked ? "blocked by earlier stage" : "not implemented";
  if (!blocked && s.cmd && s.expect !== undefined) {
    const p = Bun.spawnSync(s.cmd, { timeout: 120_000 });
    observed = p.stdout.toString().trim();
    status = p.exitCode === 0 && observed === s.expect ? "PASS" : "FAIL";
  }
  blocked ||= status !== "PASS";
  results.push({ id: s.id, goal: s.goal, status, observed, expect: s.expect });
}

const verdict = results.some(r => r.status === "FAIL") ? "FAIL"
  : results.every(r => r.status === "PASS") ? "PASS" : "UNKNOWN";
const bundle = {
  commit: (await $`git rev-parse HEAD`.text()).trim(),
  dirty: (await $`git status --porcelain`.text()).trim() !== "",
  host: `${process.platform}-${process.arch}`,
  bun: Bun.version,
  manifest_sha256: new Bun.CryptoHasher("sha256")
    .update(await Bun.file(Bun.argv[2]).bytes()).digest("hex"),
  verdict, results,
};
await Bun.write("e2e-proof.json", JSON.stringify(bundle, null, 2));
process.exit(verdict === "PASS" ? 0 : 1);
```

```json
[
  {"id":"ingest","goal":"G-INGEST","cmd":["sh","e2e/ingest_and_count.sh"],"expect":"42"},
  {"id":"promote","goal":"G-GATE"}
]
```

The second stage has no command, so the run reports `UNKNOWN`. A bundle with `dirty: true` should not count as acceptance. Do not print secrets in `observed`.

### 2. Crash barrier and state digest (S09-03, S09-07)

Run only in a disposable test database: `psql -v tbl=<schema.table> -f barrier.sql`.

```sql
CREATE OR REPLACE FUNCTION public.e2e_barrier() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF current_setting('application_name') = 'e2e-victim' THEN
    PERFORM pg_advisory_xact_lock(909);
  END IF;
  RETURN COALESCE(NEW, OLD);
END $$;
CREATE OR REPLACE TRIGGER e2e_barrier BEFORE INSERT OR UPDATE OR DELETE ON :tbl
  FOR EACH ROW EXECUTE FUNCTION public.e2e_barrier();
```

Harness order:

1. A holder session runs `SELECT pg_advisory_lock(909)`.
2. Start the victim with `application_name=e2e-victim`. Whether its DB client honors `PGAPPNAME` is `unverified`.
3. Poll until exactly one row in `pg_stat_activity` has that name and `wait_event='advisory'`. Otherwise `FAIL`.
4. `kill -9` the victim, then release the lock.
5. **Poll until no backend with that name remains.** Asserting earlier races the orphaned backend.
6. Digest and compare.

```sql
-- psql -XqAt -v volatile='{created_at,updated_at}' -f digest.sql
SELECT format('SELECT %L, count(*), md5(coalesce(string_agg(r, E''\n'' ORDER BY r COLLATE "C"), ''''))
               FROM (SELECT (to_jsonb(t) - %L::text[])::text AS r FROM %I.%I t) s',
              table_schema||'.'||table_name, :'volatile', table_schema, table_name)
FROM information_schema.tables
WHERE table_type = 'BASE TABLE' AND table_schema NOT IN ('pg_catalog','information_schema')
ORDER BY table_schema, table_name \gexec
```

Observed with a plain `psql` victim:

| Victim | Rows after `kill -9` |
|---|---|
| Autocommit insert | **1** (committed anyway) |
| Autocommit, `client_connection_check_interval=100ms` | 0 |
| Explicit transaction, not yet at `COMMIT` | 0 |

Test with the production setting. Turning the interval on only in tests would hide the defect.

### 3. Tenant leak matrix (S09-04, S09-05)

```sql
-- Expect 0 rows. Allowlist intentional non-owner service roles explicitly.
SELECT r.rolname, d.datname
FROM pg_roles r CROSS JOIN pg_database d
WHERE r.rolcanlogin AND NOT r.rolsuper
  AND d.datallowconn AND NOT d.datistemplate AND d.datname <> 'postgres'
  AND has_database_privilege(r.oid, d.oid, 'CONNECT')
  AND NOT pg_has_role(r.oid, d.datdba, 'USAGE')
ORDER BY 1, 2;
```

On the scratch cluster it returned the two leaks I had left in place: a tenant role reaching a never-revoked database, and one reaching a restored database whose `REVOKE` had been lost. The likely fix is `REVOKE CONNECT, TEMPORARY ON DATABASE <db> FROM PUBLIC` at provisioning, if `db-per-tenant.ts` does not already do it (`unverified`).

## Honest Caveats & Citations

URLs are from memory and were not re-fetched.

- **Postgres privileges:** `PUBLIC` gets `CONNECT` and `TEMPORARY` on databases by default. https://www.postgresql.org/docs/16/ddl-priv.html
- **Dump and restore:** database-level properties travel only with `--create`, and I did not test that variant. Globals need `pg_dumpall`. https://www.postgresql.org/docs/16/app-pgdump.html
- **Dead-client detection:** `client_connection_check_interval` is off by default and platform-dependent. https://www.postgresql.org/docs/16/runtime-config-connection.html
- **Playwright:** run it under Node with its pinned image. Running the test runner under bun is `unverified`, and so is the arm64 image on `spark`. WebKit on Linux is not Safari. https://playwright.dev/docs/docker
- **axe-core:** automated rules do not replace keyboard and screen-reader checks. https://github.com/dequelabs/axe-core
- **Pact:** useful when consumers and providers release separately. One repo does not need a broker. https://docs.pact.io
- **Elle/Jepsen:** deferred until SQL invariants stop finding collisions. https://github.com/jepsen-io/elle
- **Trojan Source:** https://trojansource.codes
- **Fleet limits:**
  - `perf_event_paranoid=4` and `unprivileged_bpf_disabled=2` rule out `perf`/`bpftrace` as unprivileged journey observers on `spark`.
  - `/dev/kvm` is ACL-gated, so VM-level power-loss tests are `unverified`.
  - macOS SIP limits `dtrace`.
  - `scip-clang` is missing everywhere probed, so a journey that needs it reports `UNKNOWN`.
  - `nova-win` is unreachable, so there is no Windows E2E claim.
- **Not tested by `kill -9`:** power loss, disk-full, fsync failure and network partition.
- **LOC figures** are estimates.
- **Scratch data:** the stopped test cluster is in `/tmp/s09pg.wXpE1k` and its scripts in `/tmp/s09probe/`. A safety hook blocked recursive deletion, so I left them. They hold only synthetic data. No repo files were touched.

## Adversarial Self-Check

### How each check can be gamed or mislead

| ID | Gaming, fatigue or false confidence | Guard |
|---|---|---|
| 01 | `expect` copied from current wrong output; stages that only echo | Require a negative twin per stage; review manifest diffs |
| 02 | A "clean" image that quietly preinstalls the missing tool | Base images only, digest-pinned |
| 03 | Only one crash point tested, then called crash-safe | List every write boundary and report covered / total |
| 04 | Empty matrix while the app uses one shared privileged role | Check the application's actual role and probe through the API |
| 05 | Restore "succeeds" with zero rows | Compare row counts and digests |
| 06 | Passes because SHAs differ, not because the epoch is safe | Hold SHAs constant |
| 07 | Writers never overlap | Assert the waiter was observed |
| 08 | Goldens regenerated to match a break | No auto-update in CI |
| 09 | Ten reruns passing does not prove no flake | Report run count, never "flake-free" |
| 10 | Old release is too close to HEAD to exercise migrations | Test the oldest supported release |
| 11 | Zero axe violations read as "accessible" | Label it "no detected violations" |
| 12 | Volatile facts excluded until hashes agree | Mutation must change the hash |
| 13 | Alerts muted after noise; timer dies | Heartbeat age is itself checked, from another host |

### Already covered (per the census; not re-proposed)

- Cross-plane CAS, reverse-transitive retraction and taint, and lease expiry.
- HTTP/MCP single schema, truncation survival and authenticated overrides.
- Secret sanitizer, mutant zoo, sealed holdouts and clean-clone receipts.
- A DB-per-tenant isolation test and a self-dogfood `bp-ingest` run.

The items above exercise these across process, host, crash and recovery boundaries. They do not rewrite the unit assertions.

### Unverified gaps

I saw no file in the census that obviously implements agent pause, promotion, telemetry or canary as a running service. `0002_operational_tables.sql` or `mcp.ts` may hold them. Check before writing S09-01, and report missing stages as `UNKNOWN`.

### Not worth building

- A Pact broker.
- A persistent staging environment.
- A real-LLM agent in the merge gate, which is nondeterministic. A scripted MCP client gates, and a real model can run nightly without gating.
- A chaos-engineering platform.
- Down-migrations.
- A test dashboard. `e2e-proof.json` and JUnit output are enough.
