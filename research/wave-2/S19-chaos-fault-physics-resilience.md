# S19 — Chaos, Fault Physics, Hostile-Env & Resilience Engineer

**Thesis:** Build one SQL invariant pack that every fault, restore and migration drill must pass, plus proof that each fault actually fired.
Drive it with what the fleet already has (Postgres triggers, `docker pause`, `strace -e inject`, `prlimit`, `docker run` flags), with no chaos platform and no new service.
**Evidence limit:** `blueprint-forge` was not readable from this session, so nothing below was run and all table, column and CLI bindings are `unverified`.

## Master Proposal Table

| ID | Proposed Addition / Mechanism | Concrete Failure Class Caught | Upstream Tool / Repo / Standard | Exact Command / Harness / Workflow Design | Measurable Target Metric | Counter-Metric (Noise/FP/Gaming/Maint) | Cost/Host Prereq | Replaces Weak/Prose Check? | Estimated Custom LOC & New Moving Parts | What Gets Deleted / Replaced | Tier |
|---|---|---|---|---|---|---|---|---|---|---|---|
| S19-01 | **Invariant pack** plus fault-fired canary | Orphaned taint, incomplete retraction closure, broken chain, stale dependency accepted | Postgres SQL; Yuan et al., OSDI'14 | `psql -v ON_ERROR_STOP=1 -f tests/chaos/invariants.sql` after each drill (Design 1) | 0 violating rows; every check has a seeded violation that turns it red | Vacuous pass on empty DB; require minimum row counts | Spark or machub `psql` | Yes: "it recovered" and row counts | ~60 SQL; 1 file | Ad-hoc post-fault asserts. Net growth is justified as the oracle for 02–15 | NOW |
| S19-02 | **SQL commit-boundary failpoints** (rare) | Half-applied ingest; death during COMMIT, after all statements succeeded | PG16 deferred constraint trigger | Test-only trigger kills its own backend, per written table, then rerun ingest | Each table: all-or-nothing, rerun digest equals clean digest | Misses multi-transaction gaps unless every table is swept | Ephemeral PG16 | Yes: happy-path atomicity assumption | ~30; 0 services | No product failpoint hooks needed | NOW |
| S19-03 | **Lost COMMIT ack** (rare) | Commit succeeded, client saw an error; retry double-applies or CAS rejects its own write | Jepsen "indeterminate" result semantics | 25-line TCP proxy drops the reply to COMMIT (Design 2) | Retry yields exactly one logical effect; `logical_seq` has no duplicate | Fault may not fire with prepared statements; assert `fired == 1` | Bun, PG with `sslmode=disable` | Yes: "CAS handles retries" | ~25; test-only proxy | Removes need for toxiproxy for this case | NOW |
| S19-04 | **Restore fencing drill** (rare) | Restored backup reuses `overlay_epoch_uuid`, so stale pre-restore CAS tokens are accepted | `pg_dump`/`pg_restore`; fencing tokens | Take token, dump, write more, restore to new DB, run restore step, replay old token. Also rebuild `bp_fact_index` and compare digest | Old token rejected 100%; invariants 0; rebuild digest equal | Passing only because the sequence happens to differ; replay at the same `logical_seq` | Spark | Yes: row-count restore checks | ~50; possibly one epoch-rotate statement | Fact-index backups, if rebuild is proven | NOW |
| S19-05 | **Syscall fault sweep** on `bp-ingest` | `EIO`, `EMFILE`, `ENOSPC` swallowed; unreadable file silently omitted from closure hash | `strace -e inject` (6.8) | Sweep `openat`/`read` faults over source files (Design 3) | No run exits 0 with a digest differing from clean | Injections that never hit; count `(INJECTED)`. `when=` counts per tracee. `io_uring` is invisible | Spark, `strace` present | Yes: untested error branches | ~30 shell | No LD_PRELOAD shim or eBPF | NOW |
| S19-06 | **Kernel-made short write and FD ceiling** (rare) | Partial artifact left by one unchecked `write`; FD leak under load | `prlimit(1)`, `setrlimit(2)` | `trap '' XFSZ; prlimit --fsize=4096 -- <cmd>`; separately `prlimit --nofile=64` | Nonzero exit, no partial file under final name; FD count flat after 1k requests | Runtime may reset SIGXFSZ (`unverified`); low limits fail at startup, proving nothing | Spark | Yes | ~15 | `strace retval=` fakes, which report bytes never written | NEXT |
| S19-07 | **Truncation sweep** of JSON/JSONL inputs | A cut at a line boundary parses cleanly: silent loss in traces, `compile_commands.json`, receipts | ALICE (OSDI'14) crash-prefix idea | For each prefix at line boundaries and ±1 byte, feed parser | Every strict prefix rejected or marked incomplete | JSONL has no end marker; needs count or digest trailer, a format change | Any host | Yes: "parse succeeded" | ~25; maybe a trailer field | Per-parser hand-written bad-input fixtures | NOW |
| S19-08 | **Single-dependency degradation matrix** | Hang on blackholed PG; fact-index outage blocks overlay; missing `clang++`/S2 reported as clean | `docker pause`/`stop`; gray failure (HotOS'17) | Table test: {overlay, fact index, S2, `clang++`, `scip-clang`} × {stopped, paused, absent} → expected envelope | Every cell answers within 5 s deadline (proposed), explicit degraded or closed, never empty-success | Expectations copied from current behavior; write the table first | Docker on Spark/machub | Yes: fail-closed prose | ~60; 0 services | toxiproxy not added: pause gives a blackhole | NOW |
| S19-09 | **Clock rule and step test** | NTP step expires or revives leases; `now()` is frozen at transaction start, so long transactions see expired leases as live | libfaketime; PG date/time functions | Test bans wall-clock subtraction for durations; libfaketime in PG container steps ±1 h; hold a transaction past expiry | 0 banned sites; expired lease never honored | Regex FPs on legitimate timestamps; per-line allow with reason | `NEEDS_INSTALL` libfaketime in test image | Yes: "inline UTC expiry" assumption | ~40; 1 image package | Manual clock review | NOW (lint, long txn); NEXT (step) |
| S19-10 | **Hostile runtime cell** | RO rootfs, UID 65534, empty `PATH`, `TZ=Pacific/Kiritimati`, `LC_ALL=C`, DST dependence | `docker run` flags | One all-hostile cell (Design 3); split only when red | Same pass/skip counts as baseline | Suite skips tools and stays green; assert skip count | `NEEDS_INSTALL`: image with `clang++` and PG (Spark host lacks `clang++`) | Yes: "portable" claim | ~25; 1 test image | No per-variable CI matrix | NEXT |
| S19-11 | **Database collation and timezone determinism** (rare) | Turkish I casing and collation-dependent `ORDER BY` change matches, ordering or hashes. JS `toUpperCase` ignores `LANG`, so process-only locale tests miss this | PG16 ICU locales | Create DB with `--locale-provider=icu --icu-locale=tr-TR --template=template0`; `ALTER DATABASE … SET timezone`; compare digests with `C` | Digests and retrieval IDs identical | Ranking ties cause false diffs; require explicit tie-break | ICU-enabled PG16 | Yes | ~30 | `LANG=tr_TR` process cell | NOW |
| S19-12 | **Path normalization and bidi corpus** | NFC/NFD names hash differently on APFS and ext4; RTL override spoofs a decision card | UAX #15; Trojan Source (CVE-2021-42574) | Fixture repo built at test time with NFC, NFD, RTL, newline and space names; ingest on machub and Spark | Cross-host digest equal or explicit rejection; bidi controls escaped | Git `core.precomposeunicode` can hide the case; record it | Both hosts | Yes | ~40 | Single-host path fixtures | NEXT |
| S19-13 | **Resource cliff for Postgres** | WAL disk full, 99% disk, OOM-killed backend leaves service wedged | Docker `--tmpfs`, `--memory`, `--memory-swap` | PG on a small tmpfs and memory cap, ingest until failure, lift limit, restart | Typed error; restart recovers; invariants 0; committed rows retained before restart | tmpfs is lost with the container, so restart inside it or use a sized volume; tmpfs counts against memory | Spark Docker | Yes | ~40 | No disk-filler tooling | NEXT |
| S19-14 | **Expand-contract and 4-cell version matrix** | Old writer corrupts new schema; new reader fails on old rows; blocking DDL | Expand/contract pattern; squawk | Worktree at previous release; run {old,new code} × {old-shape data,new-shape data} on migrated schema, plus MCP client/server cross cells; `SET lock_timeout='2s'` | 4/4 cells pass invariants; old code on new schema passes before contract | Empty migration passes trivially; seed with old writer. No release tags is `unverified` | Git, PG16; squawk `NEEDS_INSTALL` | Yes: "migrations are backward compatible" | ~60 | Hand review of rollback safety | NEXT |
| S19-15 | **Shadow replay diff** (read-only) | Retrieval, envelope or truncation regressions between builds | `jq -S`, `diff` | Replay a fixed query corpus against old and new servers on one DB snapshot; diff normalized JSON | 0 unexplained diffs | Over-normalizing hides bugs; allowlist volatile fields only | Spark | Partly: eyeball comparison | ~35 | No live traffic mirroring service | NEXT |
| S19-16 | **Power-loss durability** (rare) | Missing file or directory `fsync`. `kill -9` and `docker kill` keep the page cache, so they prove nothing about power loss | LazyFS; `dm-flakey`, `dm-log-writes` | Run PG or artifact writer on LazyFS, drop unsynced data, recover | Acknowledged commits survive; invariants 0 | FUSE semantics differ from ext4/APFS | `NEEDS_INSTALL` LazyFS; `dm-*` needs root | No current check | ~80; FUSE mount | Nothing. Deferred: PG owns durability here; reconsider if the repo writes durable local files | DEFER_WITH_REASON |

## Top 3 Concrete Designs

### 1. Invariant pack and commit failpoint

`BINDING REQUIRED`: `claim`, `edge` and their columns are placeholders. Map them to the real overlay DDL.

```sql
-- invariants.sql : any returned row is a failure
\set ON_ERROR_STOP on
CREATE TEMP VIEW violations AS
WITH RECURSIVE bad(id) AS (
  SELECT dst_id FROM edge WHERE kind = 'RETRACTS_ERROR'
  UNION
  SELECT e.src_id FROM edge e JOIN bad b ON e.dst_id = b.id WHERE e.kind = 'DEPENDS_ON'
)
SELECT 'taint_not_inherited' AS rule, c.id::text AS ref
  FROM claim c JOIN bad USING (id) WHERE NOT c.tainted
UNION ALL
SELECT 'dangling_edge', e.src_id::text FROM edge e
  LEFT JOIN claim c ON c.id = e.dst_id WHERE c.id IS NULL
UNION ALL
SELECT 'duplicate_seq', logical_seq::text FROM claim
  GROUP BY overlay_epoch_uuid, logical_seq HAVING count(*) > 1;

TABLE violations;
DO $$ BEGIN
  IF (SELECT count(*) FROM claim) = 0 THEN RAISE 'vacuous: no claims'; END IF;
  IF EXISTS (SELECT 1 FROM violations) THEN RAISE 'invariant violation'; END IF;
END $$;
```

```sql
-- failpoint.sql : psql -v tbl=claim -f failpoint.sql  (ephemeral DB only)
CREATE FUNCTION chaos_die() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_terminate_backend(pg_backend_pid());
  PERFORM pg_sleep(1);   -- forces the interrupt before COMMIT completes
  RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER chaos_commit AFTER INSERT ON :tbl
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION chaos_die();
```

### 2. Lost COMMIT acknowledgement

```ts
// tests/chaos/lost-ack.ts
import net from "node:net";
export function lostAckProxy(pgPort: number) {
  const state = { fired: 0 };
  const server = net.createServer((client) => {
    const pg = net.connect(pgPort, "127.0.0.1");
    let poisoned = false;
    client.on("data", (b) => {
      if (!state.fired && /\bcommit\b/i.test(b.toString("latin1"))) poisoned = true;
      pg.write(b);
    });
    pg.on("data", (b) => {
      if (!poisoned) return void client.write(b);
      state.fired++;              // server replied, client never hears it
      client.destroy(); pg.destroy();
    });
    client.on("error", () => pg.destroy());
    pg.on("error", () => client.destroy());
  });
  return { server: server.listen(0), state };
}
// assert: state.fired === 1; retry; exactly one logical effect; run invariants.sql
```

### 3. Syscall sweep (Spark) and hostile cell

```bash
#!/usr/bin/env bash
# sweep.sh SRC_FILE CLEAN_DIGEST -- ingest command that prints a digest on stdout
set -u
src=$1 clean=$2; shift 3
log=$(mktemp) fired=0 bad=0
for fault in openat:error=EMFILE openat:error=EACCES read:error=EIO; do
  out=$(strace -f -qq -o "$log" -P "$src" -e trace=openat,read \
        -e inject="$fault" -- "$@"); rc=$?
  grep -q INJECTED "$log" || { echo "UNKNOWN $fault did not fire"; bad=1; continue; }
  fired=$((fired+1))
  if [ "$rc" -eq 0 ] && [ "$out" != "$clean" ]; then echo "FAIL $fault silent divergence"; bad=1; fi
done
echo "fired=$fired bad=$bad"; exit "$bad"
```

```bash
# NEEDS_INSTALL: bf-test image with bun, clang++, PG16
docker run --rm --read-only --tmpfs /tmp:exec,mode=1777 --user 65534:65534 \
  --network none --memory 2g --memory-swap 2g --ulimit nofile=256:256 \
  -e HOME=/tmp -e TZ=Pacific/Kiritimati -e LC_ALL=C \
  -v "$PWD:/repo:ro" -w /repo bf-test /usr/local/bin/bun test
# Separate test case: spawn the CLI with env PATH="" and expect a typed tool-missing error.
```

## Honest Caveats & Citations

- **Not inspected:** no checkout on machub, none found on Spark (search depth 4), `macbook-pro` SSH timed out, and `Cschaefer732/blueprint-forge` did not resolve on GitHub. LOC figures are estimates.
- **`strace` injection:** [strace(1)](https://man7.org/linux/man-pages/man1/strace.1.html). It needs ptrace permission; Spark's Yama setting is `unverified`. It does not show faults inside the Postgres server unless attached there.
- **eBPF:** `unprivileged_bpf_disabled=2` rules out unprivileged eBPF fault injection. `perf_event_paranoid=4` and the `/dev/kvm` ACL do not affect these designs. macOS SIP limits `dtrace` injection, so fault drills run on Linux.
- **libfaketime:** [wolfcw/libfaketime](https://github.com/wolfcw/libfaketime). It interposes libc, so Bun may bypass it (`unverified`); apply it to Postgres. Cached timestamps need `FAKETIME_NO_CACHE=1`.
- **fsync failure:** Rebello et al., "Can Applications Recover from fsync Failures?", USENIX ATC'20. PG16 panics on fsync failure by default (`data_sync_retry=off`).
- **Other sources:** [LazyFS](https://github.com/dsrhaslab/lazyfs), [squawk](https://github.com/sbdchd/squawk), [Toxiproxy](https://github.com/Shopify/toxiproxy) (considered, not adopted), Pillai et al. OSDI'14 (ALICE), [Trojan Source](https://trojansource.codes/).
- **`scip-clang`:** missing on all reachable hosts, so only its absent cell can be tested.

## Adversarial Self-Check

**How these can be gamed or mislead:**

| Items | Risk | Guard |
|---|---|---|
| 01 | Invariants written from the implementation share its bugs | Derive from spec; seed one violation per rule |
| 02, 03, 05, 06 | Fault never fires and the test passes | Report `UNKNOWN` unless the fired count is above 0 |
| 04, 14 | Small seed data hides lock time and ordering bugs | Seed with old writer; record row counts |
| 07 | Trailer added but not verified | Corrupt the trailer in a negative case |
| 08 | "Degraded" flag set while data is silently missing | Assert payload contents, not only the flag |
| 09 | Ban evaded through a helper alias | Behavior test on lease expiry is the real gate |
| 10 | Skips inflate green | Pin pass and skip counts |
| 11, 15 | Flaky ties cause alert fatigue, then blanket normalization | Fix ordering; review each allowlist entry |
| 12, 13, 16 | One host or filesystem gives false generality | Name the host and filesystem in each result |

Keep 01–03, 05, 07 and 08 as merge gates. Run container and matrix drills nightly or before release, so slow drills do not get disabled.

**Already covered per the Wave 1 census (not re-verified):** cross-plane CAS, transitive retraction and taint on ingest, lease expiry, tail-truncation survival, trace sanitizing, fail-closed `scip-clang`, DB-per-tenant isolation. The proposals attack these under faults rather than rebuild them.

**Not worth building:**
- **Chaos platform (Chaos Mesh, Litmus) or multi-node Jepsen:** there is no cluster or consensus layer in the census.
- **16 KiB vs 4 KiB page matrix:** low value for Bun and Postgres code; revisit if `mmap` or native layout code appears. Running on machub and Spark already covers both sizes incidentally.
- **DNC restore checks:** no DNC data appears in this repo's census; taint and chain invariants apply.
- **In-memory DST and user E2E:** owned by S15 and S09.
