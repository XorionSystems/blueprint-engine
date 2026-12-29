# S04 — Assumption Testing & Premise Falsification Specialist

**Thesis:**
1. The biggest quality leap is to make every environmental premise a row in the overlay plane (`bp_overlay`). Each row has an epistemic state, a probe bound to a host fingerprint, a TTL, and edges to the contracts that rely on it.
2. Today a green `bun test` (180/0) proves behavior on the hosts where it ran. It proves nothing about the premises beneath it: page size, cache-line width, fsync semantics, clock, collation, or whether a skipped probe was skipped silently.
3. When a probe flips to `DISPROVED_ASSUMPTION`, the existing reverse-transitive `UNION` taint machinery marks every dependent contract and receipt. A missing probe fails closed to `UNTESTED_PREMISE`, never to green.

**Evidence limit:** `~/dev/blueprint-forge` is not present on this host (spark-a81e, checked with `ls`). I could not re-read the source, so "already covered" claims rest on `W1-A` text only. Column names in the schemas below are illustrative and must be reconciled with `migrations/overlay/0001_init.sql`.

## Master Proposal Table

| ID | Proposed Addition / Mechanism | Concrete Failure Class Caught | Upstream Tool / Repo / Standard | Exact Command / Harness / Workflow Design | Measurable Target Metric | Counter-Metric (Noise/FP/Gaming/Maint) | Cost/Host Prereq | Replaces Weak/Prose Check? | Tier |
|---|---|---|---|---|---|---|---|---|---|
| S04-01 | **Assumption registry + 5-state machine** in `bp_overlay` (`migrations/overlay/0003_assumptions.sql`). A CHECK constraint makes `VERIFIED_ON_TARGET` unreachable without `probe_sha`, `host_fp`, `observed`, and `observed_at`. | "Verified" claims with no executable evidence. Prose premises such as "cache line is 128" that sit in a comment and drift. | Epistemic-state idea from Toulmin warrants and Hyrum's Law; Postgres 16 `CREATE TYPE ... AS ENUM` | Migration plus `bp-ingest assume {list,probe,expire}` (proposed). `psql -c "SELECT state,count(*) FROM bp_overlay.assumption_effective GROUP BY 1"` | 100% of `VERIFIED_ON_TARGET` rows carry probe_sha+host_fp (constraint-enforced, so 0 violations). Share of contracts with ≥1 linked assumption ≥80%. | Registry bloat: rows nobody reads. Cap at one row per (claim, host-class). Count rows with zero dependents and prune. | Zero new installs; Postgres 16 present on spark (16.14) and machub (16.16). | Yes: replaces prose "assumes 128B" comments | NOW |
| S04-02 | **Assumption Dependency Graph (ADG)** with `assumption_edge`. Edges point to contracts, fact-index rows, truth-receipts, and other assumptions. A flip to `DISPROVED_ASSUMPTION` runs the existing reverse-transitive `UNION` CTE and writes taint with provenance `ASSUMPTION_DISPROVED:<id>`. | Silent staleness: a disproved premise leaves downstream receipts looking green. | Reuses the repo's `RETRACTS_ERROR` taint path (`W1-A`). Recursive `UNION` is cycle-safe (SQL:1999). | Query in Schema A. Test: seed A→B→C, disprove A, assert B and C tainted and unrelated D untouched. Run through `bun test tests/pg-overlay.test.ts`. | Mean time disproof→all dependents tainted <1 txn. 100% of disproved-fixture dependents tainted. 0 false taints on the control subgraph. | Over-taint: `HARD` vs `SOFT` edge strength. `SOFT` edges only warn. Without this the graph is turned off by humans. | Zero new installs; one DDL file. | Yes: replaces "remember to re-check X when Y changes" | NOW |
| S04-03 | **Host-fingerprint-bound receipts with dual expiry.** `host_fp = sha256(canonical{uname -srm, pagesize, cacheline, HWCAP bits, toolchain versions, PG minor, collation versions, locale, TZ db})`. A receipt expires when TTL elapses or when the host's current `host_fp` differs. | Premise verified on `macbook-pro` and silently reused for `spark` or `machub`. A verification that outlives a kernel or minor-version upgrade. | Pattern from SLSA/in-toto attestations (subject digest + predicate) | `bp-ingest assume fingerprint --json`. The same command runs on all three hosts and the receipt is stored with its hash. | Cross-host receipt reuse = 0. After a toolchain bump, 100% of affected assumptions drop to `UNTESTED_PREMISE` within one reconcile pass. | Fingerprint over-sensitivity (e.g., a PATH tweak) causes mass expiry. Keep a whitelist of fields and version only the major.minor of each. | `macbook-pro`, `spark`, `machub`. `nova-win` is UNREACHABLE and stays `UNTESTED_PREMISE`. | Yes | NOW |
| S04-04 | **RARE — Durability-semantics probe.** Checks that the claimed durability primitive does what the contract assumes. macOS `fsync` does not flush the drive cache, so `fcntl(F_FULLFSYNC)` is needed. Postgres on macOS needs `wal_sync_method=fsync_writethrough`. The probe also covers the Linux post-fsync-error semantic. | Cross-plane CAS (`overlay_epoch_uuid`, `logical_seq`) assumes a committed epoch survives power loss, but `machub`/`macbook-pro` dev Postgres may ack from drive cache. After a failed `fsync`, a retry can return success while dirty pages are dropped ("fsyncgate"). | `pg_test_fsync` (PG contrib; presence `unverified`). Apple `fsync(2)` man page (F_FULLFSYNC). PG docs `wal_sync_method`. ALICE (Pillai et al., OSDI'14). Rebello et al. (USENIX ATC'20). | `psql -Atc "SHOW wal_sync_method; SHOW fsync; SHOW full_page_writes"` per host. `pg_test_fsync -s 5 -f $TMP/x` and compare ops/s of `fsync` vs `fsync_writethrough`. An unrealistically fast fsync (>≈50k ops/s on a consumer SSD) marks the claim `UNTESTED_PREMISE`. No root for these. Crash-consistency tests with `dm-log-writes` need root, so flag `NEEDS_ROOT`. | Every host's WAL sync method is recorded. Zero `VERIFIED` durability claims on a host where the probe saw cache-ack timing. | Timing heuristics give false verdicts on NVMe with PLP. Do not claim physical proof. The state is `TESTED_ASSUMPTION`, never `VERIFIED`, absent a real power cut. | `spark`, `machub`, `macbook-pro`; `dm-log-writes` and fault injection need root | Yes: replaces "WAL is durable" prose | NEXT |
| S04-05 | **RARE — Memory-geometry probe.** Records page size and cache-line width, and separately measures the false-sharing granule with a stride microbenchmark. `hw.cachelinesize` and sysfs `coherency_line_size` report the advertised line, not the coherence granule that matters for padding. | The `128 B` vs `64 B` premise behind `alignas` and ABI-layout assertions in Truth 1. A page-size assumption (16 KiB on Darwin) applied to Linux aarch64, where 4/16/64 KiB kernels all exist. `W1-B` only verified Darwin page size, so the `spark` value is `unverified`. | Linux sysfs cacheinfo. `getconf PAGESIZE`. Apple `sysctl hw.pagesize hw.cachelinesize`. Padding-reliability literature (e.g., Folly `hardware_destructive_interference_size`). | On macOS: `sysctl hw.pagesize hw.cachelinesize`. On Linux: `getconf PAGESIZE LEVEL1_DCACHE_LINESIZE; cat /sys/devices/system/cpu/cpu0/cache/index0/coherency_line_size`. Plus a 2-thread stride test over a 2 MiB buffer at strides 32, 64, 128, 256 B. The knee gives the empirical granule. | Reported granule equals measured knee on every host. 0 contracts depend on `alignas(128)` unless that assumption is `VERIFIED_ON_TARGET` for the target host class. | Microbench noise from DVFS and scheduler. Require ≥30 trials and a ratio test, not an absolute time. Gaming: tuning stride to the expected answer, so fix the stride set in the probe spec. | `macbook-pro`, `machub` (cc: Apple clang), `spark` (g++ 13) | Yes | NOW |
| S04-06 | **ISA / HWCAP probe** for `SVE`, `SVE2`, `SME`, `MTE`, `FEAT_*`. Linux reads `getauxval(AT_HWCAP/AT_HWCAP2)`. macOS reads `sysctl hw.optional.arm.FEAT_*`. | Code or tests assuming a feature that is present on one host and absent on another (e.g., SME on newer Apple silicon but not on every fleet node, and MTE absent on Apple silicon). Per-host expectations beyond what `W1-B` verified are `unverified`. | Linux `Documentation/arch/arm64/elf_hwcaps.rst`. Apple "Determining Instruction Set Characteristics" docs. | Linux: `python3 -c 'import ctypes;l=ctypes.CDLL(None);print(l.getauxval(16),l.getauxval(26))'`. macOS: `sysctl -a \| grep hw.optional.arm`. Store the full bitset. | 0 contracts that implicitly need a feature without an edge to its ISA assumption. | Feature presence ≠ OS-enabled (e.g., SME may need a prctl on Linux). Record "present" and "usable" as separate claims. | `spark`, `macbook-pro`, `machub`. Compiler-flag side needs `clang++`, which is `MISSING` on `spark`. | Yes | NEXT |
| S04-07 | **RARE — Clock-premise inversion for leases.** Inject a `Clock` interface into lease and expiry code, then run tests that step wall time backward, forward, and across DST and leap-second boundaries. Also assert use of `clock_timestamp()` where `now()` (frozen at transaction start) would make leases look fresh. | `W1-A` says "inline UTC lease expiry". A wall-clock step by NTP, VM resume, or leap smear can resurrect an expired lease or expire a live one. Postgres `now()` is constant inside a transaction. Linux `CLOCK_MONOTONIC` stops on suspend while `CLOCK_BOOTTIME` does not. | `libfaketime` (wolfcw). `clock_gettime(2)`. PG docs "Date/Time Functions" (`now()` vs `clock_timestamp()`). | `bun test` with injected fake clock. DB side: `psql` session using `SET LOCAL TIME ZONE` plus a stepped test clock. Process side: `faketime '@2027-01-01 00:00:00' bun test tests/pg-overlay.test.ts` (`libfaketime` is `NEEDS_INSTALL`). | 100% of lease-using code paths take an injected clock. 0 lease double-grants across 10⁴ randomized clock-step schedules. | Faketime breaks TLS validity checks and `psql` itself. Scope it to unit tests, not integration. | libfaketime `NEEDS_INSTALL` (apt on spark; brew on macOS). Injection needs no install. | Yes | NOW |
| S04-08 | **RARE — Path-identity premise across hosts.** Assert that canonical paths hash the same when a repo moves between macOS (APFS: case-insensitive by default, normalization-insensitive) and Linux (case- and byte-sensitive). Probe: create `a`/`A` and NFC/NFD names in a temp dir and observe. | `closure-hash` (Truth 1) and `repo-intake` can hash different path bytes for the same logical file. Two files that differ only by case collide on macOS but not on Linux. This is a cross-host nondeterminism bug that a single-host test never sees. | Unicode UAX #15 (normalization forms). Apple APFS reference. POSIX `pathconf(_PC_CASE_SENSITIVE)` (BSD/macOS only). | `python3 -I probe_fs.py`: `touch a A; ls`, and `touch $'\u00e9' $'e\u0301'; ls`, recording counts. Then run `closure-hash` on one checkout copied across `spark` and `macbook-pro` and diff. | Same tree → same `closure-hash` on all hosts (diff = 0). Case/NFC collisions detected before hashing, 100%. | Real repos rarely have colliding names, so low hit rate. Keep it as a cheap fixture rather than a continuous check. | Needs `spark` + `macbook-pro` or `machub` | Yes | NOW |
| S04-09 | **RARE — Collation and locale drift probe.** Record the `datcollate`, ICU and glibc collation versions per tenant DB. Run `bt_index_check` (amcheck) on text-keyed indexes and the `pg_collation_actual_version()` mismatch check. | The glibc 2.28 collation change corrupted btree indexes after OS upgrades. Overlay unique text keys (e.g., symbol path) can then admit duplicates or lose rows. The fleet mixes Ubuntu glibc (`spark`) with Homebrew PG on macOS (`machub`, 16.16). | PG wiki "Locale data changes". `amcheck` contrib. `pg_collation_actual_version()`. | `psql -Atc "SELECT datname,datcollate,datcollversion FROM pg_database"` and `SELECT bt_index_check(c.oid) FROM pg_class c JOIN pg_index i ON i.indexrelid=c.oid WHERE c.relkind='i'` per tenant DB. | 0 mismatches between recorded and actual collation versions. Any mismatch auto-moves dependent assumptions to `UNTESTED_PREMISE`. | amcheck is slow on big indexes and can lock. Run on the DB-per-tenant copies, never the primary, and sample. | `amcheck` extension must be installable (`unverified`). `psql` is present on `spark` and `machub`. | Yes | NEXT |
| S04-10 | **Isolation-level / CAS premise tests.** Check the cross-plane CAS (`expected_dep_shas`) against the Hermitage anomaly matrix under READ COMMITTED, REPEATABLE READ, and SERIALIZABLE using two-session interleavings. | Lost update or write skew in CAS when the code silently assumes snapshot isolation. | Hermitage (ept/hermitage). Jepsen Elle (Kingsbury & Alvaro, VLDB'20). PG docs "Transaction Isolation". | Two `psql`/`bun` sessions with a barrier. Run each Hermitage scenario against the exact CAS `UPDATE ... WHERE logical_seq = $expected`. Optionally feed histories to `elle` (JVM, `NEEDS_INSTALL`). | 0 anomalies at the isolation level the code claims. Each anomaly found creates a `DISPROVED_ASSUMPTION` row. | Interleavings are flaky if timing-based. Use advisory-lock barriers so they are deterministic. | `psql` on `spark`/`machub`. Elle needs install. | Partially (existing CAS tests are happy-path per `W1-A`, `unverified`) | NEXT |
| S04-11 | **Toolchain-skew receipt matrix.** Run the same 180-test baseline on each host and record per-host pass/fail, so "180 pass" becomes "180 pass on {host_fp}". `W1-B` shows bun 1.5.0 vs 1.4.4, node 22 vs 24, Python 3.12/3.13/3.15, git 2.43/2.50/2.52. | A baseline measured on one host being treated as fleet-wide truth. | `bun test`, `uv` (present on all three) | `ssh <host> 'cd ~/dev/blueprint-forge && bun test 2>&1 \| tail -5'` plus the S04-03 fingerprint, written as `TESTED_ASSUMPTION` rows. | 3/3 reachable hosts have a receipt; unreachable hosts are listed as `UNTESTED_PREMISE` rather than omitted. | Skew matrix fatigue: only bump the receipt on a fingerprint change, not each commit. | `spark`, `macbook-pro`, `machub`; `nova-win` UNREACHABLE | Yes | NOW |
| S04-12 | **Implicit-assumption static extractor.** Use the TypeScript compiler API (`tsc` 7.0.2 is present on `spark` and `macbook-pro`) to mine magic constants (`64`, `128`, `4096`, `16384`, `1<<n`), `Date.now()`/`new Date()`, retry and timeout literals, `LIMIT` without tie-break `ORDER BY`, regexes, and comments matching `assume\|always\|never\|guaranteed\|must be unique`. Emit candidates as `UNTESTED_PREMISE`. | Premises that exist only in code shape. Examples: a retry count that presumes a latency; `ORDER BY` without a unique tiebreaker presuming insertion order. | TypeScript compiler API. `ast-grep` (`NEEDS_INSTALL`). Semgrep (`NEEDS_INSTALL`). | `bun run tools/extract-assumptions.ts packages/ forge/ --out candidates.json`. Triage queue capped at 25 rows per run. | Reviewed-candidate precision ≥40% in the first 100. ≥10 `DISPROVED` or `TESTED` conversions per quarter. | Flood and fatigue: cap, rank by dependents, and dedupe by (file, constant). Never auto-promote beyond `UNTESTED_PREMISE`. | Zero installs (TS API route). | Yes: replaces review-time "did anyone assume…" prose | NOW |
| S04-13 | **RARE — Capability preflight with "skip ≠ pass".** A preflight records each capability as `USABLE`, `DENIED(reason)`, or `ABSENT`. Any test gated on a denied capability reports `UNTESTED_PREMISE`, never green. Covers `perf_event_paranoid=4`, `unprivileged_bpf_disabled=2`, `/dev/kvm` ACL, and macOS SIP with dtrace. | The Truth 4 `perf stat` Tier-2 gate cannot run unprivileged on `spark` (paranoid 4). `W1-B` shows `kvm_open` failing with a traceback, so KVM-assuming work would silently fall back to emulation (TCG) and distort timing. dtrace is present on macOS but restricted under SIP (enabled). | Linux `Documentation/admin-guide/perf-security.rst`. `sysctl kernel.unprivileged_bpf_disabled` docs. Apple SIP docs. | `cat /proc/sys/kernel/perf_event_paranoid; perf stat -e instructions:u true; test -r /dev/kvm -a -w /dev/kvm; csrutil status`. Persist each outcome. | 0 silent skips: skipped gates = 0 without a matching `DENIED` row. | Alert fatigue if each denial pages. Treat denial as a state, not an alert. Gaming: a perf gate marked `NOT_APPLICABLE` to dodge it, so require a written reason string. | `spark`, `macbook-pro`, `machub`. Changing the sysctl needs root (`NEEDS_ROOT`) and is out of scope. | Yes: replaces "gate skipped if perf unavailable" | NOW |
| S04-14 | **Premise-inversion CI + network fault tests.** Seeded fault schedules inverting clock, fs, randomness, and network (latency, loss, MTU 1280, reset-after-N-bytes). Use Toxiproxy between Query Plane clients and the server. | Retry/idempotency assumptions that hold only on loopback. PMTU black holes on tunneled links (MTU 1280 on typical WireGuard-class tunnels is `unverified` for this fleet). | Toxiproxy (Shopify). FoundationDB simulation (Zhou et al., SIGMOD'21). `fast-check` model-based commands. RFC 4821 (PLPMTUD). | `docker run -d --net=host ghcr.io/shopify/toxiproxy` (docker is present on all three hosts). Then a `bun test` suite that adds `latency`, `reset_peer`, `limit_data` toxics against `packages/query-plane/src/server.ts`. | 0 duplicate effects under 10³ seeded schedules. Each failing seed is stored and replayable. | Flaky from real time. Use seeds and a virtual clock. Cost grows with schedule count, so cap the CI budget. | Docker on all three. Toxiproxy image pull. Antithesis-style full DST is `NEEDS_NEW_HOST`/commercial, so out of scope. | Yes | NEXT |
| S04-15 | **Probe mutation + counter-assumption red-team.** Every probe must be killed by a planted-false environment: a fake `sysctl` or `getconf` shim, `faketime`, a `LD_PRELOAD`ed `fsync` that returns 0 without flushing. A separate red-team pass generates "how could this be false" for each `VERIFIED_ON_TARGET` row and must attach a runnable falsifier or mark `NO_FALSIFIER_FOUND`. | Vacuous probes that always return the expected value, so "verified" means nothing. | Reuses the repo's mutant zoo + pristine-code-rejection pattern (`W1-A` Truth 3/4). Mutation testing idea (DeMillo et al.). | `bun test tests/probe-mutants.test.ts` runs each probe against its shim and asserts the verdict flips. | Probe kill rate ≥95% of planted-false environments. Each `VERIFIED` row has ≥1 falsifier attempt on record. | Shims drift from reality: pin them to documented outputs. Red-team agents can invent unfalsifiable "falsifiers", so require a runnable command that exits nonzero on disproof. | Zero installs for shims. | Yes | NEXT |
| S04-16 | **GPU memory-model assumption** (unified on GB10 vs discrete on RTX 5080 `nova-win`). | Code assuming zero-copy or pinned-memory cost that is true only on one device class. | NVIDIA CUDA docs (unified memory) | `nvidia-smi -q -d MEMORY` | n/a | n/a | `nova-win` UNREACHABLE; `W1-A` file map shows no GPU path in blueprint-forge. | No | DEFER_WITH_REASON: no GPU code in the repo, and the only discrete-GPU host is unreachable. Revisit when a CUDA path lands. |

## Top 3 Concrete Schemas / Runnable Designs

### A. Assumption registry, dependency graph, and auto-taint (S04-01, S04-02, S04-03)

```sql
-- migrations/overlay/0003_assumptions.sql  (column names illustrative; reconcile with 0001_init.sql)
CREATE TYPE bp_overlay.assumption_state AS ENUM
  ('VERIFIED_ON_TARGET','TESTED_ASSUMPTION','UNTESTED_PREMISE','DISPROVED_ASSUMPTION','NOT_APPLICABLE');

CREATE TABLE bp_overlay.assumption (
  assumption_id  text PRIMARY KEY,                 -- 'geom.cacheline_bytes@aarch64-darwin'
  domain         text NOT NULL CHECK (domain IN
                   ('durability','geometry','isa','clock','path','collation','isolation','toolchain','capability','network')),
  claim          jsonb NOT NULL,                   -- {"op":"eq","key":"cacheline_bytes","value":128}
  state          bp_overlay.assumption_state NOT NULL DEFAULT 'UNTESTED_PREMISE',
  probe_id       text,
  probe_sha      text,                             -- sha256 of probe source
  host_fp        text,                             -- S04-03 fingerprint hash
  observed       jsonb,
  observed_at    timestamptz,
  ttl_seconds    integer NOT NULL CHECK (ttl_seconds > 0),
  na_reason      text,
  CONSTRAINT verified_needs_evidence CHECK (
    state <> 'VERIFIED_ON_TARGET'
    OR (probe_sha IS NOT NULL AND host_fp IS NOT NULL AND observed IS NOT NULL AND observed_at IS NOT NULL)),
  CONSTRAINT na_needs_reason CHECK (state <> 'NOT_APPLICABLE' OR na_reason IS NOT NULL)
);

CREATE TABLE bp_overlay.assumption_edge (
  assumption_id  text NOT NULL REFERENCES bp_overlay.assumption,
  dependent_kind text NOT NULL CHECK (dependent_kind IN ('contract','fact','receipt','assumption')),
  dependent_id   text NOT NULL,
  strength       text NOT NULL DEFAULT 'HARD' CHECK (strength IN ('HARD','SOFT')),
  PRIMARY KEY (assumption_id, dependent_kind, dependent_id)
);

-- Expiry is computed on read, not stored: timestamptz + interval is STABLE, so it cannot be a GENERATED column.
CREATE VIEW bp_overlay.assumption_effective AS
SELECT a.*,
  CASE WHEN a.state IN ('VERIFIED_ON_TARGET','TESTED_ASSUMPTION')
        AND a.observed_at + make_interval(secs => a.ttl_seconds) < clock_timestamp()
       THEN 'UNTESTED_PREMISE'::bp_overlay.assumption_state
       ELSE a.state END AS effective_state
FROM bp_overlay.assumption a;

-- Dependents to taint when :id is disproved. UNION (not UNION ALL) makes it cycle-safe.
WITH RECURSIVE dep(kind, id) AS (
  SELECT dependent_kind, dependent_id FROM bp_overlay.assumption_edge
   WHERE assumption_id = :id AND strength = 'HARD'
  UNION
  SELECT e.dependent_kind, e.dependent_id
    FROM dep d JOIN bp_overlay.assumption_edge e
      ON d.kind = 'assumption' AND e.assumption_id = d.id AND e.strength = 'HARD'
)
SELECT kind, id FROM dep;
```

### B. Probe spec and receipt for memory geometry (S04-05, with S04-03)

```yaml
# probes/geometry.cacheline.yaml
probe_id: geom.cacheline_bytes
domain: geometry
claim: { key: cacheline_bytes, op: eq, value: 128 }   # expectation per host class, not a global
ttl_seconds: 2592000                                    # 30 days; also expires on host_fp change
steps:
  - id: advertised
    darwin: ["sysctl", "-n", "hw.cachelinesize"]
    linux:  ["cat", "/sys/devices/system/cpu/cpu0/cache/index0/coherency_line_size"]
  - id: measured
    cmd: ["bun", "run", "probes/false-sharing.ts", "--strides", "32,64,128,256", "--trials", "30"]
verdict:
  VERIFIED_ON_TARGET: "advertised == measured_knee == claim.value"
  DISPROVED_ASSUMPTION: "measured_knee != claim.value"
  UNTESTED_PREMISE: "advertised != measured_knee"   # disagreement is not proof either way
on_missing_tool: UNTESTED_PREMISE                     # never green
```

```json
{
  "assumption_id": "geom.cacheline_bytes@aarch64-darwin",
  "host_fp": "sha256:<64-hex>",
  "advertised": 128,
  "measured_knee": 128,
  "stride_ratios": {"32": 2.1, "64": 1.9, "128": 1.0, "256": 1.0},
  "trials": 30,
  "state": "VERIFIED_ON_TARGET",
  "observed_at": "2026-12-29T00:00:00Z"
}
```

Fleet values are `unverified` for `spark`: `W1-B` recorded `cacheline=128; pagesize=16384` only on the two macOS hosts.

### C. Clock premise-inversion harness (S04-07)

```ts
// tests/premise-clock.test.ts — assumes lease code takes a Clock; if it does not, that is finding #1.
import { test, expect } from "bun:test";
interface Clock { wallMs(): number; monoMs(): number }
class FakeClock implements Clock {
  constructor(public w = 1_800_000_000_000, public m = 0) {}
  wallMs() { return this.w } monoMs() { return this.m }
  tick(ms: number) { this.w += ms; this.m += ms }
  stepWall(ms: number) { this.w += ms }          // NTP step: wall moves, monotonic does not
}
test("lease survives backward wall step", () => {
  const c = new FakeClock(); const lease = grantLease(c, { ttlMs: 30_000 });
  c.tick(10_000); c.stepWall(-3_600_000);        // wall clock jumps back 1h
  expect(isExpired(lease, c)).toBe(false);
  expect(c.monoMs() - lease.grantedMono).toBeLessThan(30_000);
});
test("lease expires despite forward wall step only if monotonic agrees", () => {
  const c = new FakeClock(); const lease = grantLease(c, { ttlMs: 30_000 });
  c.stepWall(+3_600_000);                        // wall jumps forward, no real time passed
  expect(isExpired(lease, c)).toBe(false);       // would wrongly be true if expiry uses wall time
});
```

Run it with `bun test tests/premise-clock.test.ts` (proposed file). `grantLease` and `isExpired` stand in for the real overlay API, whose signatures I could not read. Against the real code these tests may fail, because `W1-A` describes expiry as "inline UTC lease expiry". A failure is the intended outcome and becomes a `DISPROVED_ASSUMPTION` row.

## Honest Caveats & Citations

- **Repo not inspected.** `~/dev/blueprint-forge` does not exist on this host. Everything about repo internals comes from `W1-A`. Code-level claims (lease expiry design, CAS statement shape) are `unverified` until read.
- **`perf_event_paranoid=4`** is an Ubuntu/Debian kernel patch value that blocks all unprivileged perf use, including user-space counting. See the Linux kernel's `perf-security.rst`. `unprivileged_bpf_disabled=2` means disabled by default but changeable by an administrator. Both need root to change (`NEEDS_ROOT`).
- **`/dev/kvm`** is `crw-rw----+` (ACL) and `W1-B` recorded a failed open. Treat KVM as `DENIED` until a probe opens it successfully.
- **macOS SIP** is enabled on both Macs. dtrace is present but restricted; `xctrace` is the usable profiler.
- **`scip-clang`** is `MISSING` everywhere, and its documented no-PCH requirement (already handled by the PCH-disabled `compile_commands.json`) means it cannot be probed here.
- **Missing from the fleet (`W1-B`):** `z3`, `cbmc`, `klee`, `valgrind`, `hyperfine`, `ast-grep` (not listed, so assume absent). Mark any proposal using them `NEEDS_INSTALL`.
- **`nova-win` UNREACHABLE.** Its toolchain is `unverified` beyond the earlier UE 5.8.3 / RTX 5080 probe.
- **`pg_test_fsync` and `amcheck`:** presence in the installed Postgres packages is `unverified`.
- **Citations:**
  - Pillai et al., "All File Systems Are Not Created Equal" (ALICE), OSDI'14.
  - Rebello et al., "Can Applications Recover from fsync Failures?", USENIX ATC'20.
  - PostgreSQL docs: `wal_sync_method`, Transaction Isolation, Date/Time Functions; PG wiki "Locale data changes".
  - Hermitage (`ept/hermitage`).
  - Jepsen Elle (Kingsbury & Alvaro, VLDB'20).
  - FoundationDB simulation testing (Zhou et al., SIGMOD'21).
  - Toxiproxy (Shopify).
  - `libfaketime` (wolfcw).
  - `fast-check`.
  - RFC 4821 (PLPMTUD).
  - Unicode UAX #15.
  - Linux `elf_hwcaps.rst` and `perf-security.rst`.
  - Apple `fsync(2)` man page.

  I did not re-fetch these in this session, so exact section wording is `unverified`.

## Adversarial Self-Check

**How each item could be gamed, cause fatigue, or give false confidence**
- **S04-01/02:** An agent can mark everything `NOT_APPLICABLE`. The CHECK requires `na_reason`, but a lazy reason string still passes. Add a periodic sample audit of `NOT_APPLICABLE` rows. Marking every edge `SOFT` defeats tainting, so report the share of `SOFT` edges as a counter-metric.
- **S04-03:** An over-broad fingerprint expires everything weekly, and people stop trusting the system. An under-broad one hides real drift. The whitelisted-field list needs an owner.
- **S04-04:** A fast fsync timing does not prove durability. Reporting `VERIFIED_ON_TARGET` for it would be false confidence, so it caps at `TESTED_ASSUMPTION`.
- **S04-05:** The measured knee can be tuned toward the expected answer. Fixing the stride set and trial count in the spec limits that, but does not remove it.
- **S04-07:** Passing with an injected `FakeClock` proves nothing about code paths that still call `Date.now()` directly. Pair it with the S04-12 extractor to find those.
- **S04-12:** Candidate floods cause triage fatigue. The 25-row cap and dependents-ranked ordering are the guard. A reviewer who accepts all candidates without evidence produces `TESTED_ASSUMPTION` rows with no value.
- **S04-13:** `DENIED` becomes a permanent excuse. Show the count of gates stuck as `DENIED` for more than 30 days on the dashboard.
- **S04-15:** Probe-mutant shims can drift from real tool output. A probe that kills its own shim can still miss a real host quirk.
- **General:** A green assumption dashboard can itself be false confidence. It reports only premises someone thought to register. The extractor and red-team pass reduce that gap but cannot close it.

**Already covered, or not worth building**
- *Already covered (per `W1-A`, not re-read):*
  - Taint propagation: reverse-transitive `UNION` and taint inheritance on ingest. S04-02 reuses it and does not rebuild it.
  - Cross-plane CAS: `overlay_epoch_uuid`, `logical_seq`, `expected_dep_shas`.
  - Allowlist trace sanitizer with 0 secret leaks. Out of my scope.
  - Mutant zoo with pristine-code rejection. S04-15 reuses its pattern.
  - 3× clean-clone receipt: it proves reproducibility on the same host class, not that environmental premises hold.
  - Fail-closed `scip-clang`.
- *Not worth building:*
  - **Full DST (Antithesis/FoundationDB-style):** it needs a deterministic hypervisor or rewritten I/O layer. S04-14's seeded-fault approach captures most of the value at a fraction of the cost.
  - **GPU memory probes (S04-16):** no GPU code in the repo and the discrete-GPU host is unreachable.
  - **Physical power-cut durability testing:** it needs hardware this fleet does not have. S04-04 stops at `TESTED_ASSUMPTION` by design.
  - **TLS/FIPS/OpenSSL-major probing as its own item:** the 180 tests give no sign TLS is on a critical path in the file map. It folds into S04-11's skew matrix (`openssl version` plus bun/node versions).
- *Out of scope:* prose rules and directives belong to S05, and product goals to S06.
