# S11 — Code & Microarchitectural Performance Engineer

**Thesis:** Gate on deterministic work (plan shape, buffers, WAL records, growth exponent) inside the existing `bun test`, because wall-clock thresholds are noisy and hide algorithmic regressions on small fixtures.
Give every timing or counter result a host fingerprint and `PASS | FAIL | UNKNOWN`, so a blocked counter can never read as green.
Borrow the statistics and load tools (`benchstat`, `hyperfine`, `oha`), and add no service, dashboard or time-series store.

## Master Proposal Table

LOC figures are estimates. "Nothing; adds coverage" means I found nothing to delete, because I could not read the source.

| ID | Proposed Addition / Mechanism | Concrete Failure Class Caught | Upstream Tool / Repo / Standard | Exact Command / Harness / Workflow Design | Measurable Target Metric | Counter-Metric (Noise/FP/Gaming/Maint) | Cost/Host Prereq | Replaces Weak/Prose Check? | Estimated Custom LOC & New Moving Parts | What Gets Deleted / Replaced | Tier |
|---|---|---|---|---|---|---|---|---|---|---|---|
| S11-01 | Work-budget and seq-scan gate for hot queries | Lost index, plan regression, temp spill, write amplification | Postgres `EXPLAIN` | Seed scaled fixture, `VACUUM ANALYZE`, run `EXPLAIN (ANALYZE, BUFFERS, WAL, FORMAT JSON)` in `BEGIN … ROLLBACK` (Schema 1) | 0 seq scans on tables ≥10k rows unless allowlisted; blocks ≤1.2× baseline; 0 temp blocks | Baselines re-blessed to pass; planner differs by PG minor and stats | Existing ephemeral PG16 | Yes: any latency-only or "uses index" claim | ~60 LOC, 0 services | Any wall-clock asserts in unit tests (presence unverified) | NOW |
| S11-02 | Perf receipt with host fingerprint and tri-state | A gate that "passes" because counters were unavailable, or compares different hosts | Linux perf security docs | JSON Schema 2; any missing or unsupported counter, or fingerprint mismatch, gives `UNKNOWN` | 100% of perf verdicts carry a receipt; 0 `PASS` with null metrics | `UNKNOWN` fatigue if never fixed; cap its age | None | Yes: bare exit 0 | ~40 LOC, 1 schema | Ad hoc result formats in the Tier-2 `perf stat` gate (verify) | NOW |
| S11-03 | A/B statistics with an A/A control | Noise sold as speedup; order, thermal and code-layout bias | `golang.org/x/perf/cmd/benchstat` (median, CI, Mann-Whitney U) | Bun loops print Go benchmark lines; alternate base and head, n≥10 each; run A/A first (Schema 3) | Fail on >5% median regression with p<0.05; A/A shows no significant delta | Many benchmarks inflate false positives; batching and dead-code elimination can game loops | `NEEDS_INSTALL`; Go is on macbook and machub | Yes: single-run "faster" claims | ~30 LOC | No need for custom median/MAD/bootstrap code | NOW |
| S11-04 | Cold-start and fact-index rebuild latency | Startup import bloat; "rebuildable" plane that takes too long or rebuilds wrong | `sharkdp/hyperfine` | `hyperfine --warmup 3 --runs 20 'bin/bp-ingest --help'`; separately drop the fact DB, rebuild, compare row checksums | Rebuild parity 100%; time budget set from first 10 runs | Page cache makes "cold" warm; label it warm unless caches are dropped (needs root) | `NEEDS_INSTALL` | Yes: rebuildability asserted without timing | ~25 LOC | Nothing; adds recovery evidence | NOW |
| S11-05 | Empirical complexity fit | O(n²) ingest, closure hashing, or reverse-transitive `RETRACTS_ERROR` on deep or diamond graphs | Log-log regression; Goldsmith et al., FSE 2007 | Sizes 10²–10⁴ per PR, to 10⁶ nightly; fit slope of blocks and rows, not time; chain, fan-out and diamond shapes | Slope ≤1.15 for ingest and traversal; lookup blocks grow ≤log n | Friendly graph shape games it; fix the adversarial shapes | Existing PG16; 10⁶ on spark | Yes: "scales fine" | ~70 LOC | Nothing; no existing tool covers it | NOW |
| S11-06 | **Rare:** generic-plan flip under tenant or fan-out skew | Fast for 5 prepared executions, then a generic plan goes pathological | Postgres `PREPARE`, `plan_cache_mode` | Run each hot statement ≥10× with a skewed parameter; also force `force_generic_plan` and re-apply S11-01 | Generic plan blocks ≤2× custom plan | Irrelevant if the driver never prepares (unverified) | Existing PG16 | No; new | ~25 LOC | Nothing; reuses S11-01 walker | NOW |
| S11-07 | **Rare:** pinned xmin horizon and lost HOT updates | Idle transaction blocks VACUUM; lease-renewal churn bloats indexes while tests stay green | `pg_stat_user_tables`, `pg_stat_activity.backend_xmin` | Hold one `REPEATABLE READ` transaction, churn 10⁵ lease updates, release, `VACUUM`, sample | Dead tuples recover after release; HOT ratio ≥0.8 where no indexed column changes | Stats lag; autovacuum timing varies; indexed updates are legitimately non-HOT | PG16 | No; new | ~50 LOC | Nothing; covers long-run state unit tests miss | NEXT |
| S11-08 | **Rare:** durability-honesty stamp | macOS `fsync` does not flush the drive cache, so Mac commit latency looks great and is not durable | Apple `fsync(2)`, `pg_test_fsync`, `wal_sync_method`, SQLite `fullfsync` | Record `fsync`, `synchronous_commit`, `wal_sync_method`, `full_page_writes`, filesystem in the receipt; write-latency verdicts from tmpfs or durability-off runs are `UNKNOWN` | 100% of write benchmarks stamped | `fsync_writethrough` is far slower; do not compare across modes | PG16 | No; new | ~15 LOC | Nothing; extends S11-02 | NOW |
| S11-09 | **Rare:** core-class-aware scaling sweep | GB10 is 10× X925 plus 10× A725, so a 1→20 Amdahl/USL fit reports core asymmetry as lock contention | USL (Gunther); `taskset` | Sweep 1→10 on each cluster separately, then mixed; record `pg_stat_activity` wait events | Per-cluster efficiency at 8 workers ≥0.6 (initial, tune from data) | CPU-to-cluster mapping must be read from sysfs; Postgres backends must be pinned too | spark; macOS has no hard pinning | Yes: single 20-core curve | ~30 LOC | Removes the naive 1→20 fit from scope | NEXT |
| S11-10 | Open-loop load at 10/50/90/120% of capacity | Coordinated omission; queue collapse; unbounded memory under overload | `hatoo/oha`; Tene's coordinated-omission work | Find capacity, then `oha -q RATE --latency-correction` per step | p99 at 50% within budget; at 120% bounded errors and recovery ≤30 s; achieved ≥99% of offered up to 90% | Load generator on the same host steals CPU; p99.99 needs ≥10⁵ samples | `NEEDS_INSTALL`; HTTP server only | Yes: closed-loop loops | ~35 LOC script | No custom load generator or HDR code | NEXT |
| S11-11 | CPU counters for target native code | IPC, branch and cache/TLB miss regressions | Linux `perf stat`; `xcrun xctrace` | spark: `perf stat -x, -r 10`; machub: `xctrace record --template 'CPU Counters'`; no cross-arch comparison | Instructions within ±2% of baseline; cycles advisory | Multiplexing scales counts; reject if running time <100% | spark blocked: `perf_event_paranoid=4`, no passwordless sudo. machub has xctrace 16.0 | Yes: inferred hotspots | ~40 LOC parser | Roofline, SIMD and top-down dashboards dropped from scope | NEXT |
| S11-12 | Layout and false-sharing check for C++ targets | 64 B padding on a 128 B M4 line; hot fields sharing a line | `pahole`, `perf c2c` | Take line size from the **target** host; `static_assert(offsetof…)` on declared hot pairs; `pahole -C` for review | 0 declared independent-writer pairs on one line | `std::hardware_destructive_interference_size` is a build-time constant, not the target's; blanket padding wastes cache | `pahole` `NEEDS_INSTALL`; `c2c` on Arm needs SPE (unverified on GB10) | Partly: census lists `alignas` checks | ~20 LOC | Nothing; extends existing `alignas` check | DEFER_WITH_REASON: no native product code here; enable per target |
| S11-13 | Soak for slow leaks | RSS creep in the long-running server or MCP process; relation growth | `bun:jsc` `heapStats`; LSan or `heaptrack` for C++ | 1 h nightly at 50% load, 24 h before release; sample RSS, heap objects, relation sizes | Post-warmup RSS slope <1% per hour | GC sawtooth causes false positives; short runs miss slow leaks | S11-10; `heaptrack` `NEEDS_INSTALL` | No; new | ~30 LOC | `jemalloc`/`mimalloc` swaps dropped until a leak or fragmentation is measured | NEXT |
| S11-14 | Change-point detection over receipts | Gradual drift under the per-PR threshold | `apache/otava` (E-divisive) | Run over appended JSONL receipts | Step ≥5% found within 10 runs | Noisy hosts create phantom changes | `NEEDS_INSTALL` | No | 0 | Avoids a custom detector | DEFER_WITH_REASON: needs ≥30 comparable points |
| S11-15 | Energy and GPU counters | Power or GPU regressions | `powermetrics`, `nvidia-smi` | Sample around a fixed workload | Joules per operation | Whole-machine noise | `powermetrics` needs root | No | 0 | Removed from current scope | DEFER_WITH_REASON: no GPU or energy claim to test |

## Top 3 Runnable Designs

### 1. Work-budget gate (S11-01, S11-05, S11-06)

Table names, queries and the `q` adapter are placeholders, to be wired to the real Postgres client.

```ts
import { expect } from "bun:test";

type Q = (sql: string) => Promise<any[]>;
export async function work(q: Q, stmt: string) {
  await q("BEGIN");                       // q must stay on one connection
  try {
    const [r] = await q(`EXPLAIN (ANALYZE, BUFFERS, WAL, FORMAT JSON) ${stmt}`);
    const root = r["QUERY PLAN"][0].Plan; // root buffer counts include children
    const seq: string[] = [];
    (function walk(n: any) {
      if (n["Node Type"] === "Seq Scan") seq.push(n["Relation Name"]);
      (n.Plans ?? []).forEach(walk);
    })(root);
    return {
      seq,
      blocks: root["Shared Hit Blocks"] + root["Shared Read Blocks"],
      temp: root["Temp Written Blocks"],
      walRecords: root["WAL Records"] ?? 0,
    };
  } finally {
    await q("ROLLBACK");
  }
}

export function assertBudget(w: Awaited<ReturnType<typeof work>>,
                             b: { blocks: number; walRecords: number }) {
  expect(w.seq).toEqual([]);
  expect(w.temp).toBe(0);
  expect(w.blocks).toBeLessThanOrEqual(Math.ceil(b.blocks * 1.2));
  expect(w.walRecords).toBeLessThanOrEqual(Math.ceil(b.walRecords * 1.2));
}
// Complexity: slope = ln(blocks_hi / blocks_lo) / ln(n_hi / n_lo); use >=3 sizes in the real fit.
```

Budget `WAL Records`, not bytes, since full-page images depend on checkpoint timing.

### 2. Perf receipt (S11-02, S11-08)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["verdict", "commit", "host", "samples", "metrics"],
  "properties": {
    "verdict": { "enum": ["PASS", "FAIL", "UNKNOWN"] },
    "reason": { "type": "string" },
    "commit": { "type": "string" },
    "host": {
      "type": "object",
      "required": ["id", "arch", "kernel", "cacheline", "pagesize"],
      "properties": {
        "id": { "type": "string" }, "arch": { "type": "string" },
        "kernel": { "type": "string" }, "cacheline": { "type": "integer" },
        "pagesize": { "type": "integer" }, "governor": { "type": ["string", "null"] },
        "cpuset": { "type": ["string", "null"] }, "thermal_throttled": { "type": ["boolean", "null"] },
        "pg": { "type": ["object", "null"] }
      }
    },
    "samples": { "type": "integer", "minimum": 0 },
    "metrics": { "type": "object", "additionalProperties": { "type": ["number", "null"] } }
  },
  "allOf": [{
    "if": { "properties": { "verdict": { "const": "PASS" } } },
    "then": { "properties": {
      "samples": { "minimum": 1 },
      "metrics": { "minProperties": 1, "additionalProperties": { "type": "number" } }
    } }
  }]
}
```

### 3. A/B, cold start and open-loop load (S11-03, S11-04, S11-10)

All three tools are `NEEDS_INSTALL`. `bench/run.ts`, `$PORT`, `$ROUTE` and `$RATE` are placeholders.

```bash
set -euo pipefail
# BASE and HEAD are separate worktrees; bench/run.ts prints: "BenchmarkRetrieve 1 <ns> ns/op"
: > base.txt; : > head.txt
for i in $(seq 1 10); do
  if (( i % 2 )); then order="base head"; else order="head base"; fi
  for s in $order; do
    dir=$BASE; [ "$s" = head ] && dir=$HEAD
    (cd "$dir" && bun bench/run.ts) >> "$s.txt"
  done
done
benchstat base.txt head.txt

hyperfine --warmup 3 --runs 20 --export-json cold.json "bun $HEAD/packages/ingest/src/cli.ts --help"

oha -z 120s -c 64 -q "$RATE" --latency-correction --no-tui -j "http://127.0.0.1:$PORT/$ROUTE" > load.json
```

The `oha` JSON flag differs between versions (unverified), so check `oha --help`. Confirm `cli.ts --help` exits 0 before timing it.

## Honest Caveats & Citations

- **I did not read the source.** `blueprint-forge` was not at `~/dev` on machub or spark, the SSH connection to macbook-pro timed out, and `Cschaefer732/blueprint-forge` did not resolve on GitHub. All repo claims here come from the W1-A census. Its coverage summary is truncated at "`S1` deterministic parsers `503`".
- **Extra read-only probes:**
  - machub: `xctrace` 16.0 works with full Xcode; 4 performance and 6 efficiency cores; 128 B cache line.
  - spark: 10× Cortex-X925 and 10× Cortex-A725, 1 NUMA node, 4 KiB pages, 64 B L1 line, `performance` governor, no passwordless sudo.
- **Counters on spark:** `perf_event_paranoid=4` blocks unprivileged use on Ubuntu kernels. Changing it, or granting `CAP_PERFMON`, needs an administrator. `unprivileged_bpf_disabled=2` likewise blocks unprivileged `bpftrace`. See [perf security](https://docs.kernel.org/admin-guide/perf-security.html).
- **macOS:** SIP limits `dtrace`. Durability behavior is described in Apple's `fsync(2)` man page. Postgres settings are under [WAL configuration](https://www.postgresql.org/docs/16/runtime-config-wal.html).
- **Postgres:** `EXPLAIN ANALYZE` executes the statement and adds timing overhead. See [EXPLAIN](https://www.postgresql.org/docs/16/sql-explain.html) and [PREPARE](https://www.postgresql.org/docs/16/sql-prepare.html).
- **Tools:** [benchstat](https://pkg.go.dev/golang.org/x/perf/cmd/benchstat), [hyperfine](https://github.com/sharkdp/hyperfine), [oha](https://github.com/hatoo/oha), [Apache Otava](https://github.com/apache/otava).
- **Measurement bias:** Mytkowicz et al., "Producing Wrong Data Without Doing Anything Obviously Wrong!" (ASPLOS 2009). An A/A run does not remove layout bias.
- **Unverified:** thresholds in the table are starting values, not measured baselines. `/dev/kvm` ACL limits do not affect any item here. `scip-clang` limits are indexing concerns, not performance ones.

## Adversarial Self-Check

**Gaming and false confidence**

| Check | How it fails | Guard |
|---|---|---|
| Work budgets | Baseline is raised until green; blocks stay flat while CPU time in JS grows | Baseline changes are a separate reviewed diff; keep S11-03 timing |
| Seq-scan detector | Small fixtures make seq scans correct, or nobody reaches 10k rows | Assert the fixture row count before asserting the plan |
| Receipts | `UNKNOWN` becomes permanent wallpaper | Required items may not stay `UNKNOWN` at release |
| A/B | Re-run until p>0.05 | One run per commit, config and host |
| Complexity fit | Only chains are tested | Diamond and fan-out shapes are mandatory |
| Load | Fast error responses improve p99 | Gate success rate with latency |
| Soak | Idle server never leaks | Require a minimum request count and mixed routes |
| Instruction counts | Fewer instructions with more stalls | Cycles stay visible as an advisory |

**Alert fatigue:** only deterministic items (S11-01, 05, 06) should block a PR. Timing, load and soak stay advisory until A/A history shows they are stable.

**Already covered per the census, so not rebuilt:** the Tier-2 `perf stat` gate, `alignas` checks, the EXPLAIN trace adapter and the live ephemeral PG16 tests. S11-01 should reuse that adapter's parser if it fits. The existing quality benchmark measures quality, going by its name and description; whether it records latency is unverified.

**Not worth building:** a performance dashboard or time-series database, a custom statistics library or load generator, Google Benchmark for TypeScript code, an allocator swap without a measured problem, and Roofline without a numeric kernel.
