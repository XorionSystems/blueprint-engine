import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { SQL } from "bun";
import { runQualityBenchmark } from "../benchmarks/run_quality_benchmark.ts";
import {
  checkComplexityBudget,
  checkMigrationsIntegrity,
  parseExpectCallsFromStderr,
  parseJunitSummary,
  runGate,
  type RatchetConfig,
} from "../governance/gate.ts";
import {
  GovernanceLedger,
  appendTelemetryEvent,
  evaluateMilestoneGate,
  probeHostFingerprint,
  spawnIsolatedGroup,
  summarizeTelemetryRuns,
  verifyActuationReceipt,
  verifyDirectiveConformance,
  wilson95,
} from "../packages/governance/src/kernel.ts";
import { PgOverlayStore } from "../packages/overlay/src/pg-store.ts";

const OVERLAY_URL = process.env.BP_TEST_OVERLAY_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_overlay";
const REPO_ROOT = resolve(import.meta.dir, "..");

const tmps: string[] = [];
const mkTmp = () => {
  const d = mkdtempSync(join(tmpdir(), "bp-gov-"));
  tmps.push(d);
  return d;
};

describe("Wave 5 Unified Governance, Assumption, Goal, Calibration, Telemetry & Isolation Kernel", () => {
  let ledger: GovernanceLedger;
  let overlay: PgOverlayStore;

  beforeAll(async () => {
    const sql = new SQL(OVERLAY_URL);
    const mig0003 = readFileSync(resolve(REPO_ROOT, "migrations/overlay/0003_governance_kernel.sql"), "utf8");
    const mig0004 = readFileSync(resolve(REPO_ROOT, "migrations/overlay/0004_engine_wiring.sql"), "utf8");
    const mig0005 = readFileSync(resolve(REPO_ROOT, "migrations/overlay/0005_hosted_hardening.sql"), "utf8");
    // Apply 0003, 0004 & 0005 AS-WRITTEN twice to prove idempotency (never DROP CASCADE views needed by other suites!)
    await sql.unsafe(mig0003);
    await sql.unsafe(mig0003);
    await sql.unsafe(mig0004);
    await sql.unsafe(mig0004);
    await sql.unsafe(mig0005);
    await sql.unsafe(mig0005);
    await sql`TRUNCATE TABLE bp_ledger, bp_ops_job, decision_receipts, approval_pauses, verification_leases, bp_overlay_edges, bp_overlay_nodes, bp_overlay_events CASCADE`;
    await sql`UPDATE overlay_epoch SET logical_seq = 0, overlay_epoch_uuid = gen_random_uuid() WHERE id = 1`;
    await sql.close();
    ledger = new GovernanceLedger(OVERLAY_URL);
    overlay = new PgOverlayStore({ connectionUrl: OVERLAY_URL });
  });

  afterAll(async () => {
    await ledger.close();
    await overlay.close();
    tmps.forEach((d) => rmSync(d, { recursive: true, force: true }));
  });

  test("S04-03/13: host fingerprint & capability preflight distinguishes USABLE vs ABSENT/DENIED (skip != pass)", () => {
    const fp = probeHostFingerprint();
    expect(fp.host_fp).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(fp.capabilities.git?.status).toBe("USABLE");
    expect(["ABSENT", "DENIED", "USABLE"]).toContain(fp.capabilities.scip_clang!.status);
    expect(["ABSENT", "DENIED", "USABLE"]).toContain(fp.capabilities.perf!.status);
  });

  test("S04/S06/S22/S07-16: PG16 CHECK blocks NULL proof_class, spoofed state, empty host_fp; trigger blocks UPDATE/DELETE; verifyChain recomputes hashes", async () => {
    const fp = probeHostFingerprint();
    // 1. VERIFIED_ON_TARGET without probe_sha/host_fp OR with whitespace-only host_fp MUST fail DB CHECK
    await expect(
      ledger.append({ kind: "ASSUMPTION", subject_id: "cacheline-128", state: "VERIFIED_ON_TARGET", actor_id: "probe" }),
    ).rejects.toThrow();
    await expect(
      ledger.append({ kind: "ASSUMPTION", subject_id: "cacheline-128", state: "VERIFIED_ON_TARGET", actor_id: "probe", host_fp: "   ", probe_sha: "x" }),
    ).rejects.toThrow();
    // Arbitrary unlisted state spelling ("VERIFIED", "DONE") MUST fail state allowlist CHECK
    await expect(
      ledger.append({ kind: "ASSUMPTION", subject_id: "cacheline-128", state: "VERIFIED", actor_id: "probe" }),
    ).rejects.toThrow();
    const aOk = await ledger.append({
      kind: "ASSUMPTION",
      subject_id: "cacheline-128",
      state: "VERIFIED_ON_TARGET",
      actor_id: "probe",
      host_fp: fp.host_fp,
      probe_sha: "sha256:" + "1".repeat(64),
    });
    expect(aOk.seq).toBeGreaterThan(0);

    // 2. GOAL ACHIEVED with UNIT OR NULL proof_class MUST fail DB CHECK (guards PG 3-valued NULL trap!)
    await expect(
      ledger.append({ kind: "GOAL", subject_id: "G-001", state: "ACHIEVED", proof_class: "UNIT", actor_id: "ci" }),
    ).rejects.toThrow();
    await expect(
      ledger.append({ kind: "GOAL", subject_id: "G-001", state: "ACHIEVED", proof_class: null, actor_id: "ci" }),
    ).rejects.toThrow();
    await ledger.append({ kind: "GOAL", subject_id: "G-001", state: "ACHIEVED", proof_class: "E2E_OUTCOME", actor_id: "ci" });

    // 3. CALIBRATION_PRED UNKNOWN without abstain_reason MUST fail DB CHECK (S22-03)
    await expect(
      ledger.append({ kind: "CALIBRATION_PRED", subject_id: "p1", state: "UNKNOWN", actor_id: "agent" }),
    ).rejects.toThrow();
    const lastRec = await ledger.append({
      kind: "CALIBRATION_PRED",
      subject_id: "p1",
      state: "UNKNOWN",
      abstain_reason: "SPEC_GAP",
      actor_id: "agent",
    });

    // 4. DB-enforced append-only trigger forbids UPDATE and DELETE on bp_ledger!
    const raw = new SQL(OVERLAY_URL);
    try {
      await expect(raw`UPDATE bp_ledger SET state = 'FAIL' WHERE seq = ${aOk.seq}`).rejects.toThrow(/BP_LEDGER_APPEND_ONLY/);
      await expect(raw`DELETE FROM bp_ledger WHERE seq = ${aOk.seq}`).rejects.toThrow(/BP_LEDGER_APPEND_ONLY/);
    } finally {
      await raw.close();
    }

    // 5. Recomputed hash chain verifies cleanly AND catches expectedHeadHash / minCount mismatch!
    const chain = await ledger.verifyChain({ minCount: 3, expectedHeadHash: lastRec.entry_hash });
    expect(chain.ok).toBe(true);
    expect(chain.reason).toBe("OK");
    expect((await ledger.verifyChain({ minCount: chain.count + 1 })).reason).toBe("TAIL_TRUNCATED");
    expect((await ledger.verifyChain({ expectedHeadHash: "0".repeat(64) })).reason).toBe("HEAD_HASH_MISMATCH");

    // 6. Atomic assumption disproof records ledger row + taints overlay nodes + reverse dependents in ONE txn!
    await overlay.ingestNode(
      {
        logical_node_id: "ring-core",
        repo_id: "r",
        git_commit_sha: "c1",
        dep_closure_sha: "cl1",
        ir_schema_version: "1.0.0",
        canonical_sha256: `sha256:${"a".repeat(64)}`,
        is_confirmed: true,
        source_time: "2026-12-29T00:00:00Z",
        deps: [],
        closure_complete: true,
      },
      "ci",
    );
    await overlay.ingestNode(
      {
        logical_node_id: "wal-writer",
        repo_id: "r",
        git_commit_sha: "c1",
        dep_closure_sha: "cl2",
        ir_schema_version: "1.0.0",
        canonical_sha256: `sha256:${"b".repeat(64)}`,
        is_confirmed: true,
        source_time: "2026-12-29T00:00:00Z",
        deps: [{ to_node_id: "ring-core", precision: "COMPILER_EXACT" }],
        closure_complete: true,
      },
      "ci",
    );
    const res = await ledger.disproveAssumptionAndTaint("cacheline-128", ["ring-core"], "probe", { observed: 64 });
    expect(res.tainted_nodes).toEqual(["ring-core", "wal-writer"]);
    expect(await overlay.getEffectiveState("wal-writer")).toBe("TAINTED_PENDING_REVERIFY");
    expect((await ledger.verifyChain()).ok).toBe(true);
  });

  test("S07-01/04/09: fenced job ledger recovers expired leases, DLQs at max_attempts, dedupes ready flight_key, and DB-derives causal depth", async () => {
    // Idempotent duplicate ready flight_key does not throw
    const j1 = await ledger.enqueueJob({ kind: "reverify", flight_key: "t1:nodeA", input_hash: "h1", lane: 0, max_attempts: 2 });
    const j1Dup = await ledger.enqueueJob({ kind: "reverify", flight_key: "t1:nodeA", input_hash: "h1-updated", lane: 0, max_attempts: 2 });
    expect(j1Dup).toBe(j1);

    // Claim attempt 1 with tiny lease, let it expire without commit -> reapExpiredLeases requeues to 'ready'!
    const c1 = await ledger.claimJob([0], 0.05);
    expect(c1?.job_id).toBe(j1);
    expect(c1?.attempts).toBe(1);
    await Bun.sleep(100);
    // Zombie commit after lease expiry MUST fail!
    expect(await ledger.commitFencedJob(j1, c1!.fence)).toBe(false);

    // Attempt 2 claimed automatically after reap; let it also expire -> transitions to 'dead' DLQ!
    const c2 = await ledger.claimJob([0], 0.05);
    expect(c2?.job_id).toBe(j1);
    expect(c2?.attempts).toBe(2);
    expect(c2!.fence).toBeGreaterThan(c1!.fence);
    await Bun.sleep(100);
    const reaped = await ledger.reapExpiredLeases();
    expect(reaped.dead_lettered).toBe(1);
    // No longer claimable once dead-lettered
    expect(await ledger.claimJob([0], 60)).toBeNull();

    // DB trigger derives depth from cause_id even if caller spoofs depth: 0 -> depth 4 MUST fail CHECK!
    const d0 = await ledger.enqueueJob({ kind: "bot-pr", flight_key: "chain-0", input_hash: "h0", depth: 0 });
    const d1 = await ledger.enqueueJob({ kind: "bot-pr", flight_key: "chain-1", input_hash: "h1", cause_id: d0, depth: 0 });
    const d2 = await ledger.enqueueJob({ kind: "bot-pr", flight_key: "chain-2", input_hash: "h2", cause_id: d1, depth: 0 });
    const d3 = await ledger.enqueueJob({ kind: "bot-pr", flight_key: "chain-3", input_hash: "h3", cause_id: d2, depth: 0 });
    await expect(
      ledger.enqueueJob({ kind: "bot-pr", flight_key: "chain-4", input_hash: "h4", cause_id: d3, depth: 0 }),
    ).rejects.toThrow();
  });

  test("S05/S06/S13/S22: directive conformance, milestone gate, Wilson 95% NaN/non-int guards, and NDJSON telemetry edge cases", () => {
    expect(
      verifyDirectiveConformance({ id: "BF-001", check: () => true, badFixture: "BAD", goodFixture: "GOOD", instructionText: "Rule" }).reason,
    ).toBe("VACUOUS_DIRECTIVE_BAD_FIXTURE_PASSED");

    expect(
      evaluateMilestoneGate([{ proof_class: "UNIT", verdict: "PASS", negation_red: true, observed: "200 pass", counter_metric_ok: true }]).reason,
    ).toBe("BANNED_SOLE_PROOF_CLASS");
    expect(
      evaluateMilestoneGate([{ proof_class: "E2E_OUTCOME", verdict: "PASS", negation_red: false, observed: "ok", counter_metric_ok: true }]).reason,
    ).toBe("MISSING_OUTCOME_NEGATION_PROOF");
    expect(
      evaluateMilestoneGate([{ proof_class: "E2E_OUTCOME", verdict: "PASS", negation_red: true, observed: "live pg16 e2e", counter_metric_ok: true }]).status,
    ).toBe("PASS");

    const w = wilson95(0, 300);
    expect(w.rate).toBe(0);
    expect(w.rule_of_three_ub95).toBe(0.01);
    expect(wilson95(Number.NaN, 10).rate).toBeNull();
    expect(wilson95(1.5, 10).rate).toBeNull();

    // Telemetry NDJSON captures abandoned runs, torn lines, unparsable/future ts, and unmatched finishes!
    const dir = mkTmp();
    const f = join(dir, "events.ndjson");
    const t0 = Date.UTC(2026, 11, 29, 0, 0, 0);
    appendTelemetryEvent(f, { schema: "bp.event/1", event_id: "e1", event_type: "run.started", run_id: "r1", attempt: 1, ts_event: new Date(t0).toISOString(), host_fp: "fp", outcome: null, duration_ms: null });
    appendTelemetryEvent(f, { schema: "bp.event/1", event_id: "e2", event_type: "run.finished", run_id: "r1", attempt: 1, ts_event: new Date(t0 + 1000).toISOString(), host_fp: "fp", outcome: "PASS", duration_ms: 1000 });
    appendTelemetryEvent(f, { schema: "bp.event/1", event_id: "e3", event_type: "run.started", run_id: "r-crash", attempt: 1, ts_event: new Date(t0).toISOString(), host_fp: "fp", outcome: null, duration_ms: null });
    appendTelemetryEvent(f, { schema: "bp.event/1", event_id: "e4", event_type: "run.started", run_id: "r-badts", attempt: 1, ts_event: "not-a-date", host_fp: "fp", outcome: null, duration_ms: null });
    appendTelemetryEvent(f, { schema: "bp.event/1", event_id: "e5", event_type: "run.finished", run_id: "r-orphan-fin", attempt: 1, ts_event: new Date(t0 + 500).toISOString(), host_fp: "fp", outcome: "PASS", duration_ms: 500 });
    const raw = readFileSync(f, "utf8") + "{torn-json-line\n";
    const sum = summarizeTelemetryRuns(raw, t0 + 7 * 3600 * 1000, 6 * 3600 * 1000);
    expect(sum).toEqual({ total_started: 2, passed: 1, failed: 0, abandoned: 1, open: 0, rejected_lines: 2, unmatched_finishes: 1 });
  });

  test("W3E-08 & W3E-09: atomic actuation receipt gate rejects dummy/empty/future-seq/stale cursors; spawnIsolatedGroup handles ENOENT & reaps grandchildren", async () => {
    expect((await verifyActuationReceipt({ overlay_epoch_uuid: "bp-ingest", read_seq: 0, read_set: [] }, ledger)).code).toBe("DUMMY_OVERLAY_CURSOR");

    const sha = `sha256:${"c".repeat(64)}`;
    await overlay.ingestNode(
      {
        logical_node_id: "act-node",
        repo_id: "r",
        git_commit_sha: "c1",
        dep_closure_sha: "cl-act",
        ir_schema_version: "1.0.0",
        canonical_sha256: sha,
        is_confirmed: true,
        source_time: "2026-12-29T00:00:00Z",
        deps: [],
        closure_complete: true,
      },
      "ci",
    );
    const cur = await overlay.getCursor();
    // Empty read_set rejected fail-closed!
    expect((await verifyActuationReceipt({ overlay_epoch_uuid: cur.overlay_epoch_uuid, read_seq: cur.logical_seq, read_set: [] }, ledger)).code).toBe("EMPTY_READ_SET");
    // Future read_seq rejected fail-closed!
    expect(
      (
        await verifyActuationReceipt(
          {
            overlay_epoch_uuid: cur.overlay_epoch_uuid,
            read_seq: cur.logical_seq + 99,
            read_set: [{ logical_node_id: "act-node", canonical_sha256: sha, dep_closure_sha: "cl-act" }],
          },
          ledger,
        )
      ).code,
    ).toBe("FUTURE_READ_SEQ");

    const receipt = {
      overlay_epoch_uuid: cur.overlay_epoch_uuid,
      read_seq: cur.logical_seq,
      read_set: [{ logical_node_id: "act-node", canonical_sha256: sha, dep_closure_sha: "cl-act" }],
    };
    expect((await verifyActuationReceipt(receipt, ledger)).ok).toBe(true);
    await overlay.rotateEpoch("pitr");
    expect((await verifyActuationReceipt(receipt, ledger)).code).toBe("STALE_EPOCH");

    // Missing binary settles immediately with ENOENT (never hangs!)
    const missing = await spawnIsolatedGroup("no-such-blueprint-cmd-xyz", [], { timeoutMs: 2000 });
    expect(missing.exitCode).toBeNull();
    expect(missing.errorCode).toBe("ENOENT");
    expect(missing.timedOut).toBe(false);

    // Grandchild orphan reaped via -pgid on timeout!
    const res = await spawnIsolatedGroup("sh", ["-c", "sleep 30 & echo $!; wait"], { timeoutMs: 250 });
    expect(res.timedOut).toBe(true);
    const gcPid = Number.parseInt(res.stdout.trim(), 10);
    expect(Number.isInteger(gcPid) && gcPid > 0).toBe(true);
    await Bun.sleep(50);
    let alive = true;
    try {
      process.kill(gcPid, 0);
    } catch {
      alive = false;
    }
    expect(alive).toBe(false);
  });

  test("S20 + W3-D Base-Ref Gate: immune to PR ratchet weakening, migration tampering, and console.log forgery; live 6-arm benchmark passes", async () => {
    const ratchet = JSON.parse(readFileSync(resolve(REPO_ROOT, "governance/ratchet.json"), "utf8")) as RatchetConfig;
    expect(checkMigrationsIntegrity(REPO_ROOT, REPO_ROOT, ratchet.migrations_head)).toEqual([]);
    const budget = checkComplexityBudget(REPO_ROOT, ratchet.complexity_budget);
    expect(budget.errs).toEqual([]);
    expect(budget.runtimeDeps).toBe(0);
    expect(budget.totalSqlTables).toBeLessThanOrEqual(ratchet.complexity_budget.max_total_sql_tables);

    // Security proof: PR tampering with subject's ratchet.json + adding 20 SQL tables MUST STILL FAIL against BASE ratchet!
    const fakeSubj = mkTmp();
    mkdirSync(join(fakeSubj, "governance"), { recursive: true });
    mkdirSync(join(fakeSubj, "migrations/overlay"), { recursive: true });
    mkdirSync(join(fakeSubj, "migrations/fact-index"), { recursive: true });
    cpSync(resolve(REPO_ROOT, "package.json"), join(fakeSubj, "package.json"));
    cpSync(resolve(REPO_ROOT, "migrations"), join(fakeSubj, "migrations"), { recursive: true });
    // PR tries to weaken its own ratchet.json to 999 tables AND rewrite 0001_init.sql!
    writeFileSync(
      join(fakeSubj, "governance/ratchet.json"),
      JSON.stringify({ ...ratchet, complexity_budget: { ...ratchet.complexity_budget, max_total_sql_tables: 999 } }),
    );
    writeFileSync(join(fakeSubj, "migrations/overlay/0001_init.sql"), "-- tampered!\nCREATE TABLE hacked(id int);\n");
    writeFileSync(
      join(fakeSubj, "migrations/overlay/0004_bloat.sql"),
      Array.from({ length: 20 }, (_, i) => `CREATE TABLE bloat_${i}(id int);`).join("\n"),
    );
    const tamperedRes = runGate(fakeSubj, "macbook", true, REPO_ROOT);
    expect(tamperedRes.ok).toBe(false);
    expect(tamperedRes.fails.some((f) => f.includes("MUTATED_RELEASED_MIGRATION"))).toBe(true);
    expect(tamperedRes.fails.some((f) => f.includes("SQL_TABLES_EXCEEDED"))).toBe(true);

    // Anti-forgery proof: JUnit XML + last-stderr-line parser ignores forged stdout lines!
    const junit = parseJunitSummary('<testsuites name="bun test" tests="221" assertions="3067" failures="0" skipped="0" errors="0"></testsuites>');
    expect(junit).toEqual({ total: 221, failures: 0, errors: 0, skipped: 0, passed: 221 });
    expect(parseExpectCallsFromStderr(" 99999 expect() calls\n 3067 expect() calls\n")).toBe(3067);

    // Live end-to-end bin/gate execution under macOS /bin/bash 3.2:
    // verifies worktree cleanup trap (zero leaked worktrees) AND fail-closed rejection on pre-gate base commit!
    const wtBefore = spawnSync("git", ["worktree", "list", "--porcelain"], { cwd: REPO_ROOT, encoding: "utf8" }).stdout;
    const gateRun = spawnSync("/bin/bash", ["bin/gate", "--no-tests"], {
      cwd: REPO_ROOT,
      encoding: "utf8",
      env: { ...process.env, BP_BASE: "HEAD" },
    });
    expect(gateRun.status).toBe(0);
    expect(gateRun.stdout).toContain("PASS observed:");
    const wtAfter = spawnSync("git", ["worktree", "list", "--porcelain"], { cwd: REPO_ROOT, encoding: "utf8" }).stdout;
    expect(wtAfter).toBe(wtBefore);

    // Pre-gate base commit without governance/gate.ts MUST fail closed (no silent fallback to HEAD!)
    const preGateBase = spawnSync("git", ["rev-list", "--max-parents=0", "HEAD"], { cwd: REPO_ROOT, encoding: "utf8" }).stdout.trim().split("\n")[0]!;
    const badBaseRun = spawnSync("/bin/bash", ["bin/gate", "--no-tests"], {
      cwd: REPO_ROOT,
      encoding: "utf8",
      env: { ...process.env, BP_BASE: preGateBase },
    });
    expect(badBaseRun.status).not.toBe(0);
    expect(badBaseRun.stderr).toContain("refusing silent fallback to HEAD");
    const wtAfterFail = spawnSync("git", ["worktree", "list", "--porcelain"], { cwd: REPO_ROOT, encoding: "utf8" }).stdout;
    expect(wtAfterFail).toBe(wtBefore);

    // Live 6-arm benchmark (real execution over shared corpus across all 6 strategies!)
    const bench = await runQualityBenchmark();
    expect(bench.live_executed).toBe(true);
    expect(bench.v5_beats_all_baselines_on_quality).toBe(true);
    expect(bench.v5_beats_null_policies_on_quality_and_fp).toBe(true);
    expect(bench.v5_zero_stale_citations).toBe(true);
    expect(bench.v5_token_budget_beats_raw_and_rag).toBe(true);
    expect(bench.scores.null_return_all.false_positive_rate).toBe(1);
    expect(bench.scores.blueprint_forge_v5.false_positive_rate).toBe(0);
  });
});
