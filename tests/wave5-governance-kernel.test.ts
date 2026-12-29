import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { SQL } from "bun";
import { runQualityBenchmark } from "../benchmarks/run_quality_benchmark.ts";
import { checkComplexityBudget, checkMigrationsIntegrity } from "../governance/gate.ts";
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
    // Apply 0003 idempotently onto live bp_overlay test DB
    await sql.unsafe(`DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'bp_ledger_kind') THEN CREATE TYPE bp_ledger_kind AS ENUM ('ASSUMPTION','DIRECTIVE','GOAL','RECEIPT','CALIBRATION_PRED','CALIBRATION_OUTCOME','AUDIT','SESSION_TAINT'); END IF; END $$;`);
    const bodyWithoutEnum = mig0003.replace(/CREATE TYPE bp_ledger_kind AS ENUM \([\s\S]*?\);/, "");
    await sql.unsafe(bodyWithoutEnum);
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

  test("S04-01/02 + S07-16: PG16 CHECK constraints block ungrounded VERIFIED_ON_TARGET, weak GOAL proof, and untyped abstention; assumption disproof auto-taints overlay!", async () => {
    const fp = probeHostFingerprint();
    // 1. VERIFIED_ON_TARGET without probe_sha/host_fp MUST fail DB CHECK constraint
    await expect(
      ledger.append({ kind: "ASSUMPTION", subject_id: "cacheline-128", state: "VERIFIED_ON_TARGET", actor_id: "probe" }),
    ).rejects.toThrow();
    // With probe_sha + host_fp succeeds
    const aOk = await ledger.append({
      kind: "ASSUMPTION",
      subject_id: "cacheline-128",
      state: "VERIFIED_ON_TARGET",
      actor_id: "probe",
      host_fp: fp.host_fp,
      probe_sha: "sha256:" + "1".repeat(64),
    });
    expect(aOk.seq).toBeGreaterThan(0);

    // 2. GOAL ACHIEVED with UNIT / EXIT_CODE / HTTP_STATUS MUST fail DB CHECK constraint (S06-03)
    await expect(
      ledger.append({ kind: "GOAL", subject_id: "G-001", state: "ACHIEVED", proof_class: "UNIT", actor_id: "ci" }),
    ).rejects.toThrow();
    await ledger.append({ kind: "GOAL", subject_id: "G-001", state: "ACHIEVED", proof_class: "E2E_OUTCOME", actor_id: "ci" });

    // 3. CALIBRATION_PRED UNKNOWN without abstain_reason MUST fail DB CHECK constraint (S22-03)
    await expect(
      ledger.append({ kind: "CALIBRATION_PRED", subject_id: "p1", state: "UNKNOWN", actor_id: "agent" }),
    ).rejects.toThrow();
    await ledger.append({ kind: "CALIBRATION_PRED", subject_id: "p1", state: "UNKNOWN", abstain_reason: "SPEC_GAP", actor_id: "agent" });

    // 4. Hash chain verifies cleanly
    const chain = await ledger.verifyChain();
    expect(chain.ok).toBe(true);
    expect(chain.count).toBeGreaterThanOrEqual(3);

    // 5. Assumption flip to DISPROVED_ASSUMPTION auto-taints dependent overlay nodes + reverse transitive dependents!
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
    const res = await ledger.disproveAssumptionAndTaint("cacheline-128", ["ring-core"], overlay, "probe", { observed: 64 });
    expect(res.tainted_nodes).toEqual(["ring-core", "wal-writer"]);
    expect(await overlay.getEffectiveState("wal-writer")).toBe("TAINTED_PENDING_REVERIFY");
  });

  test("S07-01/09: fenced job ledger blocks stale zombie worker commit and enforces causal depth <= 3", async () => {
    const j1 = await ledger.enqueueJob({ kind: "reverify", flight_key: "t1:nodeA", input_hash: "h1", lane: 0 });
    const claimed = await ledger.claimJob([0], 60);
    expect(claimed?.job_id).toBe(j1);
    // Wrong/stale fence MUST fail to commit!
    expect(await ledger.commitFencedJob(j1, claimed!.fence - 1)).toBe(false);
    // Real fence commits cleanly once, second commit fails!
    expect(await ledger.commitFencedJob(j1, claimed!.fence)).toBe(true);
    expect(await ledger.commitFencedJob(j1, claimed!.fence)).toBe(false);
    // Causal depth > 3 rejected by DB CHECK constraint (S07-09)
    await expect(
      ledger.enqueueJob({ kind: "bot-pr", flight_key: "loop-4", input_hash: "h2", depth: 4 }),
    ).rejects.toThrow();
  });

  test("S05/S06/S13/S22: directive conformance, milestone gate, Wilson 95% + rule-of-three, and NDJSON abandoned-run accounting", () => {
    // Directive conformance catches vacuous check
    expect(
      verifyDirectiveConformance({
        id: "BF-001",
        check: () => true,
        badFixture: "BAD",
        goodFixture: "GOOD",
        instructionText: "Rule",
      }).reason,
    ).toBe("VACUOUS_DIRECTIVE_BAD_FIXTURE_PASSED");

    // Milestone gate rejects sole UNIT/HTTP_STATUS proof and missing negation proof
    expect(
      evaluateMilestoneGate([{ proof_class: "UNIT", verdict: "PASS", negation_red: true, observed: "200 pass", counter_metric_ok: true }]).reason,
    ).toBe("BANNED_SOLE_PROOF_CLASS");
    expect(
      evaluateMilestoneGate([{ proof_class: "E2E_OUTCOME", verdict: "PASS", negation_red: false, observed: "ok", counter_metric_ok: true }]).reason,
    ).toBe("MISSING_OUTCOME_NEGATION_PROOF");
    expect(
      evaluateMilestoneGate([{ proof_class: "E2E_OUTCOME", verdict: "PASS", negation_red: true, observed: "live pg16 e2e", counter_metric_ok: true }]).status,
    ).toBe("PASS");

    // Calibration rule-of-three on 0/300 -> 0.01 (1% UB95)
    const w = wilson95(0, 300);
    expect(w.rate).toBe(0);
    expect(w.rule_of_three_ub95).toBe(0.01);

    // Telemetry NDJSON captures abandoned crashed runs + torn lines
    const dir = mkTmp();
    const f = join(dir, "events.ndjson");
    const t0 = Date.UTC(2026, 11, 29, 0, 0, 0);
    appendTelemetryEvent(f, { schema: "bp.event/1", event_id: "e1", event_type: "run.started", run_id: "r1", attempt: 1, ts_event: new Date(t0).toISOString(), host_fp: "fp", outcome: null, duration_ms: null });
    appendTelemetryEvent(f, { schema: "bp.event/1", event_id: "e2", event_type: "run.finished", run_id: "r1", attempt: 1, ts_event: new Date(t0 + 1000).toISOString(), host_fp: "fp", outcome: "PASS", duration_ms: 1000 });
    appendTelemetryEvent(f, { schema: "bp.event/1", event_id: "e3", event_type: "run.started", run_id: "r-crash", attempt: 1, ts_event: new Date(t0).toISOString(), host_fp: "fp", outcome: null, duration_ms: null });
    const raw = readFileSync(f, "utf8") + "{torn-json-line\n";
    const sum = summarizeTelemetryRuns(raw, t0 + 7 * 3600 * 1000, 6 * 3600 * 1000);
    expect(sum).toEqual({ total_started: 2, passed: 1, failed: 0, abandoned: 1, open: 0, rejected_lines: 1 });
  });

  test("W3E-08 & W3E-09: actuation TOCTOU receipt gate rejects dummy/stale cursors; spawnIsolatedGroup reaps grandchildren on timeout", async () => {
    const dummy = await verifyActuationReceipt({ overlay_epoch_uuid: "bp-ingest", read_seq: 0, read_set: [] }, overlay);
    expect(dummy.ok).toBe(false);
    expect(dummy.code).toBe("DUMMY_OVERLAY_CURSOR");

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
    const receipt = {
      overlay_epoch_uuid: cur.overlay_epoch_uuid,
      read_seq: cur.logical_seq,
      read_set: [{ logical_node_id: "act-node", canonical_sha256: sha, dep_closure_sha: "cl-act" }],
    };
    expect((await verifyActuationReceipt(receipt, overlay)).ok).toBe(true);
    // Rotate epoch -> stale receipt blocked!
    await overlay.rotateEpoch("pitr");
    const afterRotate = await verifyActuationReceipt(receipt, overlay);
    expect(afterRotate.ok).toBe(false);
    expect(afterRotate.code).toBe("STALE_EPOCH");

    // Process-group isolation: fork a `sleep 30` grandchild, time out at 250ms, verify grandchild PID is DEAD (ESRCH)!
    const res = await spawnIsolatedGroup("sh", ["-c", "sleep 30 & echo $!; wait"], { timeoutMs: 250 });
    expect(res.timedOut).toBe(true);
    const gcPid = Number.parseInt(res.stdout.trim(), 10);
    expect(Number.isInteger(gcPid) && gcPid > 0).toBe(true);
    await Bun.sleep(50);
    let alive = true;
    try { process.kill(gcPid, 0); } catch { alive = false; }
    expect(alive).toBe(false);
  });

  test("S20 + W3-D Complexity Budget + Live-Executed 4-Arm Benchmark (beats Null-Policy & baselines)", () => {
    expect(checkMigrationsIntegrity(REPO_ROOT)).toEqual([]);
    const budget = checkComplexityBudget(REPO_ROOT, {
      max_product_loc: 10500,
      max_runtime_dependencies: 0,
      max_total_sql_tables: 15,
      max_instruction_bytes: 4000,
    });
    expect(budget.errs).toEqual([]);
    expect(budget.runtimeDeps).toBe(0);

    const bench = runQualityBenchmark();
    expect(bench.live_executed).toBe(true);
    expect(bench.v5_beats_all_baselines_on_quality).toBe(true);
    expect(bench.v5_beats_null_policies_on_quality_and_fp).toBe(true);
    expect(bench.v5_zero_stale_citations).toBe(true);
    expect(bench.v5_token_budget_beats_raw_and_rag).toBe(true);
    expect(bench.scores.null_return_all.false_positive_rate).toBe(1);
    expect(bench.scores.blueprint_forge_v5.false_positive_rate).toBe(0);
  });
});
