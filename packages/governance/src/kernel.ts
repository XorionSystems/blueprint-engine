/**
 * Unified Minimal Governance, Assumption, Directive, Goal, Calibration, Telemetry & Process-Isolation Kernel.
 * Zero external dependencies (Bun / Node stdlib + Postgres 16 only).
 */
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { appendFileSync, readFileSync } from "node:fs";
import { arch, platform, release } from "node:os";
import { SQL } from "bun";
import type { PgOverlayStore } from "../../overlay/src/pg-store.ts";
import { FAIL_CLOSED_STATES } from "../../overlay/src/types.ts";

const sha256 = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");
const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

// ---------------------------------------------------------------------------
// 1. Host Fingerprint & Capability Preflight (S04-03, S04-13: skip != pass)
// ---------------------------------------------------------------------------
export type CapabilityStatus = "USABLE" | "DENIED" | "ABSENT";
export interface HostFingerprint {
  os: string;
  arch: string;
  kernel_release: string;
  pagesize_bytes: number | null;
  cacheline_bytes: number | null;
  bun_version: string;
  capabilities: Record<string, { status: CapabilityStatus; detail: string }>;
  host_fp: string;
}

function quickCmd(cmd: string, args: string[]): { ok: boolean; out: string } {
  const r = spawnSync(cmd, args, { encoding: "utf8", timeout: 3000 });
  return { ok: r.status === 0 && !r.error, out: (r.stdout || r.stderr || "").trim().split("\n")[0] ?? "" };
}

export function probeHostFingerprint(): HostFingerprint {
  const os = platform();
  let pagesize: number | null = null;
  let cacheline: number | null = null;
  if (os === "darwin") {
    const p = quickCmd("sysctl", ["-n", "hw.pagesize"]);
    const c = quickCmd("sysctl", ["-n", "hw.cachelinesize"]);
    if (p.ok) pagesize = Number.parseInt(p.out, 10) || null;
    if (c.ok) cacheline = Number.parseInt(c.out, 10) || null;
  } else {
    const p = quickCmd("getconf", ["PAGESIZE"]);
    if (p.ok) pagesize = Number.parseInt(p.out, 10) || null;
  }

  const probeTool = (bin: string, verArgs: string[]): { status: CapabilityStatus; detail: string } => {
    const w = Bun.which(bin);
    if (!w) return { status: "ABSENT", detail: `${bin} not on PATH` };
    const r = quickCmd(bin, verArgs);
    return r.ok ? { status: "USABLE", detail: r.out.slice(0, 80) } : { status: "DENIED", detail: r.out.slice(0, 80) || "exec failed" };
  };

  const capabilities: Record<string, { status: CapabilityStatus; detail: string }> = {
    git: probeTool("git", ["--version"]),
    clang: probeTool("clang++", ["--version"]),
    docker: probeTool("docker", ["--version"]),
    scip_clang: probeTool("scip-clang", ["--version"]),
    ast_grep: probeTool("ast-grep", ["--version"]),
  };

  // Linux perf_event_paranoid check so binary presence != usable (W3-B catch!)
  if (os === "linux") {
    try {
      const val = Number.parseInt(readFileSync("/proc/sys/kernel/perf_event_paranoid", "utf8").trim(), 10);
      capabilities.perf = val >= 2
        ? { status: "DENIED", detail: `perf_event_paranoid=${val}` }
        : probeTool("perf", ["--version"]);
    } catch {
      capabilities.perf = { status: "ABSENT", detail: "no perf_event_paranoid" };
    }
  } else {
    capabilities.perf = { status: "ABSENT", detail: "linux-only" };
  }

  const core = { os, arch: arch(), kernel_release: release(), pagesize_bytes: pagesize, cacheline_bytes: cacheline, bun_version: Bun.version };
  const host_fp = `sha256:${sha256(JSON.stringify(core))}`;
  return { ...core, capabilities, host_fp };
}

// ---------------------------------------------------------------------------
// 2. Hash-Chained Ledger & Fenced Job Helpers (Postgres 16)
// ---------------------------------------------------------------------------
export type LedgerKind =
  | "ASSUMPTION"
  | "DIRECTIVE"
  | "GOAL"
  | "RECEIPT"
  | "CALIBRATION_PRED"
  | "CALIBRATION_OUTCOME"
  | "AUDIT"
  | "SESSION_TAINT";

export type ProofClass = "UNIT" | "EXIT_CODE" | "HTTP_STATUS" | "INTEGRATION" | "E2E_OUTCOME" | "LIVE_TELEMETRY";
export type AbstainReason = "SPEC_GAP" | "TOOL_MISSING" | "TIMEOUT" | "CONFLICT";

export interface AppendLedgerInput {
  kind: LedgerKind;
  subject_id: string;
  state: string;
  actor_id: string;
  proof_class?: ProofClass | null;
  abstain_reason?: AbstainReason | null;
  host_fp?: string | null;
  probe_sha?: string | null;
  overlay_epoch_uuid?: string | null;
  overlay_seq?: number | null;
  payload?: Record<string, unknown>;
  expires_at_iso?: string | null;
}

export class GovernanceLedger {
  private readonly sql: SQL;

  constructor(connectionUrl: string) {
    this.sql = new SQL(connectionUrl);
  }

  async close(): Promise<void> {
    await this.sql.close();
  }

  /** Append one hash-chained row inside a serialized transaction (tamper-evident S07-16 / S24-14). */
  async append(inp: AppendLedgerInput): Promise<{ seq: number; entry_hash: string }> {
    return await this.sql.begin(async (tx) => {
      // Advisory xact lock serializes hash chain heads without holding session-level locks (W3E-05!)
      await tx`SELECT pg_advisory_xact_lock(732003)`;
      const last = (await tx`SELECT entry_hash FROM bp_ledger ORDER BY seq DESC LIMIT 1`) as Array<{ entry_hash: string }>;
      const prevHash = last[0]?.entry_hash ?? "GENESIS";
      const payloadStr = JSON.stringify(inp.payload ?? {});
      const entryHash = sha256(`${prevHash}|${inp.kind}|${inp.subject_id}|${inp.state}|${inp.actor_id}|${payloadStr}|${crypto.randomUUID()}`);
      const rows = (await tx`
        INSERT INTO bp_ledger (
          prev_hash, entry_hash, kind, subject_id, state, proof_class, abstain_reason,
          host_fp, probe_sha, overlay_epoch_uuid, overlay_seq, actor_id, payload_json, expires_at
        )
        VALUES (
          ${prevHash}, ${entryHash}, ${inp.kind}::bp_ledger_kind, ${inp.subject_id}, ${inp.state},
          ${inp.proof_class ?? null}, ${inp.abstain_reason ?? null}, ${inp.host_fp ?? null},
          ${inp.probe_sha ?? null}, ${inp.overlay_epoch_uuid ?? null}::uuid, ${inp.overlay_seq ?? null},
          ${inp.actor_id}, ${payloadStr}::jsonb, ${inp.expires_at_iso ?? null}::timestamptz
        )
        RETURNING seq, entry_hash
      `) as Array<{ seq: string | number; entry_hash: string }>;
      return { seq: Number(rows[0]!.seq), entry_hash: rows[0]!.entry_hash };
    });
  }

  /** Verify entire hash chain linkage (detects any silent row deletion or prev_hash tampering). */
  async verifyChain(): Promise<{ ok: boolean; count: number; broken_at_seq: number | null }> {
    const rows = (await this.sql`SELECT seq, prev_hash, entry_hash FROM bp_ledger ORDER BY seq ASC`) as Array<{
      seq: string | number;
      prev_hash: string;
      entry_hash: string;
    }>;
    let expectedPrev = "GENESIS";
    for (const r of rows) {
      if (r.prev_hash !== expectedPrev) return { ok: false, count: rows.length, broken_at_seq: Number(r.seq) };
      expectedPrev = r.entry_hash;
    }
    return { ok: true, count: rows.length, broken_at_seq: null };
  }

  /** S04-02: Disproving an assumption records DISPROVED_ASSUMPTION and auto-taints dependent overlay nodes! */
  async disproveAssumptionAndTaint(
    assumptionId: string,
    dependentNodeIds: ReadonlyArray<string>,
    overlay: PgOverlayStore,
    actorId: string,
    evidence: Record<string, unknown>,
  ): Promise<{ tainted_nodes: string[]; ledger_seq: number }> {
    const cursor = await overlay.getCursor();
    const rec = await this.append({
      kind: "ASSUMPTION",
      subject_id: assumptionId,
      state: "DISPROVED_ASSUMPTION",
      actor_id: actorId,
      overlay_epoch_uuid: cursor.overlay_epoch_uuid,
      overlay_seq: cursor.logical_seq,
      payload: { ...evidence, dependents: [...dependentNodeIds].sort(cmp) },
    });
    const tainted = new Set<string>();
    for (const nodeId of dependentNodeIds) {
      const cascade = await overlay.retractError(nodeId, actorId, `${nodeId}@assumption-reverify`);
      tainted.add(nodeId);
      for (const c of cascade) tainted.add(c);
    }
    return { tainted_nodes: [...tainted].sort(cmp), ledger_seq: rec.seq };
  }

  /** S07-01: Enqueue, claim with monotonic fence + DB clock_timestamp(), and fenced-commit rejecting zombie workers. */
  async enqueueJob(params: { kind: string; flight_key: string; input_hash: string; lane?: 0 | 1 | 2; cause_id?: number; depth?: number }): Promise<number> {
    const rows = (await this.sql`
      INSERT INTO bp_ops_job (kind, flight_key, input_hash, lane, cause_id, depth)
      VALUES (${params.kind}, ${params.flight_key}, ${params.input_hash}, ${params.lane ?? 1}, ${params.cause_id ?? null}, ${params.depth ?? 0})
      RETURNING job_id
    `) as Array<{ job_id: string | number }>;
    return Number(rows[0]!.job_id);
  }

  async claimJob(lanes: number[] = [0, 1, 2], leaseSeconds = 60): Promise<{ job_id: number; fence: number; kind: string } | null> {
    const rows = (await this.sql`
      UPDATE bp_ops_job
      SET state = 'leased',
          fence = nextval('bp_ops_fence_seq'),
          attempts = attempts + 1,
          lease_until = clock_timestamp() + make_interval(secs => ${leaseSeconds})
      WHERE job_id = (
        SELECT c.job_id FROM bp_ops_job c
        WHERE c.state = 'ready'
          AND c.run_after <= clock_timestamp()
          AND c.lane = ANY(${lanes}::smallint[])
          AND NOT EXISTS (SELECT 1 FROM bp_ops_job l WHERE l.flight_key = c.flight_key AND l.state = 'leased')
        ORDER BY c.lane ASC, c.run_after ASC
        FOR UPDATE SKIP LOCKED
        LIMIT 1
      )
      RETURNING job_id, fence, kind
    `) as Array<{ job_id: string | number; fence: string | number; kind: string }>;
    if (rows.length === 0) return null;
    return { job_id: Number(rows[0]!.job_id), fence: Number(rows[0]!.fence), kind: rows[0]!.kind };
  }

  async commitFencedJob(jobId: number, fence: number): Promise<boolean> {
    return await this.sql.begin(async (tx) => {
      const ok = (await tx`
        UPDATE bp_ops_job
        SET state = 'done'
        WHERE job_id = ${jobId} AND fence = ${fence} AND state = 'leased' AND lease_until > clock_timestamp()
        RETURNING job_id
      `) as Array<{ job_id: string | number }>;
      return ok.length === 1;
    });
  }
}

// ---------------------------------------------------------------------------
// 3. Goal Proof Gate (S06-03/06), Calibration CI (S22-02 / S13-06), Directive Conformance (S05-02/12)
// ---------------------------------------------------------------------------
const BANNED_SOLE_PROOFS = new Set<ProofClass>(["UNIT", "EXIT_CODE", "HTTP_STATUS"]);

export interface MilestoneReceipt {
  proof_class: ProofClass;
  verdict: "PASS" | "FAIL" | "UNKNOWN";
  negation_red: boolean;
  observed: string;
  counter_metric_ok: boolean;
}

export function evaluateMilestoneGate(receipts: ReadonlyArray<MilestoneReceipt>): { status: "PASS" | "FAIL" | "UNKNOWN"; reason: string } {
  const passing = receipts.filter((r) => r.verdict === "PASS");
  if (passing.length === 0) return { status: "FAIL", reason: "NO_PASSING_RECEIPT" };
  const strong = passing.filter((r) => !BANNED_SOLE_PROOFS.has(r.proof_class));
  if (strong.length === 0) return { status: "FAIL", reason: "BANNED_SOLE_PROOF_CLASS" };
  if (!strong.some((r) => r.negation_red)) return { status: "FAIL", reason: "MISSING_OUTCOME_NEGATION_PROOF" };
  if (!strong.every((r) => r.counter_metric_ok)) return { status: "FAIL", reason: "COUNTER_METRIC_BREACHED" };
  if (!strong.some((r) => r.observed.trim().length > 0)) return { status: "FAIL", reason: "MISSING_OBSERVED_EVIDENCE" };
  return { status: "PASS", reason: "VERIFIED_STRONG_PROOF" };
}

/** Wilson 95% confidence interval + exact Rule-of-Three upper bound when k == 0 (S22-02 / S13-06). */
export function wilson95(k: number, n: number): { rate: number | null; lo: number | null; hi: number | null; rule_of_three_ub95: number | null } {
  if (n <= 0 || k < 0 || k > n) return { rate: null, lo: null, hi: null, rule_of_three_ub95: null };
  const z = 1.959963984540054;
  const p = k / n;
  const denom = 1 + (z * z) / n;
  const center = (p + (z * z) / (2 * n)) / denom;
  const half = (z * Math.sqrt((p * (1 - p) + (z * z) / (4 * n)) / n)) / denom;
  return {
    rate: Number(p.toFixed(6)),
    lo: Number(Math.max(0, center - half).toFixed(6)),
    hi: Number(Math.min(1, center + half).toFixed(6)),
    rule_of_three_ub95: k === 0 ? Number(Math.min(1, 3 / n).toFixed(6)) : null,
  };
}

/** S05-02/12: Directive conformance (must fail on bad fixture, pass on good fixture) + token budget. */
export function verifyDirectiveConformance(params: {
  id: string;
  check: (input: string) => boolean;
  badFixture: string;
  goodFixture: string;
  instructionText: string;
  maxBytes?: number;
}): { ok: boolean; reason: string } {
  const maxBytes = params.maxBytes ?? 4000;
  if (Buffer.byteLength(params.instructionText, "utf8") > maxBytes) return { ok: false, reason: "INSTRUCTION_TOKEN_BUDGET_EXCEEDED" };
  if (params.check(params.badFixture) !== false) return { ok: false, reason: "VACUOUS_DIRECTIVE_BAD_FIXTURE_PASSED" };
  if (params.check(params.goodFixture) !== true) return { ok: false, reason: "OVERBROAD_DIRECTIVE_GOOD_FIXTURE_FAILED" };
  return { ok: true, reason: "CONFORMANT" };
}

// ---------------------------------------------------------------------------
// 4. Unified NDJSON Telemetry Emitter (`bp.event/1`) + Abandoned-Run Detector (S13-01/02)
// ---------------------------------------------------------------------------
export interface TelemetryEvent {
  schema: "bp.event/1";
  event_id: string;
  event_type: "run.started" | "run.finished" | "gate.verdict" | "heartbeat";
  run_id: string;
  attempt: number;
  ts_event: string;
  host_fp: string;
  outcome: "PASS" | "FAIL" | "UNKNOWN" | null;
  duration_ms: number | null;
}

export function appendTelemetryEvent(filePath: string, ev: TelemetryEvent): void {
  appendFileSync(filePath, JSON.stringify(ev) + "\n", { encoding: "utf8" });
}

export function summarizeTelemetryRuns(ndjsonText: string, nowMs: number, deadlineMs = 6 * 3600 * 1000): {
  total_started: number;
  passed: number;
  failed: number;
  abandoned: number;
  open: number;
  rejected_lines: number;
} {
  const starts = new Map<string, number>();
  const finishes = new Map<string, "PASS" | "FAIL" | "UNKNOWN">();
  let rejected = 0;
  for (const raw of ndjsonText.split("\n")) {
    const line = raw.trim();
    if (!line) continue;
    try {
      const ev = JSON.parse(line) as TelemetryEvent;
      if (ev.schema !== "bp.event/1" || !ev.run_id) {
        rejected++;
        continue;
      }
      const key = `${ev.run_id}:${ev.attempt}`;
      if (ev.event_type === "run.started" && !starts.has(key)) starts.set(key, Date.parse(ev.ts_event));
      if (ev.event_type === "run.finished" && ev.outcome) finishes.set(key, ev.outcome);
    } catch {
      rejected++;
    }
  }
  let passed = 0, failed = 0, abandoned = 0, open = 0;
  for (const [key, startMs] of starts.entries()) {
    const fin = finishes.get(key);
    if (fin === "PASS") passed++;
    else if (fin === "FAIL" || fin === "UNKNOWN") failed++;
    else if (nowMs - startMs >= deadlineMs) abandoned++;
    else open++;
  }
  return { total_started: starts.size, passed, failed, abandoned, open, rejected_lines: rejected };
}

// ---------------------------------------------------------------------------
// 5. Verification-to-Execution TOCTOU Receipt Gate (W3E-08) & Process-Group Isolated Spawner (W3E-09)
// ---------------------------------------------------------------------------
const DUMMY_EPOCHS = new Set(["", "bp-ingest", "00000000-0000-0000-0000-000000000000"]);

export interface ActuationReceipt {
  overlay_epoch_uuid: string;
  read_seq: number;
  read_set: ReadonlyArray<{ logical_node_id: string; canonical_sha256: string; dep_closure_sha: string }>;
}

export async function verifyActuationReceipt(
  receipt: ActuationReceipt,
  overlay: PgOverlayStore,
): Promise<{ ok: boolean; code: string; detail: string }> {
  if (DUMMY_EPOCHS.has(receipt.overlay_epoch_uuid.trim())) {
    return { ok: false, code: "DUMMY_OVERLAY_CURSOR", detail: "receipt uses an unbound/dummy overlay_epoch_uuid" };
  }
  const cur = await overlay.getCursor();
  if (cur.overlay_epoch_uuid !== receipt.overlay_epoch_uuid) {
    return { ok: false, code: "STALE_EPOCH", detail: "overlay epoch rotated since verification" };
  }
  for (const item of receipt.read_set) {
    const live = await overlay.getNode(item.logical_node_id);
    if (!live) return { ok: false, code: "READ_SET_MISSING", detail: `node missing: ${item.logical_node_id}` };
    if (FAIL_CLOSED_STATES.has(live.state)) {
      return { ok: false, code: "READ_SET_INELIGIBLE", detail: `${item.logical_node_id} is ${live.state}` };
    }
    if (live.canonical_sha256 !== item.canonical_sha256 || live.dep_closure_sha !== item.dep_closure_sha) {
      return { ok: false, code: "READ_SET_MUTATED", detail: `${item.logical_node_id} changed since receipt` };
    }
  }
  return { ok: true, code: "OK", detail: "receipt verified live" };
}

/** W3E-09: Spawns child in its own POSIX process group (`detached: true`) and reaps `-pgid` on timeout (zero orphan grandchildren). */
export async function spawnIsolatedGroup(
  cmd: string,
  args: string[],
  opts: { cwd?: string; timeoutMs: number },
): Promise<{ exitCode: number | null; timedOut: boolean; stdout: string; stderr: string }> {
  return await new Promise((resolvePromise) => {
    const child = spawn(cmd, args, { cwd: opts.cwd, detached: true, stdio: ["ignore", "pipe", "pipe"] });
    const outChunks: Buffer[] = [];
    const errChunks: Buffer[] = [];
    child.stdout?.on("data", (d: Buffer) => outChunks.push(d));
    child.stderr?.on("data", (d: Buffer) => errChunks.push(d));
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      if (child.pid) {
        try { process.kill(-child.pid, "SIGKILL"); } catch { try { child.kill("SIGKILL"); } catch {} }
      }
    }, opts.timeoutMs);
    child.on("close", (code) => {
      clearTimeout(timer);
      resolvePromise({
        exitCode: code,
        timedOut,
        stdout: Buffer.concat(outChunks).toString("utf8"),
        stderr: Buffer.concat(errChunks).toString("utf8"),
      });
    });
  });
}
