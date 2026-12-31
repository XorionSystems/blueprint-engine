/**
 * Unified Minimal Governance, Assumption, Directive, Goal, Calibration, Telemetry & Process-Isolation Kernel.
 * Zero external dependencies (Bun / Node stdlib + Postgres 16 only).
 */
import { spawnSync } from "node:child_process";
import { appendFileSync, readFileSync } from "node:fs";
import { arch, platform, release } from "node:os";
import type { SQL } from "bun";
import type { TrustState } from "../../overlay/src/types.ts";
import { canonicalJson, cmpCodeUnit, sha256Hex } from "../../shared/src/canonical.ts";
import { createPgPool } from "../../shared/src/pg-pool.ts";
import { spawnIsolatedGroup } from "../../shared/src/proc.ts";
import { wilson95 } from "../../shared/src/stats.ts";

export { spawnIsolatedGroup, wilson95 };
export { computeCompoundingMemoryReport, type MemEntry } from "../../run/src/memory.ts";
export type CompoundingMemoryReport = ReturnType<typeof import("../../run/src/memory.ts").computeCompoundingMemoryReport>;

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

function quickCmd(cmd: string, args: string[]) {
  const r = spawnSync(cmd, args, { encoding: "utf8", timeout: 3000 });
  return { ok: r.status === 0 && !r.error, out: (r.stdout || r.stderr || "").trim().split("\n")[0] ?? "" };
}

export function probeHostFingerprint(): HostFingerprint {
  const os = platform();
  let pagesize: number | null = null, cacheline: number | null = null;
  if (os === "darwin") {
    const p = quickCmd("sysctl", ["-n", "hw.pagesize"]), c = quickCmd("sysctl", ["-n", "hw.cachelinesize"]);
    if (p.ok) pagesize = Number.parseInt(p.out, 10) || null;
    if (c.ok) cacheline = Number.parseInt(c.out, 10) || null;
  } else {
    const p = quickCmd("getconf", ["PAGESIZE"]);
    if (p.ok) pagesize = Number.parseInt(p.out, 10) || null;
  }
  const probeTool = (bin: string, verArgs: string[]): { status: CapabilityStatus; detail: string } => {
    if (!Bun.which(bin)) return { status: "ABSENT", detail: `${bin} not on PATH` };
    const r = quickCmd(bin, verArgs);
    return r.ok ? { status: "USABLE", detail: r.out.slice(0, 80) } : { status: "DENIED", detail: r.out.slice(0, 80) || "exec failed" };
  };
  const capabilities: Record<string, { status: CapabilityStatus; detail: string }> = {
    git: probeTool("git", ["--version"]), clang: probeTool("clang++", ["--version"]),
    docker: probeTool("docker", ["--version"]), scip_clang: probeTool("scip-clang", ["--version"]), ast_grep: probeTool("ast-grep", ["--version"]),
  };
  if (os === "linux") {
    try {
      const val = Number.parseInt(readFileSync("/proc/sys/kernel/perf_event_paranoid", "utf8").trim(), 10);
      capabilities.perf = val >= 2 ? { status: "DENIED", detail: `perf_event_paranoid=${val}` } : probeTool("perf", ["--version"]);
    } catch { capabilities.perf = { status: "ABSENT", detail: "no perf_event_paranoid" }; }
  } else capabilities.perf = { status: "ABSENT", detail: "linux-only" };

  const core = { os, arch: arch(), kernel_release: release(), pagesize_bytes: pagesize, cacheline_bytes: cacheline, bun_version: Bun.version };
  return { ...core, capabilities, host_fp: `sha256:${sha256Hex(canonicalJson(core))}` };
}

export type LedgerKind = "ASSUMPTION" | "DIRECTIVE" | "GOAL" | "RECEIPT" | "CALIBRATION_PRED" | "CALIBRATION_OUTCOME" | "AUDIT" | "SESSION_TAINT";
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

interface LedgerHashFields {
  prev_hash: string; kind: string; subject_id: string; state: string;
  proof_class: string | null; abstain_reason: string | null; host_fp: string | null; probe_sha: string | null;
  overlay_epoch_uuid: string | null; overlay_seq: number | null; actor_id: string; payload_json: unknown;
}

const computeLedgerEntryHash = (f: LedgerHashFields) => sha256Hex(canonicalJson({
  prev_hash: f.prev_hash, kind: f.kind, subject_id: f.subject_id, state: f.state,
  proof_class: f.proof_class, abstain_reason: f.abstain_reason, host_fp: f.host_fp, probe_sha: f.probe_sha,
  overlay_epoch_uuid: f.overlay_epoch_uuid, overlay_seq: f.overlay_seq, actor_id: f.actor_id, payload_json: f.payload_json,
}));

export class GovernanceLedger {
  private readonly sql: SQL;
  constructor(connectionUrl: string, poolMax?: number) { this.sql = createPgPool(connectionUrl, poolMax); }
  async close(): Promise<void> { await this.sql.close(); }

  private async appendTx(tx: SQL, inp: AppendLedgerInput): Promise<{ seq: number; entry_hash: string }> {
    const last = (await tx`SELECT entry_hash FROM bp_ledger ORDER BY seq DESC LIMIT 1`) as Array<{ entry_hash: string }>;
    const prevHash = last[0]?.entry_hash ?? "GENESIS";
    const normalizedPayload = JSON.parse(canonicalJson(inp.payload ?? {}));
    const entryHash = computeLedgerEntryHash({
      prev_hash: prevHash, kind: inp.kind, subject_id: inp.subject_id, state: inp.state,
      proof_class: inp.proof_class ?? null, abstain_reason: inp.abstain_reason ?? null,
      host_fp: inp.host_fp ?? null, probe_sha: inp.probe_sha ?? null,
      overlay_epoch_uuid: inp.overlay_epoch_uuid ?? null, overlay_seq: inp.overlay_seq ?? null,
      actor_id: inp.actor_id, payload_json: normalizedPayload,
    });
    const rows = (await tx`
      INSERT INTO bp_ledger (prev_hash, entry_hash, kind, subject_id, state, proof_class, abstain_reason, host_fp, probe_sha, overlay_epoch_uuid, overlay_seq, actor_id, payload_json, expires_at)
      VALUES (${prevHash}, ${entryHash}, ${inp.kind}::bp_ledger_kind, ${inp.subject_id}, ${inp.state},
              ${inp.proof_class ?? null}, ${inp.abstain_reason ?? null}, ${inp.host_fp ?? null}, ${inp.probe_sha ?? null},
              ${inp.overlay_epoch_uuid ?? null}::uuid, ${inp.overlay_seq ?? null}, ${inp.actor_id}, ${canonicalJson(normalizedPayload)}::jsonb, ${inp.expires_at_iso ?? null}::timestamptz)
      RETURNING seq, entry_hash
    `) as Array<{ seq: string | number; entry_hash: string }>;
    return { seq: Number(rows[0]!.seq), entry_hash: rows[0]!.entry_hash };
  }

  async append(inp: AppendLedgerInput): Promise<{ seq: number; entry_hash: string }> {
    return this.sql.begin(async (tx) => {
      await tx`SELECT pg_advisory_xact_lock(732003)`;
      return this.appendTx(tx, inp);
    });
  }

  /** Keyset-paginated chain verification (bounded RAM); resume with `{ fromSeq, expectedPrevHash }` from a prior `lastSeq/lastHash`. */
  async verifyChain(expected?: { minCount?: number; expectedHeadHash?: string; fromSeq?: number; expectedPrevHash?: string; batchSize?: number }) {
    const limit = Math.max(1, Math.min(5000, Math.floor(expected?.batchSize ?? 500)));
    let lastSeq = Math.max(0, Math.floor(expected?.fromSeq ?? 0)), expectedPrev = expected?.expectedPrevHash ?? "GENESIS", verified = 0;
    const res = (ok: boolean, reason: string, broken: number | null) =>
      ({ ok, count: verified, verifiedCount: verified, head_hash: expectedPrev, lastHash: expectedPrev, lastSeq, broken_at_seq: broken, reason });
    for (;;) {
      const rows = (await this.sql`
        SELECT seq, prev_hash, entry_hash, kind::text AS kind, subject_id, state, proof_class, abstain_reason,
               host_fp, probe_sha, overlay_epoch_uuid::text AS overlay_epoch_uuid, overlay_seq, actor_id, payload_json
        FROM bp_ledger WHERE seq > ${lastSeq} ORDER BY seq ASC LIMIT ${limit}
      `) as Array<LedgerHashFields & { seq: string | number; entry_hash: string; overlay_seq: string | number | null }>;
      for (const r of rows) {
        const seq = Number(r.seq);
        if (r.prev_hash !== expectedPrev) return res(false, "PREV_HASH_MISMATCH", seq);
        const recomputed = computeLedgerEntryHash({
          prev_hash: r.prev_hash, kind: r.kind, subject_id: r.subject_id, state: r.state,
          proof_class: r.proof_class ?? null, abstain_reason: r.abstain_reason ?? null,
          host_fp: r.host_fp ?? null, probe_sha: r.probe_sha ?? null, overlay_epoch_uuid: r.overlay_epoch_uuid ?? null,
          overlay_seq: r.overlay_seq === null || r.overlay_seq === undefined ? null : Number(r.overlay_seq),
          actor_id: r.actor_id, payload_json: typeof r.payload_json === "string" ? JSON.parse(r.payload_json) : r.payload_json,
        });
        if (recomputed !== r.entry_hash) return res(false, "ROW_HASH_TAMPERED", seq);
        expectedPrev = r.entry_hash; lastSeq = seq; verified++;
      }
      if (rows.length < limit) break;
    }
    if (expected?.minCount !== undefined && verified < expected.minCount) return res(false, "TAIL_TRUNCATED", null);
    if (expected?.expectedHeadHash !== undefined && expectedPrev !== expected.expectedHeadHash) return res(false, "HEAD_HASH_MISMATCH", null);
    return res(true, "OK", null);
  }

  /** Wall #1: override-rot detector over the last `window` ledger entries; alerts per rule (reason_code) and per actor above `alertThreshold`. */
  async computeOverrideRotReport(window = 20, alertThreshold = 0.15) {
    const w = Math.max(1, Math.min(10_000, Math.floor(window)));
    const rows = (await this.sql`SELECT subject_id, actor_id, payload_json FROM (SELECT * FROM bp_ledger ORDER BY seq DESC LIMIT ${w}) t`) as Array<{ subject_id: string; actor_id: string; payload_json: unknown }>;
    const byKey = new Map<string, { scope: "rule" | "actor"; key: string; overrides: number }>();
    for (const r of rows) {
      if (!r.subject_id.startsWith("override_nonce:")) continue;
      const p = (typeof r.payload_json === "string" ? JSON.parse(r.payload_json) : r.payload_json) as { reason_code?: string };
      for (const [scope, key] of [["rule", p?.reason_code ?? "UNKNOWN"], ["actor", r.actor_id]] as const) {
        const e = byKey.get(`${scope}:${key}`) ?? { scope, key, overrides: 0 };
        e.overrides++; byKey.set(`${scope}:${key}`, e);
      }
    }
    const alerts = [...byKey.values()].map((e) => ({ code: "OVERRIDE_ROT_ALERT" as const, ...e, rate: e.overrides / rows.length }))
      .filter((a) => a.rate > alertThreshold).sort((x, y) => cmpCodeUnit(`${x.scope}:${x.key}`, `${y.scope}:${y.key}`));
    return { window: rows.length, alertThreshold, alerts };
  }

  /** S04-02: Atomically record DISPROVED_ASSUMPTION + reverse-transitively taint overlay dependents + invalidate pending pauses. */
  async disproveAssumptionAndTaint(
    assumptionId: string,
    dependentNodeIds: ReadonlyArray<string>,
    actorId: string,
    evidence: Record<string, unknown>,
  ): Promise<{ tainted_nodes: string[]; ledger_seq: number }> {
    return this.sql.begin(async (tx) => {
      await tx`SELECT pg_advisory_xact_lock(732003)`;
      const fRows = (await tx`SELECT pg_timeline_id, db_oid::text AS db_oid, public.bp_timeline_id() AS live_tl, (SELECT oid::text FROM pg_database WHERE datname = current_database()) AS live_oid FROM overlay_epoch WHERE id = 1 FOR UPDATE`) as Array<{ pg_timeline_id: string | number | null; db_oid: string | null; live_tl: string | number; live_oid: string }>;
      if (fRows.length === 0 || fRows[0]!.pg_timeline_id === null || fRows[0]!.db_oid === null || String(fRows[0]!.pg_timeline_id) !== String(fRows[0]!.live_tl) || String(fRows[0]!.db_oid) !== String(fRows[0]!.live_oid)) {
        throw new Error("STALE_EPOCH: restore timeline/db_oid changed; rotateEpoch() required");
      }
      const epRows = (await tx`UPDATE overlay_epoch SET logical_seq = logical_seq + 1, updated_at = clock_timestamp() WHERE id = 1 RETURNING overlay_epoch_uuid::text AS overlay_epoch_uuid, logical_seq`) as Array<{ overlay_epoch_uuid: string; logical_seq: string | number }>;
      const epUuid = epRows[0]!.overlay_epoch_uuid, seq = Number(epRows[0]!.logical_seq);

      const tainted = new Set<string>();
      const tag = `ASSUMPTION_DISPROVED:${assumptionId}`;
      for (const rootId of dependentNodeIds) {
        const revRows = (await tx`
          WITH RECURSIVE rev_deps(node_id) AS (
            SELECT ${rootId}::text UNION
            SELECT e.from_node_id FROM bp_overlay_edges e JOIN rev_deps r ON e.to_node_id = r.node_id WHERE e.kind = 'DEPENDS_ON'
          ) SELECT node_id FROM rev_deps
        `) as Array<{ node_id: string }>;
        const ids = revRows.map((r) => r.node_id);
        for (const id of ids) tainted.add(id);
        await tx`UPDATE bp_overlay_nodes SET state = 'TAINTED_PENDING_REVERIFY'::trust_state, replaced_by_node_id = ${`${rootId}@assumption-reverify`}, valid_to = clock_timestamp(), overlay_seq = ${seq}, taint_flags = array_append(taint_flags, ${tag}) WHERE logical_node_id = ${rootId} AND state <> 'RETRACTED_NO_REPLACEMENT'::trust_state`;
        const downstream = ids.filter((id) => id !== rootId);
        if (downstream.length > 0) {
          await tx`UPDATE bp_overlay_nodes SET state = 'TAINTED_PENDING_REVERIFY'::trust_state, overlay_seq = ${seq}, taint_flags = array_append(taint_flags, ${tag}) WHERE logical_node_id = ANY(${downstream}::text[]) AND state <> 'RETRACTED_NO_REPLACEMENT'::trust_state`;
        }
        await tx`UPDATE approval_pauses SET status = 'INVALIDATED_BY_TAINT', resolved_at = clock_timestamp() WHERE status = 'PENDING' AND approved_contract_sha256 IN (SELECT canonical_sha256 FROM bp_overlay_nodes WHERE logical_node_id = ANY(${ids}::text[]))`;
      }
      const sortedTainted = [...tainted].sort(cmpCodeUnit);
      const rec = await this.appendTx(tx, {
        kind: "ASSUMPTION", subject_id: assumptionId, state: "DISPROVED_ASSUMPTION", actor_id: actorId,
        overlay_epoch_uuid: epUuid, overlay_seq: seq,
        payload: { ...evidence, dependents: [...dependentNodeIds].sort(cmpCodeUnit), tainted: sortedTainted },
      });
      return { tainted_nodes: sortedTainted, ledger_seq: rec.seq };
    });
  }

  async enqueueJob(params: { kind: string; flight_key: string; input_hash: string; lane?: 0 | 1 | 2; max_attempts?: number; cause_id?: number; depth?: number }): Promise<number> {
    const rows = (await this.sql`
      INSERT INTO bp_ops_job (kind, flight_key, input_hash, lane, max_attempts, cause_id, depth)
      VALUES (${params.kind}, ${params.flight_key}, ${params.input_hash}, ${params.lane ?? 1}, ${params.max_attempts ?? 5}, ${params.cause_id ?? null}, ${params.depth ?? 0})
      ON CONFLICT (flight_key) WHERE state = 'ready' DO UPDATE SET input_hash = EXCLUDED.input_hash
      RETURNING job_id
    `) as Array<{ job_id: string | number }>;
    return Number(rows[0]!.job_id);
  }

  async reapExpiredLeases(backoffSeconds = 0): Promise<{ requeued: number; dead_lettered: number }> {
    return this.sql.begin(async (tx) => this.reapExpiredLeasesTx(tx, backoffSeconds));
  }

  private async reapExpiredLeasesTx(tx: SQL, backoffSeconds = 0) {
    const dead = (await tx`UPDATE bp_ops_job SET state = 'dead', lease_until = NULL WHERE state = 'leased' AND lease_until <= clock_timestamp() AND attempts >= max_attempts RETURNING job_id`) as Array<{ job_id: string | number }>;
    await tx`UPDATE bp_ops_job l SET state = 'superseded', lease_until = NULL WHERE l.state = 'leased' AND l.lease_until <= clock_timestamp() AND l.attempts < l.max_attempts AND EXISTS (SELECT 1 FROM bp_ops_job r WHERE r.flight_key = l.flight_key AND r.state = 'ready')`;
    const requeued = (await tx`UPDATE bp_ops_job SET state = 'ready', lease_until = NULL, run_after = clock_timestamp() + make_interval(secs => ${backoffSeconds}) WHERE state = 'leased' AND lease_until <= clock_timestamp() AND attempts < max_attempts RETURNING job_id`) as Array<{ job_id: string | number }>;
    return { requeued: requeued.length, dead_lettered: dead.length };
  }

  async claimJob(lanes: number[] = [0, 1, 2], leaseSeconds = 60): Promise<{ job_id: number; fence: number; kind: string; attempts: number } | null> {
    return this.sql.begin(async (tx) => {
      await this.reapExpiredLeasesTx(tx, 0);
      const rows = (await tx`
        UPDATE bp_ops_job SET state = 'leased', fence = nextval('bp_ops_fence_seq'), attempts = attempts + 1, lease_until = clock_timestamp() + make_interval(secs => ${leaseSeconds})
        WHERE job_id = (
          SELECT c.job_id FROM bp_ops_job c
          WHERE c.state = 'ready' AND c.run_after <= clock_timestamp() AND c.lane = ANY(${lanes}::smallint[])
            AND NOT EXISTS (SELECT 1 FROM bp_ops_job l WHERE l.flight_key = c.flight_key AND l.state = 'leased')
          ORDER BY c.lane ASC, c.run_after ASC FOR UPDATE SKIP LOCKED LIMIT 1
        ) RETURNING job_id, fence, kind, attempts
      `) as Array<{ job_id: string | number; fence: string | number; kind: string; attempts: number }>;
      return rows.length === 0 ? null : { job_id: Number(rows[0]!.job_id), fence: Number(rows[0]!.fence), kind: rows[0]!.kind, attempts: Number(rows[0]!.attempts) };
    });
  }

  async commitFencedJob(jobId: number, fence: number): Promise<boolean> {
    return this.sql.begin(async (tx) => {
      const ok = (await tx`UPDATE bp_ops_job SET state = 'done' WHERE job_id = ${jobId} AND fence = ${fence} AND state = 'leased' AND lease_until > clock_timestamp() RETURNING job_id`) as Array<{ job_id: string | number }>;
      return ok.length === 1;
    });
  }

  /** W3E-08: Atomic REPEATABLE READ READ ONLY Verification-to-Execution TOCTOU Receipt Gate. */
  async verifyActuationReceipt(receipt: ActuationReceipt): Promise<{ ok: boolean; code: string; detail: string }> {
    if (DUMMY_EPOCHS.has(receipt.overlay_epoch_uuid.trim())) return { ok: false, code: "DUMMY_OVERLAY_CURSOR", detail: "receipt uses an unbound/dummy overlay_epoch_uuid" };
    if (!Number.isInteger(receipt.read_seq) || receipt.read_seq < 0) return { ok: false, code: "INVALID_READ_SEQ", detail: `invalid read_seq: ${receipt.read_seq}` };
    if (receipt.read_set.length === 0) return { ok: false, code: "EMPTY_READ_SET", detail: "actuation receipt must bind >= 1 verified contract node" };
    return this.sql.begin(async (tx) => {
      await tx.unsafe("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY");
      const ep = (await tx`SELECT overlay_epoch_uuid::text AS ep, logical_seq, pg_timeline_id, db_oid::text AS db_oid, public.bp_timeline_id() AS live_timeline_id, (SELECT oid::text FROM pg_database WHERE datname = current_database()) AS live_db_oid FROM overlay_epoch WHERE id = 1`) as Array<{ ep: string; logical_seq: string | number; pg_timeline_id: string | number | null; db_oid: string | null; live_timeline_id: string | number; live_db_oid: string }>;
      if (ep.length === 0 || ep[0]!.ep !== receipt.overlay_epoch_uuid || ep[0]!.pg_timeline_id === null || ep[0]!.db_oid === null || String(ep[0]!.pg_timeline_id) !== String(ep[0]!.live_timeline_id) || String(ep[0]!.db_oid) !== String(ep[0]!.live_db_oid)) {
        return { ok: false, code: "STALE_EPOCH", detail: "overlay epoch rotated or restore fence tripped since verification" };
      }
      const curSeq = Number(ep[0]!.logical_seq);
      if (receipt.read_seq > curSeq) return { ok: false, code: "FUTURE_READ_SEQ", detail: `receipt seq ${receipt.read_seq} > live seq ${curSeq}` };
      for (const item of receipt.read_set) {
        const rows = (await tx`SELECT effective_state, verdict, canonical_sha256, dep_closure_sha, overlay_seq FROM v_node_verdict WHERE logical_node_id = ${item.logical_node_id}`) as Array<{ effective_state: TrustState; verdict: string; canonical_sha256: string; dep_closure_sha: string; overlay_seq: string | number }>;
        if (rows.length === 0) return { ok: false, code: "READ_SET_MISSING", detail: `node missing: ${item.logical_node_id}` };
        const n = rows[0]!;
        if (n.verdict !== "FRESH") return { ok: false, code: "READ_SET_INELIGIBLE", detail: `${item.logical_node_id} is ${n.effective_state} (${n.verdict})` };
        if (n.canonical_sha256 !== item.canonical_sha256 || n.dep_closure_sha !== item.dep_closure_sha) return { ok: false, code: "READ_SET_MUTATED", detail: `${item.logical_node_id} changed since receipt` };
        if (Number(n.overlay_seq) > receipt.read_seq) return { ok: false, code: "READ_SET_STALE_SEQ", detail: `${item.logical_node_id} seq ${n.overlay_seq} > read_seq ${receipt.read_seq}` };
      }
      const holds = (await tx`SELECT count(*)::int AS cnt FROM provisional_holds WHERE mode = 'PAUSE_CONSUMERS' AND status IN ('ACTIVE', 'ESCALATED_EXPIRED', 'RENEWED')`) as Array<{ cnt: number }>;
      if ((holds[0]?.cnt ?? 0) > 0) return { ok: false, code: "ACTIVE_PROVISIONAL_HOLD", detail: `${holds[0]!.cnt} consumer-pausing hold(s) active` };
      return { ok: true, code: "OK", detail: "receipt verified live in atomic REPEATABLE READ snapshot" };
    });
  }

  async consumeOverrideNonce(nonce: string, event: { actor_id: string; node_id: string; reason_code: string; state: string; expires_at_ms: number; key_id?: string }): Promise<"OK" | "REPLAY"> {
    try {
      await this.append({
        kind: "AUDIT", subject_id: `override_nonce:${nonce}`, state: "RECORDED", actor_id: event.actor_id,
        payload: { node_id: event.node_id, reason_code: event.reason_code, node_state: event.state, expires_at_ms: event.expires_at_ms, ...(event.key_id ? { key_id: event.key_id } : {}) },
      });
      return "OK";
    } catch (err) {
      const e = err as { errno?: string; code?: string; message?: string };
      const msg = String(e?.message ?? err);
      if ((e?.errno === "23505" || e?.code === "23505" || msg.includes("23505") || msg.includes("duplicate key")) && msg.includes("idx_bp_ledger_override_nonce_unique")) return "REPLAY";
      throw err;
    }
  }

  async getTaint(sessionId: string): Promise<{ session_id: string; tainted_at_seq: number; taint_event_seq: number; overlay_epoch_uuid: string; reasons: string[] } | null> {
    const rows = (await this.sql`SELECT seq, overlay_epoch_uuid::text AS ep, overlay_seq, payload_json FROM bp_ledger WHERE kind = 'SESSION_TAINT' AND subject_id = ${`session:${sessionId}`} ORDER BY seq DESC LIMIT 1`) as Array<{ seq: string | number; ep: string | null; overlay_seq: string | number | null; payload_json: unknown }>;
    if (rows.length === 0) return null;
    const p = typeof rows[0]!.payload_json === "string" ? JSON.parse(rows[0]!.payload_json) : (rows[0]!.payload_json as Record<string, unknown>);
    return { session_id: sessionId, tainted_at_seq: Number(rows[0]!.overlay_seq ?? 0), taint_event_seq: Number(rows[0]!.seq), overlay_epoch_uuid: rows[0]!.ep ?? "", reasons: Array.isArray(p?.reasons) ? p.reasons.map(String) : [] };
  }

  /** `force_new`: the caller acknowledged the current taint, so NEVER dedupe: append a fresh SESSION_TAINT row (new ledger seq = taint_event_seq). */
  async recordTaint(rec: { session_id: string; tainted_at_seq: number; overlay_epoch_uuid: string; reasons: string[]; force_new?: boolean }) {
    return this.sql.begin(async (tx) => {
      const subjectId = `session:${rec.session_id}`;
      await tx`SELECT pg_advisory_xact_lock(732004, hashtext(${`bp:${subjectId}`}))`;
      const prevRows = (await tx`SELECT seq, overlay_epoch_uuid::text AS ep, overlay_seq, payload_json FROM bp_ledger WHERE kind = 'SESSION_TAINT' AND subject_id = ${subjectId} ORDER BY seq DESC LIMIT 1`) as Array<{ seq: string | number; ep: string | null; overlay_seq: string | number | null; payload_json: unknown }>;
      const prevPayload = prevRows[0] ? (typeof prevRows[0].payload_json === "string" ? JSON.parse(prevRows[0].payload_json) : (prevRows[0].payload_json as Record<string, unknown>)) : null;
      const prevReasons = Array.isArray(prevPayload?.reasons) ? prevPayload.reasons.map(String) : [];
      const mergedReasons = [...new Set([...prevReasons, ...rec.reasons])].sort(cmpCodeUnit);
      if (!rec.force_new && prevRows[0] && rec.tainted_at_seq <= Number(prevRows[0].overlay_seq ?? 0) && rec.overlay_epoch_uuid === prevRows[0].ep && mergedReasons.length === new Set(prevReasons).size && mergedReasons.every((r) => prevReasons.includes(r))) return { session_id: rec.session_id, tainted_at_seq: Number(prevRows[0].overlay_seq ?? 0), taint_event_seq: Number(prevRows[0].seq), overlay_epoch_uuid: prevRows[0].ep ?? rec.overlay_epoch_uuid, reasons: mergedReasons }; // dedupe only when reasons AND seq/epoch are unchanged: an advanced seq re-taints (invalidates the old ack token)
      const nextSeq = Math.max(prevRows[0] ? Number(prevRows[0].overlay_seq ?? 0) : 0, rec.tainted_at_seq);
      await tx`SELECT pg_advisory_xact_lock(732003)`; // global lock only for the sequential ledger-chain append
      const row = await this.appendTx(tx, {
        kind: "SESSION_TAINT", subject_id: subjectId, state: "TAINTED", actor_id: "query-plane",
        overlay_epoch_uuid: rec.overlay_epoch_uuid, overlay_seq: nextSeq, payload: { reasons: mergedReasons },
      });
      return { session_id: rec.session_id, tainted_at_seq: nextSeq, taint_event_seq: row.seq, overlay_epoch_uuid: rec.overlay_epoch_uuid, reasons: mergedReasons };
    });
  }
}

const STRONG_PROOF_CLASSES = new Set<ProofClass>(["INTEGRATION", "E2E_OUTCOME", "LIVE_TELEMETRY"]);
export interface MilestoneReceipt { proof_class: ProofClass; verdict: "PASS" | "FAIL" | "UNKNOWN"; negation_red: boolean; observed: string; counter_metric_ok: boolean; }

export function evaluateMilestoneGate(receipts: ReadonlyArray<MilestoneReceipt>): { status: "PASS" | "FAIL" | "UNKNOWN"; reason: string } {
  const strongAll = receipts.filter((r) => STRONG_PROOF_CLASSES.has(r.proof_class));
  if (strongAll.some((r) => r.verdict === "FAIL")) return { status: "FAIL", reason: "STRONG_RECEIPT_FAILED" };
  if (strongAll.some((r) => !r.counter_metric_ok)) return { status: "FAIL", reason: "COUNTER_METRIC_BREACHED" };
  if (!receipts.some((r) => r.verdict === "PASS")) return { status: "FAIL", reason: "NO_PASSING_RECEIPT" };
  const strong = strongAll.filter((r) => r.verdict === "PASS");
  if (strong.length === 0) return { status: "FAIL", reason: "BANNED_SOLE_PROOF_CLASS" };
  if (!strong.some((r) => r.negation_red && r.observed.trim().length > 0)) {
    return { status: "FAIL", reason: strong.some((r) => r.negation_red) ? "MISSING_OBSERVED_EVIDENCE" : "MISSING_OUTCOME_NEGATION_PROOF" };
  }
  return { status: "PASS", reason: "VERIFIED_STRONG_PROOF" };
}

export function verifyDirectiveConformance(params: { id: string; check: (input: string) => boolean; badFixture: string; goodFixture: string; instructionText: string; maxBytes?: number }): { ok: boolean; reason: string } {
  if (Buffer.byteLength(params.instructionText, "utf8") > (params.maxBytes ?? 4000)) return { ok: false, reason: "INSTRUCTION_TOKEN_BUDGET_EXCEEDED" };
  if (params.check(params.badFixture) !== false) return { ok: false, reason: "VACUOUS_DIRECTIVE_BAD_FIXTURE_PASSED" };
  if (params.check(params.goodFixture) !== true) return { ok: false, reason: "OVERBROAD_DIRECTIVE_GOOD_FIXTURE_FAILED" };
  return { ok: true, reason: "CONFORMANT" };
}

export interface TelemetryEvent {
  schema: "bp.event/1"; event_id: string; event_type: "run.started" | "run.finished" | "gate.verdict" | "heartbeat";
  run_id: string; attempt: number; ts_event: string; host_fp: string; outcome: "PASS" | "FAIL" | "UNKNOWN" | null; duration_ms: number | null;
}

export function appendTelemetryEvent(filePath: string, ev: TelemetryEvent): void {
  appendFileSync(filePath, JSON.stringify(ev) + "\n", { encoding: "utf8" });
}

export function summarizeTelemetryRuns(ndjsonText: string, nowMs: number, deadlineMs = 6 * 3600 * 1000) {
  const starts = new Map<string, number>(), finishes = new Map<string, "PASS" | "FAIL" | "UNKNOWN">();
  let rejected = 0, passed = 0, failed = 0, abandoned = 0, open = 0, unmatched = 0;
  for (const raw of ndjsonText.split("\n")) {
    const line = raw.trim();
    if (!line) continue;
    try {
      const ev = JSON.parse(line) as TelemetryEvent, parsedTs = Date.parse(ev.ts_event);
      if (ev.schema !== "bp.event/1" || !ev.run_id || !Number.isFinite(parsedTs) || parsedTs > nowMs + 60_000) { rejected++; continue; }
      const key = `${ev.run_id}:${ev.attempt}`;
      if (ev.event_type === "run.started" && !starts.has(key)) starts.set(key, parsedTs);
      if (ev.event_type === "run.finished" && ev.outcome) finishes.set(key, ev.outcome);
    } catch { rejected++; }
  }
  for (const [key, startMs] of starts.entries()) {
    const fin = finishes.get(key);
    if (fin === "PASS") passed++;
    else if (fin === "FAIL" || fin === "UNKNOWN") failed++;
    else if (nowMs - startMs >= deadlineMs) abandoned++;
    else open++;
  }
  for (const key of finishes.keys()) if (!starts.has(key)) unmatched++;
  return { total_started: starts.size, passed, failed, abandoned, open, rejected_lines: rejected, unmatched_finishes: unmatched };
}

/** Wall #1: unresolved-seam policy stratified by risk tier; R2+ or sensitive paths stay fail-closed. */
export function classifyUnresolvedSeam(risk: "R0" | "R1" | "R2" | "R3", sensitivePath: boolean): "ADVISORY_WARN" | "FAIL_CLOSED" {
  return (risk === "R0" || risk === "R1") && !sensitivePath ? "ADVISORY_WARN" : "FAIL_CLOSED";
}

const DUMMY_EPOCHS = new Set(["", "bp-ingest", "UNBOUND_LOCAL_SNAPSHOT", "00000000-0000-0000-0000-000000000000"]);

export interface ActuationReceipt {
  overlay_epoch_uuid: string;
  read_seq: number;
  read_set: ReadonlyArray<{ logical_node_id: string; canonical_sha256: string; dep_closure_sha: string }>;
}

export async function verifyActuationReceipt(receipt: ActuationReceipt, ledger: GovernanceLedger) {
  return ledger.verifyActuationReceipt(receipt);
}
