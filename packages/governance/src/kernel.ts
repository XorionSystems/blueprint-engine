/**
 * Unified Minimal Governance, Assumption, Directive, Goal, Calibration, Telemetry & Process-Isolation Kernel.
 * Zero external dependencies (Bun / Node stdlib + Postgres 16 only).
 */
import { spawnSync } from "node:child_process";
import { appendFileSync, readFileSync } from "node:fs";
import { arch, platform, release } from "node:os";
import type { SQL } from "bun";
import { createPgPool } from "../../shared/src/pg-pool.ts";
import { FAIL_CLOSED_STATES, type TrustState } from "../../overlay/src/types.ts";
import { canonicalJson, cmpCodeUnit, sha256Hex } from "../../shared/src/canonical.ts";
import { spawnIsolatedGroup } from "../../shared/src/proc.ts";
import { wilson95 } from "../../shared/src/stats.ts";

export { spawnIsolatedGroup, wilson95 };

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
      capabilities.perf =
        val >= 2 ? { status: "DENIED", detail: `perf_event_paranoid=${val}` } : probeTool("perf", ["--version"]);
    } catch {
      capabilities.perf = { status: "ABSENT", detail: "no perf_event_paranoid" };
    }
  } else {
    capabilities.perf = { status: "ABSENT", detail: "linux-only" };
  }

  const core = { os, arch: arch(), kernel_release: release(), pagesize_bytes: pagesize, cacheline_bytes: cacheline, bun_version: Bun.version };
  const host_fp = `sha256:${sha256Hex(canonicalJson(core))}`;
  return { ...core, capabilities, host_fp };
}

// ---------------------------------------------------------------------------
// 2. Tamper-Evident Hash-Chained Ledger & Fenced Job Helpers (Postgres 16)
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

interface LedgerHashFields {
  prev_hash: string;
  kind: string;
  subject_id: string;
  state: string;
  proof_class: string | null;
  abstain_reason: string | null;
  host_fp: string | null;
  probe_sha: string | null;
  overlay_epoch_uuid: string | null;
  overlay_seq: number | null;
  actor_id: string;
  payload_json: unknown;
}

/** Deterministic content hash over all stored ledger fields (recomputable by verifyChain to detect column edits!). */
function computeLedgerEntryHash(f: LedgerHashFields): string {
  return sha256Hex(
    canonicalJson({
      prev_hash: f.prev_hash,
      kind: f.kind,
      subject_id: f.subject_id,
      state: f.state,
      proof_class: f.proof_class,
      abstain_reason: f.abstain_reason,
      host_fp: f.host_fp,
      probe_sha: f.probe_sha,
      overlay_epoch_uuid: f.overlay_epoch_uuid,
      overlay_seq: f.overlay_seq,
      actor_id: f.actor_id,
      payload_json: f.payload_json,
    }),
  );
}

export class GovernanceLedger {
  private readonly sql: SQL;

  constructor(connectionUrl: string, poolMax?: number) {
    this.sql = createPgPool(connectionUrl, poolMax);
  }

  async close(): Promise<void> {
    await this.sql.close();
  }

  /** Append one deterministic hash-chained row inside a serialized transaction (S07-16 / S24-14). */
  async append(inp: AppendLedgerInput): Promise<{ seq: number; entry_hash: string }> {
    return await this.sql.begin(async (tx) => {
      await tx`SELECT pg_advisory_xact_lock(732003)`;
      const last = (await tx`SELECT entry_hash FROM bp_ledger ORDER BY seq DESC LIMIT 1`) as Array<{ entry_hash: string }>;
      const prevHash = last[0]?.entry_hash ?? "GENESIS";
      const normalizedPayload = JSON.parse(canonicalJson(inp.payload ?? {}));
      const entryHash = computeLedgerEntryHash({
        prev_hash: prevHash,
        kind: inp.kind,
        subject_id: inp.subject_id,
        state: inp.state,
        proof_class: inp.proof_class ?? null,
        abstain_reason: inp.abstain_reason ?? null,
        host_fp: inp.host_fp ?? null,
        probe_sha: inp.probe_sha ?? null,
        overlay_epoch_uuid: inp.overlay_epoch_uuid ?? null,
        overlay_seq: inp.overlay_seq ?? null,
        actor_id: inp.actor_id,
        payload_json: normalizedPayload,
      });
      const payloadStr = canonicalJson(normalizedPayload);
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

  /**
   * Recompute EVERY row's hash from stored DB columns and verify prev_hash linkage + optional expected head/count.
   * Detects column edits, middle deletions, and tail truncation!
   */
  async verifyChain(expected?: {
    minCount?: number;
    expectedHeadHash?: string;
  }): Promise<{ ok: boolean; count: number; head_hash: string; broken_at_seq: number | null; reason: string }> {
    const rows = (await this.sql`
      SELECT seq, prev_hash, entry_hash, kind::text AS kind, subject_id, state,
             proof_class, abstain_reason, host_fp, probe_sha,
             overlay_epoch_uuid::text AS overlay_epoch_uuid, overlay_seq, actor_id, payload_json
      FROM bp_ledger
      ORDER BY seq ASC
    `) as Array<LedgerHashFields & { seq: string | number; entry_hash: string; overlay_seq: string | number | null }>;

    let expectedPrev = "GENESIS";
    for (const r of rows) {
      const seq = Number(r.seq);
      if (r.prev_hash !== expectedPrev) {
        return { ok: false, count: rows.length, head_hash: expectedPrev, broken_at_seq: seq, reason: "PREV_HASH_MISMATCH" };
      }
      const parsedPayload = typeof r.payload_json === "string" ? JSON.parse(r.payload_json) : r.payload_json;
      const recomputed = computeLedgerEntryHash({
        prev_hash: r.prev_hash,
        kind: r.kind,
        subject_id: r.subject_id,
        state: r.state,
        proof_class: r.proof_class ?? null,
        abstain_reason: r.abstain_reason ?? null,
        host_fp: r.host_fp ?? null,
        probe_sha: r.probe_sha ?? null,
        overlay_epoch_uuid: r.overlay_epoch_uuid ?? null,
        overlay_seq: r.overlay_seq === null || r.overlay_seq === undefined ? null : Number(r.overlay_seq),
        actor_id: r.actor_id,
        payload_json: parsedPayload,
      });
      if (recomputed !== r.entry_hash) {
        return { ok: false, count: rows.length, head_hash: expectedPrev, broken_at_seq: seq, reason: "ROW_HASH_TAMPERED" };
      }
      expectedPrev = r.entry_hash;
    }
    if (expected?.minCount !== undefined && rows.length < expected.minCount) {
      return { ok: false, count: rows.length, head_hash: expectedPrev, broken_at_seq: null, reason: "TAIL_TRUNCATED" };
    }
    if (expected?.expectedHeadHash !== undefined && expectedPrev !== expected.expectedHeadHash) {
      return { ok: false, count: rows.length, head_hash: expectedPrev, broken_at_seq: null, reason: "HEAD_HASH_MISMATCH" };
    }
    return { ok: true, count: rows.length, head_hash: expectedPrev, broken_at_seq: null, reason: "OK" };
  }

  /**
   * S04-02: Atomically records DISPROVED_ASSUMPTION in bp_ledger AND reverse-transitively retracts/taints
   * all dependent overlay nodes + invalidates affected pending approval_pauses in ONE ACID Postgres transaction!
   */
  async disproveAssumptionAndTaint(
    assumptionId: string,
    dependentNodeIds: ReadonlyArray<string>,
    actorId: string,
    evidence: Record<string, unknown>,
  ): Promise<{ tainted_nodes: string[]; ledger_seq: number }> {
    return await this.sql.begin(async (tx) => {
      await tx`SELECT pg_advisory_xact_lock(732003)`;
      const fRows = (await tx`SELECT pg_timeline_id, db_oid::text AS db_oid, public.bp_timeline_id() AS live_tl, (SELECT oid::text FROM pg_database WHERE datname = current_database()) AS live_oid FROM overlay_epoch WHERE id = 1 FOR UPDATE`) as Array<{ pg_timeline_id: string | number | null; db_oid: string | null; live_tl: string | number; live_oid: string }>;
      if (fRows.length === 0 || fRows[0]!.pg_timeline_id === null || fRows[0]!.db_oid === null || String(fRows[0]!.pg_timeline_id) !== String(fRows[0]!.live_tl) || String(fRows[0]!.db_oid) !== String(fRows[0]!.live_oid)) {
        throw new Error("STALE_EPOCH: restore timeline/db_oid changed; rotateEpoch() required");
      }
      const epRows = (await tx`
        UPDATE overlay_epoch
        SET logical_seq = logical_seq + 1, updated_at = clock_timestamp()
        WHERE id = 1
        RETURNING overlay_epoch_uuid::text AS overlay_epoch_uuid, logical_seq
      `) as Array<{ overlay_epoch_uuid: string; logical_seq: string | number }>;
      const epUuid = epRows[0]!.overlay_epoch_uuid;
      const seq = Number(epRows[0]!.logical_seq);

      const tainted = new Set<string>();
      for (const rootId of dependentNodeIds) {
        const revRows = (await tx`
          WITH RECURSIVE rev_deps(node_id) AS (
            SELECT ${rootId}::text
            UNION
            SELECT e.from_node_id
            FROM bp_overlay_edges e
            JOIN rev_deps r ON e.to_node_id = r.node_id
            WHERE e.kind = 'DEPENDS_ON'
          )
          SELECT node_id FROM rev_deps
        `) as Array<{ node_id: string }>;
        for (const r of revRows) tainted.add(r.node_id);

        await tx`
          UPDATE bp_overlay_nodes
          SET state = 'TAINTED_PENDING_REVERIFY'::trust_state,
              replaced_by_node_id = ${`${rootId}@assumption-reverify`},
              valid_to = clock_timestamp(),
              overlay_seq = ${seq},
              taint_flags = array_append(taint_flags, ${`ASSUMPTION_DISPROVED:${assumptionId}`})
          WHERE logical_node_id = ${rootId} AND state <> 'RETRACTED_NO_REPLACEMENT'::trust_state
        `;
        const downstream = revRows.map((r) => r.node_id).filter((id) => id !== rootId);
        for (const depId of downstream) {
          await tx`
            UPDATE bp_overlay_nodes
            SET state = 'TAINTED_PENDING_REVERIFY'::trust_state,
                overlay_seq = ${seq},
                taint_flags = array_append(taint_flags, ${`ASSUMPTION_DISPROVED:${assumptionId}`})
            WHERE logical_node_id = ${depId} AND state <> 'RETRACTED_NO_REPLACEMENT'::trust_state
          `;
        }
        for (const id of revRows.map((r) => r.node_id)) {
          await tx`
            UPDATE approval_pauses
            SET status = 'INVALIDATED_BY_TAINT', resolved_at = clock_timestamp()
            WHERE status = 'PENDING'
              AND approved_contract_sha256 IN (SELECT canonical_sha256 FROM bp_overlay_nodes WHERE logical_node_id = ${id})
          `;
        }
      }

      const sortedTainted = [...tainted].sort(cmpCodeUnit);
      const last = (await tx`SELECT entry_hash FROM bp_ledger ORDER BY seq DESC LIMIT 1`) as Array<{ entry_hash: string }>;
      const prevHash = last[0]?.entry_hash ?? "GENESIS";
      const normalizedPayload = JSON.parse(canonicalJson({ ...evidence, dependents: [...dependentNodeIds].sort(cmpCodeUnit), tainted: sortedTainted }));
      const entryHash = computeLedgerEntryHash({
        prev_hash: prevHash,
        kind: "ASSUMPTION",
        subject_id: assumptionId,
        state: "DISPROVED_ASSUMPTION",
        proof_class: null,
        abstain_reason: null,
        host_fp: null,
        probe_sha: null,
        overlay_epoch_uuid: epUuid,
        overlay_seq: seq,
        actor_id: actorId,
        payload_json: normalizedPayload,
      });
      const rec = (await tx`
        INSERT INTO bp_ledger (
          prev_hash, entry_hash, kind, subject_id, state, overlay_epoch_uuid, overlay_seq, actor_id, payload_json
        )
        VALUES (
          ${prevHash}, ${entryHash}, 'ASSUMPTION'::bp_ledger_kind, ${assumptionId}, 'DISPROVED_ASSUMPTION',
          ${epUuid}::uuid, ${seq}, ${actorId}, ${canonicalJson(normalizedPayload)}::jsonb
        )
        RETURNING seq
      `) as Array<{ seq: string | number }>;
      return { tainted_nodes: sortedTainted, ledger_seq: Number(rec[0]!.seq) };
    });
  }

  /** S07-01/04/09: Idempotent enqueue (handles ready duplicates cleanly; DB trigger derives depth from cause_id). */
  async enqueueJob(params: {
    kind: string;
    flight_key: string;
    input_hash: string;
    lane?: 0 | 1 | 2;
    max_attempts?: number;
    cause_id?: number;
    depth?: number;
  }): Promise<number> {
    const rows = (await this.sql`
      INSERT INTO bp_ops_job (kind, flight_key, input_hash, lane, max_attempts, cause_id, depth)
      VALUES (
        ${params.kind}, ${params.flight_key}, ${params.input_hash}, ${params.lane ?? 1},
        ${params.max_attempts ?? 5}, ${params.cause_id ?? null}, ${params.depth ?? 0}
      )
      ON CONFLICT (flight_key) WHERE state = 'ready'
      DO UPDATE SET input_hash = EXCLUDED.input_hash
      RETURNING job_id
    `) as Array<{ job_id: string | number }>;
    return Number(rows[0]!.job_id);
  }

  /** Reaps expired leased jobs back to 'ready' (if attempts < max_attempts) or 'dead' DLQ (S07-04). */
  async reapExpiredLeases(backoffSeconds = 0): Promise<{ requeued: number; dead_lettered: number }> {
    return await this.sql.begin(async (tx) => this.reapExpiredLeasesTx(tx, backoffSeconds));
  }

  private async reapExpiredLeasesTx(tx: SQL, backoffSeconds = 0): Promise<{ requeued: number; dead_lettered: number }> {
    const dead = (await tx`
      UPDATE bp_ops_job
      SET state = 'dead', lease_until = NULL
      WHERE state = 'leased' AND lease_until <= clock_timestamp() AND attempts >= max_attempts
      RETURNING job_id
    `) as Array<{ job_id: string | number }>;

    // If a newer 'ready' job already exists for the same flight_key, supersede the expired leased one instead of colliding with unique index!
    await tx`
      UPDATE bp_ops_job l
      SET state = 'superseded', lease_until = NULL
      WHERE l.state = 'leased' AND l.lease_until <= clock_timestamp() AND l.attempts < l.max_attempts
        AND EXISTS (SELECT 1 FROM bp_ops_job r WHERE r.flight_key = l.flight_key AND r.state = 'ready')
    `;

    const requeued = (await tx`
      UPDATE bp_ops_job
      SET state = 'ready',
          lease_until = NULL,
          run_after = clock_timestamp() + make_interval(secs => ${backoffSeconds})
      WHERE state = 'leased' AND lease_until <= clock_timestamp() AND attempts < max_attempts
      RETURNING job_id
    `) as Array<{ job_id: string | number }>;

    return { requeued: requeued.length, dead_lettered: dead.length };
  }

  /** Reaps expired leases first, then claims highest-priority ready job with monotonic fence + DB clock_timestamp(). */
  async claimJob(lanes: number[] = [0, 1, 2], leaseSeconds = 60): Promise<{ job_id: number; fence: number; kind: string; attempts: number } | null> {
    return await this.sql.begin(async (tx) => {
      await this.reapExpiredLeasesTx(tx, 0);
      const rows = (await tx`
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
        RETURNING job_id, fence, kind, attempts
      `) as Array<{ job_id: string | number; fence: string | number; kind: string; attempts: number }>;
      if (rows.length === 0) return null;
      return { job_id: Number(rows[0]!.job_id), fence: Number(rows[0]!.fence), kind: rows[0]!.kind, attempts: Number(rows[0]!.attempts) };
    });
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

  /**
   * W3E-08: Atomic Verification-to-Execution TOCTOU Receipt Gate executed in ONE REPEATABLE READ READ ONLY transaction.
   * Rejects dummy cursors, empty read sets, future read_seq, rotated epochs, expired/mutated/fail-closed nodes, and active PAUSE_CONSUMERS holds.
   */
  async verifyActuationReceipt(receipt: ActuationReceipt): Promise<{ ok: boolean; code: string; detail: string }> {
    if (DUMMY_EPOCHS.has(receipt.overlay_epoch_uuid.trim())) {
      return { ok: false, code: "DUMMY_OVERLAY_CURSOR", detail: "receipt uses an unbound/dummy overlay_epoch_uuid" };
    }
    if (!Number.isInteger(receipt.read_seq) || receipt.read_seq < 0) {
      return { ok: false, code: "INVALID_READ_SEQ", detail: `invalid read_seq: ${receipt.read_seq}` };
    }
    if (receipt.read_set.length === 0) {
      return { ok: false, code: "EMPTY_READ_SET", detail: "actuation receipt must bind >= 1 verified contract node" };
    }
    return await this.sql.begin(async (tx) => {
      await tx.unsafe("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY");
      const ep = (await tx`
        SELECT overlay_epoch_uuid::text AS ep, logical_seq, pg_timeline_id, db_oid::text AS db_oid,
               public.bp_timeline_id() AS live_timeline_id,
               (SELECT oid::text FROM pg_database WHERE datname = current_database()) AS live_db_oid
        FROM overlay_epoch WHERE id = 1
      `) as Array<{ ep: string; logical_seq: string | number; pg_timeline_id: string | number | null; db_oid: string | null; live_timeline_id: string | number; live_db_oid: string }>;
      if (
        ep.length === 0 ||
        ep[0]!.ep !== receipt.overlay_epoch_uuid ||
        ep[0]!.pg_timeline_id === null ||
        ep[0]!.db_oid === null ||
        String(ep[0]!.pg_timeline_id) !== String(ep[0]!.live_timeline_id) ||
        String(ep[0]!.db_oid) !== String(ep[0]!.live_db_oid)
      ) {
        return { ok: false, code: "STALE_EPOCH", detail: "overlay epoch rotated or restore fence tripped since verification" };
      }
      const curSeq = Number(ep[0]!.logical_seq);
      if (receipt.read_seq > curSeq) {
        return { ok: false, code: "FUTURE_READ_SEQ", detail: `receipt seq ${receipt.read_seq} > live seq ${curSeq}` };
      }
      for (const item of receipt.read_set) {
        const rows = (await tx`SELECT effective_state, verdict, canonical_sha256, dep_closure_sha, overlay_seq FROM v_node_verdict WHERE logical_node_id = ${item.logical_node_id}`) as Array<{ effective_state: TrustState; verdict: string; canonical_sha256: string; dep_closure_sha: string; overlay_seq: string | number }>;
        if (rows.length === 0) return { ok: false, code: "READ_SET_MISSING", detail: `node missing: ${item.logical_node_id}` };
        const n = rows[0]!;
        if (n.verdict !== "FRESH") return { ok: false, code: "READ_SET_INELIGIBLE", detail: `${item.logical_node_id} is ${n.effective_state} (${n.verdict})` };
        if (n.canonical_sha256 !== item.canonical_sha256 || n.dep_closure_sha !== item.dep_closure_sha) return { ok: false, code: "READ_SET_MUTATED", detail: `${item.logical_node_id} changed since receipt` };
        if (Number(n.overlay_seq) > receipt.read_seq) return { ok: false, code: "READ_SET_STALE_SEQ", detail: `${item.logical_node_id} seq ${n.overlay_seq} > read_seq ${receipt.read_seq}` };
      }
      const holds = (await tx`
        SELECT count(*)::int AS cnt FROM provisional_holds
        WHERE mode = 'PAUSE_CONSUMERS' AND status IN ('ACTIVE', 'ESCALATED_EXPIRED', 'RENEWED')
      `) as Array<{ cnt: number }>;
      if ((holds[0]?.cnt ?? 0) > 0) {
        return { ok: false, code: "ACTIVE_PROVISIONAL_HOLD", detail: `${holds[0]!.cnt} consumer-pausing hold(s) active` };
      }
      return { ok: true, code: "OK", detail: "receipt verified live in atomic REPEATABLE READ snapshot" };
    });
  }

  /** S17-04: Atomically consume a single-use override nonce via unique partial index on `bp_ledger`. */
  async consumeOverrideNonce(nonce: string, event: { actor_id: string; node_id: string; reason_code: string; state: string; expires_at_ms: number; key_id?: string }): Promise<"OK" | "REPLAY"> {
    try {
      await this.append({
        kind: "AUDIT",
        subject_id: `override_nonce:${nonce}`,
        state: "RECORDED",
        actor_id: event.actor_id,
        payload: {
          node_id: event.node_id,
          reason_code: event.reason_code,
          node_state: event.state,
          expires_at_ms: event.expires_at_ms,
          ...(event.key_id ? { key_id: event.key_id } : {}),
        },
      });
      return "OK";
    } catch (err) {
      const e = err as { errno?: string; code?: string; message?: string };
      const msg = String(e?.message ?? err);
      const isUnique = e?.errno === "23505" || e?.code === "23505" || msg.includes("23505") || msg.includes("duplicate key");
      if (isUnique && msg.includes("idx_bp_ledger_override_nonce_unique")) {
        return "REPLAY";
      }
      throw err;
    }
  }

  /** W3E-11: Read latest monotone session taint record from `bp_ledger`. */
  async getTaint(sessionId: string): Promise<{ session_id: string; tainted_at_seq: number; overlay_epoch_uuid: string; reasons: string[] } | null> {
    const rows = (await this.sql`
      SELECT overlay_epoch_uuid::text AS ep, overlay_seq, payload_json
      FROM bp_ledger
      WHERE kind = 'SESSION_TAINT' AND subject_id = ${`session:${sessionId}`}
      ORDER BY seq DESC
      LIMIT 1
    `) as Array<{ ep: string | null; overlay_seq: string | number | null; payload_json: unknown }>;
    if (rows.length === 0) return null;
    const p = typeof rows[0]!.payload_json === "string" ? JSON.parse(rows[0]!.payload_json) : (rows[0]!.payload_json as Record<string, unknown>);
    return {
      session_id: sessionId,
      tainted_at_seq: Number(rows[0]!.overlay_seq ?? 0),
      overlay_epoch_uuid: rows[0]!.ep ?? "",
      reasons: Array.isArray(p?.reasons) ? p.reasons.map(String) : [],
    };
  }

  /** W3E-11: Atomically & monotonically record session taint in `bp_ledger` under serialized xact lock. */
  async recordTaint(rec: { session_id: string; tainted_at_seq: number; overlay_epoch_uuid: string; reasons: string[] }): Promise<{ session_id: string; tainted_at_seq: number; overlay_epoch_uuid: string; reasons: string[] }> {
    return await this.sql.begin(async (tx) => {
      await tx`SELECT pg_advisory_xact_lock(732003)`;
      const subjectId = `session:${rec.session_id}`;
      const prevRows = (await tx`
        SELECT overlay_seq, payload_json FROM bp_ledger
        WHERE kind = 'SESSION_TAINT' AND subject_id = ${subjectId}
        ORDER BY seq DESC LIMIT 1
      `) as Array<{ overlay_seq: string | number | null; payload_json: unknown }>;
      const prevPayload = prevRows[0]
        ? (typeof prevRows[0].payload_json === "string" ? JSON.parse(prevRows[0].payload_json) : (prevRows[0].payload_json as Record<string, unknown>))
        : null;
      const prevReasons = Array.isArray(prevPayload?.reasons) ? prevPayload.reasons.map(String) : [];
      const prevSeq = prevRows[0] ? Number(prevRows[0].overlay_seq ?? 0) : 0;
      const mergedReasons = [...new Set([...prevReasons, ...rec.reasons])].sort(cmpCodeUnit);
      const nextSeq = Math.max(prevSeq, rec.tainted_at_seq);

      const last = (await tx`SELECT entry_hash FROM bp_ledger ORDER BY seq DESC LIMIT 1`) as Array<{ entry_hash: string }>;
      const prevHash = last[0]?.entry_hash ?? "GENESIS";
      const normalizedPayload = { reasons: mergedReasons };
      const entryHash = computeLedgerEntryHash({
        prev_hash: prevHash, kind: "SESSION_TAINT", subject_id: subjectId, state: "TAINTED",
        proof_class: null, abstain_reason: null, host_fp: null, probe_sha: null,
        overlay_epoch_uuid: rec.overlay_epoch_uuid, overlay_seq: nextSeq, actor_id: "query-plane", payload_json: normalizedPayload,
      });
      await tx`
        INSERT INTO bp_ledger (prev_hash, entry_hash, kind, subject_id, state, overlay_epoch_uuid, overlay_seq, actor_id, payload_json)
        VALUES (${prevHash}, ${entryHash}, 'SESSION_TAINT'::bp_ledger_kind, ${subjectId}, 'TAINTED',
                ${rec.overlay_epoch_uuid}::uuid, ${nextSeq}, 'query-plane', ${canonicalJson(normalizedPayload)}::jsonb)
      `;
      return { session_id: rec.session_id, tainted_at_seq: nextSeq, overlay_epoch_uuid: rec.overlay_epoch_uuid, reasons: mergedReasons };
    });
  }
}

// ---------------------------------------------------------------------------
// 3. Goal Proof Gate (S06-03/06), Calibration CI (S22-02 / S13-06), Directive Conformance (S05-02/12)
// ---------------------------------------------------------------------------
const STRONG_PROOF_CLASSES = new Set<ProofClass>(["INTEGRATION", "E2E_OUTCOME", "LIVE_TELEMETRY"]);

export interface MilestoneReceipt {
  proof_class: ProofClass;
  verdict: "PASS" | "FAIL" | "UNKNOWN";
  negation_red: boolean;
  observed: string;
  counter_metric_ok: boolean;
}

export function evaluateMilestoneGate(receipts: ReadonlyArray<MilestoneReceipt>): { status: "PASS" | "FAIL" | "UNKNOWN"; reason: string } {
  const strongAll = receipts.filter((r) => STRONG_PROOF_CLASSES.has(r.proof_class));
  if (strongAll.some((r) => r.verdict === "FAIL")) return { status: "FAIL", reason: "STRONG_RECEIPT_FAILED" };
  if (strongAll.some((r) => !r.counter_metric_ok)) return { status: "FAIL", reason: "COUNTER_METRIC_BREACHED" };
  const passing = receipts.filter((r) => r.verdict === "PASS");
  if (passing.length === 0) return { status: "FAIL", reason: "NO_PASSING_RECEIPT" };
  const strong = strongAll.filter((r) => r.verdict === "PASS");
  if (strong.length === 0) return { status: "FAIL", reason: "BANNED_SOLE_PROOF_CLASS" };
  if (!strong.some((r) => r.negation_red && r.observed.trim().length > 0)) {
    return { status: "FAIL", reason: strong.some((r) => r.negation_red) ? "MISSING_OBSERVED_EVIDENCE" : "MISSING_OUTCOME_NEGATION_PROOF" };
  }
  return { status: "PASS", reason: "VERIFIED_STRONG_PROOF" };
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
// 4. Unified NDJSON Telemetry Emitter (`bp.event/1`) + Abandoned-Run Detector (S13-01/02/03)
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

export function summarizeTelemetryRuns(
  ndjsonText: string,
  nowMs: number,
  deadlineMs = 6 * 3600 * 1000,
): {
  total_started: number;
  passed: number;
  failed: number;
  abandoned: number;
  open: number;
  rejected_lines: number;
  unmatched_finishes: number;
} {
  const starts = new Map<string, number>();
  const finishes = new Map<string, "PASS" | "FAIL" | "UNKNOWN">();
  let rejected = 0;
  for (const raw of ndjsonText.split("\n")) {
    const line = raw.trim();
    if (!line) continue;
    try {
      const ev = JSON.parse(line) as TelemetryEvent;
      const parsedTs = Date.parse(ev.ts_event);
      if (
        ev.schema !== "bp.event/1" ||
        !ev.run_id ||
        !Number.isFinite(parsedTs) ||
        parsedTs > nowMs + 60_000
      ) {
        rejected++;
        continue;
      }
      const key = `${ev.run_id}:${ev.attempt}`;
      if (ev.event_type === "run.started" && !starts.has(key)) starts.set(key, parsedTs);
      if (ev.event_type === "run.finished" && ev.outcome) finishes.set(key, ev.outcome);
    } catch {
      rejected++;
    }
  }
  let passed = 0,
    failed = 0,
    abandoned = 0,
    open = 0,
    unmatched = 0;
  for (const [key, startMs] of starts.entries()) {
    const fin = finishes.get(key);
    if (fin === "PASS") passed++;
    else if (fin === "FAIL" || fin === "UNKNOWN") failed++;
    else if (nowMs - startMs >= deadlineMs) abandoned++;
    else open++;
  }
  for (const key of finishes.keys()) {
    if (!starts.has(key)) unmatched++;
  }
  return {
    total_started: starts.size,
    passed,
    failed,
    abandoned,
    open,
    rejected_lines: rejected,
    unmatched_finishes: unmatched,
  };
}

// ---------------------------------------------------------------------------
// 5. Verification-to-Execution TOCTOU Receipt Gate (W3E-08) & Process-Group Isolated Spawner (W3E-09)
// ---------------------------------------------------------------------------
const DUMMY_EPOCHS = new Set(["", "bp-ingest", "UNBOUND_LOCAL_SNAPSHOT", "00000000-0000-0000-0000-000000000000"]);

export interface ActuationReceipt {
  overlay_epoch_uuid: string;
  read_seq: number;
  read_set: ReadonlyArray<{ logical_node_id: string; canonical_sha256: string; dep_closure_sha: string }>;
}

/** Convenience wrapper executing the atomic REPEATABLE READ receipt check via a GovernanceLedger instance. */
export async function verifyActuationReceipt(
  receipt: ActuationReceipt,
  ledger: GovernanceLedger,
): Promise<{ ok: boolean; code: string; detail: string }> {
  return ledger.verifyActuationReceipt(receipt);
}
