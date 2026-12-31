import type { SQL } from "bun";
import { canonicalJson, cmpCodeUnit, sha256Hex } from "../../shared/src/canonical.ts";
import { createPgPool } from "../../shared/src/pg-pool.ts";
import type { CrossPlaneCasRequest, IngestNodeInput, IsolationTier, LeaseLevel, NodeVerdict, NonOmittableRisk, OverlayCursor, OverlayNode, RiskTier, TrustState, VerificationLease } from "./types.ts";
import { FAIL_CLOSED_STATES } from "./types.ts";

export interface RuntimeDriftInput { kind: string; severity: "HIGH" | "MEDIUM"; }
export interface IngestOpts { clearResolvedDisputes?: boolean; allowStaleToolchain?: boolean }
type IngestCtx = IngestOpts & { ctx?: { epUuid: string; seq: number }; deferDeps?: boolean };
const TC_PREFIX = "TOOLCHAIN_DIGEST=", BOUNDARY_RE = /^(db|http|event|rpc|gql|env|ext):\S+$/, DEPLOY_RE = /^deploy:[^:\s]+:\S+$/;
const need = (v: unknown, name: string) => { if (typeof v !== "string" || !v.trim()) throw new Error(`${name}_REQUIRED`); };
export interface PgOverlayStoreOptions { connectionUrl: string; poolMax?: number; }

interface EpochFenceRow {
  overlay_epoch_uuid: string; logical_seq: string | number;
  pg_timeline_id: string | number | null; db_oid: string | number | null;
  live_timeline_id: string | number; live_db_oid: string | number;
}
interface VerdictNodeRow {
  logical_node_id: string; repo_id: string; git_commit_sha: string; dep_closure_sha: string;
  ir_schema_version: string; canonical_sha256: string; is_confirmed: boolean;
  source_time: Date | string; valid_from: Date | string; valid_to: Date | string | null;
  effective_state: TrustState; verdict: NodeVerdict; replaced_by_node_id: string | null;
  overlay_seq: string | number; non_omittable_risks: NonOmittableRisk[] | null;
  drift_flags: string[] | null; taint_flags: string[] | null;
  negative_dep_probes_json: string[] | string | null; output_hash_retracted: boolean;
}

const toIso = (v: Date | string | null) => (v === null ? null : v instanceof Date ? v.toISOString() : new Date(v).toISOString());
const parseArr = (v: string[] | string | null | undefined): string[] =>
  !v ? [] : Array.isArray(v) ? v.map(String) : (() => { try { const p = JSON.parse(v); return Array.isArray(p) ? p.map(String) : []; } catch { return []; } })();

const mapVerdictRow = (r: VerdictNodeRow): OverlayNode => ({
  logical_node_id: r.logical_node_id, repo_id: r.repo_id, git_commit_sha: r.git_commit_sha, dep_closure_sha: r.dep_closure_sha,
  ir_schema_version: r.ir_schema_version, canonical_sha256: r.canonical_sha256, is_confirmed: r.is_confirmed,
  source_time: toIso(r.source_time)!, valid_from: toIso(r.valid_from)!, valid_to: toIso(r.valid_to),
  state: r.effective_state, verdict: r.verdict, replaced_by_node_id: r.replaced_by_node_id, overlay_seq: Number(r.overlay_seq),
  non_omittable_risks: r.non_omittable_risks ?? [], drift_flags: (r.drift_flags ?? []).filter((f) => !f.startsWith(TC_PREFIX)), taint_flags: r.taint_flags ?? [],
  negative_dep_probes: parseArr(r.negative_dep_probes_json),
});

const isFenceBad = (ep: EpochFenceRow) =>
  ep.pg_timeline_id === null || ep.db_oid === null ||
  String(ep.pg_timeline_id) !== String(ep.live_timeline_id) || String(ep.db_oid) !== String(ep.live_db_oid);

/** ACID Postgres 16 Overlay Plane repository (single authoritative trust store). */
export class PgOverlayStore {
  readonly sql: SQL;
  constructor(opts: PgOverlayStoreOptions) { this.sql = createPgPool(opts.connectionUrl, opts.poolMax); }
  async close(): Promise<void> { await this.sql.close(); }

  private async bumpEpochTx(tx: SQL): Promise<{ epUuid: string; seq: number }> {
    const ep = await this.readEpochFenceTx(tx, " FOR UPDATE");
    if (isFenceBad(ep)) throw new Error("STALE_EPOCH: restore timeline/db_oid changed; rotateEpoch() required");
    const r = (await tx`UPDATE overlay_epoch SET logical_seq = logical_seq + 1, updated_at = clock_timestamp() WHERE id = 1 RETURNING overlay_epoch_uuid::text AS ep, logical_seq`) as Array<{ ep: string; logical_seq: string | number }>;
    return { epUuid: r[0]!.ep, seq: Number(r[0]!.logical_seq) };
  }

  private async readEpochFenceTx(tx: SQL, lock: "" | " FOR SHARE" | " FOR UPDATE" = ""): Promise<EpochFenceRow> {
    const rows = (await tx.unsafe(
      `SELECT overlay_epoch_uuid::text AS overlay_epoch_uuid, logical_seq, pg_timeline_id, db_oid::text AS db_oid,
              public.bp_timeline_id() AS live_timeline_id, (SELECT oid::text FROM pg_database WHERE datname = current_database()) AS live_db_oid
       FROM overlay_epoch WHERE id = 1${lock}`,
    )) as EpochFenceRow[];
    if (rows.length === 0) throw new Error("OVERLAY_EPOCH_NOT_INITIALIZED");
    return rows[0]!;
  }

  private async appendRetractAuditTx(tx: SQL, epUuid: string, seq: number, subjectId: string, actorId: string, payload: Record<string, unknown>) {
    const last = (await tx`SELECT entry_hash FROM bp_ledger ORDER BY seq DESC LIMIT 1`) as Array<{ entry_hash: string }>;
    const prevHash = last[0]?.entry_hash ?? "GENESIS";
    const entryHash = sha256Hex(canonicalJson({
      prev_hash: prevHash, kind: "AUDIT", subject_id: subjectId, state: "TAINTED", proof_class: null, abstain_reason: null,
      host_fp: null, probe_sha: null, overlay_epoch_uuid: epUuid, overlay_seq: seq, actor_id: actorId, payload_json: payload,
    }));
    await tx`INSERT INTO bp_ledger (prev_hash, entry_hash, kind, subject_id, state, overlay_epoch_uuid, overlay_seq, actor_id, payload_json)
             VALUES (${prevHash}, ${entryHash}, 'AUDIT'::bp_ledger_kind, ${subjectId}, 'TAINTED', ${epUuid}::uuid, ${seq}, ${actorId}, ${canonicalJson(payload)}::jsonb)`;
  }

  async getCursor(): Promise<OverlayCursor> {
    const rows = (await this.sql`SELECT overlay_epoch_uuid::text AS ep, logical_seq FROM overlay_epoch WHERE id = 1`) as Array<{ ep: string; logical_seq: string | number }>;
    if (rows.length === 0) throw new Error("OVERLAY_EPOCH_NOT_INITIALIZED");
    return { overlay_epoch_uuid: rows[0]!.ep, logical_seq: Number(rows[0]!.logical_seq) };
  }

  async checkRestoreFence() {
    const ep = await this.readEpochFenceTx(this.sql);
    return {
      ok: !isFenceBad(ep), stored_timeline: ep.pg_timeline_id === null ? null : Number(ep.pg_timeline_id),
      live_timeline: Number(ep.live_timeline_id), stored_db_oid: ep.db_oid === null ? null : String(ep.db_oid), live_db_oid: String(ep.live_db_oid),
    };
  }

  async checkDataChecksums(): Promise<{ ok: boolean; data_checksums: string }> {
    const rows = (await this.sql`SHOW data_checksums`) as Array<{ data_checksums?: string }>;
    const val = String(rows[0]?.data_checksums ?? "unknown").trim().toLowerCase();
    return { ok: val === "on", data_checksums: val };
  }

  async verifyCanonicalJsonbRoundTrip(sample: Record<string, unknown>) {
    const before = canonicalJson(sample), before_sha = sha256Hex(before);
    const rows = (await this.sql`SELECT ${before}::jsonb AS val`) as Array<{ val: unknown }>;
    const parsed = typeof rows[0]?.val === "string" ? JSON.parse(rows[0].val) : rows[0]?.val;
    const after_sha = sha256Hex(canonicalJson(parsed));
    return { ok: before_sha === after_sha, before_sha, after_sha };
  }

  async explainPlan(sqlText: string, params: unknown[] = []) {
    if (sqlText.includes(";")) throw new Error("EXPLAIN_SINGLE_STATEMENT_ONLY");
    const rb = Symbol("explain_rollback");
    let rawPlan: unknown = null;
    try {
      await this.sql.begin(async (tx) => {
        await tx.unsafe("SET TRANSACTION READ ONLY");
        rawPlan = ((await tx.unsafe(`EXPLAIN (FORMAT JSON, BUFFERS) ${sqlText}`, params)) as Array<Record<string, unknown>>)[0]?.["QUERY PLAN"] ?? null;
        throw rb;
      });
    } catch (err) { if (err !== rb) throw err; }
    const parsed = typeof rawPlan === "string" ? JSON.parse(rawPlan) : rawPlan;
    const root = (Array.isArray(parsed) ? parsed[0] : parsed) as Record<string, unknown> | undefined;
    const seqSet = new Set<string>();
    const walk = (node: unknown) => {
      if (!node || typeof node !== "object") return;
      const n = node as Record<string, unknown>;
      if (n["Node Type"] === "Seq Scan" && typeof n["Relation Name"] === "string") seqSet.add(n["Relation Name"]);
      if (Array.isArray(n.Plans)) for (const c of n.Plans) walk(c);
    };
    const rootPlan = root?.Plan as Record<string, unknown> | undefined, planning = root?.Planning as Record<string, unknown> | undefined;
    walk(rootPlan);
    return {
      plan: parsed, seq_scan_tables: [...seqSet].sort(cmpCodeUnit),
      shared_hit_blocks: Number(rootPlan?.["Shared Hit Blocks"] ?? 0) + Number(planning?.["Shared Hit Blocks"] ?? 0),
      shared_read_blocks: Number(rootPlan?.["Shared Read Blocks"] ?? 0) + Number(planning?.["Shared Read Blocks"] ?? 0),
    };
  }

  async rotateEpoch(actorId = "system"): Promise<OverlayCursor> {
    return this.sql.begin(async (tx) => {
      const rows = (await tx`
        UPDATE overlay_epoch SET overlay_epoch_uuid = gen_random_uuid(), logical_seq = logical_seq + 1,
          pg_timeline_id = public.bp_timeline_id(), db_oid = (SELECT oid FROM pg_database WHERE datname = current_database()), updated_at = clock_timestamp()
        WHERE id = 1 RETURNING overlay_epoch_uuid::text AS ep, logical_seq
      `) as Array<{ ep: string; logical_seq: string | number }>;
      const seq = Number(rows[0]!.logical_seq), epUuid = rows[0]!.ep;
      await tx`INSERT INTO bp_overlay_events (event_seq, overlay_epoch_uuid, event_kind, logical_node_id, actor_id, payload_json)
               VALUES (${seq}, ${epUuid}::uuid, 'EPOCH_ROTATED', '__epoch__', ${actorId}, '{}'::jsonb)`;
      return { overlay_epoch_uuid: epUuid, logical_seq: seq };
    });
  }

  private async getEffectiveStateTx(tx: SQL, logicalNodeId: string): Promise<TrustState> {
    const rows = (await tx`SELECT effective_state FROM v_node_verdict WHERE logical_node_id = ${logicalNodeId}`) as Array<{ effective_state: TrustState }>;
    return rows.length === 0 ? "STALE" : rows[0]!.effective_state;
  }
  async getEffectiveState(logicalNodeId: string): Promise<TrustState> { return this.getEffectiveStateTx(this.sql, logicalNodeId); }

  async getNodeVerdict(logicalNodeId: string) {
    const rows = (await this.sql`SELECT effective_state, verdict, output_hash_retracted FROM v_node_verdict WHERE logical_node_id = ${logicalNodeId}`) as Array<{ effective_state: TrustState; verdict: NodeVerdict; output_hash_retracted: boolean }>;
    return rows[0];
  }

  async getNode(logicalNodeId: string): Promise<OverlayNode | undefined> {
    const rows = (await this.sql`SELECT * FROM v_node_verdict WHERE logical_node_id = ${logicalNodeId}`) as VerdictNodeRow[];
    return rows.length === 0 ? undefined : mapVerdictRow(rows[0]!);
  }

  async getNodesBatch(logicalNodeIds: ReadonlyArray<string>): Promise<Map<string, OverlayNode>> {
    const out = new Map<string, OverlayNode>();
    if (logicalNodeIds.length === 0) return out;
    const rows = (await this.sql`SELECT * FROM v_node_verdict WHERE logical_node_id = ANY(${[...logicalNodeIds]}::text[])`) as VerdictNodeRow[];
    for (const r of rows) out.set(r.logical_node_id, mapVerdictRow(r));
    return out;
  }

  async getRetractedOutputShas(shas: ReadonlyArray<string>): Promise<Set<string>> {
    const uniq = [...new Set(shas.filter(Boolean))];
    if (uniq.length === 0) return new Set();
    const subjects = uniq.map((s) => `retracted_output:${s}`);
    const rows = (await this.sql`
      SELECT retracted_output_sha256 AS sha FROM bp_overlay_nodes WHERE retracted_output_sha256 = ANY(${uniq}::text[])
      UNION
      SELECT substring(subject_id FROM 18) AS sha FROM bp_ledger WHERE kind = 'AUDIT' AND state = 'TAINTED' AND subject_id = ANY(${subjects}::text[])
    `) as Array<{ sha: string }>;
    return new Set(rows.map((r) => r.sha));
  }

  async getRepoMaxSeqs(): Promise<Map<string, number>> {
    const rows = (await this.sql`SELECT repo_id, MAX(overlay_seq) AS max_seq FROM bp_overlay_nodes GROUP BY repo_id`) as Array<{ repo_id: string; max_seq: string | number }>;
    return new Map(rows.map((r) => [r.repo_id, Number(r.max_seq)]));
  }

  async attachLease(
    logicalNodeId: string,
    lease: { level: LeaseLevel; isolation: IsolationTier; toolchain_sha: string; env_hw_profile_sha: string; dep_closure_sha: string; expires_at_iso: string },
  ): Promise<VerificationLease> {
    return this.sql.begin(async (tx) => {
      const { seq } = await this.bumpEpochTx(tx);
      const exists = (await tx`SELECT dep_closure_sha, state FROM bp_overlay_nodes WHERE logical_node_id = ${logicalNodeId} FOR UPDATE`) as Array<{ dep_closure_sha: string; state: TrustState }>;
      if (exists.length === 0) throw new Error(`NODE_NOT_FOUND: ${logicalNodeId}`);
      if (exists[0]!.dep_closure_sha !== lease.dep_closure_sha) throw new Error(`LEASE_CLOSURE_MISMATCH: node=${exists[0]!.dep_closure_sha} lease=${lease.dep_closure_sha}`);
      const rows = (await tx`
        INSERT INTO verification_leases (logical_node_id, level, isolation, toolchain_sha, env_hw_profile_sha, dep_closure_sha, expires_at, created_seq)
        VALUES (${logicalNodeId}, ${lease.level}::lease_level, ${lease.isolation}::isolation_tier, ${lease.toolchain_sha}, ${lease.env_hw_profile_sha}, ${lease.dep_closure_sha}, ${lease.expires_at_iso}::timestamptz, ${seq})
        RETURNING lease_id::text, logical_node_id, level, isolation, toolchain_sha, env_hw_profile_sha, dep_closure_sha, expires_at, (clock_timestamp() >= expires_at) AS is_expired, created_seq
      `) as Array<{ lease_id: string; logical_node_id: string; level: LeaseLevel; isolation: IsolationTier; toolchain_sha: string; env_hw_profile_sha: string; dep_closure_sha: string; expires_at: Date | string; is_expired: boolean; created_seq: string | number }>;
      const r = rows[0]!;
      if (exists[0]!.state === "LEASE_EXPIRED_UNVERIFIED" && !r.is_expired) {
        await tx`UPDATE bp_overlay_nodes SET state = 'FRESH'::trust_state, overlay_seq = ${seq} WHERE logical_node_id = ${logicalNodeId} AND state = 'LEASE_EXPIRED_UNVERIFIED'::trust_state`;
      }
      return {
        lease_id: r.lease_id, logical_node_id: r.logical_node_id, level: r.level, isolation: r.isolation,
        toolchain_sha: r.toolchain_sha, env_hw_profile_sha: r.env_hw_profile_sha, dep_closure_sha: r.dep_closure_sha,
        expires_at_ms: new Date(r.expires_at).getTime(), created_seq: Number(r.created_seq),
      };
    });
  }

  private async hasIneligibleAncestorTx(tx: SQL, directDeps: ReadonlyArray<string>): Promise<boolean> {
    if (directDeps.length === 0) return false;
    const rows = (await tx`
      WITH RECURSIVE deps(node_id) AS (
        SELECT unnest(${[...directDeps]}::text[]) UNION
        SELECT e.to_node_id FROM bp_overlay_edges e JOIN deps d ON e.from_node_id = d.node_id WHERE e.kind = 'DEPENDS_ON'
      ), locked AS MATERIALIZED (
        SELECT n.logical_node_id FROM bp_overlay_nodes n WHERE n.logical_node_id IN (SELECT node_id FROM deps) ORDER BY n.logical_node_id FOR SHARE
      )
      SELECT EXISTS (
        SELECT 1 FROM deps d LEFT JOIN v_node_verdict v ON v.logical_node_id = d.node_id
        WHERE d.node_id NOT IN (SELECT logical_node_id FROM locked)
           OR v.effective_state IN ('DISPUTED','PROVISIONAL_HOLD','STALE','TAINTED_PENDING_REVERIFY','CLOSURE_INCOMPLETE_UNVERIFIED','LEASE_EXPIRED_UNVERIFIED','RETRACTED_NO_REPLACEMENT')
      ) AS has_bad
    `) as Array<{ has_bad: boolean }>;
    return rows[0]?.has_bad === true;
  }

  private async isOutputHashRetractedTx(tx: SQL, canonicalSha256: string): Promise<boolean> {
    const rows = (await tx`
      SELECT (EXISTS (SELECT 1 FROM bp_overlay_nodes WHERE retracted_output_sha256 = ${canonicalSha256})
           OR EXISTS (SELECT 1 FROM bp_ledger WHERE kind = 'AUDIT' AND state = 'TAINTED' AND subject_id = ${`retracted_output:${canonicalSha256}`})) AS retracted
    `) as Array<{ retracted: boolean }>;
    return rows[0]?.retracted === true;
  }

  private async taintDependentsAndInvalidatePausesTx(tx: SQL, rootIds: ReadonlyArray<string>, seq: number, extraContractSha?: string, boundary = false): Promise<string[]> {
    let taintedIds: string[] = [];
    if (rootIds.length > 0) {
      const taintedRows = (await tx`
        WITH RECURSIVE rev_deps(node_id) AS (
          SELECT e.from_node_id FROM bp_overlay_edges e WHERE e.to_node_id = ANY(${[...rootIds]}::text[]) AND e.kind = 'DEPENDS_ON'
          UNION
          SELECT e.from_node_id FROM bp_overlay_edges e JOIN rev_deps r ON e.to_node_id = r.node_id WHERE e.kind = 'DEPENDS_ON'
        )
        UPDATE bp_overlay_nodes n SET state = CASE WHEN ${boundary} AND n.state IN ('DISPUTED','PROVISIONAL_HOLD','LEASE_EXPIRED_UNVERIFIED') THEN n.state ELSE 'TAINTED_PENDING_REVERIFY'::trust_state END, overlay_seq = ${seq},
          drift_flags = CASE WHEN ${boundary} AND n.state IN ('DISPUTED','PROVISIONAL_HOLD','LEASE_EXPIRED_UNVERIFIED') AND NOT ('BOUNDARY_CHANGED' = ANY(n.drift_flags)) THEN array_append(n.drift_flags, 'BOUNDARY_CHANGED') ELSE n.drift_flags END,
          taint_flags = CASE WHEN 'ANCESTOR_RETRACTED' = ANY(n.taint_flags) THEN n.taint_flags ELSE array_append(n.taint_flags, 'ANCESTOR_RETRACTED') END
        WHERE n.logical_node_id IN (SELECT node_id FROM rev_deps) AND n.state <> 'RETRACTED_NO_REPLACEMENT'
        RETURNING n.logical_node_id
      `) as Array<{ logical_node_id: string }>;
      taintedIds = taintedRows.map((r) => r.logical_node_id).sort(cmpCodeUnit);
    }
    const allIds = [...rootIds, ...taintedIds];
    if (allIds.length > 0 || extraContractSha) {
      await tx`
        UPDATE approval_pauses SET status = 'INVALIDATED_BY_TAINT', resolved_at = clock_timestamp()
        WHERE status = 'PENDING' AND ((${extraContractSha ?? null}::text IS NOT NULL AND approved_contract_sha256 = ${extraContractSha ?? null})
          OR approved_contract_sha256 IN (SELECT canonical_sha256 FROM bp_overlay_nodes WHERE logical_node_id = ANY(${allIds}::text[])))
      `;
    }
    return taintedIds;
  }

  async retractOutputHash(canonicalSha256: string, actorId: string, reason: string): Promise<string[]> {
    return this.sql.begin(async (tx) => {
      await tx`SELECT pg_advisory_xact_lock(732003)`;
      const { epUuid, seq } = await this.bumpEpochTx(tx);
      await this.appendRetractAuditTx(tx, epUuid, seq, `retracted_output:${canonicalSha256}`, actorId, { canonical_sha256: canonicalSha256, reason });
      const affected = (await tx`
        UPDATE bp_overlay_nodes SET state = 'RETRACTED_NO_REPLACEMENT'::trust_state, retracted_output_sha256 = canonical_sha256,
          replaced_by_node_id = NULL, valid_to = clock_timestamp(), overlay_seq = ${seq},
          taint_flags = CASE WHEN 'OUTPUT_HASH_RETRACTED' = ANY(taint_flags) THEN taint_flags ELSE array_append(taint_flags, 'OUTPUT_HASH_RETRACTED') END
        WHERE canonical_sha256 = ${canonicalSha256} RETURNING logical_node_id
      `) as Array<{ logical_node_id: string }>;
      const affectedIds = affected.map((r) => r.logical_node_id).sort(cmpCodeUnit);
      await this.taintDependentsAndInvalidatePausesTx(tx, affectedIds, seq, canonicalSha256);
      return affectedIds;
    });
  }

  async ingestNode(input: IngestNodeInput, actorId: string, opts: IngestOpts = {}): Promise<OverlayNode> {
    return this.sql.begin(async (tx) => this.ingestNodeTx(tx, input, actorId, opts));
  }

  /** One epoch bump per batch: Pass 1 nodes, Pass 2 edges, Pass 3 fixpoint ancestor-taint (in-batch cycles stay eligible). */
  async ingestBatchWithDrift(nodes: ReadonlyArray<IngestNodeInput>, driftEvents: ReadonlyArray<RuntimeDriftInput>, actorId: string, opts: IngestOpts = {}): Promise<OverlayCursor> {
    return this.sql.begin(async (tx) => {
      const ctx = await this.bumpEpochTx(tx);
      for (const n of nodes) await this.ingestNodeTx(tx, n, actorId, { ...opts, ctx, deferDeps: true });
      const ids = nodes.map((n) => n.logical_node_id);
      if (ids.length > 0) await tx`DELETE FROM bp_overlay_edges WHERE from_node_id = ANY(${ids}::text[]) AND kind = 'DEPENDS_ON'`;
      for (const n of nodes) {
        for (const dep of n.deps) {
          await tx`INSERT INTO bp_overlay_edges (from_node_id, to_node_id, kind, precision_tier, created_seq)
                   SELECT ${n.logical_node_id}, ${dep.to_node_id}, 'DEPENDS_ON'::edge_kind, ${dep.precision}, ${ctx.seq}
                   WHERE EXISTS (SELECT 1 FROM bp_overlay_nodes WHERE logical_node_id = ${dep.to_node_id}) ON CONFLICT DO NOTHING`;
        }
      }
      const withDeps = nodes.filter((n) => n.closure_complete && n.deps.length > 0);
      for (let changed = true, guard = 0; changed && guard <= nodes.length; guard++) {
        changed = false;
        for (const n of withDeps) {
          if ((await this.getEffectiveStateTx(tx, n.logical_node_id)) !== "FRESH" || !(await this.hasIneligibleAncestorTx(tx, n.deps.map((d) => d.to_node_id)))) continue;
          await tx`UPDATE bp_overlay_nodes SET state = 'TAINTED_PENDING_REVERIFY'::trust_state, overlay_seq = ${ctx.seq},
                   taint_flags = CASE WHEN 'ANCESTOR_INELIGIBLE' = ANY(taint_flags) THEN taint_flags ELSE array_append(taint_flags, 'ANCESTOR_INELIGIBLE') END WHERE logical_node_id = ${n.logical_node_id}`;
          await this.taintDependentsAndInvalidatePausesTx(tx, [n.logical_node_id], ctx.seq);
          changed = true;
        }
      }
      if (driftEvents.length > 0) for (const n of nodes) await this.recordRuntimeDriftTx(tx, n.logical_node_id, driftEvents, actorId, ctx);
      await tx`INSERT INTO bp_overlay_events (event_seq, overlay_epoch_uuid, event_kind, logical_node_id, actor_id, payload_json)
               VALUES (${ctx.seq}, ${ctx.epUuid}::uuid, 'BATCH_INGESTED', '__batch__', ${actorId}, ${JSON.stringify({ node_ids: ids.slice(0, 1000), node_count: ids.length, drift_events: driftEvents.length })}::jsonb)`;
      return { overlay_epoch_uuid: ctx.epUuid, logical_seq: ctx.seq };
    });
  }

  private async ingestNodeTx(tx: SQL, input: IngestNodeInput, actorId: string, o: IngestCtx = {}): Promise<OverlayNode> {
    const { epUuid, seq } = o.ctx ?? (await this.bumpEpochTx(tx));
    const prevRows = (await tx`SELECT state, canonical_sha256, dep_closure_sha, drift_flags FROM bp_overlay_nodes WHERE logical_node_id = ${input.logical_node_id} FOR UPDATE`) as Array<{ state: TrustState; canonical_sha256: string; dep_closure_sha: string; drift_flags: string[] | null }>;
    if (prevRows.length > 0 && prevRows[0]!.state === "RETRACTED_NO_REPLACEMENT") throw new Error(`CANNOT_RESURRECT_RETRACTED_NODE: ${input.logical_node_id}`);

    const taintSet = new Set<string>(input.taint_flags ?? []);
    let initialState: TrustState = input.closure_complete ? "FRESH" : "CLOSURE_INCOMPLETE_UNVERIFIED";
    if (await this.isOutputHashRetractedTx(tx, input.canonical_sha256)) { initialState = "RETRACTED_NO_REPLACEMENT"; taintSet.add("OUTPUT_HASH_RETRACTED"); }
    else if (!o.deferDeps && input.closure_complete && (await this.hasIneligibleAncestorTx(tx, input.deps.map((d) => d.to_node_id)))) { initialState = "TAINTED_PENDING_REVERIFY"; taintSet.add("ANCESTOR_INELIGIBLE"); }

    if (prevRows.length > 0 && initialState === "FRESH") {
      const prevEff = await this.getEffectiveStateTx(tx, input.logical_node_id);
      const cleared = o.clearResolvedDisputes === true && prevEff === "DISPUTED" && input.is_confirmed && prevRows[0]!.dep_closure_sha !== input.dep_closure_sha;
      if (!cleared && (prevEff === "LEASE_EXPIRED_UNVERIFIED" || prevEff === "DISPUTED" || prevEff === "PROVISIONAL_HOLD")) initialState = prevEff;
    }
    const contentChanged = prevRows.length > 0 && (prevRows[0]!.canonical_sha256 !== input.canonical_sha256 || prevRows[0]!.dep_closure_sha !== input.dep_closure_sha);
    const prevDigest = prevRows[0]?.drift_flags?.find((f) => f.startsWith(TC_PREFIX))?.slice(TC_PREFIX.length);
    const toolchainOnly = prevRows.length > 0 && !contentChanged && !!input.toolchain_digest && !!prevDigest && prevDigest !== input.toolchain_digest && initialState === "FRESH";
    if (toolchainOnly && o.allowStaleToolchain !== true) initialState = "STALE";
    // A STALE node with unchanged content and a stored digest never self-clears by omitting toolchain_digest.
    else if (prevRows.length > 0 && prevRows[0]!.state === "STALE" && !contentChanged && !!prevDigest && !input.toolchain_digest && initialState === "FRESH") initialState = "STALE";
    // Fail-closed STALE keeps the previously verified digest (so a retry still differs); otherwise advance; omitted digest preserves the stored one.
    const storedDigest = toolchainOnly && o.allowStaleToolchain !== true ? prevDigest : (input.toolchain_digest ?? prevDigest);
    const taintFlags = [...taintSet].sort(cmpCodeUnit), risks = [...new Set(input.non_omittable_risks ?? [])].sort(cmpCodeUnit);
    const keepBoundary = (initialState === "DISPUTED" || initialState === "PROVISIONAL_HOLD" || initialState === "LEASE_EXPIRED_UNVERIFIED") && !!prevRows[0]?.drift_flags?.includes("BOUNDARY_CHANGED");
    const driftFlags = [...new Set([...(input.drift_flags ?? []).filter((f) => !f.startsWith(TC_PREFIX)), ...(keepBoundary ? ["BOUNDARY_CHANGED"] : []), ...(storedDigest ? [TC_PREFIX + storedDigest] : [])])].sort(cmpCodeUnit), negProbesJson = JSON.stringify([...(input.negative_dep_probes ?? [])].sort(cmpCodeUnit));

    await tx`
      INSERT INTO bp_overlay_nodes (logical_node_id, repo_id, git_commit_sha, dep_closure_sha, ir_schema_version, canonical_sha256, is_confirmed, source_time, valid_from, valid_to, state, replaced_by_node_id, overlay_seq, non_omittable_risks, drift_flags, taint_flags, negative_dep_probes_json)
      VALUES (${input.logical_node_id}, ${input.repo_id}, ${input.git_commit_sha}, ${input.dep_closure_sha}, ${input.ir_schema_version}, ${input.canonical_sha256}, ${input.is_confirmed}, ${input.source_time}::timestamptz, clock_timestamp(), NULL, ${initialState}::trust_state, NULL, ${seq}, ${risks}, ${driftFlags}, ${taintFlags}, ${negProbesJson}::jsonb)
      ON CONFLICT (logical_node_id) DO UPDATE SET
        repo_id = EXCLUDED.repo_id, git_commit_sha = EXCLUDED.git_commit_sha, dep_closure_sha = EXCLUDED.dep_closure_sha,
        ir_schema_version = EXCLUDED.ir_schema_version, canonical_sha256 = EXCLUDED.canonical_sha256, is_confirmed = EXCLUDED.is_confirmed,
        source_time = EXCLUDED.source_time, valid_from = clock_timestamp(), valid_to = NULL, state = EXCLUDED.state,
        replaced_by_node_id = NULL, overlay_seq = EXCLUDED.overlay_seq,
        retracted_output_sha256 = CASE WHEN EXCLUDED.state = 'RETRACTED_NO_REPLACEMENT'::trust_state THEN EXCLUDED.canonical_sha256 ELSE NULL END,
        non_omittable_risks = EXCLUDED.non_omittable_risks, drift_flags = EXCLUDED.drift_flags, taint_flags = EXCLUDED.taint_flags, negative_dep_probes_json = EXCLUDED.negative_dep_probes_json
    `;
    if (!o.deferDeps) await tx`DELETE FROM bp_overlay_edges WHERE from_node_id = ${input.logical_node_id} AND kind = 'DEPENDS_ON'`;
    await tx`DELETE FROM verification_leases WHERE logical_node_id = ${input.logical_node_id} AND dep_closure_sha <> ${input.dep_closure_sha}`;

    if (!o.deferDeps && input.deps.length > 0) {
      const present = new Set(((await tx`SELECT logical_node_id FROM bp_overlay_nodes WHERE logical_node_id = ANY(${input.deps.map((d) => d.to_node_id)}::text[])`) as Array<{ logical_node_id: string }>).map((r) => r.logical_node_id));
      for (const dep of input.deps) {
        if (present.has(dep.to_node_id)) {
          await tx`INSERT INTO bp_overlay_edges (from_node_id, to_node_id, kind, precision_tier, created_seq) VALUES (${input.logical_node_id}, ${dep.to_node_id}, 'DEPENDS_ON'::edge_kind, ${dep.precision}, ${seq}) ON CONFLICT DO NOTHING`;
        }
      }
    }
    if (contentChanged) {
      const taintedMod = (await tx`
        WITH RECURSIVE rev_deps(node_id) AS (
          SELECT e.from_node_id FROM bp_overlay_edges e WHERE e.to_node_id = ${input.logical_node_id} AND e.kind = 'DEPENDS_ON' UNION
          SELECT e.from_node_id FROM bp_overlay_edges e JOIN rev_deps r ON e.to_node_id = r.node_id WHERE e.kind = 'DEPENDS_ON'
        )
        UPDATE bp_overlay_nodes n SET state = 'TAINTED_PENDING_REVERIFY'::trust_state, overlay_seq = ${seq},
          taint_flags = CASE WHEN 'ANCESTOR_MODIFIED' = ANY(n.taint_flags) THEN n.taint_flags ELSE array_append(n.taint_flags, 'ANCESTOR_MODIFIED') END
        WHERE n.logical_node_id IN (SELECT node_id FROM rev_deps) AND n.state <> 'RETRACTED_NO_REPLACEMENT' RETURNING n.logical_node_id
      `) as Array<{ logical_node_id: string }>;
      const affectedIds = [input.logical_node_id, ...taintedMod.map((r) => r.logical_node_id)];
      await tx`UPDATE approval_pauses SET status = 'INVALIDATED_BY_TAINT', resolved_at = clock_timestamp() WHERE status = 'PENDING' AND (approved_contract_sha256 = ${prevRows[0]!.canonical_sha256} OR approved_contract_sha256 IN (SELECT canonical_sha256 FROM bp_overlay_nodes WHERE logical_node_id = ANY(${affectedIds})))`;
    }
    if (!o.ctx) await tx`INSERT INTO bp_overlay_events (event_seq, overlay_epoch_uuid, event_kind, logical_node_id, actor_id, payload_json) VALUES (${seq}, ${epUuid}::uuid, 'NODE_INGESTED', ${input.logical_node_id}, ${actorId}, ${JSON.stringify({ state: initialState, dep_count: input.deps.length })}::jsonb)`;
    const out = mapVerdictRow(((await tx`SELECT * FROM v_node_verdict WHERE logical_node_id = ${input.logical_node_id}`) as VerdictNodeRow[])[0]!);
    return toolchainOnly && o.allowStaleToolchain === true ? { ...out, toolchain_status: "STALE_TOOLCHAIN_ROLLING" } : out;
  }

  async recordRuntimeDrift(logicalNodeId: string, driftEvents: ReadonlyArray<RuntimeDriftInput>, actorId: string): Promise<OverlayNode> {
    if (driftEvents.length === 0) {
      const existing = await this.getNode(logicalNodeId);
      if (!existing) throw new Error(`NODE_NOT_FOUND: ${logicalNodeId}`);
      return existing;
    }
    return this.sql.begin(async (tx) => this.recordRuntimeDriftTx(tx, logicalNodeId, driftEvents, actorId));
  }

  private async recordRuntimeDriftTx(tx: SQL, logicalNodeId: string, driftEvents: ReadonlyArray<RuntimeDriftInput>, actorId: string, ctx?: { epUuid: string; seq: number }): Promise<OverlayNode> {
    const { epUuid, seq } = ctx ?? (await this.bumpEpochTx(tx));
    const curRows = (await tx`SELECT state, drift_flags FROM bp_overlay_nodes WHERE logical_node_id = ${logicalNodeId} FOR UPDATE`) as Array<{ state: TrustState; drift_flags: string[] | null }>;
    if (curRows.length === 0) throw new Error(`NODE_NOT_FOUND: ${logicalNodeId}`);
    const cur = curRows[0]!, mergedFlags = [...new Set([...(cur.drift_flags ?? []), ...driftEvents.map((e) => e.kind)])].sort(cmpCodeUnit);
    const hasHigh = driftEvents.some((e) => e.severity === "HIGH");
    let nextState = cur.state;
    if (hasHigh && (cur.state === "FRESH" || cur.state === "SUSPECTED" || cur.state === "PENDING_SUPERSESSION")) nextState = "DISPUTED";
    else if (!hasHigh && cur.state === "FRESH") nextState = "SUSPECTED";
    await tx`UPDATE bp_overlay_nodes SET state = ${nextState}::trust_state, drift_flags = ${mergedFlags}, overlay_seq = ${seq} WHERE logical_node_id = ${logicalNodeId}`;
    if (!ctx) await tx`INSERT INTO bp_overlay_events (event_seq, overlay_epoch_uuid, event_kind, logical_node_id, actor_id, payload_json) VALUES (${seq}, ${epUuid}::uuid, 'RUNTIME_DRIFT', ${logicalNodeId}, ${actorId}, ${JSON.stringify({ next_state: nextState, events: driftEvents })}::jsonb)`;
    return mapVerdictRow(((await tx`SELECT * FROM v_node_verdict WHERE logical_node_id = ${logicalNodeId}`) as VerdictNodeRow[])[0]!);
  }

  async commitWithCrossPlaneCas(req: CrossPlaneCasRequest): Promise<{ ok: true; node: OverlayNode; cursor: OverlayCursor } | { ok: false; code: string; detail: string }> {
    return this.sql.begin(async (tx) => {
      const ep = await this.readEpochFenceTx(tx, " FOR UPDATE");
      if (isFenceBad(ep)) return { ok: false as const, code: "STALE_EPOCH", detail: "restore timeline/db_oid changed; rotateEpoch() required" };
      const curSeq = Number(ep.logical_seq);
      if (req.expected_cursor.overlay_epoch_uuid !== ep.overlay_epoch_uuid) return { ok: false as const, code: "STALE_EPOCH", detail: "overlay_epoch_uuid mismatch" };
      if (req.expected_cursor.logical_seq !== curSeq) return { ok: false as const, code: "CAS_CONFLICT", detail: `expected seq ${req.expected_cursor.logical_seq}, actual ${curSeq}` };
      for (const dep of req.node.deps) {
        if (!Object.hasOwn(req.expected_dep_shas, dep.to_node_id)) return { ok: false as const, code: "MISSING_EXPECTED_DEP_SHA", detail: `dependency ${dep.to_node_id} omitted from expected_dep_shas` };
      }
      for (const [depId, expectedSha] of Object.entries(req.expected_dep_shas).sort(([a], [b]) => cmpCodeUnit(a, b))) {
        const depRows = (await tx`SELECT git_commit_sha FROM bp_overlay_nodes WHERE logical_node_id = ${depId} FOR SHARE`) as Array<{ git_commit_sha: string }>;
        if (depRows.length === 0) return { ok: false as const, code: "DEP_MISSING", detail: `dependency ${depId} not found` };
        if (depRows[0]!.git_commit_sha !== expectedSha) return { ok: false as const, code: "DEP_SHA_MISMATCH", detail: `${depId} expected ${expectedSha}, got ${depRows[0]!.git_commit_sha}` };
        const eff = await this.getEffectiveStateTx(tx, depId);
        if (FAIL_CLOSED_STATES.has(eff)) return { ok: false as const, code: "DEP_INELIGIBLE", detail: `${depId} is in fail-closed state ${eff}` };
      }
      const node = await this.ingestNodeTx(tx, req.node, req.actor_id);
      return { ok: true as const, node, cursor: { overlay_epoch_uuid: ep.overlay_epoch_uuid, logical_seq: node.overlay_seq } };
    });
  }

  async retractError(logicalNodeId: string, actorId: string, replacementNodeId: string | null = null): Promise<string[]> {
    if (replacementNodeId !== null && (!replacementNodeId.trim() || replacementNodeId === logicalNodeId)) throw new Error(`CANNOT_SELF_REPLACE: ${logicalNodeId}`);
    return this.sql.begin(async (tx) => {
      await tx`SELECT pg_advisory_xact_lock(732003)`;
      const { epUuid, seq } = await this.bumpEpochTx(tx);
      const target = (await tx`SELECT logical_node_id, state, canonical_sha256 FROM bp_overlay_nodes WHERE logical_node_id = ${logicalNodeId} FOR UPDATE`) as Array<{ logical_node_id: string; state: TrustState; canonical_sha256: string }>;
      if (target.length === 0) throw new Error(`NODE_NOT_FOUND: ${logicalNodeId}`);
      if (target[0]!.state === "RETRACTED_NO_REPLACEMENT" && replacementNodeId !== null) throw new Error(`CANNOT_DOWNGRADE_RETRACTED_NODE: ${logicalNodeId}`);
      const nextState: TrustState = replacementNodeId !== null ? "STALE" : "RETRACTED_NO_REPLACEMENT";
      await tx`UPDATE bp_overlay_nodes SET state = ${nextState}::trust_state, retracted_output_sha256 = canonical_sha256, replaced_by_node_id = ${replacementNodeId}, valid_to = clock_timestamp(), overlay_seq = ${seq}, taint_flags = CASE WHEN 'RETRACTED_ORIGIN' = ANY(taint_flags) THEN taint_flags ELSE array_append(taint_flags, 'RETRACTED_ORIGIN') END WHERE logical_node_id = ${logicalNodeId}`;
      await this.appendRetractAuditTx(tx, epUuid, seq, `retracted_output:${target[0]!.canonical_sha256}`, actorId, { canonical_sha256: target[0]!.canonical_sha256, logical_node_id: logicalNodeId, replacement_node_id: replacementNodeId });
      const taintedIds = await this.taintDependentsAndInvalidatePausesTx(tx, [logicalNodeId], seq, target[0]!.canonical_sha256);
      await tx`INSERT INTO bp_overlay_events (event_seq, overlay_epoch_uuid, event_kind, logical_node_id, actor_id, payload_json) VALUES (${seq}, ${epUuid}::uuid, 'RETRACTS_ERROR', ${logicalNodeId}, ${actorId}, ${JSON.stringify({ replacement_node_id: replacementNodeId, tainted_dependents: taintedIds })}::jsonb)`;
      return taintedIds;
    });
  }

  private async assertContractEligibleTx(tx: SQL, contractSha: string): Promise<void> {
    const locked = (await tx`SELECT logical_node_id FROM bp_overlay_nodes WHERE canonical_sha256 = ${contractSha} FOR SHARE`) as Array<{ logical_node_id: string }>;
    if (locked.length === 0) throw new Error(`CONTRACT_NOT_FOUND: ${contractSha}`);
    const verdicts = (await tx`SELECT logical_node_id, effective_state, verdict FROM v_node_verdict WHERE logical_node_id = ANY(${locked.map((n) => n.logical_node_id)}::text[])`) as Array<{ logical_node_id: string; effective_state: TrustState; verdict: string }>;
    for (const v of verdicts) if (v.verdict !== "FRESH") throw new Error(`CONTRACT_INELIGIBLE: ${v.logical_node_id} is ${v.effective_state} (${v.verdict})`);
  }

  private async assertExpectedDepShasTx(tx: SQL, depShas: Readonly<Record<string, string>>): Promise<void> {
    for (const [depId, expectedSha] of Object.entries(depShas).sort(([a], [b]) => cmpCodeUnit(a, b))) {
      const rows = (await tx`SELECT git_commit_sha FROM bp_overlay_nodes WHERE logical_node_id = ${depId} FOR SHARE`) as Array<{ git_commit_sha: string }>;
      if (rows.length === 0) throw new Error(`APPROVAL_DEP_MISSING: ${depId}`);
      if (rows[0]!.git_commit_sha !== expectedSha) throw new Error(`APPROVAL_DEP_DRIFT: ${depId} expected=${expectedSha} actual=${rows[0]!.git_commit_sha}`);
      const vr = (await tx`SELECT effective_state, verdict FROM v_node_verdict WHERE logical_node_id = ${depId}`) as Array<{ effective_state: TrustState; verdict: string }>;
      if (vr.length === 0 || vr[0]!.verdict !== "FRESH") throw new Error(`APPROVAL_DEP_INELIGIBLE: ${depId} is ${vr[0]?.effective_state ?? "MISSING"} (${vr[0]?.verdict ?? "UNKNOWN"})`);
    }
  }

  async createApprovalPause(params: {
    decision_id: string; approved_ir_schema_version: string; approved_contract_sha256: string; risk: RiskTier;
    non_omittable_risks: ReadonlyArray<NonOmittableRisk>; render_sha256: string; shown_order: ReadonlyArray<string>;
    expected_dep_shas?: Readonly<Record<string, string>>; author_model_family: string;
  }): Promise<string> {
    if (params.risk === "R0" || params.risk === "R1") throw new Error(`R0_R1_APPROVAL_SUPPRESSED: ${params.risk}`);
    if (!params.render_sha256?.trim()) throw new Error("RENDER_SHA_REQUIRED");
    if (!params.shown_order || params.shown_order.length === 0) throw new Error("SHOWN_ORDER_REQUIRED");
    if (!params.author_model_family?.trim()) throw new Error("AUTHOR_MODEL_FAMILY_REQUIRED");
    return this.sql.begin(async (tx) => {
      if (isFenceBad(await this.readEpochFenceTx(tx, " FOR SHARE"))) throw new Error("STALE_EPOCH: restore timeline/db_oid changed; rotateEpoch() required");
      await this.assertContractEligibleTx(tx, params.approved_contract_sha256);
      const graphDeps = (await tx`
        SELECT DISTINCT e.to_node_id, d.git_commit_sha FROM bp_overlay_nodes n
        JOIN bp_overlay_edges e ON e.from_node_id = n.logical_node_id AND e.kind = 'DEPENDS_ON'
        JOIN bp_overlay_nodes d ON d.logical_node_id = e.to_node_id
        WHERE n.canonical_sha256 = ${params.approved_contract_sha256} ORDER BY e.to_node_id
      `) as Array<{ to_node_id: string; git_commit_sha: string }>;
      const boundDeps: Record<string, string> = {};
      for (const g of graphDeps) boundDeps[g.to_node_id] = g.git_commit_sha;
      for (const [k, v] of Object.entries(params.expected_dep_shas ?? {})) {
        if (Object.hasOwn(boundDeps, k) && boundDeps[k] !== v) throw new Error(`APPROVAL_DEP_DRIFT: ${k} expected=${v} actual=${boundDeps[k]}`);
        boundDeps[k] = v;
      }
      if (Object.keys(boundDeps).length > 0) await this.assertExpectedDepShasTx(tx, boundDeps);
      const rows = (await tx`
        INSERT INTO approval_pauses (decision_id, approved_ir_schema_version, approved_contract_sha256, risk, status, non_omittable_risks, render_sha256, shown_order, expected_dep_shas_json, author_model_family)
        VALUES (${params.decision_id}, ${params.approved_ir_schema_version}, ${params.approved_contract_sha256}, ${params.risk}::risk_tier, 'PENDING', ${[...params.non_omittable_risks]}, ${params.render_sha256.trim()}, ${[...params.shown_order]}, ${canonicalJson(boundDeps)}::jsonb, ${params.author_model_family.trim()})
        RETURNING pause_id::text
      `) as Array<{ pause_id: string }>;
      return rows[0]!.pause_id;
    });
  }

  async resolveApprovalPause(params: {
    decision_id: string; reviewer_id: string; status: "APPROVED" | "REJECTED"; shown_order: ReadonlyArray<string>;
    chosen_option_id: string; status_quo_baseline_ref: string; decision_context_snapshot_sha: string;
    critic_model_family: string; independent_family: boolean; author_model_family?: string; render_sha256?: string;
    expected_dep_shas?: Readonly<Record<string, string>>; worst_downside_ack?: boolean;
  }): Promise<{ pause_status: string; receipt_id: string }> {
    return this.sql.begin(async (tx) => {
      if (isFenceBad(await this.readEpochFenceTx(tx, " FOR UPDATE"))) throw new Error("STALE_EPOCH: restore timeline/db_oid changed; rotateEpoch() required");
      const pending = (await tx`
        SELECT approved_ir_schema_version, approved_contract_sha256, risk, render_sha256, shown_order, expected_dep_shas_json, author_model_family
        FROM approval_pauses WHERE decision_id = ${params.decision_id} AND status = 'PENDING' FOR UPDATE
      `) as Array<{ approved_ir_schema_version: string; approved_contract_sha256: string; risk: RiskTier; render_sha256: string | null; shown_order: string[] | null; expected_dep_shas_json: Record<string, string> | string | null; author_model_family: string | null }>;
      if (pending.length === 0) throw new Error(`APPROVAL_PAUSE_NOT_PENDING: ${params.decision_id}`);
      const p = pending[0]!;
      if (p.author_model_family !== null && params.author_model_family !== undefined && params.author_model_family.trim().toLowerCase() !== p.author_model_family.trim().toLowerCase()) {
        throw new Error(`AUTHOR_MODEL_FAMILY_MISMATCH: stored=${p.author_model_family} supplied=${params.author_model_family}`);
      }
      if (!params.critic_model_family?.trim()) throw new Error("CRITIC_MODEL_FAMILY_REQUIRED");
      const boundAuthor = p.author_model_family ?? params.author_model_family ?? null;
      if (params.status === "APPROVED") {
        if (!boundAuthor?.trim()) throw new Error("AUTHOR_MODEL_FAMILY_REQUIRED");
        if (params.independent_family !== true) throw new Error(`INDEPENDENT_FAMILY_REQUIRED: author=${boundAuthor}`);
      }
      if (params.independent_family && boundAuthor !== null && params.critic_model_family.trim().toLowerCase() === boundAuthor.trim().toLowerCase()) {
        throw new Error(`INDEPENDENT_FAMILY_VIOLATION: author=${boundAuthor} critic=${params.critic_model_family}`);
      }
      const storedDeps: Record<string, string> = typeof p.expected_dep_shas_json === "string" ? JSON.parse(p.expected_dep_shas_json) : (p.expected_dep_shas_json ?? {});
      for (const [k, v] of Object.entries(storedDeps)) {
        if (params.expected_dep_shas && Object.hasOwn(params.expected_dep_shas, k) && params.expected_dep_shas[k] !== v) {
          throw new Error(`APPROVAL_DEP_DRIFT: ${k} bound=${v} supplied=${params.expected_dep_shas[k]}`);
        }
      }
      if (params.status === "APPROVED") {
        if ((p.risk === "R2" || p.risk === "R3") && params.worst_downside_ack !== true) throw new Error(`WORST_DOWNSIDE_ACK_REQUIRED: ${p.risk}`);
        if (!p.render_sha256 || params.render_sha256 !== p.render_sha256) throw new Error("RENDER_SHA_MISMATCH");
        if (!p.shown_order || p.shown_order.length === 0 || JSON.stringify(p.shown_order) !== JSON.stringify([...params.shown_order])) throw new Error("SHOWN_ORDER_MISMATCH");
        if (Object.keys(storedDeps).length > 0) await this.assertExpectedDepShasTx(tx, storedDeps);
        await this.assertContractEligibleTx(tx, p.approved_contract_sha256);
      }
      await tx`UPDATE approval_pauses SET status = ${params.status}, resolved_at = clock_timestamp() WHERE decision_id = ${params.decision_id} AND status = 'PENDING'`;
      const rec = (await tx`
        INSERT INTO decision_receipts (decision_id, reviewer_id, approved_ir_schema_version, approved_contract_sha256, shown_order, chosen_option_id, status_quo_baseline_ref, decision_context_snapshot_sha, critic_model_family, independent_family, risk, author_model_family, render_sha256, expected_dep_shas_json, worst_downside_ack)
        VALUES (${params.decision_id}, ${params.reviewer_id}, ${p.approved_ir_schema_version}, ${p.approved_contract_sha256}, ${[...params.shown_order]}, ${params.chosen_option_id}, ${params.status_quo_baseline_ref}, ${params.decision_context_snapshot_sha}, ${params.critic_model_family.trim()}, ${params.independent_family}, ${p.risk}::risk_tier, ${boundAuthor}, ${p.render_sha256 ?? params.render_sha256 ?? null}, ${canonicalJson(storedDeps)}::jsonb, ${params.worst_downside_ack === true})
        RETURNING receipt_id::text
      `) as Array<{ receipt_id: string }>;
      return { pause_status: params.status, receipt_id: rec[0]!.receipt_id };
    });
  }

  /** Audited transition of a node out of a state in `from`; one scoped-lock tx, one epoch bump, one immutable event. */
  private async transitionTx(nodeId: string, from: TrustState, to: TrustState, kind: string, actor: string, reason: string, extra: Record<string, unknown>, guard?: (row: { dep_closure_sha: string }) => void, after?: (tx: SQL) => Promise<void>): Promise<OverlayNode> {
    need(nodeId, "NODE_ID"); need(actor, "ACTOR"); need(reason, "REASON");
    return this.sql.begin(async (tx) => {
      await tx`SELECT pg_advisory_xact_lock(732004, hashtext(${`bp:node:${nodeId}`}))`;
      const { epUuid, seq } = await this.bumpEpochTx(tx);
      const rows = (await tx`SELECT state, dep_closure_sha, drift_flags, taint_flags FROM bp_overlay_nodes WHERE logical_node_id = ${nodeId} FOR UPDATE`) as Array<{ state: TrustState; dep_closure_sha: string; drift_flags: string[] | null; taint_flags: string[] | null }>;
      if (rows.length === 0) throw new Error(`NODE_NOT_FOUND: ${nodeId}`);
      if (rows[0]!.state !== from) throw new Error(`NOT_${from}: ${nodeId} is ${rows[0]!.state}`);
      guard?.(rows[0]!);
      // Deferred boundary taint: a sticky node resolving to FRESH must be re-verified against the changed boundary.
      if (to === "FRESH" && (rows[0]!.drift_flags?.includes("BOUNDARY_CHANGED") || rows[0]!.taint_flags?.includes("BOUNDARY_CHANGED"))) to = "TAINTED_PENDING_REVERIFY";
      await tx`UPDATE bp_overlay_nodes SET state = ${to}::trust_state, overlay_seq = ${seq} WHERE logical_node_id = ${nodeId}`;
      await after?.(tx);
      await tx`INSERT INTO bp_overlay_events (event_seq, overlay_epoch_uuid, event_kind, logical_node_id, actor_id, payload_json) VALUES (${seq}, ${epUuid}::uuid, ${kind}, ${nodeId}, ${actor}, ${JSON.stringify({ from, to, reason, ...extra })}::jsonb)`;
      return mapVerdictRow(((await tx`SELECT * FROM v_node_verdict WHERE logical_node_id = ${nodeId}`) as VerdictNodeRow[])[0]!);
    });
  }

  /** Clears a sticky DISPUTED node back to FRESH; requires proof the supplied closure equals the node's current closure. */
  async resolveDisputed(nodeId: string, p: { actor: string; reason: string; depClosureSha: string }): Promise<OverlayNode> {
    need(p.depClosureSha, "DEP_CLOSURE_SHA");
    return this.transitionTx(nodeId, "DISPUTED", "FRESH", "DISPUTE_RESOLVED", p.actor, p.reason, { dep_closure_sha: p.depClosureSha },
      (r) => { if (r.dep_closure_sha !== p.depClosureSha) throw new Error(`CLOSURE_MISMATCH: node=${r.dep_closure_sha} supplied=${p.depClosureSha}`); });
  }

  /** RESOLVED_S1 -> FRESH; DISMISSED -> STALE (needs re-verification). Also closes matching `provisional_holds` rows. */
  async resolveProvisionalHold(nodeId: string, p: { actor: string; resolution: "RESOLVED_S1" | "DISMISSED"; reason: string }): Promise<OverlayNode> {
    if (p.resolution !== "RESOLVED_S1" && p.resolution !== "DISMISSED") throw new Error("INVALID_RESOLUTION");
    return this.transitionTx(nodeId, "PROVISIONAL_HOLD", p.resolution === "RESOLVED_S1" ? "FRESH" : "STALE", "PROVISIONAL_HOLD_RESOLVED", p.actor, p.reason, { resolution: p.resolution }, undefined,
      async (tx) => { await tx`UPDATE provisional_holds SET status = ${p.resolution}, resolved_by = ${p.actor}, resolved_at = clock_timestamp() WHERE triggered_by = ${nodeId} AND status IN ('ACTIVE','ESCALATED_EXPIRED','RENEWED')`; });
  }

  /** Step 4A: taint ONLY consumers (other repos / named deploy pointers) that DEPENDS_ON this exact boundary id, plus their reverse-transitive dependents. */
  async taintBoundaryDependents(boundaryId: string, p: { sourceRepoId: string; reason: string; actor: string; deployPointers?: ReadonlyArray<string> }): Promise<string[]> {
    if (!BOUNDARY_RE.test(boundaryId ?? "")) throw new Error(`INVALID_BOUNDARY_ID: ${String(boundaryId).slice(0, 60)}`);
    need(p.sourceRepoId, "SOURCE_REPO_ID"); need(p.actor, "ACTOR"); need(p.reason, "REASON");
    const pointers = [...(p.deployPointers ?? [])];
    for (const d of pointers) if (!DEPLOY_RE.test(d)) throw new Error(`INVALID_DEPLOY_POINTER: ${String(d).slice(0, 60)}`);
    return this.sql.begin(async (tx) => {
      await tx`SELECT pg_advisory_xact_lock(732004, hashtext(${`bp:boundary:${boundaryId}`}))`;
      const { epUuid, seq } = await this.bumpEpochTx(tx);
      const roots = ((await tx`
        SELECT DISTINCT e.from_node_id AS id FROM bp_overlay_edges e JOIN bp_overlay_nodes n ON n.logical_node_id = e.from_node_id
        WHERE e.to_node_id = ${boundaryId} AND e.kind = 'DEPENDS_ON' AND n.state <> 'RETRACTED_NO_REPLACEMENT'
          AND (n.repo_id <> ${p.sourceRepoId} OR n.logical_node_id = ANY(${pointers}::text[])) ORDER BY 1`) as Array<{ id: string }>).map((r) => r.id);
      if (roots.length > 0) await tx`UPDATE bp_overlay_nodes SET
        state = CASE WHEN state IN ('FRESH','SUSPECTED','STALE','TAINTED_PENDING_REVERIFY') THEN 'TAINTED_PENDING_REVERIFY'::trust_state ELSE state END, overlay_seq = ${seq},
        drift_flags = CASE WHEN state IN ('DISPUTED','PROVISIONAL_HOLD','LEASE_EXPIRED_UNVERIFIED') AND NOT ('BOUNDARY_CHANGED' = ANY(drift_flags)) THEN array_append(drift_flags, 'BOUNDARY_CHANGED') ELSE drift_flags END,
        taint_flags = CASE WHEN 'BOUNDARY_CHANGED' = ANY(taint_flags) THEN taint_flags ELSE array_append(taint_flags, 'BOUNDARY_CHANGED') END WHERE logical_node_id = ANY(${roots}::text[])`;
      const transitive = await this.taintDependentsAndInvalidatePausesTx(tx, roots, seq, undefined, true);
      const all = [...new Set([...roots, ...transitive])].sort(cmpCodeUnit);
      await tx`INSERT INTO bp_overlay_events (event_seq, overlay_epoch_uuid, event_kind, logical_node_id, actor_id, payload_json) VALUES (${seq}, ${epUuid}::uuid, 'BOUNDARY_TAINTED', ${boundaryId}, ${p.actor}, ${JSON.stringify({ source_repo_id: p.sourceRepoId, reason: p.reason, tainted: all })}::jsonb)`;
      return all;
    });
  }

  async checkBranchMergeOcc(params: {
    base_cursor: OverlayCursor;
    branch_a: { name: string; read_set: ReadonlyArray<string>; write_set: ReadonlyArray<string> };
    branch_b: { name: string; read_set: ReadonlyArray<string>; write_set: ReadonlyArray<string> };
    includeLexical?: boolean;
  }): Promise<{ ok: true; conflicts: [] } | { ok: false; code: string; conflicts: Array<{ kind: string; node_id: string; via: string }> }> {
    return this.sql.begin(async (tx) => {
      await tx.unsafe("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY");
      const ep = await this.readEpochFenceTx(tx);
      if (isFenceBad(ep) || ep.overlay_epoch_uuid !== params.base_cursor.overlay_epoch_uuid) {
        return { ok: false as const, code: "STALE_EPOCH", conflicts: [{ kind: "STALE_EPOCH", node_id: "__epoch__", via: "overlay_epoch" }] };
      }
      const curSeq = Number(ep.logical_seq);
      if (!Number.isSafeInteger(params.base_cursor.logical_seq) || params.base_cursor.logical_seq < 0 || !Number.isSafeInteger(curSeq) || params.base_cursor.logical_seq > curSeq) {
        return { ok: false as const, code: "FUTURE_CURSOR", conflicts: [{ kind: "FUTURE_CURSOR", node_id: "__epoch__", via: "overlay_epoch" }] };
      }
      const conflicts: Array<{ kind: string; node_id: string; via: string }> = [];
      const aWrites = new Set(params.branch_a.write_set), bWrites = new Set(params.branch_b.write_set);
      for (const w of params.branch_a.write_set) if (bWrites.has(w)) conflicts.push({ kind: "WRITE_WRITE", node_id: w, via: `${params.branch_a.name}<->${params.branch_b.name}` });
      const impactedOf = async (writes: ReadonlyArray<string>, lexical: boolean): Promise<Set<string>> => {
        if (writes.length === 0) return new Set();
        const rows = (await tx`WITH RECURSIVE impacted(node_id) AS (SELECT unnest(${[...writes]}::text[]) UNION SELECT e.from_node_id FROM bp_overlay_edges e JOIN impacted i ON e.to_node_id = i.node_id WHERE e.kind = 'DEPENDS_ON' AND (${lexical} OR e.precision_tier <> 'LEXICAL_CANDIDATE')) SELECT node_id FROM impacted`) as Array<{ node_id: string }>;
        return new Set(rows.map((r) => r.node_id));
      };
      const { branch_a: A, branch_b: B } = params;
      const relate = (iA: Set<string>, iB: Set<string>, rw: string, ww: string) => {
        const out: typeof conflicts = [];
        for (const r of B.read_set) if (iA.has(r)) out.push({ kind: rw, node_id: r, via: `${A.name}->${B.name}` });
        for (const r of A.read_set) if (iB.has(r)) out.push({ kind: rw, node_id: r, via: `${B.name}->${A.name}` });
        for (const w of B.write_set) if (!aWrites.has(w) && iA.has(w)) out.push({ kind: ww, node_id: w, via: `${A.name}->${B.name}` });
        for (const w of A.write_set) if (!bWrites.has(w) && iB.has(w)) out.push({ kind: ww, node_id: w, via: `${B.name}->${A.name}` });
        return out;
      };
      const verified = relate(await impactedOf(A.write_set, false), await impactedOf(B.write_set, false), "SEMANTIC_RW_CONFLICT", "SEMANTIC_WW_CONFLICT");
      conflicts.push(...verified);
      if (params.includeLexical === true) {
        const seen = new Set(verified.map((c) => `${c.node_id}|${c.via}`));
        for (const c of relate(await impactedOf(A.write_set, true), await impactedOf(B.write_set, true), "LEXICAL_CONFLICT_CANDIDATE", "LEXICAL_CONFLICT_CANDIDATE")) if (!seen.has(`${c.node_id}|${c.via}`)) conflicts.push(c);
      }
      if (conflicts.length > 0 && conflicts.every((c) => c.kind === "LEXICAL_CONFLICT_CANDIDATE")) {
        conflicts.sort((x, y) => cmpCodeUnit(`${x.node_id}|${x.via}`, `${y.node_id}|${y.via}`));
        return { ok: false as const, code: "LEXICAL_CONFLICT_CANDIDATES", conflicts };
      }
      if (conflicts.length > 0) {
        conflicts.sort((x, y) => cmpCodeUnit(`${x.kind}|${x.node_id}|${x.via}`, `${y.kind}|${y.node_id}|${y.via}`));
        return { ok: false as const, code: "SEMANTIC_MERGE_CONFLICT", conflicts };
      }
      return { ok: true as const, conflicts: [] };
    });
  }
}
