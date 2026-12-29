import { SQL } from "bun";
import { cmpCodeUnit } from "../../shared/src/canonical.ts";
import type {
  CrossPlaneCasRequest,
  IngestNodeInput,
  IsolationTier,
  LeaseLevel,
  NonOmittableRisk,
  OverlayCursor,
  OverlayNode,
  RiskTier,
  TrustState,
  VerificationLease,
} from "./types.ts";
import { FAIL_CLOSED_STATES } from "./types.ts";

export interface PgOverlayStoreOptions {
  connectionUrl: string;
}

interface EpochRow {
  overlay_epoch_uuid: string;
  logical_seq: string | number;
}

interface NodeRow {
  logical_node_id: string;
  repo_id: string;
  git_commit_sha: string;
  dep_closure_sha: string;
  ir_schema_version: string;
  canonical_sha256: string;
  is_confirmed: boolean;
  source_time: Date | string;
  valid_from: Date | string;
  valid_to: Date | string | null;
  state: TrustState;
  replaced_by_node_id: string | null;
  overlay_seq: string | number;
}

interface LeaseRow {
  lease_id: string;
  logical_node_id: string;
  level: LeaseLevel;
  isolation: IsolationTier;
  toolchain_sha: string;
  env_hw_profile_sha: string;
  dep_closure_sha: string;
  expires_at: Date | string;
  is_expired: boolean;
  created_seq: string | number;
}

function toIso(val: Date | string | null): string | null {
  if (val === null) return null;
  return val instanceof Date ? val.toISOString() : new Date(val).toISOString();
}

function mapNodeRow(r: NodeRow, effectiveState?: TrustState): OverlayNode {
  return {
    logical_node_id: r.logical_node_id,
    repo_id: r.repo_id,
    git_commit_sha: r.git_commit_sha,
    dep_closure_sha: r.dep_closure_sha,
    ir_schema_version: r.ir_schema_version,
    canonical_sha256: r.canonical_sha256,
    is_confirmed: r.is_confirmed,
    source_time: toIso(r.source_time)!,
    valid_from: toIso(r.valid_from)!,
    valid_to: toIso(r.valid_to),
    state: effectiveState ?? r.state,
    replaced_by_node_id: r.replaced_by_node_id,
    overlay_seq: Number(r.overlay_seq),
  };
}

/**
 * ACID Postgres 16 Overlay Plane repository.
 * Enforces:
 * - Serializable / FOR UPDATE singleton epoch cursor (overlay_epoch_uuid, logical_seq)
 * - FOR SHARE / FOR UPDATE dependency-row locking (serializing concurrent ingest vs retract)
 * - Cross-plane CAS checking both expected_dep_shas and full (overlay_epoch_uuid, logical_seq)
 * - Reverse-transitive RETRACTS_ERROR taint sweeps in one transaction
 * - Taint inheritance on ingest across transitive ancestors
 * - Inline authoritative Postgres server UTC clock lease expiry (now() >= expires_at)
 * - PITR epoch UUID rotation
 */
export class PgOverlayStore {
  private readonly sql: SQL;

  constructor(opts: PgOverlayStoreOptions) {
    this.sql = new SQL(opts.connectionUrl);
  }

  async close(): Promise<void> {
    await this.sql.close();
  }

  async getCursor(): Promise<OverlayCursor> {
    const rows = (await this.sql`
      SELECT overlay_epoch_uuid::text AS overlay_epoch_uuid, logical_seq
      FROM overlay_epoch WHERE id = 1
    `) as EpochRow[];
    if (rows.length === 0) {
      throw new Error("OVERLAY_EPOCH_NOT_INITIALIZED");
    }
    return {
      overlay_epoch_uuid: rows[0]!.overlay_epoch_uuid,
      logical_seq: Number(rows[0]!.logical_seq),
    };
  }

  /** Rotate overlay_epoch_uuid on PITR restore or failover fork so stale cursors fail closed. */
  async rotateEpoch(actorId = "system"): Promise<OverlayCursor> {
    return await this.sql.begin(async (tx) => {
      const rows = (await tx`
        UPDATE overlay_epoch
        SET overlay_epoch_uuid = gen_random_uuid(),
            logical_seq = logical_seq + 1,
            updated_at = now()
        WHERE id = 1
        RETURNING overlay_epoch_uuid::text AS overlay_epoch_uuid, logical_seq
      `) as EpochRow[];
      const ep = rows[0]!;
      const seq = Number(ep.logical_seq);
      await tx`
        INSERT INTO bp_overlay_events (event_seq, overlay_epoch_uuid, event_kind, logical_node_id, actor_id, payload_json)
        VALUES (${seq}, ${ep.overlay_epoch_uuid}::uuid, 'EPOCH_ROTATED', '__epoch__', ${actorId}, '{}'::jsonb)
      `;
      return { overlay_epoch_uuid: ep.overlay_epoch_uuid, logical_seq: seq };
    });
  }

  /** Compute effective trust state using authoritative Postgres UTC clock inside a single REPEATABLE READ snapshot. */
  async getEffectiveState(logicalNodeId: string): Promise<TrustState> {
    return await this.sql.begin(async (tx) => {
      await tx.unsafe("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY");
      return this.getEffectiveStateTx(tx, logicalNodeId);
    });
  }

  private async getEffectiveStateTx(tx: SQL, logicalNodeId: string): Promise<TrustState> {
    const nodeRows = (await tx`
      SELECT state, dep_closure_sha FROM bp_overlay_nodes WHERE logical_node_id = ${logicalNodeId}
    `) as Array<{ state: TrustState; dep_closure_sha: string }>;
    if (nodeRows.length === 0) return "STALE";

    const node = nodeRows[0]!;
    if (FAIL_CLOSED_STATES.has(node.state)) return node.state;

    const totalLeases = (await tx`
      SELECT count(*)::int AS cnt FROM verification_leases WHERE logical_node_id = ${logicalNodeId}
    `) as Array<{ cnt: number }>;
    if ((totalLeases[0]?.cnt ?? 0) === 0) return node.state;

    const matching = (await tx`
      SELECT (clock_timestamp() >= expires_at) AS is_expired
      FROM verification_leases
      WHERE logical_node_id = ${logicalNodeId} AND dep_closure_sha = ${node.dep_closure_sha}
      ORDER BY expires_at DESC
      LIMIT 1
    `) as Array<{ is_expired: boolean }>;

    if (matching.length === 0 || matching[0]!.is_expired) {
      return "LEASE_EXPIRED_UNVERIFIED";
    }
    return node.state;
  }

  async getNode(logicalNodeId: string): Promise<OverlayNode | undefined> {
    return await this.sql.begin(async (tx) => {
      await tx.unsafe("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY");
      const rows = (await tx`
        SELECT * FROM bp_overlay_nodes WHERE logical_node_id = ${logicalNodeId}
      `) as NodeRow[];
      if (rows.length === 0) return undefined;
      const eff = await this.getEffectiveStateTx(tx, logicalNodeId);
      return mapNodeRow(rows[0]!, eff);
    });
  }

  async attachLease(
    logicalNodeId: string,
    lease: {
      level: LeaseLevel;
      isolation: IsolationTier;
      toolchain_sha: string;
      env_hw_profile_sha: string;
      dep_closure_sha: string;
      expires_at_iso: string;
    },
  ): Promise<VerificationLease> {
    return await this.sql.begin(async (tx) => {
      const epRows = (await tx`
        UPDATE overlay_epoch
        SET logical_seq = logical_seq + 1, updated_at = now()
        WHERE id = 1
        RETURNING overlay_epoch_uuid::text AS overlay_epoch_uuid, logical_seq
      `) as EpochRow[];
      const seq = Number(epRows[0]!.logical_seq);
      const exists = (await tx`
        SELECT logical_node_id, dep_closure_sha, state FROM bp_overlay_nodes WHERE logical_node_id = ${logicalNodeId} FOR UPDATE
      `) as Array<{ logical_node_id: string; dep_closure_sha: string; state: TrustState }>;
      if (exists.length === 0) throw new Error(`NODE_NOT_FOUND: ${logicalNodeId}`);
      if (exists[0]!.dep_closure_sha !== lease.dep_closure_sha) {
        throw new Error(
          `LEASE_CLOSURE_MISMATCH: node=${exists[0]!.dep_closure_sha} lease=${lease.dep_closure_sha}`,
        );
      }

      const rows = (await tx`
        INSERT INTO verification_leases (
          logical_node_id, level, isolation, toolchain_sha, env_hw_profile_sha, dep_closure_sha, expires_at, created_seq
        )
        VALUES (
          ${logicalNodeId}, ${lease.level}::lease_level, ${lease.isolation}::isolation_tier,
          ${lease.toolchain_sha}, ${lease.env_hw_profile_sha}, ${lease.dep_closure_sha},
          ${lease.expires_at_iso}::timestamptz, ${seq}
        )
        RETURNING lease_id::text, logical_node_id, level, isolation, toolchain_sha, env_hw_profile_sha, dep_closure_sha,
                  expires_at, (clock_timestamp() >= expires_at) AS is_expired, created_seq
      `) as LeaseRow[];
      const r = rows[0]!;
      // Attaching a fresh, unexpired lease matching the node's current dep_closure_sha restores LEASE_EXPIRED_UNVERIFIED -> FRESH
      // (never overrides DISPUTED, PROVISIONAL_HOLD, TAINTED_PENDING_REVERIFY, or RETRACTED_NO_REPLACEMENT).
      if (exists[0]!.state === "LEASE_EXPIRED_UNVERIFIED" && !r.is_expired) {
        await tx`
          UPDATE bp_overlay_nodes
          SET state = 'FRESH'::trust_state, overlay_seq = ${seq}
          WHERE logical_node_id = ${logicalNodeId} AND state = 'LEASE_EXPIRED_UNVERIFIED'::trust_state
        `;
      }
      return {
        lease_id: r.lease_id,
        logical_node_id: r.logical_node_id,
        level: r.level,
        isolation: r.isolation,
        toolchain_sha: r.toolchain_sha,
        env_hw_profile_sha: r.env_hw_profile_sha,
        dep_closure_sha: r.dep_closure_sha,
        expires_at_ms: new Date(r.expires_at).getTime(),
        created_seq: Number(r.created_seq),
      };
    });
  }

  /**
   * Synchronous ACID ingest with FOR SHARE lock on transitive ancestors (ingest-vs-retract fence),
   * automatic taint inheritance on ingest, re-ingest edge/lease cleanup, and fail-closed incomplete closure.
   */
  async ingestNode(input: IngestNodeInput, actorId: string): Promise<OverlayNode> {
    return await this.sql.begin(async (tx) => this.ingestNodeTx(tx, input, actorId));
  }

  private async hasIneligibleAncestorTx(tx: SQL, directDeps: ReadonlyArray<string>): Promise<boolean> {
    if (directDeps.length === 0) return false;

    const visited = new Set<string>();
    const queue: string[] = [...directDeps];
    while (queue.length > 0) {
      const id = queue.shift()!;
      if (visited.has(id)) continue;
      visited.add(id);

      // Lock referenced ancestor row FOR SHARE to serialize against concurrent RETRACTS_ERROR!
      const rows = (await tx`
        SELECT logical_node_id, state, dep_closure_sha
        FROM bp_overlay_nodes
        WHERE logical_node_id = ${id}
        FOR SHARE
      `) as Array<{ logical_node_id: string; state: TrustState; dep_closure_sha: string }>;

      if (rows.length === 0) {
        return true; // Missing ancestor fails closed -> TAINTED_PENDING_REVERIFY
      }
      const eff = await this.getEffectiveStateTx(tx, id);
      if (FAIL_CLOSED_STATES.has(eff)) {
        return true;
      }

      const nextEdges = (await tx`
        SELECT to_node_id FROM bp_overlay_edges
        WHERE from_node_id = ${id} AND kind = 'DEPENDS_ON'
      `) as Array<{ to_node_id: string }>;
      for (const e of nextEdges) {
        if (!visited.has(e.to_node_id)) queue.push(e.to_node_id);
      }
    }
    return false;
  }

  private async ingestNodeTx(tx: SQL, input: IngestNodeInput, actorId: string): Promise<OverlayNode> {
    // Lock singleton epoch row FOR UPDATE first so every overlay mutation gets a strict total order.
    const epRows = (await tx`
      UPDATE overlay_epoch
      SET logical_seq = logical_seq + 1, updated_at = now()
      WHERE id = 1
      RETURNING overlay_epoch_uuid::text AS overlay_epoch_uuid, logical_seq
    `) as EpochRow[];
    const epUuid = epRows[0]!.overlay_epoch_uuid;
    const seq = Number(epRows[0]!.logical_seq);

    let initialState: TrustState = input.closure_complete ? "FRESH" : "CLOSURE_INCOMPLETE_UNVERIFIED";
    if (input.closure_complete) {
      const ancestorBad = await this.hasIneligibleAncestorTx(
        tx,
        input.deps.map((d) => d.to_node_id),
      );
      if (ancestorBad) {
        initialState = "TAINTED_PENDING_REVERIFY";
      }
    }

    const taintFlags = initialState === "TAINTED_PENDING_REVERIFY" ? ["ANCESTOR_INELIGIBLE"] : [];

    // Check existing node: prevent silent resurrection of a RETRACTED_NO_REPLACEMENT node,
    // and track whether content/closure changed so reverse dependents are re-tainted.
    const prevRows = (await tx`
      SELECT state, canonical_sha256, dep_closure_sha
      FROM bp_overlay_nodes
      WHERE logical_node_id = ${input.logical_node_id}
      FOR UPDATE
    `) as Array<{ state: TrustState; canonical_sha256: string; dep_closure_sha: string }>;

    if (prevRows.length > 0 && prevRows[0]!.state === "RETRACTED_NO_REPLACEMENT") {
      throw new Error(`CANNOT_RESURRECT_RETRACTED_NODE: ${input.logical_node_id}`);
    }
    // W3-C V-04 / W3-E W3E-14: Never allow re-ingest to silently launder LEASE_EXPIRED_UNVERIFIED,
    // DISPUTED, or PROVISIONAL_HOLD back to FRESH by wiping expired leases or overwriting active disputes/holds.
    if (prevRows.length > 0 && initialState === "FRESH") {
      const prevEff = await this.getEffectiveStateTx(tx, input.logical_node_id);
      if (prevEff === "LEASE_EXPIRED_UNVERIFIED" || prevEff === "DISPUTED" || prevEff === "PROVISIONAL_HOLD") {
        initialState = prevEff;
      }
    }
    const contentChanged =
      prevRows.length > 0 &&
      (prevRows[0]!.canonical_sha256 !== input.canonical_sha256 ||
        prevRows[0]!.dep_closure_sha !== input.dep_closure_sha);

    // Upsert node head synchronously inside the same transaction.
    const nodeRows = (await tx`
      INSERT INTO bp_overlay_nodes (
        logical_node_id, repo_id, git_commit_sha, dep_closure_sha, ir_schema_version,
        canonical_sha256, is_confirmed, source_time, valid_from, valid_to, state,
        replaced_by_node_id, overlay_seq, taint_flags
      )
      VALUES (
        ${input.logical_node_id}, ${input.repo_id}, ${input.git_commit_sha}, ${input.dep_closure_sha},
        ${input.ir_schema_version}, ${input.canonical_sha256}, ${input.is_confirmed},
        ${input.source_time}::timestamptz, now(), NULL, ${initialState}::trust_state,
        NULL, ${seq}, ${taintFlags}
      )
      ON CONFLICT (logical_node_id) DO UPDATE SET
        repo_id = EXCLUDED.repo_id,
        git_commit_sha = EXCLUDED.git_commit_sha,
        dep_closure_sha = EXCLUDED.dep_closure_sha,
        ir_schema_version = EXCLUDED.ir_schema_version,
        canonical_sha256 = EXCLUDED.canonical_sha256,
        is_confirmed = EXCLUDED.is_confirmed,
        source_time = EXCLUDED.source_time,
        valid_from = now(),
        valid_to = NULL,
        state = EXCLUDED.state,
        replaced_by_node_id = NULL,
        overlay_seq = EXCLUDED.overlay_seq,
        taint_flags = EXCLUDED.taint_flags
      RETURNING *
    `) as NodeRow[];

    // Clean stale DEPENDS_ON edges and obsolete leases on re-ingest.
    await tx`DELETE FROM bp_overlay_edges WHERE from_node_id = ${input.logical_node_id} AND kind = 'DEPENDS_ON'`;
    await tx`
      DELETE FROM verification_leases
      WHERE logical_node_id = ${input.logical_node_id} AND dep_closure_sha <> ${input.dep_closure_sha}
    `;

    for (const dep of input.deps) {
      // Only create FK-backed edge when dep row exists (missing dep already tainted node above).
      const depExists = (await tx`
        SELECT 1 FROM bp_overlay_nodes WHERE logical_node_id = ${dep.to_node_id}
      `) as Array<{ "?column?": number }>;
      if (depExists.length > 0) {
        await tx`
          INSERT INTO bp_overlay_edges (from_node_id, to_node_id, kind, precision_tier, created_seq)
          VALUES (${input.logical_node_id}, ${dep.to_node_id}, 'DEPENDS_ON'::edge_kind, ${dep.precision}, ${seq})
          ON CONFLICT DO NOTHING
        `;
      }
    }

    // If an existing node's content or closure changed, mark reverse dependents TAINTED_PENDING_REVERIFY
    // using UNION (visited-set deduplication — avoids exponential diamond-graph blowup) AND invalidate
    // any PENDING approval_pauses referencing the modified node or tainted dependents (W3-E W3E-04).
    if (contentChanged) {
      const taintedMod = (await tx`
        WITH RECURSIVE rev_deps(node_id) AS (
          SELECT e.from_node_id
          FROM bp_overlay_edges e
          WHERE e.to_node_id = ${input.logical_node_id} AND e.kind = 'DEPENDS_ON'
          UNION
          SELECT e.from_node_id
          FROM bp_overlay_edges e
          JOIN rev_deps r ON e.to_node_id = r.node_id
          WHERE e.kind = 'DEPENDS_ON'
        )
        UPDATE bp_overlay_nodes n
        SET state = 'TAINTED_PENDING_REVERIFY'::trust_state,
            overlay_seq = ${seq},
            taint_flags = CASE
              WHEN 'ANCESTOR_MODIFIED' = ANY(n.taint_flags) THEN n.taint_flags
              ELSE array_append(n.taint_flags, 'ANCESTOR_MODIFIED')
            END
        WHERE n.logical_node_id IN (SELECT node_id FROM rev_deps)
          AND n.state <> 'RETRACTED_NO_REPLACEMENT'
        RETURNING n.logical_node_id
      `) as Array<{ logical_node_id: string }>;
      const affectedShas = [prevRows[0]!.canonical_sha256];
      const affectedIds = [input.logical_node_id, ...taintedMod.map((r) => r.logical_node_id)];
      await tx`
        UPDATE approval_pauses
        SET status = 'INVALIDATED_BY_TAINT', resolved_at = now()
        WHERE status = 'PENDING'
          AND (
            approved_contract_sha256 = ANY(${affectedShas})
            OR approved_contract_sha256 IN (
              SELECT canonical_sha256 FROM bp_overlay_nodes WHERE logical_node_id = ANY(${affectedIds})
            )
          )
      `;
    }

    await tx`
      INSERT INTO bp_overlay_events (event_seq, overlay_epoch_uuid, event_kind, logical_node_id, actor_id, payload_json)
      VALUES (
        ${seq}, ${epUuid}::uuid, 'NODE_INGESTED', ${input.logical_node_id}, ${actorId},
        ${JSON.stringify({ state: initialState, dep_count: input.deps.length })}::jsonb
      )
    `;

    return mapNodeRow(nodeRows[0]!, initialState);
  }

  /**
   * Atomic cross-plane CAS transaction verifying:
   * 1. Full Overlay cursor (overlay_epoch_uuid, logical_seq) under FOR UPDATE lock
   * 2. Every incoming dep is explicitly declared in expected_dep_shas
   * 3. Every dep exists, matches git_commit_sha, and has an eligible effective state under FOR SHARE lock
   */
  async commitWithCrossPlaneCas(
    req: CrossPlaneCasRequest,
  ): Promise<{ ok: true; node: OverlayNode; cursor: OverlayCursor } | { ok: false; code: string; detail: string }> {
    return await this.sql.begin(async (tx) => {
      const epRows = (await tx`
        SELECT overlay_epoch_uuid::text AS overlay_epoch_uuid, logical_seq
        FROM overlay_epoch WHERE id = 1 FOR UPDATE
      `) as EpochRow[];
      const curEpoch = epRows[0]!.overlay_epoch_uuid;
      const curSeq = Number(epRows[0]!.logical_seq);

      if (req.expected_cursor.overlay_epoch_uuid !== curEpoch) {
        return { ok: false as const, code: "STALE_EPOCH", detail: "overlay_epoch_uuid mismatch" };
      }
      if (req.expected_cursor.logical_seq !== curSeq) {
        return {
          ok: false as const,
          code: "CAS_CONFLICT",
          detail: `expected seq ${req.expected_cursor.logical_seq}, actual ${curSeq}`,
        };
      }

      for (const dep of req.node.deps) {
        if (!Object.hasOwn(req.expected_dep_shas, dep.to_node_id)) {
          return {
            ok: false as const,
            code: "MISSING_EXPECTED_DEP_SHA",
            detail: `dependency ${dep.to_node_id} omitted from expected_dep_shas`,
          };
        }
      }

      const depEntries = Object.entries(req.expected_dep_shas).sort(([a], [b]) => cmpCodeUnit(a, b));
      for (const [depId, expectedSha] of depEntries) {
        const depRows = (await tx`
          SELECT logical_node_id, git_commit_sha FROM bp_overlay_nodes
          WHERE logical_node_id = ${depId} FOR SHARE
        `) as Array<{ logical_node_id: string; git_commit_sha: string }>;
        if (depRows.length === 0) {
          return { ok: false as const, code: "DEP_MISSING", detail: `dependency ${depId} not found` };
        }
        if (depRows[0]!.git_commit_sha !== expectedSha) {
          return {
            ok: false as const,
            code: "DEP_SHA_MISMATCH",
            detail: `${depId} expected ${expectedSha}, got ${depRows[0]!.git_commit_sha}`,
          };
        }
        const eff = await this.getEffectiveStateTx(tx, depId);
        if (FAIL_CLOSED_STATES.has(eff)) {
          return {
            ok: false as const,
            code: "DEP_INELIGIBLE",
            detail: `${depId} is in fail-closed state ${eff}`,
          };
        }
      }

      const node = await this.ingestNodeTx(tx, req.node, req.actor_id);
      const nextCursor: OverlayCursor = { overlay_epoch_uuid: curEpoch, logical_seq: node.overlay_seq };
      return { ok: true as const, node, cursor: nextCursor };
    });
  }

  /**
   * Synchronous reverse-transitive RETRACTS_ERROR in a single ACID Postgres transaction.
   * Also invalidates any PENDING approval_pauses referencing retracted/tainted contracts.
   */
  async retractError(
    logicalNodeId: string,
    actorId: string,
    replacementNodeId: string | null = null,
  ): Promise<string[]> {
    return await this.sql.begin(async (tx) => {
      const epRows = (await tx`
        UPDATE overlay_epoch
        SET logical_seq = logical_seq + 1, updated_at = now()
        WHERE id = 1
        RETURNING overlay_epoch_uuid::text AS overlay_epoch_uuid, logical_seq
      `) as EpochRow[];
      const epUuid = epRows[0]!.overlay_epoch_uuid;
      const seq = Number(epRows[0]!.logical_seq);

      const targetRows = (await tx`
        SELECT logical_node_id FROM bp_overlay_nodes WHERE logical_node_id = ${logicalNodeId} FOR UPDATE
      `) as Array<{ logical_node_id: string }>;
      if (targetRows.length === 0) throw new Error(`NODE_NOT_FOUND: ${logicalNodeId}`);

      const nextState: TrustState = replacementNodeId !== null ? "STALE" : "RETRACTED_NO_REPLACEMENT";
      await tx`
        UPDATE bp_overlay_nodes
        SET state = ${nextState}::trust_state,
            replaced_by_node_id = ${replacementNodeId},
            valid_to = now(),
            overlay_seq = ${seq},
            taint_flags = array_append(taint_flags, 'RETRACTED_ORIGIN')
        WHERE logical_node_id = ${logicalNodeId}
      `;

      // Recursive CTE using UNION (set-deduplicated per iteration — O(V+E), immune to diamond blowup).
      const taintedRows = (await tx`
        WITH RECURSIVE rev_deps(node_id) AS (
          SELECT e.from_node_id
          FROM bp_overlay_edges e
          WHERE e.to_node_id = ${logicalNodeId} AND e.kind = 'DEPENDS_ON'
          UNION
          SELECT e.from_node_id
          FROM bp_overlay_edges e
          JOIN rev_deps r ON e.to_node_id = r.node_id
          WHERE e.kind = 'DEPENDS_ON'
        )
        UPDATE bp_overlay_nodes n
        SET state = 'TAINTED_PENDING_REVERIFY'::trust_state,
            overlay_seq = ${seq},
            taint_flags = CASE
              WHEN 'ANCESTOR_RETRACTED' = ANY(n.taint_flags) THEN n.taint_flags
              ELSE array_append(n.taint_flags, 'ANCESTOR_RETRACTED')
            END
        WHERE n.logical_node_id IN (SELECT node_id FROM rev_deps)
          AND n.state <> 'RETRACTED_NO_REPLACEMENT'
        RETURNING n.logical_node_id
      `) as Array<{ logical_node_id: string }>;

      const taintedIds = taintedRows.map((r) => r.logical_node_id).sort();

      // Invalidate any pending approval pauses tied to the retracted or tainted contracts.
      const affectedIds = [logicalNodeId, ...taintedIds];
      await tx`
        UPDATE approval_pauses
        SET status = 'INVALIDATED_BY_TAINT', resolved_at = now()
        WHERE status = 'PENDING'
          AND approved_contract_sha256 IN (
            SELECT canonical_sha256 FROM bp_overlay_nodes WHERE logical_node_id = ANY(${affectedIds})
          )
      `;

      await tx`
        INSERT INTO bp_overlay_events (event_seq, overlay_epoch_uuid, event_kind, logical_node_id, actor_id, payload_json)
        VALUES (
          ${seq}, ${epUuid}::uuid, 'RETRACTS_ERROR', ${logicalNodeId}, ${actorId},
          ${JSON.stringify({ replacement_node_id: replacementNodeId, tainted_dependents: taintedIds })}::jsonb
        )
      `;

      return taintedIds;
    });
  }

  /**
   * Persist a restart-surviving approval pause.
   * Serializes under the epoch lock and verifies the target contract exists and is NOT fail-closed.
   */
  async createApprovalPause(params: {
    decision_id: string;
    approved_ir_schema_version: string;
    approved_contract_sha256: string;
    risk: RiskTier;
    non_omittable_risks: ReadonlyArray<NonOmittableRisk>;
  }): Promise<string> {
    return await this.sql.begin(async (tx) => {
      await tx`SELECT logical_seq FROM overlay_epoch WHERE id = 1 FOR SHARE`;
      await this.assertContractEligibleTx(tx, params.approved_contract_sha256);

      const rows = (await tx`
        INSERT INTO approval_pauses (
          decision_id, approved_ir_schema_version, approved_contract_sha256, risk, status, non_omittable_risks
        )
        VALUES (
          ${params.decision_id}, ${params.approved_ir_schema_version}, ${params.approved_contract_sha256},
          ${params.risk}::risk_tier, 'PENDING', ${[...params.non_omittable_risks]}
        )
        RETURNING pause_id::text
      `) as Array<{ pause_id: string }>;
      return rows[0]!.pause_id;
    });
  }

  private async assertContractEligibleTx(tx: SQL, contractSha: string): Promise<void> {
    const nodes = (await tx`
      SELECT logical_node_id FROM bp_overlay_nodes
      WHERE canonical_sha256 = ${contractSha}
      FOR SHARE
    `) as Array<{ logical_node_id: string }>;
    if (nodes.length === 0) {
      throw new Error(`CONTRACT_NOT_FOUND: ${contractSha}`);
    }
    for (const n of nodes) {
      const eff = await this.getEffectiveStateTx(tx, n.logical_node_id);
      if (FAIL_CLOSED_STATES.has(eff)) {
        throw new Error(`CONTRACT_INELIGIBLE: ${n.logical_node_id} is ${eff}`);
      }
    }
  }

  async resolveApprovalPause(params: {
    decision_id: string;
    reviewer_id: string;
    status: "APPROVED" | "REJECTED";
    shown_order: ReadonlyArray<string>;
    chosen_option_id: string;
    status_quo_baseline_ref: string;
    decision_context_snapshot_sha: string;
    critic_model_family: string;
    independent_family: boolean;
  }): Promise<{ pause_status: string; receipt_id: string }> {
    return await this.sql.begin(async (tx) => {
      await tx`SELECT logical_seq FROM overlay_epoch WHERE id = 1 FOR UPDATE`;
      const pendingRows = (await tx`
        SELECT approved_ir_schema_version, approved_contract_sha256, risk
        FROM approval_pauses
        WHERE decision_id = ${params.decision_id} AND status = 'PENDING'
        FOR UPDATE
      `) as Array<{ approved_ir_schema_version: string; approved_contract_sha256: string; risk: RiskTier }>;

      if (pendingRows.length === 0) {
        throw new Error(`APPROVAL_PAUSE_NOT_PENDING: ${params.decision_id}`);
      }
      const p = pendingRows[0]!;

      // Before approving, re-verify the contract is STILL present and NOT fail-closed!
      if (params.status === "APPROVED") {
        await this.assertContractEligibleTx(tx, p.approved_contract_sha256);
      }

      await tx`
        UPDATE approval_pauses
        SET status = ${params.status}, resolved_at = now()
        WHERE decision_id = ${params.decision_id} AND status = 'PENDING'
      `;

      const recRows = (await tx`
        INSERT INTO decision_receipts (
          decision_id, reviewer_id, approved_ir_schema_version, approved_contract_sha256,
          shown_order, chosen_option_id, status_quo_baseline_ref, decision_context_snapshot_sha,
          critic_model_family, independent_family, risk
        )
        VALUES (
          ${params.decision_id}, ${params.reviewer_id}, ${p.approved_ir_schema_version},
          ${p.approved_contract_sha256}, ${[...params.shown_order]}, ${params.chosen_option_id},
          ${params.status_quo_baseline_ref}, ${params.decision_context_snapshot_sha},
          ${params.critic_model_family}, ${params.independent_family}, ${p.risk}::risk_tier
        )
        RETURNING receipt_id::text
      `) as Array<{ receipt_id: string }>;
      return { pause_status: params.status, receipt_id: recRows[0]!.receipt_id };
    });
  }
}
