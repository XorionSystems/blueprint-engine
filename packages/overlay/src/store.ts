import { randomUUID } from "node:crypto";
import type {
  CrossPlaneCasRequest,
  GateContext,
  GateDecision,
  IngestNodeInput,
  IsolationTier,
  NonPassReceiptState,
  OverlayCursor,
  OverlayNode,
  TrustState,
  VerificationLease,
} from "./types.ts";
import { FAIL_CLOSED_STATES } from "./types.ts";

export interface OverlayEvent {
  event_seq: number;
  overlay_epoch_uuid: string;
  event_kind: string;
  logical_node_id: string;
  actor_id: string;
  payload: Record<string, unknown>;
}

/**
 * In-memory reference implementation mirroring migrations/overlay/0001_init.sql.
 * Enforces cross-plane CAS, PITR epoch rotation, inline UTC lease expiry,
 * reverse-transitive RETRACTS_ERROR taint sweeps, and taint inheritance on ingest.
 */
export class OverlayStore {
  private epochUuid: string;
  private logicalSeq = 0;
  private readonly nodes = new Map<string, OverlayNode>();
  private readonly forwardDeps = new Map<string, Set<string>>();
  private readonly reverseDeps = new Map<string, Set<string>>();
  private readonly leases = new Map<string, VerificationLease[]>();
  private readonly events: OverlayEvent[] = [];
  private readonly clockFn: () => number;

  constructor(clockFn: () => number = () => Date.now(), initialEpochUuid?: string) {
    this.clockFn = clockFn;
    this.epochUuid = initialEpochUuid ?? randomUUID();
  }

  getCursor(): OverlayCursor {
    return { overlay_epoch_uuid: this.epochUuid, logical_seq: this.logicalSeq };
  }

  getEvents(): ReadonlyArray<OverlayEvent> {
    return this.events;
  }

  /** Rotate overlay_epoch_uuid on PITR restore or failover fork so old cursors fail closed. */
  rotateEpoch(): OverlayCursor {
    this.epochUuid = randomUUID();
    this.logicalSeq += 1;
    this.events.push({
      event_seq: this.logicalSeq,
      overlay_epoch_uuid: this.epochUuid,
      event_kind: "EPOCH_ROTATED",
      logical_node_id: "__epoch__",
      actor_id: "system",
      payload: {},
    });
    return this.getCursor();
  }

  /** Effective trust state with inline authoritative server UTC lease expiry. */
  getEffectiveState(logicalNodeId: string): TrustState {
    const node = this.nodes.get(logicalNodeId);
    if (!node) return "STALE";
    if (FAIL_CLOSED_STATES.has(node.state)) return node.state;

    const nodeLeases = this.leases.get(logicalNodeId);
    if (!nodeLeases || nodeLeases.length === 0) return node.state;

    // Select matching-closure lease with the latest expires_at_ms.
    const matching = nodeLeases
      .filter((l) => l.dep_closure_sha === node.dep_closure_sha)
      .sort((a, b) => b.expires_at_ms - a.expires_at_ms);
    if (matching.length === 0) return "LEASE_EXPIRED_UNVERIFIED";

    const latest = matching[0]!;
    if (this.clockFn() >= latest.expires_at_ms) {
      return "LEASE_EXPIRED_UNVERIFIED";
    }
    return node.state;
  }

  getNode(logicalNodeId: string): OverlayNode | undefined {
    const node = this.nodes.get(logicalNodeId);
    if (!node) return undefined;
    return { ...node, state: this.getEffectiveState(logicalNodeId) };
  }

  attachLease(
    logicalNodeId: string,
    lease: Omit<VerificationLease, "lease_id" | "logical_node_id" | "created_seq">,
  ): VerificationLease {
    const existing = this.nodes.get(logicalNodeId);
    if (!existing) {
      throw new Error(`NODE_NOT_FOUND: ${logicalNodeId}`);
    }
    if (existing.dep_closure_sha !== lease.dep_closure_sha) {
      throw new Error(`LEASE_CLOSURE_MISMATCH: node=${existing.dep_closure_sha} lease=${lease.dep_closure_sha}`);
    }
    this.logicalSeq += 1;
    const record: VerificationLease = {
      ...lease,
      lease_id: randomUUID(),
      logical_node_id: logicalNodeId,
      created_seq: this.logicalSeq,
    };
    const list = this.leases.get(logicalNodeId) ?? [];
    list.push(record);
    this.leases.set(logicalNodeId, list);
    // Restores LEASE_EXPIRED_UNVERIFIED -> FRESH when a valid unexpired lease matches current closure
    // (never overrides DISPUTED, PROVISIONAL_HOLD, TAINTED_PENDING_REVERIFY, or RETRACTED_NO_REPLACEMENT).
    if (existing.state === "LEASE_EXPIRED_UNVERIFIED" && this.clockFn() < lease.expires_at_ms) {
      existing.state = "FRESH";
      existing.overlay_seq = this.logicalSeq;
    }
    return record;
  }

  /**
   * Cross-plane ingest with taint inheritance.
   * Incomplete closures fail closed to CLOSURE_INCOMPLETE_UNVERIFIED.
   * Any transitive dependency in RETRACTED_* or TAINTED_PENDING_REVERIFY marks the new node tainted before commit.
   */
  ingestNode(input: IngestNodeInput, actorId: string): OverlayNode {
    const prev = this.nodes.get(input.logical_node_id);
    if (prev && prev.state === "RETRACTED_NO_REPLACEMENT") {
      throw new Error(`CANNOT_RESURRECT_RETRACTED_NODE: ${input.logical_node_id}`);
    }
    const contentChanged =
      prev !== undefined &&
      (prev.canonical_sha256 !== input.canonical_sha256 || prev.dep_closure_sha !== input.dep_closure_sha);

    let initialState: TrustState = input.closure_complete ? "FRESH" : "CLOSURE_INCOMPLETE_UNVERIFIED";

    if (input.closure_complete && this.hasTaintedOrRetractedAncestor(input.deps.map((d) => d.to_node_id))) {
      initialState = "TAINTED_PENDING_REVERIFY";
    }
    // W3-C V-04 / W3-E W3E-14 parity with PgOverlayStore: never launder expired leases or disputes/holds to FRESH!
    if (prev && initialState === "FRESH") {
      const prevEff = this.getEffectiveState(input.logical_node_id);
      if (prevEff === "LEASE_EXPIRED_UNVERIFIED" || prevEff === "DISPUTED" || prevEff === "PROVISIONAL_HOLD") {
        initialState = prevEff;
      }
    }

    this.logicalSeq += 1;
    const nowIso = new Date(this.clockFn()).toISOString();
    const node: OverlayNode = {
      logical_node_id: input.logical_node_id,
      repo_id: input.repo_id,
      git_commit_sha: input.git_commit_sha,
      dep_closure_sha: input.dep_closure_sha,
      ir_schema_version: input.ir_schema_version,
      canonical_sha256: input.canonical_sha256,
      is_confirmed: input.is_confirmed,
      source_time: input.source_time,
      valid_from: nowIso,
      valid_to: null,
      state: initialState,
      replaced_by_node_id: null,
      overlay_seq: this.logicalSeq,
    };

    const oldDeps = this.forwardDeps.get(node.logical_node_id);
    if (oldDeps) {
      for (const prevDepId of oldDeps) {
        const prevRev = this.reverseDeps.get(prevDepId);
        if (prevRev) prevRev.delete(node.logical_node_id);
      }
    }

    // Drop stale leases bound to a superseded dep_closure_sha on re-ingest.
    const existingLeases = this.leases.get(node.logical_node_id);
    if (existingLeases) {
      const valid = existingLeases.filter((l) => l.dep_closure_sha === node.dep_closure_sha);
      if (valid.length > 0) this.leases.set(node.logical_node_id, valid);
      else this.leases.delete(node.logical_node_id);
    }

    this.nodes.set(node.logical_node_id, node);
    const depsSet = new Set<string>();
    for (const dep of input.deps) {
      depsSet.add(dep.to_node_id);
      const rev = this.reverseDeps.get(dep.to_node_id) ?? new Set<string>();
      rev.add(node.logical_node_id);
      this.reverseDeps.set(dep.to_node_id, rev);
    }
    this.forwardDeps.set(node.logical_node_id, depsSet);

    // Parity with PgOverlayStore: if an existing node's content/closure changed, reverse-taint dependents.
    if (contentChanged) {
      const q: string[] = [node.logical_node_id];
      const seen = new Set<string>([node.logical_node_id]);
      while (q.length > 0) {
        const cur = q.shift()!;
        const callers = this.reverseDeps.get(cur);
        if (!callers) continue;
        for (const callerId of callers) {
          if (seen.has(callerId)) continue;
          seen.add(callerId);
          const caller = this.nodes.get(callerId);
          if (caller && caller.state !== "RETRACTED_NO_REPLACEMENT") {
            caller.state = "TAINTED_PENDING_REVERIFY";
            caller.overlay_seq = this.logicalSeq;
          }
          q.push(callerId);
        }
      }
    }

    this.events.push({
      event_seq: this.logicalSeq,
      overlay_epoch_uuid: this.epochUuid,
      event_kind: "NODE_INGESTED",
      logical_node_id: node.logical_node_id,
      actor_id: actorId,
      payload: { state: initialState, dep_count: input.deps.length },
    });
    return { ...node };
  }

  /**
   * Cross-plane CAS commit verifying BOTH Fact Plane expected_dep_shas AND
   * full Overlay Plane cursor (overlay_epoch_uuid, logical_seq) + dep eligibility.
   */
  commitWithCrossPlaneCas(req: CrossPlaneCasRequest): { ok: true; node: OverlayNode; cursor: OverlayCursor } | { ok: false; code: string; detail: string } {
    if (req.expected_cursor.overlay_epoch_uuid !== this.epochUuid) {
      return { ok: false, code: "STALE_EPOCH", detail: "overlay_epoch_uuid mismatch (possible PITR/failover fork)" };
    }
    if (req.expected_cursor.logical_seq !== this.logicalSeq) {
      return { ok: false, code: "CAS_CONFLICT", detail: `expected seq ${req.expected_cursor.logical_seq}, actual ${this.logicalSeq}` };
    }

    // Every dependency referenced by the incoming node MUST appear in expected_dep_shas.
    for (const dep of req.node.deps) {
      if (!Object.hasOwn(req.expected_dep_shas, dep.to_node_id)) {
        return {
          ok: false,
          code: "MISSING_EXPECTED_DEP_SHA",
          detail: `dependency ${dep.to_node_id} omitted from expected_dep_shas`,
        };
      }
    }

    for (const [depId, expectedSha] of Object.entries(req.expected_dep_shas)) {
      const dep = this.nodes.get(depId);
      if (!dep) {
        return { ok: false, code: "DEP_MISSING", detail: `dependency ${depId} not found` };
      }
      if (dep.git_commit_sha !== expectedSha) {
        return { ok: false, code: "DEP_SHA_MISMATCH", detail: `${depId} expected ${expectedSha}, got ${dep.git_commit_sha}` };
      }
      const eff = this.getEffectiveState(depId);
      if (FAIL_CLOSED_STATES.has(eff)) {
        return { ok: false, code: "DEP_INELIGIBLE", detail: `${depId} is in fail-closed state ${eff}` };
      }
    }

    const node = this.ingestNode(req.node, req.actor_id);
    return { ok: true, node, cursor: this.getCursor() };
  }

  /**
   * Retract a node that was false from origin and reverse-transitively mark all dependents
   * TAINTED_PENDING_REVERIFY inside the same synchronous transition.
   */
  retractError(logicalNodeId: string, actorId: string, replacementNodeId: string | null = null): string[] {
    const target = this.nodes.get(logicalNodeId);
    if (!target) {
      throw new Error(`NODE_NOT_FOUND: ${logicalNodeId}`);
    }
    this.logicalSeq += 1;
    if (replacementNodeId !== null) {
      target.state = "STALE";
      target.replaced_by_node_id = replacementNodeId;
    } else {
      target.state = "RETRACTED_NO_REPLACEMENT";
      target.replaced_by_node_id = null;
    }
    target.valid_to = new Date(this.clockFn()).toISOString();
    target.overlay_seq = this.logicalSeq;

    const tainted: string[] = [];
    const queue: string[] = [logicalNodeId];
    const visited = new Set<string>([logicalNodeId]);

    while (queue.length > 0) {
      const current = queue.shift()!;
      const callers = this.reverseDeps.get(current);
      if (!callers) continue;
      for (const callerId of callers) {
        if (visited.has(callerId)) continue;
        visited.add(callerId);
        const caller = this.nodes.get(callerId);
        if (caller && caller.state !== "RETRACTED_NO_REPLACEMENT") {
          caller.state = "TAINTED_PENDING_REVERIFY";
          caller.overlay_seq = this.logicalSeq;
          tainted.push(callerId);
        }
        queue.push(callerId);
      }
    }

    this.events.push({
      event_seq: this.logicalSeq,
      overlay_epoch_uuid: this.epochUuid,
      event_kind: "RETRACTS_ERROR",
      logical_node_id: logicalNodeId,
      actor_id: actorId,
      payload: { tainted_dependents: tainted },
    });
    return tainted;
  }

  private hasTaintedOrRetractedAncestor(directDeps: ReadonlyArray<string>): boolean {
    const queue = [...directDeps];
    const visited = new Set<string>();
    while (queue.length > 0) {
      const depId = queue.shift()!;
      if (visited.has(depId)) continue;
      visited.add(depId);
      const eff = this.getEffectiveState(depId);
      if (FAIL_CLOSED_STATES.has(eff)) {
        return true;
      }
      const next = this.forwardDeps.get(depId);
      if (next) {
        for (const n of next) queue.push(n);
      }
    }
    return false;
  }
}

export function evaluateIsolationGate(context: GateContext, tier: IsolationTier): "ALLOW" | "REJECT" {
  if (context === "local_dev_preflight") return "ALLOW";
  if (tier === "HOST_CONFINED") return "REJECT";
  return "ALLOW";
}

export function evaluateNonPassReceipt(state: NonPassReceiptState): GateDecision {
  switch (state) {
    case "BUDGET_PENDING_RUNNER":
      return { action: "ESCALATE_WITH_OWNER", timeout_hours: 72, allow_expiring_waiver: true };
    case "WITNESS_UNKNOWN":
    case "EQUIVALENT_MUTANT_SUSPECT":
      return { action: "ESCALATE_WITH_OWNER", timeout_hours: 48, allow_expiring_waiver: true };
    case "BASELINE_BUG_CANDIDATE":
      return { action: "ESCALATE_WITH_OWNER", timeout_hours: 24, allow_expiring_waiver: false };
    case "SEAM_COVERAGE_INCOMPLETE":
    case "CLOSURE_INCOMPLETE_UNVERIFIED":
    case "FLAKY_DEFECT":
      return { action: "BLOCK", timeout_hours: 0, allow_expiring_waiver: false };
    default:
      return { action: "BLOCK", timeout_hours: 0, allow_expiring_waiver: false };
  }
}
