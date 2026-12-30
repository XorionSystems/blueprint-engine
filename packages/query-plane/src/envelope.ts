import type { NodeVerdict, NonOmittableRisk, OverlayCursor, TrustState } from "../../overlay/src/types.ts";
import { FAIL_CLOSED_STATES } from "../../overlay/src/types.ts";
import { cmpCodeUnit } from "../../shared/src/canonical.ts";
import { getReadContractAction, validateEnvelopeJson } from "../../shared/src/receipt-policy.ts";

export { validateEnvelopeJson };

export interface CanonicalEnvelope {
  _prefix: {
    overlay_cursor: OverlayCursor;
    contract_sha256: string;
    ir_schema_version: string;
    freshness_state: TrustState;
    taint_flags: string[];
    non_omittable_risks: NonOmittableRisk[];
    drift_flags: string[];
    omitted_sections_count: number;
    retrieval_precedence: "CONFIRMED_FIRST";
    advisory_headers: string[];
  };
  summary: string;
  handles: Record<string, string>;
}

export type ReadContractOutcome =
  | { readonly action: "SERVE_NORMAL" | "SERVE_WITH_WARN_HEADER" | "SERVE_WITH_CHALLENGE_HEADER"; readonly header: string | null }
  | { readonly action: "FAIL_CLOSED"; readonly header: string };

export interface OverrideAuthorization {
  actor_id: string;
  reason_code: string;
  expires_at_ms: number;
}

/** Driven directly by `schemas/receipt-truth-table.json` (`non_fresh_read_contract`, SUB-07). */
export function evaluateReadContract(
  state: TrustState,
  override?: OverrideAuthorization,
  nowMs = Date.now(),
  verdict?: NodeVerdict,
): ReadContractOutcome {
  const baseAction = getReadContractAction(state);
  if (baseAction === "SERVE_NORMAL") return { action: "SERVE_NORMAL", header: null };
  if (baseAction === "SERVE_WITH_WARN_HEADER") {
    return { action: "SERVE_WITH_WARN_HEADER", header: `X-Blueprint-Trust: ${state}` };
  }
  if (baseAction === "SERVE_WITH_CHALLENGE_HEADER") {
    return { action: "SERVE_WITH_CHALLENGE_HEADER", header: `X-Blueprint-Trust: ${state}` };
  }
  if (verdict === "RETRACTED") return { action: "FAIL_CLOSED", header: `X-Blueprint-Blocked: ${state}` };
  // Retracted facts can NEVER be overridden.
  if (
    override &&
    state !== "RETRACTED_NO_REPLACEMENT" &&
    override.actor_id.trim().length > 0 &&
    override.reason_code.trim().length > 0 &&
    nowMs < override.expires_at_ms &&
    FAIL_CLOSED_STATES.has(state)
  ) {
    return {
      action: "SERVE_WITH_WARN_HEADER",
      header: `X-Blueprint-Override: ${state}; actor=${override.actor_id}; reason=${override.reason_code}`,
    };
  }
  return { action: "FAIL_CLOSED", header: `X-Blueprint-Blocked: ${state}` };
}

/**
 * Serializes with deterministic key order placing `_prefix` strictly FIRST
 * so MCP client-side tail truncation cannot strip warnings, taint, or Layer-1 risks.
 */
export function serializePrefixSafeEnvelope(env: CanonicalEnvelope): string {
  const summaryBytes = Buffer.byteLength(env.summary, "utf8");
  if (summaryBytes > 2048) {
    throw new Error(`SUMMARY_TOO_LARGE: ${summaryBytes} > 2048 bytes`);
  }
  const ordered = {
    _prefix: {
      overlay_cursor: {
        overlay_epoch_uuid: env._prefix.overlay_cursor.overlay_epoch_uuid,
        logical_seq: env._prefix.overlay_cursor.logical_seq,
      },
      contract_sha256: env._prefix.contract_sha256,
      ir_schema_version: env._prefix.ir_schema_version,
      freshness_state: env._prefix.freshness_state,
      taint_flags: [...env._prefix.taint_flags].sort(cmpCodeUnit),
      non_omittable_risks: [...env._prefix.non_omittable_risks].sort(cmpCodeUnit),
      drift_flags: [...env._prefix.drift_flags].sort(cmpCodeUnit),
      omitted_sections_count: env._prefix.omitted_sections_count,
      retrieval_precedence: "CONFIRMED_FIRST" as const,
      advisory_headers: [...env._prefix.advisory_headers].sort(cmpCodeUnit),
    },
    summary: env.summary,
    handles: Object.fromEntries(Object.entries(env.handles).sort(([a], [b]) => cmpCodeUnit(a, b))),
  };
  return JSON.stringify(ordered);
}

export interface RetrievalCandidate {
  id: string;
  is_confirmed: boolean;
  state: TrustState;
  score: number;
}

/** ContractMesh precedence: confirmed engineering knowledge outranks inferred evidence among eligible records. */
export function rankEligibleCandidates(candidates: ReadonlyArray<RetrievalCandidate>): RetrievalCandidate[] {
  return candidates
    .filter((c) => !FAIL_CLOSED_STATES.has(c.state))
    .slice()
    .sort((a, b) => {
      if (a.is_confirmed !== b.is_confirmed) return a.is_confirmed ? -1 : 1;
      if (b.score !== a.score) return b.score - a.score;
      return cmpCodeUnit(a.id, b.id);
    });
}
