export { evaluateIsolationGate, evaluateNonPassReceipt } from "../../shared/src/receipt-policy.ts";

export type SourceTier = "S1_AUTHORITATIVE" | "S2_WEB_DISCOVERY";
export type RiskTier = "R0" | "R1" | "R2" | "R3";
export type IsolationTier = "MICROVM_ISOLATED" | "TARGET_VM_ISOLATED" | "HOST_CONFINED";
export type GateContext = "untrusted_pr" | "release_gate" | "local_dev_preflight";

export type LeaseLevel =
  | "RAW"
  | "STATIC_VERIFIED"
  | "SEMANTIC_VERIFIED"
  | "ORACLE_VERIFIED"
  | "HW_BUDGET_VERIFIED";

export type TrustState =
  | "FRESH"
  | "SUSPECTED"
  | "PENDING_SUPERSESSION"
  | "DISPUTED"
  | "PROVISIONAL_HOLD"
  | "STALE"
  | "TAINTED_PENDING_REVERIFY"
  | "CLOSURE_INCOMPLETE_UNVERIFIED"
  | "LEASE_EXPIRED_UNVERIFIED"
  | "RETRACTED_NO_REPLACEMENT";

export type NodeVerdict = "FRESH" | "STALE" | "UNKNOWN" | "RETRACTED" | "TAINTED";

/** Closed AIP-193 reason codes (registry: schemas/vocab.json `reason_codes`). */
export type VerdictReasonCode = "FRESH_VERIFIED" | "SUSPECTED_UNVERIFIED" | "SUPERSESSION_PENDING" | "CONTRACT_DISPUTED" | "PROVISIONAL_HOLD_ACTIVE" | "SUPERSEDED_OR_STALE" | "UPSTREAM_RETRACTED_TAINT" | "CLOSURE_INCOMPLETE_UNVERIFIED" | "LEASE_EXPIRED_UNVERIFIED" | "RETRACTED_NO_REPLACEMENT";
const ACTION_VERDICTS: Readonly<Record<TrustState, { verdict: NodeVerdict; reason_code: VerdictReasonCode }>> = {
  FRESH: { verdict: "FRESH", reason_code: "FRESH_VERIFIED" },
  SUSPECTED: { verdict: "UNKNOWN", reason_code: "SUSPECTED_UNVERIFIED" },
  PENDING_SUPERSESSION: { verdict: "STALE", reason_code: "SUPERSESSION_PENDING" },
  DISPUTED: { verdict: "UNKNOWN", reason_code: "CONTRACT_DISPUTED" },
  PROVISIONAL_HOLD: { verdict: "UNKNOWN", reason_code: "PROVISIONAL_HOLD_ACTIVE" },
  STALE: { verdict: "STALE", reason_code: "SUPERSEDED_OR_STALE" },
  TAINTED_PENDING_REVERIFY: { verdict: "TAINTED", reason_code: "UPSTREAM_RETRACTED_TAINT" },
  CLOSURE_INCOMPLETE_UNVERIFIED: { verdict: "UNKNOWN", reason_code: "CLOSURE_INCOMPLETE_UNVERIFIED" },
  LEASE_EXPIRED_UNVERIFIED: { verdict: "UNKNOWN", reason_code: "LEASE_EXPIRED_UNVERIFIED" },
  RETRACTED_NO_REPLACEMENT: { verdict: "RETRACTED", reason_code: "RETRACTED_NO_REPLACEMENT" },
};
/** Total 10-state TrustState -> 5-state NodeVerdict + closed reason_code (exhaustive Record: compile error if a state is added). */
export const toActionVerdict = (state: TrustState): { verdict: NodeVerdict; reason_code: VerdictReasonCode } => ({ ...ACTION_VERDICTS[state] });

export type PrecisionTier =
  | "COMPILER_EXACT"
  | "SCHEMA_VERIFIED"
  | "RUNTIME_TRACE_VERIFIED"
  | "LEXICAL_CANDIDATE";

export type NonOmittableRisk =
  | "money"
  | "auth"
  | "schema_drop"
  | "external_send"
  | "abi_break"
  | "rollback_disabled";

export type NonPassReceiptState =
  | "BUDGET_PENDING_RUNNER"
  | "WITNESS_UNKNOWN"
  | "EQUIVALENT_MUTANT_SUSPECT"
  | "SEAM_COVERAGE_INCOMPLETE"
  | "CLOSURE_INCOMPLETE_UNVERIFIED"
  | "FLAKY_DEFECT"
  | "BASELINE_BUG_CANDIDATE";

export interface OverlayCursor {
  readonly overlay_epoch_uuid: string;
  readonly logical_seq: number;
}

export interface OverlayNode {
  logical_node_id: string;
  repo_id: string;
  git_commit_sha: string;
  dep_closure_sha: string;
  ir_schema_version: string;
  canonical_sha256: string;
  is_confirmed: boolean;
  source_time: string;
  valid_from: string;
  valid_to: string | null;
  state: TrustState;
  verdict?: NodeVerdict;
  replaced_by_node_id: string | null;
  overlay_seq: number;
  non_omittable_risks?: NonOmittableRisk[];
  drift_flags?: string[];
  taint_flags?: string[];
  negative_dep_probes?: string[];
  toolchain_status?: "STALE_TOOLCHAIN_ROLLING";
}

export interface VerificationLease {
  lease_id: string;
  logical_node_id: string;
  level: LeaseLevel;
  isolation: IsolationTier;
  toolchain_sha: string;
  env_hw_profile_sha: string;
  dep_closure_sha: string;
  expires_at_ms: number;
  created_seq: number;
}

export interface IngestNodeInput {
  logical_node_id: string;
  repo_id: string;
  git_commit_sha: string;
  dep_closure_sha: string;
  ir_schema_version: string;
  canonical_sha256: string;
  is_confirmed: boolean;
  source_time: string;
  deps: ReadonlyArray<{ to_node_id: string; precision: PrecisionTier }>;
  closure_complete: boolean;
  non_omittable_risks?: ReadonlyArray<NonOmittableRisk>;
  drift_flags?: ReadonlyArray<string>;
  taint_flags?: ReadonlyArray<string>;
  negative_dep_probes?: ReadonlyArray<string>;
  /** Wall #6b: tracked separately from dep_closure_sha so a toolchain-only change cannot cause a re-verification storm. */
  toolchain_digest?: string;
}

export interface CrossPlaneCasRequest {
  expected_cursor: OverlayCursor;
  expected_dep_shas: Readonly<Record<string, string>>;
  node: IngestNodeInput;
  actor_id: string;
}

export type GateDecision =
  | { readonly action: "ALLOW"; readonly timeout_hours?: number; readonly allow_expiring_waiver?: boolean }
  | { readonly action: "BLOCK"; readonly reason?: string; readonly timeout_hours: number; readonly allow_expiring_waiver: boolean }
  | { readonly action: "ESCALATE_WITH_OWNER"; readonly timeout_hours: number; readonly allow_expiring_waiver: boolean };

export const FAIL_CLOSED_STATES: ReadonlySet<TrustState> = new Set([
  "DISPUTED",
  "PROVISIONAL_HOLD",
  "STALE",
  "TAINTED_PENDING_REVERIFY",
  "CLOSURE_INCOMPLETE_UNVERIFIED",
  "LEASE_EXPIRED_UNVERIFIED",
  "RETRACTED_NO_REPLACEMENT",
]);

export const NON_OMITTABLE_RISKS: ReadonlySet<string> = new Set<NonOmittableRisk>([
  "money",
  "auth",
  "schema_drop",
  "external_send",
  "abi_break",
  "rollback_disabled",
]);
