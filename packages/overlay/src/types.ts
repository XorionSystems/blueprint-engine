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
  | "BASELINE_BUG_CANDIDATE"
  | string;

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
