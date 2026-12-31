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

export const MAX_ENVELOPE_BYTES = 8192, MIN_ENVELOPE_BYTES = 2048, MAX_FLAG_ENTRIES = 32;
export interface OmissionLedger { lossy_compression: boolean; omitted_invariants_count: number; must_read_spans: Array<{ handle: string; file?: string; lines?: string; reason: string; tool: "bp_get_handle" | "bp_read_span" }>; handles_truncated: boolean; total_handles: number; next_offset: number | null; }
const jsonBytes = (v: unknown) => Buffer.byteLength(JSON.stringify(v), "utf8");

/**
 * Serializes with deterministic key order placing `_prefix` strictly FIRST so MCP client-side tail truncation
 * cannot strip warnings, taint, or Layer-1 risks. Enforces `summary <= 2048` AND a TRUE total UTF-8 JSON ceiling
 * (`maxTotalBytes`, 2048..8192): flags are capped, handles paginated (`offset`), summary clipped last. Risks are never dropped.
 */
export function fitEnvelope(env: CanonicalEnvelope, opts: { maxTotalBytes?: number; offset?: number } = {}): { json: string; ledger: OmissionLedger } {
  const max = Math.min(MAX_ENVELOPE_BYTES, Math.max(MIN_ENVELOPE_BYTES, opts.maxTotalBytes ?? MAX_ENVELOPE_BYTES));
  const summaryBytes = Buffer.byteLength(env.summary, "utf8");
  if (summaryBytes > 2048) throw new Error(`SUMMARY_TOO_LARGE: ${summaryBytes} > 2048 bytes`);
  const lim = max <= 2048 ? 6 : max <= 4096 ? 16 : MAX_FLAG_ENTRIES, PIN = new Set(["OVERRIDE_APPLIED", "SNAPSHOT_PINNED", "FAST_INNER_1HOP_NOT_MERGE_CERTIFYING", ...FAIL_CLOSED_STATES]), cap = (a: string[]) => [...a].sort((x, y) => Number(PIN.has(y)) - Number(PIN.has(x)) || cmpCodeUnit(x, y)).slice(0, lim).sort(cmpCodeUnit);
  const taint = cap(env._prefix.taint_flags), drift = cap(env._prefix.drift_flags);
  const flagsCut = env._prefix.taint_flags.length - taint.length + env._prefix.drift_flags.length - drift.length;
  const all = Object.entries(env.handles).sort(([a], [b]) => cmpCodeUnit(a, b)), start = Math.max(0, Math.min(all.length, opts.offset ?? 0));
  let keep = all.slice(start), summary = env.summary, summaryClipped = false;
  const build = (): CanonicalEnvelope => ({
    _prefix: {
      overlay_cursor: { overlay_epoch_uuid: env._prefix.overlay_cursor.overlay_epoch_uuid, logical_seq: env._prefix.overlay_cursor.logical_seq }, contract_sha256: env._prefix.contract_sha256, ir_schema_version: env._prefix.ir_schema_version,
      freshness_state: env._prefix.freshness_state, taint_flags: taint, non_omittable_risks: [...env._prefix.non_omittable_risks].sort(cmpCodeUnit),
      drift_flags: [...new Set([...drift, ...(keep.length < all.length - start || summaryClipped || flagsCut > 0 ? ["LOSSY_COMPRESSION"] : [])])].sort(cmpCodeUnit),
      omitted_sections_count: env._prefix.omitted_sections_count + (keep.length < all.length - start ? 1 : 0) + (summaryClipped ? 1 : 0), retrieval_precedence: "CONFIRMED_FIRST", advisory_headers: [...env._prefix.advisory_headers].sort(cmpCodeUnit),
    },
    summary, handles: Object.fromEntries(keep),
  });
  while (keep.length > 0 && jsonBytes(build()) > max) keep = keep.slice(0, Math.max(0, keep.length - Math.max(1, Math.ceil(keep.length / 8))));
  if (jsonBytes(build()) > max) { summaryClipped = true; summary = clipUtf8Local(summary, Math.max(0, Buffer.byteLength(summary, "utf8") - (jsonBytes(build()) - max) - 8)); }
  const built = build(), json = JSON.stringify(built);
  if (Buffer.byteLength(json, "utf8") > max) throw new Error(`ENVELOPE_TOO_LARGE: ${Buffer.byteLength(json, "utf8")} > ${max} bytes`);
  const trimmed = keep.length < all.length - start, nextOff = start + keep.length;
  return { json, ledger: {
    lossy_compression: trimmed || summaryClipped || flagsCut > 0 || start > 0, omitted_invariants_count: flagsCut + env._prefix.omitted_sections_count,
    must_read_spans: [...(summaryClipped ? [{ handle: env.handles.self ?? all[0]?.[1] ?? "bp://handle/contract/", reason: "SUMMARY_TRUNCATED", tool: "bp_get_handle" as const }] : []), ...(trimmed ? [{ handle: all[nextOff]![1], reason: "HANDLES_TRUNCATED", tool: "bp_get_handle" as const }] : [])],
    handles_truncated: trimmed, total_handles: all.length, next_offset: trimmed ? nextOff : null,
  } };
}
function clipUtf8Local(text: string, maxBytes: number): string {
  let out = "", bytes = 0;
  for (const ch of text) { const b = Buffer.byteLength(ch, "utf8"); if (bytes + b > maxBytes) break; out += ch; bytes += b; }
  return out;
}
export const serializePrefixSafeEnvelope = (env: CanonicalEnvelope, opts: { maxTotalBytes?: number; offset?: number } = {}): string => fitEnvelope(env, opts).json;

/** `terraform plan`/`ruff`-style first screen: risk count + top 3 concrete breakage risks (never raw schema dumps). */
export function formatVisceralRiskSummary(risks: ReadonlyArray<{ kind: string; detail: string }>, top = 3): string {
  const head = risks.length === 0 ? "bp: 0 risks found" : `bp: ${risks.length} risk${risks.length === 1 ? "" : "s"} found`;
  return [head, ...risks.slice(0, top).map((r, i) => `  ${i + 1}. [${r.kind}] ${r.detail}`), ...(risks.length > top ? [`  ... ${risks.length - top} more (bp_plan_change for full list)`] : [])].join("\n");
}

export interface RetrievalCandidate {
  id: string;
  is_confirmed: boolean;
  state: TrustState;
  score: number;
}

export const CONFIRMED_BONUS = 0.15;
/** Bounded confirmation bonus on max-normalised scores: exact-id unconfirmed hits beat weak confirmed docs; confirmed still wins close ties. */
export function rankEligibleCandidates(candidates: ReadonlyArray<RetrievalCandidate>): RetrievalCandidate[] {
  const eligible = candidates.filter((c) => !FAIL_CLOSED_STATES.has(c.state)), top = Math.max(...eligible.map((c) => c.score), Number.MIN_VALUE);
  const eff = (c: RetrievalCandidate) => c.score / top + (c.is_confirmed ? CONFIRMED_BONUS : 0);
  return eligible.sort((a, b) => eff(b) - eff(a) || (a.is_confirmed !== b.is_confirmed ? (a.is_confirmed ? -1 : 1) : cmpCodeUnit(a.id, b.id)));
}
