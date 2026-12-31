/**
 * Single source of truth loaders over `schemas/receipt-truth-table.json` (SUB-07)
 * and `schemas/envelope.schema.json` (SUB-18 / S09-08). Lives in `packages/shared` (bottom layer).
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

const SCHEMAS_DIR = resolve(import.meta.dir, "../../../schemas");
export const RECEIPT_TRUTH_TABLE = JSON.parse(readFileSync(resolve(SCHEMAS_DIR, "receipt-truth-table.json"), "utf8")) as {
  non_pass_receipt_truth_table: Record<string, { action: "ALLOW" | "BLOCK" | "ESCALATE_WITH_OWNER"; timeout_hours: number; allow_expiring_waiver: boolean }>;
  isolation_tier_gate_matrix: Record<string, Record<string, "ALLOW" | "REJECT">>;
  non_fresh_read_contract: Record<string, "SERVE_NORMAL" | "SERVE_WITH_WARN_HEADER" | "SERVE_WITH_CHALLENGE_HEADER" | "FAIL_CLOSED">;
};
export const ENVELOPE_SCHEMA = JSON.parse(readFileSync(resolve(SCHEMAS_DIR, "envelope.schema.json"), "utf8")) as {
  required: string[];
  properties: {
    _prefix: { required: string[]; properties: { contract_sha256: { pattern: string }; ir_schema_version: { pattern: string }; freshness_state: { enum: string[] }; non_omittable_risks: { items: { enum: string[] } }; retrieval_precedence: { const: string } } };
    summary: { maxLength: number };
    handles: { additionalProperties: { pattern: string } };
  };
};

const SHA_RE = new RegExp(ENVELOPE_SCHEMA.properties._prefix.properties.contract_sha256.pattern);
const VER_RE = new RegExp(ENVELOPE_SCHEMA.properties._prefix.properties.ir_schema_version.pattern);
const HANDLE_RE = new RegExp(ENVELOPE_SCHEMA.properties.handles.additionalProperties.pattern);
const VALID_STATES = new Set(ENVELOPE_SCHEMA.properties._prefix.properties.freshness_state.enum);
const VALID_RISKS = new Set(ENVELOPE_SCHEMA.properties._prefix.properties.non_omittable_risks.items.enum);
const TOP_KEYS = new Set(ENVELOPE_SCHEMA.required);
const PREFIX_KEYS = new Set(ENVELOPE_SCHEMA.properties._prefix.required);
const MAX_SUMMARY_BYTES = ENVELOPE_SCHEMA.properties.summary.maxLength;

export const evaluateIsolationGate = (context: string, tier: string): "ALLOW" | "REJECT" =>
  RECEIPT_TRUTH_TABLE.isolation_tier_gate_matrix[context]?.[tier] ?? "REJECT";

export const evaluateNonPassReceipt = (state: string) => ({
  ...(Object.hasOwn(RECEIPT_TRUTH_TABLE.non_pass_receipt_truth_table, state)
    ? RECEIPT_TRUTH_TABLE.non_pass_receipt_truth_table[state]!
    : RECEIPT_TRUTH_TABLE.non_pass_receipt_truth_table.UNKNOWN_STATE!),
});

export const getReadContractAction = (state: string) =>
  Object.hasOwn(RECEIPT_TRUTH_TABLE.non_fresh_read_contract, state) ? RECEIPT_TRUTH_TABLE.non_fresh_read_contract[state]! : ("FAIL_CLOSED" as const);

export interface EnvelopeValidationResult {
  ok: boolean;
  errors: string[];
  prefix_bytes: number;
  total_bytes: number;
  prefix_ratio: number;
}

/** Closed flag grammar: UPPER_SNAKE code (<=63) or structured `namespace:id` (e.g. assumption:<id>, bcsha:<hex>); free-form prose is rejected. */
const FLAG_CODE_RE = /^[A-Z][A-Z0-9_]{1,62}$/, FLAG_NS_RE = /^[a-z][a-z0-9_]{0,31}:[A-Za-z0-9._:\/=+-]{1,128}$/;
const isFlag = (x: unknown): boolean => typeof x === "string" && (FLAG_CODE_RE.test(x) || FLAG_NS_RE.test(x));

export function validateEnvelopeJson(rawJson: string): EnvelopeValidationResult {
  const errors: string[] = [];
  const totalBytes = Buffer.byteLength(rawJson, "utf8");
  if (!rawJson.trimStart().startsWith('{"_prefix":')) errors.push("PREFIX_NOT_FIRST");
  let parsed: unknown;
  try { parsed = JSON.parse(rawJson); } catch { return { ok: false, errors: ["INVALID_JSON"], prefix_bytes: 0, total_bytes: totalBytes, prefix_ratio: 0 }; }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return { ok: false, errors: ["ROOT_NOT_OBJECT"], prefix_bytes: 0, total_bytes: totalBytes, prefix_ratio: 0 };
  const obj = parsed as Record<string, unknown>;
  for (const k of TOP_KEYS) if (!Object.hasOwn(obj, k)) errors.push(`MISSING_TOP_KEY:${k}`);
  for (const k of Object.keys(obj)) if (!TOP_KEYS.has(k)) errors.push(`EXTRA_TOP_KEY:${k}`);

  const p = obj._prefix as Record<string, unknown> | undefined;
  let prefixBytes = 0;
  if (!p || typeof p !== "object" || Array.isArray(p)) {
    errors.push("INVALID_PREFIX");
  } else {
    prefixBytes = Buffer.byteLength(JSON.stringify(p), "utf8");
    for (const k of PREFIX_KEYS) if (!Object.hasOwn(p, k)) errors.push(`MISSING_PREFIX_KEY:${k}`);
    for (const k of Object.keys(p)) if (!PREFIX_KEYS.has(k)) errors.push(`EXTRA_PREFIX_KEY:${k}`);
    const cur = p.overlay_cursor as Record<string, unknown> | undefined;
    if (!cur || typeof cur !== "object" || Array.isArray(cur) || typeof cur.overlay_epoch_uuid !== "string" || !cur.overlay_epoch_uuid || typeof cur.logical_seq !== "number" || !Number.isInteger(cur.logical_seq) || cur.logical_seq < 0 || Object.keys(cur).some((k) => k !== "overlay_epoch_uuid" && k !== "logical_seq")) {
      errors.push("INVALID_OVERLAY_CURSOR");
    }
    if (typeof p.contract_sha256 !== "string" || !SHA_RE.test(p.contract_sha256)) errors.push("INVALID_CONTRACT_SHA256");
    if (typeof p.ir_schema_version !== "string" || !VER_RE.test(p.ir_schema_version)) errors.push("INVALID_IR_SCHEMA_VERSION");
    if (typeof p.freshness_state !== "string" || !VALID_STATES.has(p.freshness_state)) errors.push("INVALID_FRESHNESS_STATE");
    if (!Array.isArray(p.taint_flags) || !p.taint_flags.every(isFlag)) errors.push("INVALID_TAINT_FLAGS");
    if (!Array.isArray(p.non_omittable_risks) || !p.non_omittable_risks.every((x) => typeof x === "string" && VALID_RISKS.has(x))) errors.push("INVALID_NON_OMITTABLE_RISKS");
    if (!Array.isArray(p.drift_flags) || !p.drift_flags.every(isFlag)) errors.push("INVALID_DRIFT_FLAGS");
    if (typeof p.omitted_sections_count !== "number" || !Number.isInteger(p.omitted_sections_count) || p.omitted_sections_count < 0) errors.push("INVALID_OMITTED_SECTIONS_COUNT");
    if (p.retrieval_precedence !== ENVELOPE_SCHEMA.properties._prefix.properties.retrieval_precedence.const) errors.push("INVALID_RETRIEVAL_PRECEDENCE");
    if (!Array.isArray(p.advisory_headers) || !p.advisory_headers.every((x) => typeof x === "string")) errors.push("INVALID_ADVISORY_HEADERS");
  }
  if (typeof obj.summary !== "string" || Buffer.byteLength(obj.summary, "utf8") > MAX_SUMMARY_BYTES) errors.push("INVALID_SUMMARY");
  const handles = obj.handles as Record<string, unknown> | undefined;
  if (!handles || typeof handles !== "object" || Array.isArray(handles)) errors.push("INVALID_HANDLES");
  else for (const [k, v] of Object.entries(handles)) if (typeof v !== "string" || !HANDLE_RE.test(v)) errors.push(`INVALID_HANDLE:${k}`);
  return { ok: errors.length === 0, errors, prefix_bytes: prefixBytes, total_bytes: totalBytes, prefix_ratio: totalBytes > 0 ? Number((prefixBytes / totalBytes).toFixed(4)) : 0 };
}
