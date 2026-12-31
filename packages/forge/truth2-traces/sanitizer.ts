/**
 * Truth 2 (Dynamic Runtime Tracing) — Strict Allowlist Trace Sanitizer & Redactor.
 * Zero customer PII, secrets, credentials, or raw payloads may enter Fact/Overlay planes.
 */
import { clipUntrusted, scrubLiteral } from "../../shared/src/redact.ts";
export { scrubLiteral };

export type TraceEdgeKind = "HTTP_CALL" | "SQL_QUERY" | "SYSCALL_IO" | "SYSCALL_NET" | "DLOPEN_LOAD" | "FUNCTION_CALL" | "SANITIZER_FINDING" | "EXEC" | "SECRET_ACCESS" | "PRIV_ESC";
/** Value-free field shape inferred from an observed payload; enum witnesses are limited to enum-like constants (never free text). */
export interface ObservedField { type: string | null; nullable: boolean; enum_values?: string[]; non_enum_string?: boolean; }
export interface SanitizedTraceEdge {
  edge_kind: TraceEdgeKind; source_component: string; target_shape: string; operation: string;
  status_class: "OK" | "ERROR" | "TIMEOUT"; observation_count: number;
  precision_tier: "RUNTIME_TRACE_VERIFIED"; metadata_shape: Record<string, string | number | boolean>;
  /** Canonical boundary IDs (`packages/shared/src/boundary-id.ts`) this observation maps to. */
  boundary_ids?: string[]; observed_fields?: Record<string, ObservedField>; observed_at_ms?: number;
}
export interface RedactionReport {
  edges: SanitizedTraceEdge[]; dropped_fields_count: number; secret_patterns_scrubbed: number; truncated: number;
}
export const VALID_EDGE_KINDS: ReadonlySet<TraceEdgeKind> = new Set([
  "HTTP_CALL", "SQL_QUERY", "SYSCALL_IO", "SYSCALL_NET", "DLOPEN_LOAD", "FUNCTION_CALL", "SANITIZER_FINDING", "EXEC", "SECRET_ACCESS", "PRIV_ESC",
]);

const ENUM_LIKE = /^[A-Z][A-Z_]{1,39}$/, SENSITIVE_FIELD = /(secret|token|key|pass|seed|totp|mfa|otp|ssn|passport|card|cvv|auth|cred|hash|sig)/i, FIELD_NAME = /^[A-Za-z_][\w-]{0,63}$/;
/** Infers `{field: {type, nullable, enum_values?}}` (<= 64 fields, depth 2, dotted names) from a JSON payload without retaining values other than enum-like constants. */
export function inferObservedFields(body: unknown): Record<string, ObservedField> {
  const out: Record<string, ObservedField> = {};
  const walk = (v: unknown, prefix: string, depth: number) => {
    if (!v || typeof v !== "object" || Array.isArray(v)) return;
    for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
      if (Object.keys(out).length >= 64) return;
      if (!FIELD_NAME.test(k) || scrubLiteral(k).scrubbed) continue;
      const name = prefix + k, f: ObservedField = { type: null, nullable: val === null };
      if (val !== null) f.type = Array.isArray(val) ? "array" : typeof val;
      if (typeof val === "string") { if (!SENSITIVE_FIELD.test(name) && ENUM_LIKE.test(val) && !scrubLiteral(val).scrubbed) f.enum_values = [val]; else f.non_enum_string = true; }
      out[name] = f;
      if (depth < 2 && val && typeof val === "object") walk(val, `${name}.`, depth + 1);
    }
  };
  walk(body, "", 1);
  return out;
}

/** Normalize dynamic URLs/paths to structural route shapes (strips query strings, UUIDs, numeric IDs). */
export function normalizeTargetShape(raw: string): { shape: string; scrubbed: number; truncated: number } {
  const s1 = scrubLiteral(raw);
  const shape = s1.value.split("?")[0]!.split("#")[0]!
    .replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, ":uuid")
    .replace(/\/\d+(?=\/|$)/g, "/:id")
    .replace(/\b\d{4,}\b/g, ":num")
    .slice(0, 160);
  return { shape, scrubbed: s1.scrubbed, truncated: s1.truncated };
}

const SQL_SHAPE_RULES: ReadonlyArray<[string, RegExp]> = [
  ["INSERT", /^\s*INSERT\s+INTO\s+([A-Za-z_][\w."]*)/i],
  ["UPDATE", /^\s*UPDATE\s+(?:ONLY\s+)?([A-Za-z_][\w."]*)/i],
  ["DELETE", /^\s*DELETE\s+FROM\s+(?:ONLY\s+)?([A-Za-z_][\w."]*)/i],
  ["ALTER", /^\s*ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([A-Za-z_][\w."]*)/i],
  ["DROP", /^\s*DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?([A-Za-z_][\w."]*)/i],
  ["SELECT", /\bSELECT\b[\s\S]*?\bFROM\s+([A-Za-z_][\w."]*)/i],
];

/** Normalize SQL to structural `(VERB TABLE)` shape — strips all literal values and bind params. */
export function normalizeSqlShape(sql: string): { shape: string; scrubbed: number; truncated: number } {
  const clipped = clipUntrusted(sql);
  const stripped = clipped.replace(/\$([A-Za-z_]\w*)?\$[\s\S]*?\$\1\$/g, "?").replace(/'(?:''|[^'])*'/g, "?").replace(/\b\d+(?:\.\d+)?\b/g, "?").replace(/\s+/g, " ").trim();
  const scrubbed = scrubLiteral(stripped), s = scrubbed.value, truncated = Math.max(Number(clipped !== sql), scrubbed.truncated);
  for (const [verb, re] of SQL_SHAPE_RULES) {
    const m = re.exec(s);
    if (m) return { shape: `${verb} ${m[1]!.replace(/"/g, "")}`, scrubbed: scrubbed.scrubbed, truncated };
  }
  if (/^[A-Za-z_][\w."]*$/.test(s)) return { shape: `SQL ${s.replace(/"/g, "")}`, scrubbed: scrubbed.scrubbed, truncated };
  const simple = /\b(SELECT|INSERT|UPDATE|DELETE|ALTER|DROP)\b/i.exec(s);
  return { shape: `${simple ? simple[1]!.toUpperCase() : "SQL"} unknown_table`, scrubbed: scrubbed.scrubbed, truncated };
}

const ALLOWED_META_KEYS = new Set(["http_method", "http_status_group", "db_system", "plan_has_seq_scan", "plan_rows_bucket", "syscall_name", "sanitizer", "duration_ms_bucket"]);
const TOP_LEVEL_ALLOW = new Set(["edge_kind", "source_component", "target_shape", "target", "operation", "status_class", "observation_count", "metadata"]);

export function sanitizeRawTraceRecord(raw: Record<string, unknown>): { edge: SanitizedTraceEdge; droppedFields: number; scrubbed: number; truncated: number } {
  let droppedFields = 0, scrubbed = 0, truncated = 0;
  const scrub = (s: string) => { const r = scrubLiteral(s); scrubbed += r.scrubbed; truncated += r.truncated; return r.value; };

  const srcClean = scrub(String(raw["source_component"] ?? "unknown"));
  const rawKind = String(raw["edge_kind"] ?? "FUNCTION_CALL") as TraceEdgeKind;
  const kind: TraceEdgeKind = VALID_EDGE_KINDS.has(rawKind) ? rawKind : "FUNCTION_CALL";
  if (!VALID_EDGE_KINDS.has(rawKind) && raw["edge_kind"] !== undefined) droppedFields += 1;

  // Scrub BEFORE slicing so truncated JWTs/tokens cannot slip past regexes.
  const opFinal = scrub(String(raw["operation"] ?? "unknown")).slice(0, 64);
  const targetRaw = String(raw["target_shape"] ?? raw["target"] ?? "unknown");
  const targetNorm = kind === "SQL_QUERY" ? normalizeSqlShape(targetRaw) : normalizeTargetShape(targetRaw);
  scrubbed += targetNorm.scrubbed; truncated += targetNorm.truncated;

  for (const k of Object.keys(raw)) if (!TOP_LEVEL_ALLOW.has(k)) droppedFields += 1;
  const metaIn = (raw["metadata"] && typeof raw["metadata"] === "object" ? raw["metadata"] : {}) as Record<string, unknown>;
  const metadata_shape: Record<string, string | number | boolean> = {};
  for (const [k, v] of Object.entries(metaIn)) {
    if (!ALLOWED_META_KEYS.has(k)) { droppedFields += 1; continue; }
    if (typeof v === "boolean" || typeof v === "number") metadata_shape[k] = v;
    else if (typeof v === "string") metadata_shape[k] = scrub(v).slice(0, 64);
    else if (v !== undefined) droppedFields += 1;
  }

  const statusIn = String(raw["status_class"] ?? "OK");
  const status_class: "OK" | "ERROR" | "TIMEOUT" = statusIn === "ERROR" || statusIn === "TIMEOUT" ? statusIn : "OK";
  const obsCount = Math.max(1, Math.floor(Number(raw["observation_count"] ?? 1) || 1));
  return {
    edge: { edge_kind: kind, source_component: srcClean.slice(0, 80), target_shape: targetNorm.shape, operation: opFinal, status_class, observation_count: obsCount, precision_tier: "RUNTIME_TRACE_VERIFIED", metadata_shape },
    droppedFields, scrubbed, truncated,
  };
}
