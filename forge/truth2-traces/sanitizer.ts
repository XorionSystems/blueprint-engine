/**
 * Truth 2 (Dynamic Runtime Tracing) — Strict Allowlist Trace Sanitizer & Redactor.
 *
 * Security invariant: ZERO customer PII, secrets, credentials, or raw request/response
 * payloads may ever enter the Fact Plane or Overlay Plane.
 * Capture operates strictly on a structural allowlist (operation name, span kind,
 * normalized route/table shape, status category, syscall name, timing/count metrics).
 */
import { clipUntrusted, scrubLiteral } from "../../packages/shared/src/redact.ts";

export { scrubLiteral };

export type TraceEdgeKind =
  | "HTTP_CALL"
  | "SQL_QUERY"
  | "SYSCALL_IO"
  | "SYSCALL_NET"
  | "DLOPEN_LOAD"
  | "FUNCTION_CALL"
  | "SANITIZER_FINDING";

export interface SanitizedTraceEdge {
  edge_kind: TraceEdgeKind;
  source_component: string;
  target_shape: string;
  operation: string;
  status_class: "OK" | "ERROR" | "TIMEOUT";
  observation_count: number;
  precision_tier: "RUNTIME_TRACE_VERIFIED";
  metadata_shape: Record<string, string | number | boolean>;
}

export interface RedactionReport {
  edges: SanitizedTraceEdge[];
  dropped_fields_count: number;
  secret_patterns_scrubbed: number;
  truncated: number; // fields clipped at MAX_SCRUB_CHARS: truncation is never silent
}

export const VALID_EDGE_KINDS: ReadonlySet<TraceEdgeKind> = new Set(["HTTP_CALL", "SQL_QUERY", "SYSCALL_IO", "SYSCALL_NET", "DLOPEN_LOAD", "FUNCTION_CALL", "SANITIZER_FINDING"]);

/** Normalize dynamic URLs/paths to structural route shapes (strips query strings, userinfo, UUIDs, numbers). */
export function normalizeTargetShape(raw: string): { shape: string; scrubbed: number; truncated: number } {
  const s1 = scrubLiteral(raw);
  const withoutQuery = s1.value.split("?")[0]!.split("#")[0]!;
  const shape = withoutQuery
    .replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, ":uuid")
    .replace(/\/\d+(?=\/|$)/g, "/:id")
    .replace(/\b\d{4,}\b/g, ":num")
    .slice(0, 160);
  return { shape, scrubbed: s1.scrubbed, truncated: s1.truncated };
}

/** Normalize SQL to structural `(VERB TABLE)` shape — strips all literal values and bind params. */
export function normalizeSqlShape(sql: string): { shape: string; scrubbed: number; truncated: number } {
  const clipped = clipUntrusted(sql);
  const stripped = clipped
    .replace(/\$([A-Za-z_]\w*)?\$[\s\S]*?\$\1\$/g, "?") // PostgreSQL dollar-quoted literals $$...$$
    .replace(/'(?:''|[^'])*'/g, "?")
    .replace(/\b\d+(?:\.\d+)?\b/g, "?")
    .replace(/\s+/g, " ")
    .trim();
  const scrubbed = scrubLiteral(stripped);
  const s = scrubbed.value, truncated = Math.max(Number(clipped !== sql), scrubbed.truncated);
  const rules: Array<[string, RegExp]> = [
    ["INSERT", /^\s*INSERT\s+INTO\s+([A-Za-z_][\w."]*)/i],
    ["UPDATE", /^\s*UPDATE\s+(?:ONLY\s+)?([A-Za-z_][\w."]*)/i],
    ["DELETE", /^\s*DELETE\s+FROM\s+(?:ONLY\s+)?([A-Za-z_][\w."]*)/i],
    ["ALTER", /^\s*ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([A-Za-z_][\w."]*)/i],
    ["DROP", /^\s*DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?([A-Za-z_][\w."]*)/i],
    ["SELECT", /\bSELECT\b[\s\S]*?\bFROM\s+([A-Za-z_][\w."]*)/i],
  ];
  for (const [verb, re] of rules) {
    const m = re.exec(s);
    if (m) {
      return { shape: `${verb} ${m[1]!.replace(/"/g, "")}`, scrubbed: scrubbed.scrubbed, truncated };
    }
  }
  // Bare table name fallback (e.g., from OTel `db.sql.table` attribute without `db.statement`)
  if (/^[A-Za-z_][\w."]*$/.test(s)) {
    return { shape: `SQL ${s.replace(/"/g, "")}`, scrubbed: scrubbed.scrubbed, truncated };
  }
  const simple = /\b(SELECT|INSERT|UPDATE|DELETE|ALTER|DROP)\b/i.exec(s);
  return { shape: `${simple ? simple[1]!.toUpperCase() : "SQL"} unknown_table`, scrubbed: scrubbed.scrubbed, truncated };
}

const ALLOWED_META_KEYS = new Set(["http_method", "http_status_group", "db_system", "plan_has_seq_scan", "plan_rows_bucket", "syscall_name", "sanitizer", "duration_ms_bucket"]);

export function sanitizeRawTraceRecord(raw: Record<string, unknown>): {
  edge: SanitizedTraceEdge;
  droppedFields: number;
  scrubbed: number;
  truncated: number;
} {
  let droppedFields = 0;
  let scrubbed = 0, truncated = 0;

  const srcRaw = String(raw["source_component"] ?? "unknown");
  const srcClean = scrubLiteral(srcRaw);
  scrubbed += srcClean.scrubbed, truncated += srcClean.truncated;

  const rawKind = String(raw["edge_kind"] ?? "FUNCTION_CALL") as TraceEdgeKind;
  const kind: TraceEdgeKind = VALID_EDGE_KINDS.has(rawKind) ? rawKind : "FUNCTION_CALL";
  if (!VALID_EDGE_KINDS.has(rawKind) && raw["edge_kind"] !== undefined) droppedFields += 1;

  // Scrub BEFORE slicing so truncated JWTs/tokens cannot slip past regexes!
  const opClean = scrubLiteral(String(raw["operation"] ?? "unknown"));
  scrubbed += opClean.scrubbed, truncated += opClean.truncated;
  const opFinal = opClean.value.slice(0, 64);

  const targetRaw = String(raw["target_shape"] ?? raw["target"] ?? "unknown");
  const targetNorm =
    kind === "SQL_QUERY" ? normalizeSqlShape(targetRaw) : normalizeTargetShape(targetRaw);
  scrubbed += targetNorm.scrubbed, truncated += targetNorm.truncated;

  const metaIn = (raw["metadata"] && typeof raw["metadata"] === "object"
    ? (raw["metadata"] as Record<string, unknown>)
    : {}) as Record<string, unknown>;
  const metadata_shape: Record<string, string | number | boolean> = {};

  // Explicitly count top-level unallowed payload/header/body fields as dropped!
  const TOP_LEVEL_ALLOW = new Set(["edge_kind", "source_component", "target_shape", "target", "operation", "status_class", "observation_count", "metadata"]);
  for (const k of Object.keys(raw)) {
    if (!TOP_LEVEL_ALLOW.has(k)) droppedFields += 1;
  }

  for (const [k, v] of Object.entries(metaIn)) {
    if (!ALLOWED_META_KEYS.has(k)) {
      droppedFields += 1;
      continue;
    }
    if (typeof v === "boolean" || typeof v === "number") {
      metadata_shape[k] = v;
    } else if (typeof v === "string") {
      // Scrub full string BEFORE slicing to 64 chars!
      const s = scrubLiteral(v);
      scrubbed += s.scrubbed, truncated += s.truncated;
      metadata_shape[k] = s.value.slice(0, 64);
    } else if (v !== undefined) {
      droppedFields += 1;
    }
  }

  const statusIn = String(raw["status_class"] ?? "OK");
  const status_class: "OK" | "ERROR" | "TIMEOUT" =
    statusIn === "ERROR" || statusIn === "TIMEOUT" ? statusIn : "OK";
  const obsCount = Math.max(1, Math.floor(Number(raw["observation_count"] ?? 1) || 1));

  return {
    edge: {
      edge_kind: kind,
      source_component: srcClean.value.slice(0, 80),
      target_shape: targetNorm.shape,
      operation: opFinal,
      status_class,
      observation_count: obsCount,
      precision_tier: "RUNTIME_TRACE_VERIFIED",
      metadata_shape,
    },
    droppedFields,
    scrubbed,
    truncated,
  };
}
