/**
 * Truth 2 (Dynamic Runtime Tracing) — Strict Allowlist Trace Sanitizer & Redactor.
 *
 * Security invariant: ZERO customer PII, secrets, credentials, or raw request/response
 * payloads may ever enter the Fact Plane or Overlay Plane.
 * Capture operates strictly on a structural allowlist (operation name, span kind,
 * normalized route/table shape, status category, syscall name, timing/count metrics).
 */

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
}

const SECRET_AND_PII_PATTERNS: ReadonlyArray<RegExp> = [
  // API keys / bearer tokens / AWS / GitHub / Stripe / OpenAI / Anthropic / JWT
  /\b(?:sk_live|sk_test|pk_live|pk_test|rk_live|rk_test)_[A-Za-z0-9]{8,}\b/g,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}\b/gi,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
  /\b(?:api[_-]?key|password|passwd|secret|token|authorization)\s*[:=]\s*[^\s,;'"}\]]+/gi,
  // Emails, SSNs, US/intl phone numbers, credit-card-like digit runs
  /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  /\b\d{3}-\d{2}-\d{4}\b/g,
  /\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b/g,
  /\b(?:\d[ -]*?){13,19}\b/g,
];

/** Scrub any accidental secret/PII literal from structural labels (belt-and-suspenders). */
export function scrubLiteral(raw: string): { value: string; scrubbed: number } {
  let out = raw;
  let count = 0;
  for (const re of SECRET_AND_PII_PATTERNS) {
    re.lastIndex = 0;
    const next = out.replace(re, () => {
      count += 1;
      return "[REDACTED]";
    });
    out = next;
  }
  return { value: out, scrubbed: count };
}

/** Normalize dynamic URLs/paths to structural route shapes (strips query strings, UUIDs, numbers). */
export function normalizeTargetShape(raw: string): { shape: string; scrubbed: number } {
  const withoutQuery = raw.split("?")[0]!.split("#")[0]!;
  const s1 = scrubLiteral(withoutQuery);
  const shape = s1.value
    .replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, ":uuid")
    .replace(/\/\d+(?=\/|$)/g, "/:id")
    .replace(/\b\d{4,}\b/g, ":num")
    .slice(0, 160);
  return { shape, scrubbed: s1.scrubbed };
}

/** Normalize SQL to structural `(VERB TABLE)` shape — strips all literal values and bind params. */
export function normalizeSqlShape(sql: string): { shape: string; scrubbed: number } {
  const stripped = sql
    .replace(/'(?:''|[^'])*'/g, "?")
    .replace(/\b\d+(?:\.\d+)?\b/g, "?")
    .replace(/\s+/g, " ")
    .trim();
  const scrubbed = scrubLiteral(stripped);
  const m = /\b(SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM|ALTER\s+TABLE|DROP\s+TABLE)\b[\s\S]*?\b(?:FROM|INTO|UPDATE|TABLE)\s+([A-Za-z_][\w."]*)/i.exec(
    scrubbed.value,
  );
  if (m) {
    const verb = m[1]!.toUpperCase().split(/\s+/)[0]!;
    const table = m[2]!.replace(/"/g, "");
    return { shape: `${verb} ${table}`, scrubbed: scrubbed.scrubbed };
  }
  const simple = /\b(SELECT|INSERT|UPDATE|DELETE)\b/i.exec(scrubbed.value);
  return { shape: `${simple ? simple[1]!.toUpperCase() : "SQL"} unknown_table`, scrubbed: scrubbed.scrubbed };
}

const ALLOWED_META_KEYS = new Set([
  "http_method",
  "http_status_group",
  "db_system",
  "plan_has_seq_scan",
  "plan_rows_bucket",
  "syscall_name",
  "sanitizer",
  "duration_ms_bucket",
]);

export function sanitizeRawTraceRecord(raw: Record<string, unknown>): {
  edge: SanitizedTraceEdge;
  droppedFields: number;
  scrubbed: number;
} {
  let droppedFields = 0;
  let scrubbed = 0;

  const srcRaw = String(raw["source_component"] ?? "unknown");
  const srcClean = scrubLiteral(srcRaw);
  scrubbed += srcClean.scrubbed;

  const kind = (raw["edge_kind"] as TraceEdgeKind | undefined) ?? "FUNCTION_CALL";
  const opRaw = String(raw["operation"] ?? "unknown").slice(0, 64);
  const opClean = scrubLiteral(opRaw);
  scrubbed += opClean.scrubbed;

  const targetRaw = String(raw["target_shape"] ?? raw["target"] ?? "unknown");
  const targetNorm =
    kind === "SQL_QUERY" ? normalizeSqlShape(targetRaw) : normalizeTargetShape(targetRaw);
  scrubbed += targetNorm.scrubbed;

  const metaIn = (raw["metadata"] && typeof raw["metadata"] === "object"
    ? (raw["metadata"] as Record<string, unknown>)
    : {}) as Record<string, unknown>;
  const metadata_shape: Record<string, string | number | boolean> = {};

  // Explicitly count top-level unallowed payload/header/body fields as dropped!
  const TOP_LEVEL_ALLOW = new Set([
    "edge_kind",
    "source_component",
    "target_shape",
    "target",
    "operation",
    "status_class",
    "observation_count",
    "metadata",
  ]);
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
      const s = scrubLiteral(v.slice(0, 64));
      scrubbed += s.scrubbed;
      metadata_shape[k] = s.value;
    } else {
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
      operation: opClean.value,
      status_class,
      observation_count: obsCount,
      precision_tier: "RUNTIME_TRACE_VERIFIED",
      metadata_shape,
    },
    droppedFields,
    scrubbed,
  };
}
