/**
 * Truth 2 Static-vs-Dynamic CONTRACT_DRIFT Detector.
 * Preserves every declared static edge (`OBSERVED_NONE_STATIC_REACHABLE` for cold paths),
 * flags runtime-only edges, and suppresses low-severity transients below `minObservationsForDrift`.
 */
import { type RepoBoundaryMap, isUnmappedNamespace } from "../../shared/src/boundary-id.ts";
import type { ObservedField, SanitizedTraceEdge, TraceEdgeKind } from "./sanitizer.ts";

export interface DeclaredStaticEdge { edge_kind: TraceEdgeKind; source_component: string; target_shape: string; /** Canonical id (`db:`/`http:`/...); when set, matching is by id, not by exact shape string. */ boundary_id?: string; }
export type DriftEventKind =
  | "RUNTIME_ONLY_DLOPEN" | "RUNTIME_ONLY_SQL_SEAM" | "RUNTIME_ONLY_OUTBOUND_SOCKET"
  | "RUNTIME_ONLY_HTTP_SEAM" | "RUNTIME_ONLY_SYSCALL_IO" | "RUNTIME_ONLY_FUNCTION_CALL"
  | "RUNTIME_SANITIZER_VIOLATION" | "SQL_SEQ_SCAN_RISK" | "RUNTIME_ONLY_EXEC" | "RUNTIME_ONLY_SECRET_ACCESS" | "RUNTIME_ONLY_PRIV_ESC";

export interface ContractDriftEvent {
  kind: DriftEventKind; severity: "HIGH" | "MEDIUM";
  source_component: string; target_shape: string; observation_count: number; detail: string;
}
export interface UnionEdgeRecord {
  edge_kind: TraceEdgeKind; source_component: string; target_shape: string;
  status: "BOTH_VERIFIED" | "OBSERVED_NONE_STATIC_REACHABLE" | "RUNTIME_ONLY" | "SUSPECTED_TRANSIENT";
  observation_count: number; boundary_id?: string; precision_tier?: "RUNTIME_TRACE_VERIFIED";
}
export interface DriftAnalysisResult {
  union_edges: UnionEdgeRecord[]; drift_events: ContractDriftEvent[];
  cold_static_preserved_count: number; transient_suppressed_count: number;
}

const RUNTIME_DRIFT_KIND: Record<Exclude<TraceEdgeKind, "SANITIZER_FINDING">, DriftEventKind> = {
  DLOPEN_LOAD: "RUNTIME_ONLY_DLOPEN", SQL_QUERY: "RUNTIME_ONLY_SQL_SEAM", SYSCALL_NET: "RUNTIME_ONLY_OUTBOUND_SOCKET",
  SYSCALL_IO: "RUNTIME_ONLY_SYSCALL_IO", FUNCTION_CALL: "RUNTIME_ONLY_FUNCTION_CALL", HTTP_CALL: "RUNTIME_ONLY_HTTP_SEAM",
  EXEC: "RUNTIME_ONLY_EXEC", SECRET_ACCESS: "RUNTIME_ONLY_SECRET_ACCESS", PRIV_ESC: "RUNTIME_ONLY_PRIV_ESC",
};
/** A single runtime observation of these is already drift: never suppressed by `minObservationsForDrift`. */
export const SECURITY_CRITICAL_KINDS: ReadonlySet<TraceEdgeKind> = new Set(["HTTP_CALL", "SYSCALL_IO", "EXEC", "SECRET_ACCESS", "PRIV_ESC"]);
const HIGH_KINDS: ReadonlySet<TraceEdgeKind> = new Set(["DLOPEN_LOAD", "SYSCALL_NET", "EXEC", "SECRET_ACCESS", "PRIV_ESC"]);
const edgeKey = (e: { edge_kind: TraceEdgeKind; source_component: string; target_shape: string }) =>
  JSON.stringify([e.edge_kind, e.source_component, e.target_shape]);
/** declared `boundary_id` covers an observed id when equal, or when the declared table id is the parent of an observed column id. */
const covers = (declared: string, observed: string) => observed === declared || (declared.startsWith("db:") && observed.startsWith(`${declared}.`));

/** Largest total weight inside any sliding window of `windowMs` (untimestamped observations count in every window). */
function maxInWindow(obs: ReadonlyArray<[number | null, number]>, windowMs: number): number {
  const undated = obs.filter(([t]) => t === null).reduce((n, [, w]) => n + w, 0);
  const dated = obs.filter((o): o is [number, number] => o[0] !== null).sort((a, b) => a[0] - b[0]);
  let best = 0, sum = 0;
  for (let lo = 0, hi = 0; hi < dated.length; hi++) {
    sum += dated[hi]![1];
    while (dated[hi]![0] - dated[lo]![0] > windowMs) sum -= dated[lo++]![1];
    best = Math.max(best, sum);
  }
  return best + undated;
}

export function detectContractDrift(
  declaredStatic: ReadonlyArray<DeclaredStaticEdge>,
  observedDynamic: ReadonlyArray<SanitizedTraceEdge>,
  opts: { minObservationsForDrift?: number; windowMs?: number } = {},
): DriftAnalysisResult {
  const minObs = opts.minObservationsForDrift ?? 2;
  if (opts.windowMs !== undefined && !(opts.windowMs > 0)) throw new Error("INVALID_WINDOW_MS: windowMs must be > 0");
  const staticMap = new Map<string, DeclaredStaticEdge>();
  for (const s of declaredStatic) staticMap.set(edgeKey(s), s);

  const dynamicAgg = new Map<string, SanitizedTraceEdge>(), windows = new Map<string, Array<[number | null, number]>>();
  for (const d of observedDynamic) {
    const k = edgeKey(d), prev = dynamicAgg.get(k);
    (windows.get(k) ?? windows.set(k, []).get(k)!).push([Number.isFinite(d.observed_at_ms) ? d.observed_at_ms! : null, d.observation_count]);
    if (prev) {
      prev.observation_count += d.observation_count;
      if (d.boundary_ids) prev.boundary_ids = [...new Set([...(prev.boundary_ids ?? []), ...d.boundary_ids])].sort();
      if (d.metadata_shape["plan_has_seq_scan"] === true) prev.metadata_shape["plan_has_seq_scan"] = true;
    } else dynamicAgg.set(k, { ...d, metadata_shape: { ...d.metadata_shape } });
  }

  const union_edges: UnionEdgeRecord[] = [], drift_events: ContractDriftEvent[] = [];
  let coldPreserved = 0, transientSuppressed = 0;

  // 1. Preserve every declared static edge (never delete cold paths). Boundary ids join canonical ids; legacy edges join on the exact shape key.
  const matchedKeys = new Set<string>(), matchedDecl = new Map<string, DeclaredStaticEdge>();
  for (const [k, s] of staticMap) {
    const hits = s.boundary_id ? [...dynamicAgg].filter(([, d]) => d.boundary_ids?.some((id) => covers(s.boundary_id!, id))) : dynamicAgg.has(k) ? [[k, dynamicAgg.get(k)!] as const] : [];
    const dyn = hits[0]?.[1];
    for (const [hk] of hits) { matchedKeys.add(hk); if (!matchedDecl.has(hk) || s.source_component === dynamicAgg.get(hk)!.source_component) matchedDecl.set(hk, s); }
    const rec = { edge_kind: s.edge_kind, source_component: s.source_component, target_shape: s.target_shape, ...(s.boundary_id ? { boundary_id: s.boundary_id } : {}) };
    if (dyn) {
      const count = hits.reduce((n, [, h]) => n + h.observation_count, 0);
      union_edges.push({ ...rec, status: "BOTH_VERIFIED", observation_count: count, precision_tier: "RUNTIME_TRACE_VERIFIED" });
      if (hits.some(([, h]) => h.edge_kind === "SQL_QUERY" && h.metadata_shape["plan_has_seq_scan"] === true)) {
        drift_events.push({ kind: "SQL_SEQ_SCAN_RISK", severity: "MEDIUM", source_component: s.source_component, target_shape: s.target_shape, observation_count: count, detail: "EXPLAIN plan observed sequential table scan on declared SQL seam" });
      }
    } else {
      coldPreserved += 1;
      union_edges.push({ ...rec, status: "OBSERVED_NONE_STATIC_REACHABLE", observation_count: 0 });
    }
  }

  // 1b. Partial coverage: every observed boundary id on a matched edge must itself be declared; uncovered ids are runtime-only drift.
  for (const k of new Set([...matchedKeys, ...[...dynamicAgg.keys()].filter((x) => staticMap.has(x))])) {
    const d = dynamicAgg.get(k)!;
    if (d.edge_kind === "SANITIZER_FINDING") continue;
    const declaredIds = [matchedDecl.get(k)?.boundary_id ?? staticMap.get(k)?.boundary_id, ...[...staticMap.values()].filter((s) => s.source_component === d.source_component).map((s) => s.boundary_id)].filter((x): x is string => !!x);
    for (const id of d.boundary_ids ?? []) {
      if (declaredIds.some((decl) => covers(decl, id))) continue;
      union_edges.push({ edge_kind: d.edge_kind, source_component: d.source_component, target_shape: d.target_shape, observation_count: d.observation_count, boundary_id: id, status: "RUNTIME_ONLY" });
      drift_events.push({ kind: RUNTIME_DRIFT_KIND[d.edge_kind], severity: HIGH_KINDS.has(d.edge_kind) ? "HIGH" : "MEDIUM", source_component: d.source_component, target_shape: d.target_shape, observation_count: d.observation_count, detail: `Runtime-only ${d.edge_kind} observed on undeclared boundary ${id} (edge only partially covered by static contract)` });
    }
  }

  // 2. Inspect runtime-only edges absent from declared static contracts.
  for (const [k, d] of dynamicAgg) {
    if (staticMap.has(k) || matchedKeys.has(k)) continue;
    const base = { edge_kind: d.edge_kind, source_component: d.source_component, target_shape: d.target_shape, observation_count: d.observation_count, ...(d.boundary_ids?.[0] ? { boundary_id: d.boundary_ids[0] } : {}) };
    if (d.edge_kind === "SANITIZER_FINDING") {
      union_edges.push({ ...base, status: "RUNTIME_ONLY" });
      drift_events.push({ kind: "RUNTIME_SANITIZER_VIOLATION", severity: "HIGH", source_component: d.source_component, target_shape: d.target_shape, observation_count: d.observation_count, detail: `Sanitizer violation observed: ${d.operation} ${d.target_shape}` });
      continue;
    }
    const alwaysReport = d.edge_kind === "DLOPEN_LOAD" || d.edge_kind === "SQL_QUERY" || d.edge_kind === "SYSCALL_NET" || SECURITY_CRITICAL_KINDS.has(d.edge_kind);
    const inWindow = opts.windowMs !== undefined && Number.isFinite(opts.windowMs) ? maxInWindow(windows.get(k) ?? [], opts.windowMs) : d.observation_count;
    if (!alwaysReport && inWindow < minObs) {
      transientSuppressed += 1;
      union_edges.push({ ...base, status: "SUSPECTED_TRANSIENT" });
      continue;
    }
    union_edges.push({ ...base, status: "RUNTIME_ONLY" });
    drift_events.push({
      kind: RUNTIME_DRIFT_KIND[d.edge_kind],
      severity: HIGH_KINDS.has(d.edge_kind) ? "HIGH" : "MEDIUM",
      source_component: d.source_component, target_shape: d.target_shape, observation_count: d.observation_count,
      detail: `Runtime-only ${d.edge_kind} observed without matching static contract edge`,
    });
    if (d.edge_kind === "SQL_QUERY" && d.metadata_shape["plan_has_seq_scan"] === true) {
      drift_events.push({ kind: "SQL_SEQ_SCAN_RISK", severity: "MEDIUM", source_component: d.source_component, target_shape: d.target_shape, observation_count: d.observation_count, detail: "EXPLAIN plan observed sequential table scan on runtime-only SQL seam" });
    }
  }
  return { union_edges, drift_events, cold_static_preserved_count: coldPreserved, transient_suppressed_count: transientSuppressed };
}

// ---- Step 5: Truth-2 trace mining (backfill blind spots + pre-refactor contract drift) ----
export interface DeclaredFieldContract { type?: string; nullable?: boolean; enum?: ReadonlyArray<string>; }
export interface DeclaredBoundaryContract { boundary_id: string; fields?: Readonly<Record<string, DeclaredFieldContract>>; }
export interface MinedConsumesEdge { edge_kind: "CONSUMES_BOUNDARY"; source_component: string; boundary_id: string; precision_tier: "RUNTIME_TRACE_VERIFIED"; observation_count: number; }
export interface DraftBoundaryContract { boundary_id: string; status: "DRAFT_INFERRED_UNVERIFIED"; fields: Record<string, ObservedField>; observation_count: number; boundary_map_required: boolean; }
export interface ContractDriftFinding {
  kind: "CONTRACT_DRIFT"; drift: "NULL_ON_NON_NULLABLE" | "UNDECLARED_ENUM_VALUE" | "TYPE_MISMATCH"; severity: "HIGH";
  boundary_id: string; field: string; observation_count: number; witness: { observed: string | null; declared: string }; detail: string;
}
export interface TraceMiningResult { edges: MinedConsumesEdge[]; draft_boundary_contracts: DraftBoundaryContract[]; findings: ContractDriftFinding[]; }

/** Undeclared observed boundaries => `RUNTIME_TRACE_VERIFIED` CONSUMES_BOUNDARY edge + draft contract; declared-contract violations => immediate (threshold 1) CONTRACT_DRIFT with a concrete witness. */
export function mineRuntimeTraces(traces: ReadonlyArray<SanitizedTraceEdge>, declared: ReadonlyArray<DeclaredBoundaryContract>, boundaryMap?: RepoBoundaryMap | null): TraceMiningResult {
  const byId = new Map(declared.map((c) => [c.boundary_id, c]));
  const consumes = new Map<string, MinedConsumesEdge>(), drafts = new Map<string, DraftBoundaryContract>(), findings = new Map<string, ContractDriftFinding>();
  const isDeclared = (id: string) => declared.some((c) => covers(c.boundary_id, id));
  for (const t of traces) for (const id of t.boundary_ids ?? []) {
    if (!isDeclared(id)) {
      const src = t.source_component || boundaryMap?.service || "unknown", ck = JSON.stringify([src, id]), prev = consumes.get(ck);
      if (prev) prev.observation_count += t.observation_count;
      else consumes.set(ck, { edge_kind: "CONSUMES_BOUNDARY", source_component: src, boundary_id: id, precision_tier: "RUNTIME_TRACE_VERIFIED", observation_count: t.observation_count });
      const d = drafts.get(id) ?? drafts.set(id, { boundary_id: id, status: "DRAFT_INFERRED_UNVERIFIED", fields: {}, observation_count: 0, boundary_map_required: isUnmappedNamespace(id) || boundaryMap == null }).get(id)!;
      d.observation_count += t.observation_count;
      for (const [f, o] of Object.entries(t.observed_fields ?? {})) {
        const cur = d.fields[f] ??= { type: null, nullable: false };
        cur.type ??= o.type; cur.nullable ||= o.nullable;
        if (o.enum_values) cur.enum_values = [...new Set([...(cur.enum_values ?? []), ...o.enum_values])].sort();
        if (o.non_enum_string) cur.non_enum_string = true;
      }
    }
    const contract = byId.get(id);
    for (const [f, o] of Object.entries(t.observed_fields ?? {})) {
      const want = contract?.fields?.[f];
      if (!want) continue;
      const add = (drift: ContractDriftFinding["drift"], observed: string | null, declaredDesc: string, detail: string) => findings.set(JSON.stringify([id, f, drift, observed]), { kind: "CONTRACT_DRIFT", drift, severity: "HIGH", boundary_id: id, field: f, observation_count: t.observation_count, witness: { observed, declared: declaredDesc }, detail });
      if (o.nullable && want.nullable !== true) add("NULL_ON_NON_NULLABLE", null, "non-nullable", `Observed null for non-nullable field ${f}`);
      if (o.type && want.type && o.type !== want.type) add("TYPE_MISMATCH", o.type, want.type, `Observed ${o.type} for field ${f} declared ${want.type}`);
      if (want.enum) {
        for (const v of o.enum_values ?? []) if (!want.enum.includes(v)) add("UNDECLARED_ENUM_VALUE", v, `enum[${want.enum.join(",")}]`, `Observed undeclared enum value ${v} for field ${f}`);
        if (o.non_enum_string) add("UNDECLARED_ENUM_VALUE", "<non-enum-like string>", `enum[${want.enum.join(",")}]`, `Observed non-enum string value for enum field ${f}`);
      }
    }
  }
  return { edges: [...consumes.values()], draft_boundary_contracts: [...drafts.values()], findings: [...findings.values()] };
}
