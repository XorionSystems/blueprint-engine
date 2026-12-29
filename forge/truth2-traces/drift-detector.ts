/**
 * Truth 2 Static-vs-Dynamic CONTRACT_DRIFT Detector.
 *
 * Core invariants:
 * 1. UNION GRAPH: Dynamic absence NEVER deletes a statically reachable edge!
 *    Static edges with 0 runtime observations are marked `OBSERVED_NONE_STATIC_REACHABLE`
 *    (cold error/recovery/DR paths stay protected).
 * 2. RUNTIME_ONLY edges (dynamic dlopen, undocumented SQL table access, unexpected outbound
 *    network socket) emit typed `CONTRACT_DRIFT` events.
 * 3. Noise suppression: single-outlier transient edges below `minObservationsForDrift` (unless
 *    high-severity: DLOPEN_LOAD, SANITIZER_FINDING, or SQL seq-scan/undocumented table) are
 *    classified `SUSPECTED_TRANSIENT` rather than tripping false-positive drift alerts.
 */
import type { SanitizedTraceEdge, TraceEdgeKind } from "./sanitizer.ts";

export interface DeclaredStaticEdge {
  edge_kind: TraceEdgeKind;
  source_component: string;
  target_shape: string;
}

export type DriftEventKind =
  | "RUNTIME_ONLY_DLOPEN"
  | "RUNTIME_ONLY_SQL_SEAM"
  | "RUNTIME_ONLY_OUTBOUND_SOCKET"
  | "RUNTIME_ONLY_HTTP_SEAM"
  | "RUNTIME_ONLY_SYSCALL_IO"
  | "RUNTIME_ONLY_FUNCTION_CALL"
  | "RUNTIME_SANITIZER_VIOLATION"
  | "SQL_SEQ_SCAN_RISK";

export interface ContractDriftEvent {
  kind: DriftEventKind;
  severity: "HIGH" | "MEDIUM";
  source_component: string;
  target_shape: string;
  observation_count: number;
  detail: string;
}

export interface UnionEdgeRecord {
  edge_kind: TraceEdgeKind;
  source_component: string;
  target_shape: string;
  status: "BOTH_VERIFIED" | "OBSERVED_NONE_STATIC_REACHABLE" | "RUNTIME_ONLY" | "SUSPECTED_TRANSIENT";
  observation_count: number;
}

export interface DriftAnalysisResult {
  union_edges: UnionEdgeRecord[];
  drift_events: ContractDriftEvent[];
  cold_static_preserved_count: number;
  transient_suppressed_count: number;
}

function edgeKey(e: { edge_kind: TraceEdgeKind; source_component: string; target_shape: string }): string {
  return JSON.stringify([e.edge_kind, e.source_component, e.target_shape]);
}

export function detectContractDrift(
  declaredStatic: ReadonlyArray<DeclaredStaticEdge>,
  observedDynamic: ReadonlyArray<SanitizedTraceEdge>,
  opts: { minObservationsForDrift?: number } = {},
): DriftAnalysisResult {
  const minObs = opts.minObservationsForDrift ?? 2;
  const staticMap = new Map<string, DeclaredStaticEdge>();
  for (const s of declaredStatic) {
    staticMap.set(edgeKey(s), s);
  }

  // Aggregate duplicate runtime observations by structural key.
  const dynamicAgg = new Map<string, SanitizedTraceEdge>();
  for (const d of observedDynamic) {
    const k = edgeKey(d);
    const prev = dynamicAgg.get(k);
    if (prev) {
      prev.observation_count += d.observation_count;
      if (d.metadata_shape["plan_has_seq_scan"] === true) {
        prev.metadata_shape["plan_has_seq_scan"] = true;
      }
    } else {
      dynamicAgg.set(k, { ...d, metadata_shape: { ...d.metadata_shape } });
    }
  }

  const union_edges: UnionEdgeRecord[] = [];
  const drift_events: ContractDriftEvent[] = [];
  let coldPreserved = 0;
  let transientSuppressed = 0;

  // 1. Preserve EVERY declared static edge (never delete cold paths!).
  for (const [k, s] of staticMap.entries()) {
    const dyn = dynamicAgg.get(k);
    if (dyn) {
      union_edges.push({
        edge_kind: s.edge_kind,
        source_component: s.source_component,
        target_shape: s.target_shape,
        status: "BOTH_VERIFIED",
        observation_count: dyn.observation_count,
      });
      if (dyn.edge_kind === "SQL_QUERY" && dyn.metadata_shape["plan_has_seq_scan"] === true) {
        drift_events.push({
          kind: "SQL_SEQ_SCAN_RISK",
          severity: "MEDIUM",
          source_component: s.source_component,
          target_shape: s.target_shape,
          observation_count: dyn.observation_count,
          detail: "EXPLAIN plan observed sequential table scan on declared SQL seam",
        });
      }
    } else {
      coldPreserved += 1;
      union_edges.push({
        edge_kind: s.edge_kind,
        source_component: s.source_component,
        target_shape: s.target_shape,
        status: "OBSERVED_NONE_STATIC_REACHABLE",
        observation_count: 0,
      });
    }
  }

  // 2. Inspect runtime-only edges not present in declared static contracts.
  for (const [k, d] of dynamicAgg.entries()) {
    if (staticMap.has(k)) continue;

    if (d.edge_kind === "SANITIZER_FINDING") {
      union_edges.push({
        edge_kind: d.edge_kind,
        source_component: d.source_component,
        target_shape: d.target_shape,
        status: "RUNTIME_ONLY",
        observation_count: d.observation_count,
      });
      drift_events.push({
        kind: "RUNTIME_SANITIZER_VIOLATION",
        severity: "HIGH",
        source_component: d.source_component,
        target_shape: d.target_shape,
        observation_count: d.observation_count,
        detail: `Sanitizer violation observed: ${d.operation} ${d.target_shape}`,
      });
      continue;
    }

    const alwaysReport = d.edge_kind === "DLOPEN_LOAD" || d.edge_kind === "SQL_QUERY" || d.edge_kind === "SYSCALL_NET";
    if (!alwaysReport && d.observation_count < minObs) {
      transientSuppressed += 1;
      union_edges.push({
        edge_kind: d.edge_kind,
        source_component: d.source_component,
        target_shape: d.target_shape,
        status: "SUSPECTED_TRANSIENT",
        observation_count: d.observation_count,
      });
      continue;
    }

    union_edges.push({
      edge_kind: d.edge_kind,
      source_component: d.source_component,
      target_shape: d.target_shape,
      status: "RUNTIME_ONLY",
      observation_count: d.observation_count,
    });

    const driftKind: DriftEventKind =
      d.edge_kind === "DLOPEN_LOAD"
        ? "RUNTIME_ONLY_DLOPEN"
        : d.edge_kind === "SQL_QUERY"
          ? "RUNTIME_ONLY_SQL_SEAM"
          : d.edge_kind === "SYSCALL_NET"
            ? "RUNTIME_ONLY_OUTBOUND_SOCKET"
            : d.edge_kind === "SYSCALL_IO"
              ? "RUNTIME_ONLY_SYSCALL_IO"
              : d.edge_kind === "FUNCTION_CALL"
                ? "RUNTIME_ONLY_FUNCTION_CALL"
                : "RUNTIME_ONLY_HTTP_SEAM";

    drift_events.push({
      kind: driftKind,
      severity: d.edge_kind === "DLOPEN_LOAD" || d.edge_kind === "SYSCALL_NET" ? "HIGH" : "MEDIUM",
      source_component: d.source_component,
      target_shape: d.target_shape,
      observation_count: d.observation_count,
      detail: `Runtime-only ${d.edge_kind} observed without matching static contract edge`,
    });

    if (d.edge_kind === "SQL_QUERY" && d.metadata_shape["plan_has_seq_scan"] === true) {
      drift_events.push({
        kind: "SQL_SEQ_SCAN_RISK",
        severity: "MEDIUM",
        source_component: d.source_component,
        target_shape: d.target_shape,
        observation_count: d.observation_count,
        detail: "EXPLAIN plan observed sequential table scan on runtime-only SQL seam",
      });
    }
  }

  return {
    union_edges,
    drift_events,
    cold_static_preserved_count: coldPreserved,
    transient_suppressed_count: transientSuppressed,
  };
}
