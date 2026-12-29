/**
 * Truth 2 Runtime Trace Adapters:
 * - OpenTelemetry JSON spans
 * - strace syscall lines (fsync, F_FULLFSYNC, connect, openat, dlopen)
 * - llvm-xray / sanitizer (ASan/UBSan/TSan) logs
 * - Postgres EXPLAIN (ANALYZE, BUFFERS) / SQLite EXPLAIN QUERY PLAN
 *
 * Every adapter routes output exclusively through `sanitizeRawTraceRecord` so zero raw
 * PII/secrets/payloads can bypass the allowlist redactor.
 */
import type { RedactionReport, SanitizedTraceEdge } from "./sanitizer.ts";
import { sanitizeRawTraceRecord } from "./sanitizer.ts";

export interface OtelSpanInput {
  service: string;
  name: string;
  kind?: "CLIENT" | "SERVER" | "INTERNAL";
  status?: "OK" | "ERROR";
  attributes?: Record<string, unknown>;
}

export function ingestOtelSpans(spans: ReadonlyArray<OtelSpanInput>): RedactionReport {
  const edges: SanitizedTraceEdge[] = [];
  let dropped = 0;
  let scrubbed = 0;

  for (const s of spans) {
    const attrs = s.attributes ?? {};
    const isSql = typeof attrs["db.statement"] === "string" || typeof attrs["db.system"] === "string";
    const isHttp = typeof attrs["http.route"] === "string" || typeof attrs["url.full"] === "string";
    const edge_kind = isSql ? "SQL_QUERY" : isHttp ? "HTTP_CALL" : "FUNCTION_CALL";
    const target = isSql
      ? String(attrs["db.statement"] ?? attrs["db.sql.table"] ?? "unknown")
      : isHttp
        ? String(attrs["http.route"] ?? attrs["url.full"] ?? "unknown")
        : s.name;

    const statusCode = Number(attrs["http.response.status_code"] ?? 200);
    const statusGroup = `${Math.floor(statusCode / 100)}xx`;
    const res = sanitizeRawTraceRecord({
      edge_kind,
      source_component: s.service,
      target,
      operation: s.name,
      status_class: s.status === "ERROR" ? "ERROR" : "OK",
      observation_count: 1,
      metadata: {
        ...attrs,
        http_method: typeof attrs["http.request.method"] === "string" ? attrs["http.request.method"] : undefined,
        http_status_group: isHttp ? statusGroup : undefined,
        db_system: typeof attrs["db.system"] === "string" ? attrs["db.system"] : undefined,
      },
    });
    edges.push(res.edge);
    dropped += res.droppedFields;
    scrubbed += res.scrubbed;
  }

  return { edges, dropped_fields_count: dropped, secret_patterns_scrubbed: scrubbed };
}

/** Parse strace lines for I/O durability (fsync), dynamic libraries (dlopen/openat *.so), and sockets (connect). */
export function ingestStraceLog(service: string, logText: string): RedactionReport {
  const edges: SanitizedTraceEdge[] = [];
  let dropped = 0;
  let scrubbed = 0;

  for (const line of logText.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;

    // connect(fd, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("1.2.3.4")}, 16) = 0
    const conn = /^connect\([^,]+,\s*\{[^}]*sin_port=htons\((\d+)\)[^}]*\}.*=\s*(-?\d+)/.exec(trimmed);
    if (conn) {
      const res = sanitizeRawTraceRecord({
        edge_kind: "SYSCALL_NET",
        source_component: service,
        target: `tcp:port_${conn[1]}`,
        operation: "connect",
        status_class: Number(conn[2]) >= 0 ? "OK" : "ERROR",
        metadata: { syscall_name: "connect" },
      });
      edges.push(res.edge);
      dropped += res.droppedFields;
      scrubbed += res.scrubbed;
      continue;
    }

    // openat(AT_FDCWD, "/usr/lib/libplugin.so", O_RDONLY) = 3 -> DLOPEN_LOAD
    const openSo = /^openat\([^,]+,\s*"([^"]+\.(?:so|dylib|dll)(?:\.\d+)*)"/.exec(trimmed);
    if (openSo) {
      const libName = openSo[1]!.split("/").pop() ?? "unknown.so";
      const res = sanitizeRawTraceRecord({
        edge_kind: "DLOPEN_LOAD",
        source_component: service,
        target: libName,
        operation: "dlopen_runtime_so",
        status_class: "OK",
        metadata: { syscall_name: "openat" },
      });
      edges.push(res.edge);
      dropped += res.droppedFields;
      scrubbed += res.scrubbed;
      continue;
    }

    // fsync(fd) / fdatasync(fd) / fcntl(fd, F_FULLFSYNC)
    const syncM = /^(fsync|fdatasync|fcntl)\(([^)]*)\)\s*=\s*(-?\d+)/.exec(trimmed);
    if (syncM && (syncM[1] !== "fcntl" || syncM[2]!.includes("F_FULLFSYNC"))) {
      const op = syncM[1] === "fcntl" ? "F_FULLFSYNC" : syncM[1]!;
      const res = sanitizeRawTraceRecord({
        edge_kind: "SYSCALL_IO",
        source_component: service,
        target: "durable_sync",
        operation: op,
        status_class: Number(syncM[3]) === 0 ? "OK" : "ERROR",
        metadata: { syscall_name: op },
      });
      edges.push(res.edge);
      dropped += res.droppedFields;
      scrubbed += res.scrubbed;
    }
  }

  return { edges, dropped_fields_count: dropped, secret_patterns_scrubbed: scrubbed };
}

/** Parse Postgres EXPLAIN (ANALYZE, BUFFERS) or SQLite EXPLAIN QUERY PLAN output for table scans & shapes. */
export function ingestExplainPlan(service: string, sqlQuery: string, planText: string): RedactionReport {
  const hasSeqScan = /\b(Seq Scan|SCAN\s+\w+\s*$)/im.test(planText);
  const rowsM = /actual time=[\d.]+\.\.[\d.]+\s+rows=(\d+)/i.exec(planText);
  const rows = rowsM ? Number(rowsM[1]) : 0;
  const rowsBucket = rows >= 100_000 ? "100k+" : rows >= 10_000 ? "10k-100k" : rows >= 1_000 ? "1k-10k" : "<1k";

  const res = sanitizeRawTraceRecord({
    edge_kind: "SQL_QUERY",
    source_component: service,
    target: sqlQuery,
    operation: "explain_plan",
    status_class: "OK",
    metadata: {
      plan_has_seq_scan: hasSeqScan,
      plan_rows_bucket: rowsBucket,
    },
  });
  return {
    edges: [res.edge],
    dropped_fields_count: res.droppedFields,
    scrubbed: res.scrubbed,
    secret_patterns_scrubbed: res.scrubbed,
  } as RedactionReport;
}

/** Parse ASan / UBSan / TSan sanitizer stderr into sanitized runtime findings (zero memory dump leakage). */
export function ingestSanitizerLog(service: string, stderrText: string): RedactionReport {
  const edges: SanitizedTraceEdge[] = [];
  let dropped = 0;
  let scrubbed = 0;
  const re = /(AddressSanitizer|ThreadSanitizer|UndefinedBehaviorSanitizer):\s*([A-Za-z0-9 _-]{1,64})/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(stderrText)) !== null) {
    const res = sanitizeRawTraceRecord({
      edge_kind: "SANITIZER_FINDING",
      source_component: service,
      target: m[2]!.trim(),
      operation: m[1]!,
      status_class: "ERROR",
      metadata: { sanitizer: m[1]! },
    });
    edges.push(res.edge);
    dropped += res.droppedFields;
    scrubbed += res.scrubbed;
  }
  return { edges, dropped_fields_count: dropped, secret_patterns_scrubbed: scrubbed };
}
