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
  let scrubbed = 0, truncated = 0;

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

    const rawStatus = attrs["http.response.status_code"];
    const statusCode = typeof rawStatus === "number" ? rawStatus : Number(rawStatus);
    const statusGroup = Number.isFinite(statusCode) && statusCode >= 100 && statusCode <= 599 ? `${Math.floor(statusCode / 100)}xx` : undefined;
    const meta: Record<string, unknown> = { ...attrs };
    if (typeof attrs["http.request.method"] === "string") meta["http_method"] = attrs["http.request.method"];
    if (isHttp && statusGroup) meta["http_status_group"] = statusGroup;
    if (typeof attrs["db.system"] === "string") meta["db_system"] = attrs["db.system"];

    const res = sanitizeRawTraceRecord({
      edge_kind,
      source_component: s.service,
      target,
      operation: s.name,
      status_class: s.status === "ERROR" ? "ERROR" : "OK",
      observation_count: 1,
      metadata: meta,
    });
    edges.push(res.edge);
    dropped += res.droppedFields;
    scrubbed += res.scrubbed, truncated += res.truncated;
  }

  return { edges, dropped_fields_count: dropped, secret_patterns_scrubbed: scrubbed, truncated };
}

const MAX_STRACE_LINE = 4096;

/** Parse strace lines for I/O durability (fsync), dynamic libraries (dlopen/openat *.so), and sockets (connect). */
export function ingestStraceLog(service: string, logText: string): RedactionReport {
  const edges: SanitizedTraceEdge[] = [];
  let dropped = 0, scrubbed = 0, truncated = 0;
  const push = (r: ReturnType<typeof sanitizeRawTraceRecord>) => { edges.push(r.edge); dropped += r.droppedFields; scrubbed += r.scrubbed; truncated += r.truncated; };

  for (const rawLine of logText.split("\n")) {
    let line = rawLine;
    if (rawLine.length > MAX_STRACE_LINE) { line = rawLine.slice(0, MAX_STRACE_LINE); truncated++; }
    // Strip optional strace -f / -t / -tt PID & timestamp prefixes (`[pid 123] 12:34:56.789 ...` or `12345 ...`).
    const trimmed = line.trim().replace(/^(?:\[pid\s+\d+\]\s+|\d+\s+)?(?:\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+)?/, "");
    if (!trimmed) continue;

    // IPv4 (sin_port) and IPv6 (sin6_port) outbound socket connects (linear non-backtracking match)
    const conn = /^connect\([^,]+,\s*\{([^}]*)\}[^=\n]*=\s*(-?\d+)/.exec(trimmed);
    const portM = conn ? /sin6?_port=htons\((\d+)\)/.exec(conn[1]!) : null;
    if (conn && portM) {
      push(sanitizeRawTraceRecord({ edge_kind: "SYSCALL_NET", source_component: service, target: `tcp:port_${portM[1]}`, operation: "connect", status_class: Number(conn[2]) >= 0 ? "OK" : "ERROR", metadata: { syscall_name: "connect" } }));
      continue;
    }

    // openat(AT_FDCWD, "/usr/lib/libplugin.so", O_RDONLY) = 3 -> only emit OK when fd >= 0 (skip ENOENT probes!)
    const openSo = /^openat\([^,]+,\s*"([^"]+)"[^)]*\)\s*=\s*(-?\d+)/.exec(trimmed);
    if (openSo && Number(openSo[2]) >= 0 && /\.(?:so|dylib|dll)(?:\.\d+)*$/.test(openSo[1]!)) {
      const libName = openSo[1]!.split("/").pop() ?? "unknown.so";
      push(sanitizeRawTraceRecord({ edge_kind: "DLOPEN_LOAD", source_component: service, target: libName, operation: "dlopen_runtime_so", status_class: "OK", metadata: { syscall_name: "openat" } }));
      continue;
    }

    // fsync(fd) / fdatasync(fd) / fcntl(fd, F_FULLFSYNC)
    const syncM = /^(fsync|fdatasync|fcntl)\(([^)]*)\)\s*=\s*(-?\d+)/.exec(trimmed);
    if (syncM && (syncM[1] !== "fcntl" || syncM[2]!.includes("F_FULLFSYNC"))) {
      const op = syncM[1] === "fcntl" ? "F_FULLFSYNC" : syncM[1]!;
      push(sanitizeRawTraceRecord({ edge_kind: "SYSCALL_IO", source_component: service, target: "durable_sync", operation: op, status_class: Number(syncM[3]) === 0 ? "OK" : "ERROR", metadata: { syscall_name: op } }));
    }
  }

  return { edges, dropped_fields_count: dropped, secret_patterns_scrubbed: scrubbed, truncated };
}

function isSqliteFullScan(planText: string): boolean {
  for (const line of planText.split("\n")) {
    const m = /\bSCAN\b(.*)$/.exec(line);
    if (!m) continue;
    const rest = m[1]!.trim();
    if (/^(?:CONSTANT[ \t]+ROW|SUBQUERY)\b/.test(rest) || /\bUSING[ \t]+(?:COVERING[ \t]+)?INDEX\b/.test(rest)) continue;
    if (/^(?:TABLE[ \t]+)?(?:[A-Za-z_]\w*\.)?[A-Za-z_]\w*\b/.test(rest)) return true;
  }
  return false;
}

/** Parse Postgres EXPLAIN (ANALYZE, BUFFERS) or SQLite EXPLAIN QUERY PLAN output for table scans & shapes. */
export function ingestExplainPlan(service: string, sqlQuery: string, planText: string): RedactionReport {
  const hasSeqScan = /\bSeq Scan\b/i.test(planText) || isSqliteFullScan(planText);
  // Find maximum (rows * loops) across ALL plan nodes (never stop at an outer Limit node!).
  let maxRows = 0;
  const rowRe = /actual time=\d+(?:\.\d+)?\.\.\d+(?:\.\d+)?\s+rows=(\d+(?:\.\d+)?)\s+loops=(\d+)/gi;
  let rm: RegExpExecArray | null;
  while ((rm = rowRe.exec(planText)) !== null) {
    const total = Number(rm[1]) * Math.max(1, Number(rm[2]));
    if (total > maxRows) maxRows = total;
  }
  const rowsBucket = maxRows >= 100_000 ? "100k+" : maxRows >= 10_000 ? "10k-100k" : maxRows >= 1_000 ? "1k-10k" : "<1k";
  const res = sanitizeRawTraceRecord({ edge_kind: "SQL_QUERY", source_component: service, target: sqlQuery, operation: "explain_plan", status_class: "OK", metadata: { plan_has_seq_scan: hasSeqScan, plan_rows_bucket: rowsBucket } });
  return { edges: [res.edge], dropped_fields_count: res.droppedFields, secret_patterns_scrubbed: res.scrubbed, truncated: res.truncated };
}

/** Parse ASan / UBSan / TSan / LSan sanitizer stderr into sanitized runtime findings (zero raw ASLR addresses). */
export function ingestSanitizerLog(service: string, stderrText: string): RedactionReport {
  const edges: SanitizedTraceEdge[] = [];
  let dropped = 0;
  let scrubbed = 0, truncated = 0;
  const patterns: Array<[string | null, RegExp]> = [
    [null, /(AddressSanitizer|ThreadSanitizer|UndefinedBehaviorSanitizer|LeakSanitizer):\s*([^\n]{1,96})/g],
    ["UndefinedBehaviorSanitizer", /runtime error:\s*([^\n]{1,96})/g],
  ];
  for (const [fixedOp, re] of patterns) {
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = re.exec(stderrText)) !== null) {
      const op = fixedOp ?? m[1]!;
      // Do NOT slice before sanitizeRawTraceRecord scrubs full secret tokens!
      const rawDesc = (fixedOp ? m[1]! : m[2]!).replace(/0x[0-9a-f]+/gi, "0xADDR").trim();
      const res = sanitizeRawTraceRecord({
        edge_kind: "SANITIZER_FINDING",
        source_component: service,
        target: rawDesc,
        operation: op,
        status_class: "ERROR",
        metadata: { sanitizer: op },
      });
      res.edge.target_shape = res.edge.target_shape.slice(0, 64);
      edges.push(res.edge);
      dropped += res.droppedFields;
      scrubbed += res.scrubbed, truncated += res.truncated;
    }
  }
  return { edges, dropped_fields_count: dropped, secret_patterns_scrubbed: scrubbed, truncated };
}
