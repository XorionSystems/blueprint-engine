import { createHash, timingSafeEqual } from "node:crypto";
import type { OverlayCursor, OverlayNode, TrustState } from "../../overlay/src/types.ts";
import { FAIL_CLOSED_STATES } from "../../overlay/src/types.ts";
import {
  evaluateReadContract,
  serializePrefixSafeEnvelope,
  type CanonicalEnvelope,
  type OverrideAuthorization,
} from "./envelope.ts";
import { resolveSnapshot, type ContractDocument, type HybridRetriever } from "./retriever.ts";

/**
 * Single-schema operations shared by HTTP `/v1/*` and MCP `/mcp`.
 * Both transports call `runTool`, so status, headers, warnings and body bytes are identical by construction.
 */

export interface OverrideAuditEvent {
  kind: "GRANTED" | "REJECTED";
  node_id: string;
  state: TrustState;
  actor_id: string;
  reason_code: string;
  expires_at_ms: number;
  at_ms: number;
}

export interface QueryPlaneDeps {
  retriever: HybridRetriever;
  nowMs?: () => number;
  /**
   * Overrides are enabled ONLY when an audit sink is configured AND at least one authenticator is configured:
   * `verifyOverride` (callback, must return true) and/or `overrideSecret` (caller must present a matching `token`,
   * compared in constant time). Caller-asserted actor names are never trusted on their own. Otherwise fail closed.
   */
  verifyOverride?: (override: ParsedOverride) => boolean;
  overrideSecret?: string;
  /** Maximum override lifetime from now. Default 24h. */
  maxOverrideTtlMs?: number;
  /** Mandatory for overrides: a grant is only served after the audit sink accepted the event. */
  audit?: (event: OverrideAuditEvent) => void;
}

export interface ParsedOverride extends OverrideAuthorization {
  token?: string;
}

export const DEFAULT_MAX_OVERRIDE_TTL_MS = 24 * 60 * 60 * 1000;
export const MAX_RPC_ID_LENGTH = 128;
const IDENT = /^[A-Za-z0-9._:-]{1,64}$/;
const TOKEN = /^[\x21-\x7e]{1,512}$/;

export interface OperationResult {
  status: number;
  /** `X-Blueprint-*` response headers (name -> value). */
  headers: Record<string, string>;
  /** `_prefix`-first JSON envelope. */
  body: string;
}

export const TOOL_NAMES = ["bp_get_contract", "bp_search_contracts", "bp_blast_radius", "bp_get_handle"] as const;
export type ToolName = (typeof TOOL_NAMES)[number];

const SUMMARY_MAX_BYTES = 2048;
const ZERO_SHA = `sha256:${"0".repeat(64)}`;
const HANDLE_PREFIX = "bp://handle/";
const CONTRACT_HANDLE_PREFIX = `${HANDLE_PREFIX}contract/`;
const MAX_BLAST_LISTED = 100;

type Args = Record<string, unknown>;

/* ------------------------------ helpers ------------------------------ */

export function clipUtf8(text: string, maxBytes: number): { text: string; clipped: boolean } {
  if (Buffer.byteLength(text, "utf8") <= maxBytes) return { text, clipped: false };
  let out = "";
  let bytes = 0;
  for (const ch of text) {
    const b = Buffer.byteLength(ch, "utf8");
    if (bytes + b > maxBytes) break;
    out += ch;
    bytes += b;
  }
  return { text: out, clipped: true };
}

function safeId(id: string): string {
  return clipUtf8(id.replace(/[^\x20-\x7e]/g, "?"), 200).text;
}

function splitHeader(header: string): [string, string] {
  const i = header.indexOf(": ");
  return [header.slice(0, i), header.slice(i + 2)];
}

function finish(status: number, env: CanonicalEnvelope, header: string | null): OperationResult {
  const headers: Record<string, string> = {};
  if (header) {
    const [k, v] = splitHeader(header);
    headers[k] = v;
  }
  return { status, headers, body: serializePrefixSafeEnvelope(env) };
}

function envelope(p: {
  cursor: OverlayCursor;
  sha?: string;
  ir?: string;
  state: TrustState;
  taint?: Iterable<string>;
  risks?: Iterable<string>;
  drift?: Iterable<string>;
  omitted?: number;
  header: string | null;
  summary: string;
  handles?: Record<string, string>;
}): CanonicalEnvelope {
  const clip = clipUtf8(p.summary, SUMMARY_MAX_BYTES);
  return {
    _prefix: {
      overlay_cursor: p.cursor,
      contract_sha256: p.sha ?? ZERO_SHA,
      ir_schema_version: p.ir ?? "0.0.0",
      freshness_state: p.state,
      taint_flags: [...new Set(p.taint ?? [])],
      non_omittable_risks: [...new Set(p.risks ?? [])] as CanonicalEnvelope["_prefix"]["non_omittable_risks"],
      drift_flags: [...new Set(p.drift ?? [])],
      omitted_sections_count: (p.omitted ?? 0) + (clip.clipped ? 1 : 0),
      retrieval_precedence: "CONFIRMED_FIRST",
      advisory_headers: p.header ? [p.header] : [],
    },
    summary: clip.text,
    handles: p.handles ?? Object.create(null),
  };
}

/** Fail-closed error envelope: `_prefix` first, freshness STALE, never an empty/clean answer. */
export function errorResult(deps: QueryPlaneDeps, status: number, code: string, detail: string, cursor?: OverlayCursor): OperationResult {
  const header = `X-Blueprint-Error: ${code}`;
  return finish(
    status,
    envelope({
      cursor: cursor ?? deps.retriever.overlay.getCursor(),
      state: "STALE",
      drift: [code],
      header,
      summary: `${code}: ${detail}`,
    }),
    header,
  );
}

function taintFlagsFor(state: TrustState, doc?: ContractDocument): string[] {
  const flags = [...(doc?.taint_flags ?? [])];
  if (state === "TAINTED_PENDING_REVERIFY") flags.push("TAINTED_PENDING_REVERIFY");
  return flags;
}

const BLOCK_GUIDANCE: Record<string, string> = {
  DISPUTED: "The contract is disputed; resolve the dispute before relying on it.",
  PROVISIONAL_HOLD: "The contract is on provisional hold pending source review.",
  STALE: "The contract is stale or superseded; fetch the replacement or re-ingest it.",
  TAINTED_PENDING_REVERIFY: "An upstream dependency was retracted; reverify this contract against its repaired dependencies.",
  CLOSURE_INCOMPLETE_UNVERIFIED: "The dependency closure is incomplete; complete and verify the closure before serving.",
  LEASE_EXPIRED_UNVERIFIED: "The verification lease expired; renew the lease by re-running verification.",
  RETRACTED_NO_REPLACEMENT: "The contract was retracted with no replacement; it can never be served or overridden.",
};

/* ------------------------------ argument parsing ------------------------------ */

export function parseSnapshotPin(raw: unknown): { ok: true; pin?: OverlayCursor } | { ok: false; detail: string } {
  if (raw === undefined || raw === null) return { ok: true };
  if (typeof raw !== "object" || Array.isArray(raw)) return { ok: false, detail: "snapshot must be an object" };
  const s = raw as Args;
  if (typeof s.overlay_epoch_uuid !== "string" || s.overlay_epoch_uuid.length === 0 || s.overlay_epoch_uuid.length > 128) {
    return { ok: false, detail: "snapshot.overlay_epoch_uuid must be a non-empty string" };
  }
  if (typeof s.logical_seq !== "number" || !Number.isSafeInteger(s.logical_seq) || s.logical_seq < 0) {
    return { ok: false, detail: "snapshot.logical_seq must be a non-negative safe integer" };
  }
  return { ok: true, pin: { overlay_epoch_uuid: s.overlay_epoch_uuid, logical_seq: s.logical_seq } };
}

/** Shared by HTTP and MCP: identical validation and error code (INVALID_OVERRIDE / 400). */
export function parseOverride(raw: unknown): { ok: true; override?: ParsedOverride } | { ok: false; detail: string } {
  if (raw === undefined || raw === null) return { ok: true };
  if (typeof raw !== "object" || Array.isArray(raw)) return { ok: false, detail: "override must be an object" };
  const o = raw as Args;
  for (const k of Object.keys(o)) {
    if (k !== "actor_id" && k !== "reason_code" && k !== "expires_at_ms" && k !== "token") return { ok: false, detail: "override has an unknown field" };
  }
  if (typeof o.actor_id !== "string" || !IDENT.test(o.actor_id)) return { ok: false, detail: "override.actor_id must match [A-Za-z0-9._:-]{1,64}" };
  if (typeof o.reason_code !== "string" || !IDENT.test(o.reason_code)) return { ok: false, detail: "override.reason_code must match [A-Za-z0-9._:-]{1,64}" };
  if (typeof o.expires_at_ms !== "number" || !Number.isSafeInteger(o.expires_at_ms) || o.expires_at_ms <= 0) {
    return { ok: false, detail: "override.expires_at_ms must be a positive safe integer" };
  }
  if (o.token !== undefined && (typeof o.token !== "string" || !TOKEN.test(o.token))) return { ok: false, detail: "override.token must be 1-512 printable ASCII chars" };
  return {
    ok: true,
    override: { actor_id: o.actor_id, reason_code: o.reason_code, expires_at_ms: o.expires_at_ms, ...(o.token !== undefined ? { token: o.token } : {}) },
  };
}

function digest(s: string): Buffer {
  return createHash("sha256").update(s, "utf8").digest();
}

/** Fail closed unless an audit sink AND an authenticator are configured and the override passes every check. */
function overrideAuthentic(deps: QueryPlaneDeps, o: ParsedOverride, nowMs: number): boolean {
  if (!deps.audit) return false;
  if (!deps.verifyOverride && !deps.overrideSecret) return false;
  const ttl = deps.maxOverrideTtlMs ?? DEFAULT_MAX_OVERRIDE_TTL_MS;
  if (o.expires_at_ms > nowMs + ttl) return false;
  if (deps.overrideSecret) {
    if (o.token === undefined || !timingSafeEqual(digest(o.token), digest(deps.overrideSecret))) return false;
  }
  if (deps.verifyOverride) {
    try {
      if (deps.verifyOverride(o) !== true) return false;
    } catch {
      return false;
    }
  }
  return true;
}

function asArgs(raw: unknown): Args | null {
  return raw !== null && typeof raw === "object" && !Array.isArray(raw) ? (raw as Args) : null;
}

/* ------------------------------ gate: pin + node + read contract ------------------------------ */

type Gate =
  | { done: OperationResult }
  | { done?: undefined; node: OverlayNode; doc: ContractDocument | undefined; cursor: OverlayCursor; pinned: boolean; header: string | null; overrideApplied: boolean; overrideRejected: boolean };

function gate(deps: QueryPlaneDeps, nodeId: string, pin: OverlayCursor | undefined, override: ParsedOverride | undefined, needDoc: boolean): Gate {
  const now = deps.nowMs ?? Date.now;
  const snap = resolveSnapshot(deps.retriever.overlay, pin);
  if (!snap.ok) return { done: errorResult(deps, 412, snap.code, snap.detail) };
  const node = deps.retriever.overlay.getNode(nodeId);
  if (!node) return { done: errorResult(deps, 404, "NODE_NOT_FOUND", `no overlay node ${safeId(nodeId)}`, snap.cursor) };
  if (snap.pinned && node.overlay_seq > snap.cursor.logical_seq) {
    return { done: errorResult(deps, 412, "SNAPSHOT_NODE_ADVANCED", `node ${safeId(nodeId)} changed after the pinned seq`, snap.cursor) };
  }
  const doc = deps.retriever.getDocument(nodeId);
  if (needDoc && !doc) return { done: errorResult(deps, 404, "NO_CONTRACT_DOCUMENT", `no contract document for ${safeId(nodeId)}`, snap.cursor) };

  const nowMs = now();
  const authorized: OverrideAuthorization | undefined =
    override && overrideAuthentic(deps, override, nowMs)
      ? { actor_id: override.actor_id, reason_code: override.reason_code, expires_at_ms: override.expires_at_ms }
      : undefined;
  const outcome = evaluateReadContract(node.state, authorized, nowMs);
  const overrideApplied = outcome.action !== "FAIL_CLOSED" && outcome.header?.startsWith("X-Blueprint-Override:") === true;
  const overrideRejected = override !== undefined && outcome.action === "FAIL_CLOSED";
  if (override && (overrideApplied || overrideRejected)) {
    deps.audit?.({
      kind: overrideApplied ? "GRANTED" : "REJECTED",
      node_id: nodeId,
      state: node.state,
      actor_id: override.actor_id,
      reason_code: override.reason_code,
      expires_at_ms: override.expires_at_ms,
      at_ms: nowMs,
    });
  }

  if (outcome.action === "FAIL_CLOSED") {
    const drift = [...(doc?.drift_flags ?? [])];
    if (snap.pinned) drift.push("SNAPSHOT_PINNED");
    if (overrideRejected) drift.push("OVERRIDE_REJECTED");
    const guidance = BLOCK_GUIDANCE[node.state] ?? "The contract is in a fail-closed state.";
    return {
      done: finish(
        409,
        envelope({
          cursor: snap.cursor,
          sha: node.canonical_sha256,
          ir: node.ir_schema_version,
          state: node.state,
          taint: taintFlagsFor(node.state, doc),
          risks: doc?.non_omittable_risks ?? [],
          drift,
          omitted: 1,
          header: outcome.header,
          summary: `BLOCKED ${node.state}: contract content withheld (fail closed). ${guidance} Node ${safeId(nodeId)} is not servable until it returns to FRESH, SUSPECTED or PENDING_SUPERSESSION.`,
        }),
        outcome.header,
      ),
    };
  }
  return { node, doc, cursor: snap.cursor, pinned: snap.pinned, header: outcome.header, overrideApplied, overrideRejected };
}

/* ------------------------------ operations ------------------------------ */

function contractHandle(id: string): string {
  return `${CONTRACT_HANDLE_PREFIX}${encodeURIComponent(id)}`;
}

function opGetContract(deps: QueryPlaneDeps, args: Args): OperationResult {
  const nodeId = args.node_id;
  if (typeof nodeId !== "string" || nodeId.length === 0 || nodeId.length > 512) {
    return errorResult(deps, 400, "INVALID_ARGUMENT", "node_id must be a non-empty string");
  }
  const snap = parseSnapshotPin(args.snapshot);
  if (!snap.ok) return errorResult(deps, 400, "INVALID_ARGUMENT", snap.detail);
  const ov = parseOverride(args.override);
  if (!ov.ok) return errorResult(deps, 400, "INVALID_OVERRIDE", ov.detail);

  const g = gate(deps, nodeId, snap.pin, ov.override, true);
  if (g.done) return g.done;
  const doc = g.doc!;
  const drift = [...(doc.drift_flags ?? [])];
  if (g.pinned) drift.push("SNAPSHOT_PINNED");
  if (g.overrideApplied) drift.push("OVERRIDE_APPLIED");
  return finish(
    200,
    envelope({
      cursor: g.cursor,
      sha: g.node.canonical_sha256,
      ir: g.node.ir_schema_version,
      state: g.node.state,
      taint: taintFlagsFor(g.node.state, doc),
      risks: doc.non_omittable_risks ?? [],
      drift,
      header: g.header,
      summary: doc.summary,
      handles: { ...(doc.handles ?? {}), self: contractHandle(nodeId) },
    }),
    g.header,
  );
}

const SEVERITY: TrustState[] = ["FRESH", "SUSPECTED", "PENDING_SUPERSESSION"];

function opSearch(deps: QueryPlaneDeps, args: Args): OperationResult {
  const query = args.query;
  if (typeof query !== "string" || query.trim().length === 0 || query.length > 1000) {
    return errorResult(deps, 400, "INVALID_ARGUMENT", "query must be a non-empty string of at most 1000 chars");
  }
  let limit = 10;
  if (args.limit !== undefined) {
    if (typeof args.limit !== "number" || !Number.isInteger(args.limit) || args.limit < 1 || args.limit > 50) {
      return errorResult(deps, 400, "INVALID_ARGUMENT", "limit must be an integer in 1..50");
    }
    limit = args.limit;
  }
  let queryVector: number[] | undefined;
  if (args.query_vector !== undefined) {
    const v = args.query_vector;
    if (!Array.isArray(v) || v.length === 0 || v.length > 4096 || !v.every((x) => typeof x === "number" && Number.isFinite(x))) {
      return errorResult(deps, 400, "INVALID_ARGUMENT", "query_vector must be 1..4096 finite numbers");
    }
    queryVector = v as number[];
  }
  const snap = parseSnapshotPin(args.snapshot);
  if (!snap.ok) return errorResult(deps, 400, "INVALID_ARGUMENT", snap.detail);

  const res = deps.retriever.search(query, {
    limit,
    ...(snap.pin ? { pin: snap.pin } : {}),
    ...(queryVector ? { queryVector } : {}),
  });
  if (!("hits" in res)) return errorResult(deps, res.code === "VECTOR_DIM_MISMATCH" ? 400 : 412, res.code, res.detail);

  let worst: TrustState = "FRESH";
  const taint = new Set<string>();
  const risks = new Set<string>();
  const drift = new Set<string>();
  const handles: Record<string, string> = Object.create(null);
  const lines: string[] = [];
  const shaInput: string[] = [];
  res.hits.forEach((h, i) => {
    const doc = deps.retriever.getDocument(h.node_id);
    if (SEVERITY.indexOf(h.state) > SEVERITY.indexOf(worst)) worst = h.state;
    for (const f of taintFlagsFor(h.state, doc)) taint.add(f);
    for (const r of doc?.non_omittable_risks ?? []) risks.add(r);
    for (const f of doc?.drift_flags ?? []) drift.add(f);
    handles[`r${String(i + 1).padStart(2, "0")}`] = contractHandle(h.node_id);
    lines.push(`${i + 1}. ${safeId(h.node_id)} ${h.is_confirmed ? "CONFIRMED" : "INFERRED"} ${h.state} rrf=${h.score.toFixed(6)}`);
    shaInput.push(`${h.node_id}:${h.node.canonical_sha256}`);
  });
  if (res.excluded_fail_closed > 0) drift.add("FAIL_CLOSED_EXCLUDED");
  if (res.excluded_after_pin > 0) drift.add("SNAPSHOT_EXCLUDED");
  if (snap.pin) drift.add("SNAPSHOT_PINNED");

  const outcome = evaluateReadContract(worst);
  if (outcome.action === "FAIL_CLOSED") return errorResult(deps, 500, "INTERNAL", "search produced an ineligible state");
  return finish(
    200,
    envelope({
      cursor: res.cursor,
      sha: `sha256:${createHash("sha256").update(shaInput.join("\n")).digest("hex")}`,
      ir: "1.0.0",
      state: worst,
      taint,
      risks,
      drift,
      omitted: res.excluded_fail_closed + res.excluded_after_pin,
      header: outcome.header,
      summary: lines.length > 0 ? lines.join("\n") : "no eligible results",
      handles,
    }),
    outcome.header,
  );
}

function opBlastRadius(deps: QueryPlaneDeps, args: Args): OperationResult {
  const nodeId = args.node_id;
  if (typeof nodeId !== "string" || nodeId.length === 0 || nodeId.length > 512) {
    return errorResult(deps, 400, "INVALID_ARGUMENT", "node_id must be a non-empty string");
  }
  let maxDepth = 3;
  if (args.max_depth !== undefined) {
    if (typeof args.max_depth !== "number" || !Number.isInteger(args.max_depth) || args.max_depth < 1 || args.max_depth > 8) {
      return errorResult(deps, 400, "INVALID_ARGUMENT", "max_depth must be an integer in 1..8");
    }
    maxDepth = args.max_depth;
  }
  const snap = parseSnapshotPin(args.snapshot);
  if (!snap.ok) return errorResult(deps, 400, "INVALID_ARGUMENT", snap.detail);

  // ONE cursor for the whole operation: the gate's cursor is reused as the effective pin for the traversal,
  // so any node that advanced past it (pinned or not) is a torn read and fails closed.
  const g = gate(deps, nodeId, snap.pin, undefined, false);
  if (g.done) return g.done;
  const res = deps.retriever.blastRadius(nodeId, { maxDepth, pin: g.cursor });
  if (!("dependents" in res)) return errorResult(deps, 412, res.code, res.detail, g.cursor);
  if (res.excluded_after_pin > 0) {
    return errorResult(deps, 412, "SNAPSHOT_NODE_ADVANCED", "a dependent node changed after the snapshot seq", g.cursor);
  }

  const taint = new Set(taintFlagsFor(g.node.state, g.doc));
  const risks = new Set<string>(g.doc?.non_omittable_risks ?? []);
  const drift = new Set<string>(g.doc?.drift_flags ?? []);
  const listed = res.dependents.slice(0, MAX_BLAST_LISTED);
  const handles: Record<string, string> = Object.create(null);
  const lines = [`blast radius of ${safeId(nodeId)} (semantic edges only; ${res.ignored_lexical_edges} lexical-only edges ignored)`];
  let dependentFailClosed = false;
  for (const d of res.dependents) {
    const doc = deps.retriever.getDocument(d.node_id);
    for (const r of doc?.non_omittable_risks ?? []) risks.add(r);
    for (const f of taintFlagsFor(d.state, doc)) taint.add(f);
    if (FAIL_CLOSED_STATES.has(d.state)) {
      dependentFailClosed = true;
      taint.add("DEPENDENT_FAIL_CLOSED");
      drift.add("DEPENDENT_FAIL_CLOSED");
      if (d.state === "CLOSURE_INCOMPLETE_UNVERIFIED") drift.add("DEPENDENT_CLOSURE_INCOMPLETE");
    }
  }
  let withheld = 0;
  for (const d of listed) {
    const noHandle = d.state === "CLOSURE_INCOMPLETE_UNVERIFIED" || d.state === "RETRACTED_NO_REPLACEMENT";
    if (noHandle) withheld += 1;
    else handles[d.node_id] = contractHandle(d.node_id);
    lines.push(`hop${d.hop} ${safeId(d.node_id)} ${d.state} via ${d.via_precision}${noHandle ? " (handle withheld, fail closed)" : ""}`);
  }
  if (res.ignored_lexical_edges > 0) drift.add("LEXICAL_EDGES_IGNORED");
  if (g.pinned) drift.add("SNAPSHOT_PINNED");
  // A fail-closed dependent must never sit under a clean prefix, even if the tail is truncated away.
  let state = g.node.state;
  let header = g.header;
  if (dependentFailClosed && !FAIL_CLOSED_STATES.has(state)) {
    state = "TAINTED_PENDING_REVERIFY";
    taint.add("TAINTED_PENDING_REVERIFY");
    header = header ?? `X-Blueprint-Trust: ${state}`;
  }
  return finish(
    200,
    envelope({
      cursor: g.cursor,
      sha: g.node.canonical_sha256,
      ir: g.node.ir_schema_version,
      state,
      taint,
      risks,
      drift,
      omitted: res.dependents.length - listed.length + withheld,
      header,
      summary: lines.join("\n"),
      handles,
    }),
    header,
  );
}

function opGetHandle(deps: QueryPlaneDeps, args: Args): OperationResult {
  const handle = args.handle;
  if (typeof handle !== "string" || !handle.startsWith(CONTRACT_HANDLE_PREFIX) || handle.length > 1024) {
    return errorResult(deps, 400, "INVALID_ARGUMENT", `handle must start with ${CONTRACT_HANDLE_PREFIX}`);
  }
  let nodeId: string;
  try {
    nodeId = decodeURIComponent(handle.slice(CONTRACT_HANDLE_PREFIX.length));
  } catch {
    return errorResult(deps, 400, "INVALID_ARGUMENT", "handle is not valid percent-encoding");
  }
  return opGetContract(deps, { ...args, node_id: nodeId });
}

export function runTool(deps: QueryPlaneDeps, name: string, rawArgs: unknown): OperationResult {
  const args = asArgs(rawArgs ?? {});
  if (!args) return errorResult(deps, 400, "INVALID_ARGUMENT", "arguments must be an object");
  try {
    switch (name) {
      case "bp_get_contract":
        return opGetContract(deps, args);
      case "bp_search_contracts":
        return opSearch(deps, args);
      case "bp_blast_radius":
        return opBlastRadius(deps, args);
      case "bp_get_handle":
        return opGetHandle(deps, args);
      default:
        return errorResult(deps, 400, "UNKNOWN_TOOL", `unknown tool ${safeId(name)}`);
    }
  } catch {
    return errorResult(deps, 500, "INTERNAL", "unexpected error; failing closed");
  }
}

/* ------------------------------ MCP JSON-RPC 2.0 ------------------------------ */

const SNAPSHOT_SCHEMA = {
  type: "object",
  properties: { overlay_epoch_uuid: { type: "string" }, logical_seq: { type: "integer", minimum: 0, maximum: Number.MAX_SAFE_INTEGER } },
  required: ["overlay_epoch_uuid", "logical_seq"],
  additionalProperties: false,
} as const;

const OVERRIDE_SCHEMA = {
  type: "object",
  properties: {
    actor_id: { type: "string", pattern: "^[A-Za-z0-9._:-]{1,64}$" },
    reason_code: { type: "string", pattern: "^[A-Za-z0-9._:-]{1,64}$" },
    expires_at_ms: { type: "integer", minimum: 1, maximum: Number.MAX_SAFE_INTEGER },
    token: { type: "string" },
  },
  required: ["actor_id", "reason_code", "expires_at_ms"],
  additionalProperties: false,
} as const;

export const MCP_TOOLS = [
  {
    name: "bp_get_contract",
    description: "Fetch a contract by node id. Fail-closed states return isError with the prefix-safe envelope; audited overrides never apply to RETRACTED_NO_REPLACEMENT.",
    inputSchema: {
      type: "object",
      properties: { node_id: { type: "string" }, snapshot: SNAPSHOT_SCHEMA, override: OVERRIDE_SCHEMA },
      required: ["node_id"],
      additionalProperties: false,
    },
  },
  {
    name: "bp_search_contracts",
    description: "Hybrid BM25 + vector + semantic-graph search fused with RRF (k=60); confirmed knowledge precedes inferred evidence.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string" },
        query_vector: { type: "array", items: { type: "number" } },
        limit: { type: "integer", minimum: 1, maximum: 50 },
        snapshot: SNAPSHOT_SCHEMA,
      },
      required: ["query"],
      additionalProperties: false,
    },
  },
  {
    name: "bp_blast_radius",
    description: "Semantic-only reverse-transitive blast radius; LEXICAL_CANDIDATE edges are never used.",
    inputSchema: {
      type: "object",
      properties: { node_id: { type: "string" }, max_depth: { type: "integer", minimum: 1, maximum: 8 }, snapshot: SNAPSHOT_SCHEMA },
      required: ["node_id"],
      additionalProperties: false,
    },
  },
  {
    name: "bp_get_handle",
    description: "Resolve a bp://handle/contract/<id> handle to its contract.",
    inputSchema: {
      type: "object",
      properties: { handle: { type: "string" }, snapshot: SNAPSHOT_SCHEMA, override: OVERRIDE_SCHEMA },
      required: ["handle"],
      additionalProperties: false,
    },
  },
] as const;

export interface McpHttpResult {
  status: number;
  body: string;
}

type RpcId = string | number | null;

function rpcError(id: RpcId, code: number, message: string, status = 200): McpHttpResult {
  return { status, body: JSON.stringify({ jsonrpc: "2.0", id, error: { code, message } }) };
}

/** Tool results put the `_prefix`-first envelope text first so tail truncation keeps it. */
export function toolCallResult(result: OperationResult): { content: Array<{ type: "text"; text: string }>; isError: boolean; _meta: { http_status: number; headers: Record<string, string> } } {
  return {
    content: [{ type: "text", text: result.body }],
    isError: result.status >= 400,
    _meta: { http_status: result.status, headers: result.headers },
  };
}

export const MCP_MAX_BODY_BYTES = 1_000_000;

export function handleMcpRequest(deps: QueryPlaneDeps, rawBody: string): McpHttpResult {
  if (Buffer.byteLength(rawBody, "utf8") > MCP_MAX_BODY_BYTES) return rpcError(null, -32600, "request too large", 413);
  let msg: unknown;
  try {
    msg = JSON.parse(rawBody);
  } catch {
    return rpcError(null, -32700, "parse error", 400);
  }
  const req = asArgs(msg);
  if (!req || req.jsonrpc !== "2.0" || typeof req.method !== "string") {
    return rpcError(null, -32600, "invalid request", 400);
  }
  const hasId = "id" in req;
  if (hasId && typeof req.id === "string" && req.id.length > MAX_RPC_ID_LENGTH) {
    return rpcError(null, -32600, "invalid request: id too long", 400);
  }
  const id = hasId && (typeof req.id === "string" || typeof req.id === "number") ? req.id : null;
  if (!hasId) return { status: 202, body: "" }; // notification

  switch (req.method) {
    case "initialize": {
      const params = asArgs(req.params) ?? {};
      const protocolVersion = typeof params.protocolVersion === "string" ? params.protocolVersion : "2025-06-18";
      return {
        status: 200,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id,
          result: {
            protocolVersion,
            capabilities: { tools: { listChanged: false } },
            serverInfo: { name: "blueprint-forge-query-plane", version: "0.1.0" },
          },
        }),
      };
    }
    case "ping":
      return { status: 200, body: JSON.stringify({ jsonrpc: "2.0", id, result: {} }) };
    case "tools/list":
      return { status: 200, body: JSON.stringify({ jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } }) };
    case "tools/call": {
      const params = asArgs(req.params);
      if (!params || typeof params.name !== "string") return rpcError(id, -32602, "tools/call requires params.name");
      const result = runTool(deps, params.name, params.arguments);
      // `result` is serialised first so the escaped envelope sits at the head of the body.
      return { status: 200, body: `{"jsonrpc":"2.0","id":${JSON.stringify(id)},"result":${JSON.stringify(toolCallResult(result))}}` };
    }
    default:
      return rpcError(id, -32601, `method not found: ${clipUtf8(req.method, 80).text}`);
  }
}
