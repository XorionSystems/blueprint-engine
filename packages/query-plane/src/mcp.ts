import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import type { OverlayCursor, OverlayNode, TrustState } from "../../overlay/src/types.ts";
import { FAIL_CLOSED_STATES } from "../../overlay/src/types.ts";
import { canonicalJson, sanitizeUntrustedText, sha256Hex, stripControlAndBidi } from "../../shared/src/canonical.ts";
import { evaluateReadContract, serializePrefixSafeEnvelope, validateEnvelopeJson, type CanonicalEnvelope, type OverrideAuthorization } from "./envelope.ts";
import { FactIndexSkewError, resolveSnapshot, type ContractDocument, type QueryRetrieverPort } from "./retriever.ts";

export interface OverrideAuditEvent {
  kind: "GRANTED" | "REJECTED";
  node_id: string;
  state: TrustState;
  actor_id: string;
  reason_code: string;
  expires_at_ms: number;
  nonce?: string;
  key_id?: string;
  at_ms: number;
}
export interface SessionTaintRecord {
  session_id: string;
  tainted_at_seq: number;
  overlay_epoch_uuid: string;
  reasons: string[];
}
export interface SessionTaintStore {
  getTaint(sessionId: string): Promise<SessionTaintRecord | null>;
  recordTaint(rec: SessionTaintRecord): Promise<SessionTaintRecord>;
}
export interface QueryPlaneDeps {
  retriever: QueryRetrieverPort;
  nowMs?: () => number;
  overrideKeys?: Readonly<Record<string, string>>;
  verifyOverride?: (override: ParsedOverride) => boolean | Promise<boolean>;
  maxOverrideTtlMs?: number;
  audit?: (event: OverrideAuditEvent) => void | Promise<void>;
  consumeOverrideNonce?: (nonce: string, event: OverrideAuditEvent) => Promise<"OK" | "REPLAY">;
  sessionSecret?: string;
  sessionTaintStore?: SessionTaintStore;
}
export interface ParsedOverride extends OverrideAuthorization {
  token?: string;
  nonce?: string;
  key_id?: string;
}
export interface OverrideTokenClaims {
  key_id: string;
  actor_id: string;
  method: string;
  path: string;
  node_id: string;
  overlay_epoch_uuid: string;
  reason_code: string;
  expires_at_ms: number;
  nonce: string;
}
export interface RequestContext {
  method?: string;
  path?: string;
  session_id?: string;
  ack_token?: string;
}
export interface OperationResult {
  status: number;
  headers: Record<string, string>;
  body: string;
}

export const DEFAULT_MAX_OVERRIDE_TTL_MS = 24 * 60 * 60 * 1000;
export const MAX_RPC_ID_LENGTH = 128;
export const MCP_MAX_BODY_BYTES = 1_000_000;
export const TOOL_NAMES = ["bp_get_contract", "bp_search_contracts", "bp_blast_radius", "bp_get_handle"] as const;
export type ToolName = (typeof TOOL_NAMES)[number];

const IDENT = /^[A-Za-z0-9._:-]{1,64}$/;
const TOKEN = /^[\x21-\x7e]{1,2048}$/;
const ZERO_SHA = `sha256:${"0".repeat(64)}`;
const CONTRACT_HANDLE_PREFIX = "bp://handle/contract/";
const FALLBACK_NONCES = new WeakMap<QueryPlaneDeps, Map<string, number>>();
type Args = Record<string, unknown>;

const hmacHex = (secret: string, data: string) => createHmac("sha256", secret).update(data, "utf8").digest("hex");
const safeEq = (a: string, b: string) => {
  const ab = Buffer.from(a, "utf8"), bb = Buffer.from(b, "utf8");
  return ab.length > 0 && ab.length === bb.length && timingSafeEqual(ab, bb);
};

/** S17-04: Mint HMAC-SHA256 override token bound to key, actor, method, path, node, epoch, reason, expiry, and single-use nonce. */
export function signOverrideToken(secret: string, claims: OverrideTokenClaims): string {
  const payload = Buffer.from(canonicalJson(claims), "utf8").toString("base64url");
  return `v1.${payload}.${hmacHex(secret, `bp-override-v1:${payload}`)}`;
}

export function verifyOverrideToken(
  keys: Readonly<Record<string, string>>,
  token: string,
  expected: { method: string; path: string; node_id: string; overlay_epoch_uuid: string; reason_code: string; expires_at_ms: number },
  nowMs: number,
  maxTtlMs: number,
): { ok: true; claims: OverrideTokenClaims } | { ok: false; reason: string } {
  const parts = token.split(".");
  if (parts.length !== 3 || parts[0] !== "v1") return { ok: false, reason: "MALFORMED_TOKEN" };
  let claims: OverrideTokenClaims;
  try {
    claims = JSON.parse(Buffer.from(parts[1]!, "base64url").toString("utf8")) as OverrideTokenClaims;
  } catch {
    return { ok: false, reason: "BAD_TOKEN_PAYLOAD" };
  }
  if (!claims || typeof claims !== "object" || Array.isArray(claims)) return { ok: false, reason: "BAD_TOKEN_PAYLOAD" };
  if (typeof claims.key_id !== "string" || !Object.hasOwn(keys, claims.key_id) || !keys[claims.key_id] || typeof claims.actor_id !== "string" || !IDENT.test(claims.actor_id) || typeof claims.nonce !== "string" || !IDENT.test(claims.nonce)) {
    return { ok: false, reason: "UNKNOWN_KEY_OR_CLAIMS" };
  }
  if (!safeEq(parts[2]!, hmacHex(keys[claims.key_id]!, `bp-override-v1:${parts[1]!}`))) return { ok: false, reason: "INVALID_HMAC" };
  if (claims.expires_at_ms <= nowMs || claims.expires_at_ms > nowMs + maxTtlMs) return { ok: false, reason: "EXPIRED_OR_EXCESSIVE_TTL" };
  if (claims.method !== expected.method || claims.path !== expected.path) return { ok: false, reason: "SCOPE_METHOD_PATH_MISMATCH" };
  if (claims.node_id !== expected.node_id || claims.overlay_epoch_uuid !== expected.overlay_epoch_uuid) return { ok: false, reason: "SCOPE_TARGET_MISMATCH" };
  if (claims.reason_code !== expected.reason_code || claims.expires_at_ms !== expected.expires_at_ms) return { ok: false, reason: "CLAIM_MISMATCH" };
  return { ok: true, claims };
}

/** W3E-11: HMAC-signed ack token surviving context compaction for tainted sessions. */
export const signSessionAckToken = (secret: string, rec: SessionTaintRecord) =>
  `ack1.${rec.tainted_at_seq}.${hmacHex(secret, `bp-session-ack-v1:${rec.session_id}|${rec.overlay_epoch_uuid}|${rec.tainted_at_seq}`)}`;
export const verifySessionAckToken = (secret: string, token: string | undefined, rec: SessionTaintRecord) =>
  token !== undefined && safeEq(token, signSessionAckToken(secret, rec));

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

const safeId = (id: string) => clipUtf8(stripControlAndBidi(id).replace(/[^\x20-\x7e]/g, "?"), 200).text;
const asArgs = (raw: unknown): Args | null => (raw !== null && typeof raw === "object" && !Array.isArray(raw) ? (raw as Args) : null);
const contractHandle = (id: string) => `${CONTRACT_HANDLE_PREFIX}${encodeURIComponent(id)}`;

function finish(status: number, env: CanonicalEnvelope, header: string | null, extraHeaders?: Record<string, string>): OperationResult {
  const headers: Record<string, string> = { ...(extraHeaders ?? {}) };
  if (header) {
    const i = header.indexOf(": ");
    headers[header.slice(0, i)] = header.slice(i + 2);
  }
  const body = serializePrefixSafeEnvelope(env);
  const v = validateEnvelopeJson(body);
  if (!v.ok) throw new Error(`ENVELOPE_SCHEMA_VIOLATION: ${v.errors.join(",")}`);
  return { status, headers, body };
}

function envelope(p: {
  cursor: OverlayCursor; sha?: string; ir?: string; state: TrustState; taint?: Iterable<string>;
  risks?: Iterable<string>; drift?: Iterable<string>; omitted?: number; header: string | null; summary: string; handles?: Record<string, string>;
}): CanonicalEnvelope {
  const san = sanitizeUntrustedText(p.summary);
  let anyRedacted = san.redacted;
  const safeHandles: Record<string, string> = Object.create(null);
  for (const [k, v] of Object.entries(p.handles ?? {})) {
    const sk = sanitizeUntrustedText(k, { redactPii: false }), sv = sanitizeUntrustedText(v);
    if (sk.redacted || sv.redacted) anyRedacted = true;
    safeHandles[sk.text] = sv.text;
  }
  const clip = clipUtf8(san.text, 2048);
  return {
    _prefix: {
      overlay_cursor: p.cursor, contract_sha256: p.sha ?? ZERO_SHA, ir_schema_version: p.ir ?? "0.0.0",
      freshness_state: p.state, taint_flags: [...new Set(p.taint ?? [])],
      non_omittable_risks: [...new Set(p.risks ?? [])] as CanonicalEnvelope["_prefix"]["non_omittable_risks"],
      drift_flags: [...new Set([...(p.drift ?? []), ...(anyRedacted ? ["CONTENT_SANITIZED"] : [])])],
      omitted_sections_count: (p.omitted ?? 0) + (clip.clipped ? 1 : 0),
      retrieval_precedence: "CONFIRMED_FIRST", advisory_headers: p.header ? [p.header] : [],
    },
    summary: clip.text,
    handles: safeHandles,
  };
}

export async function errorResult(
  deps: QueryPlaneDeps, status: number, code: string, detail: string, cursor?: OverlayCursor, extraHeaders?: Record<string, string>,
): Promise<OperationResult> {
  const header = `X-Blueprint-Error: ${code}`;
  const cur = cursor ?? (await deps.retriever.overlay.getCursor().catch(() => ({ overlay_epoch_uuid: "UNAVAILABLE", logical_seq: 0 })));
  return finish(status, envelope({ cursor: cur, state: "STALE", drift: [code], header, summary: `${code}: ${detail}` }), header, extraHeaders);
}

const taintFlagsFor = (state: TrustState, doc?: ContractDocument, node?: OverlayNode) => [
  ...(doc?.taint_flags ?? []), ...(node?.taint_flags ?? []), ...(state === "TAINTED_PENDING_REVERIFY" ? ["TAINTED_PENDING_REVERIFY"] : []),
];

const BLOCK_GUIDANCE: Record<string, string> = {
  DISPUTED: "Contract is disputed; resolve dispute before relying on it.",
  PROVISIONAL_HOLD: "Contract is on provisional hold pending source review.",
  STALE: "Contract is stale or superseded; fetch replacement or re-ingest.",
  TAINTED_PENDING_REVERIFY: "Upstream dependency was retracted; reverify against repaired dependencies.",
  CLOSURE_INCOMPLETE_UNVERIFIED: "Dependency closure incomplete; complete and verify before serving.",
  LEASE_EXPIRED_UNVERIFIED: "Verification lease expired; renew by re-running verification.",
  RETRACTED_NO_REPLACEMENT: "Contract retracted with no replacement; can never be served or overridden.",
};

export function parseSnapshotPin(raw: unknown): { ok: true; pin?: OverlayCursor } | { ok: false; detail: string } {
  if (raw === undefined || raw === null) return { ok: true };
  const s = asArgs(raw);
  if (!s) return { ok: false, detail: "snapshot must be an object" };
  if (Object.keys(s).some((k) => k !== "overlay_epoch_uuid" && k !== "logical_seq")) return { ok: false, detail: "snapshot has unknown field" };
  if (typeof s.overlay_epoch_uuid !== "string" || s.overlay_epoch_uuid.length === 0 || s.overlay_epoch_uuid.length > 128) return { ok: false, detail: "invalid snapshot.overlay_epoch_uuid" };
  if (typeof s.logical_seq !== "number" || !Number.isSafeInteger(s.logical_seq) || s.logical_seq < 0) return { ok: false, detail: "invalid snapshot.logical_seq" };
  return { ok: true, pin: { overlay_epoch_uuid: s.overlay_epoch_uuid, logical_seq: s.logical_seq } };
}

export function parseOverride(raw: unknown): { ok: true; override?: ParsedOverride } | { ok: false; detail: string } {
  if (raw === undefined || raw === null) return { ok: true };
  const o = asArgs(raw);
  if (!o) return { ok: false, detail: "override must be an object" };
  if (Object.keys(o).some((k) => k !== "actor_id" && k !== "reason_code" && k !== "expires_at_ms" && k !== "token")) return { ok: false, detail: "override has unknown field" };
  if (typeof o.actor_id !== "string" || !IDENT.test(o.actor_id) || typeof o.reason_code !== "string" || !IDENT.test(o.reason_code)) return { ok: false, detail: "invalid override actor_id/reason_code" };
  if (typeof o.expires_at_ms !== "number" || !Number.isSafeInteger(o.expires_at_ms) || o.expires_at_ms <= 0) return { ok: false, detail: "invalid override.expires_at_ms" };
  if (o.token !== undefined && (typeof o.token !== "string" || !TOKEN.test(o.token))) return { ok: false, detail: "invalid override.token" };
  return { ok: true, override: { actor_id: o.actor_id, reason_code: o.reason_code, expires_at_ms: o.expires_at_ms, ...(o.token !== undefined ? { token: o.token } : {}) } };
}

async function checkSessionTaintBefore(deps: QueryPlaneDeps, ctx: RequestContext, cursor: OverlayCursor): Promise<OperationResult | null> {
  if (!ctx.session_id || !deps.sessionSecret || !deps.sessionTaintStore) return null;
  const existing = await deps.sessionTaintStore.getTaint(ctx.session_id);
  if (!existing || verifySessionAckToken(deps.sessionSecret, ctx.ack_token, existing)) return null;
  return errorResult(deps, 409, "SESSION_TAINT_ACK_REQUIRED", `session ${safeId(ctx.session_id)} tainted at seq ${existing.tainted_at_seq}; present valid ack_token`, cursor, {
    "X-Blueprint-Session-Drift": `tainted; seq=${existing.tainted_at_seq}; epoch=${existing.overlay_epoch_uuid}`,
  });
}

async function applySessionTaintAfter(deps: QueryPlaneDeps, ctx: RequestContext, res: OperationResult, cursor: OverlayCursor, reasons: string[]): Promise<OperationResult> {
  if (!ctx.session_id || !deps.sessionSecret || !deps.sessionTaintStore || reasons.length === 0) return res;
  const saved = await deps.sessionTaintStore.recordTaint({ session_id: ctx.session_id, tainted_at_seq: cursor.logical_seq, overlay_epoch_uuid: cursor.overlay_epoch_uuid, reasons });
  return {
    ...res,
    headers: { ...res.headers, "X-Blueprint-Session-Drift": `tainted; seq=${saved.tainted_at_seq}; epoch=${saved.overlay_epoch_uuid}`, "X-Blueprint-Ack-Token": signSessionAckToken(deps.sessionSecret, saved) },
  };
}

type Gate =
  | { done: OperationResult; cursor: OverlayCursor; taintReasons: string[] }
  | { done?: undefined; node: OverlayNode; doc: ContractDocument | undefined; cursor: OverlayCursor; pinned: boolean; header: string | null; overrideApplied: boolean; taintReasons: string[] };

async function gate(deps: QueryPlaneDeps, nodeId: string, pin: OverlayCursor | undefined, override: ParsedOverride | undefined, needDoc: boolean, ctx: RequestContext): Promise<Gate> {
  const nowMs = (deps.nowMs ?? Date.now)();
  const snap = await resolveSnapshot(deps.retriever.overlay, pin);
  if (!snap.ok) {
    const cur = await deps.retriever.overlay.getCursor().catch(() => ({ overlay_epoch_uuid: "UNAVAILABLE", logical_seq: 0 }));
    return { done: await errorResult(deps, 412, snap.code, snap.detail, cur), cursor: cur, taintReasons: [snap.code] };
  }
  const sBlk = await checkSessionTaintBefore(deps, ctx, snap.cursor);
  if (sBlk) return { done: sBlk, cursor: snap.cursor, taintReasons: [] };

  const node = deps.retriever.resolveOverlayNode ? await deps.retriever.resolveOverlayNode(nodeId) : await deps.retriever.overlay.getNode(nodeId);
  if (!node) return { done: await errorResult(deps, 404, "NODE_NOT_FOUND", `no overlay node ${safeId(nodeId)}`, snap.cursor), cursor: snap.cursor, taintReasons: [] };
  if (snap.pinned && node.overlay_seq > snap.cursor.logical_seq) {
    return { done: await errorResult(deps, 412, "SNAPSHOT_NODE_ADVANCED", `node ${safeId(nodeId)} changed after pinned seq`, snap.cursor), cursor: snap.cursor, taintReasons: ["SNAPSHOT_NODE_ADVANCED"] };
  }
  let doc: ContractDocument | undefined;
  try {
    doc = (await deps.retriever.getDocuments([nodeId], { cursor: snap.cursor, liveSeq: snap.live_seq })).get(nodeId);
  } catch (e) {
    if (e instanceof FactIndexSkewError) {
      return { done: await errorResult(deps, 503, "FACT_INDEX_SKEW", e.message, snap.cursor), cursor: snap.cursor, taintReasons: ["FACT_INDEX_SKEW"] };
    }
    throw e;
  }
  if (needDoc && !doc) return { done: await errorResult(deps, 404, "NO_CONTRACT_DOCUMENT", `no contract document for ${safeId(nodeId)}`, snap.cursor), cursor: snap.cursor, taintReasons: [] };

  let authorized: OverrideAuthorization | undefined;
  let claims: OverrideTokenClaims | undefined;
  if (override && deps.audit && deps.overrideKeys && override.token) {
    const ver = verifyOverrideToken(
      deps.overrideKeys, override.token,
      { method: ctx.method ?? "MCP", path: ctx.path ?? "/mcp", node_id: nodeId, overlay_epoch_uuid: snap.cursor.overlay_epoch_uuid, reason_code: override.reason_code, expires_at_ms: override.expires_at_ms },
      nowMs, deps.maxOverrideTtlMs ?? DEFAULT_MAX_OVERRIDE_TTL_MS,
    );
    if (ver.ok) {
      const enriched: ParsedOverride = { ...override, actor_id: ver.claims.actor_id, nonce: ver.claims.nonce, key_id: ver.claims.key_id };
      let ok = true;
      if (deps.verifyOverride) {
        try { ok = (await deps.verifyOverride(enriched)) === true; } catch { ok = false; }
      }
      if (ok) {
        claims = ver.claims;
        authorized = { actor_id: ver.claims.actor_id, reason_code: ver.claims.reason_code, expires_at_ms: ver.claims.expires_at_ms };
      }
    }
  }

  const outcome = evaluateReadContract(node.state, authorized, nowMs, node.verdict);
  const overrideApplied = outcome.action !== "FAIL_CLOSED" && outcome.header?.startsWith("X-Blueprint-Override:") === true;
  const overrideRejected = override !== undefined && outcome.action === "FAIL_CLOSED";

  if (override && (overrideApplied || overrideRejected)) {
    const ev: OverrideAuditEvent = {
      kind: overrideApplied ? "GRANTED" : "REJECTED", node_id: nodeId, state: node.state,
      actor_id: claims?.actor_id ?? "UNAUTHENTICATED", reason_code: override.reason_code, expires_at_ms: override.expires_at_ms,
      ...(claims ? { nonce: claims.nonce, key_id: claims.key_id } : {}), at_ms: nowMs,
    };
    if (overrideApplied && claims) {
      let consumed: "OK" | "REPLAY";
      if (deps.consumeOverrideNonce) {
        try { consumed = await deps.consumeOverrideNonce(claims.nonce, ev); } catch {
          return { done: await errorResult(deps, 503, "AUDIT_SINK_UNAVAILABLE", "override nonce persistence failed", snap.cursor), cursor: snap.cursor, taintReasons: ["AUDIT_SINK_UNAVAILABLE"] };
        }
      } else {
        let seen = FALLBACK_NONCES.get(deps);
        if (!seen) { seen = new Map(); FALLBACK_NONCES.set(deps, seen); }
        for (const [k, exp] of seen) if (exp <= nowMs) seen.delete(k);
        if (seen.has(claims.nonce)) consumed = "REPLAY";
        else if (seen.size >= 10_000) return { done: await errorResult(deps, 503, "AUDIT_SINK_UNAVAILABLE", "fallback nonce cache saturated", snap.cursor), cursor: snap.cursor, taintReasons: ["AUDIT_SINK_UNAVAILABLE"] };
        else { seen.set(claims.nonce, claims.expires_at_ms); consumed = "OK"; }
      }
      if (consumed === "REPLAY") {
        await Promise.resolve(deps.audit?.({ ...ev, kind: "REJECTED" })).catch(() => {});
        return { done: await errorResult(deps, 409, "OVERRIDE_NONCE_REPLAYED", "override nonce already consumed", snap.cursor), cursor: snap.cursor, taintReasons: ["OVERRIDE_NONCE_REPLAYED"] };
      }
    }
    try { await deps.audit?.(ev); } catch {
      return { done: await errorResult(deps, 503, "AUDIT_SINK_UNAVAILABLE", "override audit sink failed", snap.cursor), cursor: snap.cursor, taintReasons: ["AUDIT_SINK_UNAVAILABLE"] };
    }
  }

  const risks = [...new Set([...(doc?.non_omittable_risks ?? []), ...(node.non_omittable_risks ?? [])])];
  const taintReasons = [...(FAIL_CLOSED_STATES.has(node.state) ? [`NODE_${node.state}`] : []), ...(risks.length > 0 ? [`RISKS:${risks.join(",")}`] : [])];

  if (outcome.action === "FAIL_CLOSED") {
    const drift = [...new Set([...(doc?.drift_flags ?? []), ...(node.drift_flags ?? [])])];
    if (snap.pinned) drift.push("SNAPSHOT_PINNED");
    if (overrideRejected) drift.push("OVERRIDE_REJECTED");
    return {
      done: finish(409, envelope({
        cursor: snap.cursor, sha: node.canonical_sha256, ir: node.ir_schema_version, state: node.state,
        taint: taintFlagsFor(node.state, doc, node), risks, drift, omitted: 1, header: outcome.header,
        summary: `BLOCKED ${node.state}: contract content withheld (fail closed). ${BLOCK_GUIDANCE[node.state] ?? "Fail-closed state."} Node ${safeId(nodeId)} is not servable.`,
      }), outcome.header),
      cursor: snap.cursor, taintReasons,
    };
  }
  return { node, doc, cursor: snap.cursor, pinned: snap.pinned, header: outcome.header, overrideApplied, taintReasons };
}

async function opGetContract(deps: QueryPlaneDeps, args: Args, ctx: RequestContext): Promise<OperationResult> {
  const nodeId = args.node_id;
  if (typeof nodeId !== "string" || nodeId.length === 0 || nodeId.length > 512) return errorResult(deps, 400, "INVALID_ARGUMENT", "node_id must be a non-empty string");
  const snap = parseSnapshotPin(args.snapshot);
  if (!snap.ok) return errorResult(deps, 400, "INVALID_ARGUMENT", snap.detail);
  const ov = parseOverride(args.override);
  if (!ov.ok) return errorResult(deps, 400, "INVALID_OVERRIDE", ov.detail);

  const g = await gate(deps, nodeId, snap.pin, ov.override, true, ctx);
  if (g.done) return applySessionTaintAfter(deps, ctx, g.done, g.cursor, g.taintReasons);
  const doc = g.doc!;
  const drift = [...new Set([...(doc.drift_flags ?? []), ...(g.node.drift_flags ?? [])]), ...(g.pinned ? ["SNAPSHOT_PINNED"] : []), ...(g.overrideApplied ? ["OVERRIDE_APPLIED"] : [])];
  const res = finish(200, envelope({
    cursor: g.cursor, sha: g.node.canonical_sha256, ir: g.node.ir_schema_version, state: g.node.state,
    taint: taintFlagsFor(g.node.state, doc, g.node), risks: [...(doc.non_omittable_risks ?? []), ...(g.node.non_omittable_risks ?? [])],
    drift, header: g.header, summary: doc.summary, handles: { ...(doc.handles ?? {}), self: contractHandle(nodeId) },
  }), g.header);
  return applySessionTaintAfter(deps, ctx, res, g.cursor, g.taintReasons);
}

const SEVERITY: TrustState[] = ["FRESH", "SUSPECTED", "PENDING_SUPERSESSION"];

async function opSearch(deps: QueryPlaneDeps, args: Args, ctx: RequestContext): Promise<OperationResult> {
  const query = args.query;
  if (typeof query !== "string" || query.trim().length === 0 || query.length > 1000) return errorResult(deps, 400, "INVALID_ARGUMENT", "invalid query");
  const limit = args.limit === undefined ? 10 : args.limit;
  if (typeof limit !== "number" || !Number.isInteger(limit) || limit < 1 || limit > 50) return errorResult(deps, 400, "INVALID_ARGUMENT", "limit must be 1..50");
  const snap = parseSnapshotPin(args.snapshot);
  if (!snap.ok) return errorResult(deps, 400, "INVALID_ARGUMENT", snap.detail);
  const sBlk = await checkSessionTaintBefore(deps, ctx, await deps.retriever.overlay.getCursor());
  if (sBlk) return sBlk;

  const res = await deps.retriever.search(query, { limit, ...(snap.pin ? { pin: snap.pin } : {}) });
  if (!("hits" in res)) return errorResult(deps, res.code === "FACT_INDEX_SKEW" ? 503 : 412, res.code, res.detail);
  const docs = await deps.retriever.getDocuments(res.hits.map((h) => h.node_id), { cursor: res.cursor });

  let worst: TrustState = "FRESH";
  const taint = new Set<string>(), risks = new Set<string>(), drift = new Set<string>();
  const handles: Record<string, string> = Object.create(null);
  const lines: string[] = [], shaInput: string[] = [];
  for (let i = 0; i < res.hits.length; i++) {
    const h = res.hits[i]!;
    const doc = docs.get(h.node_id);
    if (SEVERITY.indexOf(h.state) > SEVERITY.indexOf(worst)) worst = h.state;
    for (const f of taintFlagsFor(h.state, doc, h.node)) taint.add(f);
    for (const r of [...(doc?.non_omittable_risks ?? []), ...(h.node.non_omittable_risks ?? [])]) risks.add(r);
    for (const f of [...(doc?.drift_flags ?? []), ...(h.node.drift_flags ?? [])]) drift.add(f);
    handles[`r${String(i + 1).padStart(2, "0")}`] = contractHandle(h.node_id);
    lines.push(`${i + 1}. ${safeId(h.node_id)} ${h.is_confirmed ? "CONFIRMED" : "INFERRED"} ${h.state} rrf=${h.score.toFixed(6)}`);
    shaInput.push(`${h.node_id}:${h.node.canonical_sha256}`);
  }
  if (res.excluded_fail_closed > 0) drift.add("FAIL_CLOSED_EXCLUDED");
  if (res.excluded_after_pin > 0) drift.add("SNAPSHOT_EXCLUDED");
  if (snap.pin) drift.add("SNAPSHOT_PINNED");
  const outcome = evaluateReadContract(worst);
  if (outcome.action === "FAIL_CLOSED") return errorResult(deps, 500, "INTERNAL", "search produced ineligible state");
  const out = finish(200, envelope({
    cursor: res.cursor, sha: `sha256:${createHash("sha256").update(shaInput.join("\n")).digest("hex")}`, ir: "1.0.0",
    state: worst, taint, risks, drift, omitted: res.excluded_fail_closed + res.excluded_after_pin, header: outcome.header,
    summary: lines.length > 0 ? lines.join("\n") : "no eligible results", handles,
  }), outcome.header);
  return applySessionTaintAfter(deps, ctx, out, res.cursor, [...(risks.size > 0 ? [`RISKS:${[...risks].join(",")}`] : []), ...(res.excluded_fail_closed > 0 ? ["FAIL_CLOSED_EXCLUDED"] : [])]);
}

async function opBlastRadius(deps: QueryPlaneDeps, args: Args, ctx: RequestContext): Promise<OperationResult> {
  const nodeId = args.node_id;
  if (typeof nodeId !== "string" || nodeId.length === 0 || nodeId.length > 512) return errorResult(deps, 400, "INVALID_ARGUMENT", "invalid node_id");
  const maxDepth = args.max_depth === undefined ? 3 : args.max_depth;
  if (typeof maxDepth !== "number" || !Number.isInteger(maxDepth) || maxDepth < 1 || maxDepth > 8) return errorResult(deps, 400, "INVALID_ARGUMENT", "max_depth must be 1..8");
  const snap = parseSnapshotPin(args.snapshot);
  if (!snap.ok) return errorResult(deps, 400, "INVALID_ARGUMENT", snap.detail);

  const g = await gate(deps, nodeId, snap.pin, undefined, true, ctx);
  if (g.done) return applySessionTaintAfter(deps, ctx, g.done, g.cursor, g.taintReasons);
  const res = await deps.retriever.blastRadius(nodeId, { maxDepth, pin: g.cursor });
  if (!("dependents" in res)) return errorResult(deps, res.code === "FACT_INDEX_SKEW" ? 503 : 412, res.code, res.detail, g.cursor);
  if (res.excluded_after_pin > 0) return errorResult(deps, 412, "SNAPSHOT_NODE_ADVANCED", "dependent changed after snapshot seq", g.cursor);

  const taint = new Set(taintFlagsFor(g.node.state, g.doc, g.node));
  const risks = new Set<string>([...(g.doc?.non_omittable_risks ?? []), ...(g.node.non_omittable_risks ?? [])]);
  const drift = new Set<string>([...(g.doc?.drift_flags ?? []), ...(g.node.drift_flags ?? [])]);
  const listed = res.dependents.slice(0, 100);
  const handles: Record<string, string> = Object.create(null);
  const lines = [`blast radius of ${safeId(nodeId)} (semantic edges only; ${res.ignored_lexical_edges} lexical-only edges ignored)`];
  let depFailClosed = false;
  const depDocs = await deps.retriever.getDocuments(res.dependents.map((d) => d.node_id), { cursor: g.cursor });
  for (const d of res.dependents) {
    const doc = depDocs.get(d.node_id);
    for (const r of doc?.non_omittable_risks ?? []) risks.add(r);
    for (const f of taintFlagsFor(d.state, doc)) taint.add(f);
    if (FAIL_CLOSED_STATES.has(d.state)) {
      depFailClosed = true;
      taint.add("DEPENDENT_FAIL_CLOSED");
      drift.add("DEPENDENT_FAIL_CLOSED");
      if (d.state === "CLOSURE_INCOMPLETE_UNVERIFIED") drift.add("DEPENDENT_CLOSURE_INCOMPLETE");
    }
  }
  let withheld = 0;
  for (const d of listed) {
    const noHandle = d.state === "CLOSURE_INCOMPLETE_UNVERIFIED" || d.state === "RETRACTED_NO_REPLACEMENT";
    if (noHandle) withheld++;
    else handles[d.node_id] = contractHandle(d.node_id);
    lines.push(`hop${d.hop} ${safeId(d.node_id)} ${d.state} via ${d.via_precision}${noHandle ? " (handle withheld, fail closed)" : ""}`);
  }
  if (res.ignored_lexical_edges > 0) drift.add("LEXICAL_EDGES_IGNORED");
  if (g.pinned) drift.add("SNAPSHOT_PINNED");
  let state = g.node.state;
  let header = g.header;
  if (depFailClosed && !FAIL_CLOSED_STATES.has(state)) {
    state = "TAINTED_PENDING_REVERIFY";
    taint.add(state);
    header = header ?? `X-Blueprint-Trust: ${state}`;
  }
  const out = finish(200, envelope({
    cursor: g.cursor, sha: g.node.canonical_sha256, ir: g.node.ir_schema_version, state, taint, risks, drift,
    omitted: res.dependents.length - listed.length + withheld, header, summary: lines.join("\n"), handles,
  }), header);
  return applySessionTaintAfter(deps, ctx, out, g.cursor, [...g.taintReasons, ...(depFailClosed ? ["DEPENDENT_FAIL_CLOSED"] : [])]);
}

async function opGetHandle(deps: QueryPlaneDeps, args: Args, ctx: RequestContext): Promise<OperationResult> {
  const handle = args.handle;
  if (typeof handle !== "string" || !handle.startsWith(CONTRACT_HANDLE_PREFIX) || handle.length > 1024) {
    return errorResult(deps, 400, "INVALID_ARGUMENT", `handle must start with ${CONTRACT_HANDLE_PREFIX}`);
  }
  try {
    return opGetContract(deps, { ...args, node_id: decodeURIComponent(handle.slice(CONTRACT_HANDLE_PREFIX.length)) }, ctx);
  } catch {
    return errorResult(deps, 400, "INVALID_ARGUMENT", "handle is not valid percent-encoding");
  }
}

export async function runTool(deps: QueryPlaneDeps, name: string, rawArgs: unknown, ctx: RequestContext = {}): Promise<OperationResult> {
  const args = asArgs(rawArgs ?? {});
  if (!args) return errorResult(deps, 400, "INVALID_ARGUMENT", "arguments must be an object");
  if (args.session_id !== undefined && typeof args.session_id !== "string") return errorResult(deps, 400, "INVALID_ARGUMENT", "session_id must be a string");
  if (args.ack_token !== undefined && typeof args.ack_token !== "string") return errorResult(deps, 400, "INVALID_ARGUMENT", "ack_token must be a string");
  const rawSid = ctx.session_id ?? (typeof args.session_id === "string" ? args.session_id : undefined);
  if (rawSid !== undefined && !IDENT.test(rawSid)) return errorResult(deps, 400, "INVALID_ARGUMENT", "invalid session_id");
  const reqCtx: RequestContext = {
    method: ctx.method ?? "MCP", path: ctx.path ?? "/mcp",
    session_id: rawSid,
    ack_token: ctx.ack_token ?? (typeof args.ack_token === "string" ? args.ack_token : undefined),
  };
  const props = MCP_TOOLS.find((t) => t.name === name)?.inputSchema.properties;
  const unknownArg = props ? Object.keys(args).find((k) => !Object.hasOwn(props, k)) : undefined;
  if (unknownArg !== undefined) return errorResult(deps, 400, "INVALID_ARGUMENT", `unknown argument ${safeId(unknownArg)}`);
  try {
    if (name === "bp_get_contract") return await opGetContract(deps, args, reqCtx);
    if (name === "bp_search_contracts") return await opSearch(deps, args, reqCtx);
    if (name === "bp_blast_radius") return await opBlastRadius(deps, args, reqCtx);
    if (name === "bp_get_handle") return await opGetHandle(deps, args, reqCtx);
    return await errorResult(deps, 400, "UNKNOWN_TOOL", `unknown tool ${safeId(name)}`);
  } catch (e) {
    if (e instanceof FactIndexSkewError) return errorResult(deps, 503, "FACT_INDEX_SKEW", e.message);
    return errorResult(deps, 500, "INTERNAL", "unexpected error; failing closed");
  }
}

const SNAPSHOT_SCHEMA = { type: "object", properties: { overlay_epoch_uuid: { type: "string" }, logical_seq: { type: "integer", minimum: 0, maximum: Number.MAX_SAFE_INTEGER } }, required: ["overlay_epoch_uuid", "logical_seq"], additionalProperties: false } as const;
const OVERRIDE_SCHEMA = { type: "object", properties: { actor_id: { type: "string", pattern: "^[A-Za-z0-9._:-]{1,64}$" }, reason_code: { type: "string", pattern: "^[A-Za-z0-9._:-]{1,64}$" }, expires_at_ms: { type: "integer", minimum: 1, maximum: Number.MAX_SAFE_INTEGER }, token: { type: "string" } }, required: ["actor_id", "reason_code", "expires_at_ms"], additionalProperties: false } as const;

export const MCP_TOOLS = Object.freeze([
  Object.freeze({ name: "bp_get_contract", description: "Fetch a code contract by ID. Unverified or withdrawn contracts fail closed; overrides never apply to permanently withdrawn contracts.", inputSchema: { type: "object", properties: { node_id: { type: "string" }, snapshot: SNAPSHOT_SCHEMA, override: OVERRIDE_SCHEMA, session_id: { type: "string" }, ack_token: { type: "string" } }, required: ["node_id"], additionalProperties: false } }),
  Object.freeze({ name: "bp_search_contracts", description: "Hybrid keyword, exact-identifier, and code-link search; confirmed links always rank ahead of inferred matches.", inputSchema: { type: "object", properties: { query: { type: "string" }, limit: { type: "integer", minimum: 1, maximum: 50 }, snapshot: SNAPSHOT_SCHEMA, session_id: { type: "string" }, ack_token: { type: "string" } }, required: ["query"], additionalProperties: false } }),
  Object.freeze({ name: "bp_blast_radius", description: "Reverse-transitive change impact using verified code links only; text-only keyword matches are never traversed.", inputSchema: { type: "object", properties: { node_id: { type: "string" }, max_depth: { type: "integer", minimum: 1, maximum: 8 }, snapshot: SNAPSHOT_SCHEMA, session_id: { type: "string" }, ack_token: { type: "string" } }, required: ["node_id"], additionalProperties: false } }),
  Object.freeze({ name: "bp_get_handle", description: "Resolve a bp://handle/contract/<id> handle to its contract.", inputSchema: { type: "object", properties: { handle: { type: "string" }, snapshot: SNAPSHOT_SCHEMA, override: OVERRIDE_SCHEMA, session_id: { type: "string" }, ack_token: { type: "string" } }, required: ["handle"], additionalProperties: false } }),
] as const);

export const MCP_TOOLS_SHA256 = sha256Hex(canonicalJson(MCP_TOOLS));
export const verifyMcpToolsPin = (expectedSha = MCP_TOOLS_SHA256) => sha256Hex(canonicalJson(MCP_TOOLS)) === expectedSha;

export const SUPPORTED_MCP_PROTOCOL_VERSIONS = ["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"] as const;
export type SupportedMcpProtocolVersion = (typeof SUPPORTED_MCP_PROTOCOL_VERSIONS)[number];
const SUPPORTED_MCP_SET: ReadonlySet<string> = new Set(SUPPORTED_MCP_PROTOCOL_VERSIONS);
/** LIVE-G2: Strict allowlist negotiation — never echoes arbitrary client protocolVersion strings. */
export function negotiateMcpProtocolVersion(requested: unknown): SupportedMcpProtocolVersion {
  return typeof requested === "string" && SUPPORTED_MCP_SET.has(requested)
    ? (requested as SupportedMcpProtocolVersion)
    : SUPPORTED_MCP_PROTOCOL_VERSIONS[0];
}

export interface McpHttpResult { status: number; body: string; }
const rpcError = (id: string | number | null, code: number, message: string, status = 200): McpHttpResult => ({
  status, body: JSON.stringify({ jsonrpc: "2.0", id, error: { code, message } }),
});
export const toolCallResult = (result: OperationResult) => ({
  content: [{ type: "text" as const, text: result.body }], isError: result.status >= 400, _meta: { http_status: result.status, headers: result.headers, untrusted_data: true as const },
});

export async function handleMcpRequest(deps: QueryPlaneDeps, rawBody: string, ctx: RequestContext = {}): Promise<McpHttpResult> {
  if (Buffer.byteLength(rawBody, "utf8") > MCP_MAX_BODY_BYTES) return rpcError(null, -32600, "request too large", 413);
  let msg: unknown;
  try { msg = JSON.parse(rawBody); } catch { return rpcError(null, -32700, "parse error", 400); }
  const req = asArgs(msg);
  if (!req || req.jsonrpc !== "2.0" || typeof req.method !== "string") return rpcError(null, -32600, "invalid request", 400);
  const hasId = "id" in req;
  if (hasId && typeof req.id === "string" && req.id.length > MAX_RPC_ID_LENGTH) return rpcError(null, -32600, "invalid request: id too long", 400);
  const id = hasId && (typeof req.id === "string" || typeof req.id === "number") ? req.id : null;
  if (!hasId) return { status: 202, body: "" };

  if (req.method === "initialize") {
    const params = asArgs(req.params) ?? {};
    return { status: 200, body: JSON.stringify({ jsonrpc: "2.0", id, result: { protocolVersion: negotiateMcpProtocolVersion(params.protocolVersion), capabilities: { tools: { listChanged: false } }, serverInfo: { name: "blueprint-engine-query-plane", version: "0.2.0", tools_sha256: MCP_TOOLS_SHA256 } } }) };
  }
  if (req.method === "ping") return { status: 200, body: JSON.stringify({ jsonrpc: "2.0", id, result: {} }) };
  if (req.method === "tools/list") {
    return verifyMcpToolsPin() ? { status: 200, body: JSON.stringify({ jsonrpc: "2.0", id, result: { tools: MCP_TOOLS, tools_sha256: MCP_TOOLS_SHA256 } }) } : rpcError(id, -32603, "MCP_TOOLS_PIN_MISMATCH", 500);
  }
  if (req.method === "tools/call") {
    if (!verifyMcpToolsPin()) return rpcError(id, -32603, "MCP_TOOLS_PIN_MISMATCH", 500);
    const params = asArgs(req.params);
    if (!params || typeof params.name !== "string") return rpcError(id, -32602, "tools/call requires params.name");
    const result = await runTool(deps, params.name, params.arguments, { ...ctx, method: "MCP", path: "/mcp" });
    return { status: 200, body: `{"jsonrpc":"2.0","id":${JSON.stringify(id)},"result":${JSON.stringify(toolCallResult(result))}}` };
  }
  return rpcError(id, -32601, `method not found: ${clipUtf8(req.method, 80).text}`);
}
