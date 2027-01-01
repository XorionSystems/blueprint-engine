import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { dlopen, FFIType } from "bun:ffi";
import { closeSync, constants as FS, existsSync, fstatSync, lstatSync, openSync, readFileSync, readlinkSync, readSync, realpathSync } from "node:fs";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import type { OverlayCursor, OverlayNode, TrustState } from "../../overlay/src/types.ts";
import { FAIL_CLOSED_STATES } from "../../overlay/src/types.ts";
import { canonicalJson, sanitizeUntrustedText, sha256Hex, stripControlAndBidi } from "../../shared/src/canonical.ts";
import { evaluateIsolationGate, evaluateNonPassReceipt, getReadContractAction } from "../../shared/src/receipt-policy.ts";
import { scrubLiteral } from "../../shared/src/redact.ts";
import { evaluateReadContract, fitEnvelope, formatVisceralRiskSummary, validateEnvelopeJson, type CanonicalEnvelope, type OverrideAuthorization } from "./envelope.ts";
import { formatCheckRolloutMcpResult, rolloutFromSpecs } from "../../forge/truth1-static/boundary-compat.ts";
import { evaluateContractPacks, formatCheckPacksMcpResult } from "../../forge/truth1-static/contract-packs.ts";
import { handleBrief, handleCheckRun, handleGetRun, handleStartRun } from "../../run/src/index.ts";
import { STAGES, type Stage } from "../../run/src/manifest.ts";
import { FactIndexSkewError, resolveSnapshot, type ContractDocument, type QueryRetrieverPort } from "./retriever.ts";

export interface OverrideAuditEvent { kind: "GRANTED" | "REJECTED"; node_id: string; state: TrustState; actor_id: string; reason_code: string; expires_at_ms: number; nonce?: string; key_id?: string; at_ms: number; }
export interface SessionTaintRecord { session_id: string; tainted_at_seq: number; /** monotonic ledger row seq of the SESSION_TAINT event; bound into the ack token */ taint_event_seq?: number; /** caller acked the previous taint: never dedupe */ force_new?: boolean; overlay_epoch_uuid: string; reasons: string[]; }
export interface SessionTaintStore { getTaint(sessionId: string): Promise<SessionTaintRecord | null>; recordTaint(rec: SessionTaintRecord): Promise<SessionTaintRecord>; }
export interface QueryPlaneDeps {
  retriever: QueryRetrieverPort; nowMs?: () => number; overrideKeys?: Readonly<Record<string, string>>;
  verifyOverride?: (override: ParsedOverride) => boolean | Promise<boolean>; maxOverrideTtlMs?: number;
  audit?: (event: OverrideAuditEvent) => void | Promise<void>;
  consumeOverrideNonce?: (nonce: string, event: OverrideAuditEvent) => Promise<"OK" | "REPLAY">;
  sessionSecret?: string; sessionTaintStore?: SessionTaintStore;
  repoRoot?: string; planTests?: (changedFiles: string[]) => TestPlan; fallbackNonceMax?: number; listNodeIds?: () => Promise<string[]>;
}
/** Injected (layering: query-plane may not import ingest); wire `(f) => planImpactedTests(f, graph)`. */
export interface TestPlan { changed_files: string[]; impacted_files: string[]; selected_tests: string[]; full_suite_required: boolean; fallback_reasons: string[]; plan_sha256: string; }
export interface ParsedOverride extends OverrideAuthorization { token?: string; nonce?: string; key_id?: string; }
export interface OverrideTokenClaims { key_id: string; actor_id: string; method: string; path: string; node_id: string; overlay_epoch_uuid: string; reason_code: string; expires_at_ms: number; nonce: string; }
export interface RequestContext { method?: string; path?: string; session_id?: string; ack_token?: string; caller?: string; allow_stale?: boolean; tier?: string; }
export interface OperationResult { status: number; headers: Record<string, string>; body: string; env?: CanonicalEnvelope; meta?: Record<string, unknown>; }

export const DEFAULT_MAX_OVERRIDE_TTL_MS = 24 * 60 * 60 * 1000;
export const MAX_RPC_ID_LENGTH = 128;
export const MCP_MAX_BODY_BYTES = 1_000_000;

const IDENT = /^[A-Za-z0-9._:-]{1,64}$/, TOKEN = /^[\x21-\x7e]{1,2048}$/, ZERO_SHA = `sha256:${"0".repeat(64)}`, CONTRACT_HANDLE_PREFIX = "bp://handle/contract/";
const FALLBACK_NONCES = new WeakMap<QueryPlaneDeps, Map<string, number>>(), NONCE_WARNED = new WeakSet<QueryPlaneDeps>();
type Args = Record<string, unknown>;

const hmacHex = (secret: string, data: string) => createHmac("sha256", secret).update(data, "utf8").digest("hex");
const safeEq = (a: string, b: string) => { const ab = Buffer.from(a, "utf8"), bb = Buffer.from(b, "utf8"); return ab.length > 0 && ab.length === bb.length && timingSafeEqual(ab, bb); };

export function signOverrideToken(secret: string, claims: OverrideTokenClaims): string {
  const payload = Buffer.from(canonicalJson(claims), "utf8").toString("base64url");
  return `v1.${payload}.${hmacHex(secret, `bp-override-v1:${payload}`)}`;
}

export function verifyOverrideToken(
  keys: Readonly<Record<string, string>>, token: string,
  expected: { method: string; path: string; node_id: string; overlay_epoch_uuid: string; reason_code: string; expires_at_ms: number },
  nowMs: number, maxTtlMs: number,
): { ok: true; claims: OverrideTokenClaims } | { ok: false; reason: string } {
  const parts = token.split(".");
  if (parts.length !== 3 || parts[0] !== "v1") return { ok: false, reason: "MALFORMED_TOKEN" };
  let claims: OverrideTokenClaims;
  try { claims = JSON.parse(Buffer.from(parts[1]!, "base64url").toString("utf8")) as OverrideTokenClaims; } catch { return { ok: false, reason: "BAD_TOKEN_PAYLOAD" }; }
  if (!claims || typeof claims !== "object" || Array.isArray(claims)) return { ok: false, reason: "BAD_TOKEN_PAYLOAD" };
  if (typeof claims.key_id !== "string" || !Object.hasOwn(keys, claims.key_id) || !keys[claims.key_id] || typeof claims.actor_id !== "string" || !IDENT.test(claims.actor_id) || typeof claims.nonce !== "string" || !IDENT.test(claims.nonce)) return { ok: false, reason: "UNKNOWN_KEY_OR_CLAIMS" };
  if (!safeEq(parts[2]!, hmacHex(keys[claims.key_id]!, `bp-override-v1:${parts[1]!}`))) return { ok: false, reason: "INVALID_HMAC" };
  if (claims.expires_at_ms <= nowMs || claims.expires_at_ms > nowMs + maxTtlMs) return { ok: false, reason: "EXPIRED_OR_EXCESSIVE_TTL" };
  if (claims.method !== expected.method || claims.path !== expected.path) return { ok: false, reason: "SCOPE_METHOD_PATH_MISMATCH" };
  if (claims.node_id !== expected.node_id || claims.overlay_epoch_uuid !== expected.overlay_epoch_uuid) return { ok: false, reason: "SCOPE_TARGET_MISMATCH" };
  if (claims.reason_code !== expected.reason_code || claims.expires_at_ms !== expected.expires_at_ms) return { ok: false, reason: "CLAIM_MISMATCH" };
  return { ok: true, claims };
}

export const signSessionAckToken = (secret: string, rec: SessionTaintRecord) =>
  `ack1.${rec.tainted_at_seq}.${hmacHex(secret, `bp-session-ack-v1:${rec.session_id}|${rec.overlay_epoch_uuid}|${rec.tainted_at_seq}|${rec.taint_event_seq ?? 0}`)}`;
export const verifySessionAckToken = (secret: string, token: string | undefined, rec: SessionTaintRecord) =>
  token !== undefined && safeEq(token, signSessionAckToken(secret, rec));

export function clipUtf8(text: string, maxBytes: number): { text: string; clipped: boolean } {
  if (Buffer.byteLength(text, "utf8") <= maxBytes) return { text, clipped: false };
  let out = "", bytes = 0;
  for (const ch of text) { const b = Buffer.byteLength(ch, "utf8"); if (bytes + b > maxBytes) break; out += ch; bytes += b; }
  return { text: out, clipped: true };
}

const safeId = (id: string) => clipUtf8(stripControlAndBidi(id).replace(/[^\x20-\x7e]/g, "?"), 200).text;
const asArgs = (raw: unknown): Args | null => (raw !== null && typeof raw === "object" && !Array.isArray(raw) ? (raw as Args) : null);
const contractHandle = (id: string) => `${CONTRACT_HANDLE_PREFIX}${encodeURIComponent(id)}`;

function finish(status: number, env: CanonicalEnvelope, header: string | null, extraHeaders?: Record<string, string>): OperationResult {
  const headers: Record<string, string> = { ...(extraHeaders ?? {}) };
  if (header) { const i = header.indexOf(": "); headers[header.slice(0, i)] = header.slice(i + 2); }
  const { json: body, ledger } = fitEnvelope(env), v = validateEnvelopeJson(body);
  if (!v.ok) throw new Error(`ENVELOPE_SCHEMA_VIOLATION: ${v.errors.join(",")}`);
  return { status, headers, body, env, meta: { ...ledger } };
}

function envelope(p: { cursor: OverlayCursor; sha?: string; ir?: string; state: TrustState; taint?: Iterable<string>; risks?: Iterable<string>; drift?: Iterable<string>; omitted?: number; header: string | null; summary: string; handles?: Record<string, string> }): CanonicalEnvelope {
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
      overlay_cursor: p.cursor, contract_sha256: p.sha ?? ZERO_SHA, ir_schema_version: p.ir ?? "0.0.0", freshness_state: p.state,
      taint_flags: [...new Set(p.taint ?? [])], non_omittable_risks: [...new Set(p.risks ?? [])] as CanonicalEnvelope["_prefix"]["non_omittable_risks"],
      drift_flags: [...new Set([...(p.drift ?? []), ...(anyRedacted ? ["CONTENT_SANITIZED"] : [])])],
      omitted_sections_count: (p.omitted ?? 0) + (clip.clipped ? 1 : 0), retrieval_precedence: "CONFIRMED_FIRST", advisory_headers: p.header ? [p.header] : [],
    },
    summary: clip.text, handles: safeHandles,
  };
}

export async function errorResult(deps: QueryPlaneDeps, status: number, code: string, detail: string, cursor?: OverlayCursor, extraHeaders?: Record<string, string>): Promise<OperationResult> {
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
  if (typeof s.overlay_epoch_uuid !== "string" || !s.overlay_epoch_uuid || s.overlay_epoch_uuid.length > 128) return { ok: false, detail: "invalid snapshot.overlay_epoch_uuid" };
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

/** `allow_stale: true` opt-in: HTTP 200 but explicitly degraded; contract content stays withheld. Default remains fail-closed 503. */
function degradedStale(detail: string, lag: number | null, cursor: OverlayCursor): OperationResult {
  const header = "X-Blueprint-Trust: STALE";
  const r = finish(200, envelope({ cursor, state: "STALE", taint: ["STALE_DEGRADED"], drift: ["FACT_INDEX_SKEW"], omitted: 1, header, summary: `DEGRADED STALE (FACT_INDEX_SKEW): content withheld; fact index lags overlay. ${detail}` }), header);
  return { ...r, meta: { ...r.meta, degraded: true, trust_verdict: "STALE", stale_reason: "FACT_INDEX_SKEW", watermark_lag: lag } };
}
const skewOr = async (deps: QueryPlaneDeps, res: { code: string; detail: string }, ctx: RequestContext, cursor?: OverlayCursor) =>
  res.code === "FACT_INDEX_SKEW" && ctx.allow_stale ? degradedStale(res.detail, null, cursor ?? (await deps.retriever.overlay.getCursor())) : errorResult(deps, res.code === "FACT_INDEX_SKEW" ? 503 : 412, res.code, res.detail, cursor);

const ACKED = new WeakMap<object, Set<string>>();
const ackedSessions = (store: object) => { let s = ACKED.get(store); if (!s) ACKED.set(store, (s = new Set())); return s; };
async function checkSessionTaintBefore(deps: QueryPlaneDeps, ctx: RequestContext, cursor: OverlayCursor): Promise<OperationResult | null> {
  if (!ctx.session_id || !deps.sessionSecret || !deps.sessionTaintStore) return null;
  const existing = await deps.sessionTaintStore.getTaint(ctx.session_id);
  if (!existing) return null;
  if (verifySessionAckToken(deps.sessionSecret, ctx.ack_token, existing)) { ackedSessions(deps.sessionTaintStore).add(ctx.session_id); return null; }
  return errorResult(deps, 409, "SESSION_TAINT_ACK_REQUIRED", `session ${safeId(ctx.session_id)} tainted at seq ${existing.tainted_at_seq}; present valid ack_token`, cursor, {
    "X-Blueprint-Session-Drift": `tainted; seq=${existing.tainted_at_seq}; epoch=${existing.overlay_epoch_uuid}`,
  });
}

async function applySessionTaintAfter(deps: QueryPlaneDeps, ctx: RequestContext, res: OperationResult, cursor: OverlayCursor, reasons: string[]): Promise<OperationResult> {
  if (!ctx.session_id || !deps.sessionSecret || !deps.sessionTaintStore || reasons.length === 0) return res;
  const acked = ackedSessions(deps.sessionTaintStore), forceNew = acked.has(ctx.session_id);
  const saved = await deps.sessionTaintStore.recordTaint({ session_id: ctx.session_id, tainted_at_seq: cursor.logical_seq, overlay_epoch_uuid: cursor.overlay_epoch_uuid, reasons, ...(forceNew ? { force_new: true } : {}) });
  if (forceNew) acked.delete(ctx.session_id);
  return { ...res, headers: { ...res.headers, "X-Blueprint-Session-Drift": `tainted; seq=${saved.tainted_at_seq}; epoch=${saved.overlay_epoch_uuid}`, "X-Blueprint-Ack-Token": signSessionAckToken(deps.sessionSecret, saved) } };
}

type Gate =
  | { done: OperationResult; cursor: OverlayCursor; taintReasons: string[] }
  | { done?: undefined; node: OverlayNode; doc: ContractDocument | undefined; cursor: OverlayCursor; pinned: boolean; header: string | null; overrideApplied: boolean; taintReasons: string[] };

async function gate(deps: QueryPlaneDeps, nodeId: string, pin: OverlayCursor | undefined, override: ParsedOverride | undefined, needDoc: boolean, ctx: RequestContext): Promise<Gate> {
  const nowMs = (deps.nowMs ?? Date.now)(), snap = await resolveSnapshot(deps.retriever.overlay, pin);
  if (!snap.ok) {
    const cur = await deps.retriever.overlay.getCursor().catch(() => ({ overlay_epoch_uuid: "UNAVAILABLE", logical_seq: 0 }));
    return { done: await errorResult(deps, 412, snap.code, snap.detail, cur), cursor: cur, taintReasons: [snap.code] };
  }
  const sBlk = await checkSessionTaintBefore(deps, ctx, snap.cursor);
  if (sBlk) return { done: sBlk, cursor: snap.cursor, taintReasons: [] };
  const node = deps.retriever.resolveOverlayNode ? await deps.retriever.resolveOverlayNode(nodeId) : await deps.retriever.overlay.getNode(nodeId);
  if (!node) return { done: await errorResult(deps, 404, "NODE_NOT_FOUND", `no overlay node ${safeId(nodeId)}`, snap.cursor), cursor: snap.cursor, taintReasons: [] };
  if (snap.pinned && node.overlay_seq > snap.cursor.logical_seq) return { done: await errorResult(deps, 412, "SNAPSHOT_NODE_ADVANCED", `node ${safeId(nodeId)} changed after pinned seq`, snap.cursor), cursor: snap.cursor, taintReasons: ["SNAPSHOT_NODE_ADVANCED"] };
  let doc: ContractDocument | undefined;
  try { doc = (await deps.retriever.getDocuments([nodeId], { cursor: snap.cursor, liveSeq: snap.live_seq })).get(nodeId); }
  catch (e) { if (e instanceof FactIndexSkewError) return { done: ctx.allow_stale ? degradedStale(e.message, e.lag, snap.cursor) : await errorResult(deps, 503, "FACT_INDEX_SKEW", e.message, snap.cursor), cursor: snap.cursor, taintReasons: ["FACT_INDEX_SKEW"] }; throw e; }
  if (needDoc && !doc) return { done: await errorResult(deps, 404, "NO_CONTRACT_DOCUMENT", `no contract document for ${safeId(nodeId)}`, snap.cursor), cursor: snap.cursor, taintReasons: [] };

  let authorized: OverrideAuthorization | undefined, claims: OverrideTokenClaims | undefined;
  if (override && deps.audit && deps.overrideKeys && override.token) {
    const ver = verifyOverrideToken(deps.overrideKeys, override.token, { method: ctx.method ?? "MCP", path: ctx.path ?? "/mcp", node_id: nodeId, overlay_epoch_uuid: snap.cursor.overlay_epoch_uuid, reason_code: override.reason_code, expires_at_ms: override.expires_at_ms }, nowMs, deps.maxOverrideTtlMs ?? DEFAULT_MAX_OVERRIDE_TTL_MS);
    if (ver.ok) {
      let ok = true;
      if (deps.verifyOverride) { try { ok = (await deps.verifyOverride({ ...override, actor_id: ver.claims.actor_id, nonce: ver.claims.nonce, key_id: ver.claims.key_id })) === true; } catch { ok = false; } }
      if (ok) { claims = ver.claims; authorized = { actor_id: ver.claims.actor_id, reason_code: ver.claims.reason_code, expires_at_ms: ver.claims.expires_at_ms }; }
    }
  }
  const outcome = evaluateReadContract(node.state, authorized, nowMs, node.verdict);
  const overrideApplied = outcome.action !== "FAIL_CLOSED" && outcome.header?.startsWith("X-Blueprint-Override:") === true;
  const overrideRejected = override !== undefined && outcome.action === "FAIL_CLOSED";

  if (override && (overrideApplied || overrideRejected)) {
    const ev: OverrideAuditEvent = { kind: overrideApplied ? "GRANTED" : "REJECTED", node_id: nodeId, state: node.state, actor_id: claims?.actor_id ?? "UNAUTHENTICATED", reason_code: override.reason_code, expires_at_ms: override.expires_at_ms, ...(claims ? { nonce: claims.nonce, key_id: claims.key_id } : {}), at_ms: nowMs };
    if (overrideApplied && claims) {
      let consumed: "OK" | "REPLAY";
      if (deps.consumeOverrideNonce) {
        try { consumed = await deps.consumeOverrideNonce(claims.nonce, ev); } catch { return { done: await errorResult(deps, 503, "AUDIT_SINK_UNAVAILABLE", "override nonce persistence failed", snap.cursor), cursor: snap.cursor, taintReasons: ["AUDIT_SINK_UNAVAILABLE"] }; }
      } else {
        let seen = FALLBACK_NONCES.get(deps);
        if (!seen) FALLBACK_NONCES.set(deps, (seen = new Map()));
        if (!NONCE_WARNED.has(deps)) { NONCE_WARNED.add(deps); console.warn("NONCE_STORE_PROCESS_LOCAL: override nonces are not durable; wire consumeOverrideNonce (PG) for multi-process replay protection"); }
        for (const [k, exp] of seen) if (exp <= nowMs) seen.delete(k); // sweep ONLY expired entries
        if (seen.has(claims.nonce)) consumed = "REPLAY";
        else if (seen.size >= (deps.fallbackNonceMax ?? 10_000)) return { done: await errorResult(deps, 503, "AUDIT_SINK_UNAVAILABLE", "override nonce cache full of live nonces; wire consumeOverrideNonce (PG)", snap.cursor), cursor: snap.cursor, taintReasons: ["AUDIT_SINK_UNAVAILABLE"] }; // fail closed: never evict a live nonce (replay)
        else { seen.set(claims.nonce, claims.expires_at_ms); consumed = "OK"; }
      }
      if (consumed === "REPLAY") {
        await Promise.resolve(deps.audit?.({ ...ev, kind: "REJECTED" })).catch(() => {});
        return { done: await errorResult(deps, 409, "OVERRIDE_NONCE_REPLAYED", "override nonce already consumed", snap.cursor), cursor: snap.cursor, taintReasons: ["OVERRIDE_NONCE_REPLAYED"] };
      }
    }
    try { await deps.audit?.(ev); } catch { return { done: await errorResult(deps, 503, "AUDIT_SINK_UNAVAILABLE", "override audit sink failed", snap.cursor), cursor: snap.cursor, taintReasons: ["AUDIT_SINK_UNAVAILABLE"] }; }
  }
  const risks = [...new Set([...(doc?.non_omittable_risks ?? []), ...(node.non_omittable_risks ?? [])])];
  const taintReasons = [...(FAIL_CLOSED_STATES.has(node.state) ? [`NODE_${node.state}`] : []), ...(risks.length > 0 ? [`RISKS:${risks.join(",")}`] : [])];
  if (outcome.action === "FAIL_CLOSED") {
    const drift = [...new Set([...(doc?.drift_flags ?? []), ...(node.drift_flags ?? []), ...(snap.pinned ? ["SNAPSHOT_PINNED"] : []), ...(overrideRejected ? ["OVERRIDE_REJECTED"] : [])])];
    return {
      done: finish(409, envelope({ cursor: snap.cursor, sha: node.canonical_sha256, ir: node.ir_schema_version, state: node.state, taint: taintFlagsFor(node.state, doc, node), risks, drift, omitted: 1, header: outcome.header, summary: `BLOCKED ${node.state}: contract content withheld (fail closed). ${BLOCK_GUIDANCE[node.state] ?? "Fail-closed state."} Node ${safeId(nodeId)} is not servable.` }), outcome.header),
      cursor: snap.cursor, taintReasons,
    };
  }
  return { node, doc, cursor: snap.cursor, pinned: snap.pinned, header: outcome.header, overrideApplied, taintReasons };
}

async function opGetContract(deps: QueryPlaneDeps, args: Args, ctx: RequestContext): Promise<OperationResult> {
  const nodeId = args.node_id;
  if (typeof nodeId !== "string" || !nodeId || nodeId.length > 512) return errorResult(deps, 400, "INVALID_ARGUMENT", "node_id must be a non-empty string");
  const snap = parseSnapshotPin(args.snapshot); if (!snap.ok) return errorResult(deps, 400, "INVALID_ARGUMENT", snap.detail);
  const ov = parseOverride(args.override); if (!ov.ok) return errorResult(deps, 400, "INVALID_OVERRIDE", ov.detail);
  const g = await gate(deps, nodeId, snap.pin, ov.override, true, ctx);
  if (g.done) return applySessionTaintAfter(deps, ctx, g.done, g.cursor, g.taintReasons);
  const doc = g.doc!, drift = [...new Set([...(doc.drift_flags ?? []), ...(g.node.drift_flags ?? [])]), ...(g.pinned ? ["SNAPSHOT_PINNED"] : []), ...(g.overrideApplied ? ["OVERRIDE_APPLIED"] : [])];
  let res = finish(200, envelope({ cursor: g.cursor, sha: g.node.canonical_sha256, ir: g.node.ir_schema_version, state: g.node.state, taint: taintFlagsFor(g.node.state, doc, g.node), risks: [...(doc.non_omittable_risks ?? []), ...(g.node.non_omittable_risks ?? [])], drift, header: g.header, summary: doc.summary, handles: { ...(doc.handles ?? {}), self: contractHandle(nodeId) } }), g.header);
  if (args.section !== undefined || args.offset_bytes !== undefined || args.max_bytes !== undefined) { // sectioned/paged read; trust _prefix stays first
    const section = (args.section ?? "full") as string, off = (args.offset_bytes ?? 0) as number, max = (args.max_bytes ?? 4096) as number;
    const src = Buffer.from(section === "summary" ? doc.summary : section === "deps" ? JSON.stringify(doc.handles ?? {}) : section === "source" ? (doc.handles?.source ?? "") : doc.text, "utf8");
    let end = Math.min(src.length, off + max);
    while (end < src.length && end > off && (src[end]! & 0xc0) === 0x80) end--;
    res = { ...res, body: JSON.stringify({ _prefix: (JSON.parse(res.body) as CanonicalEnvelope)._prefix, section, offset_bytes: off, bytes: Math.max(0, end - off), total_bytes: src.length, next_offset_bytes: end < src.length ? end : null, text: sanitizeUntrustedText(src.subarray(Math.min(off, src.length), end).toString("utf8")).text }) };
    delete res.env;
  }
  return applySessionTaintAfter(deps, ctx, res, g.cursor, g.taintReasons);
}

const SEVERITY: TrustState[] = ["FRESH", "SUSPECTED", "PENDING_SUPERSESSION"];

async function opSearch(deps: QueryPlaneDeps, args: Args, ctx: RequestContext): Promise<OperationResult> {
  const query = args.query, limit = args.limit === undefined ? 10 : args.limit;
  if (typeof query !== "string" || !query.trim() || query.length > 1000) return errorResult(deps, 400, "INVALID_ARGUMENT", "invalid query");
  if (typeof limit !== "number" || !Number.isInteger(limit) || limit < 1 || limit > 50) return errorResult(deps, 400, "INVALID_ARGUMENT", "limit must be 1..50");
  const snap = parseSnapshotPin(args.snapshot); if (!snap.ok) return errorResult(deps, 400, "INVALID_ARGUMENT", snap.detail);
  if (args.query_vector !== undefined && (!Array.isArray(args.query_vector) || args.query_vector.length === 0 || args.query_vector.length > 4096 || args.query_vector.some((x) => typeof x !== "number" || !Number.isFinite(x)))) return errorResult(deps, 400, "INVALID_ARGUMENT", "query_vector must be 1..4096 finite numbers");
  const sBlk = await checkSessionTaintBefore(deps, ctx, await deps.retriever.overlay.getCursor());
  if (sBlk) return sBlk;
  const res = await deps.retriever.search(query, { limit, ...(snap.pin ? { pin: snap.pin } : {}), ...(Array.isArray(args.query_vector) ? { queryVector: args.query_vector as number[] } : {}) });
  if (!("hits" in res)) return skewOr(deps, res, ctx);
  const docs = await deps.retriever.getDocuments(res.hits.map((h) => h.node_id), { cursor: res.cursor });

  let worst: TrustState = "FRESH";
  const taint = new Set<string>(), risks = new Set<string>(), drift = new Set<string>(), handles: Record<string, string> = Object.create(null);
  const lines: string[] = [], shaInput: string[] = [];
  for (let i = 0; i < res.hits.length; i++) {
    const h = res.hits[i]!, doc = docs.get(h.node_id);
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
  const out = finish(200, envelope({ cursor: res.cursor, sha: `sha256:${createHash("sha256").update(shaInput.join("\n")).digest("hex")}`, ir: "1.0.0", state: worst, taint, risks, drift, omitted: res.excluded_fail_closed + res.excluded_after_pin, header: outcome.header, summary: lines.length > 0 ? lines.join("\n") : "no eligible results", handles }), outcome.header);
  return applySessionTaintAfter(deps, ctx, out, res.cursor, [...(risks.size > 0 ? [`RISKS:${[...risks].join(",")}`] : []), ...(res.excluded_fail_closed > 0 ? ["FAIL_CLOSED_EXCLUDED"] : [])]);
}

async function opBlastRadius(deps: QueryPlaneDeps, args: Args, ctx: RequestContext): Promise<OperationResult> {
  const nodeId = args.node_id, maxDepth = args.max_depth === undefined ? 3 : args.max_depth;
  if (typeof nodeId !== "string" || !nodeId || nodeId.length > 512) return errorResult(deps, 400, "INVALID_ARGUMENT", "invalid node_id");
  if (typeof maxDepth !== "number" || !Number.isInteger(maxDepth) || maxDepth < 1 || maxDepth > 8) return errorResult(deps, 400, "INVALID_ARGUMENT", "max_depth must be 1..8");
  const snap = parseSnapshotPin(args.snapshot); if (!snap.ok) return errorResult(deps, 400, "INVALID_ARGUMENT", snap.detail);
  const g = await gate(deps, nodeId, snap.pin, undefined, true, ctx);
  if (g.done) return applySessionTaintAfter(deps, ctx, g.done, g.cursor, g.taintReasons);
  const res = await deps.retriever.blastRadius(nodeId, { maxDepth: ctx.tier === "fast_inner" ? 1 : maxDepth, pin: g.cursor, includeLexical: args.include_lexical === true });
  if (!("dependents" in res)) return skewOr(deps, res, ctx, g.cursor);
  if (res.excluded_after_pin > 0) return errorResult(deps, 412, "SNAPSHOT_NODE_ADVANCED", "dependent changed after snapshot seq", g.cursor);

  const taint = new Set(taintFlagsFor(g.node.state, g.doc, g.node)), risks = new Set<string>([...(g.doc?.non_omittable_risks ?? []), ...(g.node.non_omittable_risks ?? [])]), drift = new Set<string>([...(g.doc?.drift_flags ?? []), ...(g.node.drift_flags ?? [])]);
  const listed = res.dependents.slice(0, 100), handles: Record<string, string> = Object.create(null);
  const lines = [`blast radius of ${safeId(nodeId)} (semantic edges only; ${res.ignored_lexical_edges} lexical-only edges ignored)`];
  let depFailClosed = false, withheld = 0;
  const depDocs = await deps.retriever.getDocuments(res.dependents.map((d) => d.node_id), { cursor: g.cursor });
  for (const d of res.dependents) {
    const doc = depDocs.get(d.node_id);
    for (const r of doc?.non_omittable_risks ?? []) risks.add(r);
    for (const f of taintFlagsFor(d.state, doc)) taint.add(f);
    if (FAIL_CLOSED_STATES.has(d.state)) {
      depFailClosed = true; taint.add("DEPENDENT_FAIL_CLOSED"); drift.add("DEPENDENT_FAIL_CLOSED");
      if (d.state === "CLOSURE_INCOMPLETE_UNVERIFIED") drift.add("DEPENDENT_CLOSURE_INCOMPLETE");
    }
  }
  for (const d of listed) {
    const noHandle = d.state === "CLOSURE_INCOMPLETE_UNVERIFIED" || d.state === "RETRACTED_NO_REPLACEMENT";
    if (noHandle) withheld++; else handles[d.node_id] = contractHandle(d.node_id);
    lines.push(`hop${d.hop} ${safeId(d.node_id)} ${d.state} via ${d.via_precision}${noHandle ? " (handle withheld, fail closed)" : ""}`);
  }
  if (res.ignored_lexical_edges > 0) drift.add("LEXICAL_EDGES_IGNORED");
  if (ctx.tier === "fast_inner") drift.add("FAST_INNER_1HOP_NOT_MERGE_CERTIFYING");
  if (g.pinned) drift.add("SNAPSHOT_PINNED");
  let state = g.node.state, header = g.header;
  if (depFailClosed && !FAIL_CLOSED_STATES.has(state)) { state = "TAINTED_PENDING_REVERIFY"; taint.add(state); header = header ?? `X-Blueprint-Trust: ${state}`; }
  const out = finish(200, envelope({ cursor: g.cursor, sha: g.node.canonical_sha256, ir: g.node.ir_schema_version, state, taint, risks, drift, omitted: res.dependents.length - listed.length + withheld, header, summary: lines.join("\n"), handles }), header);
  if (args.include_lexical === true) out.meta = { ...out.meta, lexical_candidates: (res.lexical_candidates ?? []).slice(0, 50).map((c: unknown) => typeof c === "string" ? safeId(c) : c && typeof c === "object" ? Object.fromEntries(Object.entries(c as Record<string, unknown>).map(([k, v]) => [k, typeof v === "string" ? safeId(v) : v])) : c), warnings: ["LEXICAL_CANDIDATE_UNVERIFIED"] };
  return applySessionTaintAfter(deps, ctx, out, g.cursor, [...g.taintReasons, ...(depFailClosed ? ["DEPENDENT_FAIL_CLOSED"] : [])]);
}

async function opGetHandle(deps: QueryPlaneDeps, args: Args, ctx: RequestContext): Promise<OperationResult> {
  const handle = args.handle;
  if (typeof handle !== "string" || !handle.startsWith(CONTRACT_HANDLE_PREFIX) || handle.length > 1024) return errorResult(deps, 400, "INVALID_ARGUMENT", `handle must start with ${CONTRACT_HANDLE_PREFIX}`);
  try { return opGetContract(deps, { ...args, node_id: decodeURIComponent(handle.slice(CONTRACT_HANDLE_PREFIX.length)) }, ctx); }
  catch { return errorResult(deps, 400, "INVALID_ARGUMENT", "handle is not valid percent-encoding"); }
}

const json = (status: number, obj: unknown, headers: Record<string, string> = {}): OperationResult => ({ status, headers, body: JSON.stringify(obj) });
const SECTIONS = ["summary", "full", "deps", "source"], TIERS = ["fast_inner", "strict_outer"], GEARS = ["gear1_inner", "gear2_pr", "gear3_risk"];
const gearOf = (a: Args) => { const gear = GEARS.includes(a.gear as string) ? (a.gear as string) : a.tier === "fast_inner" ? "gear1_inner" : "gear2_pr"; return { gear, tier: gear === "gear1_inner" ? "fast_inner" : "strict_outer" }; };

/** Test-only seam to simulate a swap between check and open; unset in production. */
export const READ_SPAN_SEAM: { hook?: (stage: "pre-walk" | "pre-open" | "post-open") => void } = {};
type OpenAt = (dirfd: number, path: Buffer, flags: number) => number;
let OPENAT: OpenAt | undefined;
const openatFn = (): OpenAt => (OPENAT ??= dlopen(process.platform === "darwin" ? "libSystem.B.dylib" : "libc.so.6", { openat: { args: [FFIType.i32, FFIType.ptr, FFIType.i32], returns: FFIType.i32 } }).symbols.openat as OpenAt); // non-variadic 3-arg form: no O_CREAT, so no mode argument
/** RS-03b: kernel component-by-component walk. Every segment is opened relative to the previous dirfd with O_NOFOLLOW, so a symlink swapped in at ANY depth is refused atomically by the kernel (no check-then-open window). Returns the file fd. */
function openUnderRoot(root: string, rel: string): number {
  const at = openatFn(), segs = rel.split("/");
  if (segs.some((s) => !s || s === "." || s === ".." || s.includes("\0"))) throw new Error("E_PATH_INVALID: bad path segment");
  let cur = openSync(root, FS.O_RDONLY | FS.O_DIRECTORY | FS.O_NOFOLLOW);
  try {
    for (let i = 0; i < segs.length; i++) {
      const last = i === segs.length - 1, next = at(cur, Buffer.from(`${segs[i]}\0`), last ? FS.O_RDONLY | FS.O_NOFOLLOW | FS.O_NONBLOCK : FS.O_RDONLY | FS.O_DIRECTORY | FS.O_NOFOLLOW);
      if (next < 0) throw new Error(`E_SYMLINK_FORBIDDEN: path component ${i + 1}/${segs.length} is a symlink or was swapped (E_PATH_SWAPPED)`);
      closeSync(cur); cur = next;
    }
    const fd = cur; cur = -1; return fd;
  } finally { if (cur >= 0) closeSync(cur); }
}
async function opReadSpan(deps: QueryPlaneDeps, args: Args): Promise<OperationResult> {
  const p = args.path, bad = (d: string) => errorResult(deps, 403, "PATH_CONFINEMENT_VIOLATION", d), start = args.start_line ?? 1;
  if (typeof p !== "string" || !p || p.length > 1024 || typeof start !== "number" || !Number.isInteger(start) || start < 1 || (args.end_line !== undefined && (typeof args.end_line !== "number" || !Number.isInteger(args.end_line) || args.end_line < start))) return errorResult(deps, 400, "INVALID_ARGUMENT", "path and 1-based start_line<=end_line required");
  if (!deps.repoRoot) return errorResult(deps, 503, "REPO_ROOT_UNCONFIGURED", "bp_read_span needs deps.repoRoot");
  if (p.includes("\0") || isAbsolute(p) || p.split(/[\\/]/).includes("..")) return bad("path must be repo-relative without .. or NUL");
  let root: string, abs: string;
  try { root = realpathSync.native(deps.repoRoot); abs = resolve(root, p); } catch { return bad("path missing or dangling symlink"); }
  if (abs !== root && !abs.startsWith(root + sep)) return bad("path resolves outside repo root");
  const profSens: string[] = [];
  try { const pf = join(root, ".blueprint", "profile.json"); if (existsSync(pf)) { const sp = (JSON.parse(readFileSync(pf, "utf8")) as { planner?: { sensitive_paths?: unknown } }).planner?.sensitive_paths; if (Array.isArray(sp)) for (const x of sp) if (typeof x === "string" && x) profSens.push(x.replace(/^\.\//, "").replace(/\/+$/, "")); } } catch { /* unreadable profile: built-in denylist still applies */ }
  const SENS_NAMES = [".np" + "mrc", ".net" + "rc", "cred" + "entials.json", ".cred" + "entials.json"];
  const isSens = (rel: string): boolean => {
    const norm = rel.split(sep).join("/"), segs = norm.split("/").map((x) => x.normalize("NFKC").toUpperCase().toLowerCase()), base = segs[segs.length - 1] ?? ""; // APFS is case-insensitive: compare lowercased
    const lnorm = norm.normalize("NFKC").toUpperCase().toLowerCase();
    return (segs.some((x) => x === ".git" || /^\.env/.test(x) || x === "secrets" || x === ".aws" || x === ".ssh" || x === ".docker" || x === ".kube" || x === ".gnupg" || x === "kubeconfig") || /\.(pem|key|p12|pfx|jks|keystore|tfstate|tfvars)$/.test(base) || /^id_(rsa|dsa|ecdsa|ed25519)/.test(base) || [".git-credentials", ".htpasswd", "kubeconfig", ".dev.vars", ".pg" + "pass", ".pypirc"].includes(base) || SENS_NAMES.includes(base) || profSens.some((sp) => lnorm === sp.toLowerCase() || lnorm.startsWith(sp.toLowerCase() + "/")));
  };
  const denied = () => errorResult(deps, 403, "SENSITIVE_PATH_DENIED", "path is on the sensitive-file denylist");
  if (isSens(relative(root, abs))) return denied(); // lexical check BEFORE any fs probe: verdict must not depend on whether the path exists or on FS case-sensitivity
  let real: string;
  try { lstatSync(abs); real = realpathSync.native(abs); } catch { return bad("path missing or dangling symlink"); }
  if (real !== root && !real.startsWith(root + sep)) return bad("path resolves outside repo root");
  if (isSens(relative(root, real))) return denied();
  let buf: Buffer;
  try {
    READ_SPAN_SEAM.hook?.("pre-walk");
    const pre = lstatSync(real);
    if (!pre.isFile() || pre.isSymbolicLink() || pre.nlink !== 1) return bad("not a plain single-link regular file"); // before open: a FIFO must never block the event loop
    READ_SPAN_SEAM.hook?.("pre-open");
    let fd: number;
    try { fd = openUnderRoot(root, relative(root, real).split(sep).join("/")); } finally { READ_SPAN_SEAM.hook?.("post-open"); } // post-open hook = swap-back window: the kernel walk has already decided
    try {
      const st = fstatSync(fd); if (!st.isFile() || st.size > 2_000_000) return bad("not a regular file within size cap"); if (st.nlink !== 1) return bad("E_HARDLINK_DENIED: multi-linked files are refused (parity with bp-native)");
      if (st.dev !== pre.dev || st.ino !== pre.ino) return bad("E_PATH_SWAPPED: file identity changed during open");
      if (process.platform === "linux" && readlinkSync(`/proc/self/fd/${fd}`) !== real) return bad("E_PATH_SWAPPED: fd does not resolve to the vetted path");
      buf = Buffer.alloc(st.size); let off = 0; while (off < st.size) { const n = readSync(fd, buf, off, st.size - off, off); if (n <= 0) break; off += n; } buf = buf.subarray(0, off);
    } finally { closeSync(fd); }
  } catch (e) { const m = (e as Error).message; return bad(/^E_(SYMLINK_FORBIDDEN|PATH_INVALID)/.test(m) ? m : "path not readable as a regular file"); }
  if (buf.subarray(0, 8192).includes(0)) return bad("binary file refused");
  const lines = buf.toString("utf8").split("\n"), last = Math.min(args.end_line === undefined ? Infinity : (args.end_line as number), start + 199, lines.length);
  const scrubbedWin = scrubLiteral(lines.slice(start - 1, last).join("\n")); // scrub the FULL window BEFORE clipping so a secret can never straddle the clip
  let text = scrubbedWin.value, end = last;
  const clip = clipUtf8(text, 16384);
  if (clip.clipped) { text = clip.text.includes("\n") ? clip.text.slice(0, clip.text.lastIndexOf("\n")) : clip.text; end = start + text.split("\n").length - 1; }
  const sc = { scrubbed: scrubbedWin.scrubbed, value: text };
  return json(200, { path: safeId(p), start_line: start, end_line: end, next_start_line: end < lines.length ? end + 1 : null, total_lines: lines.length, scrubbed: sc.scrubbed, text: sc.value }, { "X-Blueprint-Trust": "UNVERIFIED_SOURCE" });
}

const strList = (v: unknown, max: number, len = 512): v is string[] => Array.isArray(v) && v.length >= 1 && v.length <= max && v.every((x) => typeof x === "string" && x.length > 0 && x.length <= len);

async function opTestImpact(deps: QueryPlaneDeps, args: Args): Promise<OperationResult> {
  if (!strList(args.changed_files, 200)) return errorResult(deps, 400, "INVALID_ARGUMENT", "changed_files must be 1..200 repo-relative paths");
  if (!deps.planTests) return json(200, { full_suite_required: true, selected_tests: [], fallback_reasons: ["CODE_GRAPH_UNAVAILABLE"] });
  const { changed_files, impacted_files, selected_tests, full_suite_required, fallback_reasons, plan_sha256 } = deps.planTests(args.changed_files);
  return json(200, { changed_files, impacted_files, selected_tests, full_suite_required, fallback_reasons, plan_sha256 });
}

async function opVerifyReceipt(deps: QueryPlaneDeps, args: Args): Promise<OperationResult> {
  const { state, context, isolation_tier } = args;
  if (typeof state !== "string" || !IDENT.test(state) || (context !== undefined && (typeof context !== "string" || typeof isolation_tier !== "string"))) return errorResult(deps, 400, "INVALID_ARGUMENT", "state (and optional context+isolation_tier strings) required");
  const r = evaluateNonPassReceipt(state);
  return json(200, { state, receipt_action: r.action, timeout_hours: r.timeout_hours, allow_expiring_waiver: r.allow_expiring_waiver, read_contract_action: getReadContractAction(state), ...(typeof context === "string" ? { isolation_gate: evaluateIsolationGate(context, isolation_tier as string) } : {}) });
}

async function opCheckMerge(deps: QueryPlaneDeps, args: Args, ctx: RequestContext): Promise<OperationResult> {
  if (!strList(args.node_ids, 50)) return errorResult(deps, 400, "INVALID_ARGUMENT", "node_ids must be 1..50 strings");
  const cursor = await deps.retriever.overlay.getCursor(), sBlk = await checkSessionTaintBefore(deps, ctx, cursor);
  if (sBlk) return sBlk;
  const blocking: Array<{ node_id: string; state: string; reason: string }> = [];
  for (const id of args.node_ids) {
    const n = deps.retriever.resolveOverlayNode ? await deps.retriever.resolveOverlayNode(id) : await deps.retriever.overlay.getNode(id);
    const reason = !n ? "NODE_NOT_FOUND" : FAIL_CLOSED_STATES.has(n.state) ? `HOLD_${n.state}` : n.verdict === "RETRACTED" ? "RETRACTED" : (n.taint_flags ?? []).length > 0 ? "TAINTED" : (n.drift_flags ?? []).length > 0 ? "DRIFT" : null;
    if (reason) blocking.push({ node_id: safeId(id), state: n?.state ?? "UNKNOWN", reason });
  }
  const mergeable = blocking.length === 0;
  return json(mergeable ? 200 : 409, { mergeable, merge_certified: mergeable && ctx.tier !== "fast_inner", checked: args.node_ids.length, blocking, overlay_cursor: cursor });
}

const RISK_WARNINGS: Record<string, string> = { schema_drop: "non-null tightening or column rename breaks dependent queries/webhooks", abi_break: "signature/ABI change breaks every compiled dependent", auth: "relaxing this check exposes unauthenticated callers", money: "rounding or currency change corrupts ledger totals", external_send: "payload change reaches real recipients" };
const BOUNDARY_KIND = /^(db|http|event|rpc|gql|env|ext|seam):/;

async function opPlanChange(deps: QueryPlaneDeps, args: Args, ctx: RequestContext): Promise<OperationResult> {
  if (!strList(args.targets, 8)) return errorResult(deps, 400, "INVALID_ARGUMENT", "targets must be 1..8 file or symbol names");
  const sBlk = await checkSessionTaintBefore(deps, ctx, await deps.retriever.overlay.getCursor());
  if (sBlk) return sBlk;
  const kinds: Record<string, number> = {}, invariants = new Set<string>(), warnings = new Set<string>(), risks: Array<{ kind: string; detail: string }> = [], unresolved: string[] = [], touched: string[] = [], unverified: Array<{ target: string; resolved_by: "search_unverified"; candidate: string }> = [];
  let dependents = 0, lexical = 0, blocked = 0;
  const getNode = (i: string) => (deps.retriever.resolveOverlayNode ? deps.retriever.resolveOverlayNode(i) : deps.retriever.overlay.getNode(i));
  for (const t of args.targets) {
    const node = await getNode(t);
    if (!node) { // fuzzy hits are NEVER counted as verified impact
      const r = await deps.retriever.search(t, { limit: 1 });
      const cand = "hits" in r ? r.hits[0]?.node_id : undefined;
      if (cand) unverified.push({ target: safeId(t), resolved_by: "search_unverified", candidate: safeId(cand) });
      unresolved.push(safeId(t)); continue;
    }
    const id = node.logical_node_id, blast = await deps.retriever.blastRadius(id, { maxDepth: ctx.tier === "fast_inner" ? 1 : 3, includeLexical: true });
    if (!("dependents" in blast)) {
      if (blast.code === "FACT_INDEX_SKEW" && !ctx.allow_stale) return errorResult(deps, 503, "FACT_INDEX_SKEW", blast.detail);
      unresolved.push(safeId(t)); continue;
    }
    touched.push(t);
    if (FAIL_CLOSED_STATES.has(node.state)) { blocked++; risks.push({ kind: "BLOCKED", detail: `${safeId(id)} is ${node.state}` }); }
    dependents += blast.dependents.length; lexical += blast.lexical_candidates?.length ?? blast.ignored_lexical_edges;
    for (const d of blast.dependents) { const k = BOUNDARY_KIND.exec(d.node_id)?.[1] ?? "code"; kinds[k] = (kinds[k] ?? 0) + 1; }
    for (const r of node.non_omittable_risks ?? []) { invariants.add(r); warnings.add(RISK_WARNINGS[r] ?? `${r} must stay true`); risks.push({ kind: r, detail: RISK_WARNINGS[r] ?? `${r} gate` }); }
  }
  for (const [k, n] of Object.entries(kinds)) if (k === "db" || k === "http") warnings.add(`${k} dependents break on shape change (${n} across targets)`); // once per kind, after all targets
  const plan = deps.planTests ? deps.planTests(touched.filter((t) => /[./]/.test(t))) : null;
  const uniqRisks = [...new Map(risks.map((r) => [`${r.kind}|${r.detail}`, r])).values()];
  const first = formatVisceralRiskSummary(uniqRisks);
  const out: Record<string, unknown> = {
    first_screen: unresolved.length > 0 ? [`bp: ${unresolved.length} unresolved target(s) — impact UNKNOWN`, ...(uniqRisks.length ? first.split("\n") : [])].join("\n") : first,
    blast_radius: { verified_dependents: dependents, by_kind: kinds, lexical_unverified: lexical, blocked_targets: blocked },
    min_invariants: [...invariants].sort(), smallest_test_set: plan ? { tests: plan.selected_tests.slice(0, 8), full_suite_required: plan.full_suite_required } : { tests: [], full_suite_required: true },
    counterexample_warnings: [...warnings].sort(), unresolved, ...(unverified.length ? { search_unverified: unverified } : {}),
  };
  const bytes = () => Buffer.byteLength(JSON.stringify(out), "utf8");
  for (const key of ["search_unverified", "counterexample_warnings", "min_invariants", "unresolved"]) { const arr = out[key] as unknown[] | undefined; while (arr && arr.length > 0 && bytes() > 2048) arr.pop(); }
  const tests = (out.smallest_test_set as { tests: string[] }).tests; while (tests.length > 0 && bytes() > 2048) tests.pop();
  if (bytes() > 2048) out.first_screen = clipUtf8(out.first_screen as string, 256).text;
  return json(200, out);
}

const FIX_CMD = "bun packages/ingest/src/cli.ts --auto";
function fixPathFor(res: OperationResult, ack?: string): { action: string; command?: string; files?: string[]; ack_token?: string; hint: string } | undefined {
  const code = res.headers["X-Blueprint-Error"], blocked = res.headers["X-Blueprint-Blocked"];
  if (!blocked && ![409, 412, 503].includes(res.status)) return undefined;
  const ackPart = ack ? { ack_token: ack } : {};
  if (blocked) return { action: "reverify_then_retry", command: FIX_CMD, files: [], hint: BLOCK_GUIDANCE[blocked.trim()] ?? "Fail-closed state; reverify the contract.", ...ackPart };
  if (code === "SESSION_TAINT_ACK_REQUIRED") return { action: "resend_with_ack_token", hint: "Re-send with session_id and the ack_token returned by the call that tainted this session.", ...ackPart };
  if (code === "FACT_INDEX_SKEW") return { action: "reingest_or_allow_stale", command: FIX_CMD, hint: "Re-ingest to resync the fact index, or retry with allow_stale:true for a degraded STALE answer.", ...ackPart };
  if (code === "OVERRIDE_NONCE_REPLAYED") return { action: "mint_fresh_override", hint: "Sign a new override token with a unique nonce.", ...ackPart };
  if (code === "AUDIT_SINK_UNAVAILABLE") return { action: "retry_later", hint: "Audit/nonce sink is down; retry once it is healthy. Never bypass.", ...ackPart };
  if (code === "STALE_EPOCH" || code === "SNAPSHOT_FUTURE" || code === "SNAPSHOT_NODE_ADVANCED") return { action: "drop_snapshot_pin", hint: "Omit `snapshot`, or re-pin to _prefix.overlay_cursor from a fresh read.", ...ackPart };
  return { action: "inspect_error", hint: `HTTP ${res.status} ${code ?? "fail-closed"}; see summary.`, ...ackPart };
}

/** Adds tier/gear/latency, ack_token + fix_path (in body text AND structuredContent), compact refit and handle pagination. */
function postProcess(res: OperationResult, a: Args, t0: number): OperationResult {
  const { gear, tier } = gearOf(a), ack = res.headers["X-Blueprint-Ack-Token"], fix = fixPathFor(res, ack);
  const suffix = [ack ? `ACK_REQUIRED: ack_token=${ack} (send as ack_token with the same session_id on your next call)` : "", fix ? `FIX_PATH: ${JSON.stringify(fix)}` : ""].filter(Boolean).join("\n");
  const off = typeof a.handle_offset === "number" ? a.handle_offset : 0;
  let out = res;
  if (res.env && (suffix || a.compact === true || off > 0)) {
    const env = suffix ? { ...res.env, summary: `${suffix}\n${clipUtf8(res.env.summary, 2040 - Buffer.byteLength(suffix, "utf8")).text}` } : res.env;
    const fit = fitEnvelope(env, { maxTotalBytes: a.compact === true ? 2048 : 8192, offset: off });
    out = { ...res, body: fit.json, meta: { ...res.meta, ...fit.ledger } };
  }
  out.meta = { ...out.meta, execution_tier: tier, gear, latency_ms: Math.max(0, Math.round(performance.now() - t0)), ...(fix ? { fix_path: fix } : {}), ...(ack ? { ack_token: ack, ack_instructions: "Pass this ack_token with the same session_id on your next call to acknowledge the session taint." } : {}) };
  return out;
}

/** Thin fail-closed run/pack/rollout tools. `repoRoot` comes ONLY from deps (never args); thrown messages are redacted+clipped (no stacks). */
const MAX_PACK_FILES = 64, MAX_PACK_BYTES = 256 * 1024;
const optStrs = (v: unknown, max: number) => v === undefined || (Array.isArray(v) && v.length <= max && v.every((x) => typeof x === "string" && x.length > 0 && x.length <= 512));
async function opCheckRollout(deps: QueryPlaneDeps, args: Args): Promise<OperationResult> {
  const sp = asArgs(args.specs);
  if (!sp || Object.keys(sp).length === 0 || Object.keys(sp).length > 4) return errorResult(deps, 400, "INVALID_ARGUMENT", "specs must be a non-empty object with <=4 rollout pairs");
  if (Buffer.byteLength(JSON.stringify(sp), "utf8") > 256 * 1024) return errorResult(deps, 400, "INVALID_ARGUMENT", "specs exceeds 256 KiB");
  return json(200, formatCheckRolloutMcpResult(rolloutFromSpecs(sp)).structuredContent);
}
async function opCheckPacks(deps: QueryPlaneDeps, args: Args): Promise<OperationResult> {
  const f = args.files;
  if (!Array.isArray(f) || f.length < 1 || f.length > MAX_PACK_FILES) return errorResult(deps, 400, "INVALID_ARGUMENT", `files must be 1..${MAX_PACK_FILES} entries`);
  let total = 0;
  for (const x of f) {
    const o = asArgs(x);
    if (!o || Object.keys(o).some((k) => k !== "path" && k !== "text") || typeof o.path !== "string" || !o.path || o.path.length > 512 || typeof o.text !== "string") return errorResult(deps, 400, "INVALID_ARGUMENT", "files entries must be {path,text}");
    total += Buffer.byteLength(o.text, "utf8");
  }
  if (total > MAX_PACK_BYTES) return errorResult(deps, 400, "INVALID_ARGUMENT", "files text exceeds 256 KiB");
  if (!optStrs(args.packs, 16)) return errorResult(deps, 400, "INVALID_ARGUMENT", "packs must be string[] (<=16)");
  try { return json(200, formatCheckPacksMcpResult(evaluateContractPacks(f as { path: string; text: string }[], args.packs as string[] | undefined)).structuredContent); }
  catch { return errorResult(deps, 400, "INVALID_ARGUMENT", "unknown contract pack"); }
}
const RUN_NOT_FOUND = /RUN_NOT_FOUND/;
async function opRun(deps: QueryPlaneDeps, name: string, args: Args): Promise<OperationResult> {
  if (!deps.repoRoot) return errorResult(deps, 503, "REPO_ROOT_UNCONFIGURED", `${name} needs deps.repoRoot`);
  const repoRoot = deps.repoRoot, bad = (d: string) => errorResult(deps, 400, "INVALID_ARGUMENT", d);
  const hasId = typeof args.id === "string" && args.id.length > 0 && args.id.length <= 64;
  if (name === "bp_start_run" || name === "bp_brief") {
    if (typeof args.goal !== "string" || !args.goal || args.goal.length > 2000) return bad("goal must be a non-empty string (<=2000 chars)");
    if (!optStrs(args.files, 200)) return bad("files must be string[] (<=200)");
  }
  if (name === "bp_start_run" && args.id !== undefined && !hasId) return bad("invalid id");
  if (name !== "bp_start_run" && name !== "bp_brief" && !hasId) return bad("id must be a non-empty string (<=64 chars)");
  if (name === "bp_check_run" && args.stage !== undefined && !(STAGES as readonly unknown[]).includes(args.stage)) return bad("invalid stage");
  try {
    const files = args.files as string[] | undefined, id = args.id as string;
    if (name === "bp_start_run") return json(200, handleStartRun({ repoRoot, goal: args.goal as string, files, ...(hasId ? { id } : {}) }));
    if (name === "bp_brief") return json(200, handleBrief({ repoRoot, goal: args.goal as string, files }));
    if (name === "bp_get_run") return json(200, handleGetRun({ repoRoot, id }));
    const r = handleCheckRun({ repoRoot, id, stage: args.stage as Stage | undefined });
    return json(r.ok ? 200 : 409, r); // 409 => MCP isError:true while structuredContent keeps full failures
  } catch (e) {
    const m = e instanceof Error ? e.message : "";
    if (RUN_NOT_FOUND.test(m)) return errorResult(deps, 404, "RUN_NOT_FOUND", "no such run");
    if (m.startsWith("RECEIPT_KEY_MISSING")) return errorResult(deps, 503, "RECEIPT_KEY_UNCONFIGURED", "server BP_RECEIPT_KEY is not set; failing closed");
    if (/^(?:INVALID_|BAD_)|_INVALID\b/.test(m)) return errorResult(deps, 400, "INVALID_RUN_ARGUMENT", "invalid run argument");
    return errorResult(deps, 500, "RUN_ERROR", "run operation failed"); // never echo raw messages / filesystem paths
  }
}

async function runToolInner(deps: QueryPlaneDeps, name: string, rawArgs: unknown, ctx: RequestContext): Promise<OperationResult> {
  const args = asArgs(rawArgs ?? {});
  if (!args) return errorResult(deps, 400, "INVALID_ARGUMENT", "arguments must be an object");
  if (args.session_id !== undefined && typeof args.session_id !== "string") return errorResult(deps, 400, "INVALID_ARGUMENT", "session_id must be a string");
  if (args.ack_token !== undefined && typeof args.ack_token !== "string") return errorResult(deps, 400, "INVALID_ARGUMENT", "ack_token must be a string");
  const rawSid = ctx.session_id ?? (typeof args.session_id === "string" ? args.session_id : undefined);
  if (rawSid !== undefined && !IDENT.test(rawSid)) return errorResult(deps, 400, "INVALID_ARGUMENT", "invalid session_id");
  const props = MCP_TOOLS.find((t) => t.name === name)?.inputSchema.properties as Record<string, unknown> | undefined;
  const unknownArg = props ? Object.keys(args).find((k) => !Object.hasOwn(props, k)) : undefined;
  if (unknownArg !== undefined) return errorResult(deps, 400, "INVALID_ARGUMENT", `unknown argument ${safeId(unknownArg)}`);
  for (const k of ["compact", "allow_stale", "include_lexical"]) if (args[k] !== undefined && typeof args[k] !== "boolean") return errorResult(deps, 400, "INVALID_ARGUMENT", `${k} must be boolean`);
  if ((args.tier !== undefined && !TIERS.includes(args.tier as string)) || (args.gear !== undefined && !GEARS.includes(args.gear as string))) return errorResult(deps, 400, "INVALID_ARGUMENT", "invalid tier/gear");
  if ((args.handle_offset !== undefined && (!Number.isSafeInteger(args.handle_offset) || (args.handle_offset as number) < 0)) || (args.offset_bytes !== undefined && (!Number.isSafeInteger(args.offset_bytes) || (args.offset_bytes as number) < 0)) || (args.max_bytes !== undefined && (!Number.isSafeInteger(args.max_bytes) || (args.max_bytes as number) < 1 || (args.max_bytes as number) > 16384)) || (args.section !== undefined && !SECTIONS.includes(args.section as string))) return errorResult(deps, 400, "INVALID_ARGUMENT", "invalid paging argument");
  const reqCtx: RequestContext = { method: ctx.method ?? "MCP", path: ctx.path ?? "/mcp", session_id: rawSid === undefined ? undefined : ctx.caller ? `${ctx.caller}.${rawSid}` : rawSid, ack_token: ctx.ack_token ?? (typeof args.ack_token === "string" ? args.ack_token : undefined), allow_stale: args.allow_stale === true, tier: gearOf(args).tier };
  try {
    if (name === "bp_get_contract") return await opGetContract(deps, args, reqCtx);
    if (name === "bp_search_contracts") return await opSearch(deps, args, reqCtx);
    if (name === "bp_blast_radius") return await opBlastRadius(deps, args, reqCtx);
    if (name === "bp_get_handle") return await opGetHandle(deps, args, reqCtx);
    if (name === "bp_read_span") return await opReadSpan(deps, args);
    if (name === "bp_test_impact") return await opTestImpact(deps, args);
    if (name === "bp_verify_receipt") return await opVerifyReceipt(deps, args);
    if (name === "bp_check_merge") return await opCheckMerge(deps, args, reqCtx);
    if (name === "bp_plan_change") return await opPlanChange(deps, args, reqCtx);
    if (name === "bp_check_rollout") return await opCheckRollout(deps, args);
    if (name === "bp_check_packs") return await opCheckPacks(deps, args);
    if (name === "bp_start_run" || name === "bp_check_run" || name === "bp_get_run" || name === "bp_brief") return await opRun(deps, name, args);
    return await errorResult(deps, 400, "UNKNOWN_TOOL", `unknown tool ${safeId(name)}`);
  } catch (e) {
    if (e instanceof FactIndexSkewError) return reqCtx.allow_stale ? degradedStale(e.message, e.lag, await deps.retriever.overlay.getCursor()) : errorResult(deps, 503, "FACT_INDEX_SKEW", e.message);
    return errorResult(deps, 500, "INTERNAL", "unexpected error; failing closed");
  }
}

export async function runTool(deps: QueryPlaneDeps, name: string, rawArgs: unknown, ctx: RequestContext = {}): Promise<OperationResult> {
  const t0 = performance.now();
  try { return postProcess(await runToolInner(deps, name, rawArgs, ctx), asArgs(rawArgs ?? {}) ?? {}, t0); }
  catch { return errorResult(deps, 503, "ENVELOPE_TOO_LARGE", "response could not be fitted into the envelope cap; failing closed"); }
}

const SNAPSHOT_SCHEMA = { type: "object", properties: { overlay_epoch_uuid: { type: "string" }, logical_seq: { type: "integer", minimum: 0, maximum: Number.MAX_SAFE_INTEGER } }, required: ["overlay_epoch_uuid", "logical_seq"], additionalProperties: false } as const;
const OVERRIDE_SCHEMA = { type: "object", properties: { actor_id: { type: "string", pattern: "^[A-Za-z0-9._:-]{1,64}$" }, reason_code: { type: "string", pattern: "^[A-Za-z0-9._:-]{1,64}$" }, expires_at_ms: { type: "integer", minimum: 1, maximum: Number.MAX_SAFE_INTEGER }, token: { type: "string" } }, required: ["actor_id", "reason_code", "expires_at_ms"], additionalProperties: false } as const;

const COMMON_IN = { session_id: { type: "string" }, ack_token: { type: "string" }, tier: { type: "string", enum: TIERS }, gear: { type: "string", enum: GEARS }, compact: { type: "boolean" }, allow_stale: { type: "boolean" } } as const;
const OUT_META = { execution_tier: { type: "string" }, gear: { type: "string" }, latency_ms: { type: "number" }, fix_path: { type: "object" }, ack_token: { type: "string" }, ack_instructions: { type: "string" }, degraded: { type: "boolean" }, trust_verdict: { type: "string" }, stale_reason: { type: "string" }, watermark_lag: { type: ["number", "null"] }, lossy_compression: { type: "boolean" }, omitted_invariants_count: { type: "integer" }, must_read_spans: { type: "array" }, handles_truncated: { type: "boolean" }, total_handles: { type: "integer" }, next_offset: { type: ["integer", "null"] }, lexical_candidates: { type: "array" }, warnings: { type: "array" } } as const;
const ENV_OUT = { _prefix: { type: "object" }, summary: { type: "string" }, handles: { type: "object" } } as const;
const PAGE_IN = { handle_offset: { type: "integer", minimum: 0 }, offset_bytes: { type: "integer", minimum: 0 }, max_bytes: { type: "integer", minimum: 1, maximum: 16384 }, section: { type: "string", enum: SECTIONS } } as const;
const tool = <N extends string>(name: N, description: string, props: Record<string, unknown>, required: string[], out: Record<string, unknown> = ENV_OUT) =>
  Object.freeze({ name, description, inputSchema: { type: "object", properties: { ...props, ...COMMON_IN }, required, additionalProperties: false }, outputSchema: { type: "object", properties: { ...out, ...OUT_META }, additionalProperties: true } });

export const MCP_TOOLS = Object.freeze([
  tool("bp_get_contract", "Fetch a code contract by ID. Unverified or withdrawn contracts fail closed; overrides never apply to permanently withdrawn contracts.", { node_id: { type: "string" }, snapshot: SNAPSHOT_SCHEMA, override: OVERRIDE_SCHEMA, ...PAGE_IN }, ["node_id"]),
  tool("bp_search_contracts", "Hybrid exact-id, keyword, vector and code-link search; confirmed links get a bounded bonus, never an unconditional lead.", { query: { type: "string" }, limit: { type: "integer", minimum: 1, maximum: 50 }, query_vector: { type: "array", items: { type: "number" } }, snapshot: SNAPSHOT_SCHEMA, handle_offset: PAGE_IN.handle_offset }, ["query"]),
  tool("bp_blast_radius", "Reverse-transitive change impact using verified code links only; text-only keyword matches are never traversed (opt in with include_lexical for labeled, unverified candidates).", { node_id: { type: "string" }, max_depth: { type: "integer", minimum: 1, maximum: 8 }, include_lexical: { type: "boolean" }, snapshot: SNAPSHOT_SCHEMA, handle_offset: PAGE_IN.handle_offset }, ["node_id"]),
  tool("bp_get_handle", "Resolve a bp://handle/contract/<id> handle to its contract; supports section/offset_bytes/max_bytes paging.", { handle: { type: "string" }, snapshot: SNAPSHOT_SCHEMA, override: OVERRIDE_SCHEMA, ...PAGE_IN }, ["handle"]),
  tool("bp_read_span", "Read a repo-confined, redacted source span (max 200 lines / 16 KiB, paginated).", { path: { type: "string" }, start_line: { type: "integer", minimum: 1 }, end_line: { type: "integer", minimum: 1 } }, ["path"], { path: { type: "string" }, start_line: { type: "integer" }, end_line: { type: "integer" }, next_start_line: { type: ["integer", "null"] }, text: { type: "string" } }),
  tool("bp_test_impact", "Deterministic affected-test selection for changed files (read-only).", { changed_files: { type: "array", items: { type: "string" } } }, ["changed_files"], { selected_tests: { type: "array" }, full_suite_required: { type: "boolean" } }),
  tool("bp_verify_receipt", "Evaluate a receipt state against the receipt truth table (read-only).", { state: { type: "string" }, context: { type: "string" }, isolation_tier: { type: "string" } }, ["state"], { receipt_action: { type: "string" }, read_contract_action: { type: "string" } }),
  tool("bp_check_merge", "Read-only freshness/hold/taint check across node_ids; fast_inner results are never merge-certifying.", { node_ids: { type: "array", items: { type: "string" } } }, ["node_ids"], { mergeable: { type: "boolean" }, merge_certified: { type: "boolean" }, blocking: { type: "array" } }),
  tool("bp_plan_change", "Plan a change: cross-boundary blast radius, minimum invariants, smallest test set and concrete counterexample warnings in <2 KB.", { targets: { type: "array", items: { type: "string" } } }, ["targets"], { first_screen: { type: "string" }, blast_radius: { type: "object" }, min_invariants: { type: "array" }, smallest_test_set: { type: "object" }, counterexample_warnings: { type: "array" } }),
  tool("bp_check_rollout", "Stateless rollout-choreography check from boundary specs (pNew_cLive/pLive_cNew/dbNew_appLive/dbLive_appNew, each {old,new,consumer}); malformed input fails closed.", { specs: { type: "object" } }, ["specs"], { _prefix: { type: "string" }, verdict: { type: "string" }, witnesses: { type: "array" } }),
  tool("bp_check_packs", "Stateless version-pinned contract-pack check over <=64 files / 256 KiB.", { files: { type: "array", items: { type: "object", properties: { path: { type: "string" }, text: { type: "string" } }, required: ["path", "text"], additionalProperties: false } }, packs: { type: "array", items: { type: "string" } } }, ["files"], { _prefix: { type: "string" }, ok: { type: "boolean" }, findings: { type: "array" } }),
  tool("bp_start_run", "Start a blueprint run manifest (repo fixed by server config; 503 if unconfigured).", { goal: { type: "string" }, files: { type: "array", items: { type: "string" } }, id: { type: "string" } }, ["goal"], { id: { type: "string" }, risk_tier: { type: "string" }, stage: { type: "string" }, required_cells: { type: "array" } }),
  tool("bp_check_run", "Check a run at a stage; 409 with structured failures when not ok.", { id: { type: "string" }, stage: { type: "string", enum: [...STAGES] } }, ["id"], { ok: { type: "boolean" }, stage: { type: "string" }, failures: { type: "array" } }),
  tool("bp_get_run", "Read a run manifest summary (404 if missing).", { id: { type: "string" } }, ["id"], { id: { type: "string" }, goal: { type: "string" }, risk_tier: { type: "string" }, stage: { type: "string" } }),
  tool("bp_brief", "Pre-work brief: risk tier, adaptive profiles/cells, stack packs and scars.", { goal: { type: "string" }, files: { type: "array", items: { type: "string" } } }, ["goal"], { risk_tier: { type: "string" }, profiles: { type: "array" }, cells: { type: "array" }, packs: { type: "array" }, scars: { type: "array" } }),
] as const);
export const TOOL_DEFS = MCP_TOOLS;
export const TOOL_NAMES = MCP_TOOLS.map((t) => t.name);
export type ToolName = (typeof MCP_TOOLS)[number]["name"];

export const MCP_TOOLS_SHA256 = sha256Hex(canonicalJson(TOOL_DEFS)); // derived from canonical TOOL_DEFS: no manual hash to drift
export const verifyMcpToolsPin = (expectedSha = MCP_TOOLS_SHA256) => sha256Hex(canonicalJson(TOOL_DEFS)) === expectedSha;

export const SUPPORTED_MCP_PROTOCOL_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"] as const;
export type SupportedMcpProtocolVersion = (typeof SUPPORTED_MCP_PROTOCOL_VERSIONS)[number];
const SUPPORTED_MCP_SET: ReadonlySet<string> = new Set(SUPPORTED_MCP_PROTOCOL_VERSIONS);
export function negotiateMcpProtocolVersion(requested: unknown): SupportedMcpProtocolVersion {
  return typeof requested === "string" && SUPPORTED_MCP_SET.has(requested) ? (requested as SupportedMcpProtocolVersion) : SUPPORTED_MCP_PROTOCOL_VERSIONS[0];
}

export interface McpHttpResult { status: number; body: string; }
const rpcError = (id: string | number | null, code: number, message: string, status = 200): McpHttpResult => ({ status, body: JSON.stringify({ jsonrpc: "2.0", id, error: { code, message } }) });
const rpcOk = (id: string | number | null, result: unknown): McpHttpResult => ({ status: 200, body: JSON.stringify({ jsonrpc: "2.0", id, result }) });
export const toolCallResult = (result: OperationResult) => {
  let base: Record<string, unknown> = {};
  try { const p = JSON.parse(result.body) as unknown; if (p && typeof p === "object" && !Array.isArray(p)) base = p as Record<string, unknown>; } catch { /* body is plain text */ }
  const m = result.meta ?? {}, extra = !result.env && (m.ack_token || m.fix_path) ? [{ type: "text" as const, text: [m.ack_token ? `ACK_REQUIRED: ack_token=${String(m.ack_token)}` : "", m.fix_path ? `FIX_PATH: ${JSON.stringify(m.fix_path)}` : ""].filter(Boolean).join("\n") }] : [];
  return { content: [{ type: "text" as const, text: result.body }, ...extra], structuredContent: { ...base, ...(result.meta ?? {}) }, isError: result.status >= 400, _meta: { http_status: result.status, headers: result.headers, untrusted_data: true as const } };
};
const PROMPTS = [
  { name: "impact-check", description: "Check the blast radius of changing a contract before editing.", arguments: [{ name: "node_id", required: true }] },
  { name: "contract-audit", description: "Audit a contract's trust state, risks and drift before relying on it.", arguments: [{ name: "node_id", required: true }] },
];
const CONTRACT_URI = "bp://contract/";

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
  const params = asArgs(req.params) ?? {}, callCtx = { ...ctx, method: "MCP", path: "/mcp" };

  if (req.method === "initialize") return rpcOk(id, { protocolVersion: negotiateMcpProtocolVersion(params.protocolVersion), capabilities: { tools: { listChanged: false }, resources: {}, prompts: {} }, serverInfo: { name: "blueprint-engine-query-plane", version: "0.3.0", tools_sha256: MCP_TOOLS_SHA256 } });
  if (req.method === "ping") return rpcOk(id, {});
  if (req.method === "tools/list") return verifyMcpToolsPin() ? rpcOk(id, { tools: MCP_TOOLS, tools_sha256: MCP_TOOLS_SHA256 }) : rpcError(id, -32603, "MCP_TOOLS_PIN_MISMATCH", 500);
  if (req.method === "resources/list") return rpcOk(id, { resources: (await (deps.listNodeIds?.() ?? Promise.resolve([] as string[]))).slice(0, 100).map((n) => ({ uri: `${CONTRACT_URI}${encodeURIComponent(safeId(n))}`, name: safeId(n), mimeType: "application/json" })) });
  if (req.method === "resources/templates/list") return rpcOk(id, { resourceTemplates: [{ uriTemplate: `${CONTRACT_URI}{id}`, name: "contract", mimeType: "application/json" }] });
  if (req.method === "resources/read") {
    const uri = params.uri;
    if (typeof uri !== "string" || !uri.startsWith(CONTRACT_URI) || uri.length > 1024) return rpcError(id, -32602, "uri must be bp://contract/<id>");
    let nodeId: string;
    try { nodeId = decodeURIComponent(uri.slice(CONTRACT_URI.length)); } catch { return rpcError(id, -32602, "uri is not valid percent-encoding"); }
    const r = await runTool(deps, "bp_get_contract", { node_id: nodeId }, callCtx);
    return r.status >= 400 ? rpcError(id, -32002, `resource unavailable (fail closed): HTTP ${r.status}`) : rpcOk(id, { contents: [{ uri, mimeType: "application/json", text: r.body }] });
  }
  if (req.method === "prompts/list") return rpcOk(id, { prompts: PROMPTS });
  if (req.method === "prompts/get") {
    const p = PROMPTS.find((x) => x.name === params.name), nodeId = asArgs(params.arguments)?.node_id;
    if (!p) return rpcError(id, -32602, "unknown prompt");
    if (typeof nodeId !== "string" || !nodeId || nodeId.length > 512) return rpcError(id, -32602, "node_id argument required");
    const text = p.name === "impact-check" ? `Before editing, call bp_blast_radius for node_id ${JSON.stringify(safeId(nodeId))} and bp_plan_change; read every must_read_spans entry; stop if the result is blocked.` : `Call bp_get_contract for node_id ${JSON.stringify(safeId(nodeId))}; report freshness_state, taint_flags, non_omittable_risks and drift_flags; never rely on content from a blocked response.`;
    return rpcOk(id, { description: p.description, messages: [{ role: "user", content: { type: "text", text } }] });
  }
  if (req.method === "tools/call") {
    if (!verifyMcpToolsPin()) return rpcError(id, -32603, "MCP_TOOLS_PIN_MISMATCH", 500);
    if (typeof params.name !== "string") return rpcError(id, -32602, "tools/call requires params.name");
    return rpcOk(id, toolCallResult(await runTool(deps, params.name, params.arguments, callCtx)));
  }
  return rpcError(id, -32601, `method not found: ${clipUtf8(req.method, 80).text}`);
}
