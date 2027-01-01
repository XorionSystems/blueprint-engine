import { describe, expect, test } from "bun:test";
import { linkSync, mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { SQL } from "bun";
import { GovernanceLedger } from "../packages/governance/src/kernel.ts";
import { OVERLAY_URL, resetOverlay } from "./_pg-helpers.ts";
import { resolveRemoteAccess } from "../deploy/self-hosted/bp-server.ts";
import type { OverlayNode, TrustState } from "../packages/overlay/src/types.ts";
import { fitEnvelope, formatVisceralRiskSummary, rankEligibleCandidates, type CanonicalEnvelope } from "../packages/query-plane/src/envelope.ts";
import { planImpactedTests } from "../packages/ingest/src/test-impact.ts";
import { MCP_TOOLS, MCP_TOOLS_SHA256, SUPPORTED_MCP_PROTOCOL_VERSIONS, TOOL_DEFS, handleMcpRequest, runTool, signOverrideToken, toolCallResult, verifyMcpToolsPin, type QueryPlaneDeps, type SessionTaintRecord } from "../packages/query-plane/src/mcp.ts";
import { FactIndexSkewError, type QueryRetrieverPort, type SearchOptions } from "../packages/query-plane/src/retriever.ts";
import { handleQueryPlaneRequest } from "../packages/query-plane/src/server.ts";
import { runStdio } from "../packages/query-plane/src/stdio.ts";
import { resolveServerMode } from "../deploy/self-hosted/bp-server.ts";
import { createQueryPlaneServer } from "../packages/query-plane/src/server.ts";
import { canonicalJson, sha256Hex } from "../packages/shared/src/canonical.ts";
import { loadProjectProfile } from "../packages/shared/src/profile.ts";
import { RECEIPT_TRUTH_TABLE } from "../packages/shared/src/receipt-policy.ts";

const EPOCH = "ep-eng4", SHA = `sha256:${"a".repeat(64)}`;
const mkNode = (id: string, o: Partial<OverlayNode> = {}): OverlayNode => ({ logical_node_id: id, repo_id: "r", git_commit_sha: "c", dep_closure_sha: "d", ir_schema_version: "1.0.0", canonical_sha256: SHA, is_confirmed: true, source_time: "2026-01-01T00:00:00Z", valid_from: "2026-01-01T00:00:00Z", valid_to: null, state: "FRESH", replaced_by_node_id: null, overlay_seq: 1, ...o });

class Fake implements QueryRetrieverPort {
  nodes = new Map<string, OverlayNode>(); skew: FactIndexSkewError | null = null; lastSearch: SearchOptions | undefined; hitCount = 0; depCount = 0; lastBlast: { maxDepth?: number; includeLexical?: boolean } = {};
  text = "x".repeat(5000); handles: Record<string, string> = {};
  overlay = { getCursor: async () => ({ overlay_epoch_uuid: EPOCH, logical_seq: 5 }), getNode: async (id: string) => this.nodes.get(id), getNodesBatch: async (ids: ReadonlyArray<string>) => new Map(ids.flatMap((i) => (this.nodes.has(i) ? [[i, this.nodes.get(i)!] as const] : []))) };
  async getDocuments(ids: ReadonlyArray<string>) {
    if (this.skew) throw this.skew;
    return new Map(ids.filter((i) => this.nodes.has(i)).map((i) => [i, { node_id: i, text: this.text, summary: `summary of ${i}`, handles: this.handles }]));
  }
  async search(_q: string, opts?: SearchOptions) {
    this.lastSearch = opts;
    const hits = Array.from({ length: this.hitCount }, (_, i) => { const id = `n-${String(i).padStart(3, "0")}-${"x".repeat(120)}`; return { node_id: id, is_confirmed: true, state: "FRESH" as TrustState, score: 1 / (i + 1), lexical_rank: i + 1, graph_rank: null, node: mkNode(id) }; });
    return { cursor: { overlay_epoch_uuid: EPOCH, logical_seq: 5 }, hits, excluded_fail_closed: 0, excluded_after_pin: 0 };
  }
  async blastRadius(_id: string, o?: { maxDepth?: number; includeLexical?: boolean }) {
    this.lastBlast = o ?? {};
    return { cursor: { overlay_epoch_uuid: EPOCH, logical_seq: 5 }, dependents: Array.from({ length: this.depCount }, (_, i) => ({ node_id: `dep-with-a-fairly-long-identifier-${String(i).padStart(3, "0")}`, hop: 1, state: "FRESH" as TrustState, is_confirmed: true, via_precision: "COMPILER_EXACT" as const })), ignored_lexical_edges: 2, excluded_after_pin: 0, ...(o?.includeLexical ? { lexical_candidates: ["lex-1", "lex-2"] } : {}) };
  }
}
const mkDeps = (extra: Partial<QueryPlaneDeps> = {}, setup?: (f: Fake) => void) => { const f = new Fake(); f.nodes.set("root", mkNode("root")); setup?.(f); return { f, deps: { retriever: f, ...extra } as QueryPlaneDeps }; };
const rpc = async (deps: QueryPlaneDeps, method: string, params?: unknown, ctx = {}) => JSON.parse((await handleMcpRequest(deps, JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }), ctx)).body);
const call = async (deps: QueryPlaneDeps, name: string, args: Record<string, unknown>, ctx = {}) => (await rpc(deps, "tools/call", { name, arguments: args }, ctx)).result;
const memTaint = () => { const m = new Map<string, SessionTaintRecord>(); return { m, store: { getTaint: async (s: string) => m.get(s) ?? null, recordTaint: async (r: SessionTaintRecord) => { const prev = m.get(r.session_id), out = { ...r, reasons: [...new Set([...(prev?.reasons ?? []), ...r.reasons])] }; m.set(r.session_id, out); return out; } } }; };

describe("ENG-4 honest MCP spec", () => {
  test("version list drops 2026-07-28, initialize advertises resources+prompts", async () => {
    expect([...SUPPORTED_MCP_PROTOCOL_VERSIONS]).toEqual(["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]);
    const { deps } = mkDeps();
    const r = (await rpc(deps, "initialize", { protocolVersion: "2026-07-28" })).result;
    expect(r.protocolVersion).toBe("2025-11-25");
    expect(r.capabilities.resources).toEqual({}); expect(r.capabilities.prompts).toEqual({});
  });
  test("every tool has outputSchema; tools/call returns structuredContent; hash derives from TOOL_DEFS", async () => {
    const { deps } = mkDeps();
    const list = (await rpc(deps, "tools/list")).result;
    expect(list.tools.length).toBe(15);
    for (const t of list.tools) expect(t.outputSchema.type).toBe("object");
    const res = await call(deps, "bp_get_contract", { node_id: "root" });
    expect(res.structuredContent._prefix.freshness_state).toBe("FRESH");
    expect(res.content[0].text).toContain('"_prefix"');
    expect(MCP_TOOLS_SHA256).toBe(sha256Hex(canonicalJson(TOOL_DEFS)));
    expect(TOOL_DEFS).toBe(MCP_TOOLS); expect(verifyMcpToolsPin()).toBe(true); expect(verifyMcpToolsPin("0".repeat(64))).toBe(false);
  });
  test("resources/list|read and prompts/list|get", async () => {
    const { deps } = mkDeps({ listNodeIds: async () => ["root"] });
    expect((await rpc(deps, "resources/list")).result.resources[0].uri).toBe("bp://contract/root");
    const read = (await rpc(deps, "resources/read", { uri: "bp://contract/root" })).result;
    expect(JSON.parse(read.contents[0].text)._prefix.freshness_state).toBe("FRESH");
    expect((await rpc(deps, "resources/read", { uri: "bp://contract/missing" })).error.code).toBe(-32002);
    expect((await rpc(deps, "resources/read", { uri: "file:///etc/passwd" })).error.code).toBe(-32602);
    expect((await rpc(deps, "prompts/list")).result.prompts.map((p: { name: string }) => p.name)).toEqual(["impact-check", "contract-audit"]);
    expect((await rpc(deps, "prompts/get", { name: "impact-check", arguments: { node_id: "root" } })).result.messages[0].content.text).toContain("bp_blast_radius");
  });
  test("stdio: newline-delimited JSON-RPC in, one response line out, notifications silent, errors to stderr only", async () => {
    const { deps } = mkDeps(), input = new PassThrough(), out: string[] = [], err: string[] = [];
    const done = runStdio(deps, input, { write: (s) => out.push(s) }, { write: (s) => err.push(s) });
    input.write(`${JSON.stringify({ jsonrpc: "2.0", id: 7, method: "ping" })}\n${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\nnot json\n`);
    input.end(); await done;
    expect(out.length).toBe(2); // ping + parse error; notification produced nothing
    expect(JSON.parse(out[0]!).id).toBe(7); expect(out.every((l) => l.endsWith("\n") && !l.slice(0, -1).includes("\n"))).toBe(true); expect(err.length).toBe(0);
  });
});

describe("ENG-4 deployment auth", () => {
  const { deps } = mkDeps(), auth = { allowedHosts: ["bp.example.com"], bearerTokens: ["tok-0123456789abcdef"] };
  const req = (method: string, path: string, h: Record<string, string> = {}, body?: string) => handleQueryPlaneRequest(deps, new Request(`http://bp.example.com${path}`, { method, headers: { host: "bp.example.com", ...h }, ...(body ? { body } : {}) }), auth);
  const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }), json = { "content-type": "application/json" };
  test("Host allowlist + Bearer: 401 + WWW-Authenticate on POST/DELETE/HTTP endpoints", async () => {
    const evil = await handleQueryPlaneRequest(deps, new Request("http://evil.test/mcp", { method: "POST", headers: { host: "evil.test", ...json }, body }), auth);
    expect(evil.status).toBe(403);
    for (const [m, p, b] of [["POST", "/mcp", body], ["DELETE", "/mcp", undefined], ["GET", "/v1/contracts/root", undefined]] as const) {
      const r = await req(m, p, m === "POST" ? json : {}, b);
      expect(r.status).toBe(401); expect(r.headers.get("www-authenticate")).toBe("Bearer");
    }
    expect((await req("POST", "/mcp", { ...json, authorization: "Bearer wrong-token-0123456789" }, body)).status).toBe(401);
    expect((await req("POST", "/mcp", { ...json, authorization: "Bearer tok-0123456789abcdef" }, body)).status).toBe(200);
  });
  test("DELETE /mcp -> 204 (authed), GET /mcp -> 405 Allow: POST, DELETE", async () => {
    const ok = { authorization: "Bearer tok-0123456789abcdef" };
    expect((await req("DELETE", "/mcp", ok)).status).toBe(204);
    const g = await req("GET", "/mcp", ok);
    expect(g.status).toBe(405); expect(g.headers.get("allow")).toBe("POST, DELETE");
  });
  test("default stays strict loopback", async () => {
    const r = await handleQueryPlaneRequest(deps, new Request("http://bp.example.com/healthz", { headers: { host: "bp.example.com" } }));
    expect(r.status).toBe(403);
  });
  test("non-loopback bind fails closed without BOTH allowlist and tokens", () => {
    expect(() => resolveRemoteAccess("0.0.0.0", undefined, undefined)).toThrow("REFUSING_NON_LOOPBACK_BIND");
    expect(() => resolveRemoteAccess("0.0.0.0", "bp.example.com", undefined)).toThrow("REFUSING_NON_LOOPBACK_BIND");
    expect(() => resolveRemoteAccess("::", undefined, "tok-0123456789abcdef")).toThrow("REFUSING_NON_LOOPBACK_BIND");
    expect(() => resolveRemoteAccess("0.0.0.0", "*", "tok-0123456789abcdef")).toThrow("wildcards");
    expect(resolveRemoteAccess("0.0.0.0", "bp.example.com", "tok-0123456789abcdef").allowedHosts).toEqual(["bp.example.com"]);
    expect(resolveRemoteAccess("127.0.0.1", undefined, undefined).bearerTokens).toEqual([]);
  });
});

describe("ENG-4 sessions, ack, fix_path, tiers", () => {
  const taintSetup = (f: Fake) => f.nodes.set("risky", mkNode("risky", { non_omittable_risks: ["auth"] }));
  test("ack_token is in content[0].text AND structuredContent; callers are isolated; stripped headers never strand", async () => {
    const t = memTaint(), { deps } = mkDeps({ sessionSecret: "s".repeat(32), sessionTaintStore: t.store }, taintSetup);
    const a = await call(deps, "bp_get_contract", { node_id: "risky", session_id: "sess1" }, { caller: "callerA" });
    const tok = a.structuredContent.ack_token as string;
    expect(tok).toStartWith("ack1."); expect(a.content[0].text).toContain(tok); expect(a.structuredContent.ack_instructions).toBeTruthy(); expect(a._meta.headers["X-Blueprint-Ack-Token"]).toBe(tok);
    const blocked = await call(deps, "bp_get_contract", { node_id: "root", session_id: "sess1" }, { caller: "callerA" });
    expect(blocked._meta.http_status).toBe(409);
    expect(blocked.structuredContent.fix_path.action).toBe("resend_with_ack_token"); expect(blocked.content[0].text).toContain("FIX_PATH");
    const other = await call(deps, "bp_get_contract", { node_id: "root", session_id: "sess1" }, { caller: "callerB" });
    expect(other._meta.http_status).toBe(200); // same raw session_id, different principal: untouched
    expect([...t.m.keys()].every((k) => k.startsWith("callerA."))).toBe(true);
    expect((await call(deps, "bp_get_contract", { node_id: "root", session_id: "sess1", ack_token: tok }, { caller: "callerA" }))._meta.http_status).toBe(200);
    expect((await call(deps, "bp_get_contract", { node_id: "root", session_id: "sess1", ack_token: tok }, { caller: "callerB" }))._meta.http_status).toBe(200); // B's token for A's namespace is irrelevant
  });
  test("ack at overlay seq N then SAME-reason re-taint at SAME seq N reopens: old token dead, fresh token issued (taint_event_seq)", async () => {
    let ev = 0; const m = new Map<string, SessionTaintRecord>();
    const store = { getTaint: async (s: string) => m.get(s) ?? null, recordTaint: async (r: SessionTaintRecord) => { const prev = m.get(r.session_id); if (prev && !r.force_new) return prev; const out = { ...r, force_new: undefined, taint_event_seq: ++ev }; m.set(r.session_id, out); return out; } };
    const { deps } = mkDeps({ sessionSecret: "s".repeat(32), sessionTaintStore: store }, taintSetup);
    const a = await call(deps, "bp_get_contract", { node_id: "risky", session_id: "s9" }), t1 = a.structuredContent.ack_token as string;
    const b = await call(deps, "bp_get_contract", { node_id: "risky", session_id: "s9", ack_token: t1 }); // acks T1, re-taints same reason, same overlay seq
    expect(b._meta.http_status).toBe(200); const t2 = b.structuredContent.ack_token as string; expect(t2).toBeTruthy(); expect(t2).not.toBe(t1);
    const c = await call(deps, "bp_get_contract", { node_id: "root", session_id: "s9", ack_token: t1 });
    expect(c._meta.http_status).toBe(409); expect(c.structuredContent.fix_path.action).toBe("resend_with_ack_token");
    expect((await call(deps, "bp_get_contract", { node_id: "root", session_id: "s9", ack_token: t2 }))._meta.http_status).toBe(200);
  });
  test("fix_path on BLOCK 409, snapshot 412 and skew 503; allow_stale gives degraded 200", async () => {
    const { f, deps } = mkDeps({}, (x) => x.nodes.set("held", mkNode("held", { state: "DISPUTED" })));
    const blk = await call(deps, "bp_get_contract", { node_id: "held" });
    expect(blk._meta.http_status).toBe(409); expect(blk.structuredContent.fix_path).toMatchObject({ action: "reverify_then_retry", command: expect.stringContaining("--auto") }); expect(blk.content[0].text).toContain("FIX_PATH");
    const pin = await call(deps, "bp_get_contract", { node_id: "root", snapshot: { overlay_epoch_uuid: "other", logical_seq: 1 } });
    expect(pin._meta.http_status).toBe(412); expect(pin.structuredContent.fix_path.action).toBe("drop_snapshot_pin");
    f.skew = new FactIndexSkewError("watermark behind", 7);
    const sk = await call(deps, "bp_get_contract", { node_id: "root" });
    expect(sk._meta.http_status).toBe(503); expect(sk.structuredContent.fix_path.hint).toContain("allow_stale");
    const ok = await call(deps, "bp_get_contract", { node_id: "root", allow_stale: true });
    expect(ok._meta.http_status).toBe(200);
    expect(ok.structuredContent).toMatchObject({ degraded: true, trust_verdict: "STALE", stale_reason: "FACT_INDEX_SKEW", watermark_lag: 7 });
    expect(ok.structuredContent._prefix.freshness_state).toBe("STALE");
  });
  test("tier/gear + latency reported; fast_inner is 1-hop and never merge-certifying", async () => {
    const { f, deps } = mkDeps({}, (x) => { x.depCount = 3; });
    const fast = await call(deps, "bp_blast_radius", { node_id: "root", max_depth: 5, tier: "fast_inner" });
    expect(fast.structuredContent).toMatchObject({ execution_tier: "fast_inner", gear: "gear1_inner" }); expect(fast.structuredContent.latency_ms).toBeGreaterThanOrEqual(0);
    expect(f.lastBlast.maxDepth).toBe(1); expect(fast.structuredContent._prefix.drift_flags).toContain("FAST_INNER_1HOP_NOT_MERGE_CERTIFYING");
    expect((await call(deps, "bp_blast_radius", { node_id: "root", max_depth: 5 })).structuredContent).toMatchObject({ execution_tier: "strict_outer", gear: "gear2_pr" });
    expect((await call(deps, "bp_blast_radius", { node_id: "root", gear: "gear3_risk" })).structuredContent).toMatchObject({ execution_tier: "strict_outer", gear: "gear3_risk" });
    const merge = await call(deps, "bp_check_merge", { node_ids: ["root"], tier: "fast_inner" });
    expect(JSON.parse(merge.content[0].text)).toMatchObject({ mergeable: true, merge_certified: false });
    expect((await call(deps, "bp_get_contract", { node_id: "root", tier: "bogus" }))._meta.http_status).toBe(400);
  });
  test("include_lexical returns separate labeled candidates; query_vector reaches the retriever", async () => {
    const { f, deps } = mkDeps();
    const r = await call(deps, "bp_blast_radius", { node_id: "root", include_lexical: true });
    expect(r.structuredContent.lexical_candidates).toEqual(["lex-1", "lex-2"]); expect(r.structuredContent.warnings).toEqual(["LEXICAL_CANDIDATE_UNVERIFIED"]);
    expect((await call(deps, "bp_blast_radius", { node_id: "root" })).structuredContent.lexical_candidates).toBeUndefined();
    await call(deps, "bp_search_contracts", { query: "q", query_vector: [1, 0, 0] });
    expect(f.lastSearch?.queryVector).toEqual([1, 0, 0]);
    expect((await call(deps, "bp_search_contracts", { query: "q", query_vector: ["x"] }))._meta.http_status).toBe(400);
  });
  test("FALLBACK_NONCES: TTL sweep + bounded LRU never bricks with 503; replay still caught", async () => {
    let now = 1_000_000; const key = "k".repeat(32), warns: string[] = [], origWarn = console.warn; console.warn = (m: string) => { warns.push(m); };
    try {
      const { deps } = mkDeps({ overrideKeys: { k1: key }, audit: () => {}, nowMs: () => now, fallbackNonceMax: 3 }, (f) => f.nodes.set("held", mkNode("held", { state: "DISPUTED" })));
      const ov = (n: string) => { const o = { actor_id: "a", reason_code: "r", expires_at_ms: now + 60_000 }; return { ...o, token: signOverrideToken(key, { key_id: "k1", actor_id: "a", method: "MCP", path: "/mcp", node_id: "held", overlay_epoch_uuid: EPOCH, reason_code: "r", expires_at_ms: o.expires_at_ms, nonce: n }) }; };
      for (let i = 0; i < 3; i++) expect((await call(deps, "bp_get_contract", { node_id: "held", override: ov(`n${i}`) }))._meta.http_status).toBe(200);
      expect((await call(deps, "bp_get_contract", { node_id: "held", override: ov("n3") }))._meta.http_status).toBe(503); // full of LIVE nonces: fail closed, never evict
      expect((await call(deps, "bp_get_contract", { node_id: "held", override: ov("n0") }))._meta.http_status).toBe(409); // oldest live nonce still replay-rejected
      now += 61_000; // all expired: sweep makes room
      const ov2 = (n: string) => { const e = now + 60_000; return { actor_id: "a", reason_code: "r", expires_at_ms: e, token: signOverrideToken(key, { key_id: "k1", actor_id: "a", method: "MCP", path: "/mcp", node_id: "held", overlay_epoch_uuid: EPOCH, reason_code: "r", expires_at_ms: e, nonce: n }) }; };
      expect((await call(deps, "bp_get_contract", { node_id: "held", override: ov2("n9") }))._meta.http_status).toBe(200);
      expect(warns.filter((w) => w.startsWith("NONCE_STORE_PROCESS_LOCAL")).length).toBe(1);
    } finally { console.warn = origWarn; }
  });
});

describe("ENG-4 envelope budget + ranking + wall countermeasures", () => {
  test("search with 50 hits and blast with 100 deps stay under the true total byte ceiling, paginate, and flag lossy", async () => {
    const { deps } = mkDeps({}, (f) => { f.hitCount = 50; f.depCount = 100; });
    for (const r of [await call(deps, "bp_search_contracts", { query: "q", limit: 50 }), await call(deps, "bp_blast_radius", { node_id: "root" })]) {
      expect(Buffer.byteLength(r.content[0].text, "utf8")).toBeLessThanOrEqual(8192);
      expect(Buffer.byteLength(JSON.stringify(r.structuredContent._prefix) + r.structuredContent.summary, "utf8")).toBeLessThan(8192);
      expect(r.structuredContent).toMatchObject({ lossy_compression: true, handles_truncated: true });
      expect(r.structuredContent.next_offset).toBeGreaterThan(0); expect(r.structuredContent.total_handles).toBeGreaterThan(r.structuredContent.next_offset);
      expect(r.structuredContent.must_read_spans.length).toBeGreaterThan(0);
      expect(r.structuredContent._prefix.drift_flags).toContain("LOSSY_COMPRESSION");
    }
    const first = await call(deps, "bp_search_contracts", { query: "q", limit: 50 });
    const next = await call(deps, "bp_search_contracts", { query: "q", limit: 50, handle_offset: first.structuredContent.next_offset });
    expect(Object.keys(next.structuredContent.handles)[0]).not.toBe(Object.keys(first.structuredContent.handles)[0]);
    const compact = await call(deps, "bp_search_contracts", { query: "q", limit: 50, compact: true });
    expect(Buffer.byteLength(compact.content[0].text, "utf8")).toBeLessThanOrEqual(2048);
  });
  test("fitEnvelope caps flags, preserves risks, clips summary last, and never exceeds the ceiling", () => {
    const env: CanonicalEnvelope = { _prefix: { overlay_cursor: { overlay_epoch_uuid: EPOCH, logical_seq: 1 }, contract_sha256: SHA, ir_schema_version: "1.0.0", freshness_state: "FRESH", taint_flags: Array.from({ length: 200 }, (_, i) => `T${i}`), non_omittable_risks: ["auth"], drift_flags: Array.from({ length: 200 }, (_, i) => `D${i}`), omitted_sections_count: 0, retrieval_precedence: "CONFIRMED_FIRST", advisory_headers: [] }, summary: "é".repeat(1000), handles: Object.fromEntries(Array.from({ length: 80 }, (_, i) => [`h${String(i).padStart(3, "0")}`, `bp://handle/contract/${"z".repeat(60)}${i}`])) };
    for (const max of [2048, 4096, 8192]) {
      const { json, ledger } = fitEnvelope(env, { maxTotalBytes: max });
      expect(Buffer.byteLength(json, "utf8")).toBeLessThanOrEqual(max);
      const p = JSON.parse(json); expect(p._prefix.taint_flags.length).toBeLessThanOrEqual(32); expect(p._prefix.non_omittable_risks).toEqual(["auth"]);
      expect(ledger.lossy_compression).toBe(true); expect(ledger.omitted_invariants_count).toBeGreaterThan(0);
    }
  });
  test("exact unconfirmed hit beats weakly related confirmed doc; confirmed still wins close ties", () => {
    const rank = (c: Array<{ id: string; is_confirmed: boolean; score: number }>) => rankEligibleCandidates(c.map((x) => ({ ...x, state: "FRESH" as TrustState }))).map((x) => x.id);
    expect(rank([{ id: "weak-confirmed", is_confirmed: true, score: 0.005 }, { id: "exact-unconfirmed", is_confirmed: false, score: 0.049 }])).toEqual(["exact-unconfirmed", "weak-confirmed"]);
    expect(rank([{ id: "a-unconfirmed", is_confirmed: false, score: 0.033 }, { id: "z-confirmed", is_confirmed: true, score: 0.03 }])).toEqual(["z-confirmed", "a-unconfirmed"]);
    expect(rank([{ id: "b", is_confirmed: true, score: 1 }, { id: "a", is_confirmed: true, score: 1 }])).toEqual(["a", "b"]);
  });
  test("visceral first-screen formatter prints count + top 3 concrete risks", () => {
    const out = formatVisceralRiskSummary([{ kind: "MIGRATION_PREFIX_COLLISION", detail: "0007_a.sql vs 0007_b.sql" }, { kind: "UNGUARDED_ENV", detail: "process.env.STRIPE_KEY read without default" }, { kind: "SEAM_MISMATCH", detail: "POST /v1/x expects int, client sends string" }, { kind: "EXTRA", detail: "hidden" }]);
    expect(out.split("\n")[0]).toBe("bp: 4 risks found"); expect(out).toContain("1. [MIGRATION_PREFIX_COLLISION]"); expect(out).not.toContain("hidden"); expect(out).toContain("1 more");
    expect(formatVisceralRiskSummary([])).toBe("bp: 0 risks found");
  });
});

describe("ENG-4 source drill-down + governance tools", () => {
  const root = mkdtempSync(join(tmpdir(), "bp-eng4-")), outside = mkdtempSync(join(tmpdir(), "bp-eng4-out-"));
  writeFileSync(join(root, "a.ts"), Array.from({ length: 300 }, (_, i) => `line ${i + 1}`).join("\n"));
  writeFileSync(join(root, "secret.ts"), ["const x = 1;\nconst pass", 'word = "hunter2', 'hunter2hunter2";\n'].join(""));
  writeFileSync(join(root, "bin.dat"), Buffer.from([1, 2, 0, 3]));
  writeFileSync(join(outside, "loot.txt"), "top secret");
  symlinkSync(join(outside, "loot.txt"), join(root, "escape.txt")); symlinkSync(join(root, "nope"), join(root, "dangling.txt")); mkdirSync(join(root, "dir"));
  const { deps } = mkDeps({ repoRoot: root });
  test("bp_read_span confines, paginates and redacts", async () => {
    for (const p of ["../x", "a/../../x", "/etc/passwd", "a.ts\0", "escape.txt", "dangling.txt", "dir", "bin.dat", "missing.ts"]) {
      const r = await call(deps, "bp_read_span", { path: p });
      expect([403, 400]).toContain(r._meta.http_status); expect(r.content[0].text).not.toContain("top secret");
      if (p !== "a.ts\0") expect(r._meta.http_status).toBe(403);
    }
    const page = await call(deps, "bp_read_span", { path: "a.ts" });
    expect(page.structuredContent).toMatchObject({ start_line: 1, end_line: 200, next_start_line: 201, total_lines: 300 });
    const p2 = await call(deps, "bp_read_span", { path: "a.ts", start_line: 201 });
    expect(p2.structuredContent).toMatchObject({ end_line: 300, next_start_line: null });
    const sec = await call(deps, "bp_read_span", { path: "secret.ts" });
    expect(sec.structuredContent.text).not.toContain("hunter2"); expect(sec.structuredContent.scrubbed).toBeGreaterThan(0);
    expect((await runTool({ ...deps, repoRoot: undefined } as QueryPlaneDeps, "bp_read_span", { path: "a.ts" })).status).toBe(503);
  });
  // RS-03: st_nlink>1 can't be proven link-free outside repoRoot in O(1) (inodes store no parent dirs), so fail closed like bp-native (mcp.cpp st_nlink>1).
  test("bp_read_span RS-03 refuses hard-linked files fail-closed, single-link still reads", async () => {
    const MARK = "RS03-EXTERNAL-LOOT";
    writeFileSync(join(outside, "rs03.txt"), MARK + "\n"); linkSync(join(outside, "rs03.txt"), join(root, "rs03-hl.txt"));
    const r = await call(deps, "bp_read_span", { path: "rs03-hl.txt" });
    expect(r._meta.http_status).toBe(403); expect(JSON.stringify(r)).not.toContain(MARK);
    writeFileSync(join(root, "multi.txt"), "inside\n"); linkSync(join(root, "multi.txt"), join(root, "multi2.txt")); // in-repo multi-link also refused
    expect((await call(deps, "bp_read_span", { path: "multi2.txt" }))._meta.http_status).toBe(403);
    const ok = await call(deps, "bp_read_span", { path: "a.ts" });
    expect(ok._meta.http_status).toBe(200);
  });
  test("bp_read_span denies sensitive paths lexically even when they do not exist (OS/FS independent)", async () => {
    for (const p of ["ſecrets/nonexistent.txt", "Secrets/x/y.txt", ".git/nope", ".e" + "nv.nonexistent"]) { const r = await call(deps, "bp_read_span", { path: p }); expect([p, r._meta.http_status, r.content[0].text]).toEqual([p, 403, expect.stringContaining("SENSITIVE_PATH_DENIED")]); }
  });
  test("bp_read_span denies sensitive files and scrubs before clipping", async () => {
    mkdirSync(join(root, ".git")); mkdirSync(join(root, "secrets"));
    writeFileSync(join(root, ".git", "config"), "[remote] url = x"); writeFileSync(join(root, ".env"), "A=1"); writeFileSync(join(root, "secrets", "api.txt"), "k"); writeFileSync(join(root, ".git-credentials"), "x");
    writeFileSync(join(root, "id_rsa.pub"), "k"); mkdirSync(join(root, ".blueprint")); writeFileSync(join(root, ".blueprint", "profile.json"), JSON.stringify({ planner: { sensitive_paths: ["vault"] } })); mkdirSync(join(root, "vault")); writeFileSync(join(root, "vault", "x.txt"), "k");
    symlinkSync(join(root, ".env"), join(root, "innocent.txt"));
    for (const p of [".git/config", ".env", "secrets/api.txt", "\u017fecrets/api.txt", ".git-credentials", "id_rsa.pub", "vault/x.txt", "innocent.txt"]) { const r = await call(deps, "bp_read_span", { path: p }); expect(r._meta.http_status).toBe(403); expect(r.content[0].text).toContain(p === "innocent.txt" ? "SENSITIVE_PATH_DENIED" : "SENSITIVE_PATH_DENIED"); }
    writeFileSync(join(root, ".envrc"), "A=1"); writeFileSync(join(root, "id_rsa"), "k"); // cased variants hit the same file on case-insensitive APFS, and 403 (missing) elsewhere
    for (const p of [".ENV", ".Git/config", "Secrets/api.txt", ".envrc", "ID_RSA"]) { const r = await call(deps, "bp_read_span", { path: p }); expect(r._meta.http_status).toBe(403); }
    const secret = "password = \"" + "Zq9".repeat(12) + "\"";
    writeFileSync(join(root, "long.ts"), "a".repeat(16384 - 20) + secret + "\nnext");
    const r = await call(deps, "bp_read_span", { path: "long.ts" });
    expect(r.content[0].text).not.toContain("Zq9"); expect(r.structuredContent.text.length).toBeGreaterThan(0);
  });
  test("bp_get_handle sections + byte paging keep _prefix first", async () => {
    const { deps: d } = mkDeps({}, (f) => { f.text = "é".repeat(3000); f.handles = { source: "bp://handle/source/a.ts" }; });
    const h = "bp://handle/contract/root";
    const p1 = await call(d, "bp_get_handle", { handle: h, section: "full", offset_bytes: 0, max_bytes: 1001 });
    expect(p1.content[0].text.startsWith('{"_prefix"')).toBe(true);
    expect(p1.structuredContent).toMatchObject({ section: "full", total_bytes: 6000, offset_bytes: 0 }); expect(p1.structuredContent.next_offset_bytes % 2).toBe(0);
    const p2 = await call(d, "bp_get_handle", { handle: h, section: "full", offset_bytes: p1.structuredContent.next_offset_bytes, max_bytes: 16384 });
    expect(p2.structuredContent.next_offset_bytes).toBeNull(); expect(p1.structuredContent.text + p2.structuredContent.text).toBe("é".repeat(3000));
    expect((await call(d, "bp_get_handle", { handle: h, section: "source" })).structuredContent.text).toBe("bp://handle/source/a.ts");
    expect((await call(d, "bp_get_handle", { handle: h, max_bytes: 99999 }))._meta.http_status).toBe(400);
  });
  test("bp_test_impact / bp_verify_receipt / bp_check_merge", async () => {
    expect(JSON.parse((await call(deps, "bp_test_impact", { changed_files: ["a.ts"] })).content[0].text)).toMatchObject({ full_suite_required: true, fallback_reasons: ["CODE_GRAPH_UNAVAILABLE"] });
    const graph = { nodes: [], edges: [], truncated: false, graph_sha256: "g" };
    const planned = JSON.parse((await call({ ...deps, planTests: (f: string[]) => planImpactedTests(f, graph) } as QueryPlaneDeps, "bp_test_impact", { changed_files: ["packages/x/src/a.ts"] })).content[0].text);
    expect(planned.plan_sha256).toBeTruthy(); expect(Array.isArray(planned.selected_tests)).toBe(true);
    const state = Object.keys(RECEIPT_TRUTH_TABLE.non_pass_receipt_truth_table)[0]!;
    expect(JSON.parse((await call(deps, "bp_verify_receipt", { state })).content[0].text)).toMatchObject({ state, receipt_action: RECEIPT_TRUTH_TABLE.non_pass_receipt_truth_table[state]!.action });
    expect((await call(deps, "bp_verify_receipt", { state: "bad state!" }))._meta.http_status).toBe(400);
    const { deps: d } = mkDeps({}, (f) => { f.nodes.set("held", mkNode("held", { state: "DISPUTED" })); f.nodes.set("tainted", mkNode("tainted", { taint_flags: ["X"] })); });
    const bad = await call(d, "bp_check_merge", { node_ids: ["root", "held", "tainted", "ghost"] });
    expect(bad._meta.http_status).toBe(409);
    expect(bad.structuredContent.blocking.map((b: { reason: string }) => b.reason)).toEqual(["HOLD_DISPUTED", "TAINTED", "NODE_NOT_FOUND"]); expect(bad.structuredContent.mergeable).toBe(false);
    expect(bad.structuredContent.fix_path.action).toBe("inspect_error");
    expect((await call(d, "bp_check_merge", { node_ids: ["root"] })).structuredContent).toMatchObject({ mergeable: true, merge_certified: true });
  });
  test("bp_plan_change returns blast + invariants + tests + counterexamples in < 2 KB", async () => {
    const { deps: d } = mkDeps({ planTests: (f) => planImpactedTests(f, { nodes: [], edges: [], truncated: false, graph_sha256: "g" }) }, (f) => { f.depCount = 60; f.nodes.set("db:orders", mkNode("db:orders", { non_omittable_risks: ["schema_drop", "auth", "money", "abi_break", "external_send"] })); });
    const r = await call(d, "bp_plan_change", { targets: ["db:orders", "ghost-target"] });
    const text = r.content[0].text, body = JSON.parse(text);
    expect(Buffer.byteLength(text, "utf8")).toBeLessThan(2048);
    expect(body.blast_radius.verified_dependents).toBe(60); expect(body.blast_radius.lexical_unverified).toBe(2);
    expect(body.min_invariants).toContain("schema_drop"); expect(body.counterexample_warnings.join(" ")).toContain("column rename breaks dependent queries/webhooks");
    expect(body.smallest_test_set).toHaveProperty("tests"); expect(body.first_screen).toContain("risks found"); expect(body.unresolved).toEqual(["ghost-target"]);
    expect(toolCallResult({ status: 200, headers: {}, body: text }).structuredContent.blast_radius).toBeTruthy();
    expect(body.first_screen).toContain("1 unresolved target(s) — impact UNKNOWN");
  });
  test("bp_plan_change: taint-gated, skew fails closed, no false green, fuzzy hits stay unverified", async () => {
    const t = memTaint(), { deps: d, f } = mkDeps({ sessionSecret: "s".repeat(32), sessionTaintStore: t.store }, (f) => { f.nodes.set("risky", mkNode("risky", { non_omittable_risks: ["auth"] })); f.hitCount = 1; });
    const a = await call(d, "bp_get_contract", { node_id: "risky", session_id: "sp" });
    expect((await call(d, "bp_plan_change", { targets: ["root"], session_id: "sp" }))._meta.http_status).toBe(409);
    expect((await call(d, "bp_plan_change", { targets: ["root"], session_id: "sp", ack_token: a.structuredContent.ack_token }))._meta.http_status).toBe(200);
    const fz = JSON.parse((await call(d, "bp_plan_change", { targets: ["fuzzy-name"] })).content[0].text);
    expect(fz.blast_radius.verified_dependents).toBe(0); expect(fz.search_unverified[0].resolved_by).toBe("search_unverified"); expect(fz.first_screen).not.toContain("0 risks found"); expect(fz.first_screen).toContain("impact UNKNOWN");
    f.blastRadius = (async () => ({ ok: false, code: "FACT_INDEX_SKEW", detail: "lag" })) as never;
    expect((await call(d, "bp_plan_change", { targets: ["root"] }))._meta.http_status).toBe(503);
  });
});

describe("ENG-4 canonical bp-profile/1.0 alignment", () => {
  const golden = join(import.meta.dir, "fixtures", "profile.v1.golden.json");
  const repoWith = (obj: unknown) => { const r = mkdtempSync(join(tmpdir(), "bp-prof-")); mkdirSync(join(r, ".blueprint")); writeFileSync(join(r, ".blueprint", "profile.json"), JSON.stringify(obj)); return r; };
  test("golden loads with canonical sha; bogus key fails closed; research objects validate", () => {
    const g = JSON.parse(require("node:fs").readFileSync(golden, "utf8"));
    expect(loadProjectProfile(repoWith(g)).profile_sha256).toBe("0329216bdef2bb422fe8a9775f6a79171d9bf4f9b67f94255644f6edc704e63b");
    expect(() => loadProjectProfile(repoWith({ ...g, bogus: 1 }))).toThrow("PROFILE_INVALID");
    expect(loadProjectProfile(repoWith({ schema: "bp-profile/1.0", research: { budget_override: { max_rounds: 3, max_searches: 10, max_fetches: 20 }, decay_days: { cve: 7, api_limits: 30, benchmark: 90 } } })).profile.research).toHaveProperty("decay_days");
    expect(() => loadProjectProfile(repoWith({ schema: "bp-profile/1.0", research: { budget_override: 5 } }))).toThrow("PROFILE_INVALID");
    expect(() => loadProjectProfile(repoWith({ schema: "bp-profile/1.0", research: { decay_days: { cve: 0 } } }))).toThrow("PROFILE_INVALID");
    expect(() => loadProjectProfile(repoWith({ schema: "bp-profile/1.0", research: { budget_override: { max_rounds: 11 } } }))).toThrow("PROFILE_INVALID");
  });
});

describe("ENG-4 kernel recordTaint dedupe (live PG)", () => {
  test("identical reasons add no ledger row and keep the same seq; new reasons append once", async () => {
    await resetOverlay();
    const ledger = new GovernanceLedger(OVERLAY_URL), admin = new SQL(OVERLAY_URL), sid = `dedupe-${Date.now()}`;
    const count = async () => Number((await admin`SELECT count(*)::int AS c FROM bp_ledger WHERE kind = 'SESSION_TAINT' AND subject_id = ${`session:${sid}`}`)[0]!.c);
    try {
      const rec = { session_id: sid, tainted_at_seq: 3, overlay_epoch_uuid: "11111111-1111-4111-8111-111111111111", reasons: ["B", "A"] };
      const first = await ledger.recordTaint(rec);
      expect(await count()).toBe(1);
      const again = await ledger.recordTaint({ ...rec, reasons: ["A", "B", "A"] });
      expect(await count()).toBe(1); expect(again).toEqual(first);
      const grown = await ledger.recordTaint({ ...rec, reasons: ["C"] });
      expect(await count()).toBe(2); expect(grown.reasons).toEqual(["A", "B", "C"]);
      // reopen: same reasons at an advanced seq (after an ack of the old seq) must append a fresh row, invalidating the old ack token
      const reopened = await ledger.recordTaint({ ...rec, tainted_at_seq: 9, reasons: ["A"] });
      expect(await count()).toBe(3); expect(reopened.tainted_at_seq).toBe(9);
    } finally { await admin.close(); await ledger.close(); }
  });
});

describe("ENG-4 stdio never listens; remote needs PG nonce store", () => {
  test("--stdio with BP_BIND_HOST=0.0.0.0 selects stdio with zero HTTP listener", () => {
    expect(resolveServerMode(["--stdio"], "0.0.0.0")).toEqual({ mode: "stdio", listen: false });
    expect(resolveServerMode([], "0.0.0.0")).toEqual({ mode: "http", listen: true });
  });
  test("non-loopback bind without consumeOverrideNonce throws REMOTE_REQUIRES_PG_NONCE_STORE", () => {
    const { deps } = mkDeps();
    expect(() => createQueryPlaneServer(deps, { hostname: "0.0.0.0", port: 0, allowedHosts: ["x"], bearerTokens: ["t".repeat(20)] })).toThrow("REMOTE_REQUIRES_PG_NONCE_STORE");
  });
});
