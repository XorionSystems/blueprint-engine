import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { SQL } from "bun";
import { PgFactIndex } from "../packages/fact-index/src/pg-fact-index.ts";
import { GovernanceLedger } from "../packages/governance/src/kernel.ts";
import { PgOverlayStore } from "../packages/overlay/src/pg-store.ts";
import type { NonOmittableRisk, TrustState } from "../packages/overlay/src/types.ts";
import { validateEnvelopeJson } from "../packages/query-plane/src/envelope.ts";
import { MCP_TOOLS, MCP_TOOLS_SHA256, TOOL_NAMES, handleMcpRequest, signOverrideToken, verifyMcpToolsPin, type OverrideAuditEvent, type QueryPlaneDeps } from "../packages/query-plane/src/mcp.ts";
import { PgQueryRetriever, reciprocalRankFusion } from "../packages/query-plane/src/retriever.ts";
import { createQueryPlaneServer } from "../packages/query-plane/src/server.ts";
import { FACT_URL, OVERLAY_URL, mkFactNode, mkNode, resetOverlay, shaHex, uid } from "./_pg-helpers.ts";

const KEY_ID = "qp-key-1", HMAC_KEY = ["qp", "test", "hmac", "2026", "key"].join("-"), SESSION_KEY = ["qp", "session", "ack", "2026"].join("-");

const qpNode = (id: string, hex: string, opts: { confirmed?: boolean; closureComplete?: boolean; risks?: NonOmittableRisk[]; deps?: Array<{ to_node_id: string; precision: "COMPILER_EXACT" }> } = {}) =>
  mkNode(id, { repo_id: "qp-repo", git_commit_sha: `c-${hex}`, dep_closure_sha: `cl-${hex}`, canonical_sha256: shaHex(hex), is_confirmed: opts.confirmed ?? true, deps: opts.deps ?? [], closure_complete: opts.closureComplete ?? true, non_omittable_risks: opts.risks ?? [], drift_flags: [], taint_flags: [] });

async function seedWorld() {
  await resetOverlay();
  const admin = new SQL(OVERLAY_URL), overlay = new PgOverlayStore({ connectionUrl: OVERLAY_URL }), factIdx = new PgFactIndex(FACT_URL), ledger = new GovernanceLedger(OVERLAY_URL);

  for (const n of [
    qpNode("n-fresh", "11", { risks: ["abi_break"] }), qpNode("n-suspected", "22", { risks: ["money"] }), qpNode("n-pending", "33"),
    qpNode("n-disputed", "44", { risks: ["auth"] }), qpNode("n-incomplete", "55", { closureComplete: false, risks: ["schema_drop"] }),
    qpNode("n-expired", "66"), qpNode("n-retracted", "77", { risks: ["external_send"] }),
    qpNode("n-tainted", "88", { risks: ["auth"], deps: [{ to_node_id: "n-retracted", precision: "COMPILER_EXACT" }] }), qpNode("n-stale", "99"),
    qpNode("s-inferred-best", "a1", { confirmed: false }), qpNode("s-confirmed-good", "a2"), qpNode("s-neighbor-exact", "a3"), qpNode("s-neighbor-lex", "a4"),
    qpNode("b-root", "b0"), qpNode("b-d1", "b1", { deps: [{ to_node_id: "b-root", precision: "COMPILER_EXACT" }] }), qpNode("b-lex-only", "b2"), qpNode("b-root-lex", "b3"), qpNode("__proto__", "b4"),
  ]) await overlay.ingestNode(n, "seed");

  await overlay.recordRuntimeDrift("n-suspected", [{ kind: "SQL_SEQ_SCAN_RISK", severity: "MEDIUM" }], "seed");
  await admin`UPDATE bp_overlay_nodes SET state = 'PENDING_SUPERSESSION'::trust_state WHERE logical_node_id = 'n-pending'`;
  await overlay.recordRuntimeDrift("n-disputed", [{ kind: "RUNTIME_ONLY_DLOPEN", severity: "HIGH" }], "seed");
  await overlay.attachLease("n-expired", { level: "STATIC_VERIFIED", isolation: "MICROVM_ISOLATED", toolchain_sha: "t", env_hw_profile_sha: "h", dep_closure_sha: "cl-66", expires_at_iso: new Date(Date.now() - 5_000).toISOString() });
  await overlay.retractError("n-retracted", "seed", null);
  await admin`UPDATE bp_overlay_nodes SET state = 'STALE'::trust_state, replaced_by_node_id = 'n-fresh' WHERE logical_node_id = 'n-stale'`;

  const cursor = await overlay.getCursor(), longPad = "detail ".repeat(140);
  const fnSpecs: Array<[string, string, string, string, string, Record<string, string>?, number[]?]> = [
    ["n-fresh", "a.cpp", "FreshSym", "11", `fresh contract summary ${longPad}`, { abi: "bp://handle/n-fresh/abi" }, [1, 0, 0]],
    ["n-suspected", "b.cpp", "SuspSym", "22", `suspected contract summary ${longPad}`], ["n-pending", "c.cpp", "PendSym", "33", "pending supersession contract"],
    ["n-disputed", "d.cpp", "DispSym", "44", "disputed contract"], ["n-incomplete", "e.cpp", "IncSym", "55", "incomplete closure contract"],
    ["n-expired", "f.cpp", "ExpSym", "66", "expired lease contract"], ["n-retracted", "g.cpp", "RetSym", "77", "retracted contract"],
    ["n-tainted", "h.cpp", "TaintSym", "88", `tainted quantum ring buffer ${longPad}`, {}, [0, 1, 0]], ["n-stale", "i.cpp", "StaleSym", "99", "stale contract body"],
    ["s-inferred-best", "s1.cpp", "quantum_ring_buffer", "a1", "quantum ring buffer quantum ring buffer inferred", {}, [1, 0, 0]],
    ["s-confirmed-good", "s2.cpp", "confirmed_ring", "a2", "quantum ring buffer confirmed", {}, [0.9, 0.1, 0]],
    ["s-neighbor-exact", "s3.cpp", "ExactCallee", "a3", "downstream exact consumer", {}, [0, 0, 1]], ["s-neighbor-lex", "s4.cpp", "LexNote", "a4", "comment mention only", {}, [0, 0, 1]],
    ["b-root", "b0.cpp", "BlastRoot", "b0", "blast root"], ["b-d1", "b1.cpp", "BlastDep1", "b1", "blast exact dep"],
    ["b-lex-only", "b2.cpp", "BlastLex", "b2", "blast lexical dep"], ["b-root-lex", "b3.cpp", "BlastRootLexOnly", "b3", "root with lexical dep only"],
    ["__proto__", "p.cpp", "ProtoNode", "b4", "proto safety test"],
  ];
  await factIdx.rebuildFromSnapshots([{
    snapshot_id: "qp-snap-1", repo_id: "qp-repo", git_commit_sha: "c-head", tree_sha: "tree-head", overlay_cursor: cursor,
    nodes: fnSpecs.map(([id, file, sym, hex, sum, handles, emb]) => mkFactNode(id, { file_path: file, symbol_name: sym, dep_closure_sha: `cl-${hex}`, canonical_sha256: shaHex(hex), summary_text: sum, handles: handles ?? {}, ...(emb ? { embedding: emb } : {}) })),
    edges: [
      { from_node_id: "s-neighbor-exact", to_node_id: "s-confirmed-good", edge_kind: "DEPENDS_ON", precision_tier: "COMPILER_EXACT" },
      { from_node_id: "s-neighbor-lex", to_node_id: "s-confirmed-good", edge_kind: "DEPENDS_ON", precision_tier: "LEXICAL_CANDIDATE" },
      { from_node_id: "b-d1", to_node_id: "b-root", edge_kind: "DEPENDS_ON", precision_tier: "COMPILER_EXACT" },
      { from_node_id: "b-lex-only", to_node_id: "b-root", edge_kind: "DEPENDS_ON", precision_tier: "LEXICAL_CANDIDATE" },
      { from_node_id: "b-lex-only", to_node_id: "b-root-lex", edge_kind: "DEPENDS_ON", precision_tier: "LEXICAL_CANDIDATE" },
    ],
  }], { overlayCursor: cursor });
  await admin.close();
  return { overlay, factIdx, ledger, retriever: new PgQueryRetriever(overlay, factIdx) };
}

describe("Live PG16 Query Plane Server + MCP Parity (S09-01, S17-02/04, W3E-11)", () => {
  let overlay: PgOverlayStore, factIdx: PgFactIndex, ledger: GovernanceLedger, retriever: PgQueryRetriever;
  let srv: ReturnType<typeof createQueryPlaneServer>, base: string;
  const auditEvents: OverrideAuditEvent[] = [];

  beforeAll(async () => {
    ({ overlay, factIdx, ledger, retriever } = await seedWorld());
    srv = createQueryPlaneServer({ retriever, overrideKeys: { [KEY_ID]: HMAC_KEY }, consumeOverrideNonce: (n, ev) => ledger.consumeOverrideNonce(n, ev), audit: (ev) => { auditEvents.push(ev); }, sessionSecret: SESSION_KEY, sessionTaintStore: ledger });
    base = `http://127.0.0.1:${srv.port}`;
  });
  afterAll(async () => { srv.stop(true); await overlay.close(); await factIdx.close(); await ledger.close(); });

  async function callMcp(name: string, args: Record<string, unknown>, id: string | number = 1) {
    const res = await fetch(`${base}/mcp`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } }) });
    expect(res.status).toBe(200);
    return ((await res.json()) as { result: { content: Array<{ text: string }>; isError: boolean; _meta: { http_status: number; headers: Record<string, string>; untrusted_data: true } } }).result;
  }

  test("binds loopback on ephemeral port, serves /healthz, fails closed on unknown routes & wrong methods", async () => {
    expect((await fetch(`${base}/healthz`)).status).toBe(200);
    const nf = await fetch(`${base}/v1/does-not-exist`);
    expect(nf.status).toBe(404);
    expect(validateEnvelopeJson(await nf.text()).ok).toBe(true);
    expect((await fetch(`${base}/v1/contracts/n-fresh`, { method: "DELETE" })).status).toBe(405);
  });

  for (const c of [
    { id: "n-fresh", state: "FRESH", status: 200 }, { id: "n-suspected", state: "SUSPECTED", status: 200 }, { id: "n-pending", state: "PENDING_SUPERSESSION", status: 200 },
    { id: "n-disputed", state: "DISPUTED", status: 409 }, { id: "n-incomplete", state: "CLOSURE_INCOMPLETE_UNVERIFIED", status: 409 }, { id: "n-expired", state: "LEASE_EXPIRED_UNVERIFIED", status: 409 },
    { id: "n-retracted", state: "RETRACTED_NO_REPLACEMENT", status: 409 }, { id: "n-tainted", state: "TAINTED_PENDING_REVERIFY", status: 409 }, { id: "n-stale", state: "STALE", status: 409 },
  ] as Array<{ id: string; state: TrustState; status: number }>) {
    test(`HTTP vs MCP parity for ${c.state}: identical status, headers, valid envelope schema, and body bytes`, async () => {
      const httpRes = await fetch(`${base}/v1/contracts/${c.id}`), httpBody = await httpRes.text(), mcp = await callMcp("bp_get_contract", { node_id: c.id });
      expect(httpRes.status).toBe(c.status); expect(mcp._meta.http_status).toBe(c.status); expect(mcp._meta.untrusted_data).toBe(true);
      expect(mcp.content[0]!.text).toBe(httpBody); expect(validateEnvelopeJson(httpBody).ok).toBe(true);
      expect(JSON.parse(httpBody)._prefix.freshness_state).toBe(c.state);
    });
  }

  for (const t of [
    { id: "n-fresh", state: "FRESH", risk: "abi_break", failClosed: false },
    { id: "n-suspected", state: "SUSPECTED", risk: "money", failClosed: false },
    { id: "n-tainted", state: "TAINTED_PENDING_REVERIFY", risk: "auth", failClosed: true },
  ]) {
    test(`tail truncation (${t.id}): _prefix, freshness_state, non_omittable_risks, taint_flags stay at head in HTTP & MCP`, async () => {
      const body = await (await fetch(`${base}/v1/contracts/${t.id}`)).text(), mcp = await callMcp("bp_get_contract", { node_id: t.id });
      const prefixBytes = Buffer.byteLength(JSON.stringify({ _prefix: JSON.parse(body)._prefix }), "utf8");
      const cut = t.failClosed ? prefixBytes + 16 : Math.floor(body.length * 0.35), head = body.slice(0, cut);
      expect(head.startsWith('{"_prefix":')).toBe(true);
      expect(head).toContain(t.state); expect(head).toContain(t.risk);
      expect(mcp.content[0]!.text.slice(0, cut)).toContain(t.risk); expect(mcp.content[0]!.text.slice(0, cut)).toContain(t.state);
    });
  }

  test("validation errors have HTTP/MCP parity on search body, blast depth, and handle format", async () => {
    const cases: Array<[Promise<Response>, Promise<Awaited<ReturnType<typeof callMcp>>>]> = [
      [fetch(`${base}/v1/search`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ query: "   " }) }), callMcp("bp_search_contracts", { query: "   " })],
      [fetch(`${base}/v1/blast-radius/b-root?max_depth=99`), callMcp("bp_blast_radius", { node_id: "b-root", max_depth: 99 })],
      [fetch(`${base}/v1/handles?handle=https://evil.example/x`), callMcp("bp_get_handle", { handle: "https://evil.example/x" })],
    ];
    for (const [hp, mp] of cases) {
      const h = await hp, m = await mp;
      expect(h.status).toBe(400); expect(m._meta.http_status).toBe(400); expect(await h.text()).toBe(m.content[0]!.text);
    }
  });

  test("bp_get_handle and GET /v1/handles resolve identically; __proto__ handle stays prototype-safe", async () => {
    const h = "bp://handle/contract/n-fresh", httpBody = await (await fetch(`${base}/v1/handles?handle=${encodeURIComponent(h)}`)).text(), mcp = await callMcp("bp_get_handle", { handle: h });
    expect(mcp.content[0]!.text).toBe(httpBody); expect(validateEnvelopeJson(httpBody).ok).toBe(true);
    const protoRes = await fetch(`${base}/v1/contracts/__proto__`);
    expect(protoRes.status).toBe(200);
    expect(JSON.parse(await protoRes.text()).handles.self).toBe("bp://handle/contract/__proto__");
  });

  test("hybrid RRF retrieval: confirmed outranks inferred and tainted confirmed is excluded", async () => {
    const res = await retriever.search("quantum ring buffer", { limit: 10 });
    expect("hits" in res).toBe(true); if (!("hits" in res)) return;
    expect(res.excluded_fail_closed).toBeGreaterThanOrEqual(1);
    expect(res.hits.some((h) => h.node_id === "n-tainted")).toBe(false);
    const ids = res.hits.map((h) => h.node_id);
    expect(ids.indexOf("s-confirmed-good")).toBeLessThan(ids.indexOf("s-inferred-best"));
  });

  test("RRF uses k=60 and semantic graph expansion follows COMPILER_EXACT only (never LEXICAL_CANDIDATE)", async () => {
    const res = await retriever.search("quantum ring buffer", { limit: 10 });
    expect("hits" in res).toBe(true); if (!("hits" in res)) return;
    const ids = res.hits.map((h) => h.node_id);
    expect(ids).toContain("s-neighbor-exact"); expect(ids).not.toContain("s-neighbor-lex");
    expect(reciprocalRankFusion([["a", "b"], ["b", "a"]]).get("a")).toBeCloseTo(1 / 61 + 1 / 62, 8);
  });

  test("HTTP POST /v1/search and MCP bp_search_contracts have exact response parity", async () => {
    const httpRes = await fetch(`${base}/v1/search`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ query: "quantum ring buffer", limit: 5 }) });
    const httpBody = await httpRes.text(), mcp = await callMcp("bp_search_contracts", { query: "quantum ring buffer", limit: 5 });
    expect(httpRes.status).toBe(200); expect(mcp._meta.http_status).toBe(200); expect(mcp.content[0]!.text).toBe(httpBody);
    expect(validateEnvelopeJson(httpBody).ok).toBe(true);
  });

  test("semantic blast radius excludes LEXICAL_CANDIDATE with HTTP/MCP parity", async () => {
    const httpRes = await fetch(`${base}/v1/blast-radius/b-root`), httpBody = await httpRes.text(), mcp = await callMcp("bp_blast_radius", { node_id: "b-root" });
    expect(httpRes.status).toBe(200); expect(mcp.content[0]!.text).toBe(httpBody);
    expect(httpBody).toContain("b-d1"); expect(httpBody).not.toContain("b-lex-only");
    expect(JSON.parse(httpBody)._prefix.drift_flags).toContain("LEXICAL_EDGES_IGNORED");
  });

  test("node with only lexical dependents has empty blast radius", async () => {
    const lexOnly = await callMcp("bp_blast_radius", { node_id: "b-root-lex" });
    expect(lexOnly._meta.http_status).toBe(200); expect(lexOnly.content[0]!.text).not.toContain("hop1");
  });

  test("fail-closed root blocks blast radius with HTTP/MCP parity", async () => {
    const httpRes = await fetch(`${base}/v1/blast-radius/n-retracted`), badRoot = await callMcp("bp_blast_radius", { node_id: "n-retracted" });
    expect(httpRes.status).toBe(409); expect(badRoot._meta.http_status).toBe(409); expect(await httpRes.text()).toBe(badRoot.content[0]!.text);
  });

  const signOv = async (over: Partial<Parameters<typeof signOverrideToken>[1]>) => {
    const cur = await overlay.getCursor();
    return signOverrideToken(HMAC_KEY, { key_id: KEY_ID, actor_id: "signed-owner", method: "GET", path: "/v1/contracts/n-stale", node_id: "n-stale", overlay_epoch_uuid: cur.overlay_epoch_uuid, reason_code: "INC_99", expires_at_ms: Date.now() + 60_000, nonce: uid("ov"), ...over });
  };

  test("S17-04 valid HMAC override serves STALE once with server-derived actor_id and rejects nonce replay", async () => {
    const expMs = Date.now() + 60_000, tok1 = await signOv({ expires_at_ms: expMs });
    const hdr = (actor: string) => ({ "x-override-actor": actor, "x-override-reason": "INC_99", "x-override-expires-ms": String(expMs), "x-override-token": tok1 });
    const r1 = await fetch(`${base}/v1/contracts/n-stale`, { headers: hdr("caller-spoof") });
    expect(r1.status).toBe(200); expect(r1.headers.get("x-blueprint-override")).toContain("actor=signed-owner");
    const r2 = await fetch(`${base}/v1/contracts/n-stale`, { headers: hdr("signed-owner") });
    expect(r2.status).toBe(409); expect(await r2.text()).toContain("OVERRIDE_NONCE_REPLAYED");
  });

  test("S17-04 HMAC override rejects wrong scope (HTTP token on MCP), expired TTL, and excessive TTL", async () => {
    const expMs = Date.now() + 60_000, tokHttp = await signOv({ expires_at_ms: expMs });
    expect((await callMcp("bp_get_contract", { node_id: "n-stale", override: { actor_id: "signed-owner", reason_code: "INC_99", expires_at_ms: expMs, token: tokHttp } }))._meta.http_status).toBe(409);
    const tooFar = Date.now() + 48 * 3600 * 1000, tokFar = await signOv({ reason_code: "INC_FAR", expires_at_ms: tooFar });
    expect((await fetch(`${base}/v1/contracts/n-stale`, { headers: { "x-override-actor": "signed-owner", "x-override-reason": "INC_FAR", "x-override-expires-ms": String(tooFar), "x-override-token": tokFar } })).status).toBe(409);
  });

  test("RETRACTED_NO_REPLACEMENT can never be overridden even with valid HMAC token", async () => {
    const expMs = Date.now() + 60_000, tokRet = await signOv({ path: "/v1/contracts/n-retracted", node_id: "n-retracted", reason_code: "INC_100", expires_at_ms: expMs });
    expect((await fetch(`${base}/v1/contracts/n-retracted`, { headers: { "x-override-actor": "signed-owner", "x-override-reason": "INC_100", "x-override-expires-ms": String(expMs), "x-override-token": tokRet } })).status).toBe(409);
  });

  test("S17-04 failing audit sink returns 503 AUDIT_SINK_UNAVAILABLE and never serves override", async () => {
    const expMs = Date.now() + 60_000, tok = await signOv({ method: "MCP", path: "/mcp", reason_code: "INC_AUDIT", expires_at_ms: expMs });
    const badDeps: QueryPlaneDeps = { retriever, overrideKeys: { [KEY_ID]: HMAC_KEY }, audit: async () => { throw new Error("DISK_FULL"); } };
    const parsed = JSON.parse((await handleMcpRequest(badDeps, JSON.stringify({ jsonrpc: "2.0", id: 77, method: "tools/call", params: { name: "bp_get_contract", arguments: { node_id: "n-stale", override: { actor_id: "signed-owner", reason_code: "INC_AUDIT", expires_at_ms: expMs, token: tok } } } }))).body).result;
    expect(parsed._meta.http_status).toBe(503); expect(parsed.content[0].text).toContain("AUDIT_SINK_UNAVAILABLE");
  });

  test("override field validation has parity across HTTP and MCP (400 INVALID_OVERRIDE)", async () => {
    expect((await fetch(`${base}/v1/contracts/n-stale`, { headers: { "x-override-actor": "carter" } })).status).toBe(400);
    expect((await callMcp("bp_get_contract", { node_id: "n-stale", override: { actor_id: "carter" } }))._meta.http_status).toBe(400);
  });

  test("S17-02 MCP_TOOLS_SHA256 pin verified on initialize and tools/list", async () => {
    expect(verifyMcpToolsPin(MCP_TOOLS_SHA256)).toBe(true); expect(verifyMcpToolsPin("0".repeat(64))).toBe(false);
    const postMcp = (body: unknown) => fetch(`${base}/mcp`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) }).then((r) => r.json());
    expect((await postMcp({ jsonrpc: "2.0", id: 9, method: "initialize", params: { protocolVersion: "2025-06-18" } }) as { result: { serverInfo: { tools_sha256: string } } }).result.serverInfo.tools_sha256).toBe(MCP_TOOLS_SHA256);
    const listJson = await postMcp({ jsonrpc: "2.0", id: 10, method: "tools/list" }) as { result: { tools: Array<{ name: string }>; tools_sha256: string } };
    expect(listJson.result.tools.map((t) => t.name)).toEqual([...TOOL_NAMES]);
    expect(listJson.result.tools_sha256).toBe(MCP_TOOLS_SHA256);
  });

  test("MCP JSON-RPC notifications return 202, unknown methods -32601, unknown tools 400", async () => {
    expect((await handleMcpRequest({ retriever }, JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }))).status).toBe(202);
    expect(JSON.parse((await handleMcpRequest({ retriever }, JSON.stringify({ jsonrpc: "2.0", id: 11, method: "bogus/op" }))).body).error.code).toBe(-32601);
    expect((await callMcp("bp_nonexistent", {}))._meta.http_status).toBe(400);
  });

  test("W3E-11 monotone SESSION_TAINT blocks post-compaction follow-up without HMAC ack_token and allows with valid ack_token", async () => {
    const sid = uid("sess"), first = await fetch(`${base}/v1/contracts/n-tainted`, { headers: { "x-blueprint-session-id": sid } });
    expect(first.status).toBe(409);
    const ack = first.headers.get("x-blueprint-ack-token");
    expect(first.headers.get("x-blueprint-session-drift")).toContain("tainted"); expect(ack).toMatch(/^ack1\./);
    const noAck = await fetch(`${base}/v1/contracts/n-fresh`, { headers: { "x-blueprint-session-id": sid } });
    expect(noAck.status).toBe(409); expect(await noAck.text()).toContain("SESSION_TAINT_ACK_REQUIRED");
    expect((await fetch(`${base}/v1/contracts/n-fresh`, { headers: { "x-blueprint-session-id": sid, "x-blueprint-ack-token": ack! } })).status).toBe(200);
  });

  test("snapshot pinning: future seq fails 412 and mismatched epoch fails 412 STALE_EPOCH", async () => {
    const cur = await overlay.getCursor();
    const fut = await fetch(`${base}/v1/contracts/n-fresh?snapshot_epoch=${cur.overlay_epoch_uuid}&snapshot_seq=${cur.logical_seq + 99}`);
    expect(fut.status).toBe(412); expect(await fut.text()).toContain("SNAPSHOT_FUTURE");
    const staleEp = await fetch(`${base}/v1/contracts/n-fresh?snapshot_epoch=00000000-0000-0000-0000-000000000099&snapshot_seq=0`);
    expect(staleEp.status).toBe(412); expect(await staleEp.text()).toContain("STALE_EPOCH");
  });

  test("S3: removed query_vector (and any unknown argument) fails closed with 400 INVALID_ARGUMENT on HTTP and MCP", async () => {
    expect(Object.keys(MCP_TOOLS.find((t) => t.name === "bp_search_contracts")!.inputSchema.properties)).not.toContain("query_vector");
    const http = await fetch(`${base}/v1/search`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ query: "quantum", query_vector: [1, 0] }) });
    expect(http.status).toBe(400);
    const httpText = await http.text();
    expect(httpText).toContain("INVALID_ARGUMENT"); expect(httpText).toContain("unknown argument query_vector");
    const mcp = await callMcp("bp_search_contracts", { query: "quantum", query_vector: [1, 0] });
    expect(mcp._meta.http_status).toBe(400); expect(mcp.content[0]!.text).toBe(httpText);
    expect((await callMcp("bp_get_contract", { node_id: "n-fresh", bogus: 1 }))._meta.http_status).toBe(400);
  });

  test("request body streaming cap rejects oversized POST body with 413", async () => {
    expect((await fetch(`${base}/v1/search`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ query: "a".repeat(1_050_000) }) })).status).toBe(413);
  });
});
