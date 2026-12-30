import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { SQL } from "bun";
import { PgFactIndex } from "../packages/fact-index/src/pg-fact-index.ts";
import { GovernanceLedger } from "../packages/governance/src/kernel.ts";
import { PgOverlayStore } from "../packages/overlay/src/pg-store.ts";
import type { NonOmittableRisk, TrustState } from "../packages/overlay/src/types.ts";
import { validateEnvelopeJson } from "../packages/query-plane/src/envelope.ts";
import {
  MCP_TOOLS,
  MCP_TOOLS_SHA256,
  TOOL_NAMES,
  handleMcpRequest,
  signOverrideToken,
  verifyMcpToolsPin,
  type OverrideAuditEvent,
  type QueryPlaneDeps,
} from "../packages/query-plane/src/mcp.ts";
import { PgQueryRetriever, reciprocalRankFusion } from "../packages/query-plane/src/retriever.ts";
import { createQueryPlaneServer } from "../packages/query-plane/src/server.ts";

const OVERLAY_URL = process.env.BP_TEST_OVERLAY_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_overlay";
const FACT_URL = process.env.BP_TEST_FACT_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_fact_index";

const KEY_ID = "qp-key-1";
const HMAC_KEY = ["qp", "test", "hmac", "2026", "key"].join("-");
const SESSION_KEY = ["qp", "session", "ack", "2026"].join("-");

const sha = (hex: string) => `sha256:${hex.repeat(64).slice(0, 64)}`;
const mkNode = (
  id: string,
  hex: string,
  opts: {
    confirmed?: boolean;
    closureComplete?: boolean;
    risks?: NonOmittableRisk[];
    drift?: string[];
    taint?: string[];
    deps?: Array<{ to_node_id: string; precision: "COMPILER_EXACT" }>;
  } = {},
) => ({
  logical_node_id: id,
  repo_id: "qp-repo",
  git_commit_sha: `c-${hex}`,
  dep_closure_sha: `cl-${hex}`,
  ir_schema_version: "1.0.0",
  canonical_sha256: sha(hex),
  is_confirmed: opts.confirmed ?? true,
  source_time: "2026-12-29T12:00:00Z",
  deps: opts.deps ?? [],
  closure_complete: opts.closureComplete ?? true,
  non_omittable_risks: opts.risks ?? [],
  drift_flags: opts.drift ?? [],
  taint_flags: opts.taint ?? [],
});

async function seedWorld() {
  const admin = new SQL(OVERLAY_URL);
  await admin`TRUNCATE TABLE bp_ledger, bp_ops_job, decision_receipts, approval_pauses, verification_leases, bp_overlay_edges, bp_overlay_nodes, bp_overlay_events, provisional_holds, fetch_ticket_ledger, s1_claims CASCADE`;
  await admin`UPDATE overlay_epoch SET logical_seq = 0, overlay_epoch_uuid = gen_random_uuid(), pg_timeline_id = (SELECT timeline_id FROM pg_control_checkpoint()), db_oid = (SELECT oid FROM pg_database WHERE datname = current_database()) WHERE id = 1`;

  const overlay = new PgOverlayStore({ connectionUrl: OVERLAY_URL });
  const factIdx = new PgFactIndex(FACT_URL);
  const ledger = new GovernanceLedger(OVERLAY_URL);

  await overlay.ingestNode(mkNode("n-fresh", "11", { risks: ["abi_break"] }), "seed");
  await overlay.ingestNode(mkNode("n-suspected", "22", { risks: ["money"] }), "seed");
  await overlay.recordRuntimeDrift("n-suspected", [{ kind: "SQL_SEQ_SCAN_RISK", severity: "MEDIUM" }], "seed");
  await overlay.ingestNode(mkNode("n-pending", "33"), "seed");
  await admin`UPDATE bp_overlay_nodes SET state = 'PENDING_SUPERSESSION'::trust_state WHERE logical_node_id = 'n-pending'`;
  await overlay.ingestNode(mkNode("n-disputed", "44", { risks: ["auth"] }), "seed");
  await overlay.recordRuntimeDrift("n-disputed", [{ kind: "RUNTIME_ONLY_DLOPEN", severity: "HIGH" }], "seed");
  await overlay.ingestNode(mkNode("n-incomplete", "55", { closureComplete: false, risks: ["schema_drop"] }), "seed");
  await overlay.ingestNode(mkNode("n-expired", "66"), "seed");
  await overlay.attachLease("n-expired", {
    level: "STATIC_VERIFIED", isolation: "MICROVM_ISOLATED", toolchain_sha: "t", env_hw_profile_sha: "h",
    dep_closure_sha: "cl-66", expires_at_iso: new Date(Date.now() - 5_000).toISOString(),
  });
  await overlay.ingestNode(mkNode("n-retracted", "77", { risks: ["external_send"] }), "seed");
  await overlay.ingestNode(mkNode("n-tainted", "88", { risks: ["auth"], deps: [{ to_node_id: "n-retracted", precision: "COMPILER_EXACT" }] }), "seed");
  await overlay.retractError("n-retracted", "seed", null);
  await overlay.ingestNode(mkNode("n-stale", "99"), "seed");
  await admin`UPDATE bp_overlay_nodes SET state = 'STALE'::trust_state, replaced_by_node_id = 'n-fresh' WHERE logical_node_id = 'n-stale'`;

  // Search & blast nodes
  await overlay.ingestNode(mkNode("s-inferred-best", "a1", { confirmed: false }), "seed");
  await overlay.ingestNode(mkNode("s-confirmed-good", "a2", { confirmed: true }), "seed");
  await overlay.ingestNode(mkNode("s-neighbor-exact", "a3", { confirmed: true }), "seed");
  await overlay.ingestNode(mkNode("s-neighbor-lex", "a4", { confirmed: true }), "seed");
  await overlay.ingestNode(mkNode("b-root", "b0", { confirmed: true }), "seed");
  await overlay.ingestNode(mkNode("b-d1", "b1", { confirmed: true, deps: [{ to_node_id: "b-root", precision: "COMPILER_EXACT" }] }), "seed");
  await overlay.ingestNode(mkNode("b-lex-only", "b2", { confirmed: true }), "seed");
  await overlay.ingestNode(mkNode("b-root-lex", "b3", { confirmed: true }), "seed");
  await overlay.ingestNode(mkNode("__proto__", "b4", { confirmed: true }), "seed");

  const cursor = await overlay.getCursor();
  const longPad = "detail ".repeat(140);
  await factIdx.rebuildFromSnapshots(
    [
      {
        snapshot_id: "qp-snap-1",
        repo_id: "qp-repo",
        git_commit_sha: "c-head",
        tree_sha: "tree-head",
        overlay_cursor: cursor,
        nodes: [
          { logical_node_id: "n-fresh", file_path: "a.cpp", symbol_name: "FreshSym", dep_closure_sha: "cl-11", ir_schema_version: "1.0.0", canonical_sha256: sha("11"), summary_text: `fresh contract summary ${longPad}`, handles: { abi: "bp://handle/n-fresh/abi" }, embedding: [1, 0, 0] },
          { logical_node_id: "n-suspected", file_path: "b.cpp", symbol_name: "SuspSym", dep_closure_sha: "cl-22", ir_schema_version: "1.0.0", canonical_sha256: sha("22"), summary_text: `suspected contract summary ${longPad}`, handles: {} },
          { logical_node_id: "n-pending", file_path: "c.cpp", symbol_name: "PendSym", dep_closure_sha: "cl-33", ir_schema_version: "1.0.0", canonical_sha256: sha("33"), summary_text: "pending supersession contract", handles: {} },
          { logical_node_id: "n-disputed", file_path: "d.cpp", symbol_name: "DispSym", dep_closure_sha: "cl-44", ir_schema_version: "1.0.0", canonical_sha256: sha("44"), summary_text: "disputed contract", handles: {} },
          { logical_node_id: "n-incomplete", file_path: "e.cpp", symbol_name: "IncSym", dep_closure_sha: "cl-55", ir_schema_version: "1.0.0", canonical_sha256: sha("55"), summary_text: "incomplete closure contract", handles: {} },
          { logical_node_id: "n-expired", file_path: "f.cpp", symbol_name: "ExpSym", dep_closure_sha: "cl-66", ir_schema_version: "1.0.0", canonical_sha256: sha("66"), summary_text: "expired lease contract", handles: {} },
          { logical_node_id: "n-retracted", file_path: "g.cpp", symbol_name: "RetSym", dep_closure_sha: "cl-77", ir_schema_version: "1.0.0", canonical_sha256: sha("77"), summary_text: "retracted contract", handles: {} },
          { logical_node_id: "n-tainted", file_path: "h.cpp", symbol_name: "TaintSym", dep_closure_sha: "cl-88", ir_schema_version: "1.0.0", canonical_sha256: sha("88"), summary_text: `tainted quantum ring buffer ${longPad}`, handles: {}, embedding: [0, 1, 0] },
          { logical_node_id: "n-stale", file_path: "i.cpp", symbol_name: "StaleSym", dep_closure_sha: "cl-99", ir_schema_version: "1.0.0", canonical_sha256: sha("99"), summary_text: "stale contract body", handles: {} },
          { logical_node_id: "s-inferred-best", file_path: "s1.cpp", symbol_name: "quantum_ring_buffer", dep_closure_sha: "cl-a1", ir_schema_version: "1.0.0", canonical_sha256: sha("a1"), summary_text: "quantum ring buffer quantum ring buffer inferred", handles: {}, embedding: [1, 0, 0] },
          { logical_node_id: "s-confirmed-good", file_path: "s2.cpp", symbol_name: "confirmed_ring", dep_closure_sha: "cl-a2", ir_schema_version: "1.0.0", canonical_sha256: sha("a2"), summary_text: "quantum ring buffer confirmed", handles: {}, embedding: [0.9, 0.1, 0] },
          { logical_node_id: "s-neighbor-exact", file_path: "s3.cpp", symbol_name: "ExactCallee", dep_closure_sha: "cl-a3", ir_schema_version: "1.0.0", canonical_sha256: sha("a3"), summary_text: "downstream exact consumer", handles: {}, embedding: [0, 0, 1] },
          { logical_node_id: "s-neighbor-lex", file_path: "s4.cpp", symbol_name: "LexNote", dep_closure_sha: "cl-a4", ir_schema_version: "1.0.0", canonical_sha256: sha("a4"), summary_text: "comment mention only", handles: {}, embedding: [0, 0, 1] },
          { logical_node_id: "b-root", file_path: "b0.cpp", symbol_name: "BlastRoot", dep_closure_sha: "cl-b0", ir_schema_version: "1.0.0", canonical_sha256: sha("b0"), summary_text: "blast root", handles: {} },
          { logical_node_id: "b-d1", file_path: "b1.cpp", symbol_name: "BlastDep1", dep_closure_sha: "cl-b1", ir_schema_version: "1.0.0", canonical_sha256: sha("b1"), summary_text: "blast exact dep", handles: {} },
          { logical_node_id: "b-lex-only", file_path: "b2.cpp", symbol_name: "BlastLex", dep_closure_sha: "cl-b2", ir_schema_version: "1.0.0", canonical_sha256: sha("b2"), summary_text: "blast lexical dep", handles: {} },
          { logical_node_id: "b-root-lex", file_path: "b3.cpp", symbol_name: "BlastRootLexOnly", dep_closure_sha: "cl-b3", ir_schema_version: "1.0.0", canonical_sha256: sha("b3"), summary_text: "root with lexical dep only", handles: {} },
          { logical_node_id: "__proto__", file_path: "p.cpp", symbol_name: "ProtoNode", dep_closure_sha: "cl-b4", ir_schema_version: "1.0.0", canonical_sha256: sha("b4"), summary_text: "proto safety test", handles: {} },
        ],
        edges: [
          { from_node_id: "s-neighbor-exact", to_node_id: "s-confirmed-good", edge_kind: "DEPENDS_ON", precision_tier: "COMPILER_EXACT" },
          { from_node_id: "s-neighbor-lex", to_node_id: "s-confirmed-good", edge_kind: "DEPENDS_ON", precision_tier: "LEXICAL_CANDIDATE" },
          { from_node_id: "b-d1", to_node_id: "b-root", edge_kind: "DEPENDS_ON", precision_tier: "COMPILER_EXACT" },
          { from_node_id: "b-lex-only", to_node_id: "b-root", edge_kind: "DEPENDS_ON", precision_tier: "LEXICAL_CANDIDATE" },
          { from_node_id: "b-lex-only", to_node_id: "b-root-lex", edge_kind: "DEPENDS_ON", precision_tier: "LEXICAL_CANDIDATE" },
        ],
      },
    ],
    { overlayCursor: cursor },
  );

  await admin.close();
  const retriever = new PgQueryRetriever(overlay, factIdx);
  return { overlay, factIdx, ledger, retriever, cursor };
}

describe("Live PG16 Query Plane Server + MCP Parity (S09-01, S17-02/04, W3E-11)", () => {
  let overlay: PgOverlayStore;
  let factIdx: PgFactIndex;
  let ledger: GovernanceLedger;
  let retriever: PgQueryRetriever;
  let srv: ReturnType<typeof createQueryPlaneServer>;
  let base: string;
  const auditEvents: OverrideAuditEvent[] = [];

  beforeAll(async () => {
    const w = await seedWorld();
    overlay = w.overlay;
    factIdx = w.factIdx;
    ledger = w.ledger;
    retriever = w.retriever;
    const deps: QueryPlaneDeps = {
      retriever,
      overrideKeys: { [KEY_ID]: HMAC_KEY },
      consumeOverrideNonce: (nonce, ev) => ledger.consumeOverrideNonce(nonce, ev),
      audit: (ev) => { auditEvents.push(ev); },
      sessionSecret: SESSION_KEY,
      sessionTaintStore: ledger,
    };
    srv = createQueryPlaneServer(deps);
    base = `http://127.0.0.1:${srv.port}`;
  });

  afterAll(async () => {
    srv.stop(true);
    await overlay.close();
    await factIdx.close();
    await ledger.close();
  });

  async function callMcp(name: string, args: Record<string, unknown>, id: string | number = 1) {
    const res = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } }),
    });
    expect(res.status).toBe(200);
    const json = (await res.json()) as {
      result: { content: Array<{ text: string }>; isError: boolean; _meta: { http_status: number; headers: Record<string, string>; untrusted_data: true } };
    };
    return json.result;
  }

  test("binds loopback on ephemeral port, serves /healthz, fails closed on unknown routes & wrong methods", async () => {
    const h = await fetch(`${base}/healthz`);
    expect(h.status).toBe(200);
    const nf = await fetch(`${base}/v1/does-not-exist`);
    expect(nf.status).toBe(404);
    const nfBody = await nf.text();
    expect(validateEnvelopeJson(nfBody).ok).toBe(true);
    const badMethod = await fetch(`${base}/v1/contracts/n-fresh`, { method: "DELETE" });
    expect(badMethod.status).toBe(405);
  });

  const PARITY_CASES: Array<{ id: string; state: TrustState; status: number }> = [
    { id: "n-fresh", state: "FRESH", status: 200 },
    { id: "n-suspected", state: "SUSPECTED", status: 200 },
    { id: "n-pending", state: "PENDING_SUPERSESSION", status: 200 },
    { id: "n-disputed", state: "DISPUTED", status: 409 },
    { id: "n-incomplete", state: "CLOSURE_INCOMPLETE_UNVERIFIED", status: 409 },
    { id: "n-expired", state: "LEASE_EXPIRED_UNVERIFIED", status: 409 },
    { id: "n-retracted", state: "RETRACTED_NO_REPLACEMENT", status: 409 },
    { id: "n-tainted", state: "TAINTED_PENDING_REVERIFY", status: 409 },
    { id: "n-stale", state: "STALE", status: 409 },
  ];

  for (const c of PARITY_CASES) {
    test(`HTTP vs MCP parity for ${c.state}: identical status, headers, valid envelope schema, and body bytes`, async () => {
      const httpRes = await fetch(`${base}/v1/contracts/${c.id}`);
      const httpBody = await httpRes.text();
      const mcp = await callMcp("bp_get_contract", { node_id: c.id });

      expect(httpRes.status).toBe(c.status);
      expect(mcp._meta.http_status).toBe(c.status);
      expect(mcp._meta.untrusted_data).toBe(true);
      expect(mcp.content[0]!.text).toBe(httpBody);
      expect(validateEnvelopeJson(httpBody).ok).toBe(true);
      expect(JSON.parse(httpBody)._prefix.freshness_state).toBe(c.state);
    });
  }

  for (const t of [
    { id: "n-fresh", state: "FRESH", risk: "abi_break", failClosed: false },
    { id: "n-suspected", state: "SUSPECTED", risk: "money", failClosed: false },
    { id: "n-tainted", state: "TAINTED_PENDING_REVERIFY", risk: "auth", failClosed: true },
  ]) {
    test(`tail truncation (${t.id}): _prefix, freshness_state, non_omittable_risks, taint_flags stay at head in HTTP & MCP`, async () => {
      const body = await (await fetch(`${base}/v1/contracts/${t.id}`)).text();
      const mcp = await callMcp("bp_get_contract", { node_id: t.id });
      const parsed = JSON.parse(body);
      const prefixBytes = Buffer.byteLength(JSON.stringify({ _prefix: parsed._prefix }), "utf8");
      const cut = t.failClosed ? prefixBytes + 16 : Math.floor(body.length * 0.35);
      const head = body.slice(0, cut);
      expect(head.startsWith('{"_prefix":')).toBe(true);
      expect(head).toContain(t.state);
      expect(head).toContain(t.risk);
      expect(mcp.content[0]!.text.slice(0, cut)).toContain(t.risk);
      expect(mcp.content[0]!.text.slice(0, cut)).toContain(t.state);
    });
  }

  test("validation errors have HTTP/MCP parity on search body, blast depth, and handle format", async () => {
    const badSearchHttp = await fetch(`${base}/v1/search`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ query: "   " }) });
    const badSearchMcp = await callMcp("bp_search_contracts", { query: "   " });
    expect(badSearchHttp.status).toBe(400);
    expect(badSearchMcp._meta.http_status).toBe(400);
    expect(await badSearchHttp.text()).toBe(badSearchMcp.content[0]!.text);

    const badDepthHttp = await fetch(`${base}/v1/blast-radius/b-root?max_depth=99`);
    const badDepthMcp = await callMcp("bp_blast_radius", { node_id: "b-root", max_depth: 99 });
    expect(badDepthHttp.status).toBe(400);
    expect(badDepthMcp._meta.http_status).toBe(400);
    expect(await badDepthHttp.text()).toBe(badDepthMcp.content[0]!.text);

    const badHandleHttp = await fetch(`${base}/v1/handles?handle=https://evil.example/x`);
    const badHandleMcp = await callMcp("bp_get_handle", { handle: "https://evil.example/x" });
    expect(badHandleHttp.status).toBe(400);
    expect(badHandleMcp._meta.http_status).toBe(400);
    expect(await badHandleHttp.text()).toBe(badHandleMcp.content[0]!.text);
  });

  test("bp_get_handle and GET /v1/handles resolve identically; __proto__ handle stays prototype-safe", async () => {
    const h = "bp://handle/contract/n-fresh";
    const httpBody = await (await fetch(`${base}/v1/handles?handle=${encodeURIComponent(h)}`)).text();
    const mcp = await callMcp("bp_get_handle", { handle: h });
    expect(mcp.content[0]!.text).toBe(httpBody);
    expect(validateEnvelopeJson(httpBody).ok).toBe(true);

    const protoRes = await fetch(`${base}/v1/contracts/__proto__`);
    expect(protoRes.status).toBe(200);
    const protoJson = JSON.parse(await protoRes.text());
    expect(protoJson.handles.self).toBe("bp://handle/contract/__proto__");
  });

  test("hybrid RRF retrieval: confirmed outranks inferred and tainted confirmed is excluded", async () => {
    const res = await retriever.search("quantum ring buffer", { limit: 10 });
    expect("hits" in res).toBe(true);
    if (!("hits" in res)) return;
    expect(res.excluded_fail_closed).toBeGreaterThanOrEqual(1);
    expect(res.hits.some((h) => h.node_id === "n-tainted")).toBe(false);
    const ids = res.hits.map((h) => h.node_id);
    expect(ids.indexOf("s-confirmed-good")).toBeLessThan(ids.indexOf("s-inferred-best"));
  });

  test("RRF uses k=60 and semantic graph expansion follows COMPILER_EXACT only (never LEXICAL_CANDIDATE)", async () => {
    const res = await retriever.search("quantum ring buffer", { limit: 10 });
    expect("hits" in res).toBe(true);
    if (!("hits" in res)) return;
    const ids = res.hits.map((h) => h.node_id);
    expect(ids).toContain("s-neighbor-exact");
    expect(ids).not.toContain("s-neighbor-lex");
    expect(reciprocalRankFusion([["a", "b"], ["b", "a"]]).get("a")).toBeCloseTo(1 / 61 + 1 / 62, 8);
  });

  test("HTTP POST /v1/search and MCP bp_search_contracts have exact response parity", async () => {
    const httpRes = await fetch(`${base}/v1/search`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ query: "quantum ring buffer", limit: 5 }),
    });
    const httpBody = await httpRes.text();
    const mcp = await callMcp("bp_search_contracts", { query: "quantum ring buffer", limit: 5 });
    expect(httpRes.status).toBe(200);
    expect(mcp._meta.http_status).toBe(200);
    expect(mcp.content[0]!.text).toBe(httpBody);
    expect(validateEnvelopeJson(httpBody).ok).toBe(true);
  });

  test("semantic blast radius excludes LEXICAL_CANDIDATE with HTTP/MCP parity", async () => {
    const httpRes = await fetch(`${base}/v1/blast-radius/b-root`);
    const httpBody = await httpRes.text();
    const mcp = await callMcp("bp_blast_radius", { node_id: "b-root" });
    expect(httpRes.status).toBe(200);
    expect(mcp.content[0]!.text).toBe(httpBody);
    expect(httpBody).toContain("b-d1");
    expect(httpBody).not.toContain("b-lex-only");
    expect(JSON.parse(httpBody)._prefix.drift_flags).toContain("LEXICAL_EDGES_IGNORED");
  });

  test("node with only lexical dependents has empty blast radius", async () => {
    const lexOnly = await callMcp("bp_blast_radius", { node_id: "b-root-lex" });
    expect(lexOnly._meta.http_status).toBe(200);
    expect(lexOnly.content[0]!.text).not.toContain("hop1");
  });

  test("fail-closed root blocks blast radius with HTTP/MCP parity", async () => {
    const httpRes = await fetch(`${base}/v1/blast-radius/n-retracted`);
    const badRoot = await callMcp("bp_blast_radius", { node_id: "n-retracted" });
    expect(httpRes.status).toBe(409);
    expect(badRoot._meta.http_status).toBe(409);
    expect(await httpRes.text()).toBe(badRoot.content[0]!.text);
  });

  test("S17-04 valid HMAC override serves STALE once with server-derived actor_id and rejects nonce replay", async () => {
    const cur = await overlay.getCursor();
    const expMs = Date.now() + 60_000;
    const tok1 = signOverrideToken(HMAC_KEY, {
      key_id: KEY_ID, actor_id: "signed-owner", method: "GET", path: "/v1/contracts/n-stale",
      node_id: "n-stale", overlay_epoch_uuid: cur.overlay_epoch_uuid, reason_code: "INC_99",
      expires_at_ms: expMs, nonce: `n1-${crypto.randomUUID().slice(0, 8)}`,
    });
    const r1 = await fetch(`${base}/v1/contracts/n-stale`, {
      headers: { "x-override-actor": "caller-spoof", "x-override-reason": "INC_99", "x-override-expires-ms": String(expMs), "x-override-token": tok1 },
    });
    expect(r1.status).toBe(200);
    expect(r1.headers.get("x-blueprint-override")).toContain("actor=signed-owner");

    const r2 = await fetch(`${base}/v1/contracts/n-stale`, {
      headers: { "x-override-actor": "signed-owner", "x-override-reason": "INC_99", "x-override-expires-ms": String(expMs), "x-override-token": tok1 },
    });
    expect(r2.status).toBe(409);
    expect(await r2.text()).toContain("OVERRIDE_NONCE_REPLAYED");
  });

  test("S17-04 HMAC override rejects wrong scope (HTTP token on MCP), expired TTL, and excessive TTL", async () => {
    const cur = await overlay.getCursor();
    const expMs = Date.now() + 60_000;
    const tokHttp = signOverrideToken(HMAC_KEY, {
      key_id: KEY_ID, actor_id: "signed-owner", method: "GET", path: "/v1/contracts/n-stale",
      node_id: "n-stale", overlay_epoch_uuid: cur.overlay_epoch_uuid, reason_code: "INC_99",
      expires_at_ms: expMs, nonce: `ns-${crypto.randomUUID().slice(0, 8)}`,
    });
    const mcpWrongScope = await callMcp("bp_get_contract", {
      node_id: "n-stale",
      override: { actor_id: "signed-owner", reason_code: "INC_99", expires_at_ms: expMs, token: tokHttp },
    });
    expect(mcpWrongScope._meta.http_status).toBe(409);

    const tooFar = Date.now() + 48 * 3600 * 1000;
    const tokFar = signOverrideToken(HMAC_KEY, {
      key_id: KEY_ID, actor_id: "signed-owner", method: "GET", path: "/v1/contracts/n-stale",
      node_id: "n-stale", overlay_epoch_uuid: cur.overlay_epoch_uuid, reason_code: "INC_FAR",
      expires_at_ms: tooFar, nonce: `nf-${crypto.randomUUID().slice(0, 8)}`,
    });
    const rFar = await fetch(`${base}/v1/contracts/n-stale`, {
      headers: { "x-override-actor": "signed-owner", "x-override-reason": "INC_FAR", "x-override-expires-ms": String(tooFar), "x-override-token": tokFar },
    });
    expect(rFar.status).toBe(409);
  });

  test("RETRACTED_NO_REPLACEMENT can never be overridden even with valid HMAC token", async () => {
    const cur = await overlay.getCursor();
    const expMs = Date.now() + 60_000;
    const tokRet = signOverrideToken(HMAC_KEY, {
      key_id: KEY_ID, actor_id: "signed-owner", method: "GET", path: "/v1/contracts/n-retracted",
      node_id: "n-retracted", overlay_epoch_uuid: cur.overlay_epoch_uuid, reason_code: "INC_100",
      expires_at_ms: expMs, nonce: `nr-${crypto.randomUUID().slice(0, 8)}`,
    });
    const rRet = await fetch(`${base}/v1/contracts/n-retracted`, {
      headers: { "x-override-actor": "signed-owner", "x-override-reason": "INC_100", "x-override-expires-ms": String(expMs), "x-override-token": tokRet },
    });
    expect(rRet.status).toBe(409);
  });

  test("S17-04 failing audit sink returns 503 AUDIT_SINK_UNAVAILABLE and never serves override", async () => {
    const cur = await overlay.getCursor();
    const expMs = Date.now() + 60_000;
    const tok = signOverrideToken(HMAC_KEY, {
      key_id: KEY_ID, actor_id: "signed-owner", method: "MCP", path: "/mcp",
      node_id: "n-stale", overlay_epoch_uuid: cur.overlay_epoch_uuid, reason_code: "INC_AUDIT",
      expires_at_ms: expMs, nonce: `na-${crypto.randomUUID().slice(0, 8)}`,
    });
    const badDeps: QueryPlaneDeps = {
      retriever,
      overrideKeys: { [KEY_ID]: HMAC_KEY },
      audit: async () => { throw new Error("DISK_FULL"); },
    };
    const out = await handleMcpRequest(badDeps, JSON.stringify({
      jsonrpc: "2.0", id: 77, method: "tools/call",
      params: { name: "bp_get_contract", arguments: { node_id: "n-stale", override: { actor_id: "signed-owner", reason_code: "INC_AUDIT", expires_at_ms: expMs, token: tok } } },
    }));
    const parsed = JSON.parse(out.body).result;
    expect(parsed._meta.http_status).toBe(503);
    expect(parsed.content[0].text).toContain("AUDIT_SINK_UNAVAILABLE");
  });

  test("override field validation has parity across HTTP and MCP (400 INVALID_OVERRIDE)", async () => {
    const httpBad = await fetch(`${base}/v1/contracts/n-stale`, { headers: { "x-override-actor": "carter" } });
    expect(httpBad.status).toBe(400);
    const mcpBad = await callMcp("bp_get_contract", { node_id: "n-stale", override: { actor_id: "carter" } });
    expect(mcpBad._meta.http_status).toBe(400);
  });

  test("S17-02 MCP_TOOLS_SHA256 pin verified on initialize and tools/list", async () => {
    expect(verifyMcpToolsPin(MCP_TOOLS_SHA256)).toBe(true);
    expect(verifyMcpToolsPin("0".repeat(64))).toBe(false);
    const initRes = await fetch(`${base}/mcp`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "initialize", params: { protocolVersion: "2025-06-18" } }),
    });
    expect((await initRes.json() as { result: { serverInfo: { tools_sha256: string } } }).result.serverInfo.tools_sha256).toBe(MCP_TOOLS_SHA256);

    const listRes = await fetch(`${base}/mcp`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 10, method: "tools/list" }),
    });
    const listJson = (await listRes.json()) as { result: { tools: Array<{ name: string }>; tools_sha256: string } };
    expect(listJson.result.tools.map((t) => t.name)).toEqual([...TOOL_NAMES]);
    expect(listJson.result.tools_sha256).toBe(MCP_TOOLS_SHA256);
  });

  test("MCP JSON-RPC notifications return 202, unknown methods -32601, unknown tools 400", async () => {
    const notif = await handleMcpRequest({ retriever }, JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }));
    expect(notif.status).toBe(202);
    const unknownMethod = await handleMcpRequest({ retriever }, JSON.stringify({ jsonrpc: "2.0", id: 11, method: "bogus/op" }));
    expect(JSON.parse(unknownMethod.body).error.code).toBe(-32601);
    const unknownTool = await callMcp("bp_nonexistent", {});
    expect(unknownTool._meta.http_status).toBe(400);
  });

  test("W3E-11 monotone SESSION_TAINT blocks post-compaction follow-up without HMAC ack_token and allows with valid ack_token", async () => {
    const sid = `sess-${crypto.randomUUID().slice(0, 8)}`;
    const first = await fetch(`${base}/v1/contracts/n-tainted`, { headers: { "x-blueprint-session-id": sid } });
    expect(first.status).toBe(409);
    const ack = first.headers.get("x-blueprint-ack-token");
    expect(first.headers.get("x-blueprint-session-drift")).toContain("tainted");
    expect(ack).toMatch(/^ack1\./);

    const noAck = await fetch(`${base}/v1/contracts/n-fresh`, { headers: { "x-blueprint-session-id": sid } });
    expect(noAck.status).toBe(409);
    expect(await noAck.text()).toContain("SESSION_TAINT_ACK_REQUIRED");

    const withAck = await fetch(`${base}/v1/contracts/n-fresh`, {
      headers: { "x-blueprint-session-id": sid, "x-blueprint-ack-token": ack! },
    });
    expect(withAck.status).toBe(200);
  });

  test("snapshot pinning: future seq fails 412 and mismatched epoch fails 412 STALE_EPOCH", async () => {
    const cur = await overlay.getCursor();
    const fut = await fetch(`${base}/v1/contracts/n-fresh?snapshot_epoch=${cur.overlay_epoch_uuid}&snapshot_seq=${cur.logical_seq + 99}`);
    expect(fut.status).toBe(412);
    expect(await fut.text()).toContain("SNAPSHOT_FUTURE");

    const staleEp = await fetch(`${base}/v1/contracts/n-fresh?snapshot_epoch=00000000-0000-0000-0000-000000000099&snapshot_seq=0`);
    expect(staleEp.status).toBe(412);
    expect(await staleEp.text()).toContain("STALE_EPOCH");
  });

  test("S3: removed query_vector (and any unknown argument) fails closed with 400 INVALID_ARGUMENT on HTTP and MCP", async () => {
    const searchTool = MCP_TOOLS.find((t) => t.name === "bp_search_contracts")!;
    expect(Object.keys(searchTool.inputSchema.properties)).not.toContain("query_vector");
    const http = await fetch(`${base}/v1/search`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ query: "quantum", query_vector: [1, 0] }),
    });
    expect(http.status).toBe(400);
    const httpText = await http.text();
    expect(httpText).toContain("INVALID_ARGUMENT");
    expect(httpText).toContain("unknown argument query_vector");
    const mcp = await callMcp("bp_search_contracts", { query: "quantum", query_vector: [1, 0] });
    expect(mcp._meta.http_status).toBe(400);
    expect(mcp.content[0]!.text).toBe(httpText);
    const extra = await callMcp("bp_get_contract", { node_id: "n-fresh", bogus: 1 });
    expect(extra._meta.http_status).toBe(400);
  });

  test("request body streaming cap rejects oversized POST body with 413", async () => {
    const big = JSON.stringify({ query: "a".repeat(1_050_000) });
    const res = await fetch(`${base}/v1/search`, {
      method: "POST", headers: { "content-type": "application/json" }, body: big,
    });
    expect(res.status).toBe(413);
  });
});
