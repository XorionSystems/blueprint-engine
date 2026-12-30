/** Sprint 2 S3 (dead query_vector channel removed) + M3 (candidate-scoped search, hoisted watermark) — live PG16. */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { SQL } from "bun";
import { PgFactIndex } from "../packages/fact-index/src/pg-fact-index.ts";
import { PgOverlayStore } from "../packages/overlay/src/pg-store.ts";
import type { OverlayCursor } from "../packages/overlay/src/types.ts";
import { validateEnvelopeJson } from "../packages/query-plane/src/envelope.ts";
import { MCP_TOOLS, MCP_TOOLS_SHA256, runTool, verifyMcpToolsPin } from "../packages/query-plane/src/mcp.ts";
import { PgQueryRetriever } from "../packages/query-plane/src/retriever.ts";
import { FACT_URL, OVERLAY_URL, mkFactNode, mkNode, resetOverlay, shaHex } from "./_pg-helpers.ts";

const REPO = "m3-repo", DECOYS = 250, PINNED_TOOLS_SHA256 = "93437d762028167c97bfc356abce06bf3483136a27ba0c7342bcc3f11d393f8b";
const Q_EXACT = "HyperLogLogMergeKernel", Q_OR_ONLY = "HyperLogLogMergeKernel zorbquux frobnitz";
const hexOf = (i: number) => i.toString(16).padStart(4, "0");
const ovNode = (id: string, i: number, confirmed: boolean, deps: Array<{ to_node_id: string; precision: "COMPILER_EXACT" }> = []) =>
  mkNode(id, { repo_id: REPO, git_commit_sha: `c-${hexOf(i)}`, dep_closure_sha: `cl-${hexOf(i)}`, canonical_sha256: shaHex(hexOf(i)), is_confirmed: confirmed, deps });
const factNode = (id: string, i: number, sym: string, summary: string, closureIdx = i) =>
  mkFactNode(id, { file_path: `src/${i}.cpp`, symbol_name: sym, dep_closure_sha: `cl-${hexOf(closureIdx)}`, canonical_sha256: shaHex(hexOf(i)), summary_text: summary });

const TARGETS: Array<[string, number, boolean, string, string]> = [
  ["t-exact", 1001, true, Q_EXACT, "cardinality sketch register union"],
  ["t-inferred", 1002, false, "hll_merge_inferred", "HyperLogLogMergeKernel heuristic copy"],
  ["t-retracted", 1003, true, "HllLegacyRegisters", "withdrawn HyperLogLogMergeKernel ancestor"],
  ["t-tainted", 1004, true, "HllTaintedMerge", "HyperLogLogMergeKernel tainted duplicate"],
  ["t-neighbor", 1005, true, "SketchSerializer", "wire codec for registers"],
  ["t-neighbor-lex", 1006, true, "WikiNote", "stale footnote mention"],
  ["z-merge-real", 1007, true, "ZRealNode", "standalone merge token sorts last"],
];

describe("Sprint 2 S3+M3: candidate-scoped search, hoisted watermark, query_vector removed (live PG16)", () => {
  let overlay: PgOverlayStore, factIdx: PgFactIndex, retriever: PgQueryRetriever, prePin: OverlayCursor;
  const calls = { listAllNodes: 0, verifyWatermark: 0, getCursor: 0, fetchedIds: 0 };

  beforeAll(async () => {
    await resetOverlay();
    overlay = new PgOverlayStore({ connectionUrl: OVERLAY_URL }); factIdx = new PgFactIndex(FACT_URL);
    const facts: Array<ReturnType<typeof factNode>> = [];
    for (let i = 0; i < DECOYS; i++) {
      await overlay.ingestNode(ovNode(`d-${hexOf(i)}`, i, i % 2 === 0), "m3-seed");
      facts.push(factNode(`d-${hexOf(i)}`, i, `MergeDecoyWidget${i}`, `unrelated filler gizmo ${i} alpha beta`));
    }
    for (const [id, i, confirmed, sym, summary] of TARGETS) {
      await overlay.ingestNode(ovNode(id, i, confirmed, id === "t-tainted" ? [{ to_node_id: "t-retracted", precision: "COMPILER_EXACT" }] : []), "m3-seed");
      facts.push(factNode(id, i, sym, summary));
    }
    await overlay.ingestNode(ovNode(`repo:${REPO}`, 1100, false), "m3-seed");
    facts.push(factNode("sym:m3#HllMergeHelper", 1101, "HllMergeHelper", "HyperLogLogMergeKernel helper inherited from repo overlay", 1100));
    await overlay.retractError("t-retracted", "m3-sec", null);
    prePin = await overlay.getCursor();
    await overlay.ingestNode(ovNode("t-postpin", 1200, true), "m3-seed");
    facts.push(factNode("t-postpin", 1200, "HllPostPinPatch", "HyperLogLogMergeKernel hotfix after pin"));

    const cursor = await overlay.getCursor();
    await factIdx.rebuildFromSnapshots([{
      snapshot_id: "m3-snap", repo_id: REPO, git_commit_sha: "c-head", tree_sha: "tree-m3", overlay_cursor: cursor, nodes: facts,
      edges: [
        { from_node_id: "t-neighbor", to_node_id: "t-exact", edge_kind: "CALLS", precision_tier: "COMPILER_EXACT" },
        { from_node_id: "t-neighbor-lex", to_node_id: "t-exact", edge_kind: "MENTIONS", precision_tier: "LEXICAL_CANDIDATE" },
      ],
    }], { overlayCursor: cursor });

    (factIdx as unknown as { listAllNodes: () => never }).listAllNodes = () => { calls.listAllNodes++; throw new Error("full-corpus scan"); };
    const vw = factIdx.verifyWatermark.bind(factIdx), byIds = factIdx.getNodesByIds.bind(factIdx), gc = overlay.getCursor.bind(overlay);
    factIdx.verifyWatermark = (...a: Parameters<typeof vw>) => { calls.verifyWatermark++; return vw(...a); };
    factIdx.getNodesByIds = (ids) => { calls.fetchedIds += ids.length; return byIds(ids); };
    overlay.getCursor = () => { calls.getCursor++; return gc(); };
    retriever = new PgQueryRetriever(overlay, factIdx);
  });
  afterAll(async () => { await overlay.close(); await factIdx.close(); });

  const reset = () => { calls.listAllNodes = 0; calls.verifyWatermark = 0; calls.getCursor = 0; calls.fetchedIds = 0; };
  const mustSearch = async (q: string, pin?: OverlayCursor) => {
    const res = await retriever.search(q, { limit: 10, ...(pin ? { pin } : {}) });
    if (!("hits" in res)) throw new Error(`search failed: ${res.code} ${res.detail}`);
    return res;
  };

  test("M3: search() never calls listAllNodes and fetches only O(K) candidates out of a 250+ node corpus", async () => {
    expect("listAllNodes" in PgFactIndex.prototype).toBe(false);
    reset();
    const res = await mustSearch(Q_EXACT);
    expect(calls.listAllNodes).toBe(0); expect(calls.fetchedIds).toBeLessThan(20);
    expect(res.hits.some((h) => h.node_id.startsWith("d-"))).toBe(false);
  });

  test("M3: exact-identifier + lexical + top-5 semantic neighbor rank confirmed-first and exclude fail-closed/tainted", async () => {
    const res = await mustSearch(Q_EXACT), ids = res.hits.map((h) => h.node_id);
    expect(ids[0]).toBe("t-exact"); expect(ids).toContain("t-inferred"); expect(ids).toContain("sym:m3#HllMergeHelper"); expect(ids).toContain("t-neighbor");
    expect(ids).not.toContain("t-neighbor-lex"); expect(ids).not.toContain("t-tainted"); expect(ids).not.toContain("t-retracted");
    expect(res.excluded_fail_closed).toBeGreaterThanOrEqual(2);
    expect(res.hits.slice(res.hits.findIndex((h) => !h.is_confirmed)).every((h) => !h.is_confirmed)).toBe(true);
    expect(res.hits.find((h) => h.node_id === "t-neighbor")!.graph_rank).toBe(1); expect("vector_rank" in res.hits[0]!).toBe(false);
  });

  test("M3: OR-token exact-identifier channel finds the symbol when AND-semantics FTS misses, without splitting single-word identifiers", async () => {
    expect(await factIdx.searchLexical(Q_OR_ONLY, 50)).toHaveLength(0);
    const res = await mustSearch(Q_OR_ONLY), exact = res.hits.findIndex((h) => h.node_id === "t-exact");
    expect(exact).toBeGreaterThanOrEqual(0); expect(res.hits[exact]!.lexical_rank).not.toBeNull();
    expect(exact).toBeLessThan(res.hits.findIndex((h) => !h.is_confirmed));
    expect(res.hits.map((h) => h.node_id)).toContain("t-neighbor"); expect(res.hits.some((h) => h.node_id === "t-tainted")).toBe(false);
    expect((await mustSearch("zorbquux hyperloglog")).hits.some((h) => h.node_id === "t-exact")).toBe(false);
  });

  test("M3: exact-identifier cap is applied after whole-token verification (camelCase prefilter hits never crowd out true matches)", async () => {
    const exact = await factIdx.findExactIdentifierNodes(["merge"], 5);
    expect(exact.map((f) => f.logical_node_id)).toEqual(["t-inferred", "z-merge-real"]);
    expect("hits" in exact[0]!).toBe(false);
    expect((await mustSearch("merge zorbquux frobnitz")).hits.some((h) => h.node_id === "t-exact")).toBe(false);
    expect(await factIdx.findExactIdentifierNodes(Array.from({ length: 500 }, (_, i) => `tok${i}`), 5)).toEqual([]);
  });

  test("M3: snapshot pin excludes post-pin candidates and counts excluded_after_pin", async () => {
    expect((await mustSearch(Q_EXACT)).hits.map((h) => h.node_id)).toContain("t-postpin");
    const pinned = await mustSearch(Q_EXACT, prePin);
    expect(pinned.hits.map((h) => h.node_id)).not.toContain("t-postpin");
    expect(pinned.excluded_after_pin).toBeGreaterThanOrEqual(1); expect(pinned.cursor).toEqual(prePin);
  });

  test("M3: candidate closure skew still fails closed with FACT_INDEX_SKEW", async () => {
    const admin = new SQL(OVERLAY_URL);
    try {
      await admin`UPDATE bp_overlay_nodes SET dep_closure_sha = 'cl-skewed' WHERE logical_node_id = 't-inferred'`;
      const res = await retriever.search(Q_EXACT, { limit: 10 });
      expect("hits" in res).toBe(false); if (!("hits" in res)) expect(res.code).toBe("FACT_INDEX_SKEW");
      expect((await runTool({ retriever }, "bp_get_contract", { node_id: "t-inferred" })).status).toBe(503);
    } finally { await admin`UPDATE bp_overlay_nodes SET dep_closure_sha = ${`cl-${hexOf(1002)}`} WHERE logical_node_id = 't-inferred'`; await admin.close(); }
  });

  test("M3: opSearch re-checks watermark/cursor once per search, independent of hit count", async () => {
    reset();
    const many = await runTool({ retriever }, "bp_search_contracts", { query: Q_EXACT, limit: 10 });
    expect(many.status).toBe(200); expect(validateEnvelopeJson(many.body).ok).toBe(true);
    expect((JSON.parse(many.body).summary as string).split("\n").length).toBeGreaterThanOrEqual(5);
    const many_ = { ...calls }; reset();
    expect((await runTool({ retriever }, "bp_search_contracts", { query: Q_EXACT, limit: 1 })).status).toBe(200);
    expect(many_.verifyWatermark).toBe(2); expect(calls.verifyWatermark).toBe(2);
    expect(many_.getCursor).toBe(calls.getCursor); expect(many_.listAllNodes + calls.listAllNodes).toBe(0);

    const pinned = await runTool({ retriever }, "bp_search_contracts", { query: Q_EXACT, snapshot: prePin });
    expect(pinned.status).toBe(200);
    const env = JSON.parse(pinned.body);
    expect(env._prefix.drift_flags).toContain("SNAPSHOT_EXCLUDED"); expect(env._prefix.drift_flags).toContain("FAIL_CLOSED_EXCLUDED");
    expect(env.summary).not.toContain("t-postpin");
  });

  test("S3: query_vector absent from MCP_TOOLS, pin verifies, and the removed argument fails closed with 400", async () => {
    expect(Object.keys(MCP_TOOLS.find((t) => t.name === "bp_search_contracts")!.inputSchema.properties)).not.toContain("query_vector");
    expect(JSON.stringify(MCP_TOOLS)).not.toContain("vector");
    expect(MCP_TOOLS_SHA256).toBe(PINNED_TOOLS_SHA256); expect(verifyMcpToolsPin(PINNED_TOOLS_SHA256)).toBe(true);
    const bad = await runTool({ retriever }, "bp_search_contracts", { query: Q_EXACT, query_vector: [1, 0, 0] });
    expect(bad.status).toBe(400); expect(bad.body).toContain("INVALID_ARGUMENT"); expect(validateEnvelopeJson(bad.body).ok).toBe(true);
    expect((await runTool({ retriever }, "bp_search_contracts", { query: Q_EXACT, snapshot: { ...prePin, extra: 1 } })).status).toBe(400);
    expect((await runTool({ retriever }, "bp_search_contracts", { query: Q_EXACT, ack_token: { bad: 1 } })).status).toBe(400);
  });
});
