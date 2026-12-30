/**
 * Sprint 2 S3 (dead query_vector channel removed) + M3 (candidate-scoped search, hoisted watermark) — live PG16.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { SQL } from "bun";
import { PgFactIndex } from "../packages/fact-index/src/pg-fact-index.ts";
import { PgOverlayStore } from "../packages/overlay/src/pg-store.ts";
import type { OverlayCursor } from "../packages/overlay/src/types.ts";
import { validateEnvelopeJson } from "../packages/query-plane/src/envelope.ts";
import { MCP_TOOLS, MCP_TOOLS_SHA256, runTool, verifyMcpToolsPin } from "../packages/query-plane/src/mcp.ts";
import { PgQueryRetriever } from "../packages/query-plane/src/retriever.ts";

const OVERLAY_URL = process.env.BP_TEST_OVERLAY_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_overlay";
const FACT_URL = process.env.BP_TEST_FACT_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_fact_index";
const REPO = "m3-repo";
const DECOYS = 250;
const PINNED_TOOLS_SHA256 = "93437d762028167c97bfc356abce06bf3483136a27ba0c7342bcc3f11d393f8b";
const Q_EXACT = "HyperLogLogMergeKernel";
const Q_OR_ONLY = "HyperLogLogMergeKernel zorbquux frobnitz"; // trigram word_similarity < 0.6 and FTS AND-miss

const sha = (hex: string) => `sha256:${hex.repeat(64).slice(0, 64)}`;
const hexOf = (i: number) => i.toString(16).padStart(4, "0");
const ovNode = (id: string, i: number, confirmed: boolean, deps: Array<{ to_node_id: string; precision: "COMPILER_EXACT" }> = []) => ({
  logical_node_id: id, repo_id: REPO, git_commit_sha: `c-${hexOf(i)}`, dep_closure_sha: `cl-${hexOf(i)}`, ir_schema_version: "1.0.0",
  canonical_sha256: sha(hexOf(i)), is_confirmed: confirmed, source_time: "2026-12-30T12:00:00Z", deps, closure_complete: true,
});
const factNode = (id: string, i: number, sym: string, summary: string, closureIdx = i) => ({
  logical_node_id: id, file_path: `src/${i}.cpp`, symbol_name: sym, dep_closure_sha: `cl-${hexOf(closureIdx)}`, ir_schema_version: "1.0.0",
  canonical_sha256: sha(hexOf(i)), summary_text: summary, handles: {},
});

// [id, index, confirmed, symbol, summary]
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
  let overlay: PgOverlayStore;
  let factIdx: PgFactIndex;
  let retriever: PgQueryRetriever;
  let prePin: OverlayCursor;
  const calls = { listAllNodes: 0, verifyWatermark: 0, getCursor: 0, fetchedIds: 0 };

  beforeAll(async () => {
    const admin = new SQL(OVERLAY_URL);
    await admin`TRUNCATE TABLE bp_ledger, bp_ops_job, decision_receipts, approval_pauses, verification_leases, bp_overlay_edges, bp_overlay_nodes, bp_overlay_events, provisional_holds, fetch_ticket_ledger, s1_claims CASCADE`;
    await admin`UPDATE overlay_epoch SET logical_seq = 0, overlay_epoch_uuid = gen_random_uuid(), pg_timeline_id = (SELECT timeline_id FROM pg_control_checkpoint()), db_oid = (SELECT oid FROM pg_database WHERE datname = current_database()) WHERE id = 1`;
    await admin.close();
    overlay = new PgOverlayStore({ connectionUrl: OVERLAY_URL });
    factIdx = new PgFactIndex(FACT_URL);

    const facts: Array<ReturnType<typeof factNode>> = [];
    for (let i = 0; i < DECOYS; i++) {
      await overlay.ingestNode(ovNode(`d-${hexOf(i)}`, i, i % 2 === 0), "m3-seed");
      facts.push(factNode(`d-${hexOf(i)}`, i, `MergeDecoyWidget${i}`, `unrelated filler gizmo ${i} alpha beta`)); // tsv has camelCase "merge"; tokenize() does not
    }
    for (const [id, i, confirmed, sym, summary] of TARGETS) {
      await overlay.ingestNode(ovNode(id, i, confirmed, id === "t-tainted" ? [{ to_node_id: "t-retracted", precision: "COMPILER_EXACT" }] : []), "m3-seed");
      facts.push(factNode(id, i, sym, summary));
    }
    await overlay.ingestNode(ovNode(`repo:${REPO}`, 1100, false), "m3-seed");
    facts.push(factNode("sym:m3#HllMergeHelper", 1101, "HllMergeHelper", "HyperLogLogMergeKernel helper inherited from repo overlay", 1100));
    await overlay.retractError("t-retracted", "m3-sec", null); // taints t-tainted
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

    // Instrumentation: any full-corpus scan or per-hit watermark re-check is counted.
    (factIdx as unknown as { listAllNodes: () => never }).listAllNodes = () => { calls.listAllNodes++; throw new Error("full-corpus scan"); };
    const vw = factIdx.verifyWatermark.bind(factIdx);
    factIdx.verifyWatermark = (...a: Parameters<typeof vw>) => { calls.verifyWatermark++; return vw(...a); };
    const byIds = factIdx.getNodesByIds.bind(factIdx);
    factIdx.getNodesByIds = (ids) => { calls.fetchedIds += ids.length; return byIds(ids); };
    const gc = overlay.getCursor.bind(overlay);
    overlay.getCursor = () => { calls.getCursor++; return gc(); };
    retriever = new PgQueryRetriever(overlay, factIdx);
  });

  afterAll(async () => {
    await overlay.close();
    await factIdx.close();
  });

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
    expect(calls.listAllNodes).toBe(0);
    expect(calls.fetchedIds).toBeLessThan(20);
    expect(res.hits.some((h) => h.node_id.startsWith("d-"))).toBe(false);
  });

  test("M3: exact-identifier + lexical + top-5 semantic neighbor rank confirmed-first and exclude fail-closed/tainted", async () => {
    const res = await mustSearch(Q_EXACT);
    const ids = res.hits.map((h) => h.node_id);
    expect(ids[0]).toBe("t-exact");
    expect(ids).toContain("t-inferred");
    expect(ids).toContain("sym:m3#HllMergeHelper"); // sub-symbol inherits repo overlay (inferred)
    expect(ids).toContain("t-neighbor"); // COMPILER_EXACT graph expansion from top-5 seed
    expect(ids).not.toContain("t-neighbor-lex"); // LEXICAL_CANDIDATE never traversed
    expect(ids).not.toContain("t-tainted");
    expect(ids).not.toContain("t-retracted");
    expect(res.excluded_fail_closed).toBeGreaterThanOrEqual(2);
    const firstInferred = res.hits.findIndex((h) => !h.is_confirmed);
    expect(res.hits.slice(firstInferred).every((h) => !h.is_confirmed)).toBe(true);
    expect(res.hits.find((h) => h.node_id === "t-neighbor")!.graph_rank).toBe(1);
    expect("vector_rank" in res.hits[0]!).toBe(false);
  });

  test("M3: OR-token exact-identifier channel finds the symbol when AND-semantics FTS misses, without splitting single-word identifiers", async () => {
    expect(await factIdx.searchLexical(Q_OR_ONLY, 50)).toHaveLength(0);
    const res = await mustSearch(Q_OR_ONLY);
    const exact = res.hits.findIndex((h) => h.node_id === "t-exact");
    expect(exact).toBeGreaterThanOrEqual(0);
    expect(res.hits[exact]!.lexical_rank).not.toBeNull(); // reached via the OR-token exact-identifier channel only
    expect(exact).toBeLessThan(res.hits.findIndex((h) => !h.is_confirmed)); // confirmed-first precedence
    expect(res.hits.map((h) => h.node_id)).toContain("t-neighbor"); // graph expansion seeded from the exact channel
    expect(res.hits.some((h) => h.node_id === "t-tainted")).toBe(false);
    // "HyperLogLog" is a camelCase fragment of the identifier, never a standalone token: no OR-split match.
    const frag = await mustSearch("zorbquux hyperloglog");
    expect(frag.hits.some((h) => h.node_id === "t-exact")).toBe(false);
  });

  test("M3: exact-identifier cap is applied after whole-token verification (camelCase prefilter hits never crowd out true matches)", async () => {
    const got = (await factIdx.findExactIdentifierNodes(["merge"], 5)).map((f) => f.logical_node_id);
    expect(got).toEqual(["t-inferred", "z-merge-real"]); // hll_merge_inferred + "merge" token; 250 MergeDecoyWidget* + HyperLogLogMergeKernel are tsv-only hits, rejected before the cap
    const rec = (await factIdx.findExactIdentifierNodes(["merge"], 5))[0]!;
    expect("hits" in rec).toBe(false);
    const res = await mustSearch("merge zorbquux frobnitz");
    expect(res.hits.some((h) => h.node_id === "t-exact")).toBe(false);
    expect(await factIdx.findExactIdentifierNodes(Array.from({ length: 500 }, (_, i) => `tok${i}`), 5)).toEqual([]); // token count capped
  });

  test("M3: snapshot pin excludes post-pin candidates and counts excluded_after_pin", async () => {
    const live = await mustSearch(Q_EXACT);
    expect(live.hits.map((h) => h.node_id)).toContain("t-postpin");
    const pinned = await mustSearch(Q_EXACT, prePin);
    expect(pinned.hits.map((h) => h.node_id)).not.toContain("t-postpin");
    expect(pinned.excluded_after_pin).toBeGreaterThanOrEqual(1);
    expect(pinned.cursor).toEqual(prePin);
  });

  test("M3: candidate closure skew still fails closed with FACT_INDEX_SKEW", async () => {
    const admin = new SQL(OVERLAY_URL);
    try {
      await admin`UPDATE bp_overlay_nodes SET dep_closure_sha = 'cl-skewed' WHERE logical_node_id = 't-inferred'`;
      const res = await retriever.search(Q_EXACT, { limit: 10 });
      expect("hits" in res).toBe(false);
      if (!("hits" in res)) expect(res.code).toBe("FACT_INDEX_SKEW");
      const mcp = await runTool({ retriever }, "bp_get_contract", { node_id: "t-inferred" });
      expect(mcp.status).toBe(503);
    } finally {
      await admin`UPDATE bp_overlay_nodes SET dep_closure_sha = ${`cl-${hexOf(1002)}`} WHERE logical_node_id = 't-inferred'`;
      await admin.close();
    }
  });

  test("M3: opSearch re-checks watermark/cursor once per search, independent of hit count", async () => {
    reset();
    const many = await runTool({ retriever }, "bp_search_contracts", { query: Q_EXACT, limit: 10 });
    expect(many.status).toBe(200);
    expect(validateEnvelopeJson(many.body).ok).toBe(true);
    const manyHits = (JSON.parse(many.body).summary as string).split("\n").length;
    expect(manyHits).toBeGreaterThanOrEqual(5);
    const many_ = { ...calls };
    reset();
    const one = await runTool({ retriever }, "bp_search_contracts", { query: Q_EXACT, limit: 1 });
    expect(one.status).toBe(200);
    // 1 check inside search() + 1 hoisted doc re-check, never N per hit.
    expect(many_.verifyWatermark).toBe(2);
    expect(calls.verifyWatermark).toBe(2);
    expect(many_.getCursor).toBe(calls.getCursor);
    expect(many_.listAllNodes + calls.listAllNodes).toBe(0);

    const pinned = await runTool({ retriever }, "bp_search_contracts", { query: Q_EXACT, snapshot: prePin });
    expect(pinned.status).toBe(200);
    const env = JSON.parse(pinned.body);
    expect(env._prefix.drift_flags).toContain("SNAPSHOT_EXCLUDED");
    expect(env._prefix.drift_flags).toContain("FAIL_CLOSED_EXCLUDED");
    expect(env.summary).not.toContain("t-postpin");
  });

  test("S3: query_vector absent from MCP_TOOLS, pin verifies, and the removed argument fails closed with 400", async () => {
    const search = MCP_TOOLS.find((t) => t.name === "bp_search_contracts")!;
    expect(Object.keys(search.inputSchema.properties)).not.toContain("query_vector");
    expect(JSON.stringify(MCP_TOOLS)).not.toContain("vector");
    expect(MCP_TOOLS_SHA256).toBe(PINNED_TOOLS_SHA256);
    expect(verifyMcpToolsPin(PINNED_TOOLS_SHA256)).toBe(true);
    const bad = await runTool({ retriever }, "bp_search_contracts", { query: Q_EXACT, query_vector: [1, 0, 0] });
    expect(bad.status).toBe(400);
    expect(bad.body).toContain("INVALID_ARGUMENT");
    expect(validateEnvelopeJson(bad.body).ok).toBe(true);
    const badSnap = await runTool({ retriever }, "bp_search_contracts", { query: Q_EXACT, snapshot: { ...prePin, extra: 1 } });
    expect(badSnap.status).toBe(400);
    const badAck = await runTool({ retriever }, "bp_search_contracts", { query: Q_EXACT, ack_token: { bad: 1 } });
    expect(badAck.status).toBe(400);
  });
});
