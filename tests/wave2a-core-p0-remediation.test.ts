import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { SQL } from "bun";
import { PgFactIndex } from "../packages/fact-index/src/pg-fact-index.ts";
import { runBpGateCli } from "../packages/governance/src/bp-gate-cli.ts";
import { GovernanceLedger } from "../packages/governance/src/kernel.ts";
import { runBpIngest } from "../packages/ingest/src/cli.ts";
import { PgOverlayStore } from "../packages/overlay/src/pg-store.ts";
import { validateEnvelopeJson } from "../packages/query-plane/src/envelope.ts";
import { handleMcpRequest, signOverrideToken, type QueryPlaneDeps } from "../packages/query-plane/src/mcp.ts";
import { PgQueryRetriever } from "../packages/query-plane/src/retriever.ts";
import { FACT_URL, OVERLAY_URL, gitCommitRepo, mkFactNode, mkNode, mkSha, mkTmpTracker, uid } from "./_pg-helpers.ts";

const { mkTmp, cleanup } = mkTmpTracker("bp-w2a-p0-");
const git = (cwd: string, ...args: string[]) => expect(spawnSync("git", args, { cwd, encoding: "utf8" }).status).toBe(0);

describe("Wave 2A Core P0 Remediation (CORE-01 through CORE-06)", () => {
  let overlay: PgOverlayStore, factIdx: PgFactIndex, ledger: GovernanceLedger, retriever: PgQueryRetriever;
  beforeAll(() => { overlay = new PgOverlayStore({ connectionUrl: OVERLAY_URL }); factIdx = new PgFactIndex(FACT_URL); ledger = new GovernanceLedger(OVERLAY_URL); retriever = new PgQueryRetriever(overlay, factIdx); });
  afterAll(async () => { await overlay.close(); await factIdx.close(); await ledger.close(); cleanup(); });

  const callMcp = async (deps: QueryPlaneDeps, name: string, args: Record<string, unknown>) =>
    JSON.parse((await handleMcpRequest(deps, JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }))).body).result as { content: Array<{ text: string }>; isError: boolean; _meta: { http_status: number; headers: Record<string, string> } };

  test("CORE-01 + CORE-02 + CORE-03 + CORE-04: runBpIngest wires bp_overlay_nodes & DEPENDS_ON edges, valid handles, query-plane search/get/blast, and 2nd commit re-ingest without FACT_INDEX_SKEW", async () => {
    const rawFi = new SQL(FACT_URL), ovSql = new SQL(OVERLAY_URL);
    try {
      const tsDir = mkTmp();
      gitCommitRepo(tsDir, { "helper.ts": "export function helperAlpha(n: number) { return n + 1; }\n", "schema.sql": "CREATE TABLE invoices (id INT PRIMARY KEY);\n" }, "commit 1");
      await rawFi`TRUNCATE fact_edges, fact_nodes, fact_snapshots CASCADE`;
      const b1 = await runBpIngest({ repoRoot: tsDir, overlayUrl: OVERLAY_URL, factUrl: FACT_URL });
      const tsFn = b1.codebase.graph.nodes.find((n) => n.kind === "ts_function" && n.symbol_name === "helperAlpha")!;
      const sqlSeam = b1.codebase.graph.nodes.find((n) => n.kind === "seam" && n.file_path === "schema.sql")!;
      expect(tsFn).toBeDefined(); expect(sqlSeam).toBeDefined();

      const seamEdges = (await ovSql`SELECT kind, precision_tier FROM bp_overlay_edges WHERE from_node_id = ${`repo:${b1.repo.repo_id}`} AND to_node_id = ${sqlSeam.logical_node_id}`) as Array<{ kind: string; precision_tier: string }>;
      expect(seamEdges).toEqual([{ kind: "DEPENDS_ON", precision_tier: "SCHEMA_VERIFIED" }]);

      const deps: QueryPlaneDeps = { retriever };
      const searchRes = await callMcp(deps, "bp_search_contracts", { query: "helperAlpha" });
      expect(searchRes._meta.http_status).toBe(200); expect(validateEnvelopeJson(searchRes.content[0]!.text).ok).toBe(true); expect(searchRes.content[0]!.text).toContain(tsFn.logical_node_id);
      for (const nid of [sqlSeam.logical_node_id, tsFn.logical_node_id]) {
        const g = await callMcp(deps, "bp_get_contract", { node_id: nid });
        expect(g._meta.http_status).toBe(200); expect(validateEnvelopeJson(g.content[0]!.text).ok).toBe(true);
      }
      const blastRes = await callMcp(deps, "bp_blast_radius", { node_id: sqlSeam.logical_node_id, max_depth: 3 });
      expect(blastRes._meta.http_status).toBe(200); expect(validateEnvelopeJson(blastRes.content[0]!.text).ok).toBe(true); expect(blastRes.content[0]!.text).toContain(`repo:${b1.repo.repo_id}`);

      rmSync(join(tsDir, "helper.ts")); writeFileSync(join(tsDir, "helper2.ts"), "export function helperBeta(n: number) { return n + 2; }\n");
      git(tsDir, "add", "-A"); git(tsDir, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "commit 2");
      const b2 = await runBpIngest({ repoRoot: tsDir, overlayUrl: OVERLAY_URL, factUrl: FACT_URL });
      expect(b2.repo.commit_sha).not.toBe(b1.repo.commit_sha);
      expect(((await rawFi`SELECT snapshot_id FROM fact_snapshots WHERE repo_id = ${b2.repo.repo_id}`) as Array<{ snapshot_id: string }>).map((s) => s.snapshot_id)).toEqual([`snap:${b2.repo.repo_id}:${b2.repo.commit_sha}`]);
      expect(await factIdx.getNode(tsFn.logical_node_id)).toBeUndefined();
      const tsBeta = b2.codebase.graph.nodes.find((n) => n.symbol_name === "helperBeta")!;
      expect(await factIdx.getNode(tsBeta.logical_node_id)).toBeDefined();
      const search2 = await callMcp(deps, "bp_search_contracts", { query: "helperBeta" });
      expect(search2._meta.http_status).toBe(200); expect(search2.content[0]!.text).toContain(tsBeta.logical_node_id);

      const cppDir = mkTmp();
      gitCommitRepo(cppDir, { "cfg.hpp": "struct alignas(64) CoreCfg { int limit; };\n", "engine.cpp": '#include "cfg.hpp"\nint runEngine(int x) { return x + CoreCfg{1}.limit; }\n' }, "cpp init");
      const bCpp = await runBpIngest({ repoRoot: cppDir, overlayUrl: OVERLAY_URL, factUrl: FACT_URL });
      const cppFn = bCpp.codebase.graph.nodes.find((n) => n.kind === "cpp_function" && n.symbol_name === "runEngine")!;
      const cppHdr = bCpp.codebase.graph.nodes.find((n) => n.kind === "cpp_header" && n.file_path === "cfg.hpp")!;
      expect(cppFn).toBeDefined(); expect(cppHdr).toBeDefined();
      expect(await ovSql`SELECT kind, precision_tier FROM bp_overlay_edges WHERE from_node_id = ${cppFn.logical_node_id} AND to_node_id = ${cppHdr.logical_node_id}`).toEqual([{ kind: "DEPENDS_ON", precision_tier: "COMPILER_EXACT" }]);
      const getCpp = await callMcp(deps, "bp_get_contract", { node_id: cppFn.logical_node_id });
      expect(getCpp._meta.http_status).toBe(409); expect(validateEnvelopeJson(getCpp.content[0]!.text).ok).toBe(true); expect(getCpp.content[0]!.text).toContain("CLOSURE_INCOMPLETE_UNVERIFIED");
    } finally { await rawFi.close(); await ovSql.close(); }
  }, 60_000);

  test("CORE-05: retractError rejects self-replacement, refuses terminal downgrade from RETRACTED_NO_REPLACEMENT, and forbids HMAC override even with replacement pointer", async () => {
    const idTerm = uid("c5-term"), idRepl = uid("c5-repl"), idTarget = uid("c5-tgt");
    for (const id of [idTerm, idRepl, idTarget]) await overlay.ingestNode(mkNode(id, { repo_id: "r5", dep_closure_sha: `cl-${id}`, canonical_sha256: mkSha(`5-${id}`) }), "c5");
    await expect(overlay.retractError(idTerm, "sec", idTerm)).rejects.toThrow(/CANNOT_SELF_REPLACE/);
    await overlay.retractError(idTerm, "sec", null);
    await expect(overlay.retractError(idTerm, "sec", idTarget)).rejects.toThrow(/CANNOT_DOWNGRADE_RETRACTED_NODE/);
    expect((await overlay.getNode(idTerm))?.state).toBe("RETRACTED_NO_REPLACEMENT");

    await overlay.retractError(idRepl, "sec", idTarget);
    const replNode = await overlay.getNode(idRepl);
    expect(replNode?.state).toBe("STALE"); expect(replNode?.verdict).toBe("RETRACTED");

    const cur = await overlay.getCursor();
    await factIdx.rebuildFromSnapshots([{ snapshot_id: "c5-snap", repo_id: "r5", git_commit_sha: "c1", tree_sha: "t1", overlay_cursor: cur, nodes: [mkFactNode(idRepl, { file_path: "a.ts", dep_closure_sha: `cl-${idRepl}`, canonical_sha256: replNode!.canonical_sha256, summary_text: "retracted with repl" })], edges: [] }], { overlayCursor: cur });
    const key = ["c5", "override", "secret"].join("-"), expMs = Date.now() + 60_000;
    const tok = signOverrideToken(key, { key_id: "k5", actor_id: "sre", method: "MCP", path: "/mcp", node_id: idRepl, overlay_epoch_uuid: cur.overlay_epoch_uuid, reason_code: "INC_C5", expires_at_ms: expMs, nonce: uid("n") });
    const res = await callMcp({ retriever, overrideKeys: { k5: key }, audit: () => {} }, "bp_get_contract", { node_id: idRepl, override: { actor_id: "sre", reason_code: "INC_C5", expires_at_ms: expMs, token: tok } });
    expect(res._meta.http_status).toBe(409); expect(res.content[0]!.text).toContain("OVERRIDE_REJECTED");
  });

  test("CORE-06: verifyActuationReceipt rejects read_seq < node.overlay_seq, checkBranchMergeOcc rejects future cursor & write-on-impacted-write, restore fence blocks mutators, bp-gate validates read_set items", async () => {
    const baseId = uid("c6-base"), depId = uid("c6-dep"), baseSha = mkSha(uid("6"));
    const nBase = await overlay.ingestNode(mkNode(baseId, { repo_id: "r6", dep_closure_sha: "cl-b", canonical_sha256: baseSha }), "c6");
    await overlay.ingestNode(mkNode(depId, { repo_id: "r6", dep_closure_sha: "cl-d", deps: [{ to_node_id: baseId, precision: "COMPILER_EXACT" }] }), "c6");
    const cur = await overlay.getCursor();

    const staleRec = await ledger.verifyActuationReceipt({ overlay_epoch_uuid: cur.overlay_epoch_uuid, read_seq: Math.max(0, nBase.overlay_seq - 1), read_set: [{ logical_node_id: baseId, canonical_sha256: baseSha, dep_closure_sha: "cl-b" }] });
    expect(staleRec.ok).toBe(false); expect(staleRec.code).toBe("READ_SET_STALE_SEQ");

    const futOcc = await overlay.checkBranchMergeOcc({ base_cursor: { overlay_epoch_uuid: cur.overlay_epoch_uuid, logical_seq: cur.logical_seq + 50 }, branch_a: { name: "a", read_set: [], write_set: [] }, branch_b: { name: "b", read_set: [], write_set: [] } });
    expect(futOcc.ok).toBe(false); if (!futOcc.ok) expect(futOcc.code).toBe("FUTURE_CURSOR");

    const wwOcc = await overlay.checkBranchMergeOcc({ base_cursor: cur, branch_a: { name: "a", read_set: [], write_set: [baseId] }, branch_b: { name: "b", read_set: [], write_set: [depId] } });
    expect(wwOcc.ok).toBe(false); if (!wwOcc.ok) { expect(wwOcc.code).toBe("SEMANTIC_MERGE_CONFLICT"); expect(wwOcc.conflicts.some((c) => c.kind === "SEMANTIC_WW_CONFLICT" && c.node_id === depId)).toBe(true); }

    const badRecPath = join(mkTmp(), "bad-readset.json");
    writeFileSync(badRecPath, JSON.stringify({ overlay_epoch_uuid: cur.overlay_epoch_uuid, read_seq: cur.logical_seq, read_set: [{ logical_node_id: 123 }] }));
    const cliRes = await runBpGateCli(["verify-receipt", "--receipt", badRecPath, "--overlay-url", OVERLAY_URL]);
    expect(cliRes.exitCode).toBe(1); expect(cliRes.output).toContain("INVALID_RECEIPT_JSON");

    const ovSql = new SQL(OVERLAY_URL);
    try {
      await ovSql`UPDATE overlay_epoch SET db_oid = 0 WHERE id = 1`;
      await expect(overlay.ingestNode(mkNode(uid("c6-fenced"), { repo_id: "r6", git_commit_sha: "c2", dep_closure_sha: "cl-f" }), "c6")).rejects.toThrow(/STALE_EPOCH/);
      await expect(ledger.disproveAssumptionAndTaint("asm-fenced", [baseId], "c6", { why: "test" })).rejects.toThrow(/STALE_EPOCH/);
      await overlay.rotateEpoch("c6-recover");
      expect((await overlay.checkRestoreFence()).ok).toBe(true);
    } finally { await ovSql.close(); }
  });

  test("Critic P0/P1 regressions: retractOutputHash on lexical fallback, DISPUTED propagates to verified sub-symbols, multi-repo partial sync skew, same-commit shrink cleanup", async () => {
    const rawFi = new SQL(FACT_URL);
    try {
      const dir = mkTmp();
      gitCommitRepo(dir, { "lex.ts": "export function secretLexFn(x: number) { return x * 7; }\n", "schema.sql": "CREATE TABLE payouts (id INT PRIMARY KEY);\n" });
      await rawFi`TRUNCATE fact_edges, fact_nodes, fact_snapshots CASCADE`;
      const b1 = await runBpIngest({ repoRoot: dir, overlayUrl: OVERLAY_URL, factUrl: FACT_URL });
      const lexFn = b1.codebase.graph.nodes.find((n) => n.symbol_name === "secretLexFn")!, lexFact = (await factIdx.getNode(lexFn.logical_node_id))!, deps: QueryPlaneDeps = { retriever };

      await overlay.retractOutputHash(lexFact.canonical_sha256, "sec-ops", "bad-lex-output");
      await rawFi`UPDATE fact_snapshots SET synced_logical_seq = ${(await overlay.getCursor()).logical_seq} WHERE repo_id = ${b1.repo.repo_id}`;
      const getRetLex = await callMcp(deps, "bp_get_contract", { node_id: lexFn.logical_node_id });
      expect(getRetLex._meta.http_status).toBe(409); expect(getRetLex.content[0]!.text).toContain("RETRACTED_NO_REPLACEMENT");
      const searchRetLex = await callMcp(deps, "bp_search_contracts", { query: "secretLexFn" });
      expect(searchRetLex._meta.http_status).toBe(200); expect(searchRetLex.content[0]!.text).not.toContain(lexFn.logical_node_id);

      const bShrink = await runBpIngest({ repoRoot: dir, overlayUrl: OVERLAY_URL, factUrl: FACT_URL, codebaseOpts: { maxGraphNodes: 1 } });
      expect(bShrink.codebase.graph.nodes.length).toBe(1);
      expect((await rawFi`SELECT logical_node_id FROM fact_nodes WHERE repo_id = ${b1.repo.repo_id}`).length).toBe(2);

      const badDir = mkTmp(), migDir = join(badDir, "migs");
      mkdirSync(migDir, { recursive: true });
      writeFileSync(join(migDir, "001_a.sql"), "CREATE TABLE a (id INT);\n"); writeFileSync(join(migDir, "001_b.sql"), "CREATE TABLE b (id INT);\n");
      gitCommitRepo(badDir, { "schema.sql": "CREATE TABLE disputed_tbl (id INT PRIMARY KEY);\n" }, "disputed");
      const bBad = await runBpIngest({ repoRoot: badDir, migrationDirs: [migDir], overlayUrl: OVERLAY_URL, factUrl: FACT_URL });
      const badSeam = bBad.codebase.graph.nodes.find((n) => n.kind === "seam" && n.file_path === "schema.sql")!;
      expect((await overlay.getNode(badSeam.logical_node_id))?.state).toBe("DISPUTED");
      const getDisputed = await callMcp(deps, "bp_get_contract", { node_id: badSeam.logical_node_id });
      expect(getDisputed._meta.http_status).toBe(409); expect(getDisputed.content[0]!.text).toContain("DISPUTED");

      await overlay.recordRuntimeDrift(`repo:${b1.repo.repo_id}`, [{ kind: "PARTIAL_SYNC_TEST", severity: "MEDIUM" }], "c3-test");
      await runBpIngest({ repoRoot: badDir, migrationDirs: [migDir], overlayUrl: OVERLAY_URL, factUrl: FACT_URL });
      const partialSkew = await callMcp(deps, "bp_search_contracts", { query: "disputed" });
      expect(partialSkew._meta.http_status).toBe(503); expect(partialSkew.content[0]!.text).toContain("FACT_INDEX_SKEW");
    } finally { await rawFi.close(); }
  }, 60_000);
});
