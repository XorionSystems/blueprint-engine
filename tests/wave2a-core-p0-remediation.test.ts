import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { SQL } from "bun";
import { PgFactIndex } from "../packages/fact-index/src/pg-fact-index.ts";
import { GovernanceLedger } from "../packages/governance/src/kernel.ts";
import { runBpGateCli } from "../packages/governance/src/bp-gate-cli.ts";
import { runBpIngest } from "../packages/ingest/src/cli.ts";
import { PgOverlayStore } from "../packages/overlay/src/pg-store.ts";
import { validateEnvelopeJson } from "../packages/query-plane/src/envelope.ts";
import { handleMcpRequest, signOverrideToken, type QueryPlaneDeps } from "../packages/query-plane/src/mcp.ts";
import { PgQueryRetriever } from "../packages/query-plane/src/retriever.ts";

const OVERLAY_URL = process.env.BP_TEST_OVERLAY_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_overlay";
const FACT_URL = process.env.BP_TEST_FACT_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_fact_index";

const tmps: string[] = [];
const mkTmp = () => {
  const d = mkdtempSync(join(tmpdir(), "bp-w2a-p0-"));
  tmps.push(d);
  return d;
};

const mkSha = (ch: string) => `sha256:${crypto.randomUUID().replace(/-/g, "").padEnd(64, ch).slice(0, 64)}`;
const git = (cwd: string, ...args: string[]) => expect(spawnSync("git", args, { cwd, encoding: "utf8" }).status).toBe(0);

describe("Wave 2A Core P0 Remediation (CORE-01 through CORE-06)", () => {
  let overlay: PgOverlayStore;
  let factIdx: PgFactIndex;
  let ledger: GovernanceLedger;
  let retriever: PgQueryRetriever;

  beforeAll(() => {
    overlay = new PgOverlayStore({ connectionUrl: OVERLAY_URL });
    factIdx = new PgFactIndex(FACT_URL);
    ledger = new GovernanceLedger(OVERLAY_URL);
    retriever = new PgQueryRetriever(overlay, factIdx);
  });

  afterAll(async () => {
    await overlay.close();
    await factIdx.close();
    await ledger.close();
    tmps.forEach((d) => rmSync(d, { recursive: true, force: true }));
  });

  const callMcp = async (deps: QueryPlaneDeps, name: string, args: Record<string, unknown>) => {
    const raw = await handleMcpRequest(deps, JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }));
    return JSON.parse(raw.body).result as { content: Array<{ text: string }>; isError: boolean; _meta: { http_status: number; headers: Record<string, string> } };
  };

  test("CORE-01 + CORE-02 + CORE-03 + CORE-04: runBpIngest wires bp_overlay_nodes & DEPENDS_ON edges, valid handles, query-plane search/get/blast, and 2nd commit re-ingest without FACT_INDEX_SKEW", async () => {
    const rawFi = new SQL(FACT_URL);
    const ovSql = new SQL(OVERLAY_URL);
    try {
      // Part A: Clean TS + SQL repo (0 blocks, FRESH) -> full query-plane 200 E2E + 2nd commit re-ingest
      const tsDir = mkTmp();
      git(tsDir, "init", "-q");
      writeFileSync(join(tsDir, "helper.ts"), "export function helperAlpha(n: number) { return n + 1; }\n");
      writeFileSync(join(tsDir, "schema.sql"), "CREATE TABLE invoices (id INT PRIMARY KEY);\n");
      git(tsDir, "add", ".");
      git(tsDir, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "commit 1");

      await rawFi`TRUNCATE fact_edges, fact_nodes, fact_snapshots CASCADE`;
      const b1 = await runBpIngest({ repoRoot: tsDir, overlayUrl: OVERLAY_URL, factUrl: FACT_URL });
      const tsFn = b1.codebase.graph.nodes.find((n) => n.kind === "ts_function" && n.symbol_name === "helperAlpha")!;
      const sqlSeam = b1.codebase.graph.nodes.find((n) => n.kind === "seam" && n.file_path === "schema.sql")!;
      expect(tsFn).toBeDefined();
      expect(sqlSeam).toBeDefined();

      // CORE-04: bp_overlay_edges has real DEPENDS_ON edge for SCHEMA_VERIFIED EXPOSES_SEAM
      const seamEdges = (await ovSql`SELECT kind, precision_tier FROM bp_overlay_edges WHERE from_node_id = ${`repo:${b1.repo.repo_id}`} AND to_node_id = ${sqlSeam.logical_node_id}`) as Array<{ kind: string; precision_tier: string }>;
      expect(seamEdges.length).toBe(1);
      expect(seamEdges[0]!.kind).toBe("DEPENDS_ON");
      expect(seamEdges[0]!.precision_tier).toBe("SCHEMA_VERIFIED");

      // CORE-01 + CORE-02: bp_search_contracts, bp_get_contract (SCHEMA_VERIFIED & LEXICAL_CANDIDATE), and bp_blast_radius all return 200 with schema-valid envelopes!
      const deps: QueryPlaneDeps = { retriever };
      const searchRes = await callMcp(deps, "bp_search_contracts", { query: "helperAlpha" });
      expect(searchRes._meta.http_status).toBe(200);
      expect(validateEnvelopeJson(searchRes.content[0]!.text).ok).toBe(true);
      expect(searchRes.content[0]!.text).toContain(tsFn.logical_node_id);

      const getSeam = await callMcp(deps, "bp_get_contract", { node_id: sqlSeam.logical_node_id });
      expect(getSeam._meta.http_status).toBe(200);
      expect(validateEnvelopeJson(getSeam.content[0]!.text).ok).toBe(true);

      const getTs = await callMcp(deps, "bp_get_contract", { node_id: tsFn.logical_node_id });
      expect(getTs._meta.http_status).toBe(200);
      expect(validateEnvelopeJson(getTs.content[0]!.text).ok).toBe(true);

      const blastRes = await callMcp(deps, "bp_blast_radius", { node_id: sqlSeam.logical_node_id, max_depth: 3 });
      expect(blastRes._meta.http_status).toBe(200);
      expect(validateEnvelopeJson(blastRes.content[0]!.text).ok).toBe(true);
      expect(blastRes.content[0]!.text).toContain(`repo:${b1.repo.repo_id}`);

      // CORE-03: 2nd commit re-ingest removes deleted symbol/snapshot cleanly and does NOT cause FACT_INDEX_SKEW!
      rmSync(join(tsDir, "helper.ts"));
      writeFileSync(join(tsDir, "helper2.ts"), "export function helperBeta(n: number) { return n + 2; }\n");
      git(tsDir, "add", "-A");
      git(tsDir, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "commit 2");

      const b2 = await runBpIngest({ repoRoot: tsDir, overlayUrl: OVERLAY_URL, factUrl: FACT_URL });
      expect(b2.repo.commit_sha).not.toBe(b1.repo.commit_sha);
      const snaps = (await rawFi`SELECT snapshot_id FROM fact_snapshots WHERE repo_id = ${b2.repo.repo_id}`) as Array<{ snapshot_id: string }>;
      expect(snaps.map((s) => s.snapshot_id)).toEqual([`snap:${b2.repo.repo_id}:${b2.repo.commit_sha}`]);
      expect(await factIdx.getNode(tsFn.logical_node_id)).toBeUndefined();
      const tsBeta = b2.codebase.graph.nodes.find((n) => n.symbol_name === "helperBeta")!;
      expect(await factIdx.getNode(tsBeta.logical_node_id)).toBeDefined();

      const search2 = await callMcp(deps, "bp_search_contracts", { query: "helperBeta" });
      expect(search2._meta.http_status).toBe(200);
      expect(search2.content[0]!.text).toContain(tsBeta.logical_node_id);

      // Part B: C++ repo -> bp_overlay_edges has COMPILER_EXACT DEPENDS_ON for INCLUDES & bp_get_contract returns valid 409 envelope (not 503 FACT_INDEX_SKEW)
      const cppDir = mkTmp();
      git(cppDir, "init", "-q");
      writeFileSync(join(cppDir, "cfg.hpp"), "struct alignas(64) CoreCfg { int limit; };\n");
      writeFileSync(join(cppDir, "engine.cpp"), '#include "cfg.hpp"\nint runEngine(int x) { return x + CoreCfg{1}.limit; }\n');
      git(cppDir, "add", ".");
      git(cppDir, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "cpp init");

      const bCpp = await runBpIngest({ repoRoot: cppDir, overlayUrl: OVERLAY_URL, factUrl: FACT_URL });
      const cppFn = bCpp.codebase.graph.nodes.find((n) => n.kind === "cpp_function" && n.symbol_name === "runEngine")!;
      const cppHdr = bCpp.codebase.graph.nodes.find((n) => n.kind === "cpp_header" && n.file_path === "cfg.hpp")!;
      expect(cppFn).toBeDefined();
      expect(cppHdr).toBeDefined();
      const incEdges = (await ovSql`SELECT kind, precision_tier FROM bp_overlay_edges WHERE from_node_id = ${cppFn.logical_node_id} AND to_node_id = ${cppHdr.logical_node_id}`) as Array<{ kind: string; precision_tier: string }>;
      expect(incEdges.length).toBe(1);
      expect(incEdges[0]!.kind).toBe("DEPENDS_ON");
      expect(incEdges[0]!.precision_tier).toBe("COMPILER_EXACT");

      const getCpp = await callMcp(deps, "bp_get_contract", { node_id: cppFn.logical_node_id });
      expect(getCpp._meta.http_status).toBe(409);
      expect(validateEnvelopeJson(getCpp.content[0]!.text).ok).toBe(true);
      expect(getCpp.content[0]!.text).toContain("CLOSURE_INCOMPLETE_UNVERIFIED");
    } finally {
      await rawFi.close();
      await ovSql.close();
    }
  }, 60_000);

  test("CORE-05: retractError rejects self-replacement, refuses terminal downgrade from RETRACTED_NO_REPLACEMENT, and forbids HMAC override even with replacement pointer", async () => {
    const idTerm = `c5-term-${crypto.randomUUID().slice(0, 8)}`;
    const idRepl = `c5-repl-${crypto.randomUUID().slice(0, 8)}`;
    const idTarget = `c5-tgt-${crypto.randomUUID().slice(0, 8)}`;
    for (const id of [idTerm, idRepl, idTarget]) {
      await overlay.ingestNode(
        { logical_node_id: id, repo_id: "r5", git_commit_sha: "c1", dep_closure_sha: `cl-${id}`, ir_schema_version: "1.0.0", canonical_sha256: mkSha("5"), is_confirmed: true, source_time: "2026-12-30T00:00:00Z", deps: [], closure_complete: true },
        "c5",
      );
    }

    // Self-replacement rejected
    await expect(overlay.retractError(idTerm, "sec", idTerm)).rejects.toThrow(/CANNOT_SELF_REPLACE/);

    // Terminal RETRACTED_NO_REPLACEMENT cannot be downgraded to STALE with replacement
    await overlay.retractError(idTerm, "sec", null);
    await expect(overlay.retractError(idTerm, "sec", idTarget)).rejects.toThrow(/CANNOT_DOWNGRADE_RETRACTED_NODE/);
    expect((await overlay.getNode(idTerm))?.state).toBe("RETRACTED_NO_REPLACEMENT");

    // Retracted WITH replacement has state=STALE, verdict=RETRACTED -> HMAC override MUST be rejected (409)!
    await overlay.retractError(idRepl, "sec", idTarget);
    const replNode = await overlay.getNode(idRepl);
    expect(replNode?.state).toBe("STALE");
    expect(replNode?.verdict).toBe("RETRACTED");

    const cur = await overlay.getCursor();
    await factIdx.rebuildFromSnapshots(
      [{
        snapshot_id: "c5-snap", repo_id: "r5", git_commit_sha: "c1", tree_sha: "t1", overlay_cursor: cur,
        nodes: [{ logical_node_id: idRepl, file_path: "a.ts", symbol_name: idRepl, dep_closure_sha: `cl-${idRepl}`, ir_schema_version: "1.0.0", canonical_sha256: replNode!.canonical_sha256, summary_text: "retracted with repl", handles: {} }],
        edges: [],
      }],
      { overlayCursor: cur },
    );

    const key = ["c5", "override", "secret"].join("-");
    const expMs = Date.now() + 60_000;
    const tok = signOverrideToken(key, {
      key_id: "k5", actor_id: "sre", method: "MCP", path: "/mcp", node_id: idRepl,
      overlay_epoch_uuid: cur.overlay_epoch_uuid, reason_code: "INC_C5", expires_at_ms: expMs, nonce: `n-${crypto.randomUUID().slice(0, 8)}`,
    });
    const deps: QueryPlaneDeps = { retriever, overrideKeys: { k5: key }, audit: () => {} };
    const res = await callMcp(deps, "bp_get_contract", { node_id: idRepl, override: { actor_id: "sre", reason_code: "INC_C5", expires_at_ms: expMs, token: tok } });
    expect(res._meta.http_status).toBe(409);
    expect(res.content[0]!.text).toContain("OVERRIDE_REJECTED");
  });

  test("CORE-06: verifyActuationReceipt rejects read_seq < node.overlay_seq, checkBranchMergeOcc rejects future cursor & write-on-impacted-write, restore fence blocks mutators, bp-gate validates read_set items", async () => {
    const baseId = `c6-base-${crypto.randomUUID().slice(0, 8)}`;
    const depId = `c6-dep-${crypto.randomUUID().slice(0, 8)}`;
    const baseSha = mkSha("6");
    const nBase = await overlay.ingestNode(
      { logical_node_id: baseId, repo_id: "r6", git_commit_sha: "c1", dep_closure_sha: "cl-b", ir_schema_version: "1.0.0", canonical_sha256: baseSha, is_confirmed: true, source_time: "2026-12-30T00:00:00Z", deps: [], closure_complete: true },
      "c6",
    );
    await overlay.ingestNode(
      { logical_node_id: depId, repo_id: "r6", git_commit_sha: "c1", dep_closure_sha: "cl-d", ir_schema_version: "1.0.0", canonical_sha256: mkSha("7"), is_confirmed: true, source_time: "2026-12-30T00:00:00Z", deps: [{ to_node_id: baseId, precision: "COMPILER_EXACT" }], closure_complete: true },
      "c6",
    );
    const cur = await overlay.getCursor();

    // 1. Stale read_seq (< node.overlay_seq) MUST fail closed with READ_SET_STALE_SEQ!
    const staleRec = await ledger.verifyActuationReceipt({
      overlay_epoch_uuid: cur.overlay_epoch_uuid,
      read_seq: Math.max(0, nBase.overlay_seq - 1),
      read_set: [{ logical_node_id: baseId, canonical_sha256: baseSha, dep_closure_sha: "cl-b" }],
    });
    expect(staleRec.ok).toBe(false);
    expect(staleRec.code).toBe("READ_SET_STALE_SEQ");

    // 2. checkBranchMergeOcc rejects FUTURE_CURSOR
    const futOcc = await overlay.checkBranchMergeOcc({
      base_cursor: { overlay_epoch_uuid: cur.overlay_epoch_uuid, logical_seq: cur.logical_seq + 50 },
      branch_a: { name: "a", read_set: [], write_set: [] },
      branch_b: { name: "b", read_set: [], write_set: [] },
    });
    expect(futOcc.ok).toBe(false);
    if (!futOcc.ok) expect(futOcc.code).toBe("FUTURE_CURSOR");

    // 3. checkBranchMergeOcc flags write_set ∩ impact(other.write_set) even when read_sets are empty!
    const wwOcc = await overlay.checkBranchMergeOcc({
      base_cursor: cur,
      branch_a: { name: "a", read_set: [], write_set: [baseId] },
      branch_b: { name: "b", read_set: [], write_set: [depId] },
    });
    expect(wwOcc.ok).toBe(false);
    if (!wwOcc.ok) {
      expect(wwOcc.code).toBe("SEMANTIC_MERGE_CONFLICT");
      expect(wwOcc.conflicts.some((c) => c.kind === "SEMANTIC_WW_CONFLICT" && c.node_id === depId)).toBe(true);
    }

    // 4. bp-gate verify-receipt validates read_set item shapes -> INVALID_RECEIPT_JSON (not GATE_BACKEND_ERROR)
    const dir = mkTmp();
    const badRecPath = join(dir, "bad-readset.json");
    writeFileSync(badRecPath, JSON.stringify({ overlay_epoch_uuid: cur.overlay_epoch_uuid, read_seq: cur.logical_seq, read_set: [{ logical_node_id: 123 }] }));
    const cliRes = await runBpGateCli(["verify-receipt", "--receipt", badRecPath, "--overlay-url", OVERLAY_URL]);
    expect(cliRes.exitCode).toBe(1);
    expect(cliRes.output).toContain("INVALID_RECEIPT_JSON");

    // 5. Restore fence blocks mutators (ingestNode) with STALE_EPOCH until rotateEpoch() is called!
    const ovSql = new SQL(OVERLAY_URL);
    try {
      await ovSql`UPDATE overlay_epoch SET db_oid = 0 WHERE id = 1`;
      await expect(
        overlay.ingestNode(
          { logical_node_id: `c6-fenced-${crypto.randomUUID().slice(0, 6)}`, repo_id: "r6", git_commit_sha: "c2", dep_closure_sha: "cl-f", ir_schema_version: "1.0.0", canonical_sha256: mkSha("8"), is_confirmed: true, source_time: "2026-12-30T00:00:00Z", deps: [], closure_complete: true },
          "c6",
        ),
      ).rejects.toThrow(/STALE_EPOCH/);
      // rotateEpoch() still works to clear the restore fence!
      await expect(ledger.disproveAssumptionAndTaint("asm-fenced", [baseId], "c6", { why: "test" })).rejects.toThrow(/STALE_EPOCH/);
      await overlay.rotateEpoch("c6-recover");
      expect((await overlay.checkRestoreFence()).ok).toBe(true);
    } finally {
      await ovSql.close();
    }
  });

  test("Critic P0/P1 regressions: retractOutputHash on lexical fallback, DISPUTED propagates to verified sub-symbols, multi-repo partial sync skew, same-commit shrink cleanup", async () => {
    const rawFi = new SQL(FACT_URL);
    try {
      const dir = mkTmp();
      git(dir, "init", "-q");
      writeFileSync(join(dir, "lex.ts"), "export function secretLexFn(x: number) { return x * 7; }\n");
      writeFileSync(join(dir, "schema.sql"), "CREATE TABLE payouts (id INT PRIMARY KEY);\n");
      git(dir, "add", ".");
      git(dir, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "init");

      await rawFi`TRUNCATE fact_edges, fact_nodes, fact_snapshots CASCADE`;
      const b1 = await runBpIngest({ repoRoot: dir, overlayUrl: OVERLAY_URL, factUrl: FACT_URL });
      const lexFn = b1.codebase.graph.nodes.find((n) => n.symbol_name === "secretLexFn")!;
      const lexFact = (await factIdx.getNode(lexFn.logical_node_id))!;
      const deps: QueryPlaneDeps = { retriever };

      // Critic P0 #1: retractOutputHash on a LEXICAL_CANDIDATE sub-symbol's canonical_sha256 MUST fail closed (409) even though repo root stays FRESH!
      await overlay.retractOutputHash(lexFact.canonical_sha256, "sec-ops", "bad-lex-output");
      const postRetCur = await overlay.getCursor();
      await rawFi`UPDATE fact_snapshots SET synced_logical_seq = ${postRetCur.logical_seq} WHERE repo_id = ${b1.repo.repo_id}`;
      const getRetLex = await callMcp(deps, "bp_get_contract", { node_id: lexFn.logical_node_id });
      expect(getRetLex._meta.http_status).toBe(409);
      expect(getRetLex.content[0]!.text).toContain("RETRACTED_NO_REPLACEMENT");
      const searchRetLex = await callMcp(deps, "bp_search_contracts", { query: "secretLexFn" });
      expect(searchRetLex._meta.http_status).toBe(200);
      expect(searchRetLex.content[0]!.text).not.toContain(lexFn.logical_node_id);

      // Critic P1 #4: same-commit re-ingest with smaller node set deletes removed fact_nodes
      const bShrink = await runBpIngest({ repoRoot: dir, overlayUrl: OVERLAY_URL, factUrl: FACT_URL, codebaseOpts: { maxGraphNodes: 1 } });
      expect(bShrink.codebase.graph.nodes.length).toBe(1);
      const allRepoFacts = (await rawFi`SELECT logical_node_id FROM fact_nodes WHERE repo_id = ${b1.repo.repo_id}`) as Array<{ logical_node_id: string }>;
      expect(allRepoFacts.length).toBe(2); // repo root + 1 kept graph node

      // Critic P0 #2: HIGH ingest block (duplicate migration prefix) MUST transition verified SQL seam to DISPUTED (409), never leak as FRESH!
      const badDir = mkTmp();
      const migDir = join(badDir, "migs");
      Bun.spawnSync(["mkdir", "-p", migDir]);
      writeFileSync(join(migDir, "001_a.sql"), "CREATE TABLE a (id INT);\n");
      writeFileSync(join(migDir, "001_b.sql"), "CREATE TABLE b (id INT);\n");
      git(badDir, "init", "-q");
      writeFileSync(join(badDir, "schema.sql"), "CREATE TABLE disputed_tbl (id INT PRIMARY KEY);\n");
      git(badDir, "add", "schema.sql");
      git(badDir, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "disputed");

      const bBad = await runBpIngest({ repoRoot: badDir, migrationDirs: [migDir], overlayUrl: OVERLAY_URL, factUrl: FACT_URL });
      const badSeam = bBad.codebase.graph.nodes.find((n) => n.kind === "seam" && n.file_path === "schema.sql")!;
      expect((await overlay.getNode(badSeam.logical_node_id))?.state).toBe("DISPUTED");
      const getDisputedSeam = await callMcp(deps, "bp_get_contract", { node_id: badSeam.logical_node_id });
      expect(getDisputedSeam._meta.http_status).toBe(409);
      expect(getDisputedSeam.content[0]!.text).toContain("DISPUTED");

      // Critic P0 #3: multi-repo partial sync failure (Repo A mutated in overlay without fact sync, then Repo B synced) MUST fail closed with FACT_INDEX_SKEW!
      await overlay.recordRuntimeDrift(`repo:${b1.repo.repo_id}`, [{ kind: "PARTIAL_SYNC_TEST", severity: "MEDIUM" }], "c3-test");
      await runBpIngest({ repoRoot: badDir, migrationDirs: [migDir], overlayUrl: OVERLAY_URL, factUrl: FACT_URL });
      const partialSkew = await callMcp(deps, "bp_search_contracts", { query: "disputed" });
      expect(partialSkew._meta.http_status).toBe(503);
      expect(partialSkew.content[0]!.text).toContain("FACT_INDEX_SKEW");
    } finally {
      await rawFi.close();
    }
  }, 60_000);
});
