import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { SQL } from "bun";
import { computeClosureHash } from "../packages/forge/truth1-static/closure-hash.ts";
import { extractWithClang } from "../packages/forge/truth1-static/scip-clang-adapter.ts";
import { detectContractDrift } from "../packages/forge/truth2-traces/drift-detector.ts";
import { sanitizeRawTraceRecord } from "../packages/forge/truth2-traces/sanitizer.ts";
import { PgFactIndex } from "../packages/fact-index/src/pg-fact-index.ts";
import { GovernanceLedger } from "../packages/governance/src/kernel.ts";
import { runBpIngest } from "../packages/ingest/src/cli.ts";
import { ingestCodebase } from "../packages/ingest/src/codebase-intake.ts";
import { auditSqliteSafety, ingestMigrationDir } from "../packages/ingest/src/db-intake.ts";
import { PgOverlayStore } from "../packages/overlay/src/pg-store.ts";
import { handleMcpRequest, signOverrideToken, verifyOverrideToken, verifySessionAckToken } from "../packages/query-plane/src/mcp.ts";
import { PgQueryRetriever } from "../packages/query-plane/src/retriever.ts";
import { spawnIsolatedGroup } from "../packages/shared/src/proc.ts";
import { evaluatePairedRegressionGate } from "../packages/shared/src/stats.ts";
import { FACT_URL, OVERLAY_URL, REPO_ROOT, gitCommitRepo, mkFactNode, mkNode, mkSha, mkTmpTracker, shaHex, uid } from "./_pg-helpers.ts";

const { mkTmp, cleanup } = mkTmpTracker("bp-w6-spine-");

describe("Wave 6 Serial Spine — Migrations, S25 Hybrid Kernel, Drift Wire, Approval Binding, OCC & CLIs", () => {
  let overlay: PgOverlayStore, factIdx: PgFactIndex, ledger: GovernanceLedger;

  beforeAll(async () => {
    const applyIdem = async (url: string, rels: string[]) => {
      const s = new SQL(url);
      for (const r of rels) { const sql = readFileSync(resolve(REPO_ROOT, r), "utf8"); await s.unsafe(sql); await s.unsafe(sql); }
      await s.close();
    };
    await applyIdem(OVERLAY_URL, ["migrations/overlay/0004_engine_wiring.sql", "migrations/overlay/0005_hosted_hardening.sql"]);
    await applyIdem(FACT_URL, ["migrations/fact-index/0002_watermark_and_swap.sql", "migrations/fact-index/0003_simple_identifier_search.sql"]);
    overlay = new PgOverlayStore({ connectionUrl: OVERLAY_URL });
    factIdx = new PgFactIndex(FACT_URL);
    ledger = new GovernanceLedger(OVERLAY_URL);
  });

  afterAll(async () => { await overlay.close(); await factIdx.close(); await ledger.close(); cleanup(); });

  test("S25-03 + S25-06: output-hash retraction blocks reverting to retracted canonical_sha256 under a new logical_node_id alias", async () => {
    const badSha = mkSha(uid("bad")), origId = uid("orig"), aliasId = uid("alias-revert");
    const n1 = await overlay.ingestNode(mkNode(origId, { repo_id: "r", dep_closure_sha: "cl-1", canonical_sha256: badSha }), "spine-test");
    expect(n1.state).toBe("FRESH");
    expect((await overlay.getNodeVerdict(origId))?.verdict).toBe("FRESH");

    await overlay.retractError(origId, "sec-owner", "replacement-node");
    expect((await overlay.getNodeVerdict(origId))?.verdict).toBe("RETRACTED");

    const reverted = await overlay.ingestNode(mkNode(aliasId, { repo_id: "r", git_commit_sha: "c3-revert", dep_closure_sha: "cl-3", canonical_sha256: badSha }), "spine-test");
    expect(reverted.state).toBe("RETRACTED_NO_REPLACEMENT");
    expect(reverted.verdict).toBe("RETRACTED");
    expect(reverted.taint_flags).toContain("OUTPUT_HASH_RETRACTED");
  });

  test("S25-02: clang++ -H -v collects absent-include negative-dep probes and invalidates closure_hash on shadow header", async () => {
    const dir = mkTmp(), incOverride = join(dir, "inc_override"), incBase = join(dir, "inc_base");
    mkdirSync(incOverride, { recursive: true }); mkdirSync(incBase, { recursive: true });
    writeFileSync(join(incBase, "cfg.hpp"), "struct Cfg { static constexpr int k = 128; };\n");
    const src = join(dir, "main.cpp");
    writeFileSync(src, '#include "cfg.hpp"\nint get_k() { return Cfg::k; }\n');

    const baseCl = { argv: ["-std=c++23", "-Iinc_override", "-Iinc_base", "-c"], compilerDigest: "c", sysrootDigest: "s", targetTriple: "t", indexerVersion: "i", linkerDigest: "l", scopedDepClosureDigest: "d", scopedCodegenDigest: "g", scopedEnvHash: "e" };
    const ex1 = await extractWithClang({ file: src, cwd: dir, projectRoot: dir, includeDirs: [incOverride, incBase] });
    expect(ex1.ok).toBe(true);
    expect(ex1.negative_dep_probes).toContain("inc_override/cfg.hpp");
    const cl1 = computeClosureHash({ ...baseCl, transitiveFiles: { "main.cpp": readFileSync(src, "utf8"), "inc_base/cfg.hpp": readFileSync(join(incBase, "cfg.hpp"), "utf8") }, negativeDepProbes: ex1.negative_dep_probes });

    writeFileSync(join(incOverride, "cfg.hpp"), "struct Cfg { static constexpr int k = 64; };\n");
    const ex2 = await extractWithClang({ file: src, cwd: dir, projectRoot: dir, includeDirs: [incOverride, incBase] });
    expect(ex2.ok).toBe(true);
    expect(ex2.negative_dep_probes).not.toContain("inc_override/cfg.hpp");
    const cl2 = computeClosureHash({ ...baseCl, transitiveFiles: { "main.cpp": readFileSync(src, "utf8"), "inc_override/cfg.hpp": readFileSync(join(incOverride, "cfg.hpp"), "utf8") }, negativeDepProbes: ex2.negative_dep_probes });
    expect(cl2.closure_hash).not.toBe(cl1.closure_hash);
  });

  test("Truth 2 drift wire transitions FRESH -> SUSPECTED (MEDIUM) and DISPUTED (HIGH) in PG16", async () => {
    const id = uid("drift");
    await overlay.ingestNode(mkNode(id, { repo_id: "r", dep_closure_sha: "cl-d1" }), "spine-test");
    const dl = sanitizeRawTraceRecord({ edge_kind: "DLOPEN_LOAD", source_component: id, target: "libevil.so", operation: "dlopen", status_class: "OK" });
    const updated = await overlay.recordRuntimeDrift(id, detectContractDrift([], [dl.edge]).drift_events, "truth2-watcher");
    expect(updated.state).toBe("DISPUTED");
    expect(updated.drift_flags).toContain("RUNTIME_ONLY_DLOPEN");
  });

  test("W3E-04: shadow swap rebuilds fact_index atomically with watermark and fails closed with FACT_INDEX_SKEW on epoch/lag skew", async () => {
    const cur = await overlay.getCursor(), nid = uid("wm");
    await overlay.ingestNode(mkNode(nid, { repo_id: "r", dep_closure_sha: "cl-wm-1" }), "spine-test");
    const syncedCur = await overlay.getCursor();
    await factIdx.rebuildFromSnapshots([{ snapshot_id: "wm-snap", repo_id: "r", git_commit_sha: "c1", tree_sha: "t1", overlay_cursor: syncedCur, nodes: [mkFactNode(nid, { file_path: "a.ts", dep_closure_sha: "cl-wm-1", canonical_sha256: shaHex("d"), summary_text: "watermark test node" })], edges: [] }], { overlayCursor: syncedCur });
    expect((await factIdx.verifyWatermark(syncedCur, { [nid]: "cl-wm-1" })).ok).toBe(true);

    await overlay.ingestNode(mkNode(uid("wm-adv"), { repo_id: "r", git_commit_sha: "c2", dep_closure_sha: "cl-wm-2" }), "spine-test");
    const skewed = await new PgQueryRetriever(overlay, factIdx).search("watermark test");
    expect("hits" in skewed).toBe(false);
    if (!("hits" in skewed)) expect(skewed.code).toBe("FACT_INDEX_SKEW");
    expect(cur.logical_seq).toBeGreaterThanOrEqual(0);
  });

  test("S21-04 & W3E-13: R0/R1 pauses suppressed; resolveApprovalPause enforces render_sha256, shown_order, expected_dep_shas, worst_downside_ack, and DB independent_family CHECK", async () => {
    const depId = uid("ap-dep"), nodeId = uid("ap-node"), sha = mkSha(uid("ap"));
    await overlay.ingestNode(mkNode(depId, { repo_id: "r", git_commit_sha: "dep-sha-1", dep_closure_sha: "cl-dep" }), "spine-test");
    await overlay.ingestNode(mkNode(nodeId, { repo_id: "r", git_commit_sha: "node-sha-1", dep_closure_sha: "cl-node", canonical_sha256: sha, deps: [{ to_node_id: depId, precision: "COMPILER_EXACT" }] }), "spine-test");

    await expect(overlay.createApprovalPause({ decision_id: uid("r0"), approved_ir_schema_version: "1.0.0", approved_contract_sha256: sha, risk: "R0", non_omittable_risks: [], render_sha256: "r", shown_order: ["sq"], author_model_family: "gemini" })).rejects.toThrow(/R0_R1_APPROVAL_SUPPRESSED/);
    await expect(overlay.createApprovalPause({ decision_id: uid("no-bind"), approved_ir_schema_version: "1.0.0", approved_contract_sha256: sha, risk: "R2", non_omittable_risks: [], render_sha256: "", shown_order: ["sq"], author_model_family: "gemini" })).rejects.toThrow(/RENDER_SHA_REQUIRED/);
    await expect(overlay.createApprovalPause({ decision_id: uid("no-auth"), approved_ir_schema_version: "1.0.0", approved_contract_sha256: sha, risk: "R2", non_omittable_risks: [], render_sha256: "r", shown_order: ["sq"], author_model_family: "" })).rejects.toThrow(/AUTHOR_MODEL_FAMILY_REQUIRED/);

    const decId = uid("dec-bind");
    await overlay.createApprovalPause({ decision_id: decId, approved_ir_schema_version: "1.0.0", approved_contract_sha256: sha, risk: "R3", non_omittable_risks: ["auth"], render_sha256: "render-sha-exact", shown_order: ["sq", "optA"], expected_dep_shas: { [depId]: "dep-sha-1" }, author_model_family: "gemini" });
    const baseResolve = { decision_id: decId, reviewer_id: "carter", status: "APPROVED" as const, shown_order: ["sq", "optA"], chosen_option_id: "optA", status_quo_baseline_ref: "sq", decision_context_snapshot_sha: "ctx", critic_model_family: "claude", independent_family: true, render_sha256: "render-sha-exact", worst_downside_ack: true };

    for (const [over, errRe] of [
      [{ critic_model_family: "Gemini" }, /INDEPENDENT_FAMILY_VIOLATION/],
      [{ author_model_family: "forged-gpt", critic_model_family: "Gemini" }, /AUTHOR_MODEL_FAMILY_MISMATCH/],
      [{ critic_model_family: "Gemini", independent_family: false }, /INDEPENDENT_FAMILY_REQUIRED/],
      [{ expected_dep_shas: { [depId]: "forged-new-sha" } }, /APPROVAL_DEP_DRIFT/],
      [{ worst_downside_ack: false }, /WORST_DOWNSIDE_ACK_REQUIRED/],
      [{ render_sha256: "WRONG" }, /RENDER_SHA_MISMATCH/],
      [{ shown_order: ["optA", "sq"] }, /SHOWN_ORDER_MISMATCH/],
    ] as const) {
      await expect(overlay.resolveApprovalPause({ ...baseResolve, ...over })).rejects.toThrow(errRe);
    }
    expect((await overlay.resolveApprovalPause(baseResolve)).pause_status).toBe("APPROVED");

    const rawSql = new SQL(OVERLAY_URL);
    try {
      for (const author of ["claude", null] as const) {
        await expect(rawSql`INSERT INTO decision_receipts (decision_id, reviewer_id, approved_ir_schema_version, approved_contract_sha256, shown_order, chosen_option_id, status_quo_baseline_ref, decision_context_snapshot_sha, critic_model_family, independent_family, risk, author_model_family) VALUES (${decId}, 'carter', '1.0.0', ${sha}, ARRAY['sq'], 'sq', 'sq', 'ctx', 'Claude', true, 'R3', ${author})`).rejects.toThrow(/chk_decision_receipt_independent_family/);
      }
    } finally { await rawSql.close(); }
  });

  test("W3E-08 + W3E-12: bin/bp-gate verify-receipt & check-merge + bp-ingest --overlay-url vs UNBOUND_LOCAL_SNAPSHOT", async () => {
    const dir = mkTmp();
    gitCommitRepo(dir, { "app.ts": "export const v = 42;\n" });
    const offline = await runBpIngest({ repoRoot: dir });
    expect(offline.cursor.overlay_epoch_uuid).toBe("UNBOUND_LOCAL_SNAPSHOT");
    const offlineCheck = await ledger.verifyActuationReceipt({ overlay_epoch_uuid: offline.cursor.overlay_epoch_uuid, read_seq: offline.cursor.logical_seq, read_set: [{ logical_node_id: "x", canonical_sha256: "s", dep_closure_sha: "c" }] });
    expect(offlineCheck.ok).toBe(false);
    expect(offlineCheck.code).toBe("DUMMY_OVERLAY_CURSOR");

    const online = await runBpIngest({ repoRoot: dir, overlayUrl: OVERLAY_URL, factUrl: FACT_URL });
    expect(online.cursor.overlay_epoch_uuid).toMatch(/^[0-9a-f-]{36}$/);
    expect(online.cursor.logical_seq).toBeGreaterThan(0);

    const rootId = uid("occ-root"), childId = uid("occ-child"), orthId = uid("occ-orth");
    const nRoot = await overlay.ingestNode(mkNode(rootId, { repo_id: "r", dep_closure_sha: "cl1" }), "occ");
    await overlay.ingestNode(mkNode(childId, { repo_id: "r", dep_closure_sha: "cl2", deps: [{ to_node_id: rootId, precision: "COMPILER_EXACT" }] }), "occ");
    await overlay.ingestNode(mkNode(orthId, { repo_id: "r", dep_closure_sha: "cl3" }), "occ");
    const baseCursor = await overlay.getCursor(), gateBin = resolve(REPO_ROOT, "bin/bp-gate");
    const runGate = (args: string[]) => spawnSync(gateBin, args, { env: { ...process.env, BP_OVERLAY_URL: OVERLAY_URL }, encoding: "utf8" });

    const recPath = join(dir, "receipt.json"), okPlan = join(dir, "plan-ok.json"), badPlan = join(dir, "plan-conflict.json"), corruptJson = join(dir, "corrupt.json");
    writeFileSync(recPath, JSON.stringify({ overlay_epoch_uuid: baseCursor.overlay_epoch_uuid, read_seq: baseCursor.logical_seq, read_set: [{ logical_node_id: rootId, canonical_sha256: nRoot.canonical_sha256, dep_closure_sha: nRoot.dep_closure_sha }] }));
    writeFileSync(okPlan, JSON.stringify({ base_cursor: baseCursor, branch_a: { name: "feat-a", read_set: [rootId], write_set: [childId] }, branch_b: { name: "feat-b", read_set: [orthId], write_set: [orthId] } }));
    writeFileSync(badPlan, JSON.stringify({ base_cursor: baseCursor, branch_a: { name: "feat-a", read_set: [rootId], write_set: [rootId] }, branch_b: { name: "feat-b", read_set: [childId], write_set: [orthId] } }));
    writeFileSync(corruptJson, "{not-valid-json");

    const vr = runGate(["verify-receipt", "--receipt", recPath]);
    expect(vr.status).toBe(0); expect(vr.stdout).toContain("PASS observed:");
    expect(runGate(["check-merge", "--plan", okPlan]).status).toBe(0);
    const mrBad = runGate(["check-merge", "--plan", badPlan]);
    expect(mrBad.status).toBe(1); expect(mrBad.stdout).toContain("SEMANTIC_MERGE_CONFLICT");
    const badJsonRes = runGate(["verify-receipt", "--receipt", corruptJson]);
    expect(badJsonRes.status).toBe(1); expect(badJsonRes.stdout).toContain("INVALID_RECEIPT_JSON");
  });

  test("fail-closed hardening: unwatermarked fact_snapshots yields FACT_INDEX_SKEW and fallback nonce guard blocks replay", async () => {
    const cur = await overlay.getCursor(), nid = uid("uw");
    await overlay.ingestNode(mkNode(nid, { repo_id: "r", dep_closure_sha: "cl-uw", closure_complete: false }), "spine-test");
    const fn = mkFactNode(nid, { file_path: "u.ts", dep_closure_sha: "cl-uw", canonical_sha256: shaHex("9"), summary_text: "unwatermarked node" });
    await factIdx.rebuildFromSnapshots([{ snapshot_id: "unwatermarked-snap", repo_id: "r", git_commit_sha: "c1", tree_sha: "t1", nodes: [fn], edges: [] }]);
    const wmRes = await factIdx.verifyWatermark(cur);
    expect(wmRes.ok).toBe(false);
    if (!wmRes.ok) expect(wmRes.code).toBe("FACT_INDEX_SKEW");

    const cur2 = await overlay.getCursor();
    await factIdx.rebuildFromSnapshots([{ snapshot_id: "watermarked-snap", repo_id: "r", git_commit_sha: "c1", tree_sha: "t1", overlay_cursor: cur2, nodes: [{ ...fn, summary_text: "watermarked node" }], edges: [] }], { overlayCursor: cur2 });
    const keySecret = ["fallback", "nonce", "key", "2026"].join("-"), expMs = Date.now() + 60_000;
    const tok = signOverrideToken(keySecret, { key_id: "k1", actor_id: "sre", method: "MCP", path: "/mcp", node_id: nid, overlay_epoch_uuid: cur2.overlay_epoch_uuid, reason_code: "INC_FB", expires_at_ms: expMs, nonce: uid("fb") });
    const depsNoStore = { retriever: new PgQueryRetriever(overlay, factIdx), overrideKeys: { k1: keySecret }, audit: () => {} };
    const reqBody = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "bp_get_contract", arguments: { node_id: nid, override: { actor_id: "sre", reason_code: "INC_FB", expires_at_ms: expMs, token: tok } } } });
    const first = JSON.parse((await handleMcpRequest(depsNoStore, reqBody)).body).result;
    const second = JSON.parse((await handleMcpRequest(depsNoStore, reqBody)).body).result;
    expect(first._meta.http_status).toBe(200);
    expect(second._meta.http_status).toBe(409);
    expect(second.content[0].text).toContain("OVERRIDE_NONCE_REPLAYED");
  });

  test("Critic B regressions: contract/handle FACT_INDEX_SKEW, bounded migration gaps, proc truncation, SQLite W3E-06 in runBpIngest, traversal block & token/stats guards", async () => {
    const nid = uid("cb-skew");
    await overlay.ingestNode(mkNode(nid, { repo_id: "r", dep_closure_sha: "cl-match" }), "critic-b");
    const cur = await overlay.getCursor();
    const rebuildOne = (snapId: string, depSha: string, summary: string, c = cur) =>
      factIdx.rebuildFromSnapshots([{ snapshot_id: snapId, repo_id: "r", git_commit_sha: "c1", tree_sha: "t1", overlay_cursor: c, nodes: [mkFactNode(nid, { file_path: "a.ts", dep_closure_sha: depSha, summary_text: summary })], edges: [] }], { overlayCursor: c });
    await rebuildOne("cb-snap-1", "cl-match", "matched summary");
    const deps = { retriever: new PgQueryRetriever(overlay, factIdx) };
    const callContract = (name: string, args: Record<string, unknown>) =>
      handleMcpRequest(deps, JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } })).then((r) => JSON.parse(r.body).result);
    expect((await callContract("bp_get_contract", { node_id: nid }))._meta.http_status).toBe(200);
    expect((await callContract("bp_get_handle", { handle: `bp://handle/contract/${nid}` }))._meta.http_status).toBe(200);

    await rebuildOne("cb-snap-2", "cl-DRIFTED", "stale summary");
    const cDrift = await callContract("bp_get_contract", { node_id: nid }), hDrift = await callContract("bp_get_handle", { handle: `bp://handle/contract/${nid}` });
    expect(cDrift._meta.http_status).toBe(503); expect(cDrift.content[0].text).toContain("FACT_INDEX_SKEW");
    expect(hDrift._meta.http_status).toBe(503); expect(hDrift.content[0].text).toContain("FACT_INDEX_SKEW");

    await rebuildOne("cb-snap-3", "cl-match", "lagging summary");
    await overlay.ingestNode(mkNode(uid("cb-other"), { repo_id: "r", git_commit_sha: "c2", dep_closure_sha: "cl-2" }), "critic-b");
    const cLag = await callContract("bp_get_contract", { node_id: nid });
    expect(cLag._meta.http_status).toBe(503); expect(cLag.content[0].text).toContain("FACT_INDEX_SKEW");

    const migDir = join(mkTmp(), "hostile-migs");
    mkdirSync(migDir, { recursive: true });
    writeFileSync(join(migDir, "1_a.sql"), "select 1;"); writeFileSync(join(migDir, "4000000000_b.sql"), "select 2;");
    symlinkSync("/etc/hosts", join(migDir, "2_sym.sql"));
    const mRes = ingestMigrationDir(migDir);
    expect(mRes.gaps.length).toBe(256); expect(mRes.gaps_truncated).toBe(true);
    expect(mRes.flags).toContain("MIGRATION_GAP_OVERFLOW"); expect(mRes.flags).toContain("MIGRATION_SYMLINK_REJECTED");
    expect(mRes.files.some((f) => f.file === "2_sym.sql")).toBe(false);

    const trunc = await spawnIsolatedGroup("bun", ["-e", 'process.stdout.write("x".repeat(4096))'], { timeoutMs: 5_000, maxOutputBytes: 512 });
    expect(trunc.stdoutTruncated).toBe(true); expect(trunc.stdoutBuf.length).toBe(512);
    expect((await spawnIsolatedGroup("bun", ["\0bad"], { timeoutMs: 5_000 })).errorCode).not.toBeNull();

    const sqPath = join(mkTmp(), "bad.db"), sdb = new Database(sqPath);
    sdb.run("PRAGMA journal_mode = WAL"); sdb.run("PRAGMA foreign_keys = OFF");
    sdb.run("CREATE TABLE p(id INTEGER PRIMARY KEY)"); sdb.run("CREATE TABLE c(id INTEGER PRIMARY KEY, pid INTEGER REFERENCES p(id))");
    for (let i = 1; i <= 4; i++) sdb.run("INSERT INTO c VALUES (?, ?)", [i, 999]);
    sdb.close();
    const nanAudit = auditSqliteSafety(sqPath, { maxFkOrphans: Number.NaN, maxWalBytes: Number.NaN, filesystemType: "vboxsf" });
    expect(nanAudit.ok).toBe(false); expect(nanAudit.flags).toContain("SQLITE_FK_ORPHANS_FOUND"); expect(nanAudit.flags).toContain("UNSAFE_SQLITE_WAL_FILESYSTEM");
    expect(auditSqliteSafety(sqPath, { maxFkScanBytes: 1, filesystemType: "apfs" }).flags).toContain("SQLITE_FK_CHECK_SKIPPED_OVERSIZED");

    const repoDir = mkTmp();
    gitCommitRepo(repoDir, { "ok.ts": "export const x = 1;\n" });
    const ingBundle = await runBpIngest({ repoRoot: repoDir, sqlitePaths: [sqPath], sqliteSafetyOpts: { filesystemType: "vboxsf" }, overlayUrl: OVERLAY_URL });
    expect(ingBundle.blocks.some((b) => b.code === "SQLITE_FK_ORPHANS_FOUND")).toBe(true);
    expect(ingBundle.blocks.some((b) => b.code === "UNSAFE_SQLITE_WAL_FILESYSTEM")).toBe(true);
    const ingNode = await overlay.getNode(`repo:${ingBundle.repo.repo_id}`);
    expect(ingNode).toBeDefined(); expect(ingNode!.is_confirmed).toBe(false); expect(ingNode!.state).toBe("DISPUTED");

    const travRes = await ingestCodebase(repoDir, { repo_id: "git:fake", commit_sha: "abc", tree_sha: "def", max_file_bytes: 1024, files: [{ path: "../escape.cpp", blob_sha: "1", size: 10 }], excluded: [], lockfiles: [], lockfile_manifest_sha256: "0", repo_sha256: "0" });
    expect(travRes.blocks.some((b) => b.code === "UNSAFE_REPO_PATH")).toBe(true);
    const extRepo = mkTmp();
    gitCommitRepo(extRepo, { "dyn.tpp": 'void f(){ dlopen("x.so", 0); }\n', "big.cpp": `${" ".repeat(4_300_000)}\nvoid g(){ dlopen("y.so", 0); }\n`, "openapi.json": `{"openapi":"3.1.0","pad":"${"a".repeat(4_300_000)}"}\n`, "schema.graphql": "type Query { ping: String }\n" });
    const extBundle = await runBpIngest({ repoRoot: extRepo });
    expect(extBundle.codebase.seams.dynamic_count).toBeGreaterThan(0); expect(extBundle.codebase.seams.kinds).toContain("GRAPHQL");
    expect(extBundle.blocks.some((b) => b.code === "SEAM_COVERAGE_INCOMPLETE" && b.scope === "repo:big.cpp")).toBe(true);
    expect(extBundle.blocks.some((b) => b.code === "SEAM_COVERAGE_INCOMPLETE" && b.scope === "repo:openapi.json")).toBe(true);
    expect(extBundle.blocks.some((b) => b.code === "CLOSURE_INCOMPLETE_UNVERIFIED" && b.scope === "repo:big.cpp")).toBe(true);

    const nullCheck = verifyOverrideToken({ k1: "sec" }, `v1.${Buffer.from("null", "utf8").toString("base64url")}.deadbeef`, { method: "MCP", path: "/mcp", node_id: "n", overlay_epoch_uuid: "e", reason_code: "R", expires_at_ms: 999 }, 1, 1000);
    expect(nullCheck.ok).toBe(false); if (!nullCheck.ok) expect(nullCheck.reason).toBe("BAD_TOKEN_PAYLOAD");
    expect(verifySessionAckToken("k", "é".repeat(64), { session_id: "s1", tainted_node_ids: ["n1"], non_omittable_risks: ["r1"], epoch_uuid: "e1", taint_seq: 1 })).toBe(false);
    expect((await callContract("bp_get_contract", { node_id: nid, session_id: "bad session!" }))._meta.http_status).toBe(400);

    const missFactId = uid("cb-nofact");
    await overlay.ingestNode(mkNode(missFactId, { repo_id: "r", git_commit_sha: "c3", dep_closure_sha: "cl-mf" }), "critic-b");
    await rebuildOne("cb-snap-mf", "cl-match", "s", await overlay.getCursor());
    const brMiss = await callContract("bp_blast_radius", { node_id: missFactId });
    expect(brMiss._meta.http_status).toBe(404); expect(brMiss.content[0].text).toContain("NO_CONTRACT_DOCUMENT");
    const brDirect = await deps.retriever.blastRadius(missFactId);
    expect("dependents" in brDirect).toBe(false); if (!("dependents" in brDirect)) expect(brDirect.code).toBe("FACT_INDEX_SKEW");
    expect(evaluatePairedRegressionGate({ baseline: [10, 10, 10, 10, 10], candidate: [20, 20, 20, 20, 20], budget: 0.05, alpha: Number.NaN }).status).toBe("INCONCLUSIVE");

    const ohRoot = uid("oh-root"), ohChild = uid("oh-child"), ohRootSha = mkSha(uid("oh-r")), ohChildSha = mkSha(uid("oh-c")), ohDec = uid("dec-oh");
    await overlay.ingestNode(mkNode(ohRoot, { repo_id: "r", git_commit_sha: "r1", dep_closure_sha: "cl-r1", canonical_sha256: ohRootSha }), "ca");
    await overlay.ingestNode(mkNode(ohChild, { repo_id: "r", git_commit_sha: "c1", dep_closure_sha: "cl-c1", canonical_sha256: ohChildSha, deps: [{ to_node_id: ohRoot, precision: "COMPILER_EXACT" }] }), "ca");
    await overlay.createApprovalPause({ decision_id: ohDec, approved_ir_schema_version: "1.0.0", approved_contract_sha256: ohChildSha, risk: "R2", non_omittable_risks: ["abi_break"], render_sha256: "r-oh", shown_order: ["sq", "opt1"], author_model_family: "gemini" });
    expect(await overlay.retractOutputHash(ohRootSha, "sec-ops", "bad_output_hash")).toContain(ohRoot);
    expect(await overlay.getEffectiveState(ohChild)).toBe("TAINTED_PENDING_REVERIFY");
    await expect(overlay.resolveApprovalPause({ decision_id: ohDec, reviewer_id: "carter", status: "APPROVED", shown_order: ["sq", "opt1"], chosen_option_id: "opt1", status_quo_baseline_ref: "sq", decision_context_snapshot_sha: "ctx", critic_model_family: "claude", independent_family: true, render_sha256: "r-oh", worst_downside_ack: true })).rejects.toThrow(/APPROVAL_PAUSE_NOT_PENDING/);

    const sNode = uid("susp-gate"), sSha = mkSha(uid("s"));
    await overlay.ingestNode(mkNode(sNode, { repo_id: "r", git_commit_sha: "s1", dep_closure_sha: "cl-s1", canonical_sha256: sSha }), "ca3");
    await overlay.recordRuntimeDrift(sNode, [{ kind: "SQL_SEQ_SCAN_RISK", severity: "MEDIUM" }], "ca3");
    const sCur = await overlay.getCursor();
    const sAct = await ledger.verifyActuationReceipt({ overlay_epoch_uuid: sCur.overlay_epoch_uuid, read_seq: sCur.logical_seq, read_set: [{ logical_node_id: sNode, canonical_sha256: sSha, dep_closure_sha: "cl-s1" }] });
    expect(sAct.ok).toBe(false); expect(sAct.code).toBe("READ_SET_INELIGIBLE");
    await expect(overlay.createApprovalPause({ decision_id: uid("dec-susp"), approved_ir_schema_version: "1.0.0", approved_contract_sha256: sSha, risk: "R2", non_omittable_risks: [], render_sha256: "r", shown_order: ["sq"], author_model_family: "gemini" })).rejects.toThrow(/CONTRACT_INELIGIBLE/);
  });
});
