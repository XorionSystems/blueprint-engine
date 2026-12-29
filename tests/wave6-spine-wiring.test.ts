import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { SQL } from "bun";
import { computeClosureHash } from "../forge/truth1-static/closure-hash.ts";
import { extractWithClang } from "../forge/truth1-static/scip-clang-adapter.ts";
import { detectContractDrift } from "../forge/truth2-traces/drift-detector.ts";
import { sanitizeRawTraceRecord } from "../forge/truth2-traces/sanitizer.ts";
import { PgFactIndex } from "../packages/fact-index/src/pg-fact-index.ts";
import { GovernanceLedger } from "../packages/governance/src/kernel.ts";
import { runBpIngest } from "../packages/ingest/src/cli.ts";
import { PgOverlayStore } from "../packages/overlay/src/pg-store.ts";
import { handleMcpRequest, signOverrideToken } from "../packages/query-plane/src/mcp.ts";
import { PgQueryRetriever } from "../packages/query-plane/src/retriever.ts";

const OVERLAY_URL = process.env.BP_TEST_OVERLAY_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_overlay";
const FACT_URL = process.env.BP_TEST_FACT_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_fact_index";
const REPO_ROOT = resolve(import.meta.dir, "..");

const tmps: string[] = [];
const mkTmp = () => {
  const d = mkdtempSync(join(tmpdir(), "bp-w6-spine-"));
  tmps.push(d);
  return d;
};

describe("Wave 6 Serial Spine — Migrations, S25 Hybrid Kernel, Drift Wire, Approval Binding, OCC & CLIs", () => {
  let overlay: PgOverlayStore;
  let factIdx: PgFactIndex;
  let ledger: GovernanceLedger;

  beforeAll(async () => {
    const sqlOv = new SQL(OVERLAY_URL);
    const mig0004 = readFileSync(resolve(REPO_ROOT, "migrations/overlay/0004_engine_wiring.sql"), "utf8");
    await sqlOv.unsafe(mig0004);
    await sqlOv.unsafe(mig0004); // idempotency proof
    await sqlOv.close();

    const sqlFi = new SQL(FACT_URL);
    const migFi0002 = readFileSync(resolve(REPO_ROOT, "migrations/fact-index/0002_watermark_and_swap.sql"), "utf8");
    await sqlFi.unsafe(migFi0002);
    await sqlFi.unsafe(migFi0002); // idempotency proof
    await sqlFi.close();

    overlay = new PgOverlayStore({ connectionUrl: OVERLAY_URL });
    factIdx = new PgFactIndex(FACT_URL);
    ledger = new GovernanceLedger(OVERLAY_URL);
  });

  afterAll(async () => {
    await overlay.close();
    await factIdx.close();
    await ledger.close();
    tmps.forEach((d) => rmSync(d, { recursive: true, force: true }));
  });

  test("S25-03 + S25-06: output-hash retraction blocks reverting to retracted canonical_sha256 under a new logical_node_id alias", async () => {
    const badSha = `sha256:${crypto.randomUUID().replace(/-/g, "").padEnd(64, "b").slice(0, 64)}`;
    const origId = `orig-${crypto.randomUUID().slice(0, 8)}`;
    const aliasId = `alias-revert-${crypto.randomUUID().slice(0, 8)}`;

    const n1 = await overlay.ingestNode(
      {
        logical_node_id: origId, repo_id: "r", git_commit_sha: "c1", dep_closure_sha: "cl-1",
        ir_schema_version: "1.0.0", canonical_sha256: badSha, is_confirmed: true,
        source_time: "2026-12-29T00:00:00Z", deps: [], closure_complete: true,
      },
      "spine-test",
    );
    expect(n1.state).toBe("FRESH");
    expect((await overlay.getNodeVerdict(origId))?.verdict).toBe("FRESH");

    // Retract original node -> stamps retracted_output_sha256
    await overlay.retractError(origId, "sec-owner", "replacement-node");
    expect((await overlay.getNodeVerdict(origId))?.verdict).toBe("RETRACTED");

    // Reverting code to the exact same retracted canonical_sha256 under a NEW alias MUST fail closed!
    const reverted = await overlay.ingestNode(
      {
        logical_node_id: aliasId, repo_id: "r", git_commit_sha: "c3-revert", dep_closure_sha: "cl-3",
        ir_schema_version: "1.0.0", canonical_sha256: badSha, is_confirmed: true,
        source_time: "2026-12-29T00:05:00Z", deps: [], closure_complete: true,
      },
      "spine-test",
    );
    expect(reverted.state).toBe("RETRACTED_NO_REPLACEMENT");
    expect(reverted.verdict).toBe("RETRACTED");
    expect(reverted.taint_flags).toContain("OUTPUT_HASH_RETRACTED");
  });

  test("S25-02: clang++ -H -v collects absent-include negative-dep probes and invalidates closure_hash on shadow header", async () => {
    const dir = mkTmp();
    const incOverride = join(dir, "inc_override");
    const incBase = join(dir, "inc_base");
    mkdirSync(incOverride, { recursive: true });
    mkdirSync(incBase, { recursive: true });
    writeFileSync(join(incBase, "cfg.hpp"), "struct Cfg { static constexpr int k = 128; };\n");
    const src = join(dir, "main.cpp");
    writeFileSync(src, '#include "cfg.hpp"\nint get_k() { return Cfg::k; }\n');

    const ex1 = await extractWithClang({ file: src, cwd: dir, projectRoot: dir, includeDirs: [incOverride, incBase] });
    expect(ex1.ok).toBe(true);
    expect(ex1.negative_dep_probes).toContain("inc_override/cfg.hpp");

    const cl1 = computeClosureHash({
      argv: ["-std=c++23", "-Iinc_override", "-Iinc_base", "-c"],
      transitiveFiles: { "main.cpp": readFileSync(src, "utf8"), "inc_base/cfg.hpp": readFileSync(join(incBase, "cfg.hpp"), "utf8") },
      negativeDepProbes: ex1.negative_dep_probes,
      compilerDigest: "c", sysrootDigest: "s", targetTriple: "t", indexerVersion: "i",
      linkerDigest: "l", scopedDepClosureDigest: "d", scopedCodegenDigest: "g", scopedEnvHash: "e",
    });

    // Drop a shadowing header into earlier inc_override/ -> negative_dep_probes shrinks & closure_hash changes!
    writeFileSync(join(incOverride, "cfg.hpp"), "struct Cfg { static constexpr int k = 64; };\n");
    const ex2 = await extractWithClang({ file: src, cwd: dir, projectRoot: dir, includeDirs: [incOverride, incBase] });
    expect(ex2.ok).toBe(true);
    expect(ex2.negative_dep_probes).not.toContain("inc_override/cfg.hpp");
    const cl2 = computeClosureHash({
      argv: ["-std=c++23", "-Iinc_override", "-Iinc_base", "-c"],
      transitiveFiles: { "main.cpp": readFileSync(src, "utf8"), "inc_override/cfg.hpp": readFileSync(join(incOverride, "cfg.hpp"), "utf8") },
      negativeDepProbes: ex2.negative_dep_probes,
      compilerDigest: "c", sysrootDigest: "s", targetTriple: "t", indexerVersion: "i",
      linkerDigest: "l", scopedDepClosureDigest: "d", scopedCodegenDigest: "g", scopedEnvHash: "e",
    });
    expect(cl2.closure_hash).not.toBe(cl1.closure_hash);
  });

  test("Truth 2 drift wire transitions FRESH -> SUSPECTED (MEDIUM) and DISPUTED (HIGH) in PG16", async () => {
    const id = `drift-${crypto.randomUUID().slice(0, 8)}`;
    await overlay.ingestNode(
      {
        logical_node_id: id, repo_id: "r", git_commit_sha: "c1", dep_closure_sha: "cl-d1",
        ir_schema_version: "1.0.0", canonical_sha256: `sha256:${crypto.randomUUID().replace(/-/g, "").padEnd(64, "c").slice(0, 64)}`,
        is_confirmed: true, source_time: "2026-12-29T00:00:00Z", deps: [], closure_complete: true,
      },
      "spine-test",
    );
    const dl = sanitizeRawTraceRecord({ edge_kind: "DLOPEN_LOAD", source_component: id, target: "libevil.so", operation: "dlopen", status_class: "OK" });
    const analysis = detectContractDrift([], [dl.edge]);
    const updated = await overlay.recordRuntimeDrift(id, analysis.drift_events, "truth2-watcher");
    expect(updated.state).toBe("DISPUTED");
    expect(updated.drift_flags).toContain("RUNTIME_ONLY_DLOPEN");
  });

  test("W3E-04: shadow swap rebuilds fact_index atomically with watermark and fails closed with FACT_INDEX_SKEW on epoch/lag skew", async () => {
    const cur = await overlay.getCursor();
    const nid = `wm-${crypto.randomUUID().slice(0, 8)}`;
    await overlay.ingestNode(
      {
        logical_node_id: nid, repo_id: "r", git_commit_sha: "c1", dep_closure_sha: "cl-wm-1",
        ir_schema_version: "1.0.0", canonical_sha256: `sha256:${crypto.randomUUID().replace(/-/g, "").padEnd(64, "d").slice(0, 64)}`,
        is_confirmed: true, source_time: "2026-12-29T00:00:00Z", deps: [], closure_complete: true,
      },
      "spine-test",
    );
    const syncedCur = await overlay.getCursor();
    await factIdx.rebuildFromSnapshots(
      [{
        snapshot_id: "wm-snap", repo_id: "r", git_commit_sha: "c1", tree_sha: "t1", overlay_cursor: syncedCur,
        nodes: [{ logical_node_id: nid, file_path: "a.ts", symbol_name: nid, dep_closure_sha: "cl-wm-1", ir_schema_version: "1.0.0", canonical_sha256: `sha256:${"d".repeat(64)}`, summary_text: "watermark test node", handles: {} }],
        edges: [],
      }],
      { overlayCursor: syncedCur },
    );
    expect((await factIdx.verifyWatermark(syncedCur, { [nid]: "cl-wm-1" })).ok).toBe(true);

    // Advance overlay without updating fact_index -> retriever MUST fail closed with FACT_INDEX_SKEW!
    await overlay.ingestNode(
      {
        logical_node_id: `wm-adv-${crypto.randomUUID().slice(0, 8)}`, repo_id: "r", git_commit_sha: "c2", dep_closure_sha: "cl-wm-2",
        ir_schema_version: "1.0.0", canonical_sha256: `sha256:${crypto.randomUUID().replace(/-/g, "").padEnd(64, "e").slice(0, 64)}`,
        is_confirmed: true, source_time: "2026-12-29T00:01:00Z", deps: [], closure_complete: true,
      },
      "spine-test",
    );
    const retriever = new PgQueryRetriever(overlay, factIdx);
    const skewed = await retriever.search("watermark test");
    expect("hits" in skewed).toBe(false);
    if (!("hits" in skewed)) expect(skewed.code).toBe("FACT_INDEX_SKEW");
    expect(cur.logical_seq).toBeGreaterThanOrEqual(0);
  });

  test("S21-04 & W3E-13: R0/R1 pauses suppressed; resolveApprovalPause enforces render_sha256, shown_order, expected_dep_shas, worst_downside_ack, and DB independent_family CHECK", async () => {
    const depId = `ap-dep-${crypto.randomUUID().slice(0, 8)}`;
    const nodeId = `ap-node-${crypto.randomUUID().slice(0, 8)}`;
    const sha = `sha256:${crypto.randomUUID().replace(/-/g, "").padEnd(64, "1").slice(0, 64)}`;
    await overlay.ingestNode(
      { logical_node_id: depId, repo_id: "r", git_commit_sha: "dep-sha-1", dep_closure_sha: "cl-dep", ir_schema_version: "1.0.0", canonical_sha256: `sha256:${crypto.randomUUID().replace(/-/g, "").padEnd(64, "2").slice(0, 64)}`, is_confirmed: true, source_time: "2026-12-29T00:00:00Z", deps: [], closure_complete: true },
      "spine-test",
    );
    await overlay.ingestNode(
      { logical_node_id: nodeId, repo_id: "r", git_commit_sha: "node-sha-1", dep_closure_sha: "cl-node", ir_schema_version: "1.0.0", canonical_sha256: sha, is_confirmed: true, source_time: "2026-12-29T00:00:00Z", deps: [{ to_node_id: depId, precision: "COMPILER_EXACT" }], closure_complete: true },
      "spine-test",
    );

    // R0/R1 suppression (S21-01)
    await expect(
      overlay.createApprovalPause({ decision_id: `r0-${crypto.randomUUID().slice(0, 8)}`, approved_ir_schema_version: "1.0.0", approved_contract_sha256: sha, risk: "R0", non_omittable_risks: [] }),
    ).rejects.toThrow(/R0_R1_APPROVAL_SUPPRESSED/);

    const decId = `dec-bind-${crypto.randomUUID().slice(0, 8)}`;
    await overlay.createApprovalPause({
      decision_id: decId,
      approved_ir_schema_version: "1.0.0",
      approved_contract_sha256: sha,
      risk: "R3",
      non_omittable_risks: ["auth"],
      render_sha256: "render-sha-exact",
      shown_order: ["sq", "optA"],
      expected_dep_shas: { [depId]: "dep-sha-1" },
      author_model_family: "gemini",
    });

    // Self-family critic rejected, AND caller cannot forge author_model_family or pass independent_family:false or override stored expected_dep_shas!
    await expect(
      overlay.resolveApprovalPause({
        decision_id: decId, reviewer_id: "carter", status: "APPROVED", shown_order: ["sq", "optA"],
        chosen_option_id: "optA", status_quo_baseline_ref: "sq", decision_context_snapshot_sha: "ctx",
        critic_model_family: "Gemini", independent_family: true, render_sha256: "render-sha-exact", worst_downside_ack: true,
      }),
    ).rejects.toThrow(/INDEPENDENT_FAMILY_VIOLATION/);
    await expect(
      overlay.resolveApprovalPause({
        decision_id: decId, reviewer_id: "carter", status: "APPROVED", shown_order: ["sq", "optA"],
        chosen_option_id: "optA", status_quo_baseline_ref: "sq", decision_context_snapshot_sha: "ctx",
        author_model_family: "forged-gpt", critic_model_family: "Gemini", independent_family: true, render_sha256: "render-sha-exact", worst_downside_ack: true,
      }),
    ).rejects.toThrow(/AUTHOR_MODEL_FAMILY_MISMATCH/);
    await expect(
      overlay.resolveApprovalPause({
        decision_id: decId, reviewer_id: "carter", status: "APPROVED", shown_order: ["sq", "optA"],
        chosen_option_id: "optA", status_quo_baseline_ref: "sq", decision_context_snapshot_sha: "ctx",
        critic_model_family: "Gemini", independent_family: false, render_sha256: "render-sha-exact", worst_downside_ack: true,
      }),
    ).rejects.toThrow(/INDEPENDENT_FAMILY_REQUIRED/);
    await expect(
      overlay.resolveApprovalPause({
        decision_id: decId, reviewer_id: "carter", status: "APPROVED", shown_order: ["sq", "optA"],
        chosen_option_id: "optA", status_quo_baseline_ref: "sq", decision_context_snapshot_sha: "ctx",
        critic_model_family: "claude", independent_family: true, render_sha256: "render-sha-exact",
        expected_dep_shas: { [depId]: "forged-new-sha" }, worst_downside_ack: true,
      }),
    ).rejects.toThrow(/APPROVAL_DEP_DRIFT/);

    // Missing worst_downside_ack rejected!
    await expect(
      overlay.resolveApprovalPause({
        decision_id: decId, reviewer_id: "carter", status: "APPROVED", shown_order: ["sq", "optA"],
        chosen_option_id: "optA", status_quo_baseline_ref: "sq", decision_context_snapshot_sha: "ctx",
        critic_model_family: "claude", independent_family: true, render_sha256: "render-sha-exact", worst_downside_ack: false,
      }),
    ).rejects.toThrow(/WORST_DOWNSIDE_ACK_REQUIRED/);

    // Tampered render_sha256 or shown_order rejected!
    await expect(
      overlay.resolveApprovalPause({
        decision_id: decId, reviewer_id: "carter", status: "APPROVED", shown_order: ["sq", "optA"],
        chosen_option_id: "optA", status_quo_baseline_ref: "sq", decision_context_snapshot_sha: "ctx",
        critic_model_family: "claude", independent_family: true, render_sha256: "WRONG", worst_downside_ack: true,
      }),
    ).rejects.toThrow(/RENDER_SHA_MISMATCH/);

    await expect(
      overlay.resolveApprovalPause({
        decision_id: decId, reviewer_id: "carter", status: "APPROVED", shown_order: ["optA", "sq"],
        chosen_option_id: "optA", status_quo_baseline_ref: "sq", decision_context_snapshot_sha: "ctx",
        critic_model_family: "claude", independent_family: true, render_sha256: "render-sha-exact", worst_downside_ack: true,
      }),
    ).rejects.toThrow(/SHOWN_ORDER_MISMATCH/);

    // Valid distinct-family resolution with exact bindings succeeds!
    const ok = await overlay.resolveApprovalPause({
      decision_id: decId, reviewer_id: "carter", status: "APPROVED", shown_order: ["sq", "optA"],
      chosen_option_id: "optA", status_quo_baseline_ref: "sq", decision_context_snapshot_sha: "ctx",
      critic_model_family: "claude", independent_family: true, render_sha256: "render-sha-exact", worst_downside_ack: true,
    });
    expect(ok.pause_status).toBe("APPROVED");

    // Direct SQL INSERT violating chk_decision_receipt_independent_family is blocked by PG16 CHECK constraint!
    const rawSql = new SQL(OVERLAY_URL);
    try {
      await expect(
        rawSql`
          INSERT INTO decision_receipts (
            decision_id, reviewer_id, approved_ir_schema_version, approved_contract_sha256, shown_order,
            chosen_option_id, status_quo_baseline_ref, decision_context_snapshot_sha, critic_model_family,
            independent_family, risk, author_model_family
          ) VALUES (
            ${decId}, 'carter', '1.0.0', ${sha}, ARRAY['sq'], 'sq', 'sq', 'ctx', 'Claude', true, 'R3', 'claude'
          )
        `,
      ).rejects.toThrow(/chk_decision_receipt_independent_family/);
    } finally {
      await rawSql.close();
    }
  });

  test("W3E-08 + W3E-12: bin/bp-gate verify-receipt & check-merge + bp-ingest --overlay-url vs UNBOUND_LOCAL_SNAPSHOT", async () => {
    const dir = mkTmp();
    const sh = (...a: string[]) => expect(spawnSync("git", a, { cwd: dir }).status).toBe(0);
    sh("init", "-q");
    writeFileSync(join(dir, "app.ts"), "export const v = 42;\n");
    sh("add", "app.ts");
    sh("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "init");

    // Offline bp-ingest uses UNBOUND_LOCAL_SNAPSHOT (rejected by verifyActuationReceipt!)
    const offline = await runBpIngest({ repoRoot: dir });
    expect(offline.cursor.overlay_epoch_uuid).toBe("UNBOUND_LOCAL_SNAPSHOT");
    const offlineCheck = await ledger.verifyActuationReceipt({
      overlay_epoch_uuid: offline.cursor.overlay_epoch_uuid,
      read_seq: offline.cursor.logical_seq,
      read_set: [{ logical_node_id: "x", canonical_sha256: "s", dep_closure_sha: "c" }],
    });
    expect(offlineCheck.ok).toBe(false);
    expect(offlineCheck.code).toBe("DUMMY_OVERLAY_CURSOR");

    // Online bp-ingest binds a real PgOverlayStore cursor!
    const online = await runBpIngest({ repoRoot: dir, overlayUrl: OVERLAY_URL, factUrl: FACT_URL });
    expect(online.cursor.overlay_epoch_uuid).toMatch(/^[0-9a-f-]{36}$/);
    expect(online.cursor.logical_seq).toBeGreaterThan(0);

    // Build two branches on live overlay for bin/bp-gate check-merge & verify-receipt
    const rootId = `occ-root-${crypto.randomUUID().slice(0, 8)}`;
    const childId = `occ-child-${crypto.randomUUID().slice(0, 8)}`;
    const orthId = `occ-orth-${crypto.randomUUID().slice(0, 8)}`;
    const nRoot = await overlay.ingestNode(
      { logical_node_id: rootId, repo_id: "r", git_commit_sha: "c1", dep_closure_sha: "cl1", ir_schema_version: "1.0.0", canonical_sha256: `sha256:${crypto.randomUUID().replace(/-/g, "").padEnd(64, "5").slice(0, 64)}`, is_confirmed: true, source_time: "2026-12-29T00:00:00Z", deps: [], closure_complete: true },
      "occ",
    );
    await overlay.ingestNode(
      { logical_node_id: childId, repo_id: "r", git_commit_sha: "c1", dep_closure_sha: "cl2", ir_schema_version: "1.0.0", canonical_sha256: `sha256:${crypto.randomUUID().replace(/-/g, "").padEnd(64, "6").slice(0, 64)}`, is_confirmed: true, source_time: "2026-12-29T00:00:00Z", deps: [{ to_node_id: rootId, precision: "COMPILER_EXACT" }], closure_complete: true },
      "occ",
    );
    await overlay.ingestNode(
      { logical_node_id: orthId, repo_id: "r", git_commit_sha: "c1", dep_closure_sha: "cl3", ir_schema_version: "1.0.0", canonical_sha256: `sha256:${crypto.randomUUID().replace(/-/g, "").padEnd(64, "7").slice(0, 64)}`, is_confirmed: true, source_time: "2026-12-29T00:00:00Z", deps: [], closure_complete: true },
      "occ",
    );
    const baseCursor = await overlay.getCursor();

    const gateBin = resolve(REPO_ROOT, "bin/bp-gate");
    const recPath = join(dir, "receipt.json");
    writeFileSync(
      recPath,
      JSON.stringify({
        overlay_epoch_uuid: baseCursor.overlay_epoch_uuid,
        read_seq: baseCursor.logical_seq,
        read_set: [{ logical_node_id: rootId, canonical_sha256: nRoot.canonical_sha256, dep_closure_sha: nRoot.dep_closure_sha }],
      }),
    );
    const vr = spawnSync(gateBin, ["verify-receipt", "--receipt", recPath], {
      env: { ...process.env, BP_OVERLAY_URL: OVERLAY_URL },
      encoding: "utf8",
    });
    expect(vr.status).toBe(0);
    expect(vr.stdout).toContain("PASS observed:");

    // Orthogonal branches pass check-merge; semantic read-write overlap fails with exit 1!
    const okPlan = join(dir, "plan-ok.json");
    writeFileSync(
      okPlan,
      JSON.stringify({
        base_cursor: baseCursor,
        branch_a: { name: "feat-a", read_set: [rootId], write_set: [childId] },
        branch_b: { name: "feat-b", read_set: [orthId], write_set: [orthId] },
      }),
    );
    const mrOk = spawnSync(gateBin, ["check-merge", "--plan", okPlan], {
      env: { ...process.env, BP_OVERLAY_URL: OVERLAY_URL },
      encoding: "utf8",
    });
    expect(mrOk.status).toBe(0);

    const badPlan = join(dir, "plan-conflict.json");
    writeFileSync(
      badPlan,
      JSON.stringify({
        base_cursor: baseCursor,
        branch_a: { name: "feat-a", read_set: [rootId], write_set: [rootId] },
        branch_b: { name: "feat-b", read_set: [childId], write_set: [orthId] },
      }),
    );
    const mrBad = spawnSync(gateBin, ["check-merge", "--plan", badPlan], {
      env: { ...process.env, BP_OVERLAY_URL: OVERLAY_URL },
      encoding: "utf8",
    });
    expect(mrBad.status).toBe(1);
    expect(mrBad.stdout).toContain("SEMANTIC_MERGE_CONFLICT");

    // Malformed receipt & plan JSON fail closed cleanly with exit 1 (never unhandled crash)
    const corruptJson = join(dir, "corrupt.json");
    writeFileSync(corruptJson, "{not-valid-json");
    const badJsonRes = spawnSync(gateBin, ["verify-receipt", "--receipt", corruptJson], {
      env: { ...process.env, BP_OVERLAY_URL: OVERLAY_URL },
      encoding: "utf8",
    });
    expect(badJsonRes.status).toBe(1);
    expect(badJsonRes.stdout).toContain("INVALID_RECEIPT_JSON");
  });

  test("fail-closed hardening: unwatermarked fact_snapshots yields FACT_INDEX_SKEW and fallback nonce guard blocks replay", async () => {
    const cur = await overlay.getCursor();
    const nid = `uw-${crypto.randomUUID().slice(0, 8)}`;
    await overlay.ingestNode(
      { logical_node_id: nid, repo_id: "r", git_commit_sha: "c1", dep_closure_sha: "cl-uw", ir_schema_version: "1.0.0", canonical_sha256: `sha256:${crypto.randomUUID().replace(/-/g, "").padEnd(64, "9").slice(0, 64)}`, is_confirmed: true, source_time: "2026-12-29T00:00:00Z", deps: [], closure_complete: false },
      "spine-test",
    );
    await factIdx.rebuildFromSnapshots([
      {
        snapshot_id: "unwatermarked-snap", repo_id: "r", git_commit_sha: "c1", tree_sha: "t1",
        nodes: [{ logical_node_id: nid, file_path: "u.ts", symbol_name: nid, dep_closure_sha: "cl-uw", ir_schema_version: "1.0.0", canonical_sha256: `sha256:${"9".repeat(64)}`, summary_text: "unwatermarked node", handles: {} }],
        edges: [],
      },
    ]);
    const wmRes = await factIdx.verifyWatermark(cur);
    expect(wmRes.ok).toBe(false);
    if (!wmRes.ok) expect(wmRes.code).toBe("FACT_INDEX_SKEW");

    // Re-watermark cleanly and verify in-process fallback nonce replay rejection when consumeOverrideNonce is omitted
    const cur2 = await overlay.getCursor();
    await factIdx.rebuildFromSnapshots(
      [{
        snapshot_id: "watermarked-snap", repo_id: "r", git_commit_sha: "c1", tree_sha: "t1", overlay_cursor: cur2,
        nodes: [{ logical_node_id: nid, file_path: "u.ts", symbol_name: nid, dep_closure_sha: "cl-uw", ir_schema_version: "1.0.0", canonical_sha256: `sha256:${"9".repeat(64)}`, summary_text: "watermarked node", handles: {} }],
        edges: [],
      }],
      { overlayCursor: cur2 },
    );
    const keySecret = ["fallback", "nonce", "key", "2026"].join("-");
    const expMs = Date.now() + 60_000;
    const tok = signOverrideToken(keySecret, {
      key_id: "k1", actor_id: "sre", method: "MCP", path: "/mcp", node_id: nid,
      overlay_epoch_uuid: cur2.overlay_epoch_uuid, reason_code: "INC_FB", expires_at_ms: expMs, nonce: `fb-${crypto.randomUUID().slice(0, 8)}`,
    });
    const depsNoStore = { retriever: new PgQueryRetriever(overlay, factIdx), overrideKeys: { k1: keySecret }, audit: () => {} };
    const reqBody = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "bp_get_contract", arguments: { node_id: nid, override: { actor_id: "sre", reason_code: "INC_FB", expires_at_ms: expMs, token: tok } } } });
    const first = JSON.parse((await handleMcpRequest(depsNoStore, reqBody)).body).result;
    const second = JSON.parse((await handleMcpRequest(depsNoStore, reqBody)).body).result;
    expect(first._meta.http_status).toBe(200);
    expect(second._meta.http_status).toBe(409);
    expect(second.content[0].text).toContain("OVERRIDE_NONCE_REPLAYED");
  });
});
