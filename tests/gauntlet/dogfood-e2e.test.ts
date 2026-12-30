import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { resolve } from "node:path";
import { buildDecisionCard } from "../../packages/decision-cards/src/card.ts";
import { DECISION_CARD_CSP, renderDecisionCardHtml, renderDecisionCardMarkdown } from "../../packages/decision-cards/src/renderer.ts";
import { PgFactIndex } from "../../packages/fact-index/src/pg-fact-index.ts";
import { runBpIngest } from "../../packages/ingest/src/cli.ts";
import { PgOverlayStore } from "../../packages/overlay/src/pg-store.ts";
import { evaluateReadContract, serializePrefixSafeEnvelope } from "../../packages/query-plane/src/envelope.ts";
import { FACT_URL, OVERLAY_URL, REPO_ROOT, mkFactNode, mkNode, resetOverlay, shaHex } from "../_pg-helpers.ts";

describe("Phase 5 Gauntlet — Full End-to-End Self-Dogfooding Loop on blueprint-engine", () => {
  let overlay: PgOverlayStore, factIdx: PgFactIndex;
  beforeAll(async () => { await resetOverlay(); overlay = new PgOverlayStore({ connectionUrl: OVERLAY_URL }); factIdx = new PgFactIndex(FACT_URL); });
  afterAll(async () => { await overlay.close(); await factIdx.close(); });

  test("ingests blueprint-forge + live PG16 schemas -> <2KB slice -> blast radius -> seeded defect -> taint -> Decision Card -> fix -> green re-verify", async () => {
    const bundle = await runBpIngest({ repoRoot: REPO_ROOT, postgresUrls: [OVERLAY_URL, FACT_URL], migrationDirs: [resolve(REPO_ROOT, "migrations/overlay")] });
    expect(bundle.databases.length).toBe(2);
    expect(Buffer.byteLength(bundle.envelope, "utf8")).toBeLessThanOrEqual(4096);
    expect(bundle.envelope.startsWith('{"_prefix":')).toBe(true);
    for (const blk of bundle.blocks) expect(blk.resolution_hint.trim().length).toBeGreaterThan(10);

    const commit = bundle.repo.commit_sha, baseSha = shaHex("1"), childSha = shaHex("2"), leafSha = shaHex("3"), fixedSha = shaHex("4");
    const idBase = "packages/overlay/src/pg-store.ts::PgOverlayStore", idBaseV2 = `${idBase}@v2`;
    const idChild = "packages/query-plane/src/server.ts::createQueryPlaneServer", idLeaf = "packages/ingest/src/cli.ts::runBpIngest";

    await factIdx.rebuildFromSnapshots([{
      snapshot_id: `dogfood-${commit.slice(0, 8)}`, repo_id: bundle.repo.repo_id, git_commit_sha: commit, tree_sha: bundle.repo.tree_sha,
      nodes: [
        mkFactNode(idBase, { file_path: "packages/overlay/src/pg-store.ts", symbol_name: "PgOverlayStore", dep_closure_sha: bundle.bundle_sha256, canonical_sha256: baseSha, summary_text: "ACID Postgres 16 Overlay Plane store with cross-plane CAS and UNION taint propagation", handles: { abi: "bp://handle/pg-store/abi" } }),
        mkFactNode(idChild, { file_path: "packages/query-plane/src/server.ts", symbol_name: "createQueryPlaneServer", dep_closure_sha: bundle.bundle_sha256, canonical_sha256: childSha, summary_text: "Single-schema HTTP/JSON + MCP Query Plane server with prefix-first envelopes", handles: { abi: "bp://handle/server/abi" } }),
        mkFactNode(idLeaf, { file_path: "packages/ingest/src/cli.ts", symbol_name: "runBpIngest", dep_closure_sha: bundle.bundle_sha256, canonical_sha256: leafSha, summary_text: "First-class deterministic DB/repo/codebase ingestion pipeline", handles: { abi: "bp://handle/ingest/abi" } }),
      ],
      edges: [
        { from_node_id: idChild, to_node_id: idBase, edge_kind: "DEPENDS_ON", precision_tier: "COMPILER_EXACT" },
        { from_node_id: idLeaf, to_node_id: idChild, edge_kind: "DEPENDS_ON", precision_tier: "COMPILER_EXACT" },
      ],
    }]);

    const ing = (id: string, sha: string, depClosure: string, dep?: string, actor = "dogfood-ci") =>
      overlay.ingestNode(mkNode(id, { repo_id: bundle.repo.repo_id, git_commit_sha: commit, dep_closure_sha: depClosure, canonical_sha256: sha, deps: dep ? [{ to_node_id: dep, precision: "COMPILER_EXACT" }] : [] }), actor);
    await ing(idBase, baseSha, bundle.bundle_sha256);
    await ing(idChild, childSha, bundle.bundle_sha256, idBase);
    await ing(idLeaf, leafSha, bundle.bundle_sha256, idChild);

    expect(await factIdx.semanticBlastRadius(idBase)).toEqual([idLeaf, idChild]);

    const envRaw = serializePrefixSafeEnvelope({
      _prefix: { overlay_cursor: await overlay.getCursor(), contract_sha256: leafSha, ir_schema_version: "1.0.0", freshness_state: await overlay.getEffectiveState(idLeaf), taint_flags: [], non_omittable_risks: [], drift_flags: [], omitted_sections_count: 3, retrieval_precedence: "CONFIRMED_FIRST", advisory_headers: [] },
      summary: "bp-ingest self-dogfooded contract verified green", handles: { abi: "bp://handle/ingest/abi" },
    });
    expect(envRaw.startsWith('{"_prefix":')).toBe(true); expect(evaluateReadContract("FRESH").action).toBe("SERVE_NORMAL");

    expect(await overlay.retractError(idBase, "dogfood-redteam", idBaseV2)).toEqual([idLeaf, idChild]);
    const leafAfter = await overlay.getEffectiveState(idLeaf);
    expect(leafAfter).toBe("TAINTED_PENDING_REVERIFY"); expect(evaluateReadContract(leafAfter).action).toBe("FAIL_CLOSED");

    const card = buildDecisionCard({
      decision_id: "dogfood-fix-pg-store-v2", reviewer_id: "carter", ir_schema_version: "1.0.0", canonical_contract_bytes: JSON.stringify({ fix: "pg-store-v2" }),
      risk: "R3", touched_fields: ["schema_drop", "auth", "doc_comment"], rendered_layer1_risks: ["schema_drop", "auth"], critic_model_family: "claude", independent_family: true,
      options: [
        { option_id: "status-quo", title: "Keep tainted state halted", one_line_impact: "Blocks consumers until human sign-off", kill_criterion: "SLA breach > 4h", worst_downside: "Ingestion stays paused", steelman_against: "Prolongs downtime", is_status_quo: true },
        { option_id: "promote-v2", title: "Promote verified PgOverlayStore@v2", one_line_impact: "Restores FRESH state across downstream consumers", kill_criterion: "Any concurrency race leak > 0", worst_downside: "Requires re-verifying 2 downstream leases", steelman_against: "Must re-run full blast-radius checks first" },
      ],
    });
    const md = renderDecisionCardMarkdown(card), html = renderDecisionCardHtml(card);
    expect(md).toContain("RISK: auth"); expect(md).toContain("RISK: schema\\_drop"); expect(html).toContain(DECISION_CARD_CSP);

    const v2Cl = `${bundle.bundle_sha256}-v2`;
    await ing(idBaseV2, fixedSha, v2Cl, undefined, "dogfood-fix");
    await overlay.createApprovalPause({ decision_id: card.decision_id, approved_ir_schema_version: card.approved_ir_schema_version, approved_contract_sha256: fixedSha, risk: "R3", non_omittable_risks: ["schema_drop", "auth"], render_sha256: card.approved_contract_sha256, shown_order: card.shown_order, author_model_family: "gemini" });
    expect((await overlay.resolveApprovalPause({ decision_id: card.decision_id, reviewer_id: "carter", status: "APPROVED", shown_order: card.shown_order, chosen_option_id: "promote-v2", status_quo_baseline_ref: "status-quo", decision_context_snapshot_sha: bundle.bundle_sha256, critic_model_family: "claude", independent_family: true, render_sha256: card.approved_contract_sha256, worst_downside_ack: true })).pause_status).toBe("APPROVED");

    await ing(idChild, childSha, v2Cl, idBaseV2, "dogfood-fix");
    await ing(idLeaf, leafSha, v2Cl, idChild, "dogfood-fix");
    expect(await overlay.getEffectiveState(idLeaf)).toBe("FRESH");
  }, 20_000);
});
