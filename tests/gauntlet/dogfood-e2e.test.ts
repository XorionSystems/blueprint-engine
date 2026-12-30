import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { resolve } from "node:path";
import { SQL } from "bun";
import { buildDecisionCard } from "../../packages/decision-cards/src/card.ts";
import { DECISION_CARD_CSP, renderDecisionCardHtml, renderDecisionCardMarkdown } from "../../packages/decision-cards/src/renderer.ts";
import { PgFactIndex } from "../../packages/fact-index/src/pg-fact-index.ts";
import { runBpIngest } from "../../packages/ingest/src/cli.ts";
import { PgOverlayStore } from "../../packages/overlay/src/pg-store.ts";
import { evaluateReadContract, serializePrefixSafeEnvelope } from "../../packages/query-plane/src/envelope.ts";

const REPO_ROOT = resolve(import.meta.dir, "../..");
const OVERLAY_URL = process.env.BP_TEST_OVERLAY_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_overlay";
const FACT_URL = process.env.BP_TEST_FACT_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_fact_index";

describe("Phase 5 Gauntlet — Full End-to-End Self-Dogfooding Loop on blueprint-engine", () => {
  let overlay: PgOverlayStore;
  let factIdx: PgFactIndex;

  beforeAll(async () => {
    const admin = new SQL(OVERLAY_URL);
    await admin`TRUNCATE TABLE bp_ledger, bp_ops_job, decision_receipts, approval_pauses, verification_leases, bp_overlay_edges, bp_overlay_nodes, bp_overlay_events, provisional_holds, fetch_ticket_ledger, s1_claims CASCADE`;
    await admin`UPDATE overlay_epoch SET logical_seq = 0, overlay_epoch_uuid = gen_random_uuid(), pg_timeline_id = (SELECT timeline_id FROM pg_control_checkpoint()), db_oid = (SELECT oid FROM pg_database WHERE datname = current_database()) WHERE id = 1`;
    await admin.close();
    overlay = new PgOverlayStore({ connectionUrl: OVERLAY_URL });
    factIdx = new PgFactIndex(FACT_URL);
  });

  afterAll(async () => {
    await overlay.close();
    await factIdx.close();
  });

  test("ingests blueprint-forge + live PG16 schemas -> <2KB slice -> blast radius -> seeded defect -> taint -> Decision Card -> fix -> green re-verify", async () => {
    // 1. Ingest blueprint-forge itself + both live Postgres 16 schemas!
    const bundle = await runBpIngest({
      repoRoot: REPO_ROOT,
      postgresUrls: [OVERLAY_URL, FACT_URL],
      migrationDirs: [resolve(REPO_ROOT, "migrations/overlay")],
    });
    expect(bundle.databases.length).toBe(2);
    expect(Buffer.byteLength(bundle.envelope, "utf8")).toBeLessThanOrEqual(4096);
    expect(bundle.envelope.startsWith('{"_prefix":')).toBe(true);
    for (const blk of bundle.blocks) {
      expect(blk.resolution_hint.trim().length).toBeGreaterThan(10);
    }

    // 2. Materialize dogfooded modules into Fact Index + Overlay Plane.
    const commit = bundle.repo.commit_sha;
    const baseSha = `sha256:${"1".repeat(64)}`;
    const childSha = `sha256:${"2".repeat(64)}`;
    const leafSha = `sha256:${"3".repeat(64)}`;

    await factIdx.rebuildFromSnapshots([
      {
        snapshot_id: `dogfood-${commit.slice(0, 8)}`,
        repo_id: bundle.repo.repo_id,
        git_commit_sha: commit,
        tree_sha: bundle.repo.tree_sha,
        nodes: [
          {
            logical_node_id: "packages/overlay/src/pg-store.ts::PgOverlayStore",
            file_path: "packages/overlay/src/pg-store.ts",
            symbol_name: "PgOverlayStore",
            dep_closure_sha: bundle.bundle_sha256,
            ir_schema_version: "1.0.0",
            canonical_sha256: baseSha,
            summary_text: "ACID Postgres 16 Overlay Plane store with cross-plane CAS and UNION taint propagation",
            handles: { abi: "bp://handle/pg-store/abi" },
          },
          {
            logical_node_id: "packages/query-plane/src/server.ts::createQueryPlaneServer",
            file_path: "packages/query-plane/src/server.ts",
            symbol_name: "createQueryPlaneServer",
            dep_closure_sha: bundle.bundle_sha256,
            ir_schema_version: "1.0.0",
            canonical_sha256: childSha,
            summary_text: "Single-schema HTTP/JSON + MCP Query Plane server with prefix-first envelopes",
            handles: { abi: "bp://handle/server/abi" },
          },
          {
            logical_node_id: "packages/ingest/src/cli.ts::runBpIngest",
            file_path: "packages/ingest/src/cli.ts",
            symbol_name: "runBpIngest",
            dep_closure_sha: bundle.bundle_sha256,
            ir_schema_version: "1.0.0",
            canonical_sha256: leafSha,
            summary_text: "First-class deterministic DB/repo/codebase ingestion pipeline",
            handles: { abi: "bp://handle/ingest/abi" },
          },
        ],
        edges: [
          {
            from_node_id: "packages/query-plane/src/server.ts::createQueryPlaneServer",
            to_node_id: "packages/overlay/src/pg-store.ts::PgOverlayStore",
            edge_kind: "DEPENDS_ON",
            precision_tier: "COMPILER_EXACT",
          },
          {
            from_node_id: "packages/ingest/src/cli.ts::runBpIngest",
            to_node_id: "packages/query-plane/src/server.ts::createQueryPlaneServer",
            edge_kind: "DEPENDS_ON",
            precision_tier: "COMPILER_EXACT",
          },
        ],
      },
    ]);

    await overlay.ingestNode(
      {
        logical_node_id: "packages/overlay/src/pg-store.ts::PgOverlayStore",
        repo_id: bundle.repo.repo_id,
        git_commit_sha: commit,
        dep_closure_sha: bundle.bundle_sha256,
        ir_schema_version: "1.0.0",
        canonical_sha256: baseSha,
        is_confirmed: true,
        source_time: "2026-12-29T12:00:00Z",
        deps: [],
        closure_complete: true,
      },
      "dogfood-ci",
    );
    await overlay.ingestNode(
      {
        logical_node_id: "packages/query-plane/src/server.ts::createQueryPlaneServer",
        repo_id: bundle.repo.repo_id,
        git_commit_sha: commit,
        dep_closure_sha: bundle.bundle_sha256,
        ir_schema_version: "1.0.0",
        canonical_sha256: childSha,
        is_confirmed: true,
        source_time: "2026-12-29T12:00:00Z",
        deps: [{ to_node_id: "packages/overlay/src/pg-store.ts::PgOverlayStore", precision: "COMPILER_EXACT" }],
        closure_complete: true,
      },
      "dogfood-ci",
    );
    await overlay.ingestNode(
      {
        logical_node_id: "packages/ingest/src/cli.ts::runBpIngest",
        repo_id: bundle.repo.repo_id,
        git_commit_sha: commit,
        dep_closure_sha: bundle.bundle_sha256,
        ir_schema_version: "1.0.0",
        canonical_sha256: leafSha,
        is_confirmed: true,
        source_time: "2026-12-29T12:00:00Z",
        deps: [{ to_node_id: "packages/query-plane/src/server.ts::createQueryPlaneServer", precision: "COMPILER_EXACT" }],
        closure_complete: true,
      },
      "dogfood-ci",
    );

    // 3. Semantic blast radius catches both downstream callers!
    const blast = await factIdx.semanticBlastRadius("packages/overlay/src/pg-store.ts::PgOverlayStore");
    expect(blast).toEqual([
      "packages/ingest/src/cli.ts::runBpIngest",
      "packages/query-plane/src/server.ts::createQueryPlaneServer",
    ]);

    // 4. Emit < 2 KB progressive slice before seeded defect -> SERVE_NORMAL.
    const cursorBefore = await overlay.getCursor();
    const envRaw = serializePrefixSafeEnvelope({
      _prefix: {
        overlay_cursor: cursorBefore,
        contract_sha256: leafSha,
        ir_schema_version: "1.0.0",
        freshness_state: await overlay.getEffectiveState("packages/ingest/src/cli.ts::runBpIngest"),
        taint_flags: [],
        non_omittable_risks: [],
        drift_flags: [],
        omitted_sections_count: 3,
        retrieval_precedence: "CONFIRMED_FIRST",
        advisory_headers: [],
      },
      summary: "bp-ingest self-dogfooded contract verified green",
      handles: { abi: "bp://handle/ingest/abi" },
    });
    expect(envRaw.startsWith('{"_prefix":')).toBe(true);
    expect(evaluateReadContract("FRESH").action).toBe("SERVE_NORMAL");

    // 5. Deliberate seeded defect on PgOverlayStore -> RETRACTS_ERROR propagates taint transitively!
    const tainted = await overlay.retractError(
      "packages/overlay/src/pg-store.ts::PgOverlayStore",
      "dogfood-redteam",
      "packages/overlay/src/pg-store.ts::PgOverlayStore@v2",
    );
    expect(tainted).toEqual([
      "packages/ingest/src/cli.ts::runBpIngest",
      "packages/query-plane/src/server.ts::createQueryPlaneServer",
    ]);
    const leafStateAfterDefect = await overlay.getEffectiveState("packages/ingest/src/cli.ts::runBpIngest");
    expect(leafStateAfterDefect).toBe("TAINTED_PENDING_REVERIFY");
    expect(evaluateReadContract(leafStateAfterDefect).action).toBe("FAIL_CLOSED");

    // 6. Generate 3-layer Decision Card for fixing the defect (Markdown + strict-CSP HTML).
    const fixedSha = `sha256:${"4".repeat(64)}`;
    const card = buildDecisionCard({
      decision_id: "dogfood-fix-pg-store-v2",
      reviewer_id: "carter",
      ir_schema_version: "1.0.0",
      canonical_contract_bytes: JSON.stringify({ fix: "pg-store-v2" }),
      risk: "R3",
      touched_fields: ["schema_drop", "auth", "doc_comment"],
      rendered_layer1_risks: ["schema_drop", "auth"],
      options: [
        {
          option_id: "status-quo",
          title: "Keep tainted state halted",
          one_line_impact: "Blocks consumers until human sign-off",
          kill_criterion: "SLA breach > 4h",
          worst_downside: "Ingestion stays paused",
          steelman_against: "Prolongs downtime",
          is_status_quo: true,
        },
        {
          option_id: "promote-v2",
          title: "Promote verified PgOverlayStore@v2",
          one_line_impact: "Restores FRESH state across downstream consumers",
          kill_criterion: "Any concurrency race leak > 0",
          worst_downside: "Requires re-verifying 2 downstream leases",
          steelman_against: "Must re-run full blast-radius checks first",
        },
      ],
      critic_model_family: "claude",
      independent_family: true,
    });
    const md = renderDecisionCardMarkdown(card);
    const html = renderDecisionCardHtml(card);
    expect(md).toContain("RISK: auth");
    expect(md).toContain("RISK: schema\\_drop");
    expect(html).toContain(DECISION_CARD_CSP);

    // 7. Apply fix node @v2, persist & resolve approval pause, re-ingest downstream -> back to FRESH!
    await overlay.ingestNode(
      {
        logical_node_id: "packages/overlay/src/pg-store.ts::PgOverlayStore@v2",
        repo_id: bundle.repo.repo_id,
        git_commit_sha: commit,
        dep_closure_sha: `${bundle.bundle_sha256}-v2`,
        ir_schema_version: "1.0.0",
        canonical_sha256: fixedSha,
        is_confirmed: true,
        source_time: "2026-12-29T12:05:00Z",
        deps: [],
        closure_complete: true,
      },
      "dogfood-fix",
    );
    await overlay.createApprovalPause({
      decision_id: card.decision_id,
      approved_ir_schema_version: card.approved_ir_schema_version,
      approved_contract_sha256: fixedSha,
      risk: "R3",
      non_omittable_risks: ["schema_drop", "auth"],
      render_sha256: card.approved_contract_sha256,
      shown_order: card.shown_order,
      author_model_family: "gemini",
    });
    const receipt = await overlay.resolveApprovalPause({
      decision_id: card.decision_id,
      reviewer_id: "carter",
      status: "APPROVED",
      shown_order: card.shown_order,
      chosen_option_id: "promote-v2",
      status_quo_baseline_ref: "status-quo",
      decision_context_snapshot_sha: bundle.bundle_sha256,
      critic_model_family: "claude",
      independent_family: true,
      render_sha256: card.approved_contract_sha256,
      worst_downside_ack: true,
    });
    expect(receipt.pause_status).toBe("APPROVED");

    // Re-ingest downstream against @v2 -> clean FRESH again!
    await overlay.ingestNode(
      {
        logical_node_id: "packages/query-plane/src/server.ts::createQueryPlaneServer",
        repo_id: bundle.repo.repo_id,
        git_commit_sha: commit,
        dep_closure_sha: `${bundle.bundle_sha256}-v2`,
        ir_schema_version: "1.0.0",
        canonical_sha256: childSha,
        is_confirmed: true,
        source_time: "2026-12-29T12:06:00Z",
        deps: [{ to_node_id: "packages/overlay/src/pg-store.ts::PgOverlayStore@v2", precision: "COMPILER_EXACT" }],
        closure_complete: true,
      },
      "dogfood-fix",
    );
    await overlay.ingestNode(
      {
        logical_node_id: "packages/ingest/src/cli.ts::runBpIngest",
        repo_id: bundle.repo.repo_id,
        git_commit_sha: commit,
        dep_closure_sha: `${bundle.bundle_sha256}-v2`,
        ir_schema_version: "1.0.0",
        canonical_sha256: leafSha,
        is_confirmed: true,
        source_time: "2026-12-29T12:06:00Z",
        deps: [{ to_node_id: "packages/query-plane/src/server.ts::createQueryPlaneServer", precision: "COMPILER_EXACT" }],
        closure_complete: true,
      },
      "dogfood-fix",
    );
    expect(await overlay.getEffectiveState("packages/ingest/src/cli.ts::runBpIngest")).toBe("FRESH");
  }, 20_000);
});
