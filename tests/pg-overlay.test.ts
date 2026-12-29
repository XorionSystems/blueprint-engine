import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { SQL } from "bun";
import { PgFactIndex } from "../packages/fact-index/src/pg-fact-index.ts";
import { PgOverlayStore } from "../packages/overlay/src/pg-store.ts";

const OVERLAY_URL = process.env.BP_TEST_OVERLAY_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_overlay";
const FACT_URL = process.env.BP_TEST_FACT_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_fact_index";

const mkNode = (id: string, sha = "sha-1", deps: Array<{ to_node_id: string; precision: "COMPILER_EXACT" }> = []) => ({
  logical_node_id: id,
  repo_id: "demo-repo",
  git_commit_sha: sha,
  dep_closure_sha: `closure-${sha}`,
  ir_schema_version: "1.0.0",
  canonical_sha256: `sha256:${sha.replace(/[^0-9a-f]/g, "a").padEnd(64, "0").slice(0, 64)}`,
  is_confirmed: true,
  source_time: "2026-12-29T12:00:00Z",
  deps,
  closure_complete: true,
});

describe("Live Postgres 16 Dual-Plane (PgOverlayStore + PgFactIndex)", () => {
  let overlay: PgOverlayStore;
  let factIdx: PgFactIndex;

  beforeAll(async () => {
    const adminOverlay = new SQL(OVERLAY_URL);
    await adminOverlay`TRUNCATE TABLE bp_ledger, bp_ops_job, decision_receipts, approval_pauses, verification_leases, bp_overlay_edges, bp_overlay_nodes, bp_overlay_events, provisional_holds, fetch_ticket_ledger, s1_claims CASCADE`;
    await adminOverlay`UPDATE overlay_epoch SET logical_seq = 0, overlay_epoch_uuid = gen_random_uuid(), pg_timeline_id = (SELECT timeline_id FROM pg_control_checkpoint()), db_oid = (SELECT oid FROM pg_database WHERE datname = current_database()) WHERE id = 1`;
    await adminOverlay.close();

    overlay = new PgOverlayStore({ connectionUrl: OVERLAY_URL });
    factIdx = new PgFactIndex(FACT_URL);
  });

  afterAll(async () => {
    await overlay.close();
    await factIdx.close();
  });

  test("cross-plane CAS enforces full (overlay_epoch_uuid, logical_seq), expected_dep_shas, and PITR epoch rotation", async () => {
    const root = await overlay.ingestNode(mkNode("pg-root", "1111"), "ingester");
    expect(root.state).toBe("FRESH");

    const cur = await overlay.getCursor();
    // Omitting dependency from expected_dep_shas fails closed.
    const omitted = await overlay.commitWithCrossPlaneCas({
      expected_cursor: cur,
      expected_dep_shas: {},
      node: mkNode("pg-child", "2222", [{ to_node_id: "pg-root", precision: "COMPILER_EXACT" }]),
      actor_id: "agent-1",
    });
    expect(omitted.ok).toBe(false);
    if (!omitted.ok) expect(omitted.code).toBe("MISSING_EXPECTED_DEP_SHA");

    // Valid cross-plane CAS succeeds atomically.
    const good = await overlay.commitWithCrossPlaneCas({
      expected_cursor: cur,
      expected_dep_shas: { "pg-root": "1111" },
      node: mkNode("pg-child", "2222", [{ to_node_id: "pg-root", precision: "COMPILER_EXACT" }]),
      actor_id: "agent-1",
    });
    expect(good.ok).toBe(true);

    // Stale sequence fails CAS_CONFLICT.
    const staleSeq = await overlay.commitWithCrossPlaneCas({
      expected_cursor: cur,
      expected_dep_shas: {},
      node: mkNode("pg-other", "3333"),
      actor_id: "agent-1",
    });
    expect(staleSeq.ok).toBe(false);
    if (!staleSeq.ok) expect(staleSeq.code).toBe("CAS_CONFLICT");

    // PITR epoch rotation causes old epoch cursor to fail STALE_EPOCH.
    const preRotate = await overlay.getCursor();
    await overlay.rotateEpoch("pitr-restore");
    const postRotate = await overlay.commitWithCrossPlaneCas({
      expected_cursor: preRotate,
      expected_dep_shas: {},
      node: mkNode("pg-after-pitr", "4444"),
      actor_id: "agent-1",
    });
    expect(postRotate.ok).toBe(false);
    if (!postRotate.ok) expect(postRotate.code).toBe("STALE_EPOCH");
  });

  test("concurrent RETRACTS_ERROR vs parallel ingest produces 0 clean reads of tainted ancestors", async () => {
    await overlay.ingestNode(mkNode("race-root", "aaaa"), "ingester");
    await overlay.ingestNode(
      mkNode("race-mid", "bbbb", [{ to_node_id: "race-root", precision: "COMPILER_EXACT" }]),
      "ingester",
    );

    // Launch RETRACTS_ERROR concurrently with 12 parallel ingests referencing race-mid / race-root.
    const retractPromise = overlay.retractError("race-root", "security-owner");
    const ingestPromises = Array.from({ length: 12 }, (_, i) =>
      overlay.ingestNode(
        mkNode(`race-leaf-${i}`, `cc${i.toString(16).padStart(2, "0")}`, [
          { to_node_id: i % 2 === 0 ? "race-root" : "race-mid", precision: "COMPILER_EXACT" },
        ]),
        `worker-${i}`,
      ),
    );

    await Promise.all([retractPromise, ...ingestPromises]);

    // After both retract and all concurrent ingests settle, EVERY leaf must be TAINTED_PENDING_REVERIFY (zero FRESH leaks!).
    let cleanLeaks = 0;
    for (let i = 0; i < 12; i++) {
      const state = await overlay.getEffectiveState(`race-leaf-${i}`);
      if (state === "FRESH") cleanLeaks += 1;
      expect(state).toBe("TAINTED_PENDING_REVERIFY");
    }
    expect(cleanLeaks).toBe(0);
    expect(await overlay.getEffectiveState("race-root")).toBe("RETRACTED_NO_REPLACEMENT");
    expect(await overlay.getEffectiveState("race-mid")).toBe("TAINTED_PENDING_REVERIFY");
  });

  test("inline Postgres UTC clock lease expiry + approval pause taint invalidation", async () => {
    const n = await overlay.ingestNode(mkNode("lease-node", "dddd"), "ingester");
    await overlay.createApprovalPause({
      decision_id: "dec-lease-1",
      approved_ir_schema_version: "1.0.0",
      approved_contract_sha256: n.canonical_sha256,
      risk: "R2",
      non_omittable_risks: ["abi_break"],
      render_sha256: "render-lease-1",
      shown_order: ["sq", "opt1"],
      author_model_family: "gemini",
    });

    // Attach already-expired lease -> effective state immediately demotes inline!
    await overlay.attachLease("lease-node", {
      level: "ORACLE_VERIFIED",
      isolation: "MICROVM_ISOLATED",
      toolchain_sha: "tc-1",
      env_hw_profile_sha: "hw-1",
      dep_closure_sha: n.dep_closure_sha,
      expires_at_iso: new Date(Date.now() - 5_000).toISOString(),
    });
    expect(await overlay.getEffectiveState("lease-node")).toBe("LEASE_EXPIRED_UNVERIFIED");

    // Retracting lease-node invalidates the pending approval pause.
    await overlay.retractError("lease-node", "owner");
    await expect(
      overlay.resolveApprovalPause({
        decision_id: "dec-lease-1",
        reviewer_id: "carter",
        status: "APPROVED",
        shown_order: ["sq", "opt1"],
        chosen_option_id: "opt1",
        status_quo_baseline_ref: "sq",
        decision_context_snapshot_sha: "sha256:00",
        critic_model_family: "claude",
        independent_family: true,
        worst_downside_ack: true,
      }),
    ).rejects.toThrow("APPROVAL_PAUSE_NOT_PENDING");
  });

  test("rebuildable Fact Index rebuilds cleanly without touching Overlay epoch and quarantines LEXICAL_CANDIDATE", async () => {
    const beforeCursor = await overlay.getCursor();

    const stats = await factIdx.rebuildFromSnapshots([
      {
        snapshot_id: "snap-1",
        repo_id: "demo-repo",
        git_commit_sha: "deadbeef",
        tree_sha: "tree1234",
        nodes: [
          {
            logical_node_id: "wal_spsc_core::RingBuffer",
            file_path: "wal_spsc_core.cpp",
            symbol_name: "RingBuffer",
            dep_closure_sha: "c1",
            ir_schema_version: "1.0.0",
            canonical_sha256: `sha256:${"1".repeat(64)}`,
            summary_text: "Lock-free single-producer single-consumer WAL ring buffer aligned to 128 bytes",
            handles: { abi: "bp://handle/1/abi" },
          },
          {
            logical_node_id: "wal_spsc_core::Writer",
            file_path: "wal_spsc_core.cpp",
            symbol_name: "Writer",
            dep_closure_sha: "c2",
            ir_schema_version: "1.0.0",
            canonical_sha256: `sha256:${"2".repeat(64)}`,
            summary_text: "WAL writer using F_FULLFSYNC",
            handles: { abi: "bp://handle/2/abi" },
          },
          {
            logical_node_id: "lexical_noise::FakeCaller",
            file_path: "notes.cpp",
            symbol_name: "FakeCaller",
            dep_closure_sha: "c3",
            ir_schema_version: "1.0.0",
            canonical_sha256: `sha256:${"3".repeat(64)}`,
            summary_text: "Heuristic lexical mention",
            handles: {},
          },
        ],
        edges: [
          {
            from_node_id: "wal_spsc_core::Writer",
            to_node_id: "wal_spsc_core::RingBuffer",
            edge_kind: "CALLS",
            precision_tier: "COMPILER_EXACT",
          },
          {
            from_node_id: "lexical_noise::FakeCaller",
            to_node_id: "wal_spsc_core::RingBuffer",
            edge_kind: "CALLS",
            precision_tier: "LEXICAL_CANDIDATE",
          },
        ],
      },
    ]);

    expect(stats).toEqual({ snapshots: 1, nodes: 3, edges: 2 });

    // Overlay epoch untouched by Fact Index full TRUNCATE + rebuild!
    expect(await overlay.getCursor()).toEqual(beforeCursor);

    const hits = await factIdx.searchLexical("ring buffer 128 bytes");
    expect(hits.length).toBe(1);
    expect(hits[0]!.logical_node_id).toBe("wal_spsc_core::RingBuffer");

    // Semantic blast radius MUST include COMPILER_EXACT caller and EXCLUDE LEXICAL_CANDIDATE!
    const blast = await factIdx.semanticBlastRadius("wal_spsc_core::RingBuffer");
    expect(blast).toEqual(["wal_spsc_core::Writer"]);
  });

  test("Claude critic regressions: blocks pause on retracted/tainted contract, blocks retracted resurrection, rejects mismatched lease closure, guards prototype keys", async () => {
    const base = await overlay.ingestNode(mkNode("crit-base", "9999"), "ingester");
    await overlay.ingestNode(
      mkNode("crit-dep", "9998", [{ to_node_id: "crit-base", precision: "COMPILER_EXACT" }]),
      "ingester",
    );

    // Mismatched lease closure must fail closed.
    await expect(
      overlay.attachLease("crit-base", {
        level: "ORACLE_VERIFIED",
        isolation: "MICROVM_ISOLATED",
        toolchain_sha: "tc-1",
        env_hw_profile_sha: "hw-1",
        dep_closure_sha: "wrong-closure",
        expires_at_iso: new Date(Date.now() + 60_000).toISOString(),
      }),
    ).rejects.toThrow("LEASE_CLOSURE_MISMATCH");

    // Re-ingesting crit-base with changed content must taint crit-dep.
    await overlay.ingestNode(mkNode("crit-base", "9997"), "ingester");
    expect(await overlay.getEffectiveState("crit-dep")).toBe("TAINTED_PENDING_REVERIFY");

    // Retracting crit-base blocks creating a new approval pause AND blocks resurrecting via ingestNode.
    await overlay.retractError("crit-base", "owner");
    await expect(
      overlay.createApprovalPause({
        decision_id: "dec-after-retract",
        approved_ir_schema_version: "1.0.0",
        approved_contract_sha256: `sha256:${"9997".padEnd(64, "0")}`,
        risk: "R2",
        non_omittable_risks: [],
        render_sha256: "render-retract",
        shown_order: ["sq", "opt1"],
        author_model_family: "gemini",
      }),
    ).rejects.toThrow("CONTRACT_INELIGIBLE");

    await expect(overlay.ingestNode(mkNode("crit-base", "9996"), "ingester")).rejects.toThrow(
      "CANNOT_RESURRECT_RETRACTED_NODE",
    );

    // Object.prototype key ("toString") cannot bypass MISSING_EXPECTED_DEP_SHA.
    const cur = await overlay.getCursor();
    const protoBypass = await overlay.commitWithCrossPlaneCas({
      expected_cursor: cur,
      expected_dep_shas: {},
      node: mkNode("crit-proto", "8888", [{ to_node_id: "toString", precision: "COMPILER_EXACT" }]),
      actor_id: "agent-1",
    });
    expect(protoBypass.ok).toBe(false);
    if (!protoBypass.ok) expect(protoBypass.code).toBe("MISSING_EXPECTED_DEP_SHA");
    expect(base.logical_node_id).toBe("crit-base");
  });
});
