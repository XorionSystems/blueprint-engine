import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { SQL } from "bun";
import { PgFactIndex } from "../packages/fact-index/src/pg-fact-index.ts";
import { EMBED_DIMS, cosineSimilarity, embedTextDeterministic, withDeterministicEmbeddings } from "../packages/fact-index/src/embedding.ts";
import { SqliteFactIndex, SqliteOverlayStore } from "../packages/fact-index/src/sqlite-store.ts";
import { GovernanceLedger, classifyUnresolvedSeam } from "../packages/governance/src/kernel.ts";
import { PgOverlayStore } from "../packages/overlay/src/pg-store.ts";
import { DEFAULT_PG_POOL_MAX } from "../packages/shared/src/pg-pool.ts";
import { applyTenantMigrations, provisionTenant, teardownTenant } from "../packages/tenancy/src/db-per-tenant.ts";
import { ADMIN_URL, FACT_URL, OVERLAY_URL, REPO_ROOT, mkFactNode, mkNode, mkTmpTracker, resetOverlay, shaHex } from "./_pg-helpers.ts";

const { mkTmp, cleanup } = mkTmpTracker("bp-eng2-");
const BOUNDARY = "db:core/public.invoices.status";
const dep = (to: string, precision: "COMPILER_EXACT" | "LEXICAL_CANDIDATE" = "COMPILER_EXACT") => ({ to_node_id: to, precision });
const n = (id: string, repo: string, deps: ReturnType<typeof dep>[] = [], over = {}) => mkNode(id, { repo_id: repo, deps, ...over });

describe("ENG-2 overlay state machine, concurrency, boundary taint", () => {
  let store: PgOverlayStore;
  beforeAll(async () => { await resetOverlay(); store = new PgOverlayStore({ connectionUrl: OVERLAY_URL }); });
  afterAll(async () => { await store.close(); cleanup(); });

  test("P1-3a: STALE toolchain node stays STALE when retry omits toolchain_digest", async () => {
    expect((await store.ingestNode(n("tcs-1", "r", [], { toolchain_digest: "tc-A" }), "t")).state).toBe("FRESH");
    expect((await store.ingestNode(n("tcs-1", "r", [], { toolchain_digest: "tc-B" }), "t")).state).toBe("STALE");
    expect((await store.ingestNode(n("tcs-1", "r", []), "t")).state).toBe("STALE");
  });

  test("P1-4: deferred BOUNDARY_CHANGED survives plain ingest; resolving sticky states -> TAINTED_PENDING_REVERIFY", async () => {
    const B = "db:core/public.p14.col";
    await store.ingestBatchWithDrift([n(B, "repo-a"), n("p14-d", "repo-b", [dep(B)]), n("p14-h", "repo-b", [dep(B)])], [], "t");
    await store.recordRuntimeDrift("p14-d", [{ kind: "RACE", severity: "HIGH" }], "t");
    await (store as any).sql`UPDATE bp_overlay_nodes SET state = 'PROVISIONAL_HOLD'::trust_state WHERE logical_node_id = 'p14-h'`;
    await store.taintBoundaryDependents(B, { sourceRepoId: "repo-a", reason: "r", actor: "ci" });
    expect(await store.getEffectiveState("p14-d")).toBe("DISPUTED");
    await store.ingestNode(n("p14-d", "repo-b", [dep(B)]), "t");
    expect(await store.getEffectiveState("p14-d")).toBe("DISPUTED");
    expect((await store.resolveDisputed("p14-d", { actor: "a", reason: "r", depClosureSha: "closure-c1" })).state).toBe("TAINTED_PENDING_REVERIFY");
    expect((await store.resolveProvisionalHold("p14-h", { actor: "a", resolution: "RESOLVED_S1", reason: "r" })).state).toBe("TAINTED_PENDING_REVERIFY");
  });

  test("resolveDisputed: audited DISPUTED -> FRESH, validates actor/reason/closure/state", async () => {
    await store.ingestNode(n("d-1", "r"), "t");
    await store.recordRuntimeDrift("d-1", [{ kind: "RACE", severity: "HIGH" }], "t");
    expect(await store.getEffectiveState("d-1")).toBe("DISPUTED");
    await expect(store.resolveDisputed("d-1", { actor: " ", reason: "x", depClosureSha: "closure-c1" })).rejects.toThrow(/ACTOR_REQUIRED/);
    await expect(store.resolveDisputed("d-1", { actor: "a", reason: "", depClosureSha: "closure-c1" })).rejects.toThrow(/REASON_REQUIRED/);
    await expect(store.resolveDisputed("d-1", { actor: "a", reason: "r", depClosureSha: "wrong" })).rejects.toThrow(/CLOSURE_MISMATCH/);
    expect((await store.resolveDisputed("d-1", { actor: "a", reason: "re-verified", depClosureSha: "closure-c1" })).state).toBe("FRESH");
    await expect(store.resolveDisputed("d-1", { actor: "a", reason: "again", depClosureSha: "closure-c1" })).rejects.toThrow(/NOT_DISPUTED/);
    const sql = new SQL(OVERLAY_URL);
    try { expect(((await sql`SELECT payload_json FROM bp_overlay_events WHERE event_kind = 'DISPUTE_RESOLVED' AND logical_node_id = 'd-1'`) as unknown[]).length).toBe(1); } finally { await sql.close(); }
  });

  test("resolveProvisionalHold: RESOLVED_S1 -> FRESH, DISMISSED -> STALE; wrong state rejected", async () => {
    const sql = new SQL(OVERLAY_URL);
    try {
      await sql`INSERT INTO s1_claims (claim_id, subject_id, pinned_ref_sha, target_platform_abi, claim_scope, tier, typed_payload_json, verified_at, source_ttl_secs, watcher_heartbeat, state) VALUES ('cl-ph', 'ph-1', ${"c".repeat(40)}, 'arm64', 'pkg', 'S1_AUTHORITATIVE'::source_tier, '{}'::jsonb, clock_timestamp(), 60, clock_timestamp(), 'FRESH'::trust_state)`;
      for (const id of ["ph-1", "ph-2"]) { await store.ingestNode(n(id, "r"), "t"); await sql`UPDATE bp_overlay_nodes SET state = 'PROVISIONAL_HOLD' WHERE logical_node_id = ${id}`; }
      await sql`INSERT INTO provisional_holds (claim_id, mode, triggered_by, expires_at, status) VALUES ('cl-ph', 'WARN_ONLY', 'ph-1', clock_timestamp() + interval '1 hour', 'ACTIVE')`;
    } finally { await sql.close(); }
    await expect(store.resolveProvisionalHold("ph-1", { actor: "a", resolution: "BOGUS" as never, reason: "r" })).rejects.toThrow(/INVALID_RESOLUTION/);
    expect((await store.resolveProvisionalHold("ph-1", { actor: "a", resolution: "RESOLVED_S1", reason: "s1 confirmed" })).state).toBe("FRESH");
    const chk = new SQL(OVERLAY_URL);
    try { expect((await chk`SELECT status, resolved_by, resolved_at IS NOT NULL AS done FROM provisional_holds WHERE triggered_by = 'ph-1'`) as unknown[]).toEqual([{ status: "RESOLVED_S1", resolved_by: "a", done: true }]); } finally { await chk.close(); }
    expect((await store.resolveProvisionalHold("ph-2", { actor: "a", resolution: "DISMISSED", reason: "no evidence" })).state).toBe("STALE");
    await expect(store.resolveProvisionalHold("ph-1", { actor: "a", resolution: "DISMISSED", reason: "r" })).rejects.toThrow(/NOT_PROVISIONAL_HOLD/);
  });

  test("clearResolvedDisputes: only a confirmed re-ingest with a NEW dep_closure_sha clears DISPUTED", async () => {
    await store.ingestNode(n("cd-1", "r"), "t");
    await store.recordRuntimeDrift("cd-1", [{ kind: "RACE", severity: "HIGH" }], "t");
    expect((await store.ingestNode(n("cd-1", "r"), "t", { clearResolvedDisputes: true })).state).toBe("DISPUTED"); // same closure: sticky
    expect((await store.ingestNode(n("cd-1", "r", [], { dep_closure_sha: "closure-new" }), "t")).state).toBe("DISPUTED"); // option off: sticky
    expect((await store.ingestNode(n("cd-1", "r", [], { dep_closure_sha: "closure-newer" }), "t", { clearResolvedDisputes: true })).state).toBe("FRESH");
  });

  test("batch ingest: A<->B cycle never false-taints, single epoch bump, missing dep still taints, taint propagates", async () => {
    const before = await store.getCursor();
    const cur = await store.ingestBatchWithDrift([
      n("cy-a", "r", [dep("cy-b")]), n("cy-b", "r", [dep("cy-a")]), n("cy-c", "r", [dep("cy-a")]), n("cy-orphan", "r", [dep("does-not-exist")]), n("cy-child", "r", [dep("cy-orphan")]),
    ], [], "t");
    expect(cur.logical_seq - before.logical_seq).toBe(1);
    for (const id of ["cy-a", "cy-b", "cy-c"]) expect(await store.getEffectiveState(id)).toBe("FRESH");
    expect(await store.getEffectiveState("cy-orphan")).toBe("TAINTED_PENDING_REVERIFY");
    expect(await store.getEffectiveState("cy-child")).toBe("TAINTED_PENDING_REVERIFY");
    const withDrift = await store.ingestBatchWithDrift([n("cy-x", "r"), n("cy-y", "r")], [{ kind: "K", severity: "MEDIUM" }], "t");
    expect(withDrift.logical_seq - cur.logical_seq).toBe(1);
  });

  test("checkBranchMergeOcc: lexical edges never form verified conflicts; includeLexical labels LEXICAL_CONFLICT_CANDIDATE", async () => {
    await store.ingestBatchWithDrift([n("lx-w", "r"), n("lx-r", "r", [dep("lx-w", "LEXICAL_CANDIDATE")])], [], "t");
    const base = await store.getCursor();
    const req = { base_cursor: base, branch_a: { name: "A", read_set: [], write_set: ["lx-w"] }, branch_b: { name: "B", read_set: ["lx-r"], write_set: [] } };
    expect((await store.checkBranchMergeOcc(req)).ok).toBe(true);
    const lex = await store.checkBranchMergeOcc({ ...req, includeLexical: true });
    expect(lex.ok).toBe(false);
    if (!lex.ok) { expect(lex.code).toBe("LEXICAL_CONFLICT_CANDIDATES"); expect(lex.conflicts.map((c) => c.kind)).toEqual(["LEXICAL_CONFLICT_CANDIDATE"]); }
  });

  test("Step 4A taintBoundaryDependents: taints ONLY Repo-B consumers + deploy pointer (+transitive), never unrelated nodes", async () => {
    await store.ingestBatchWithDrift([
      n(BOUNDARY, "repo-a"), n("a-handler", "repo-a", [dep(BOUNDARY)]),
      n("b-consumer", "repo-b", [dep(BOUNDARY)]), n("b-caller", "repo-b", [dep("b-consumer")]), n("b-unrelated", "repo-b"),
      n("deploy:prod:billing-worker", "repo-b", [dep(BOUNDARY)]), n("c-unrelated", "repo-c", [dep("b-unrelated")]),
    ], [], "t");
    await expect(store.taintBoundaryDependents("not-a-boundary", { sourceRepoId: "repo-a", reason: "r", actor: "a" })).rejects.toThrow(/INVALID_BOUNDARY_ID/);
    await expect(store.taintBoundaryDependents(BOUNDARY, { sourceRepoId: "repo-a", reason: " ", actor: "a" })).rejects.toThrow(/REASON_REQUIRED/);
    await expect(store.taintBoundaryDependents(BOUNDARY, { sourceRepoId: "repo-a", reason: "r", actor: "a", deployPointers: ["x'; DROP"] })).rejects.toThrow(/INVALID_DEPLOY_POINTER/);
    const tainted = await store.taintBoundaryDependents(BOUNDARY, { sourceRepoId: "repo-a", reason: "incompatible type change", actor: "ci", deployPointers: ["deploy:prod:billing-worker"] });
    expect(tainted).toEqual(["b-caller", "b-consumer", "deploy:prod:billing-worker"]);
    for (const id of ["b-consumer", "b-caller", "deploy:prod:billing-worker"]) expect(await store.getEffectiveState(id)).toBe("TAINTED_PENDING_REVERIFY");
    for (const id of [BOUNDARY, "a-handler", "b-unrelated", "c-unrelated"]) expect(await store.getEffectiveState(id)).toBe("FRESH");
  });

  test("P1-2: boundary taint never wipes sticky DISPUTED; a later plain ingest keeps it DISPUTED", async () => {
    const B2 = "db:core/public.sticky2";
    await store.ingestBatchWithDrift([n(B2, "repo-a"), n("sb-cons2", "repo-b", [dep(B2)])], [], "t");
    await store.recordRuntimeDrift("sb-cons2", [{ kind: "RACE", severity: "HIGH" }], "t");
    expect(await store.getEffectiveState("sb-cons2")).toBe("DISPUTED");
    const hit = await store.taintBoundaryDependents(B2, { sourceRepoId: "repo-a", reason: "r", actor: "ci" });
    expect(hit).toContain("sb-cons2");
    const chk = new SQL(OVERLAY_URL);
    try { expect(((await chk`SELECT drift_flags FROM bp_overlay_nodes WHERE logical_node_id = 'sb-cons2'`) as Array<{ drift_flags: string[] }>)[0]!.drift_flags).toContain("BOUNDARY_CHANGED"); } finally { await chk.close(); }
    expect(await store.getEffectiveState("sb-cons2")).toBe("DISPUTED");
    expect((await store.ingestNode(n("sb-cons2", "repo-b", [dep(B2)]), "t")).state).toBe("DISPUTED");
    expect(await store.getEffectiveState("sb-cons2")).toBe("DISPUTED");
  });

  test("P1-3: default toolchain-only STALE does not self-clear on identical retry; spoofed digest flags ignored", async () => {
    expect((await store.ingestNode(n("tcr-1", "r", [], { toolchain_digest: "tc-A" }), "t")).state).toBe("FRESH");
    expect((await store.ingestNode(n("tcr-1", "r", [], { toolchain_digest: "tc-B" }), "t")).state).toBe("STALE");
    expect((await store.ingestNode(n("tcr-1", "r", [], { toolchain_digest: "tc-B" }), "t")).state).toBe("STALE");
    expect((await store.ingestNode(n("tcr-1", "r", [], { toolchain_digest: "tc-B", drift_flags: ["TOOLCHAIN_DIGEST=tc-B"] }), "t")).state).toBe("STALE");
  });

  test("Wall #6b: toolchain-only change is STALE_TOOLCHAIN_ROLLING (grace) or STALE; code change is not a rolling case", async () => {
    await store.ingestNode(n("tc-1", "r", [], { toolchain_digest: "tc-A" }), "t");
    const rolling = await store.ingestNode(n("tc-1", "r", [], { toolchain_digest: "tc-B" }), "t", { allowStaleToolchain: true });
    expect(rolling.toolchain_status).toBe("STALE_TOOLCHAIN_ROLLING"); expect(rolling.state).toBe("FRESH");
    expect(rolling.drift_flags.some((f) => f.startsWith("TOOLCHAIN_DIGEST"))).toBe(false);
    expect((await store.ingestNode(n("tc-1", "r", [], { toolchain_digest: "tc-C" }), "t")).state).toBe("STALE");
    await store.ingestNode(n("tc-2", "r", [], { toolchain_digest: "tc-A" }), "t");
    const code = await store.ingestNode(n("tc-2", "r", [], { toolchain_digest: "tc-B", dep_closure_sha: "closure-other" }), "t", { allowStaleToolchain: true });
    expect(code.toolchain_status).toBeUndefined();
  });
});

describe("ENG-2 governance kernel & tenancy scaling", () => {
  let ledger: GovernanceLedger;
  beforeAll(async () => { await resetOverlay(); ledger = new GovernanceLedger(OVERLAY_URL); });
  afterAll(async () => { await ledger.close(); });

  test("keyset verifyChain: batched, resumable from checkpoint, detects head mismatch; pool default is 2", async () => {
    expect(DEFAULT_PG_POOL_MAX).toBe(2);
    let last = { seq: 0, entry_hash: "" };
    for (let i = 0; i < 7; i++) last = await ledger.append({ kind: "GOAL", subject_id: `G-${i}`, state: "ACHIEVED", proof_class: "E2E_OUTCOME", actor_id: "ci" });
    const s1 = new SQL(OVERLAY_URL), s2 = new SQL(OVERLAY_URL);
    try {
    const total = Number(((await s1`SELECT count(*)::int AS c FROM bp_ledger`) as Array<{ c: number }>)[0]!.c);
    const full = await ledger.verifyChain({ batchSize: 2, minCount: 7, expectedHeadHash: last.entry_hash });
    expect(full).toMatchObject({ ok: true, verifiedCount: total, lastSeq: last.seq, lastHash: last.entry_hash });
    const head3 = await ledger.verifyChain({ batchSize: 3, expectedHeadHash: "0".repeat(64) });
    expect(head3.reason).toBe("HEAD_HASH_MISMATCH");
    const first4 = (await s2`SELECT seq, entry_hash FROM bp_ledger ORDER BY seq ASC LIMIT 4`) as Array<{ seq: string; entry_hash: string }>;
    const resumed = await ledger.verifyChain({ fromSeq: Number(first4[3]!.seq), expectedPrevHash: first4[3]!.entry_hash, batchSize: 2 });
    expect(resumed).toMatchObject({ ok: true, verifiedCount: total - 4, lastSeq: last.seq });
    expect((await ledger.verifyChain({ fromSeq: Number(first4[3]!.seq), expectedPrevHash: "bad" })).reason).toBe("PREV_HASH_MISMATCH");
    } finally { await s1.close(); await s2.close(); }
  });

  test("Wall #1: OVERRIDE_ROT_ALERT per rule/actor above threshold; seam policy stratified by risk", async () => {
    for (let i = 0; i < 3; i++) await ledger.consumeOverrideNonce(`nonce-eng2-${i}`, { actor_id: "alice", node_id: "n", reason_code: "RULE_X", state: "STALE", expires_at_ms: Date.now() + 1000 });
    await ledger.consumeOverrideNonce("nonce-eng2-b", { actor_id: "bob", node_id: "n", reason_code: "RULE_Y", state: "STALE", expires_at_ms: Date.now() + 1000 });
    const rep = await ledger.computeOverrideRotReport(20, 0.15);
    const keys = rep.alerts.map((a) => `${a.scope}:${a.key}`);
    expect(rep.alerts.every((a) => a.code === "OVERRIDE_ROT_ALERT")).toBe(true);
    expect(keys).toContain("actor:alice"); expect(keys).toContain("rule:RULE_X");
    const strict = await ledger.computeOverrideRotReport(20, 0.9);
    expect(strict.alerts).toEqual([]);
    expect(classifyUnresolvedSeam("R1", false)).toBe("ADVISORY_WARN");
    expect(classifyUnresolvedSeam("R1", true)).toBe("FAIL_CLOSED");
    expect(classifyUnresolvedSeam("R2", false)).toBe("FAIL_CLOSED");
  });

  test("tenant migrations: filenames recorded in schema marker, re-apply is a no-op, hostile filename rejected", async () => {
    const root = mkTmp(), slug = "eng2_mig";
    try {
      await provisionTenant(ADMIN_URL, slug, { workspaceRoot: root });
      const first = await applyTenantMigrations(ADMIN_URL, slug, join(REPO_ROOT, "migrations"));
      expect(first.overlayApplied.length).toBeGreaterThan(0);
      const second = await applyTenantMigrations(ADMIN_URL, slug, join(REPO_ROOT, "migrations"));
      expect(second.overlayApplied).toEqual([]); expect(second.factApplied).toEqual([]);
      const t = new SQL(ADMIN_URL.replace(/\/[^/]*$/, `/bp_t_${slug}_overlay`));
      try { expect(((await t`SELECT obj_description('public'::regnamespace, 'pg_namespace') AS c`) as Array<{ c: string }>)[0]!.c).toContain("bp_migrations:0001_init.sql"); } finally { await t.close(); }
      const bad = join(root, "migs"); mkdirSync(join(bad, "overlay"), { recursive: true }); mkdirSync(join(bad, "fact-index"), { recursive: true });
      writeFileSync(join(bad, "overlay", "0001'; DROP SCHEMA public; --.sql"), "SELECT 1;"); writeFileSync(join(bad, "fact-index", "0001_x.sql"), "SELECT 1;");
      await expect(applyTenantMigrations(ADMIN_URL, slug, bad)).rejects.toThrow(/INVALID_MIGRATION_FILENAME/);
    } finally { await teardownTenant(ADMIN_URL, slug, { workspaceRoot: root }).catch(() => {}); }
  }, 60_000);
});

describe("ENG-2 fact index: lexical opt-in, cross-repo blast, embeddings, cache, no regex", () => {
  let fact: PgFactIndex;
  const snap = (repo: string) => ({ snapshot_id: `snap-${repo}`, repo_id: repo, git_commit_sha: "c1", tree_sha: "t1", overlay_cursor: { overlay_epoch_uuid: "11111111-1111-1111-1111-111111111111", logical_seq: 5 } });
  const edge = (from: string, to: string, edge_kind: string, precision_tier: "SCHEMA_VERIFIED" | "RUNTIME_TRACE_VERIFIED" | "LEXICAL_CANDIDATE" | "COMPILER_EXACT") => ({ from_node_id: from, to_node_id: to, edge_kind, precision_tier });

  beforeAll(async () => {
    fact = new PgFactIndex(FACT_URL);
    const admin = new SQL(FACT_URL);
    try { await admin.unsafe("TRUNCATE fact_edges, fact_nodes, fact_snapshots CASCADE"); } finally { await admin.close(); }
    await fact.upsertSnapshotBatch(snap("repo-a"), withDeterministicEmbeddings([mkFactNode("a-handler", { summary_text: "update invoice status handler" }), mkFactNode("a-caller", { summary_text: "category sync" })]),
      [edge("a-handler", BOUNDARY, "IMPLEMENTS_SEAM", "SCHEMA_VERIFIED"), edge("a-caller", "a-handler", "CALLS", "COMPILER_EXACT")]);
    await fact.upsertSnapshotBatch(snap("repo-b"), [mkFactNode("b-consumer"), mkFactNode("b-lex-consumer"), mkFactNode("b-lex-caller")],
      [edge("b-consumer", BOUNDARY, "CONSUMES_BOUNDARY", "RUNTIME_TRACE_VERIFIED"), edge("b-lex-consumer", BOUNDARY, "CONSUMES_BOUNDARY", "LEXICAL_CANDIDATE"), edge("b-lex-caller", "a-handler", "CALLS", "LEXICAL_CANDIDATE")]);
  });
  afterAll(async () => { await fact.close(); });

  test("lexical stays out of verified dependents; includeLexical returns bounded labeled candidates", async () => {
    const plain = await fact.semanticBlastRadiusDetailed("a-handler");
    expect(plain.dependents.map((d) => d.node_id)).toEqual(["a-caller"]);
    expect(plain.lexical_candidates).toEqual([]);
    const lex = await fact.semanticBlastRadiusDetailed("a-handler", 5, { includeLexical: true });
    expect(lex.dependents.map((d) => d.node_id)).toEqual(["a-caller"]);
    expect(lex.lexical_candidates).toEqual([{ node_id: "b-lex-caller", precision_tier: "LEXICAL_CANDIDATE" }]);
    const nb = await fact.semanticNeighborsDetailed(["a-handler"], 1, 100, { includeLexical: true });
    expect(nb.neighbors.map((x) => x.node_id).sort()).toEqual(["a-caller", BOUNDARY]);
    expect(nb.lexical_candidates.map((x) => x.node_id)).toEqual(["b-lex-caller"]);
    expect((await fact.semanticNeighbors(["a-handler"], 1)).map((x) => x.node_id).sort()).toEqual(["a-caller", BOUNDARY]);
  });

  test("Step 4B cross-repo blast radius: producer boundary surfaces Repo-B consumers with exact precision tier", async () => {
    const r = await fact.semanticBlastRadiusDetailed("a-handler");
    expect(r.cross_repo_dependents).toEqual([{ repo_id: "repo-b", node_id: "b-consumer", boundary_id: BOUNDARY, edge_kind: "CONSUMES_BOUNDARY", precision_tier: "RUNTIME_TRACE_VERIFIED" }]);
    const withLex = await fact.semanticBlastRadiusDetailed("a-handler", 5, { includeLexical: true });
    expect(withLex.cross_repo_dependents.map((c) => [c.node_id, c.precision_tier])).toEqual([["b-consumer", "RUNTIME_TRACE_VERIFIED"], ["b-lex-consumer", "LEXICAL_CANDIDATE"]]);
    expect((await fact.semanticBlastRadiusDetailed(BOUNDARY)).cross_repo_dependents.map((c) => c.node_id)).toEqual(["b-consumer"]);
  });

  test("P1-1: LEXICAL IMPLEMENTS_SEAM + verified consumer is excluded by default and tagged LEXICAL_CANDIDATE when opted in", async () => {
    await fact.upsertSnapshotBatch(snap("repo-c"), [mkFactNode("c-prod")], [edge("c-prod", "db:core/public.lexseam", "IMPLEMENTS_SEAM", "LEXICAL_CANDIDATE")]);
    await fact.upsertSnapshotBatch(snap("repo-d"), [mkFactNode("d-cons")], [edge("d-cons", "db:core/public.lexseam", "CONSUMES_BOUNDARY", "RUNTIME_TRACE_VERIFIED")]);
    expect((await fact.semanticBlastRadiusDetailed("c-prod")).cross_repo_dependents).toEqual([]);
    const lex = await fact.semanticBlastRadiusDetailed("c-prod", 5, { includeLexical: true });
    expect(lex.cross_repo_dependents).toEqual([{ repo_id: "repo-d", node_id: "d-cons", boundary_id: "db:core/public.lexseam", edge_kind: "CONSUMES_BOUNDARY", precision_tier: "LEXICAL_CANDIDATE" }]);
  });

  test("deterministic 64-dim embeddings, auto-populated on upsert; vector search + hybrid RRF", async () => {
    const a = embedTextDeterministic("update invoice status"), b = embedTextDeterministic("update invoice status");
    expect(a).toEqual(b); expect(a.length).toBe(EMBED_DIMS);
    expect(Math.hypot(...a)).toBeCloseTo(1, 9);
    expect(cosineSimilarity(a, a)).toBeCloseTo(1, 9);
    expect(cosineSimilarity(a, embedTextDeterministic("update invoice status"))).toBeGreaterThan(cosineSimilarity(a, embedTextDeterministic("zzz qqq www")));
    expect(cosineSimilarity([1, 0], [1])).toBe(0);
    expect((await fact.getNode("a-handler"))!.embedding!.length).toBe(64);
    expect((await fact.getNode("b-consumer"))!.embedding).toBeNull(); // writer itself never invents vectors
    expect(withDeterministicEmbeddings([{ ...mkFactNode("q"), embedding: [1] }])[0]!.embedding).toEqual([1]);
    const hits = await fact.searchSemanticVector(embedTextDeterministic("a-handler update invoice status handler"), 3);
    expect(hits[0]!.logical_node_id).toBe("a-handler");
    expect((await fact.searchHybrid("invoice status", 5)).map((h) => h.logical_node_id)).toContain("a-handler");
  });

  test("findExactIdentifierNodes: identifier-boundary match without PG regex", async () => {
    expect((await fact.findExactIdentifierNodes(["category"], 10)).map((r) => r.logical_node_id)).toEqual(["a-caller"]);
    expect(await fact.findExactIdentifierNodes(["cat"], 10)).toEqual([]);
    expect((await fact.findExactIdentifierNodes(["invoice", "status"], 10))[0]!.logical_node_id).toBe("a-handler");
    expect(readFileSync(join(REPO_ROOT, "packages/fact-index/src/pg-fact-index.ts"), "utf8")).not.toMatch(/\)\s~\s\(|\s~\s\('/);
  });

  test("watermark cache: 250ms TTL, cap 64, invalidated on upsert / explicit / ttl 0", async () => {
    const admin = new SQL(FACT_URL), cached = new PgFactIndex(FACT_URL), live = new PgFactIndex(FACT_URL, undefined, { cacheTtlMs: 0 });
    try {
      const w0 = (await cached.getWatermark())!;
      await admin`UPDATE fact_snapshots SET synced_logical_seq = synced_logical_seq + 10`;
      expect((await cached.getWatermark())!.logical_seq).toBe(w0.logical_seq); // within TTL
      expect((await live.getWatermark())!.logical_seq).toBe(w0.logical_seq + 10); // ttl 0 = uncached
      cached.invalidateWatermarkCache();
      expect((await cached.getWatermark())!.logical_seq).toBe(w0.logical_seq + 10);
      await admin`UPDATE fact_snapshots SET synced_logical_seq = synced_logical_seq + 1`;
      await cached.upsertSnapshotBatch(snap("repo-w"), [mkFactNode("w-node")], []);
      expect((await cached.getWatermark())!.logical_seq).toBe(w0.logical_seq + 11); // stale cached value would be +10 (repo-w upsert invalidated)
      for (let i = 0; i < 70; i++) await cached.verifyWatermark({ overlay_epoch_uuid: "11111111-1111-1111-1111-111111111111", logical_seq: i });
      expect((cached as unknown as { wmCache: Map<string, unknown> }).wmCache.size).toBeLessThanOrEqual(64);
      await Bun.sleep(300);
      expect((await cached.getWatermark())!.logical_seq).toBeGreaterThanOrEqual(5);
    } finally { await admin.close(); await cached.close(); await live.close(); }
  });
});

describe("ENG-2 embedded bun:sqlite stores", () => {
  test("SqliteFactIndex: WAL+FK, write/read/search/blast/cross-repo/watermark, parameterised", () => {
    const path = join(mkTmp(), "fact.sqlite"), fx = new SqliteFactIndex(path);
    try {
      expect((fx.db.query("PRAGMA journal_mode").get() as { journal_mode: string }).journal_mode).toBe("wal");
      expect((fx.db.query("PRAGMA foreign_keys").get() as { foreign_keys: number }).foreign_keys).toBe(1);
      const cursor = { overlay_epoch_uuid: "e1", logical_seq: 4 };
      fx.upsertSnapshotBatch({ snapshot_id: "sa", repo_id: "repo-a", overlay_cursor: cursor }, [mkFactNode("a-handler", { summary_text: "update invoice status" })],
        [{ from_node_id: "a-handler", to_node_id: BOUNDARY, edge_kind: "IMPLEMENTS_SEAM", precision_tier: "SCHEMA_VERIFIED" }]);
      fx.upsertSnapshotBatch({ snapshot_id: "sb", repo_id: "repo-b", overlay_cursor: cursor }, [mkFactNode("b-consumer"), mkFactNode("b-lex")],
        [{ from_node_id: "b-consumer", to_node_id: BOUNDARY, edge_kind: "CONSUMES_BOUNDARY", precision_tier: "SCHEMA_VERIFIED" }, { from_node_id: "b-lex", to_node_id: BOUNDARY, edge_kind: "CONSUMES_BOUNDARY", precision_tier: "LEXICAL_CANDIDATE" },
          { from_node_id: "b-lex", to_node_id: "a-handler", edge_kind: "CALLS", precision_tier: "LEXICAL_CANDIDATE" }]);
      expect(fx.getNode("a-handler")!.repo_id).toBe("repo-a");
      expect(fx.getNode("x'; DROP TABLE sfi_nodes; --")).toBeNull();
      expect(fx.searchLexical("invoice")[0]!.logical_node_id).toBe("a-handler");
      expect(fx.searchSemanticVector(embedTextDeterministic("a-handler update invoice status"), 1)[0]!.logical_node_id).toBe("a-handler");
      expect(fx.getWatermark()).toEqual(cursor); expect(fx.verifyWatermark(cursor)).toEqual({ ok: true });
      expect(fx.verifyWatermark({ overlay_epoch_uuid: "e1", logical_seq: 9 }).ok).toBe(false);
      const r = fx.semanticBlastRadiusDetailed("a-handler");
      expect(r.dependents).toEqual([]); expect(r.lexical_candidates).toEqual([]);
      expect(r.cross_repo_dependents).toEqual([{ repo_id: "repo-b", node_id: "b-consumer", boundary_id: BOUNDARY, edge_kind: "CONSUMES_BOUNDARY", precision_tier: "SCHEMA_VERIFIED" }]);
      const lex = fx.semanticBlastRadiusDetailed("a-handler", 5, { includeLexical: true });
      expect(lex.lexical_candidates).toEqual([{ node_id: "b-lex", precision_tier: "LEXICAL_CANDIDATE" }]);
      expect(lex.cross_repo_dependents.map((c) => c.precision_tier)).toEqual(["SCHEMA_VERIFIED", "LEXICAL_CANDIDATE"]);
      fx.upsertSnapshotBatch({ snapshot_id: "sc", repo_id: "repo-c", overlay_cursor: cursor }, [mkFactNode("c-prod")], [{ from_node_id: "c-prod", to_node_id: "db:x/y", edge_kind: "IMPLEMENTS_SEAM", precision_tier: "LEXICAL_CANDIDATE" }]);
      fx.upsertSnapshotBatch({ snapshot_id: "sd", repo_id: "repo-d", overlay_cursor: cursor }, [mkFactNode("d-cons")], [{ from_node_id: "d-cons", to_node_id: "db:x/y", edge_kind: "CONSUMES_BOUNDARY", precision_tier: "RUNTIME_TRACE_VERIFIED" }]);
      expect(fx.semanticBlastRadiusDetailed("c-prod").cross_repo_dependents).toEqual([]);
      expect(fx.semanticBlastRadiusDetailed("c-prod", 5, { includeLexical: true }).cross_repo_dependents.map((c) => c.precision_tier)).toEqual(["LEXICAL_CANDIDATE"]);
    } finally { fx.close(); }
  });

  test("SqliteOverlayStore: pointer nodes + boundary-scoped taint leaves unrelated nodes FRESH; validates input", () => {
    const ov = new SqliteOverlayStore(join(mkTmp(), "overlay.sqlite"));
    try {
      expect((ov.db.query("PRAGMA journal_mode").get() as { journal_mode: string }).journal_mode).toBe("wal");
      const sha = shaHex("a");
      ov.ingestNode({ logical_node_id: BOUNDARY, repo_id: "repo-a", canonical_sha256: sha }, "t");
      for (const [id, repo, deps] of [["b-consumer", "repo-b", [BOUNDARY]], ["deploy:prod:billing-worker", "repo-b", [BOUNDARY]], ["b-caller", "repo-b", ["b-consumer"]], ["b-unrelated", "repo-b", []], ["c-unrelated", "repo-c", []]] as const) ov.ingestNode({ logical_node_id: id, repo_id: repo, canonical_sha256: sha, deps }, "t");
      expect(() => ov.taintBoundaryDependents("bogus", { sourceRepoId: "repo-a", reason: "r", actor: "a" })).toThrow(/INVALID_BOUNDARY_TAINT_REQUEST/);
      expect(ov.taintBoundaryDependents(BOUNDARY, { sourceRepoId: "repo-a", reason: "breaking", actor: "ci", deployPointers: ["deploy:prod:billing-worker"] })).toEqual(["b-caller", "b-consumer", "deploy:prod:billing-worker"]);
      expect(ov.getState("b-consumer")).toBe("TAINTED_PENDING_REVERIFY");
      for (const id of [BOUNDARY, "b-unrelated", "c-unrelated"]) expect(ov.getState(id)).toBe("FRESH");
    } finally { ov.close(); }
  });
});
