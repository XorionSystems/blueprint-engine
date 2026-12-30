import { describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { SQL } from "bun";
import { PgFactIndex } from "../packages/fact-index/src/pg-fact-index.ts";
import { GovernanceLedger } from "../packages/governance/src/kernel.ts";
import { DEFAULT_ALLOWED_HUMAN_ACTORS, PgProvisionalHoldStore } from "../packages/grounding/src/provisional-holds.ts";
import { PgS2QuarantineStore } from "../packages/grounding/src/s2-exa-broker.ts";
import { ingestCodebase } from "../packages/ingest/src/codebase-intake.ts";
import { ingestGitRepo } from "../packages/ingest/src/repo-intake.ts";
import { PgOverlayStore } from "../packages/overlay/src/pg-store.ts";
import { applyTenantMigrations, auditNoPublicDatabaseGrants, provisionTenant, resumeTenant, suspendTenant, teardownTenant } from "../packages/tenancy/src/db-per-tenant.ts";
import { ADMIN_URL, REPO_ROOT, gitCommitRepo, mkFactNode, mkNode, mkSha } from "./_pg-helpers.ts";

const MIGRATIONS_DIR = resolve(REPO_ROOT, "migrations");
const uniqSlug = (prefix: string) => `${prefix}_${randomBytes(3).toString("hex")}`;

describe("Wave 0B — Hosted Multi-Tenant Hardening (0005, NOSUPERUSER DML, symmetric suspend/resume, holds & intake opts)", () => {
  test("provision -> applyTenantMigrations -> NOSUPERUSER PgOverlayStore/GovernanceLedger/PgFactIndex, DDL/stat denial, suspend & symmetric resume, and no phantom carter holds", async () => {
    const root = mkdtempSync(join(tmpdir(), "bp-hosted-hardening-")), alphaSlug = uniqSlug("ht_a"), betaSlug = uniqSlug("ht_b"), opts = { workspaceRoot: root };
    try {
      const alpha = await provisionTenant(ADMIN_URL, alphaSlug, opts), beta = await provisionTenant(ADMIN_URL, betaSlug, opts);
      await expect(provisionTenant(ADMIN_URL, alphaSlug, opts)).rejects.toThrow(/TENANT_ALREADY_EXISTS/);

      const migAlpha = await applyTenantMigrations(ADMIN_URL, alphaSlug, MIGRATIONS_DIR);
      expect(migAlpha.overlayApplied).toContain("0005_hosted_hardening.sql"); expect(migAlpha.factApplied).toContain("0002_watermark_and_swap.sql");
      const migAlpha2 = await applyTenantMigrations(ADMIN_URL, alphaSlug, MIGRATIONS_DIR);
      expect(migAlpha2.overlayApplied).not.toContain("0001_init.sql"); expect(migAlpha2.overlayApplied).toContain("0005_hosted_hardening.sql");
      await applyTenantMigrations(ADMIN_URL, betaSlug, MIGRATIONS_DIR);
      expect(await auditNoPublicDatabaseGrants(ADMIN_URL)).toEqual([]);

      const alphaAdminUrl = new URL(ADMIN_URL); alphaAdminUrl.pathname = `/${alpha.overlayDb}`;
      const alphaAdmin = new SQL({ url: alphaAdminUrl.toString(), max: 1 });
      try {
        await alphaAdmin.unsafe("REVOKE ALL ON FUNCTION pg_catalog.pg_control_checkpoint() FROM PUBLIC");
        const [fn] = (await alphaAdmin`SELECT prosecdef, proconfig, has_function_privilege('public', 'public.bp_timeline_id()', 'EXECUTE') AS pub_exec, has_function_privilege(${alpha.role}, 'public.bp_timeline_id()', 'EXECUTE') AS role_exec FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname = 'bp_timeline_id'`) as Array<{ prosecdef: boolean; proconfig: string[] | null; pub_exec: boolean; role_exec: boolean }>;
        expect(fn!.prosecdef).toBe(true); expect(fn!.proconfig ?? []).toContain("search_path=pg_catalog"); expect(fn!.pub_exec).toBe(false); expect(fn!.role_exec).toBe(true);
      } finally { await alphaAdmin.close(); }

      const alphaOverlay = new PgOverlayStore({ connectionUrl: alpha.overlayUrl }), alphaFact = new PgFactIndex(alpha.factUrl), alphaLedger = new GovernanceLedger(alpha.overlayUrl);
      try {
        const fence = await alphaOverlay.checkRestoreFence();
        expect(fence.ok).toBe(true); expect(fence.live_timeline).toBeGreaterThanOrEqual(1);
        const baseCur = await alphaOverlay.getCursor(), nodeId = "hosted::core::svc", canonicalSha = mkSha("hosted-svc-v1");
        const cas = await alphaOverlay.commitWithCrossPlaneCas({ expected_cursor: baseCur, expected_dep_shas: {}, actor_id: "org-deployer", node: mkNode(nodeId, { repo_id: "org-repo", git_commit_sha: "a".repeat(40), dep_closure_sha: "cl-v1", canonical_sha256: canonicalSha }) });
        expect(cas.ok).toBe(true); if (!cas.ok) throw new Error(cas.detail);
        expect((await alphaLedger.verifyActuationReceipt({ overlay_epoch_uuid: cas.cursor.overlay_epoch_uuid, read_seq: cas.cursor.logical_seq, read_set: [{ logical_node_id: nodeId, canonical_sha256: canonicalSha, dep_closure_sha: "cl-v1" }] })).ok).toBe(true);

        const rotated = await alphaOverlay.rotateEpoch("org-admin");
        expect(rotated.overlay_epoch_uuid).not.toBe(baseCur.overlay_epoch_uuid); expect((await alphaOverlay.checkRestoreFence()).ok).toBe(true);
        await alphaFact.upsertNode({ snapshot_id: "snap-1", repo_id: "org-repo", git_commit_sha: "a".repeat(40), tree_sha: "b".repeat(40), overlay_cursor: rotated }, mkFactNode(nodeId, { file_path: "src/svc.ts", symbol_name: "HostedService", dep_closure_sha: "cl-v1", canonical_sha256: canonicalSha, summary_text: "Least privilege tenant service contract", handles: { self: "bp://handle/contract/hosted" } }));
        const hits = await alphaFact.searchLexical("HostedService");
        expect(hits.length).toBe(1); expect(hits[0]!.logical_node_id).toBe(nodeId);

        for (const [sqlObj, stmt, errRe] of [
          [alphaOverlay.sql, "DROP TABLE bp_ledger", /must be owner|permission denied/i],
          [alphaOverlay.sql, "CREATE TABLE evil(x int)", /permission denied/i],
          [alphaOverlay.sql, "CREATE SCHEMA evil_schema", /permission denied/i],
          [alphaOverlay.sql, "SELECT timeline_id FROM pg_control_checkpoint()", /permission denied|must be superuser/i],
          [alphaFact.sql, "CREATE TABLE evil_fact(x int)", /permission denied/i],
          [alphaFact.sql, "DROP TABLE fact_nodes", /must be owner|permission denied/i],
        ] as const) await expect(sqlObj.unsafe(stmt)).rejects.toThrow(errRe);

        const betaConn = new SQL({ url: beta.overlayUrl, max: 1 });
        try {
          const sentinel = "BETA_SECRET_QUERY_SENTINEL_99182", betaRunning = betaConn.unsafe(`SELECT pg_sleep(1.5) /* ${sentinel} */`);
          const statRows = (await alphaOverlay.sql`SELECT usename, query FROM pg_stat_activity WHERE usename = ${beta.role}`) as Array<{ usename: string; query: string | null }>;
          for (const row of statRows) { expect(row.query ?? "").not.toContain(sentinel); if (row.query !== null) expect(row.query).toBe("<insufficient privilege>"); }
          const adm = new SQL({ url: ADMIN_URL, max: 1 });
          try { await adm`SELECT pg_cancel_backend(pid) FROM pg_stat_activity WHERE usename = ${beta.role} AND pid <> pg_backend_pid()`; } finally { await adm.close(); }
          await betaRunning.catch(() => {});
        } finally { await betaConn.close(); }

        expect(DEFAULT_ALLOWED_HUMAN_ACTORS.size).toBe(0);
        const s2 = new PgS2QuarantineStore(alphaOverlay.sql), holds = new PgProvisionalHoldStore(alphaOverlay.sql), claimId = `hosted-claim-${randomBytes(4).toString("hex")}`;
        await s2.persistS2Capture({ claim_id: claimId, subject_id: "sub-hosted", pinned_ref_sha: "c".repeat(40), target_platform_abi: "linux-arm64", claim_scope: "pkg", capture: { canonical_url: "https://example.com/advisory", verbatim_quote: "affects 1.x", context_window: "affects 1.x", dom_anchor: "#a1", snapshot: "ok", redirect_chain: [], fetched_at: "2026-12-29T00:00:00Z" } });
        for (const ah of [undefined, [], ["   "]]) await expect(holds.createHold({ claim_id: claimId, mode: "PAUSE_CONSUMERS", triggered_by: "s2", origin_domains: ["example.com"], ttl_ms: 60_000, ...(ah !== undefined ? { allowed_humans: ah } : {}) })).rejects.toThrow(/ALLOWED_HUMANS_REQUIRED/);

        const [rawHold] = (await alphaOverlay.sql`INSERT INTO provisional_holds (claim_id, mode, triggered_by, origin_domains, expires_at, status) VALUES (${claimId}, 'PAUSE_CONSUMERS', 'sql-default-check', ARRAY['example.com'], clock_timestamp() + interval '5 minutes', 'ACTIVE') RETURNING hold_id::text, allowed_humans`) as Array<{ hold_id: string; allowed_humans: string[] }>;
        expect(rawHold!.allowed_humans).toEqual([]);
        await expect(holds.dismiss(rawHold!.hold_id, "carter", "unauthorized")).rejects.toThrow(/HUMAN_ACTOR_REQUIRED/);
        await expect(holds.renew(rawHold!.hold_id, "carter", 60_000)).rejects.toThrow(/HUMAN_ACTOR_REQUIRED/);

        const orgHold = await holds.createHold({ claim_id: claimId, mode: "PAUSE_CONSUMERS", triggered_by: "s2", origin_domains: ["example.com"], ttl_ms: 60_000, allowed_humans: ["alice_sec"] });
        await expect(holds.dismiss(orgHold.hold_id, "carter", "not in org roster")).rejects.toThrow(/HUMAN_ACTOR_REQUIRED/);
        const resolved = await holds.dismiss(orgHold.hold_id, "alice_sec", "verified false alarm");
        expect(resolved.state).toBe("DISMISSED"); expect(resolved.resolved_by).toBe("alice_sec");
      } finally { await alphaOverlay.close(); await alphaFact.close(); await alphaLedger.close(); }

      const activeConn = new SQL({ url: alpha.overlayUrl, max: 1 });
      await activeConn`SELECT 1`;
      const susp = await suspendTenant(ADMIN_URL, alphaSlug);
      expect(susp.role).toBe(alpha.role); expect(susp.terminatedBackends).toBeGreaterThanOrEqual(1);
      await activeConn.close().catch(() => {});

      for (const blockedUrl of [alpha.overlayUrl, alpha.factUrl]) {
        const probe = new SQL({ url: blockedUrl, max: 1 }); let err: unknown = null;
        try { await probe`SELECT 1`; } catch (e) { err = e; } finally { await probe.close().catch(() => {}); }
        expect(err).not.toBeNull(); expect(String((err as Error)?.message ?? err)).toMatch(/not permitted to log in|permission denied for database|rolcanlogin/i);
      }

      expect((await resumeTenant(ADMIN_URL, alphaSlug)).databases).toEqual([alpha.overlayDb, alpha.factDb]);
      const postOv = new PgOverlayStore({ connectionUrl: alpha.overlayUrl }), postFi = new PgFactIndex(alpha.factUrl);
      try {
        expect((await postOv.checkRestoreFence()).ok).toBe(true);
        expect((await postOv.getNode("hosted::core::svc"))?.state).toBe("FRESH");
        expect((await postFi.searchLexical("HostedService")).length).toBe(1);
        await expect(postOv.sql.unsafe("CREATE TABLE evil_after_resume(x int)")).rejects.toThrow(/permission denied/i);
      } finally { await postOv.close(); await postFi.close(); }
    } finally {
      await teardownTenant(ADMIN_URL, alphaSlug, opts).catch(() => {});
      await teardownTenant(ADMIN_URL, betaSlug, opts).catch(() => {});
      rmSync(root, { recursive: true, force: true });
    }
  }, 60_000);

  test("ingestCodebase respects configurable maxClangFiles and frontendTimeoutMs options", async () => {
    const repoDir = mkdtempSync(join(tmpdir(), "bp-intake-opts-"));
    try {
      gitCommitRepo(repoDir, { "src/a.cpp": "int fa() { return 1; }\n", "src/b.cpp": "int fb() { return 2; }\n", "src/c.cpp": "int fc() { return 3; }\n" });
      const repo = await ingestGitRepo(repoDir);
      const cppCapped = (await ingestCodebase(repoDir, repo, { maxClangFiles: 1, frontendTimeoutMs: 10_000 })).frontends.find((f) => f.language === "cpp")!;
      expect(cppCapped.status).toBe("OK"); expect(cppCapped.facts.clang_tus).toBe(1);
      expect((await ingestCodebase(repoDir, repo)).frontends.find((f) => f.language === "cpp")!.facts.clang_tus).toBe(3);
    } finally { rmSync(repoDir, { recursive: true, force: true }); }
  });
});
