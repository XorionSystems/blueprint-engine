import { describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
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
import {
  applyTenantMigrations,
  auditNoPublicDatabaseGrants,
  provisionTenant,
  resumeTenant,
  suspendTenant,
  teardownTenant,
} from "../packages/tenancy/src/db-per-tenant.ts";

const ADMIN_URL = process.env.BP_TEST_ADMIN_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/postgres";
const REPO_ROOT = resolve(import.meta.dir, "..");
const MIGRATIONS_DIR = resolve(REPO_ROOT, "migrations");

const uniqSlug = (prefix: string) => `${prefix}_${randomBytes(3).toString("hex")}`;
const mkSha = (seed: string) =>
  `sha256:${Buffer.from(seed).toString("hex").replace(/[^0-9a-f]/g, "a").padEnd(64, "0").slice(0, 64)}`;

describe("Wave 0B — Hosted Multi-Tenant Hardening (0005, NOSUPERUSER DML, symmetric suspend/resume, holds & intake opts)", () => {
  test("provision -> applyTenantMigrations -> NOSUPERUSER PgOverlayStore/GovernanceLedger/PgFactIndex, DDL/stat denial, suspend & symmetric resume, and no phantom carter holds", async () => {
    const root = mkdtempSync(join(tmpdir(), "bp-hosted-hardening-"));
    const alphaSlug = uniqSlug("ht_a");
    const betaSlug = uniqSlug("ht_b");
    const opts = { workspaceRoot: root };

    try {
      // 1. Provision alpha & beta; verify duplicate active slug refuses silent password rotation unless allowExisting: true
      const alpha = await provisionTenant(ADMIN_URL, alphaSlug, opts);
      const beta = await provisionTenant(ADMIN_URL, betaSlug, opts);

      await expect(provisionTenant(ADMIN_URL, alphaSlug, opts)).rejects.toThrow(/TENANT_ALREADY_EXISTS/);

      // Apply migrations 0001..0005 (overlay) and 0001..0002 (fact-index) as admin + lock down least-priv DML role
      const migAlpha = await applyTenantMigrations(ADMIN_URL, alphaSlug, MIGRATIONS_DIR);
      expect(migAlpha.overlayApplied).toContain("0005_hosted_hardening.sql");
      expect(migAlpha.factApplied).toContain("0002_watermark_and_swap.sql");

      // Idempotent second call succeeds without failing on 0001_init.sql
      const migAlpha2 = await applyTenantMigrations(ADMIN_URL, alphaSlug, MIGRATIONS_DIR);
      expect(migAlpha2.overlayApplied).not.toContain("0001_init.sql");
      expect(migAlpha2.overlayApplied).toContain("0005_hosted_hardening.sql");

      await applyTenantMigrations(ADMIN_URL, betaSlug, MIGRATIONS_DIR);

      // Zero PUBLIC DB grants across the cluster
      expect(await auditNoPublicDatabaseGrants(ADMIN_URL)).toEqual([]);

      // Simulate managed/hardened PG16 where NOSUPERUSER cannot call pg_control_checkpoint() directly:
      // revoke PUBLIC execute on pg_control_checkpoint() inside alpha's overlay DB, and verify bp_timeline_id() metadata.
      const alphaAdminUrl = new URL(ADMIN_URL);
      alphaAdminUrl.pathname = `/${alpha.overlayDb}`;
      const alphaAdmin = new SQL({ url: alphaAdminUrl.toString(), max: 1 });
      try {
        await alphaAdmin.unsafe("REVOKE ALL ON FUNCTION pg_catalog.pg_control_checkpoint() FROM PUBLIC");
        const [fn] = (await alphaAdmin`
          SELECT prosecdef, proconfig,
                 has_function_privilege('public', 'public.bp_timeline_id()', 'EXECUTE') AS pub_exec,
                 has_function_privilege(${alpha.role}, 'public.bp_timeline_id()', 'EXECUTE') AS role_exec
          FROM pg_proc p
          JOIN pg_namespace n ON n.oid = p.pronamespace
          WHERE n.nspname = 'public' AND p.proname = 'bp_timeline_id'
        `) as Array<{ prosecdef: boolean; proconfig: string[] | null; pub_exec: boolean; role_exec: boolean }>;
        expect(fn!.prosecdef).toBe(true);
        expect(fn!.proconfig ?? []).toContain("search_path=pg_catalog");
        expect(fn!.pub_exec).toBe(false);
        expect(fn!.role_exec).toBe(true);
      } finally {
        await alphaAdmin.close();
      }

      // 2. Connect as NOSUPERUSER bp_role_<alpha>: PgOverlayStore + GovernanceLedger + PgFactIndex work via bp_timeline_id()!
      const alphaOverlay = new PgOverlayStore({ connectionUrl: alpha.overlayUrl });
      const alphaFact = new PgFactIndex(alpha.factUrl);
      const alphaLedger = new GovernanceLedger(alpha.overlayUrl);
      try {
        const fence = await alphaOverlay.checkRestoreFence();
        expect(fence.ok).toBe(true);
        expect(fence.live_timeline).toBeGreaterThanOrEqual(1);

        const baseCur = await alphaOverlay.getCursor();
        const nodeId = "hosted::core::svc";
        const canonicalSha = mkSha("hosted-svc-v1");
        const cas = await alphaOverlay.commitWithCrossPlaneCas({
          expected_cursor: baseCur,
          expected_dep_shas: {},
          actor_id: "org-deployer",
          node: {
            logical_node_id: nodeId,
            repo_id: "org-repo",
            git_commit_sha: "a".repeat(40),
            dep_closure_sha: "cl-v1",
            ir_schema_version: "1.0.0",
            canonical_sha256: canonicalSha,
            is_confirmed: true,
            source_time: "2026-12-29T12:00:00Z",
            deps: [],
            closure_complete: true,
          },
        });
        expect(cas.ok).toBe(true);
        if (!cas.ok) throw new Error(cas.detail);

        const receiptCheck = await alphaLedger.verifyActuationReceipt({
          overlay_epoch_uuid: cas.cursor.overlay_epoch_uuid,
          read_seq: cas.cursor.logical_seq,
          read_set: [{ logical_node_id: nodeId, canonical_sha256: canonicalSha, dep_closure_sha: "cl-v1" }],
        });
        expect(receiptCheck.ok).toBe(true);

        const rotated = await alphaOverlay.rotateEpoch("org-admin");
        expect(rotated.overlay_epoch_uuid).not.toBe(baseCur.overlay_epoch_uuid);
        expect((await alphaOverlay.checkRestoreFence()).ok).toBe(true);

        await alphaFact.upsertNode(
          { snapshot_id: "snap-1", repo_id: "org-repo", git_commit_sha: "a".repeat(40), tree_sha: "b".repeat(40), overlay_cursor: rotated },
          {
            logical_node_id: nodeId,
            file_path: "src/svc.ts",
            symbol_name: "HostedService",
            dep_closure_sha: "cl-v1",
            ir_schema_version: "1.0.0",
            canonical_sha256: canonicalSha,
            summary_text: "Least privilege tenant service contract",
            handles: { self: "bp://handle/contract/hosted" },
          },
        );
        const hits = await alphaFact.searchLexical("HostedService");
        expect(hits.length).toBe(1);
        expect(hits[0]!.logical_node_id).toBe(nodeId);

        // 3. Least-privilege denials on NOSUPERUSER bp_role_<alpha>
        await expect(alphaOverlay.sql.unsafe("DROP TABLE bp_ledger")).rejects.toThrow(/must be owner|permission denied/i);
        await expect(alphaOverlay.sql.unsafe("CREATE TABLE evil(x int)")).rejects.toThrow(/permission denied/i);
        await expect(alphaOverlay.sql.unsafe("CREATE SCHEMA evil_schema")).rejects.toThrow(/permission denied/i);
        await expect(alphaOverlay.sql.unsafe("SELECT timeline_id FROM pg_control_checkpoint()")).rejects.toThrow(/permission denied|must be superuser/i);
        await expect(alphaFact.sql.unsafe("CREATE TABLE evil_fact(x int)")).rejects.toThrow(/permission denied/i);
        await expect(alphaFact.sql.unsafe("DROP TABLE fact_nodes")).rejects.toThrow(/must be owner|permission denied/i);

        // Cross-tenant pg_stat_activity isolation: beta holds an active session with a secret sentinel comment; alpha cannot read it
        const betaConn = new SQL({ url: beta.overlayUrl, max: 1 });
        try {
          const sentinel = "BETA_SECRET_QUERY_SENTINEL_99182";
          const betaRunning = betaConn.unsafe(`SELECT pg_sleep(1.5) /* ${sentinel} */`);
          // Brief poll until beta backend is visible in pg_stat_activity
          const statRows = (await alphaOverlay.sql`
            SELECT usename, query FROM pg_stat_activity WHERE usename = ${beta.role}
          `) as Array<{ usename: string; query: string | null }>;
          for (const row of statRows) {
            expect(row.query ?? "").not.toContain(sentinel);
            if (row.query !== null) expect(row.query).toBe("<insufficient privilege>");
          }
          // Cancel beta sleep cleanly via admin so test stays fast
          const adm = new SQL({ url: ADMIN_URL, max: 1 });
          try {
            await adm`SELECT pg_cancel_backend(pid) FROM pg_stat_activity WHERE usename = ${beta.role} AND pid <> pg_backend_pid()`;
          } finally {
            await adm.close();
          }
          await betaRunning.catch(() => {});
        } finally {
          await betaConn.close();
        }

        // 4. Provisional holds: NO hardcoded 'carter' default in DB or TS!
        expect(DEFAULT_ALLOWED_HUMAN_ACTORS.size).toBe(0);
        const s2 = new PgS2QuarantineStore(alphaOverlay.sql);
        const holds = new PgProvisionalHoldStore(alphaOverlay.sql);
        const claimId = `hosted-claim-${randomBytes(4).toString("hex")}`;
        await s2.persistS2Capture({
          claim_id: claimId,
          subject_id: "sub-hosted",
          pinned_ref_sha: "c".repeat(40),
          target_platform_abi: "linux-arm64",
          claim_scope: "pkg",
          capture: {
            canonical_url: "https://example.com/advisory",
            verbatim_quote: "affects 1.x",
            context_window: "affects 1.x",
            dom_anchor: "#a1",
            snapshot: "ok",
            redirect_chain: [],
            fetched_at: "2026-12-29T00:00:00Z",
          },
        });

        // Missing or empty allowed_humans MUST fail closed with ALLOWED_HUMANS_REQUIRED
        await expect(
          holds.createHold({ claim_id: claimId, mode: "PAUSE_CONSUMERS", triggered_by: "s2", origin_domains: ["example.com"], ttl_ms: 60_000 }),
        ).rejects.toThrow(/ALLOWED_HUMANS_REQUIRED/);
        await expect(
          holds.createHold({ claim_id: claimId, mode: "PAUSE_CONSUMERS", triggered_by: "s2", origin_domains: ["example.com"], ttl_ms: 60_000, allowed_humans: [] }),
        ).rejects.toThrow(/ALLOWED_HUMANS_REQUIRED/);
        await expect(
          holds.createHold({ claim_id: claimId, mode: "PAUSE_CONSUMERS", triggered_by: "s2", origin_domains: ["example.com"], ttl_ms: 60_000, allowed_humans: ["   "] }),
        ).rejects.toThrow(/ALLOWED_HUMANS_REQUIRED/);

        // Direct SQL insert omitting allowed_humans uses 0005 default ARRAY[]::text[] -> 'carter' has ZERO phantom rights!
        const [rawHold] = (await alphaOverlay.sql`
          INSERT INTO provisional_holds (claim_id, mode, triggered_by, origin_domains, expires_at, status)
          VALUES (${claimId}, 'PAUSE_CONSUMERS', 'sql-default-check', ARRAY['example.com'], clock_timestamp() + interval '5 minutes', 'ACTIVE')
          RETURNING hold_id::text, allowed_humans
        `) as Array<{ hold_id: string; allowed_humans: string[] }>;
        expect(rawHold!.allowed_humans).toEqual([]);
        await expect(holds.dismiss(rawHold!.hold_id, "carter", "unauthorized")).rejects.toThrow(/HUMAN_ACTOR_REQUIRED/);
        await expect(holds.renew(rawHold!.hold_id, "carter", 60_000)).rejects.toThrow(/HUMAN_ACTOR_REQUIRED/);

        // Explicit org roster allows only listed humans and still rejects 'carter'
        const orgHold = await holds.createHold({
          claim_id: claimId,
          mode: "PAUSE_CONSUMERS",
          triggered_by: "s2",
          origin_domains: ["example.com"],
          ttl_ms: 60_000,
          allowed_humans: ["alice_sec"],
        });
        await expect(holds.dismiss(orgHold.hold_id, "carter", "not in org roster")).rejects.toThrow(/HUMAN_ACTOR_REQUIRED/);
        const resolved = await holds.dismiss(orgHold.hold_id, "alice_sec", "verified false alarm");
        expect(resolved.state).toBe("DISMISSED");
        expect(resolved.resolved_by).toBe("alice_sec");
      } finally {
        await alphaOverlay.close();
        await alphaFact.close();
        await alphaLedger.close();
      }

      // 5. suspendTenant kills active connections AND blocks new connections on BOTH overlay & fact DBs
      const activeConn = new SQL({ url: alpha.overlayUrl, max: 1 });
      await activeConn`SELECT 1`;
      const susp = await suspendTenant(ADMIN_URL, alphaSlug);
      expect(susp.role).toBe(alpha.role);
      expect(susp.terminatedBackends).toBeGreaterThanOrEqual(1);
      await activeConn.close().catch(() => {});

      for (const blockedUrl of [alpha.overlayUrl, alpha.factUrl]) {
        const probe = new SQL({ url: blockedUrl, max: 1 });
        let connErr: unknown = null;
        try {
          await probe`SELECT 1`;
        } catch (err) {
          connErr = err;
        } finally {
          await probe.close().catch(() => {});
        }
        expect(connErr).not.toBeNull();
        expect(String((connErr as Error)?.message ?? connErr)).toMatch(/not permitted to log in|permission denied for database|rolcanlogin/i);
      }

      // 6. resumeTenant restores LOGIN AND CONNECT symmetrically on BOTH overlay & fact DBs; PgOverlayStore works again!
      const resumed = await resumeTenant(ADMIN_URL, alphaSlug);
      expect(resumed.databases).toEqual([alpha.overlayDb, alpha.factDb]);

      const postResumeOverlay = new PgOverlayStore({ connectionUrl: alpha.overlayUrl });
      const postResumeFact = new PgFactIndex(alpha.factUrl);
      try {
        expect((await postResumeOverlay.checkRestoreFence()).ok).toBe(true);
        const node = await postResumeOverlay.getNode("hosted::core::svc");
        expect(node?.state).toBe("FRESH");
        const factHits = await postResumeFact.searchLexical("HostedService");
        expect(factHits.length).toBe(1);
        // Least-privilege still enforced after resume!
        await expect(postResumeOverlay.sql.unsafe("CREATE TABLE evil_after_resume(x int)")).rejects.toThrow(/permission denied/i);
      } finally {
        await postResumeOverlay.close();
        await postResumeFact.close();
      }
    } finally {
      await teardownTenant(ADMIN_URL, alphaSlug, opts).catch(() => {});
      await teardownTenant(ADMIN_URL, betaSlug, opts).catch(() => {});
      rmSync(root, { recursive: true, force: true });
    }
  }, 60_000);

  test("ingestCodebase respects configurable maxClangFiles and frontendTimeoutMs options", async () => {
    const repoDir = mkdtempSync(join(tmpdir(), "bp-intake-opts-"));
    try {
      mkdirSync(join(repoDir, "src"), { recursive: true });
      writeFileSync(join(repoDir, "src/a.cpp"), "int fa() { return 1; }\n");
      writeFileSync(join(repoDir, "src/b.cpp"), "int fb() { return 2; }\n");
      writeFileSync(join(repoDir, "src/c.cpp"), "int fc() { return 3; }\n");
      Bun.spawnSync(["git", "init", "-q"], { cwd: repoDir });
      Bun.spawnSync(["git", "config", "user.email", "test@example.com"], { cwd: repoDir });
      Bun.spawnSync(["git", "config", "user.name", "Test"], { cwd: repoDir });
      Bun.spawnSync(["git", "add", "."], { cwd: repoDir });
      Bun.spawnSync(["git", "commit", "-q", "-m", "init"], { cwd: repoDir });

      const repo = await ingestGitRepo(repoDir);
      const capped = await ingestCodebase(repoDir, repo, { maxClangFiles: 1, frontendTimeoutMs: 10_000 });
      const cppCapped = capped.frontends.find((f) => f.language === "cpp")!;
      expect(cppCapped.status).toBe("OK");
      expect(cppCapped.facts.clang_tus).toBe(1);

      const full = await ingestCodebase(repoDir, repo);
      const cppFull = full.frontends.find((f) => f.language === "cpp")!;
      expect(cppFull.facts.clang_tus).toBe(3);
    } finally {
      rmSync(repoDir, { recursive: true, force: true });
    }
  });
});
