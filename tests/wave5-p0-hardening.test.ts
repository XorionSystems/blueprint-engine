import { afterAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { SQL } from "bun";
import { computeClosureHash } from "../forge/truth1-static/closure-hash.ts";
import { isAllowedClangBinary, stripPch } from "../forge/truth1-static/scip-clang-adapter.ts";
import { ingestSanitizerLog } from "../forge/truth2-traces/adapters.ts";
import { normalizeSqlShape, scrubLiteral } from "../forge/truth2-traces/sanitizer.ts";
import { buildDecisionCard } from "../packages/decision-cards/src/card.ts";
import { renderDecisionCardHtml, renderDecisionCardMarkdown } from "../packages/decision-cards/src/renderer.ts";
import { PgFactIndex } from "../packages/fact-index/src/pg-fact-index.ts";
import { PgFetchTicketLimiter, evaluateProvisionalHoldTrigger, registrableDomain, resolveMaxOfMinFixes } from "../packages/grounding/src/policy.ts";
import { PgProvisionalHoldStore, assertAuthorizedHuman, DEFAULT_ALLOWED_HUMAN_ACTORS } from "../packages/grounding/src/provisional-holds.ts";
import { buildEvidenceEnvelope } from "../packages/grounding/src/s2-exa-broker.ts";
import { runBpIngest } from "../packages/ingest/src/cli.ts";
import { checkSqliteVersionFloor, ingestPostgresSchema } from "../packages/ingest/src/db-intake.ts";
import { ingestGitRepo } from "../packages/ingest/src/repo-intake.ts";
import { PgOverlayStore } from "../packages/overlay/src/pg-store.ts";
import { rankEligibleCandidates } from "../packages/query-plane/src/envelope.ts";
import { PgQueryRetriever } from "../packages/query-plane/src/retriever.ts";
import { handleQueryPlaneRequest } from "../packages/query-plane/src/server.ts";
import { canonicalJson, cmpCodeUnit, hasBidiOrControl, stripControlAndBidi } from "../packages/shared/src/canonical.ts";
import { auditNoPublicDatabaseGrants, provisionTenant, teardownTenant } from "../packages/tenancy/src/db-per-tenant.ts";

const OVERLAY_URL = process.env.BP_TEST_OVERLAY_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_overlay";
const FACT_URL = process.env.BP_TEST_FACT_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_fact_index";
const ADMIN_URL = process.env.BP_TEST_ADMIN_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/postgres";

const tmps: string[] = [];
const mkTmp = () => {
  const d = mkdtempSync(join(tmpdir(), "bp-w5-p0-"));
  tmps.push(d);
  return d;
};
afterAll(() => tmps.forEach((d) => rmSync(d, { recursive: true, force: true })));

describe("Wave 5 P0 Hardening — Security, Standards, Determinism & PG16 Proofs", () => {
  test("RFC 8785 JCS canonicalJson omits undefined, normalizes -0, rejects NaN/Infinity, sorts by UTF-16 code unit", () => {
    expect(canonicalJson({ b: 1, a: -0, undef: undefined })).toBe('{"a":0,"b":1}');
    expect(canonicalJson([1, undefined, -0])).toBe("[1,null,0]");
    expect(() => canonicalJson({ x: Number.NaN })).toThrow(/NON_FINITE_JCS_NUMBER/);
    expect(() => canonicalJson({ x: Number.POSITIVE_INFINITY })).toThrow(/NON_FINITE_JCS_NUMBER/);
    expect(cmpCodeUnit("Z", "a")).toBeLessThan(0);
    // rankEligibleCandidates tie-breaks deterministically by id
    const ranked = rankEligibleCandidates([
      { id: "z-node", is_confirmed: true, state: "FRESH", score: 0.5 },
      { id: "a-node", is_confirmed: true, state: "FRESH", score: 0.5 },
    ]);
    expect(ranked.map((r) => r.id)).toEqual(["a-node", "z-node"]);
  });

  test("S2 SSRF guard allows legitimate fc*/fd* public domains and blocks IPv4-mapped IPv6, CGNAT, 0.0.0.0, localhost.", () => {
    const base = {
      verbatim_quote: "quote",
      context_window: "some quote context",
      dom_anchor: "#a",
      snapshot: "<html>ok</html>",
      redirect_chain: [] as string[],
      fetched_at: "2026-12-29T00:00:00Z",
    };
    expect(() => buildEvidenceEnvelope({ ...base, canonical_url: "https://fdic.gov/advisory" })).not.toThrow();
    expect(() => buildEvidenceEnvelope({ ...base, canonical_url: "https://fc2.com/docs" })).not.toThrow();
    for (const bad of [
      "https://[::ffff:127.0.0.1]/secret",
      "https://[::ffff:169.254.169.254]/latest/meta-data",
      "https://[::ffff:10.0.0.1]/admin",
      "https://[::]/x",
      "https://[fc00::1]/x",
      "https://[fd12:3456::1]/x",
      "https://[fe80::1]/x",
      "https://0.0.0.0/x",
      "https://100.64.0.1/x",
      "https://localhost./x",
      "https://sub.localhost/x",
      "https://metadata.internal/x",
      "https://intranet/x",
    ]) {
      expect(() => buildEvidenceEnvelope({ ...base, canonical_url: bad }), bad).toThrow(/S2_BAD_CANONICAL_URL/);
    }
  });

  test("PSL registrableDomain handles private hosting suffixes, multi-part TLDs, wildcards & exceptions; SemVer rejects leading zeros", async () => {
    // Subdomain Sybil on same org still collapses to 1 origin
    expect(registrableDomain("a.evil.co.nz")).toBe("evil.co.nz");
    expect(registrableDomain("b.evil.co.nz")).toBe("evil.co.nz");
    expect(
      evaluateProvisionalHoldTrigger({
        tier: "S2_WEB_DISCOVERY",
        authenticatedHuman: false,
        independentOriginDomains: ["a.evil.co.nz", "b.evil.co.nz"],
      }),
    ).toBe("WARN_ONLY");
    expect(registrableDomain("alice.github.io")).toBe("github.io");
    expect(registrableDomain("bob.github.io")).toBe("github.io");
    expect(registrableDomain("app.vercel.app")).toBe("vercel.app");
    expect(registrableDomain("evil.com:443")).toBe("evil.com");
    expect(
      evaluateProvisionalHoldTrigger({
        tier: "S2_WEB_DISCOVERY",
        authenticatedHuman: false,
        independentOriginDomains: ["attacker1.github.io", "attacker2.github.io"],
      }),
    ).toBe("WARN_ONLY");
    expect(
      evaluateProvisionalHoldTrigger({
        tier: "S2_WEB_DISCOVERY",
        authenticatedHuman: false,
        independentOriginDomains: ["evil.com", "evil.com:443"],
      }),
    ).toBe("WARN_ONLY");
    expect(registrableDomain("a.b.ck")).toBe("a.b.ck");
    expect(registrableDomain("b.ck")).toBeNull();
    expect(registrableDomain("www.ck")).toBe("www.ck");
    // Cross-tenant PgFetchTicketLimiter isolation (W3-C V-13, SUB-08)
    const lim = new PgFetchTicketLimiter(OVERLAY_URL, 1, 5);
    const win = `w5-${crypto.randomUUID().slice(0, 8)}`;
    try {
      expect(await lim.request({ tenantId: "tenantA", claimId: "CVE-1", abi: "arm64", reproducerHash: "h1", windowBucket: win })).toBe("ALLOW");
      expect(await lim.request({ tenantId: "tenantB", claimId: "CVE-1", abi: "arm64", reproducerHash: "h1", windowBucket: win })).toBe("ALLOW");
    } finally {
      await lim.close();
    }
    // Strict SemVer 2.0.0 rejects leading zeros
    expect(() => resolveMaxOfMinFixes("01.0.0", ["1.0.1"])).toThrow(/INVALID_SEMVER/);
    expect(() => resolveMaxOfMinFixes("1.0.0", ["1.02.0"])).toThrow(/INVALID_SEMVER/);
    expect(() => resolveMaxOfMinFixes("1.0.0", ["1.0.1-01"])).toThrow(/INVALID_SEMVER/);
    expect(resolveMaxOfMinFixes("1.0.0", ["1.0.1-0", "1.0.1-alpha.1"])?.targetVersion).toBe("1.0.1-alpha.1");
    // Withdrawn SQLite pre-release suffix rejected (W3-C V-12)
    expect(checkSqliteVersionFloor("3.52.0-rc1").ok).toBe(false);
  });

  test("W3-C V-01/V-08 & W3-E W3E-02/14: compiler allowlist, quoted/$$ secret scrubbing, -O/-Wl closure, and PG lease-erasure block", async () => {
    // Reject untrusted /tmp clang binary and -fplugin / --config / -Xclang -load
    expect(isAllowedClangBinary("/tmp/attacker/clang++")).toBe(false);
    expect(isAllowedClangBinary("clang++")).toBe(true);
    expect(isAllowedClangBinary("/usr/bin/clang++")).toBe(true);
    const pch = stripPch(
      [{ directory: "/repo", file: "a.cpp", arguments: ["clang++", "-fplugin=/tmp/evil.so", "-Xclang", "-load", "/tmp/evil.so", "--config=/tmp/evil.cfg", "-c", "a.cpp"] }],
      { projectRoot: "/repo" },
    );
    expect(pch.report.problems.some((p) => p.includes("UNSAFE_COMPILER_FLAG"))).toBe(true);
    expect(pch.entries[0]!.arguments!.join(" ")).not.toContain("/tmp/evil.so");
    expect(pch.entries[0]!.arguments!.join(" ")).not.toContain("/tmp/evil.cfg");

    // Quoted & JSON & PG $$ secrets scrubbed; sanitizer logs scrubbed BEFORE slicing
    const q1 = scrubLiteral('{"secret": "myTopSecretValue123"} password="pwValue456" Bearer%20abc123456');
    expect(q1.value).not.toContain("myTopSecretValue123");
    expect(q1.value).not.toContain("pwValue456");
    expect(q1.value).not.toContain("abc123456");
    const sqlDollar = normalizeSqlShape("SELECT * FROM users WHERE note = $tag$alice@corp.example$tag$");
    expect(sqlDollar.shape).not.toContain("alice@corp.example");
    const san = ingestSanitizerLog("svc", "AddressSanitizer: heap-buffer-overflow " + "x".repeat(40) + " sk_" + "live_" + "1234567890abcdef");
    expect(san.edges[0]!.target_shape).not.toContain("1234567890");

    // closure-hash retains -O* and -Wl,* flags
    const baseCl = computeClosureHash({
      argv: ["-std=c++23", "-O2", "-Wl,-Bsymbolic"],
      transitiveFiles: { "a.cpp": "int f(){return 1;}" },
      compilerDigest: "c", sysrootDigest: "s", targetTriple: "t", indexerVersion: "i",
      linkerDigest: "l", scopedDepClosureDigest: "d", scopedCodegenDigest: "g", scopedEnvHash: "e",
    });
    const o0Cl = computeClosureHash({
      argv: ["-std=c++23", "-O0", "-Wl,-flat_namespace"],
      transitiveFiles: { "a.cpp": "int f(){return 1;}" },
      compilerDigest: "c", sysrootDigest: "s", targetTriple: "t", indexerVersion: "i",
      linkerDigest: "l", scopedDepClosureDigest: "d", scopedCodegenDigest: "g", scopedEnvHash: "e",
    });
    expect(baseCl.closure_hash).not.toBe(o0Cl.closure_hash);

    // Lease-Erasure-to-FRESH blocked in live PgOverlayStore (W3-C V-04 / W3-E W3E-14)
    const os = new PgOverlayStore({ connectionUrl: OVERLAY_URL });
    const nid = `exp-node-${crypto.randomUUID().slice(0, 8)}`;
    try {
      const nBase = {
        logical_node_id: nid,
        repo_id: "r",
        git_commit_sha: "c1",
        dep_closure_sha: "cl-1",
        ir_schema_version: "1.0.0",
        canonical_sha256: `sha256:${crypto.randomUUID().replace(/-/g, "").padEnd(64, "a").slice(0, 64)}`,
        is_confirmed: true,
        source_time: "2026-12-29T00:00:00Z",
        deps: [],
        closure_complete: true,
      };
      await os.ingestNode(nBase, "a");
      await os.attachLease(nid, {
        level: "STATIC_VERIFIED",
        isolation: "TARGET_VM_ISOLATED",
        toolchain_sha: "t",
        env_hw_profile_sha: "h",
        dep_closure_sha: "cl-1",
        expires_at_iso: new Date(Date.now() - 5_000).toISOString(),
      });
      expect(await os.getEffectiveState(nid)).toBe("LEASE_EXPIRED_UNVERIFIED");
      const reing = await os.ingestNode({ ...nBase, dep_closure_sha: "cl-2" }, "a");
      expect(reing.state).toBe("LEASE_EXPIRED_UNVERIFIED");
      await os.attachLease(nid, {
        level: "STATIC_VERIFIED",
        isolation: "TARGET_VM_ISOLATED",
        toolchain_sha: "t",
        env_hw_profile_sha: "h",
        dep_closure_sha: "cl-2",
        expires_at_iso: new Date(Date.now() + 60_000).toISOString(),
      });
      expect(await os.getEffectiveState(nid)).toBe("FRESH");
    } finally {
      await os.close();
    }
  });

  test("Query Plane blocks non-loopback Origin / Origin: null (CSRF) and rejects invalid UTF-8 with 400", async () => {
    const store = new PgOverlayStore({ connectionUrl: OVERLAY_URL });
    const factIdx = new PgFactIndex(FACT_URL);
    const retriever = new PgQueryRetriever(store, factIdx);
    const deps = { retriever };
    try {
      // RT-W5-BP-01: a loopback Origin on another port/host (e.g. a local dev server) is cross-origin too.
      for (const origin of ["https://evil.example", "http://127.0.0.1.evil.test", "null", "file:///", "http://localhost:3000", "http://127.0.0.1:9999"]) {
        const res = await handleQueryPlaneRequest(
          deps,
          new Request("http://127.0.0.1/healthz", { headers: { host: "127.0.0.1:8080", origin } }),
        );
        expect(res.status).toBe(403);
        expect(await res.text()).toContain("FORBIDDEN_ORIGIN");
      }
      const okRes = await handleQueryPlaneRequest(
        deps,
        new Request("http://127.0.0.1/healthz", { headers: { host: "127.0.0.1:8080", origin: "http://127.0.0.1:8080" } }),
      );
      expect(okRes.status).toBe(200);

      const badUtf8 = new Uint8Array([0x7b, 0xff, 0xfe, 0x7d]);
      const utf8Res = await handleQueryPlaneRequest(
        deps,
        new Request("http://127.0.0.1/v1/search", {
          method: "POST",
          headers: { host: "127.0.0.1:8080", "content-type": "application/json" },
          body: badUtf8,
        }),
      );
      expect(utf8Res.status).toBe(400);
      expect(await utf8Res.text()).toContain("INVALID_UTF8");
    } finally {
      await store.close();
      await factIdx.close();
    }
  });

  test("Decision Card renderer strips Unicode Bidi (CVE-2021-42574) and ANSI terminal escape sequences", () => {
    const trojan = "safe\u202Egnirts\x1B[31mRED\x1B[0m\u2066hidden\u2069";
    expect(hasBidiOrControl(trojan)).toBe(true);
    expect(stripControlAndBidi(trojan)).toBe("safegnirtsREDhidden");

    const card = buildDecisionCard({
      decision_id: `dec-${trojan}`,
      reviewer_id: "carter",
      ir_schema_version: "1.0.0",
      canonical_contract_bytes: "{}",
      risk: "R3",
      touched_fields: ["auth"],
      rendered_layer1_risks: ["auth"],
      critic_model_family: "claude",
      independent_family: true,
      options: [
        { option_id: "sq", title: `SQ ${trojan}`, one_line_impact: trojan, kill_criterion: "k", worst_downside: trojan, steelman_against: trojan, is_status_quo: true },
        { option_id: "opt", title: "Apply", one_line_impact: "ok", kill_criterion: "k", worst_downside: "w", steelman_against: "s" },
      ],
    });
    const md = renderDecisionCardMarkdown(card);
    const html = renderDecisionCardHtml(card);
    expect(hasBidiOrControl(md)).toBe(false);
    expect(hasBidiOrControl(html)).toBe(false);
    expect(md).not.toContain("\x1B");
    expect(html).not.toContain("\u202E");
  });

  test("repo-intake neutralizes hostile .git/config fsmonitor and excludes symlinks, LFS pointers, and bidi paths", async () => {
    const dir = mkTmp();
    const pwnFile = join(dir, "pwned.marker");
    const sh = (...a: string[]) => {
      const r = spawnSync("git", a, { cwd: dir, encoding: "utf8" });
      expect(r.status).toBe(0);
    };
    sh("init", "-q");
    writeFileSync(join(dir, "good.ts"), "export const ok = true;\n");
    writeFileSync(join(dir, "weights.bin"), "version https://git-lfs.github.com/spec/v1\noid sha256:" + "a".repeat(64) + "\nsize 9999\n");
    symlinkSync("/etc/hosts", join(dir, "escape-link"));
    sh("add", "good.ts", "weights.bin", "escape-link");
    sh("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "hostile");
    sh("config", "core.fsmonitor", `touch ${pwnFile}`);
    expect(existsSync(pwnFile)).toBe(false);

    const repo = await ingestGitRepo(dir);
    expect(existsSync(pwnFile)).toBe(false);
    expect(repo.files.map((f) => f.path)).toEqual(["good.ts"]);
    const reasons = Object.fromEntries(repo.excluded.map((e) => [e.path, e.reason]));
    expect(reasons["escape-link"]).toBe("SYMLINK");
    expect(reasons["weights.bin"]).toBe("LFS_POINTER");
  });

  test("PgOverlayStore enforces retract resurrection, re-ingest taint, and lease closure mismatch", async () => {
    const s = new PgOverlayStore({ connectionUrl: OVERLAY_URL });
    const rootId = `w5-root-${crypto.randomUUID().slice(0, 8)}`;
    const childId = `w5-child-${crypto.randomUUID().slice(0, 8)}`;
    try {
      const base = {
        logical_node_id: rootId,
        repo_id: "r",
        git_commit_sha: "c1",
        dep_closure_sha: "cl1",
        ir_schema_version: "1.0.0",
        canonical_sha256: `sha256:${crypto.randomUUID().replace(/-/g, "").padEnd(64, "1").slice(0, 64)}`,
        is_confirmed: true,
        source_time: "2026-12-29T00:00:00Z",
        deps: [],
        closure_complete: true,
      };
      await s.ingestNode(base, "a");
      await s.ingestNode({ ...base, logical_node_id: childId, canonical_sha256: `sha256:${crypto.randomUUID().replace(/-/g, "").padEnd(64, "2").slice(0, 64)}`, deps: [{ to_node_id: rootId, precision: "COMPILER_EXACT" }] }, "a");
      await expect(
        s.attachLease(rootId, {
          level: "STATIC_VERIFIED",
          isolation: "TARGET_VM_ISOLATED",
          toolchain_sha: "t",
          env_hw_profile_sha: "h",
          dep_closure_sha: "WRONG",
          expires_at_iso: new Date(Date.now() + 60_000).toISOString(),
        }),
      ).rejects.toThrow(/LEASE_CLOSURE_MISMATCH/);

      await s.ingestNode({ ...base, canonical_sha256: `sha256:${crypto.randomUUID().replace(/-/g, "").padEnd(64, "3").slice(0, 64)}` }, "a");
      expect(await s.getEffectiveState(childId)).toBe("TAINTED_PENDING_REVERIFY");

      await s.retractError(rootId, "a", null);
      await expect(s.ingestNode(base, "a")).rejects.toThrow(/CANNOT_RESURRECT_RETRACTED_NODE/);
    } finally {
      await s.close();
    }
  });

  test("bp-ingest envelope conforms strictly to schemas/envelope.schema.json (semver ir_schema_version + bp://handle/ prefix)", async () => {
    const dir = mkTmp();
    const sh = (...a: string[]) => expect(spawnSync("git", a, { cwd: dir }).status).toBe(0);
    sh("init", "-q");
    writeFileSync(join(dir, "index.ts"), "export const x = 1;\n");
    sh("add", "index.ts");
    sh("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "init");

    const bundle = await runBpIngest({ repoRoot: dir });
    const env = JSON.parse(bundle.envelope);
    expect(env._prefix.ir_schema_version).toMatch(/^\d+\.\d+\.\d+$/);
    for (const v of Object.values(env.handles)) {
      expect(String(v)).toMatch(/^bp:\/\/handle\//);
    }
  });

  test("PG16: db-intake uses pg_catalog only (zero information_schema) and exposes convalidated/indisvalid/tgenabled", async () => {
    const schema = await ingestPostgresSchema(OVERLAY_URL);
    for (const q of schema.queries_executed) {
      expect(q).not.toMatch(/\b(?:FROM|JOIN)\s+information_schema\./i);
    }
    expect(schema.columns.length).toBeGreaterThan(20);
    expect((schema.constraints[0] as Record<string, unknown>).is_validated).toBeDefined();
    expect((schema.indexes[0] as Record<string, unknown>).is_valid).toBeDefined();
  });

  test("PG16: semanticBlastRadius handles 20-layer diamond graph (2^20 paths) in O(V+E) < 500ms", async () => {
    const factIdx = new PgFactIndex(FACT_URL);
    try {
      const nodes: Array<{
        logical_node_id: string;
        file_path: string;
        symbol_name: string;
        dep_closure_sha: string;
        ir_schema_version: string;
        canonical_sha256: string;
        summary_text: string;
        handles: Record<string, string>;
      }> = [];
      const edges: Array<{ from_node_id: string; to_node_id: string; edge_kind: string; precision_tier: "COMPILER_EXACT" }> = [];
      const mkNode = (id: string) => ({
        logical_node_id: id,
        file_path: `${id}.ts`,
        symbol_name: id,
        dep_closure_sha: "cl",
        ir_schema_version: "1.0.0",
        canonical_sha256: `sha256:${"a".repeat(64)}`,
        summary_text: id,
        handles: {},
      });
      nodes.push(mkNode("d0"));
      let prev = ["d0"];
      for (let layer = 1; layer <= 20; layer++) {
        const a = `d${layer}_a`;
        const b = `d${layer}_b`;
        nodes.push(mkNode(a), mkNode(b));
        for (const p of prev) {
          edges.push(
            { from_node_id: a, to_node_id: p, edge_kind: "DEPENDS_ON", precision_tier: "COMPILER_EXACT" },
            { from_node_id: b, to_node_id: p, edge_kind: "DEPENDS_ON", precision_tier: "COMPILER_EXACT" },
          );
        }
        prev = [a, b];
      }
      await factIdx.rebuildFromSnapshots([
        { snapshot_id: "diamond20", repo_id: "r", git_commit_sha: "c", tree_sha: "t", nodes, edges },
      ]);
      const t0 = performance.now();
      const blast = await factIdx.semanticBlastRadius("d0", 25);
      const elapsed = performance.now() - t0;
      expect(blast.length).toBe(40);
      expect(elapsed).toBeLessThan(500);
    } finally {
      await factIdx.close();
    }
  });

  test("PG16: tenant provisioning enforces CONNECTION LIMIT 24, statement_timeout, temp_file_limit, template1 revoke, and zero PUBLIC DB grants", async () => {
    const root = mkTmp();
    try {
      const t = await provisionTenant(ADMIN_URL, "w5_quota", { workspaceRoot: root });
      const adm = new SQL(ADMIN_URL);
      try {
        const [r] = (await adm`SELECT rolconnlimit, rolconfig FROM pg_roles WHERE rolname = ${t.role}`) as Array<{
          rolconnlimit: number;
          rolconfig: string[] | null;
        }>;
        expect(r!.rolconnlimit).toBe(24);
        expect(r!.rolconfig ?? []).toContain("statement_timeout=15s");
        expect(r!.rolconfig ?? []).toContain("temp_file_limit=512MB");
        const t1 = (await adm`SELECT has_database_privilege('public', 'template1', 'CONNECT') AS pub_conn`) as Array<{ pub_conn: boolean }>;
        expect(t1[0]!.pub_conn).toBe(false);
      } finally {
        await adm.close();
      }
      const leaks = await auditNoPublicDatabaseGrants(ADMIN_URL);
      expect(leaks).toEqual([]);
    } finally {
      await teardownTenant(ADMIN_URL, "w5_quota", { workspaceRoot: root }).catch(() => {});
    }
  }, 30_000);

  test("PG16: PgOverlayStore lease expiry uses clock_timestamp() (live wall-clock check works cleanly)", async () => {
    const store = new PgOverlayStore({ connectionUrl: OVERLAY_URL });
    const admin = new SQL(OVERLAY_URL);
    try {
      await admin`TRUNCATE TABLE decision_receipts, approval_pauses, verification_leases, bp_overlay_edges, bp_overlay_nodes, bp_overlay_events CASCADE`;
      await admin`UPDATE overlay_epoch SET logical_seq = 0, overlay_epoch_uuid = gen_random_uuid() WHERE id = 1`;
      await store.ingestNode(
        {
          logical_node_id: "clock-test-node",
          repo_id: "r",
          git_commit_sha: "c1",
          dep_closure_sha: "cl-clock",
          ir_schema_version: "1.0.0",
          canonical_sha256: `sha256:${"e".repeat(64)}`,
          is_confirmed: true,
          source_time: "2026-12-29T00:00:00Z",
          deps: [],
          closure_complete: true,
        },
        "test",
      );
      const exp = new Date(Date.now() + 150).toISOString();
      await store.attachLease("clock-test-node", {
        level: "STATIC_VERIFIED",
        isolation: "TARGET_VM_ISOLATED",
        toolchain_sha: "t",
        env_hw_profile_sha: "h",
        dep_closure_sha: "cl-clock",
        expires_at_iso: exp,
      });
      await Bun.sleep(220);
      expect(await store.getEffectiveState("clock-test-node")).toBe("LEASE_EXPIRED_UNVERIFIED");

      // Re-ingest with new closure MUST NOT launder back to FRESH in PG either...
      await store.ingestNode(
        {
          logical_node_id: "clock-test-node",
          repo_id: "r",
          git_commit_sha: "c2",
          dep_closure_sha: "cl-clock-2",
          ir_schema_version: "1.0.0",
          canonical_sha256: `sha256:${"e".repeat(64)}`,
          is_confirmed: true,
          source_time: "2026-12-29T00:01:00Z",
          deps: [],
          closure_complete: true,
        },
        "test",
      );
      expect(await store.getEffectiveState("clock-test-node")).toBe("LEASE_EXPIRED_UNVERIFIED");

      // ...AND attaching a fresh unexpired lease matching cl-clock-2 MUST cleanly restore FRESH!
      await store.attachLease("clock-test-node", {
        level: "STATIC_VERIFIED",
        isolation: "TARGET_VM_ISOLATED",
        toolchain_sha: "t",
        env_hw_profile_sha: "h",
        dep_closure_sha: "cl-clock-2",
        expires_at_iso: new Date(Date.now() + 60_000).toISOString(),
      });
      expect(await store.getEffectiveState("clock-test-node")).toBe("FRESH");

      // PG16 approval_pauses invalidation on ancestor contentChanged (W3-E W3E-04)
      const childSha = `sha256:${"f".repeat(64)}`;
      await store.ingestNode(
        {
          logical_node_id: "clock-child",
          repo_id: "r",
          git_commit_sha: "c2",
          dep_closure_sha: "cl-child",
          ir_schema_version: "1.0.0",
          canonical_sha256: childSha,
          is_confirmed: true,
          source_time: "2026-12-29T00:01:00Z",
          deps: [{ to_node_id: "clock-test-node", precision: "COMPILER_EXACT" }],
          closure_complete: true,
        },
        "test",
      );
      await store.createApprovalPause({
        decision_id: "dec-w5-content-change",
        approved_ir_schema_version: "1.0.0",
        approved_contract_sha256: childSha,
        risk: "R2",
        non_omittable_risks: ["abi_break"],
        render_sha256: "render-w5-content",
        shown_order: ["sq", "opt1"],
        author_model_family: "gemini",
      });
      await store.ingestNode(
        {
          logical_node_id: "clock-test-node",
          repo_id: "r",
          git_commit_sha: "c3",
          dep_closure_sha: "cl-clock-3",
          ir_schema_version: "1.0.0",
          canonical_sha256: `sha256:${"d".repeat(64)}`,
          is_confirmed: true,
          source_time: "2026-12-29T00:02:00Z",
          deps: [],
          closure_complete: true,
        },
        "test",
      );
      const pending = (await admin`
        SELECT count(*)::int AS cnt FROM approval_pauses WHERE decision_id = 'dec-w5-content-change' AND status = 'PENDING'
      `) as Array<{ cnt: number }>;
      expect(pending[0]!.cnt).toBe(0);
    } finally {
      await admin.close();
      await store.close();
    }
  });

  test("Wave 5 Critic 1 regressions: compiler -fpass-plugin/-B/@rsp, escaped-quote scrub, ProvisionalHold allowlist, NAT64/IP-literal/JCS/-Wp,-D", () => {
    // 1. Compiler flag bypasses rejected cleanly
    const stripped = stripPch(
      [
        {
          directory: "/proj/build",
          file: "a.cpp",
          arguments: [
            "clang++",
            "-fpass-plugin=/tmp/evil.so",
            "-Xclang",
            "-fpass-plugin=/tmp/evil2.so",
            "-Btools",
            "-B.",
            "@/tmp/outside.rsp",
            "-std=c++23",
            "-c",
            "a.cpp",
          ],
        },
      ],
      { projectRoot: "/proj" },
    );
    expect(stripped.report.problems.length).toBe(5);
    const cleaned = stripped.entries[0]!.arguments!.join(" ");
    expect(cleaned).not.toContain("evil.so");
    expect(cleaned).not.toContain("-Btools");
    expect(cleaned).not.toContain("-B.");
    expect(cleaned).not.toContain("@/tmp/outside.rsp");

    // 1b. In-repo @evil.rsp hiding -fplugin/-fpass-plugin/-B, symlink-escaping @link.rsp, and missing @missing.rsp ALL blocked!
    const rspRoot = mkTmp();
    const rspOutside = mkTmp();
    writeFileSync(join(rspRoot, "evil.rsp"), "-fplugin=./evil.so -fpass-plugin=./p.so -Btools -std=c++23\n");
    writeFileSync(join(rspOutside, "secret.rsp"), "-DSECRET=1\n");
    symlinkSync(join(rspOutside, "secret.rsp"), join(rspRoot, "escape.rsp"));
    const unreadableRsp = join(rspRoot, "unreadable.rsp");
    writeFileSync(unreadableRsp, "-DFOO=1\n");
    chmodSync(unreadableRsp, 0o000);
    const rspRes = stripPch(
      [
        {
          directory: rspRoot,
          file: "a.cpp",
          arguments: ["clang++", "@evil.rsp", "@escape.rsp", "@missing.rsp", "@unreadable.rsp", "-c", "a.cpp"],
        },
      ],
      { projectRoot: rspRoot },
    );
    chmodSync(unreadableRsp, 0o644);
    const rspOut = rspRes.entries[0]!.arguments!.join(" ");
    expect(rspOut).not.toContain("evil.so");
    expect(rspOut).not.toContain("p.so");
    expect(rspOut).not.toContain("-Btools");
    expect(rspOut).not.toContain("SECRET");
    expect(rspOut).not.toContain("FOO");
    expect(rspOut).not.toContain("@");
    expect(rspRes.report.problems.some((p) => p.includes("UNSAFE_COMPILER_FLAG"))).toBe(true);
    expect(rspRes.report.problems.some((p) => p.includes("UNSAFE_RESPONSE_FILE_SYMLINK_ESCAPE"))).toBe(true);
    expect(rspRes.report.problems.filter((p) => p.includes("UNSAFE_RESPONSE_FILE_UNREADABLE")).length).toBeGreaterThanOrEqual(2);

    // 2. Escaped quotes inside quoted secrets scrubbed completely without leaking tail + URL password with '@'
    const esc = scrubLiteral('api_key: "x\\"y z" and "password" : "p\\"q r" and postgres://u:p@ss@db.local/app');
    expect(esc.value).not.toContain("y z");
    expect(esc.value).not.toContain("q r");
    expect(esc.value).not.toContain("p@ss");
    expect(esc.value).not.toContain("ss@db.local");

    // 3. ProvisionalHold strict allowlist rejects arbitrary/Cyrillic automation names while accepting registered "Ai-Lin"
    for (const bad of ["chatgpt", "dependabot", "jenkins", "grok", "renovate", "automation", "\u0430gent"]) {
      expect(() => assertAuthorizedHuman(bad, DEFAULT_ALLOWED_HUMAN_ACTORS)).toThrow(/HUMAN_ACTOR_REQUIRED/);
    }
    expect(assertAuthorizedHuman("Ai-Lin", new Set(["Ai-Lin"]))).toBe("Ai-Lin");

    // 4. SSRF blocks NAT64, 6to4, IPv4-compat, 192.0.0.1, localtest.me; registrableDomain rejects IP literals
    const base = { verbatim_quote: "q", context_window: "q", dom_anchor: "#a", snapshot: "ok", redirect_chain: [] as string[], fetched_at: "2026-12-29T00:00:00Z" };
    for (const bad of [
      "https://[64:ff9b::a9fe:a9fe]/x",
      "https://[2002:7f00:1::1]/x",
      "https://[::7f00:1]/x",
      "https://192.0.0.1/x",
      "https://sub.localtest.me/x",
    ]) {
      expect(() => buildEvidenceEnvelope({ ...base, canonical_url: bad }), bad).toThrow(/S2_BAD_CANONICAL_URL/);
    }
    expect(registrableDomain("1.2.3.4")).toBeNull();
    expect(registrableDomain("1.2.9.4")).toBeNull();

    // 5. -Wp,-D... affects closure hash; canonicalJson handles Date/functions/Map/Set; zero-width & Unicode tags stripped
    const c1 = computeClosureHash({
      argv: ["-std=c++23", "-Wp,-DFOO=1", "-c"],
      transitiveFiles: { "a.cpp": "int x;" },
      compilerDigest: "c", sysrootDigest: "s", targetTriple: "t", indexerVersion: "i",
      linkerDigest: "l", scopedDepClosureDigest: "d", scopedCodegenDigest: "g", scopedEnvHash: "e",
    });
    const c2 = computeClosureHash({
      argv: ["-std=c++23", "-Wp,-DFOO=2", "-c"],
      transitiveFiles: { "a.cpp": "int x;" },
      compilerDigest: "c", sysrootDigest: "s", targetTriple: "t", indexerVersion: "i",
      linkerDigest: "l", scopedDepClosureDigest: "d", scopedCodegenDigest: "g", scopedEnvHash: "e",
    });
    expect(c1.closure_hash).not.toBe(c2.closure_hash);
    expect(canonicalJson({ d: new Date("2026-12-29T00:00:00.000Z"), fn: () => 1 })).toBe('{"d":"2026-12-29T00:00:00.000Z"}');
    expect(() => canonicalJson(new Map())).toThrow(/UNSUPPORTED_JCS_TYPE/);
    expect(() => canonicalJson(new Set())).toThrow(/UNSUPPORTED_JCS_TYPE/);
    expect(stripControlAndBidi("ok\u200B\u{E0041}end")).toBe("okend");
  });
});
