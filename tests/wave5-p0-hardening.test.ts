import { afterAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, symlinkSync, writeFileSync } from "node:fs";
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
import { DEFAULT_ALLOWED_HUMAN_ACTORS, assertAuthorizedHuman } from "../packages/grounding/src/provisional-holds.ts";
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
import { ADMIN_URL, FACT_URL, OVERLAY_URL, gitCommitRepo, mkFactNode, mkNode, mkTmpTracker, shaHex, uid } from "./_pg-helpers.ts";

const { mkTmp, cleanup } = mkTmpTracker("bp-w5-p0-");
afterAll(cleanup);

const baseEv = { verbatim_quote: "quote", context_window: "some quote context", dom_anchor: "#a", snapshot: "<html>ok</html>", redirect_chain: [] as string[], fetched_at: "2026-12-29T00:00:00Z" };
const baseClosure = { transitiveFiles: { "a.cpp": "int f(){return 1;}" }, compilerDigest: "c", sysrootDigest: "s", targetTriple: "t", indexerVersion: "i", linkerDigest: "l", scopedDepClosureDigest: "d", scopedCodegenDigest: "g", scopedEnvHash: "e" };

describe("Wave 5 P0 Hardening — Security, Standards, Determinism & PG16 Proofs", () => {
  test("RFC 8785 JCS canonicalJson omits undefined, normalizes -0, rejects NaN/Infinity, sorts by UTF-16 code unit", () => {
    expect(canonicalJson({ b: 1, a: -0, undef: undefined })).toBe('{"a":0,"b":1}');
    expect(canonicalJson([1, undefined, -0])).toBe("[1,null,0]");
    expect(() => canonicalJson({ x: Number.NaN })).toThrow(/NON_FINITE_JCS_NUMBER/);
    expect(() => canonicalJson({ x: Number.POSITIVE_INFINITY })).toThrow(/NON_FINITE_JCS_NUMBER/);
    expect(cmpCodeUnit("Z", "a")).toBeLessThan(0);
    expect(rankEligibleCandidates([
      { id: "z-node", is_confirmed: true, state: "FRESH", score: 0.5 },
      { id: "a-node", is_confirmed: true, state: "FRESH", score: 0.5 },
    ]).map((r) => r.id)).toEqual(["a-node", "z-node"]);
  });

  test("S2 SSRF guard allows legitimate fc*/fd* public domains and blocks IPv4-mapped IPv6, CGNAT, 0.0.0.0, localhost.", () => {
    for (const ok of ["https://fdic.gov/advisory", "https://fc2.com/docs"]) expect(() => buildEvidenceEnvelope({ ...baseEv, canonical_url: ok })).not.toThrow();
    for (const bad of [
      "https://[::ffff:127.0.0.1]/secret", "https://[::ffff:169.254.169.254]/latest/meta-data", "https://[::ffff:10.0.0.1]/admin",
      "https://[::]/x", "https://[fc00::1]/x", "https://[fd12:3456::1]/x", "https://[fe80::1]/x",
      "https://0.0.0.0/x", "https://100.64.0.1/x", "https://localhost./x", "https://sub.localhost/x", "https://metadata.internal/x", "https://intranet/x",
    ]) expect(() => buildEvidenceEnvelope({ ...baseEv, canonical_url: bad }), bad).toThrow(/S2_BAD_CANONICAL_URL/);
  });

  test("PSL registrableDomain handles private hosting suffixes, multi-part TLDs, wildcards & exceptions; SemVer rejects leading zeros", async () => {
    for (const [host, exp] of [["a.evil.co.nz", "evil.co.nz"], ["b.evil.co.nz", "evil.co.nz"], ["alice.github.io", "github.io"], ["bob.github.io", "github.io"], ["app.vercel.app", "vercel.app"], ["evil.com:443", "evil.com"], ["a.b.ck", "a.b.ck"], ["b.ck", null], ["www.ck", "www.ck"]] as const) {
      expect(registrableDomain(host)).toBe(exp);
    }
    for (const origins of [["a.evil.co.nz", "b.evil.co.nz"], ["attacker1.github.io", "attacker2.github.io"], ["evil.com", "evil.com:443"]]) {
      expect(evaluateProvisionalHoldTrigger({ tier: "S2_WEB_DISCOVERY", authenticatedHuman: false, independentOriginDomains: origins })).toBe("WARN_ONLY");
    }
    const lim = new PgFetchTicketLimiter(OVERLAY_URL, 1, 5), win = uid("w5");
    try {
      expect(await lim.request({ tenantId: "tenantA", claimId: "CVE-1", abi: "arm64", reproducerHash: "h1", windowBucket: win })).toBe("ALLOW");
      expect(await lim.request({ tenantId: "tenantB", claimId: "CVE-1", abi: "arm64", reproducerHash: "h1", windowBucket: win })).toBe("ALLOW");
    } finally { await lim.close(); }
    for (const [cur, fixes] of [["01.0.0", ["1.0.1"]], ["1.0.0", ["1.02.0"]], ["1.0.0", ["1.0.1-01"]]] as const) expect(() => resolveMaxOfMinFixes(cur, [...fixes])).toThrow(/INVALID_SEMVER/);
    expect(resolveMaxOfMinFixes("1.0.0", ["1.0.1-0", "1.0.1-alpha.1"])?.targetVersion).toBe("1.0.1-alpha.1");
    expect(checkSqliteVersionFloor("3.52.0-rc1").ok).toBe(false);
  });

  test("W3-C V-01/V-08 & W3-E W3E-02/14: compiler allowlist, quoted/$$ secret scrubbing, -O/-Wl closure, and PG lease-erasure block", async () => {
    expect(isAllowedClangBinary("/tmp/attacker/clang++")).toBe(false);
    expect(isAllowedClangBinary("clang++")).toBe(true);
    expect(isAllowedClangBinary("/usr/bin/clang++")).toBe(true);
    const pch = stripPch([{ directory: "/repo", file: "a.cpp", arguments: ["clang++", "-fplugin=/tmp/evil.so", "-Xclang", "-load", "/tmp/evil.so", "--config=/tmp/evil.cfg", "-c", "a.cpp"] }], { projectRoot: "/repo" });
    expect(pch.report.problems.some((p) => p.includes("UNSAFE_COMPILER_FLAG"))).toBe(true);
    const pchArgs = pch.entries[0]!.arguments!.join(" ");
    expect(pchArgs).not.toContain("/tmp/evil.so");
    expect(pchArgs).not.toContain("/tmp/evil.cfg");

    const q1 = scrubLiteral('{"secret": "myTopSecretValue123"} password="pwValue456" Bearer%20abc123456');
    for (const tok of ["myTopSecretValue123", "pwValue456", "abc123456"]) expect(q1.value).not.toContain(tok);
    expect(normalizeSqlShape("SELECT * FROM users WHERE note = $tag$alice@corp.example$tag$").shape).not.toContain("alice@corp.example");
    const san = ingestSanitizerLog("svc", "AddressSanitizer: heap-buffer-overflow " + "x".repeat(40) + " sk_" + "live_" + "1234567890abcdef");
    expect(san.edges[0]!.target_shape).not.toContain("1234567890");

    const baseCl = computeClosureHash({ ...baseClosure, argv: ["-std=c++23", "-O2", "-Wl,-Bsymbolic"] });
    const o0Cl = computeClosureHash({ ...baseClosure, argv: ["-std=c++23", "-O0", "-Wl,-flat_namespace"] });
    expect(baseCl.closure_hash).not.toBe(o0Cl.closure_hash);

    const os = new PgOverlayStore({ connectionUrl: OVERLAY_URL }), nid = uid("exp-node");
    try {
      const nBase = mkNode(nid, { repo_id: "r", dep_closure_sha: "cl-1" });
      await os.ingestNode(nBase, "a");
      await os.attachLease(nid, { level: "STATIC_VERIFIED", isolation: "TARGET_VM_ISOLATED", toolchain_sha: "t", env_hw_profile_sha: "h", dep_closure_sha: "cl-1", expires_at_iso: new Date(Date.now() - 5_000).toISOString() });
      expect(await os.getEffectiveState(nid)).toBe("LEASE_EXPIRED_UNVERIFIED");
      expect((await os.ingestNode({ ...nBase, dep_closure_sha: "cl-2" }, "a")).state).toBe("LEASE_EXPIRED_UNVERIFIED");
      await os.attachLease(nid, { level: "STATIC_VERIFIED", isolation: "TARGET_VM_ISOLATED", toolchain_sha: "t", env_hw_profile_sha: "h", dep_closure_sha: "cl-2", expires_at_iso: new Date(Date.now() + 60_000).toISOString() });
      expect(await os.getEffectiveState(nid)).toBe("FRESH");
    } finally { await os.close(); }
  });

  test("Query Plane blocks non-loopback Origin / Origin: null (CSRF) and rejects invalid UTF-8 with 400", async () => {
    const store = new PgOverlayStore({ connectionUrl: OVERLAY_URL }), factIdx = new PgFactIndex(FACT_URL), deps = { retriever: new PgQueryRetriever(store, factIdx) };
    try {
      for (const origin of ["https://evil.example", "http://127.0.0.1.evil.test", "null", "file:///", "http://localhost:3000", "http://127.0.0.1:9999"]) {
        const res = await handleQueryPlaneRequest(deps, new Request("http://127.0.0.1/healthz", { headers: { host: "127.0.0.1:8080", origin } }));
        expect(res.status).toBe(403);
        expect(await res.text()).toContain("FORBIDDEN_ORIGIN");
      }
      expect((await handleQueryPlaneRequest(deps, new Request("http://127.0.0.1/healthz", { headers: { host: "127.0.0.1:8080", origin: "http://127.0.0.1:8080" } }))).status).toBe(200);
      const utf8Res = await handleQueryPlaneRequest(deps, new Request("http://127.0.0.1/v1/search", { method: "POST", headers: { host: "127.0.0.1:8080", "content-type": "application/json" }, body: new Uint8Array([0x7b, 0xff, 0xfe, 0x7d]) }));
      expect(utf8Res.status).toBe(400);
      expect(await utf8Res.text()).toContain("INVALID_UTF8");
    } finally { await store.close(); await factIdx.close(); }
  });

  test("Decision Card renderer strips Unicode Bidi (CVE-2021-42574) and ANSI terminal escape sequences", () => {
    const trojan = "safe\u202Egnirts\x1B[31mRED\x1B[0m\u2066hidden\u2069";
    expect(hasBidiOrControl(trojan)).toBe(true);
    expect(stripControlAndBidi(trojan)).toBe("safegnirtsREDhidden");
    const card = buildDecisionCard({
      decision_id: `dec-${trojan}`, reviewer_id: "carter", ir_schema_version: "1.0.0", canonical_contract_bytes: "{}", risk: "R3",
      touched_fields: ["auth"], rendered_layer1_risks: ["auth"], critic_model_family: "claude", independent_family: true,
      options: [
        { option_id: "sq", title: `SQ ${trojan}`, one_line_impact: trojan, kill_criterion: "k", worst_downside: trojan, steelman_against: trojan, is_status_quo: true },
        { option_id: "opt", title: "Apply", one_line_impact: "ok", kill_criterion: "k", worst_downside: "w", steelman_against: "s" },
      ],
    });
    const md = renderDecisionCardMarkdown(card), html = renderDecisionCardHtml(card);
    expect(hasBidiOrControl(md)).toBe(false);
    expect(hasBidiOrControl(html)).toBe(false);
    expect(md).not.toContain("\x1B");
    expect(html).not.toContain("\u202E");
  });

  test("repo-intake neutralizes hostile .git/config fsmonitor and excludes symlinks, LFS pointers, and bidi paths", async () => {
    const dir = mkTmp(), pwnFile = join(dir, "pwned.marker");
    const sh = (...a: string[]) => expect(spawnSync("git", a, { cwd: dir, encoding: "utf8" }).status).toBe(0);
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
    const s = new PgOverlayStore({ connectionUrl: OVERLAY_URL }), rootId = uid("w5-root"), childId = uid("w5-child");
    try {
      const base = mkNode(rootId, { repo_id: "r", dep_closure_sha: "cl1" });
      await s.ingestNode(base, "a");
      await s.ingestNode(mkNode(childId, { repo_id: "r", dep_closure_sha: "cl1", deps: [{ to_node_id: rootId, precision: "COMPILER_EXACT" }] }), "a");
      await expect(s.attachLease(rootId, { level: "STATIC_VERIFIED", isolation: "TARGET_VM_ISOLATED", toolchain_sha: "t", env_hw_profile_sha: "h", dep_closure_sha: "WRONG", expires_at_iso: new Date(Date.now() + 60_000).toISOString() })).rejects.toThrow(/LEASE_CLOSURE_MISMATCH/);
      await s.ingestNode({ ...base, canonical_sha256: shaHex("3") }, "a");
      expect(await s.getEffectiveState(childId)).toBe("TAINTED_PENDING_REVERIFY");
      await s.retractError(rootId, "a", null);
      await expect(s.ingestNode(base, "a")).rejects.toThrow(/CANNOT_RESURRECT_RETRACTED_NODE/);
    } finally { await s.close(); }
  });

  test("bp-ingest envelope conforms strictly to schemas/envelope.schema.json (semver ir_schema_version + bp://handle/ prefix)", async () => {
    const dir = mkTmp();
    gitCommitRepo(dir, { "index.ts": "export const x = 1;\n" });
    const env = JSON.parse((await runBpIngest({ repoRoot: dir })).envelope);
    expect(env._prefix.ir_schema_version).toMatch(/^\d+\.\d+\.\d+$/);
    for (const v of Object.values(env.handles)) expect(String(v)).toMatch(/^bp:\/\/handle\//);
  });

  test("PG16: db-intake uses pg_catalog only (zero information_schema) and exposes convalidated/indisvalid/tgenabled", async () => {
    const schema = await ingestPostgresSchema(OVERLAY_URL);
    for (const q of schema.queries_executed) expect(q).not.toMatch(/\b(?:FROM|JOIN)\s+information_schema\./i);
    expect(schema.columns.length).toBeGreaterThan(20);
    expect((schema.constraints[0] as Record<string, unknown>).is_validated).toBeDefined();
    expect((schema.indexes[0] as Record<string, unknown>).is_valid).toBeDefined();
  });

  test("PG16: semanticBlastRadius handles 20-layer diamond graph (2^20 paths) in O(V+E) < 500ms", async () => {
    const factIdx = new PgFactIndex(FACT_URL);
    try {
      const nodes = [mkFactNode("d0", { dep_closure_sha: "cl" })];
      const edges: Array<{ from_node_id: string; to_node_id: string; edge_kind: string; precision_tier: "COMPILER_EXACT" }> = [];
      let prev = ["d0"];
      for (let layer = 1; layer <= 20; layer++) {
        const a = `d${layer}_a`, b = `d${layer}_b`;
        nodes.push(mkFactNode(a, { dep_closure_sha: "cl" }), mkFactNode(b, { dep_closure_sha: "cl" }));
        for (const p of prev) edges.push({ from_node_id: a, to_node_id: p, edge_kind: "DEPENDS_ON", precision_tier: "COMPILER_EXACT" }, { from_node_id: b, to_node_id: p, edge_kind: "DEPENDS_ON", precision_tier: "COMPILER_EXACT" });
        prev = [a, b];
      }
      await factIdx.rebuildFromSnapshots([{ snapshot_id: "diamond20", repo_id: "r", git_commit_sha: "c", tree_sha: "t", nodes, edges }]);
      const t0 = performance.now(), blast = await factIdx.semanticBlastRadius("d0", 25);
      expect(blast.length).toBe(40);
      expect(performance.now() - t0).toBeLessThan(500);
    } finally { await factIdx.close(); }
  });

  test("PG16: tenant provisioning enforces CONNECTION LIMIT 24, statement_timeout, temp_file_limit, template1 revoke, and zero PUBLIC DB grants", async () => {
    const root = mkTmp();
    try {
      const t = await provisionTenant(ADMIN_URL, "w5_quota", { workspaceRoot: root }), adm = new SQL(ADMIN_URL);
      try {
        const [r] = (await adm`SELECT rolconnlimit, rolconfig FROM pg_roles WHERE rolname = ${t.role}`) as Array<{ rolconnlimit: number; rolconfig: string[] | null }>;
        expect(r!.rolconnlimit).toBe(24);
        expect(r!.rolconfig ?? []).toContain("statement_timeout=15s");
        expect(r!.rolconfig ?? []).toContain("temp_file_limit=512MB");
        const t1 = (await adm`SELECT has_database_privilege('public', 'template1', 'CONNECT') AS pub_conn`) as Array<{ pub_conn: boolean }>;
        expect(t1[0]!.pub_conn).toBe(false);
      } finally { await adm.close(); }
      expect(await auditNoPublicDatabaseGrants(ADMIN_URL)).toEqual([]);
    } finally { await teardownTenant(ADMIN_URL, "w5_quota", { workspaceRoot: root }).catch(() => {}); }
  }, 30_000);

  test("PG16: PgOverlayStore lease expiry uses clock_timestamp() (live wall-clock check works cleanly)", async () => {
    const store = new PgOverlayStore({ connectionUrl: OVERLAY_URL }), admin = new SQL(OVERLAY_URL);
    try {
      await admin`TRUNCATE TABLE decision_receipts, approval_pauses, verification_leases, bp_overlay_edges, bp_overlay_nodes, bp_overlay_events CASCADE`;
      await admin`UPDATE overlay_epoch SET logical_seq = 0, overlay_epoch_uuid = gen_random_uuid() WHERE id = 1`;
      const baseClock = mkNode("clock-test-node", { repo_id: "r", dep_closure_sha: "cl-clock", canonical_sha256: shaHex("e") });
      await store.ingestNode(baseClock, "test");
      await store.attachLease("clock-test-node", { level: "STATIC_VERIFIED", isolation: "TARGET_VM_ISOLATED", toolchain_sha: "t", env_hw_profile_sha: "h", dep_closure_sha: "cl-clock", expires_at_iso: new Date(Date.now() + 150).toISOString() });
      await Bun.sleep(220);
      expect(await store.getEffectiveState("clock-test-node")).toBe("LEASE_EXPIRED_UNVERIFIED");

      await store.ingestNode({ ...baseClock, git_commit_sha: "c2", dep_closure_sha: "cl-clock-2", source_time: "2026-12-29T00:01:00Z" }, "test");
      expect(await store.getEffectiveState("clock-test-node")).toBe("LEASE_EXPIRED_UNVERIFIED");
      await store.attachLease("clock-test-node", { level: "STATIC_VERIFIED", isolation: "TARGET_VM_ISOLATED", toolchain_sha: "t", env_hw_profile_sha: "h", dep_closure_sha: "cl-clock-2", expires_at_iso: new Date(Date.now() + 60_000).toISOString() });
      expect(await store.getEffectiveState("clock-test-node")).toBe("FRESH");

      const childSha = shaHex("f");
      await store.ingestNode(mkNode("clock-child", { repo_id: "r", git_commit_sha: "c2", dep_closure_sha: "cl-child", canonical_sha256: childSha, deps: [{ to_node_id: "clock-test-node", precision: "COMPILER_EXACT" }] }), "test");
      await store.createApprovalPause({ decision_id: "dec-w5-content-change", approved_ir_schema_version: "1.0.0", approved_contract_sha256: childSha, risk: "R2", non_omittable_risks: ["abi_break"], render_sha256: "render-w5-content", shown_order: ["sq", "opt1"], author_model_family: "gemini" });
      await store.ingestNode({ ...baseClock, git_commit_sha: "c3", dep_closure_sha: "cl-clock-3", canonical_sha256: shaHex("d"), source_time: "2026-12-29T00:02:00Z" }, "test");
      const pending = (await admin`SELECT count(*)::int AS cnt FROM approval_pauses WHERE decision_id = 'dec-w5-content-change' AND status = 'PENDING'`) as Array<{ cnt: number }>;
      expect(pending[0]!.cnt).toBe(0);
    } finally { await admin.close(); await store.close(); }
  });

  test("Wave 5 Critic 1 regressions: compiler -fpass-plugin/-B/@rsp, escaped-quote scrub, ProvisionalHold allowlist, NAT64/IP-literal/JCS/-Wp,-D", () => {
    const stripped = stripPch([{ directory: "/proj/build", file: "a.cpp", arguments: ["clang++", "-fpass-plugin=/tmp/evil.so", "-Xclang", "-fpass-plugin=/tmp/evil2.so", "-Btools", "-B.", "@/tmp/outside.rsp", "-std=c++23", "-c", "a.cpp"] }], { projectRoot: "/proj" });
    expect(stripped.report.problems.length).toBe(5);
    const cleaned = stripped.entries[0]!.arguments!.join(" ");
    for (const bad of ["evil.so", "-Btools", "-B.", "@/tmp/outside.rsp"]) expect(cleaned).not.toContain(bad);

    const rspRoot = mkTmp(), rspOutside = mkTmp();
    writeFileSync(join(rspRoot, "evil.rsp"), "-fplugin=./evil.so -fpass-plugin=./p.so -Btools -std=c++23\n");
    writeFileSync(join(rspOutside, "secret.rsp"), "-DSECRET=1\n");
    symlinkSync(join(rspOutside, "secret.rsp"), join(rspRoot, "escape.rsp"));
    const unreadableRsp = join(rspRoot, "unreadable.rsp");
    writeFileSync(unreadableRsp, "-DFOO=1\n"); chmodSync(unreadableRsp, 0o000);
    const rspRes = stripPch([{ directory: rspRoot, file: "a.cpp", arguments: ["clang++", "@evil.rsp", "@escape.rsp", "@missing.rsp", "@unreadable.rsp", "-c", "a.cpp"] }], { projectRoot: rspRoot });
    chmodSync(unreadableRsp, 0o644);
    const rspOut = rspRes.entries[0]!.arguments!.join(" ");
    for (const bad of ["evil.so", "p.so", "-Btools", "SECRET", "FOO", "@"]) expect(rspOut).not.toContain(bad);
    expect(rspRes.report.problems.some((p) => p.includes("UNSAFE_COMPILER_FLAG"))).toBe(true);
    expect(rspRes.report.problems.some((p) => p.includes("UNSAFE_RESPONSE_FILE_SYMLINK_ESCAPE"))).toBe(true);
    expect(rspRes.report.problems.filter((p) => p.includes("UNSAFE_RESPONSE_FILE_UNREADABLE")).length).toBeGreaterThanOrEqual(2);

    const esc = scrubLiteral('api_key: "x\\"y z" and "password" : "p\\"q r" and postgres://u:p@ss@db.local/app');
    for (const leak of ["y z", "q r", "p@ss", "ss@db.local"]) expect(esc.value).not.toContain(leak);

    for (const bad of ["chatgpt", "dependabot", "jenkins", "grok", "renovate", "automation", "\u0430gent"]) expect(() => assertAuthorizedHuman(bad, DEFAULT_ALLOWED_HUMAN_ACTORS)).toThrow(/HUMAN_ACTOR_REQUIRED/);
    expect(assertAuthorizedHuman("Ai-Lin", new Set(["Ai-Lin"]))).toBe("Ai-Lin");

    for (const bad of ["https://[64:ff9b::a9fe:a9fe]/x", "https://[2002:7f00:1::1]/x", "https://[::7f00:1]/x", "https://192.0.0.1/x", "https://sub.localtest.me/x"]) {
      expect(() => buildEvidenceEnvelope({ ...baseEv, canonical_url: bad }), bad).toThrow(/S2_BAD_CANONICAL_URL/);
    }
    expect(registrableDomain("1.2.3.4")).toBeNull();
    expect(registrableDomain("1.2.9.4")).toBeNull();

    const c1 = computeClosureHash({ ...baseClosure, argv: ["-std=c++23", "-Wp,-DFOO=1", "-c"], transitiveFiles: { "a.cpp": "int x;" } });
    const c2 = computeClosureHash({ ...baseClosure, argv: ["-std=c++23", "-Wp,-DFOO=2", "-c"], transitiveFiles: { "a.cpp": "int x;" } });
    expect(c1.closure_hash).not.toBe(c2.closure_hash);
    expect(canonicalJson({ d: new Date("2026-12-29T00:00:00.000Z"), fn: () => 1 })).toBe('{"d":"2026-12-29T00:00:00.000Z"}');
    expect(() => canonicalJson(new Map())).toThrow(/UNSUPPORTED_JCS_TYPE/);
    expect(() => canonicalJson(new Set())).toThrow(/UNSUPPORTED_JCS_TYPE/);
    expect(stripControlAndBidi("ok\u200B\u{E0041}end")).toBe("okend");
  });
});
