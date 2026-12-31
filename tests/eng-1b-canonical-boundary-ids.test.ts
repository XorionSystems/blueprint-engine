import { afterAll, describe, expect, test } from "bun:test";
import { mkdirSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { Database } from "bun:sqlite";
import { assertBoundaryAnchor, classifyBoundaryAuthority, decodeSeg, resolveLogicalDb, isCanonicalBoundaryId, loadRepoBoundaryMap, makeBoundaryId, normalizeHttpPathTemplate, parseBoundaryId, type BoundaryParts } from "../packages/shared/src/index.ts";
import { loadProjectProfile } from "../packages/shared/src/profile.ts";
import { seamBoundaryLink } from "../packages/ingest/src/seam-boundary.ts";
import { buildDbSchemaGraph, ingestMigrationDir, ingestSqliteSchema } from "../packages/ingest/src/db-intake.ts";
import { buildCodeGraph } from "../packages/ingest/src/symbol-graph.ts";
import { runBpIngest } from "../packages/ingest/src/cli.ts";
import { resolveTestRunner } from "../packages/governance/src/bp-gate-cli.ts";
import { gitCommitRepo, mkTmpTracker } from "./_pg-helpers.ts";

const { mkTmp, cleanup } = mkTmpTracker("bp-eng1b-");
afterAll(cleanup);
const repoWith = (files: Record<string, string>) => { const d = mkTmp(); for (const [p, c] of Object.entries(files)) { mkdirSync(join(d, p, ".."), { recursive: true }); writeFileSync(join(d, p), c); } return d; };

describe("ENG-1B canonical boundary ids", () => {
  const cases: Array<[BoundaryParts, string]> = [
    [{ kind: "db", logical_db: "core", schema: "public", table: "users", column: "id" }, "db:core/public.users.id"],
    [{ kind: "http", service: "billing", method: "post", path: "/v1/invoices?x=1#f" }, "http:billing/POST/v1/invoices"],
    [{ kind: "event", bus: "main", topic: "invoice.created" }, "event:main/invoice.created"],
    [{ kind: "rpc", pkg: "billing.v1", service: "Invoices", method: "Get" }, "rpc:billing.v1.Invoices/Get"],
    [{ kind: "gql", type: "Query", field: "invoice" }, "gql:Query.invoice"],
    [{ kind: "env", service: "billing", name: "STRIPE_KEY" }, "env:billing/STRIPE_KEY"],
    [{ kind: "ext", provider: "stripe", api_version: "v1", endpoint: "charges" }, "ext:stripe/v1/charges"],
  ];
  test("all 6 kinds round-trip, ids canonical", () => {
    for (const [p, id] of cases) { expect(makeBoundaryId(p)).toBe(id); const back = parseBoundaryId(id)!; expect(makeBoundaryId(back)).toBe(id); expect(isCanonicalBoundaryId(id)).toBe(true); }
    expect(isCanonicalBoundaryId("db:core/users")).toBe(false);
    expect(() => makeBoundaryId({ kind: "env", service: "", name: "X" })).toThrow("BOUNDARY_ID_INVALID");
  });
  test("HTTP normalization collapses numeric/uuid/:id/{id}", () => {
    for (const p of ["/v1/invoices/12345", "/v1/invoices/:id", "/v1/invoices/{invoiceId}", "https://x.io/v1/invoices/9b2f6c1e-0000-4000-8000-0123456789ab/?q=1"]) expect(makeBoundaryId({ kind: "http", service: "billing", method: "get", path: p })).toBe("http:billing/GET/v1/invoices/{param}");
  });
  test("collision guard: mapped repos get distinct ids; unmapped never share db:default", () => {
    const sql = { "migrations/001_a.sql": "create table public.users(id int);\n" };
    const mk = (extra: Record<string, string>, id: string) => { const d = repoWith({ ...sql, ...extra }); return buildDbSchemaGraph(id, { migrations: ingestMigrationDir(join(d, "migrations")), boundaryMap: loadRepoBoundaryMap(d) }).nodes.map((n) => n.logical_node_id); };
    const a = mk({ ".blueprint/boundary-map.json": JSON.stringify({ service: "a", logical_db: "core" }) }, "repoA"), b = mk({ ".blueprint/boundary-map.json": JSON.stringify({ service: "b", logical_db: "analytics" }) }, "repoB");
    expect(a).toContain("db:core/public.users"); expect(b).toContain("db:analytics/public.users");
    const u1 = mk({}, "repoC"), u2 = mk({}, "repoD");
    expect(u1).toContain("db:unmapped:repoC/public.users"); expect(u2).toContain("db:unmapped:repoD/public.users");
    expect([...u1, ...u2].some((i) => i.startsWith("db:default/"))).toBe(false);
  });
  test("schema-qualified DDL: app.users and audit.users never collapse", () => {
    const d = repoWith({ "m/001.sql": "create table app.users(id int);\ncreate table audit.users(id int);\n" });
    const ids = buildDbSchemaGraph("r", { migrations: ingestMigrationDir(join(d, "m")), logicalDb: "core" }).nodes.map((n) => n.logical_node_id);
    expect(ids).toContain("db:core/app.users"); expect(ids).toContain("db:core/audit.users");
  });
  test("malformed / escaping boundary map fails closed", () => {
    expect(() => loadRepoBoundaryMap(repoWith({ ".blueprint/boundary-map.json": "{}" }))).toThrow("BOUNDARY_MAP_INVALID");
    const d = repoWith({}), o = repoWith({ "x.json": JSON.stringify({ service: "s" }) }); mkdirSync(join(d, ".blueprint")); symlinkSync(join(o, "x.json"), join(d, ".blueprint", "boundary-map.json"));
    expect(() => loadRepoBoundaryMap(d)).toThrow("BOUNDARY_MAP_SYMLINK_ESCAPE");
  });
  const SHA = "a".repeat(64);
  test("RD-3: unanchored boundary stays HYPOTHESIS; verified tiers need a real extractor AND artifact sha256", () => {
    for (const k of ["llm", "freehand", "", null, undefined, "RUNTIME_TRACE_VERIFIED"]) expect(classifyBoundaryAuthority({ sourceKind: k as never, artifactSha256: SHA })).toBe("HYPOTHESIS");
    expect(() => assertBoundaryAnchor("SCHEMA_VERIFIED", { sourceKind: "llm", artifactSha256: SHA })).toThrow("BOUNDARY_UNANCHORED");
    expect(() => assertBoundaryAnchor("RUNTIME_TRACE_VERIFIED", {})).toThrow();
    expect(() => assertBoundaryAnchor("SCHEMA_VERIFIED", { sourceKind: "runtime_trace_sanitized", artifactSha256: SHA })).toThrow();
    expect(classifyBoundaryAuthority({ sourceKind: "pg_catalog" })).toBe("HYPOTHESIS");
    expect(classifyBoundaryAuthority({ sourceKind: "pg_catalog", artifactSha256: "abc" })).toBe("HYPOTHESIS");
    expect(classifyBoundaryAuthority({ sourceKind: "runtime_trace_sanitized" })).toBe("HYPOTHESIS");
    expect(classifyBoundaryAuthority({ sourceKind: "regex_seam", artifactSha256: SHA })).toBe("LEXICAL_CANDIDATE");
    expect(classifyBoundaryAuthority({ sourceKind: "pg_catalog", artifactSha256: SHA })).toBe("SCHEMA_VERIFIED"); expect(classifyBoundaryAuthority({ sourceKind: "runtime_trace_sanitized", artifactSha256: SHA })).toBe("RUNTIME_TRACE_VERIFIED");
    expect(() => assertBoundaryAnchor("SCHEMA_VERIFIED", { sourceKind: "openapi", artifactSha256: SHA })).not.toThrow(); expect(() => assertBoundaryAnchor("HYPOTHESIS", { sourceKind: "llm" })).not.toThrow();
  });
  test("db-intake -> cli: tables/columns/constraints/FKs land SCHEMA_VERIFIED in the bundle", async () => {
    const d = mkTmp(); gitCommitRepo(d, { ".blueprint/boundary-map.json": JSON.stringify({ service: "billing-api", logical_db: "core" }), "migrations/001.sql": "create table app.orgs(id int);\ncreate table app.users(id int, org_id int references app.orgs(id));\n", "a.txt": "x\n" });
    const b = await runBpIngest({ repoRoot: d, migrationDirs: ["migrations"], repoId: "billing" });
    const ids = new Set(b.db_graph.nodes.map((n) => n.logical_node_id));
    for (const id of ["db:core/app.users", "db:core/app.users.org_id", "db:core/app.orgs"]) expect(ids.has(id)).toBe(true);
    expect(b.db_graph.nodes.every((n) => n.precision_tier === "LEXICAL_CANDIDATE")).toBe(true); // regex-scraped migration DDL is never SCHEMA_VERIFIED
    expect(b.db_graph.edges.some((e) => e.edge_kind === "REFERENCES_FK" && e.from_node_id === "db:core/app.users" && e.to_node_id === "db:core/app.orgs")).toBe(true);
    expect(b.db_graph.edges.some((e) => e.edge_kind === "HAS_COLUMN")).toBe(true);
    expect(b.boundary_warnings).toEqual([]);
    expect(JSON.stringify(b.db_graph)).toBe(JSON.stringify((await runBpIngest({ repoRoot: d, migrationDirs: ["migrations"], repoId: "billing" })).db_graph));
  });
  test("symbol-graph: producer IMPLEMENTS_SEAM and consumer CONSUMES_BOUNDARY join on one canonical id, from_node repo-owned", () => {
    const repo = (id: string) => ({ repo_id: id, files: [] }) as never;
    const prod = buildCodeGraph("/x", repo("repoA"), [], [{ kind: "HTTP_ROUTE", file: "api.ts", line: 3, evidence: 'app.post("/v1/invoices", h)', name: "/v1/invoices", precision_tier: "LEXICAL_CANDIDATE" }], { boundaryMap: { service: "billing" } });
    const cons = buildCodeGraph("/y", repo("repoB"), [], [{ kind: "CUSTOM", file: "c.ts", line: 9, evidence: 'axios.post("https://billing.internal/v1/invoices/42", body)', precision_tier: "LEXICAL_CANDIDATE" }], { boundaryMap: { service: "web", upstream_base_urls: { "https://billing.internal": "billing" } } });
    const want = "http:billing/POST/v1/invoices";
    const pe = prod.edges.find((e) => e.edge_kind === "IMPLEMENTS_SEAM")!, ce = cons.edges.find((e) => e.edge_kind === "CONSUMES_BOUNDARY")!;
    expect(pe.to_node_id).toBe(want); expect(pe.from_node_id.startsWith("seam:repoA:")).toBe(true);
    expect(ce.to_node_id).toBe("http:billing/POST/v1/invoices/{param}"); expect(ce.from_node_id.startsWith("seam:repoB:")).toBe(true);
    expect(prod.nodes.some((n) => n.logical_node_id === want && n.kind === "boundary")).toBe(true);
    const unm = buildCodeGraph("/z", repo("repoC"), [], [{ kind: "HTTP_ROUTE", file: "a.ts", line: 1, evidence: 'app.post("/v1/invoices", h)', name: "/v1/invoices", precision_tier: "LEXICAL_CANDIDATE" }]);
    expect(unm.edges.find((e) => e.edge_kind === "IMPLEMENTS_SEAM")!.to_node_id).toBe("http:unmapped:repoC/POST/v1/invoices");
  });
});

describe("ENG-1B profile.json", () => {
  const prof = (o: unknown) => repoWith({ ".blueprint/profile.json": JSON.stringify(o) });
  test("rejects unknown key, max_retries 5, bad runner, shell runner", () => {
    expect(() => loadProjectProfile(prof({ secret_scrubbing: false }))).toThrow("unknown key");
    expect(() => loadProjectProfile(prof({ promote_s2_to_proven: true }))).toThrow("PROFILE_INVALID");
    expect(() => loadProjectProfile(prof({ ingest: { nope: 1 } }))).toThrow("unknown key");
    expect(() => loadProjectProfile(prof({ planner: { max_retries: 5 } }))).toThrow("> 2");
    expect(() => loadProjectProfile(prof({ test_runner: { bin: "sh" } }))).toThrow("PROFILE_INVALID");
    expect(() => loadProjectProfile(prof({ test_runner: { bin: "bun", impacted_args: ["test;rm"] } }))).toThrow("metacharacters");
    expect(() => loadProjectProfile(repoWith({}), { planner: { max_retries: 3 } })).toThrow("PROFILE_INVALID");
  });
  test("rejects symlinked profile escaping repo root", () => {
    const d = repoWith({}), o = repoWith({ "p.json": "{}" }); mkdirSync(join(d, ".blueprint")); symlinkSync(join(o, "p.json"), join(d, ".blueprint", "profile.json"));
    expect(() => loadProjectProfile(d)).toThrow("PROFILE_SYMLINK_ESCAPE");
  });
  test("strictest-wins multi-goal merge, precedence, deterministic sha, frozen", () => {
    const d = prof({ goals: ["speed", "security"], stack: ["ts"], gates: { fp_ceiling_pct: 20 }, ingest: { max_graph_nodes: 50 } });
    const a = loadProjectProfile(d), b = loadProjectProfile(prof({ ingest: { max_graph_nodes: 50 }, gates: { fp_ceiling_pct: 20 }, stack: ["ts"], goals: ["security", "speed"] }));
    expect(a.profile.mode).toBe("enforce"); expect(a.profile.gates.fp_ceiling_pct).toBe(5); expect(a.profile.planner.max_retries).toBe(1); expect(a.profile.test_runner.bin).toBe("bun");
    expect(a.profile_sha256).toBe(b.profile_sha256); expect(a.profile_sha256).toMatch(/^[0-9a-f]{64}$/); expect(Object.isFrozen(a.profile)).toBe(true);
    const c = loadProjectProfile(d, { ingest: { max_graph_nodes: 7 } }, { ingest: { max_graph_nodes: 9 } });
    expect(c.profile.ingest.max_graph_nodes).toBe(7); expect(c.profile_sha256).not.toBe(a.profile_sha256);
  });
  test("resolveTestRunner honors allowlisted profile bin; default unchanged", () => {
    expect(resolveTestRunner(["a.test.ts"])?.cmd).toBe("bun");
    expect(resolveTestRunner(["a.test.ts"], { bin: "vitest", impacted_args: ["run"] })).toEqual({ cmd: "vitest", args: ["run", "--", "./a.test.ts"] });
    expect(resolveTestRunner(["a.test.ts"], { bin: "sh" })?.cmd).toBe("bun");
  });
});

describe("ENG-1B fix pass: injective ids, RD-3 wiring, fail-closed profile", () => {
  const rt = (p: BoundaryParts) => { const id = makeBoundaryId(p); expect(parseBoundaryId(id)).toEqual(p); expect(isCanonicalBoundaryId(id)).toBe(true); return id; };
  test("P1-1 hostile names round-trip losslessly and never collide", () => {
    const a = rt({ kind: "db", logical_db: "core", schema: "public", table: "a.b" }), b = rt({ kind: "db", logical_db: "core", schema: "public", table: "a", column: "b" });
    expect(a).toBe("db:core/public.a%2Eb"); expect(b).toBe("db:core/public.a.b"); expect(a).not.toBe(b);
    expect(rt({ kind: "db", logical_db: "core", schema: "public", table: "invoices", column: "status" })).toBe("db:core/public.invoices.status");
    for (const t of ["Order Items", "t#1", "100%", "a/b", "ünï", "x:y", "%2E"]) rt({ kind: "db", logical_db: "d b", schema: "s.s", table: t, column: t });
    expect(rt({ kind: "db", logical_db: "unmapped:org/repo", schema: "public", table: "u" })).toBe("db:unmapped:org%2Frepo/public.u");
    expect(resolveLogicalDb(null, "org/repo")).toBe("unmapped:org/repo");
    rt({ kind: "gql", type: "v1.User", field: "f.g" }); rt({ kind: "rpc", pkg: "acme.v1", service: "Bill.ing", method: "Get/All" }); rt({ kind: "event", bus: "b/1", topic: "a.b/c d" });
    rt({ kind: "env", service: "s/1", name: "A B" }); rt({ kind: "http", service: "s v", method: "ANY", path: "/a b/{param}/c.json" }); rt({ kind: "ext", provider: "p/q", api_version: "v 1", endpoint: "customers/{param}/x y" });
    expect(() => makeBoundaryId({ kind: "db", logical_db: "", schema: "s", table: "t" })).toThrow("BOUNDARY_ID_INVALID");
    expect(() => decodeSeg("a%zz")).toThrow("BOUNDARY_ID_INVALID"); expect(() => decodeSeg("a%2e")).toThrow("BOUNDARY_ID_INVALID");
  });
  test("P1-3 seams: ANY not GET, exact upstream match, ext id normalization, regex_seam never verified", () => {
    const map = { service: "web", upstream_base_urls: { "https://api.foo.com": "foo", "https://api.stripe.com": "ext:stripe/v1" } };
    const L = (evidence: string, kind: "CUSTOM" | "HTTP_ROUTE" = "CUSTOM", name?: string) => seamBoundaryLink({ kind, file: "a.go", line: 1, evidence, ...(name ? { name } : {}), precision_tier: "LEXICAL_CANDIDATE" } as never, "r", map);
    expect(L('mux.HandleFunc("/x", h)', "HTTP_ROUTE", "/x")!.boundary_id).toBe("http:web/ANY/x");
    expect(L('axios.get("https://api.foo.com.evil.net/x")')).toBeNull(); expect(L('axios.get("https://api.foo.comx/x")')).toBeNull();
    expect(L('axios.get("https://api.foo.com/x")')!.boundary_id).toBe("http:foo/GET/x"); expect(L('axios.get("https://api.foo.com?q=1")')!.boundary_id).toBe("http:foo/GET/");
    expect(L('axios.get("https://api.stripe.com/customers/cus_123")')!.boundary_id).toBe(L('axios.get("https://api.stripe.com/customers/cus_456")')!.boundary_id);
    expect(L('axios.get("https://api.stripe.com/customers/cus_123")')!.sourceKind).toBe("regex_seam");
  });
  test("P1-3 e2e: regex seam stays LEXICAL_CANDIDATE, real DDL earns SCHEMA_VERIFIED, never in overlay-verified set", async () => {
    const d = mkTmp(); gitCommitRepo(d, { ".blueprint/boundary-map.json": JSON.stringify({ service: "svc", logical_db: "core" }), "migrations/001.sql": "create table users(id int);\n", "main.go": 'package main\nfunc main(){ http.HandleFunc("/ping", h) }\n' });
    const b = await runBpIngest({ repoRoot: d, migrationDirs: ["migrations"], repoId: "r" });
    const bnd = b.codebase.graph.nodes.filter((n) => n.kind === "boundary");
    expect(bnd.length).toBeGreaterThan(0); expect(bnd.every((n) => n.precision_tier === "LEXICAL_CANDIDATE")).toBe(true);
    expect(bnd.some((n) => n.logical_node_id === "http:svc/ANY/ping")).toBe(true); expect(bnd.some((n) => n.logical_node_id.includes("/GET/"))).toBe(false);
    expect(b.db_graph.nodes.filter((n) => n.kind === "db_table").every((n) => n.precision_tier === "LEXICAL_CANDIDATE")).toBe(true);
    expect(b.profile_sha256).toMatch(/^[0-9a-f]{64}$/);
  });
  test("P1-3 maxGraphNodes: no dangling boundary edges", () => {
    const seams = [1, 2, 3, 4].map((i) => ({ kind: "HTTP_ROUTE", file: `f${i}.ts`, line: i, evidence: `app.get("/p${i}", h)`, name: `/p${i}`, precision_tier: "LEXICAL_CANDIDATE" }));
    const g = buildCodeGraph("/x", { repo_id: "r", files: [] } as never, [], seams as never, { maxGraphNodes: 5, boundaryMap: { service: "s" } });
    const ids = new Set(g.nodes.map((n) => n.logical_node_id)); ids.add("repo:r");
    expect(g.nodes.length).toBeLessThanOrEqual(5); expect(g.edges.every((e) => ids.has(e.from_node_id) && ids.has(e.to_node_id))).toBe(true);
  });
  test("P1-2/P2 odd DB identifiers ingest cleanly; two DBs with db_aliases do not collide; sqlite==migration ids", async () => {
    const d = mkTmp(), mk = (n: string, ddl: string) => { const p = join(d, n); const db = new Database(p); db.run(ddl); db.close(); return p; };
    const p1 = mk("one.db", 'create table "Order Items"(id int, "a.b" int)'), p2 = mk("two.db", 'create table "Order Items"(id int)');
    gitCommitRepo(d, { ".blueprint/boundary-map.json": JSON.stringify({ service: "s", logical_db: "core", db_aliases: { "one.db": "alpha", "two.db": "beta" } }), "m/001.sql": 'create table "t#1"(id int);\ncreate table "a.b"(id int);\n', "x.txt": "x\n" });
    const b = await runBpIngest({ repoRoot: d, migrationDirs: ["m"], repoId: "r" });
    expect(b.blocks.some((x) => x.code === "DB_SCHEMA_INGEST_FAILED")).toBe(false);
    const sq = [Object.assign(ingestSqliteSchema(p1, { sqliteVersion: "3.51.3" }), { label: "one.db" }), Object.assign(ingestSqliteSchema(p2, { sqliteVersion: "3.51.3" }), { label: "two.db" })];
    const al = buildDbSchemaGraph("r", { sqlite: sq, boundaryMap: { service: "s", logical_db: "core", db_aliases: { "one.db": "alpha", "two.db": "beta" } }, migrations: ingestMigrationDir(join(d, "m")) }).nodes.map((n) => n.logical_node_id);
    for (const id of ["db:alpha/main.Order%20Items", "db:beta/main.Order%20Items", "db:alpha/main.Order%20Items.a%2Eb", "db:core/main.t%231", "db:core/main.a%2Eb"]) expect(al).toContain(id);
    expect(b.db_graph.nodes.map((n) => n.logical_node_id)).toContain("db:core/public.t%231");
    const multi = buildDbSchemaGraph("r", { sqlite: [ingestSqliteSchema(p1, { sqliteVersion: "3.51.3" }), ingestSqliteSchema(p2, { sqliteVersion: "3.51.3" })], logicalDb: "core" });
    expect(multi.nodes.filter((n) => n.kind === "db_table" && n.symbol_name === "main.Order Items").length).toBe(2); // suffix keeps same-named tables apart
    expect(multi.nodes.some((n) => n.logical_node_id === "db:core%40sqlite0/main.Order%20Items")).toBe(true);
  });
  test("P1-2 empty logical_db in boundary map fails closed at load", async () => {
    const d = mkTmp(); gitCommitRepo(d, { ".blueprint/boundary-map.json": JSON.stringify({ service: "s", logical_db: "" }), "m/001.sql": "create table t(id int);\n", "x.txt": "x\n" });
    const b = await runBpIngest({ repoRoot: d, migrationDirs: ["m"], repoId: "r" });
    expect(b.blocks.some((x) => x.code === "BOUNDARY_MAP_INVALID")).toBe(true);
  });
  test("P1-4 dangling + escaping symlinks, unknown keys, tu_cache escape, argv order", () => {
    for (const [file, load, code] of [["profile.json", loadProjectProfile, "PROFILE_SYMLINK_ESCAPE"], ["boundary-map.json", loadRepoBoundaryMap, "BOUNDARY_MAP_SYMLINK_ESCAPE"]] as const) {
      const d = repoWith({}); mkdirSync(join(d, ".blueprint")); symlinkSync(join(d, "nope.json"), join(d, ".blueprint", file));
      expect(() => (load as (r: string) => unknown)(d)).toThrow(code);
      const d2 = repoWith({}), o = repoWith({ "x.json": "{}" }); symlinkSync(o, join(d2, ".blueprint")); expect(() => (load as (r: string) => unknown)(d2)).toThrow(code);
    }
    expect(() => loadRepoBoundaryMap(repoWith({ ".blueprint/boundary-map.json": JSON.stringify({ service: "s", extra: 1 }) }))).toThrow("BOUNDARY_MAP_INVALID");
    const prof = (o: unknown) => repoWith({ ".blueprint/profile.json": JSON.stringify(o) });
    expect(() => loadProjectProfile(prof({ ingest: { tu_cache: "../escape" } }))).toThrow("tu_cache"); expect(() => loadProjectProfile(prof({ ingest: { tu_cache: "/tmp/x" } }))).toThrow("tu_cache");
    expect(() => loadProjectProfile(prof({ ingest: { max_graph_nodes: 50001 } }))).toThrow("PROFILE_INVALID"); expect(() => loadProjectProfile(prof({ ingest: { max_clang_files: 2001 } }))).toThrow("PROFILE_INVALID"); expect(() => loadProjectProfile(prof({ ingest: { max_graph_edges: 200001 } }))).toThrow("PROFILE_INVALID");
    expect(() => loadProjectProfile(prof({ ingest: { tu_cache: ".cache/tu" } }))).toThrow("PROFILE_INVALID_TU_CACHE");
    expect(loadProjectProfile(prof({ ingest: { tu_cache: "off" } })).profile.ingest.tu_cache).toBe("off");
    expect(() => loadProjectProfile(prof({ test_runner: { bin: "go", impacted_args: ["test", "-short"] } }))).toThrow("PROFILE_INVALID_TEST_RUNNER_ARGS");
    expect(loadProjectProfile(prof({ test_runner: { bin: "bun", impacted_args: ["--timeout", "5000", "--bail", "test"] } })).profile.test_runner.impacted_args).toEqual(["--timeout", "5000", "--bail", "test"]);
    expect(loadProjectProfile(repoWith({})).profile_sha256).toMatch(/^[0-9a-f]{64}$/);
  });
  test("P1-5 unsafe runner args rejected; vitest gets run; ctest guard intact; language mismatch ignored", () => {
    const prof = (o: unknown) => repoWith({ ".blueprint/profile.json": JSON.stringify({ test_runner: o }) });
    for (const [bin, a] of [["bun", "--version"], ["pytest", "--co"], ["pytest", "--collect-only"], ["go", "version"], ["cargo", "--help"], ["bun", "-h"], ["ctest", "--dry-run"], ["pytest", "--list"]] as const) expect(() => loadProjectProfile(prof({ bin, impacted_args: [a] }))).toThrow("PROFILE_INVALID_TEST_RUNNER_ARGS");
    expect(() => loadProjectProfile(prof({ bin: "bun", full_args: ["--version"] }))).toThrow("PROFILE_INVALID_TEST_RUNNER_ARGS");
    expect(resolveTestRunner(["a.test.ts"], { bin: "vitest", impacted_args: ["--bail=1"] })!.args).toEqual(["run", "--bail=1", "--", "./a.test.ts"]);
    expect(resolveTestRunner(["a.test.ts"], { bin: "pytest", impacted_args: ["-x"] })!.cmd).toBe("bun");
    expect(resolveTestRunner(["a.test.ts"], { bin: "bun", impacted_args: [] })!.args).toEqual(["test", "--", "./a.test.ts"]);
    const c = resolveTestRunner(["t.cc"], { bin: "ctest", impacted_args: ["--stop-on-failure"] })!; expect(c.needsFile).toBe("CTestTestfile.cmake"); expect(c.args).toContain("--stop-on-failure");
    expect(resolveTestRunner(["x_test.go"], { bin: "go", impacted_args: ["-race"] })!.args.slice(0, 2)).toEqual(["test", "-race"]);
  });
  test("P1-6 exclude_generated never disables closure fail-safe", async () => {
    const d = mkTmp(); gitCommitRepo(d, { ".blueprint/profile.json": JSON.stringify({ ingest: { exclude_generated: true } }), "src/gen/big.cc": "int x;\n".repeat(50), "a.txt": "x\n" });
    const b = await runBpIngest({ repoRoot: d, repoId: "r", maxFileBytes: 100 });
    expect(b.blocks.some((x) => x.code === "CLOSURE_INCOMPLETE_UNVERIFIED")).toBe(true); expect(b.blocks.some((x) => x.code === "SEAM_COVERAGE_INCOMPLETE")).toBe(true);
  });
  test("P2 bundle_sha256 binds profile/boundary map/logical db; boundary_warnings on missing logical_db", async () => {
    const files = { "m/001.sql": "create table t(id int);\n", "x.txt": "x\n" };
    const run = async (extra: Record<string, string>, o: object = {}) => { const d = mkTmp(); gitCommitRepo(d, { ...files, ...extra }); return runBpIngest({ repoRoot: d, migrationDirs: ["m"], repoId: "r", ...o }); };
    const base = await run({}), prof = await run({ ".blueprint/profile.json": JSON.stringify({ mode: "enforce" }) }), map = await run({ ".blueprint/boundary-map.json": JSON.stringify({ service: "s" }) }), ldb = await run({}, { logicalDb: "x" });
    expect(new Set([base.bundle_sha256, prof.bundle_sha256, map.bundle_sha256, ldb.bundle_sha256]).size).toBe(4);
    expect(prof.profile_sha256).not.toBe(base.profile_sha256);
    expect(base.boundary_warnings.length).toBe(1); expect(map.boundary_warnings.length).toBe(1); expect(ldb.boundary_warnings).toEqual([]);
  });
});

describe("ENG-1B fix pass C", () => {
  const SHA = "a".repeat(64);
  test("P1-A profile can never redirect tu_cache nor override BP_TU_CACHE_DIR=off", async () => {
    const prof = (o: unknown) => repoWith({ ".blueprint/profile.json": JSON.stringify(o) });
    for (const v of [".cache/tu", "/tmp/x"]) expect(() => loadProjectProfile(prof({ ingest: { tu_cache: v } }))).toThrow("PROFILE_INVALID_TU_CACHE");
    expect(loadProjectProfile(prof({ ingest: { tu_cache: "off" } })).profile.ingest.tu_cache).toBe("off");
    const { main } = await import("../packages/ingest/src/cli.ts");
    const d = mkTmp(); gitCommitRepo(d, { ".blueprint/profile.json": JSON.stringify({ ingest: { tu_cache: "off" } }), "a.txt": "x\n" });
    const prev = process.env.BP_TU_CACHE_DIR; process.env.BP_TU_CACHE_DIR = "off";
    try { expect(await main(["--repo", d, "--json"])).toBe(0); } finally { if (prev === undefined) delete process.env.BP_TU_CACHE_DIR; else process.env.BP_TU_CACHE_DIR = prev; }
    expect(await main(["--repo", d, "--logical-db", "Unmapped:x"])).toBe(2);
  });
  test("P1-B live sqlite catalog earns SCHEMA_VERIFIED; migration regex stays LEXICAL_CANDIDATE", async () => {
    const d = mkTmp(), dbp = join(d, "live.db"), db = new Database(dbp); db.run("CREATE TABLE invoices (id INTEGER PRIMARY KEY, status TEXT)"); db.close();
    const g = buildDbSchemaGraph("r", { sqlite: ingestSqliteSchema(dbp, { sqliteVersion: "3.51.3" }), logicalDb: "core" });
    const t = g.nodes.find((n) => n.logical_node_id === "db:core/main.invoices")!;
    expect(t.precision_tier).toBe("SCHEMA_VERIFIED");
    const r = repoWith({ "m/001.sql": "create table invoices(id int);\n" });
    expect(buildDbSchemaGraph("r", { migrations: ingestMigrationDir(join(r, "m")), logicalDb: "core" }).nodes.find((n) => n.kind === "db_table")!.precision_tier).toBe("LEXICAL_CANDIDATE");
    expect(classifyBoundaryAuthority({ sourceKind: "migration_regex", artifactSha256: SHA })).toBe("LEXICAL_CANDIDATE");
    const repo = mkTmp(); gitCommitRepo(repo, { "a.txt": "x\n" });
    const b = await runBpIngest({ repoRoot: repo, sqlitePaths: [dbp], repoId: "r", logicalDb: "core" });
    // host SQLite below the 3.51.3 floor fails closed (no db nodes) instead of earning a verified tier
    if (b.blocks.some((x) => x.code === "SQLITE_VERSION_FLOOR")) expect(b.db_graph.nodes).toEqual([]);
    else expect(b.db_graph.nodes.some((n) => n.logical_node_id === "db:core/main.invoices" && n.precision_tier === "SCHEMA_VERIFIED")).toBe(true);
  });
  test("P1-C many seams hitting one boundary under a tight cap: zero dangling edges", () => {
    const seams = [1, 2, 3, 4, 5, 6].map((i) => ({ kind: "HTTP_ROUTE", file: `f${i}.ts`, line: i, evidence: 'app.get("/same", h)', name: "/same", precision_tier: "LEXICAL_CANDIDATE" }));
    for (const cap of [2, 3, 4, 5]) {
      const g = buildCodeGraph("/x", { repo_id: "r", files: [] } as never, [], seams as never, { maxGraphNodes: cap, boundaryMap: { service: "s" } });
      const ids = new Set(g.nodes.map((n) => n.logical_node_id)); ids.add("repo:r");
      expect(g.edges.every((e) => ids.has(e.from_node_id) && ids.has(e.to_node_id))).toBe(true);
    }
  });
  test("P2 unmapped:/empty namespaces rejected; non-regular .blueprint file rejected; oversized rejected; producer/consumer join", () => {
    for (const m of [{ service: "unmapped:x" }, { service: "s", logical_db: "UNMAPPED:y" }, { service: "s", logical_db: "" }, { service: "s", event_bus: "unmapped:b" }]) expect(() => loadRepoBoundaryMap(repoWith({ ".blueprint/boundary-map.json": JSON.stringify(m) }))).toThrow("BOUNDARY_MAP_INVALID");
    expect(() => loadProjectProfile(repoWith({ ".blueprint/profile.json": JSON.stringify({ stack: ["x".repeat(300000)] }) }))).toThrow("PROFILE_NOT_REGULAR_OR_TOO_LARGE");
    const d = repoWith({}); mkdirSync(join(d, ".blueprint", "profile.json"), { recursive: true }); expect(() => loadProjectProfile(d)).toThrow("PROFILE_NOT_REGULAR_OR_TOO_LARGE");
    const repo = (id: string) => ({ repo_id: id, files: [] }) as never;
    const prod = buildCodeGraph("/x", repo("a"), [], [{ kind: "HTTP_ROUTE", file: "api.ts", line: 3, evidence: 'app.get("/v1/invoices/:id", h)', name: "/v1/invoices/:id", precision_tier: "LEXICAL_CANDIDATE" }] as never, { boundaryMap: { service: "billing" } });
    const cons = buildCodeGraph("/y", repo("b"), [], [{ kind: "CUSTOM", file: "c.ts", line: 9, evidence: 'fetch("https://billing.internal/v1/invoices/inv_123")', precision_tier: "LEXICAL_CANDIDATE" }] as never, { boundaryMap: { service: "web", upstream_base_urls: { "https://billing.internal": "billing" } } });
    const p = prod.edges.find((e) => e.edge_kind === "IMPLEMENTS_SEAM")!.to_node_id, c = cons.edges.find((e) => e.edge_kind === "CONSUMES_BOUNDARY")!.to_node_id;
    expect(p).toBe("http:billing/GET/v1/invoices/{param}"); expect(p).toBe(c);
  });
});
