import { afterAll, describe, expect, test } from "bun:test";
import { mkdirSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { assertBoundaryAnchor, classifyBoundaryAuthority, isCanonicalBoundaryId, loadRepoBoundaryMap, makeBoundaryId, normalizeHttpPathTemplate, parseBoundaryId, type BoundaryParts } from "../packages/shared/src/index.ts";
import { loadProjectProfile } from "../packages/shared/src/profile.ts";
import { buildDbSchemaGraph, ingestMigrationDir } from "../packages/ingest/src/db-intake.ts";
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
    expect(() => makeBoundaryId({ kind: "env", service: "a b", name: "X" })).toThrow();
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
    expect(() => loadRepoBoundaryMap(d)).toThrow("BOUNDARY_MAP_ESCAPES_REPO");
  });
  test("RD-3: unanchored boundary stays HYPOTHESIS and cannot be promoted", () => {
    for (const k of ["llm", "freehand", "", null, undefined, "RUNTIME_TRACE_VERIFIED"]) expect(classifyBoundaryAuthority(k as never)).toBe("HYPOTHESIS");
    expect(() => assertBoundaryAnchor("SCHEMA_VERIFIED", "llm")).toThrow("BOUNDARY_UNANCHORED");
    expect(() => assertBoundaryAnchor("RUNTIME_TRACE_VERIFIED", undefined)).toThrow();
    expect(() => assertBoundaryAnchor("SCHEMA_VERIFIED", "runtime_trace_sanitized")).toThrow();
    expect(classifyBoundaryAuthority("pg_catalog")).toBe("SCHEMA_VERIFIED"); expect(classifyBoundaryAuthority("runtime_trace_sanitized")).toBe("RUNTIME_TRACE_VERIFIED");
    expect(() => assertBoundaryAnchor("SCHEMA_VERIFIED", "openapi")).not.toThrow(); expect(() => assertBoundaryAnchor("HYPOTHESIS", "llm")).not.toThrow();
  });
  test("db-intake -> cli: tables/columns/constraints/FKs land SCHEMA_VERIFIED in the bundle", async () => {
    const d = mkTmp(); gitCommitRepo(d, { ".blueprint/boundary-map.json": JSON.stringify({ service: "billing-api", logical_db: "core" }), "migrations/001.sql": "create table app.orgs(id int);\ncreate table app.users(id int, org_id int references app.orgs(id));\n", "a.txt": "x\n" });
    const b = await runBpIngest({ repoRoot: d, migrationDirs: ["migrations"], repoId: "billing" });
    const ids = new Set(b.db_graph.nodes.map((n) => n.logical_node_id));
    for (const id of ["db:core/app.users", "db:core/app.users.org_id", "db:core/app.orgs"]) expect(ids.has(id)).toBe(true);
    expect(b.db_graph.nodes.every((n) => n.precision_tier === "SCHEMA_VERIFIED")).toBe(true);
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
    expect(() => loadProjectProfile(d)).toThrow("PROFILE_PATH_ESCAPES_REPO");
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
