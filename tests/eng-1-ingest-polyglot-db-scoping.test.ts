import { afterAll, describe, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { spawnSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { resolveTestRunner } from "../packages/governance/src/bp-gate-cli.ts";
import { extractSeams, compileCustomSeams } from "../packages/forge/truth1-static/seam-extractor.ts";
import { buildDbSchemaGraph, ingestMigrationDir, ingestSqliteSchema } from "../packages/ingest/src/db-intake.ts";
import { checkRuntimeEnv, crossRepoPin, probeSaas, runtimeEnvDigest, snapshotSaas, type SaasSnapshot } from "../packages/ingest/src/external-surface.ts";
import { DEFAULT_MAX_CLANG_FILES, ingestCodebase } from "../packages/ingest/src/codebase-intake.ts";
import { DEFAULT_MAX_FILE_BYTES, MAX_CACHE_BYTES, getRepoFileContent, ingestGitRepo, repoCacheBytes } from "../packages/ingest/src/repo-intake.ts";
import { ScipDecodeError, parseScipIndex } from "../packages/ingest/src/scip-parser.ts";
import { DEFAULT_MAX_GRAPH_EDGES, DEFAULT_MAX_GRAPH_NODES, type CodeGraphExtraction } from "../packages/ingest/src/symbol-graph.ts";
import { planImpactedTests } from "../packages/ingest/src/test-impact.ts";
import { gitCommitRepo, mkTmpTracker } from "./_pg-helpers.ts";

const { mkTmp, cleanup } = mkTmpTracker("bp-eng1-");
afterAll(cleanup);

const vi = (n: number): number[] => { const o: number[] = []; while (n > 127) { o.push((n & 127) | 128); n = Math.floor(n / 128); } o.push(n); return o; };
const ld = (f: number, b: number[] | Uint8Array): number[] => [...vi(f * 8 + 2), ...vi(b.length), ...b];
const s = (f: number, t: string) => ld(f, new TextEncoder().encode(t));
const occ = (sym: string, line: number, roles: number) => ld(2, [...ld(1, [line, 0, 3]), ...s(2, sym), ...vi(3 * 8), ...vi(roles)]);
const doc = (path: string, occs: number[][]) => ld(2, [...s(1, path), ...occs.flat()]);
const SYM = "scip-go gomod example 1.0 pkg/Foo().";

describe("ENG-1 #1 SCIP parser", () => {
  const idx = new Uint8Array([...doc("a.go", [occ(SYM, 4, 1)]), ...doc("b.go", [occ(SYM, 9, 0)])]);
  test("decodes documents/occurrences into COMPILER_EXACT nodes + DEFINES/REFERENCES/CALLS edges", () => {
    const g = parseScipIndex(idx, "r1");
    expect(g.documents).toBe(2); expect(g.truncated).toBe(false);
    expect(g.nodes.every((n) => n.precision_tier === "COMPILER_EXACT")).toBe(true);
    const sym = g.nodes.find((n) => n.kind === "scip_symbol")!;
    expect([sym.file_path, sym.line]).toEqual(["a.go", 5]);
    const kinds = g.edges.map((e) => `${e.from_node_id}>${e.edge_kind}`).sort();
    expect(kinds).toEqual(["scipdoc:r1:a.go>DEFINES", "scipdoc:r1:b.go>CALLS", "scipdoc:r1:b.go>REFERENCES"]);
    expect(parseScipIndex(idx, "r1")).toEqual(g);
  });
  test("fails closed on truncated, unsafe-path and bad-wire input", () => {
    expect(() => parseScipIndex(idx.subarray(0, idx.length - 3), "r1")).toThrow(ScipDecodeError);
    expect(() => parseScipIndex(new Uint8Array(doc("../etc/passwd", [])), "r1")).toThrow(ScipDecodeError);
    expect(() => parseScipIndex(new Uint8Array([0x0f]), "r1")).toThrow(ScipDecodeError);
    expect(() => parseScipIndex(new Uint8Array([0x80]), "r1")).toThrow(ScipDecodeError);
  });
  test("caps set truncated instead of growing unbounded", () => {
    expect(parseScipIndex(idx, "r1", { maxNodes: 1 }).truncated).toBe(true);
  });
});

describe("ENG-1 #2 DB schema graph", () => {
  test("SQLite FKs + migration DDL become SCHEMA_VERIFIED nodes and REFERENCES_FK edges", () => {
    const d = mkTmp(), dbp = join(d, "t.db"), db = new Database(dbp);
    db.run("create table users(id integer primary key)"); db.run("create table posts(id integer primary key, uid integer references users(id))"); db.close();
    mkdirSync(join(d, "mig")); writeFileSync(join(d, "mig", "001.sql"), "create table orgs(id int);\ncreate table teams(id int, org_id int references orgs(id));\n");
    const g = buildDbSchemaGraph("r1", { sqlite: ingestSqliteSchema(dbp, { sqliteVersion: "3.51.3" }), migrations: ingestMigrationDir(join(d, "mig")) });
    expect(g.nodes.filter((n) => n.file_path === "db:sqlite").every((n) => n.precision_tier === "SCHEMA_VERIFIED")).toBe(true);
    const ids = new Set(g.nodes.map((n) => n.logical_node_id));
    for (const id of ["db:unmapped:r1/main.users", "db:unmapped:r1/main.posts.uid", "db:unmapped:r1/main.teams"]) expect(ids.has(id)).toBe(true);
    expect(g.nodes.some((n) => n.kind === "db_migration")).toBe(true);
    const fks = g.edges.filter((e) => e.edge_kind === "REFERENCES_FK").map((e) => `${e.from_node_id}>${e.to_node_id}`);
    expect(fks).toEqual(["db:unmapped:r1/main.posts>db:unmapped:r1/main.users", "db:unmapped:r1/main.teams>db:unmapped:r1/main.orgs"]);
    expect(g.edges.some((e) => e.edge_kind === "HAS_COLUMN")).toBe(true);
  });
  test("synthetic PG constraint 'f' yields an FK edge", () => {
    const pg = { database: "d", schema_sha256: "b".repeat(64), tables: [{ schema: "public", name: "a" }, { schema: "public", name: "b" }], columns: [{ schema: "public", table: "a", name: "bid" }], constraints: [{ schema: "public", table: "a", type: "f", ref_schema: "public", ref_table: "b", definition: "FOREIGN KEY (bid) REFERENCES public.b(id)" }] };
    const g = buildDbSchemaGraph("r1", { pg: pg as never });
    expect(g.edges.some((e) => e.edge_kind === "REFERENCES_FK" && e.from_node_id === "db:unmapped:r1/public.a" && e.to_node_id === "db:unmapped:r1/public.b")).toBe(true);
  });
});

describe("ENG-1 #4 caps, bounded LRU, repo identity", () => {
  test("raised defaults", () => {
    expect([DEFAULT_MAX_GRAPH_NODES, DEFAULT_MAX_GRAPH_EDGES, DEFAULT_MAX_CLANG_FILES, DEFAULT_MAX_FILE_BYTES]).toEqual([10_000, 40_000, 250, 4 * 1024 * 1024]);
  });
  test("content cache stays under MAX_CACHE_BYTES and evicted files are re-read on demand", async () => {
    const d = mkTmp(), files: Record<string, string> = {};
    for (let i = 0; i < 12; i++) files[`f${i}.txt`] = String(i % 10).repeat(3 * 1024 * 1024);
    gitCommitRepo(d, files);
    const repo = await ingestGitRepo(d);
    expect(repo.files.length).toBe(12);
    expect(repoCacheBytes(repo)).toBeLessThanOrEqual(MAX_CACHE_BYTES);
    for (let i = 0; i < 12; i++) expect(getRepoFileContent(d, repo, `f${i}.txt`)?.length).toBe(3 * 1024 * 1024);
    expect(repoCacheBytes(repo)).toBeLessThanOrEqual(MAX_CACHE_BYTES);
  }, 60_000);
  test("explicit repoId is honoured; case-distinct files kept with warning unless strict", async () => {
    const d = mkTmp(); gitCommitRepo(d, { "x.txt": "x\n" });
    const g = (...a: string[]) => spawnSync("git", ["-C", d, ...a], { encoding: "utf8" });
    for (const [n, c] of [["Foo.ts", "export const a = 1;\n"], ["foo.ts", "export const b = 2;\n"]] as const) g("update-index", "--add", "--cacheinfo", `100644,${spawnSync("git", ["-C", d, "hash-object", "-w", "--stdin"], { input: c, encoding: "utf8" }).stdout.trim()},${n}`);
    g("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "case");
    const r = await ingestGitRepo(d, { repoId: "pinned" });
    expect(r.repo_id).toBe("pinned");
    expect(r.files.map((f) => f.path).sort()).toEqual(["Foo.ts", "foo.ts", "x.txt"]);
    expect(r.warnings.some((w) => w.startsWith("CASE_COLLISION_PORTABILITY"))).toBe(true);
    const strict = await ingestGitRepo(d, { strictCaseCollisionExclude: true });
    expect(strict.excluded.filter((e) => e.reason === "CASE_COLLISION").length).toBe(2);
  });
});

describe("ENG-1 #5 scoped test-impact", () => {
  const node = (file: string, kind: string, id: string) => ({ logical_node_id: id, file_path: file, symbol_name: id, kind, line: 1, precision_tier: "LEXICAL_CANDIDATE" });
  const graph = { nodes: [node("src/a.ts", "ts_module", "a"), node("tests/a.test.ts", "ts_module", "t")], edges: [{ from_node_id: "t", to_node_id: "a", edge_kind: "IMPORTS", precision_tier: "LEXICAL_CANDIDATE" }], truncated: false, graph_sha256: "x" } as unknown as CodeGraphExtraction;
  test("unrelated missing Go/C++ frontend does not force the full suite for a TS change", () => {
    const p = planImpactedTests(["src/a.ts"], graph, { blocks: [{ code: "FRONTEND_MISSING", scope: "go:go" }, { code: "FRONTEND_FAILED", scope: "cpp:clang" }] });
    expect(p.full_suite_required).toBe(false); expect(p.selected_tests).toEqual(["tests/a.test.ts"]);
  });
  test("a changed file whose own frontend failed still escalates (sabotage)", () => {
    expect(planImpactedTests(["src/a.ts"], graph, { blocks: [{ code: "FRONTEND_FAILED", scope: "typescript:tsc" }] }).full_suite_required).toBe(true);
  });
  test("excluded unrelated big data file does not escalate", async () => {
    const d = mkTmp(); gitCommitRepo(d, { "src/a.ts": "export const a = 1;\n", "tests/a.test.ts": 'import "../src/a";\n', "data/big.json": "x".repeat(5 * 1024 * 1024) });
    const repo = await ingestGitRepo(d);
    expect(repo.excluded.some((e) => e.path === "data/big.json")).toBe(true);
    expect(planImpactedTests(["src/a.ts"], graph, { repo }).full_suite_required).toBe(false);
  }, 30_000);
});

describe("ENG-1 5B external surface, seams, runners", () => {
  const snap: SaasSnapshot = { vendor: "stripe", endpoint: "/v1/charges", schema_sha256: "aa", observed_at_s: 1000, ttl_seconds: 100 };
  test("external SaaS drift on sha divergence and TTL expiry", () => {
    expect(snapshotSaas(snap).id).toBe("ext:saas:stripe:/v1/charges");
    expect(probeSaas(snap, { schema_sha256: "aa", now_s: 1050 })).toBeNull();
    expect(probeSaas(snap, { schema_sha256: "bb", now_s: 1050 })?.reason).toBe("SHA_DIVERGED");
    expect(probeSaas(snap, { schema_sha256: "aa", now_s: 1101 })?.reason).toBe("TTL_EXPIRED");
  });
  test("cross-repo pin compat range and runtime env digest", () => {
    const pin = { consumer: "web", producer: "api", min_producer_version: "1.2.0", max_producer_version: "1.9" };
    expect(crossRepoPin(pin, "1.5.3").compatible).toBe(true);
    expect(crossRepoPin(pin, "2.0.0").compatible).toBe(false);
    expect(crossRepoPin(pin, "garbage").compatible).toBe(false);
    expect(crossRepoPin(pin, "1.5.3").edge.kind).toBe("CROSS_REPO_CONSUMES");
    const d = runtimeEnvDigest({ A: "1" }, ["A", "B"]);
    expect(checkRuntimeEnv(d, { A: "1" }, ["A", "B"])).toBeNull();
    expect(checkRuntimeEnv(d, { A: "2" }, ["A", "B"])?.kind).toBe("EXTERNAL_SCHEMA_DRIFT");
  });
  test("universal seams: Kafka, Temporal, Prisma, gRPC, K8s, migration, Redis, HTTP route", () => {
    const r = extractSeams([
      { path: "src/q.ts", content: 'const k = new Kafka({});\nimport { proxyActivities } from "@temporalio/workflow";\nconst p = new PrismaClient();\nconst t = initTRPC.create();\nredis.get("user:1");\n' },
      { path: "deploy/app.yaml", content: "apiVersion: apps/v1\nkind: Deployment\n" },
      { path: "db/migrations/001.sql", content: "CREATE TABLE users (id int);\n" },
      { path: "svc.py", content: '@app.get("/health")\ndef h(): pass\n' },
    ]);
    for (const k of ["QUEUE_KAFKA_SQS", "WORKFLOW_TEMPORAL", "ORM_PRISMA_DRIZZLE", "GRPC_TRPC", "REDIS_CACHE_KEY", "K8S_MANIFEST", "SQL_MIGRATION", "HTTP_ROUTE"]) expect(r.kinds_found).toContain(k as never);
  });
  test("custom .blueprint/seams.json patterns work; ReDoS-prone/oversized are rejected", () => {
    const c = compileCustomSeams(JSON.stringify({ patterns: [{ name: "ok", regex: "FEATURE_FLAG_\\w+" }, { name: "evil", regex: "(a+)+$" }, { name: "long", regex: "a".repeat(300) }, { name: "bad", regex: "(" }] }));
    expect(c.rules.length).toBe(1); expect(c.rejected.sort()).toEqual(["bad", "evil", "long"]);
    expect(extractSeams([{ path: "x.ts", content: "const f = FEATURE_FLAG_X;\n" }], c.rules).kinds_found).toContain("CUSTOM");
    expect(compileCustomSeams("{not json").rejected.length).toBe(1);
  });
  test("polyglot runner resolver: allowlisted argv, no shell metachar", () => {
    expect(resolveTestRunner(["tests/a.test.ts"])).toEqual({ cmd: "bun", args: ["test", "--", "./tests/a.test.ts"] });
    expect(resolveTestRunner(["t/test_a.py"])?.cmd).toBe("pytest");
    expect(resolveTestRunner(["pkg/a_test.go"])).toEqual({ cmd: "go", env: { GOPROXY: "off", GOTOOLCHAIN: "local", GOFLAGS: "-mod=readonly" }, args: ["test", "./pkg"] });
    expect(resolveTestRunner(["x.rs"])?.cmd).toBe("cargo");
    expect(resolveTestRunner(["t.cpp"])?.cmd).toBe("ctest");
    expect(resolveTestRunner(["a.test.ts; echo pwned"])).toBeNull();
    expect(resolveTestRunner(["--evil.py"])).toBeNull();
    expect(resolveTestRunner(["a.test.ts", "b.py"])).toBeNull();
  });
});

describe("ENG-1-b blind-critic P1 regressions", () => {
  const mkRepo = async (files: Record<string, string>) => { const d = mkTmp(); gitCommitRepo(d, files); return { d, repo: await ingestGitRepo(d) }; };
  test("P1-1 dynamic seam block scopes to the emitting file only", async () => {
    const { d, repo } = await mkRepo({ "src/dyn.ts": "const k = process.env[name];\n", "src/clean.ts": "export const a = 1;\n" });
    const cb = await ingestCodebase(d, repo, {});
    const seam = cb.blocks.filter((b) => b.code === "SEAM_COVERAGE_INCOMPLETE");
    expect(seam.map((b) => b.scope)).toEqual(["repo:src/dyn.ts"]);
  });
  test("P1-2/3 failed go list emits 0 COMPILER_EXACT nodes; TS regex edges stay LEXICAL_CANDIDATE under tsc", async () => {
    const { d, repo } = await mkRepo({ "go.mod": "module ex\n\ngo 1.21\n", "a/a.go": "package a\nimport \"nonexistent.invalid/zzz\"\n", "tsconfig.json": '{"compilerOptions":{"noEmit":true},"include":["src"]}', "src/a.ts": "import { b } from './b';\nexport const a = b;\n", "src/b.ts": "export const b = 1;\n" });
    const cb = await ingestCodebase(d, repo, {});
    expect(cb.graph.nodes.filter((n) => n.logical_node_id.startsWith("gopkg:") && n.precision_tier === "COMPILER_EXACT").length).toBe(0);
    expect(cb.blocks.some((b) => b.scope === "go" && /^FRONTEND_(FAILED|MISSING|TIMEOUT)$/.test(b.code))).toBe(true);
    expect(cb.graph.edges.filter((e) => e.edge_kind === "IMPORTS" && e.precision_tier === "COMPILER_EXACT").length).toBe(0);
  }, 60_000);
  test("P1-4 SCIP relative_path unknown to repo.files is rejected (fail closed)", async () => {
    const { d, repo } = await mkRepo({ "src/a.go": "package a\n", "config/secrets.json": "{}\n" });
    for (const bad of ["not/in/repo.go", "config/secrets.json"]) {
      writeFileSync(join(d, "x.scip"), new Uint8Array(doc(bad, [occ(SYM, 1, 1)])));
      const cb = await ingestCodebase(d, repo, { scipPaths: ["x.scip"] });
      expect(cb.blocks.some((b) => b.code === "SCIP_DECODE_FAILED")).toBe(true);
      expect(cb.graph.nodes.some((n) => n.file_path === bad)).toBe(false);
    }
    writeFileSync(join(d, "x.scip"), new Uint8Array(doc("src/a.go", [occ(SYM, 1, 1)])));
    expect((await ingestCodebase(d, repo, { scipPaths: ["x.scip"] })).graph.nodes.some((n) => n.file_path === "src/a.go" && n.precision_tier === "COMPILER_EXACT")).toBe(true);
  });
  test("P1-5 excluded oversized intermediate code file forces the full suite", async () => {
    const { repo } = await mkRepo({ "src/a.ts": "export const a = 1;\n", "src/mid.ts": "x".repeat(5 * 1024 * 1024), "tests/a.test.ts": 'import "../src/a";\n' });
    expect(repo.excluded.some((e) => e.path === "src/mid.ts")).toBe(true);
    const g = { nodes: [], edges: [], truncated: false, graph_sha256: "x" } as unknown as CodeGraphExtraction;
    expect(planImpactedTests(["src/a.ts"], g, { repo }).fallback_reasons).toContain("SEAM_COVERAGE_INCOMPLETE");
  }, 30_000);
  test("P1-6 ctest is fail-closed on zero tests; go/cargo run offline", () => {
    expect(resolveTestRunner(["t.cpp"])?.args).toEqual(["--no-tests=error", "--output-on-failure"]);
    expect(resolveTestRunner(["t.cpp"])?.needsFile).toBe("CTestTestfile.cmake");
    expect(resolveTestRunner(["a_test.go"])?.env?.GOPROXY).toBe("off");
    expect(resolveTestRunner(["x.rs"])?.args).toContain("--offline");
  });
  test("P1-7 multi migration dirs, block comments, quoted schema.table, TEMP/UNLOGGED and columns", () => {
    const d = mkTmp(); mkdirSync(join(d, "m1")); mkdirSync(join(d, "m2"));
    writeFileSync(join(d, "m1", "001.sql"), '/* create table ghost(id int); */\nCREATE UNLOGGED TABLE "app"."orders"(id int, uid int REFERENCES "app"."users"(id), PRIMARY KEY (id));\n');
    writeFileSync(join(d, "m2", "001.sql"), "CREATE TEMP TABLE scratch(n int, label varchar(10) not null);\n");
    const g = buildDbSchemaGraph("r1", { migrations: [ingestMigrationDir(join(d, "m1")), ingestMigrationDir(join(d, "m2"))] });
    const ids = new Set(g.nodes.map((n) => n.logical_node_id));
    for (const id of ["db:unmapped:r1/app.orders", "db:unmapped:r1/app.users", "db:unmapped:r1/public.scratch", "db:unmapped:r1/app.orders.id", "db:unmapped:r1/app.orders.uid", "db:unmapped:r1/public.scratch.label"]) expect(ids.has(id)).toBe(true);
    expect(ids.has("db:unmapped:r1/public.ghost")).toBe(false);
    expect(ids.has("db:unmapped:r1/public.orders.PRIMARY")).toBe(false);
  });
  test("P1-8 non-git dir with custom repo-id re-reads evicted files from the filesystem; bad ids rejected", async () => {
    const d = mkTmp();
    for (let i = 0; i < 12; i++) writeFileSync(join(d, `f${i}.txt`), String(i % 10).repeat(3 * 1024 * 1024));
    const repo = await ingestGitRepo(d, { repoId: "custom-id" });
    expect(repo.source_kind).toBe("fs");
    for (let i = 0; i < 12; i++) expect(getRepoFileContent(d, repo, `f${i}.txt`)?.length).toBe(3 * 1024 * 1024);
    await expect(ingestGitRepo(d, { repoId: "bad id;rm" })).rejects.toThrow(/INVALID_REPO_ID/);
    await expect(ingestGitRepo(d, { repoId: "a".repeat(129) })).rejects.toThrow(/INVALID_REPO_ID/);
  }, 60_000);
  test("P2 regex-only universal seams stay LEXICAL_CANDIDATE; @temporalio / @workflow.defn match", () => {
    const r = extractSeams([{ path: "deploy/app.yaml", content: "kind: Deployment\n" }, { path: "w.py", content: "@workflow.defn\nclass W: pass\n" }, { path: "w.ts", content: 'import { x } from "@temporalio/workflow";\n' }]);
    expect(r.seams.filter((x) => x.kind === "K8S_MANIFEST").every((x) => x.precision_tier === "LEXICAL_CANDIDATE")).toBe(true);
    expect(r.seams.filter((x) => x.kind === "WORKFLOW_TEMPORAL").map((x) => x.file).sort()).toEqual(["w.py", "w.ts"]);
  });
});
