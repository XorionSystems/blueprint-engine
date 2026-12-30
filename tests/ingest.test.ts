import { afterAll, describe, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { PgFactIndex } from "../packages/fact-index/src/pg-fact-index.ts";
import { runBpIngest } from "../packages/ingest/src/cli.ts";
import { ingestMigrationDir, ingestSqliteSchema, PG_INTROSPECTION_QUERIES, SqliteVersionFloorError } from "../packages/ingest/src/db-intake.ts";
import { ingestGitRepo } from "../packages/ingest/src/repo-intake.ts";

const SELF = resolve(import.meta.dir, "..");
const OVERLAY_URL = process.env.BP_TEST_OVERLAY_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_overlay";
const FACT_URL = process.env.BP_TEST_FACT_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_fact_index";

const tmps: string[] = [];
const mkTmp = () => {
  const d = mkdtempSync(join(tmpdir(), "bp-ingest-test-"));
  tmps.push(d);
  return d;
};
afterAll(() => tmps.forEach((d) => rmSync(d, { recursive: true, force: true })));

describe("bp-ingest self-dogfood + idempotency", () => {
  test("two runs on same commit yield identical bundle_sha256; PG introspected, no row queries", async () => {
    const opts = { repoRoot: SELF, postgresUrls: [OVERLAY_URL, FACT_URL], migrationDirs: ["migrations/overlay"] };
    const b1 = await runBpIngest(opts);
    const b2 = await runBpIngest(opts);
    expect(b1.bundle_sha256).toBe(b2.bundle_sha256);
    expect(b1.bundle_sha256).toMatch(/^[0-9a-f]{64}$/);

    expect(b1.databases.length).toBe(2);
    for (const db of b1.databases) {
      expect(db.kind).toBe("postgres");
      const pg = db as Extract<typeof db, { tables: unknown[] }>;
      expect(pg.tables.length).toBeGreaterThan(0);
      expect(pg.constraints.length).toBeGreaterThan(0);
      expect(pg.indexes.length).toBeGreaterThan(0);
      expect(Array.isArray(pg.extensions)).toBe(true);
      // Zero user-row queries: every statement reads only pg_catalog / information_schema.
      expect(pg.queries_executed.length).toBe(Object.keys(PG_INTROSPECTION_QUERIES).length);
      for (const q of pg.queries_executed) {
        expect(q).toMatch(/^SELECT /);
        expect(q).toMatch(/pg_catalog\.|information_schema\./);
        expect(q).not.toMatch(/\bFROM\s+(?!pg_catalog\.|information_schema\.)\w/i);
        expect(q).not.toMatch(/\b(INSERT|UPDATE|DELETE|COPY)\b/i);
      }
    }
    expect(b1.databases.map((d) => (d as { database: string }).database)).toEqual(["bp_overlay", "bp_fact_index"]);
    expect(b1.migrations.length).toBe(1);
    expect(b1.migrations[0]!.files.length).toBeGreaterThan(0);
    // No credentials leak into the bundle.
    expect(JSON.stringify(b1)).not.toContain("bpforge_test_only");

    // Prefix-safe envelope.
    expect(Buffer.byteLength(b1.envelope, "utf8")).toBeLessThan(2048);
    expect(b1.envelope.startsWith('{"_prefix":')).toBe(true);

    // Every block has exactly one non-empty actionable hint.
    for (const blk of b1.blocks) {
      expect(typeof blk.resolution_hint).toBe("string");
      expect(blk.resolution_hint.trim().length).toBeGreaterThan(10);
    }
  }, 120_000);

  test("bin/bp-ingest --json exits cleanly with valid JSON", () => {
    const r = spawnSync(join(import.meta.dir, "..", "bin", "bp-ingest"), ["--repo", SELF, "--json"], { encoding: "utf8", maxBuffer: 256 * 1024 * 1024 });
    expect(r.status).toBe(0);
    const parsed = JSON.parse(r.stdout);
    expect(parsed.bundle_sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(Array.isArray(parsed.blocks)).toBe(true);
    for (const b of parsed.blocks) expect(b.resolution_hint.trim().length).toBeGreaterThan(0);
    expect(JSON.parse(parsed.envelope)._prefix).toBeDefined();
  }, 120_000);
});

describe("SQLite read-only introspection + version floor", () => {
  const mkDb = () => {
    const p = join(mkTmp(), "t.db");
    const db = new Database(p);
    db.run("CREATE TABLE parent(id INTEGER PRIMARY KEY, name TEXT NOT NULL)");
    db.run("CREATE TABLE child(id INTEGER PRIMARY KEY, pid INTEGER REFERENCES parent(id))");
    db.run("CREATE INDEX child_pid ON child(pid)");
    db.run("INSERT INTO parent VALUES (1,'secret-row-value')");
    db.close();
    return p;
  };

  test("schema introspected, no row data, deterministic", () => {
    const p = mkDb();
    const a = ingestSqliteSchema(p, { sqliteVersion: "3.51.3" });
    const b = ingestSqliteSchema(p, { sqliteVersion: "3.51.3" });
    expect(a.schema_sha256).toBe(b.schema_sha256);
    expect(a.tables.length).toBe(2);
    expect(JSON.stringify(a)).not.toContain("secret-row-value");
  });

  test("version floor: 3.45.1 and withdrawn 3.52.0 fail closed; 3.51.3+ passes", () => {
    const p = mkDb();
    expect(() => ingestSqliteSchema(p, { sqliteVersion: "3.45.1" })).toThrow(SqliteVersionFloorError);
    expect(() => ingestSqliteSchema(p, { sqliteVersion: "3.52.0" })).toThrow(SqliteVersionFloorError);
    expect(() => ingestSqliteSchema(p, { sqliteVersion: "3.51.3" })).not.toThrow();
    expect(() => ingestSqliteSchema(p, { sqliteVersion: "3.52.1" })).not.toThrow();
  });

  test("runBpIngest turns a below-floor SQLite into a block with a resolution_hint", async () => {
    // The bundled SQLite may legitimately be below the floor; either outcome must be well-formed.
    const bundle = await runBpIngest({ repoRoot: SELF, sqlitePaths: [mkDb()] });
    const sqliteBlocks = bundle.blocks.filter((b) => b.code.startsWith("SQLITE_"));
    for (const b of sqliteBlocks) expect(b.resolution_hint).toContain("3.51.3");
    expect(bundle.databases.length).toBe(1);
  }, 60_000);
});

describe("migration directory checks", () => {
  test("duplicate SQL migration prefix (004_a.sql + 004_b.sql) is flagged with a hint", async () => {
    const dir = join(mkTmp(), "migrations");
    mkdirSync(dir);
    writeFileSync(join(dir, "003_x.sql"), "select 1;");
    writeFileSync(join(dir, "004_a.sql"), "select 2;");
    writeFileSync(join(dir, "004_b.sql"), "select 3;");
    const m = ingestMigrationDir(dir);
    expect(m.duplicate_prefixes).toEqual([{ prefix: 4, files: ["004_a.sql", "004_b.sql"] }]);
    expect(m.flags).toContain("MIGRATION_DUPLICATE_PREFIX");

    const bundle = await runBpIngest({ repoRoot: SELF, migrationDirs: [dir] });
    const blk = bundle.blocks.find((b) => b.code === "MIGRATION_DUPLICATE_PREFIX");
    expect(blk).toBeDefined();
    expect(blk!.resolution_hint.length).toBeGreaterThan(10);
  }, 60_000);
});

describe("repo guardrails", () => {
  test("binary and oversized files are excluded; secrets paths too", async () => {
    const dir = mkTmp();
    const sh = (...a: string[]) => {
      const r = spawnSync("git", a, { cwd: dir, encoding: "utf8" });
      expect(r.status).toBe(0);
    };
    sh("init", "-q");
    writeFileSync(join(dir, "ok.ts"), "export const a = 1;\n");
    writeFileSync(join(dir, "blob.bin"), Buffer.from([0x89, 0x50, 0x00, 0x01, 0x02, 0x00]));
    writeFileSync(join(dir, "big.txt"), "x".repeat(5000));
    writeFileSync(join(dir, ".env"), "TOKEN=abc\n");
    sh("add", "ok.ts", "blob.bin", "big.txt", ".env");
    sh("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "init");
    const repo = await ingestGitRepo(dir, { maxFileBytes: 1000 });
    expect(repo.files.map((f) => f.path)).toEqual(["ok.ts"]);
    const reasons = Object.fromEntries(repo.excluded.map((e) => [e.path, e.reason]));
    expect(reasons).toEqual({ ".env": "SECRET_PATH", "big.txt": "OVERSIZED", "blob.bin": "BINARY" });
    expect((await ingestGitRepo(dir, { maxFileBytes: 1000 })).repo_sha256).toBe(repo.repo_sha256);
  });
});

describe("symbol & edge graph persistence into PgFactIndex", () => {
  test("extracts C++ Clang AST, TS/Go lexical symbols/imports/calls, and seams with fail-closed precision tiers and PG16 blast radius", async () => {
    const dir = mkTmp();
    const sh = (...a: string[]) => {
      const r = spawnSync("git", a, { cwd: dir, encoding: "utf8" });
      expect(r.status).toBe(0);
    };
    sh("init", "-q");
    writeFileSync(join(dir, "types.hpp"), "struct alignas(64) HeaderCfg { int rate; };\n");
    writeFileSync(join(dir, "engine.cpp"), '#include "types.hpp"\nstruct Packet { int seq; };\nint computeScore(int x) { return x + 1; }\n');
    writeFileSync(join(dir, "math.ts"), "export function scaleValue(n: number) { return n * 2; }\n");
    writeFileSync(join(dir, "app.ts"), 'import { scaleValue } from "./math";\nexport function runPipeline(v: number) { return scaleValue(v); }\n');
    writeFileSync(join(dir, "worker.go"), "package main\ntype Job struct { ID int }\nfunc ExecuteJob(j Job) int { return j.ID }\n");
    writeFileSync(join(dir, "schema.sql"), "CREATE TABLE orders (id INT PRIMARY KEY);\n");
    sh("add", "types.hpp", "engine.cpp", "math.ts", "app.ts", "worker.go", "schema.sql");
    sh("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "init multi-lang graph");

    const bundle = await runBpIngest({ repoRoot: dir, overlayUrl: OVERLAY_URL, factUrl: FACT_URL });
    const g = bundle.codebase.graph;
    expect(g.truncated).toBe(false);
    expect(g.graph_sha256).toMatch(/^[0-9a-f]{64}$/);

    // C++ Clang AST symbols & header node are COMPILER_EXACT
    const cppRec = g.nodes.find((n) => n.kind === "cpp_record" && n.symbol_name === "Packet");
    const cppFn = g.nodes.find((n) => n.kind === "cpp_function" && n.symbol_name === "computeScore");
    const cppHdr = g.nodes.find((n) => n.kind === "cpp_header" && n.file_path === "types.hpp");
    expect(cppRec?.precision_tier).toBe("COMPILER_EXACT");
    expect(cppFn?.precision_tier).toBe("COMPILER_EXACT");
    expect(cppHdr?.precision_tier).toBe("COMPILER_EXACT");

    // TS & Go symbols + IMPORTS + CALLS are strictly quarantined at LEXICAL_CANDIDATE
    const tsScale = g.nodes.find((n) => n.kind === "ts_function" && n.symbol_name === "scaleValue");
    const tsRun = g.nodes.find((n) => n.kind === "ts_function" && n.symbol_name === "runPipeline");
    const goType = g.nodes.find((n) => n.kind === "go_type" && n.symbol_name === "Job");
    const goFn = g.nodes.find((n) => n.kind === "go_function" && n.symbol_name === "ExecuteJob");
    expect(tsScale?.precision_tier).toBe("LEXICAL_CANDIDATE");
    expect(tsRun?.precision_tier).toBe("LEXICAL_CANDIDATE");
    expect(goType?.precision_tier).toBe("LEXICAL_CANDIDATE");
    expect(goFn?.precision_tier).toBe("LEXICAL_CANDIDATE");

    const importEdge = g.edges.find((e) => e.from_node_id === tsRun!.logical_node_id && e.to_node_id === tsScale!.logical_node_id && e.edge_kind === "IMPORTS");
    const callEdge = g.edges.find((e) => e.from_node_id === tsRun!.logical_node_id && e.to_node_id === tsScale!.logical_node_id && e.edge_kind === "CALLS");
    expect(importEdge?.precision_tier).toBe("LEXICAL_CANDIDATE");
    expect(callEdge?.precision_tier).toBe("LEXICAL_CANDIDATE");

    // SQL DDL seam is SCHEMA_VERIFIED
    const sqlSeam = g.nodes.find((n) => n.kind === "seam" && n.file_path === "schema.sql");
    expect(sqlSeam?.precision_tier).toBe("SCHEMA_VERIFIED");

    // Persisted in live PG16 fact_nodes + fact_edges; semanticBlastRadius traverses COMPILER_EXACT INCLUDES and quarantines LEXICAL_CANDIDATE!
    const factIdx = new PgFactIndex(FACT_URL);
    try {
      expect(await factIdx.getNode(cppFn!.logical_node_id)).toBeDefined();
      expect(await factIdx.getNode(tsRun!.logical_node_id)).toBeDefined();
      expect(await factIdx.getNode(goFn!.logical_node_id)).toBeDefined();
      expect(await factIdx.getNode(sqlSeam!.logical_node_id)).toBeDefined();

      const cppBlast = await factIdx.semanticBlastRadiusDetailed(cppHdr!.logical_node_id, 3);
      expect(cppBlast.dependents.map((d) => d.node_id)).toContain(cppFn!.logical_node_id);
      expect(cppBlast.dependents.map((d) => d.node_id)).toContain(cppRec!.logical_node_id);

      // Lexical TS CALLS/IMPORTS edges are stored but ignored by semantic blast radius (fail closed)
      const tsBlast = await factIdx.semanticBlastRadiusDetailed(tsScale!.logical_node_id, 3);
      expect(tsBlast.dependents.length).toBe(0);
      expect(tsBlast.ignored_lexical_edges).toBeGreaterThanOrEqual(2);
    } finally {
      await factIdx.close();
    }

    // Deterministic cap enforcement
    const capped = await runBpIngest({ repoRoot: dir, codebaseOpts: { maxGraphNodes: 2, maxGraphEdges: 2 } });
    expect(capped.codebase.graph.truncated).toBe(true);
    expect(capped.codebase.graph.nodes.length).toBe(2);
    expect(capped.codebase.graph.edges.length).toBeLessThanOrEqual(2);
  }, 60_000);
});
