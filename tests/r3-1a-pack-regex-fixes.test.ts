import { describe, expect, test } from "bun:test";
import { evaluateContractPacks, type EvaluatePacksOptions } from "../packages/forge/truth1-static/contract-packs.ts";

const run = (pack: string, path: string, text: string) => evaluateContractPacks([{ path, text }], [pack]).map((f) => `${f.pack}:${f.rule}`);
const RX = "react-next-boundary", SQ = "sqlite-wal-fk";
const cli = (imp: string) => `"use client";\n${imp}\nexport const X = () => null;\n`;

describe("R3-1A react-next-boundary client-server-leak", () => {
  test("value imports of server-ish paths are flagged", () => {
    for (const imp of ['import { db } from "./server-db";', 'import { a } from "../server-auth";', 'import { db } from "./db.server";', 'import a from "../lib/auth.server.ts";',
      'import { p } from "./server/pool";', 'import fs from "node:fs";', 'import { c } from "@/lib/server-client";', 'import { d } from "./server_db";', 'import { c } from "./client.server.js";', 'import s from "./server";'])
      expect([imp, run(RX, "c.tsx", cli(imp))]).toEqual([imp, [`${RX}@1.0.0:client-server-leak`]]);
  });
  test("type-only imports, benign names and non-client files pass", () => {
    for (const imp of ['import type { User } from "./server-db";', 'import { type Session } from "./auth.server";', 'import { o } from "./observer";', 'import { p } from "./preserve-state";',
      'import { c } from "./currency-label";', 'import { o } from "./observer-panel";', 'import { s } from "./preserve-scroll";', 'import { b } from "./serverStatusBadge";',
      'import { b } from "./server-status-badge";', 'import { l } from "@/components/server-list";', 'import { a } from "@/app/server-actions";'])
      expect([imp, run(RX, "c.tsx", cli(imp))]).toEqual([imp, []]);
    expect(run(RX, "s.ts", 'import { db } from "./server-db";\n')).toEqual([]);
  });
});

describe("R3-1A sqlite-wal-fk fk-pragma", () => {
  const id = `${SQ}@1.0.0:fk-pragma`;
  test("real SQLite openers without foreign_keys are flagged", () => {
    for (const t of ['const db = new Database("app.db");', 'import { Database } from "bun:sqlite";', 'import Database from "better-sqlite3";', 'const d = new sqlite3.Database("a.db");', 'c = sqlite3.connect("a.db")',
      'import { DatabaseSync } from "node:sqlite";\nconst d = new DatabaseSync("a.db");', 'const s = require("sqlite3");', 'import sqlite3 from "sqlite3";', 'import sqlite3\nc = sqlite3.connect("a")',
      'from sqlite3 import connect', 'import aiosqlite', 'c = await aiosqlite.connect("a.db")', 'db, _ := sql.Open("sqlite3", "a.db")', 'const d = SQLite.openDatabaseSync("a.db");'])
      expect([t, run(SQ, "db.ts", t).includes(id)]).toEqual([t, true]);
  });
  test("Postgres files mentioning sqlite and PRAGMA-protected openers pass", () => {
    for (const [p, t] of [["m.sql", "-- migrated from sqlite\nCREATE TABLE t(id int);"], ["s.ts", 'const engine = "sqlite_compat"; // sqlite compat'], ["s.ts", 'metric("sqlite_rows", 1); const pg_vs_sqlite_note = 1;'],
      ["p.ts", 'async function openDatabase(pgUrl) { return new Pool({ connectionString: pgUrl }); }\nconst db = await openDatabase(url);'],
      ["d.ts", 'const db = new Database("app.db"); db.exec("PRAGMA foreign_keys = ON");']] as const)
      expect([t, run(SQ, p, t).includes(id)]).toEqual([t, false]);
  });
  test("linear-time: blank-line flood does not trigger polynomial ReDoS", () => {
    const blanks = "\n".repeat(100_000), t0 = performance.now(), r = run(SQ, "x.py", blanks), ms = performance.now() - t0;
    expect(r).toEqual([]);
    expect(ms).toBeLessThan(250);
  });
});

describe("Precision: test-path exclusion & SQL dialect gating", () => {
  const PG = "pg-pgbouncer-tx", ST = "stripe-webhook-idempotency";
  const ev = (path: string, text: string, o?: Parameters<typeof evaluateContractPacks>[2]) => evaluateContractPacks([{ path, text }], [PG], o).length;
  test("non-PG dialects (ClickHouse/MySQL/DuckDB) produce no findings", () => {
    expect(ev("db/ch.sql", "SET allow_experimental_analyzer = 1;\nCREATE TABLE t(x Int32) ENGINE = MergeTree() ORDER BY x SETTINGS max_threads = 4;")).toBe(0);
    expect(ev("db/ch2.sql", "SET enable_optimize_predicate_expression = 0;\nSELECT 1 FORMAT JSONEachRow;")).toBe(0);
    expect(ev("clickhouse/q.sql", "SET enable_http_compression = 1;")).toBe(0);
    expect(ev("db/m.sql", "SET sql_mode = 'STRICT_ALL_TABLES';\nCREATE TABLE t(id int AUTO_INCREMENT) ENGINE=InnoDB;")).toBe(0);
    expect(ev("db/d.sql", "SET memory_limit = '2GB';")).toBe(0);
    expect(ev("tests/queries/0_stateless/03210_foo.sql", "SET allow_experimental_analyzer = 1;", { includeTests: true })).toBe(0);
    expect(ev("tests/queries/0_stateless/03210_foo.sql", "SET allow_experimental_analyzer = 1;")).toBe(0);
  });
  test("test paths skipped by default, evaluated with includeTests", () => {
    const wh = 'import Stripe from "stripe";\nexport async function webhook(req) { const e = JSON.parse(req.body); if (e.type === "invoice.paid") grant(e); }';
    for (const p of ["packages/stripe/test/webhook.test.ts", "src/foo.spec.ts", "__tests__/hook.ts", "a\\test\\w.ts"]) {
      expect([p, evaluateContractPacks([{ path: p, text: wh }], [ST]).length]).toEqual([p, 0]);
      expect([p, evaluateContractPacks([{ path: p, text: wh }], [ST], { includeTests: true }).length >= 1]).toEqual([p, true]);
    }
    expect(evaluateContractPacks([{ path: "src/billing/webhook.ts", text: wh }], [ST]).length).toBeGreaterThanOrEqual(1);
  });
  test("Postgres prod SQL still fires", () => {
    for (const t of ["SET search_path = app;", "SET app.tenant_id = 't1';", "SET statement_timeout = '5s';", "SET SESSION work_mem = '64MB';", "SELECT pg_advisory_lock(1);", "LISTEN jobs;", "CREATE TEMP TABLE t(x int);", "RESET ALL;"])
      expect([t, ev("db/app.sql", t)]).toEqual([t, 1]);
  });
  test("explicit sqlDialect overrides auto", () => {
    expect(ev("a.sql", "SET search_path = app;", { sqlDialect: "non-postgres" })).toBe(0);
    expect(ev("a.sql", "SET foo = 1;")).toBe(0);
    expect(ev("a.sql", "SET foo = 1;", { sqlDialect: "postgres" })).toBe(1);
    expect(ev("ch.sql", "ENGINE = MergeTree; SET foo = 1;", { sqlDialect: "postgres" })).toBe(1);
  });
  test("any dotted SET name is a custom GUC (multi-dot, arbitrary namespaces)", () => {
    for (const t of ["SET request.jwt.claims = '{\"sub\":\"1\"}';", "SET request.jwt.claim.sub = 'u1';", "SET myapp.tenant_id = 't1';"])
      expect([t, ev("db/app.sql", t)]).toEqual([t, 1]);
  });
  test("non-PG markers never suppress PG and PG shapes are not false-suppressed", () => {
    expect(ev("db/a.sql", "UPDATE vehicles SET engine = NULL; SET work_mem = '64MB';")).toBe(1);
    expect(ev("db/a.sql", "SELECT * FROM system.settings; SET search_path = app;")).toBe(1);
    expect(ev("db/a.sql", "COMMENT ON TABLE t IS 'emulates AUTO_INCREMENT'; SET search_path = app;")).toBe(1);
    expect(ev("db/a.sql", "COMMENT ON TABLE t IS 'FORMAT Pretty'; SET search_path = app;")).toBe(1);
    expect(ev("clickhouse-sync/pg/001.sql", "SET search_path = app;")).toBe(1);
    expect(ev("db/clickhouse.sql", "SET search_path = app;")).toBe(1);
    expect(ev("db/ch.sql", "CREATE TABLE t (x Int32) ENGINE = MergeTree; LISTEN ch_events;")).toBe(1);
    expect(ev("clickhouse/x.sql", "SELECT pg_advisory_lock(1);")).toBe(1);
    expect(ev("clickhouse/0_stateless/001.sql", "SET work_mem = '64MB';")).toBe(0);
    expect(ev("tests/queries/0_stateless/001.sql", "SET work_mem = '64MB';", { includeTests: true })).toBe(0);
    expect(ev("db/ch.sql", "CREATE TABLE t (x Int32) ENGINE = MergeTree; SET max_threads = 4; SET work_mem = '64MB';")).toBe(0);
  });
});

describe("R3 B1/N4 repoStacks and LISTEN anchoring", () => {
  const ev = (path: string, text: string, o?: EvaluatePacksOptions) => evaluateContractPacks([{ path, text }], ["pg-pgbouncer-tx"], o).length;
  test("inferred non-PG stacks never suppress PG-only shapes", () => {
    expect(ev("db/x.sql", "LISTEN jobs;", { repoStacks: ["clickhouse"] })).toBe(1);
    expect(ev("src/lock.ts", 'db.query("SELECT pg_advisory_lock(1)")', { repoStacks: ["prisma"] })).toBe(1);
    expect(ev("db/x.sql", "SET foo = 'bar';", { repoStacks: ["clickhouse"] })).toBe(0);
    expect(ev("src/q.ts", 'db.exec("SET foo = 1")', { repoStacks: ["prisma"] })).toBe(1);
    expect(ev("db/x.sql", "SET app.tenant_id = 't1';", { repoStacks: ["prisma"] })).toBe(1);
  });
  test("explicit sqlDialect postgres wins over inferred non-PG stacks in code files", () => {
    expect(ev("src/q.ts", 'db.exec("SET search_path = app")', { sqlDialect: "postgres", repoStacks: ["clickhouse"] })).toBe(1);
  });
  test("PG-positive stacks keep per-file non-PG markers", () => {
    expect(ev("db/x.sql", "CREATE TABLE t(x Int32) ENGINE = MergeTree; SET max_threads = 4;", { repoStacks: ["clickhouse", "postgres"] })).toBe(0);
  });
  test("loose PG stack tokens enable ambiguous SET", () => {
    for (const s of ["postgres:16", "PostgreSQL 15", "aurora-postgresql", "cockroachdb", "timescaledb", "supabase", "pg"])
      expect([s, ev("db/session.sql", "SET foo = 'bar';", { repoStacks: [s] })]).toEqual([s, 1]);
  });
  test("explicit non-postgres dialect still skips the pack", () => {
    expect(ev("db/x.sql", "LISTEN jobs;", { sqlDialect: "non-postgres" })).toBe(0);
  });
  test("N4: LISTEN must be a statement, not a column name or string", () => {
    expect(ev("db/x.sql", "CREATE TABLE plays (listen UInt8) ENGINE = MergeTree;")).toBe(0);
    expect(ev("db/x.sql", "CREATE TABLE t (x Int32) ENGINE = MergeTree; SELECT 'LISTEN foo';")).toBe(0);
    expect(ev("db/x.sql", "CREATE TABLE t (x Int32) ENGINE = MergeTree; LISTEN ch_events;")).toBe(1);
    expect(ev("db/x.sql", "LISTEN jobs;")).toBe(1);
  });
});
