import { describe, expect, test } from "bun:test";
import { evaluateContractPacks } from "../packages/forge/truth1-static/contract-packs.ts";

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
