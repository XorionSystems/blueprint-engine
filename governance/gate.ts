/**
 * Base-Ref Monotone Governance Gate (S20-01/02/04 + W3-D Complexity Budget).
 * Always reads `governance/ratchet.json` and `migrations/RELEASED` from `--base-dir` (BASE ref),
 * never from `--subject` (HEAD), so a PR cannot weaken its own caps or rewrite released migrations.
 * Parses authoritative Bun JUnit XML for pass/fail/skip counts (immune to stdout console.log forgery).
 * Zero external dependencies.
 */
import { Database } from "bun:sqlite";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve, sep } from "node:path";
import { checkVocabDrift } from "./check-vocab-drift.ts";

export interface RatchetConfig {
  complexity_budget: { max_product_loc: number; max_runtime_dependencies: number; max_total_sql_tables: number; max_sql_views?: number; max_instruction_bytes: number };
  profiles: Record<string, { min_pass: number; max_skip: number; max_todo: number; min_expect: number; requires_tools: string[] }>;
  migrations_head?: Record<string, string>;
}

const argVal = (flag: string): string | undefined => { const idx = process.argv.indexOf(flag); return idx >= 0 ? process.argv[idx + 1] : undefined; };
const sha256File = (absPath: string): string => createHash("sha256").update(readFileSync(absPath)).digest("hex");

function parseReleasedLedger(ledgerPath: string): Map<string, string> {
  const map = new Map<string, string>();
  if (!existsSync(ledgerPath)) return map;
  for (const raw of readFileSync(ledgerPath, "utf8").split("\n")) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const m = /^([0-9a-f]{64})\s+(.+)$/.exec(line);
    if (m) map.set(m[2]!.trim(), m[1]!);
  }
  return map;
}

export function checkMigrationsIntegrity(subjectRoot: string, baseDir: string = subjectRoot, baseMigrationsHead?: Record<string, string>): string[] {
  const errs: string[] = [], migRoot = join(subjectRoot, "migrations");
  if (!existsSync(migRoot)) return ["MISSING migrations/"];
  const baseLedger = parseReleasedLedger(join(baseDir, "migrations/RELEASED")), subjLedgerPath = join(subjectRoot, "migrations/RELEASED");
  if (!existsSync(subjLedgerPath)) errs.push("MISSING_MIGRATIONS_RELEASED_LEDGER: migrations/RELEASED");
  const subjLedger = parseReleasedLedger(subjLedgerPath);

  // 1. Every migration released in BASE must remain byte-identical in SUBJECT & SUBJECT ledger
  for (const [relPath, expectedSha] of baseLedger.entries()) {
    const abs = join(subjectRoot, relPath);
    if (!existsSync(abs)) { errs.push(`DELETED_RELEASED_MIGRATION: ${relPath}`); continue; }
    const actualSha = sha256File(abs);
    if (actualSha !== expectedSha) errs.push(`MUTATED_RELEASED_MIGRATION: ${relPath} expected=${expectedSha.slice(0, 12)} actual=${actualSha.slice(0, 12)}`);
    if (subjLedger.get(relPath) !== expectedSha) errs.push(`TAMPERED_RELEASED_LEDGER: ${relPath}`);
  }

  // 2. Gapless sequential numbering + all SQL files registered in migrations/RELEASED + migrations_head non-regression
  for (const entry of readdirSync(migRoot, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
    if (!entry.isDirectory()) continue;
    const ns = entry.name, dir = join(migRoot, ns), files = readdirSync(dir).filter((f) => f.endsWith(".sql")).sort();
    let expected = 1, maxSeen = 0;
    for (const f of files) {
      const m = /^(\d{4})_[a-z0-9_]+\.sql$/.exec(f);
      if (!m) { errs.push(`BAD_MIGRATION_NAME: migrations/${ns}/${f}`); continue; }
      const num = Number.parseInt(m[1]!, 10);
      if (num !== expected) errs.push(`GAP_OR_DUP_MIGRATION: migrations/${ns}/${f} expected ${String(expected).padStart(4, "0")}`);
      maxSeen = Math.max(maxSeen, num);
      expected++;
      const rel = `migrations/${ns}/${f}`, sha = sha256File(join(dir, f)), recorded = subjLedger.get(rel);
      if (!recorded) errs.push(`UNREGISTERED_MIGRATION: ${rel} missing from migrations/RELEASED`);
      else if (recorded !== sha) errs.push(`MIGRATION_LEDGER_SHA_MISMATCH: ${rel}`);
    }
    if (baseMigrationsHead?.[ns]) {
      const minHead = Number.parseInt(baseMigrationsHead[ns]!, 10);
      if (maxSeen < minHead) errs.push(`MIGRATIONS_HEAD_REGRESSED: migrations/${ns} max=${maxSeen} < base=${minHead}`);
    }
  }
  return errs;
}

/** Live catalog count over main + temp: tables (regular + virtual; FTS5 shadow tables excluded, so one vtable counts once) and views, reported separately. `substr` not `LIKE`, since `_` is a LIKE wildcard that would hide `sqliteX_*`. */
export const countCatalogObjects = (db: Database): { tables: number; views: number } => db.query("SELECT coalesce(sum(type IN ('table','virtual')), 0) AS tables, coalesce(sum(type = 'view'), 0) AS views FROM pragma_table_list WHERE schema IN ('main','temp') AND substr(name, 1, 7) <> 'sqlite_'").get() as { tables: number; views: number };
/** Live PG catalog query over EVERY non-system relation: tables = regular + partitioned + foreign (r,p,f); views = views + matviews (v,m). */
export const PG_CATALOG_SQL = "SELECT (count(*) FILTER (WHERE c.relkind IN ('r','p','f')))::int AS tables, (count(*) FILTER (WHERE c.relkind IN ('v','m')))::int AS views FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE c.oid >= 16384 AND n.nspname <> 'pg_catalog' AND left(n.nspname, 8) <> 'pg_toast'";
export const countPgCatalogObjects = async (run: (sql: string) => Promise<ReadonlyArray<{ tables: number; views: number }>>): Promise<{ tables: number; views: number }> => (await run(PG_CATALOG_SQL))[0]!;
/** Redacts the PG URL, its parsed password (raw + percent-decoded) and, as a fallback for unparsable URLs, any `://user:pw@` credential. */
export const redactPg = (msg: string, pgUrl: string): string => {
  let out = msg.replaceAll(pgUrl, "<url>"), pw = "";
  try { pw = new URL(pgUrl).password; } catch { /* unparsable: regex fallback below */ }
  for (const v of pw ? [pw, (() => { try { return decodeURIComponent(pw); } catch { return pw; } })()] : []) out = out.replaceAll(v, "<pw>");
  return out.replace(/(:\/\/[^:/\s]*):\S*@/g, "$1:<redacted>@");
};
/** Live PG enforcement (zero deps: Bun's built-in SQL in an isolated child so runGate stays synchronous); any connect/query error fails closed. */
export function checkLivePgCatalog(pgUrl: string, maxTables: number, maxViews = 1): { errs: string[]; tables: number; views: number } {
  try {
    const r = spawnSync(process.execPath, ["-e", 'const { SQL } = await import("bun"); const s = new SQL({ url: process.env.BP_PG_URL, max: 1 }); try { console.log(JSON.stringify((await s.unsafe(process.env.BP_PG_SQL))[0])); } finally { await s.close(); }'], { encoding: "utf8", timeout: 30_000, env: { PATH: process.env.PATH ?? "", BP_PG_URL: pgUrl, BP_PG_SQL: PG_CATALOG_SQL } });
    if (r.status !== 0) throw new Error(`pg child exit=${r.status} ${redactPg(`${String(r.stderr)} ${r.error?.message ?? ""}`, pgUrl).slice(0, 120)}`);
    const { tables, views } = JSON.parse(r.stdout.trim().split("\n").pop()!) as { tables: number; views: number };
    if (!Number.isInteger(tables) || !Number.isInteger(views)) throw new Error("bad catalog row");
    const errs: string[] = [];
    if (tables > maxTables) errs.push(`SQL_PG_CATALOG_TABLES_EXCEEDED: ${tables} > ${maxTables}`);
    if (views > maxViews) errs.push(`SQL_PG_CATALOG_VIEWS_EXCEEDED: ${views} > ${maxViews}`);
    return { errs, tables, views };
  } catch (e) { return { errs: [`SQL_PG_CATALOG_UNAVAILABLE: ${redactPg((e as Error).message, pgUrl)}`], tables: Number.NaN, views: Number.NaN }; }
}
/** Child-only program: product modules run in an isolated process on FILE-backed stores in a parent-owned dir; it prints only temp-schema DDL + attached schema names. The parent re-opens the files itself. */
const STORE_DDL_CHILD = `const m = await import(process.env.BP_GATE_STORE), d = process.env.BP_GATE_DIR; const ss = [new m.SqliteFactIndex(d + "/fact.db"), new m.SqliteOverlayStore(d + "/overlay.db")]; console.log(JSON.stringify(ss.map((s) => ({ ddl: s.db.query("SELECT sql FROM sqlite_temp_master WHERE sql IS NOT NULL AND substr(name, 1, 7) <> 'sqlite_' AND name NOT IN (SELECT name FROM pragma_table_list WHERE schema = 'temp' AND type = 'shadow')").all().map((r) => r.sql), dbs: s.db.query("SELECT name, file FROM pragma_database_list").all() })))); for (const s of ss) s.db.close();`;
/** Measures the SUBJECT tree `root` (never this file's own checkout): runs its embedded stores in an isolated minimal-env child, re-opens the DB files itself, replays child temp DDL + extraDdl in scratch, forbids ATTACHed schemas, counts the real catalog; fails closed. */
export function checkLiveSqlCatalog(root: string, maxTables: number, maxViews = 1, extraDdl: readonly string[] = []): { errs: string[]; tables: number; views: number } {
  const dbs: Database[] = []; let tmp = "";
  try {
    tmp = mkdtempSync(join(tmpdir(), "bp-gate-cat-"));
    const storePath = join(root, "packages", "fact-index", "src", "sqlite-store.ts");
    if (!existsSync(storePath)) throw new Error(`subject store missing: ${storePath}`);
    const r = spawnSync(process.execPath, ["-e", STORE_DDL_CHILD], { encoding: "utf8", timeout: 30_000, env: { PATH: process.env.PATH ?? "", BP_GATE_STORE: storePath, BP_GATE_DIR: tmp } });
    if (r.status !== 0) throw new Error(`store DDL child exit=${r.status} ${String(r.stderr).slice(0, 200)}`);
    const reps = JSON.parse(r.stdout.trim().split("\n").pop()!) as Array<{ ddl: string[]; dbs: Array<{ name: string; file: string }> }>;
    if (!Array.isArray(reps) || reps.length !== 2) throw new Error("store child returned no report");
    const files = ["fact.db", "overlay.db"], realTmp = realpathSync(tmp);
    reps.forEach((rep, i) => {
      if (rep.dbs.some((d) => d.name !== "main" && d.name !== "temp")) throw new Error(`SQL_CATALOG_ATTACH_FORBIDDEN: ${rep.dbs.map((d) => d.name).join(",")}`);
      if (rep.dbs.find((d) => d.name === "main")?.file !== join(realTmp, files[i]!)) throw new Error(`store ignored path: ${files[i]}`); // :memory: or redirected store
    });
    const allowed = new Set(files.flatMap((f) => [f, `${f}-wal`, `${f}-shm`, `${f}-journal`])), extra = readdirSync(tmp).filter((f) => !allowed.has(f));
    if (extra.length) throw new Error(`SQL_CATALOG_ATTACH_FORBIDDEN: unexpected store files ${extra.sort().join(",")}`);
    for (const f of files) { const d = new Database(join(tmp, f), { readonly: true, create: false }); dbs.push(d); if (countCatalogObjects(d).tables === 0) throw new Error(`store ${f} created no tables`); } // non-creating read-only reopen: the file itself is the evidence
    for (const ddl of [...reps.map((x) => x.ddl), extraDdl]) { const scratch = new Database(":memory:"); dbs.push(scratch); for (const stmt of ddl) scratch.run(stmt); } // one scratch per connection (temp names are per-connection)
    let tables = 0, views = 0;
    for (const d of dbs) { const c = countCatalogObjects(d); tables += c.tables; views += c.views; }
    const errs: string[] = [];
    if (tables > maxTables) errs.push(`SQL_CATALOG_TABLES_EXCEEDED: ${tables} > ${maxTables}`);
    if (views > maxViews) errs.push(`SQL_CATALOG_VIEWS_EXCEEDED: ${views} > ${maxViews}`);
    return { errs, tables, views };
  } catch (e) { const m = (e as Error).message; return { errs: [m.startsWith("SQL_CATALOG_ATTACH_FORBIDDEN") ? m : `SQL_CATALOG_UNAVAILABLE: ${m}`], tables: Number.NaN, views: Number.NaN }; } finally { for (const d of dbs) d.close(); if (tmp) rmSync(tmp, { recursive: true, force: true }); }
}

/** One left-to-right scan (leftmost token wins): comments (`--` ends at \r or \n like PG) -> space (nested `/*` flagged), "ident" -> ` _I_ `, $tag$..$tag$ (unicode tags) -> ` _S_ ` (flagged), 'str' -> ` _S_ `. `[..]` and backticks are NOT quotes in PG and are left untouched. Any `'`/`"` left in the output is an unclosed quote. */
const scanSql = (sql: string): { sql: string; dollar: boolean; nested: boolean } => {
  let dollar = false, nested = false;
  const out = sql.replace(/--[^\r\n]*|\/\*[\s\S]*?\*\/|"(?:""|[^"])*"|(\$(?:[\p{L}_][\p{L}\p{N}_]*)?\$)[\s\S]*?\1|'(?:''|[^'])*'/gu, (m) => {
    if (m.startsWith("--")) return " ";
    if (m.startsWith("/*")) { if (m.indexOf("/*", 2) !== -1) nested = true; return " "; }
    if (m.startsWith('"')) return " _I_ ";
    if (m.startsWith("$")) dollar = true;
    return " _S_ ";
  });
  if (out.includes("/*")) nested = true; // unclosed block comment
  return { sql: out, dollar: dollar || out.includes("$"), nested };
};

/** Closed statement-verb ALLOWLIST for unreleased migrations: only plain DDL/DML heads below may appear; everything else (SELECT, DO, SET, CALL, COPY, LOAD, WITH, CREATE FUNCTION/EXTENSION/RULE/TRIGGER, ALTER SYSTEM/DATABASE/ROLE, ...) is rejected by construction. */
const MIGRATION_STATEMENT_ALLOW: readonly RegExp[] = [
  /^CREATE\s+(?:OR\s+REPLACE\s+)?(?:(?:GLOBAL|LOCAL)\s+)?(?:(?:TEMP(?:ORARY)?|UNLOGGED|VIRTUAL|FOREIGN)\s+)?TABLE\b/i,
  /^CREATE\s+(?:OR\s+REPLACE\s+)?(?:(?:GLOBAL|LOCAL)\s+)?(?:TEMP(?:ORARY)?\s+)?(?:(?:MATERIALIZED|RECURSIVE)\s+)?VIEW\b/i,
  /^CREATE\s+(?:UNIQUE\s+)?INDEX\b/i, /^CREATE\s+(?:SEQUENCE|TYPE)\b/i,
  /^ALTER\s+(?:TABLE|INDEX|VIEW|MATERIALIZED\s+VIEW|SEQUENCE|TYPE)\b/i,
  /^DROP\s+(?:TABLE|VIEW|MATERIALIZED\s+VIEW|INDEX|SEQUENCE|TYPE)\b/i,
  /^COMMENT\s+ON\b/i, /^INSERT\s+INTO\b/i,
];
/** Closed call-site allowlist: after structural DDL headers are blanked, every `name(` in an unreleased statement must be one of these type/constraint/pure-builtin heads. */
const SAFE_CALL_HEADS: ReadonlySet<string> = new Set(["values", "check", "primary", "unique", "key", "foreign", "references", "using", "in", "not", "and", "or", "as", "conflict", "constraint", "default", "generated", "varchar", "numeric", "decimal", "char", "character", "timestamptz", "timestamp", "time", "interval", "bit", "varbit", "now", "coalesce", "lower", "upper", "length", "char_length", "octet_length", "btrim", "trim", "nullif", "cast", "jsonb_typeof", "array_length", "greatest", "least", "abs"]);
const REL = String.raw`(?:(?:[\p{L}_][\p{L}\p{N}_$]*)\s*\.\s*)?[\p{L}_][\p{L}\p{N}_$]*`;
const HEADER_RE = new RegExp(String.raw`\b(?:TABLE|VIEW|INTO|REFERENCES)\s+(?:IF\s+NOT\s+EXISTS\s+)?${REL}\s*\(`, "giu");
const INDEX_HEADER_RE = new RegExp(String.raw`\bON\s+(?:ONLY\s+)?${REL}\s*(?:USING\s+[\p{L}_]\w*\s*)?\(`, "giu");
const callSmuggles = (st: string): boolean => {
  let t = st.replace(HEADER_RE, " ");
  if (/^CREATE\s+(?:UNIQUE\s+)?INDEX\b/i.test(st)) t = t.replace(INDEX_HEADER_RE, " "); // `ON` only blanked for CREATE INDEX (never a JOIN ... ON call)
  if (/\bCREATE\b[\s\S]*\bAS\s+SELECT\b/i.test(t)) return true;
  for (const m of t.matchAll(/(\.\s*)?([\p{L}_][\p{L}\p{N}_$]*)\s*\(/gu)) if (m[1] || !SAFE_CALL_HEADS.has(m[2]!.toLowerCase())) return true;
  return false;
};
/** True when an UNRELEASED migration must be rejected: lexical hygiene first (no backslash, bare CR, dollar sign, block-comment delimiters, square brackets, backtick, `U&` escapes, psql `:var`, unclosed quotes), then every `;`-statement must start with an allowlisted verb and `INTO` may appear only as the single `INSERT INTO`. */
const migrationSmuggles = (raw: string, sql: string, dollar: boolean, nested: boolean): boolean => {
  if (/\b(?:pg_\w+|sqlite_\w+|information_schema)\b/i.test(raw)) return true; // unstripped raw: neither quotes nor '--' inside literals can hide a catalog reference
  if (dollar || nested || /[\\$[\]`]|\/\*|\*\/|\r(?!\n)/.test(raw) || /\bU&["']/i.test(raw) || /(?<![\p{L}\p{N}_$])E'/iu.test(raw)) return true;
  if (/(?<!:):(?:\s*_[SI]_|['"]?[\p{L}_])/u.test(sql) || sql.includes("'") || sql.includes('"')) return true;
  return sql.split(";").map((st) => st.trim()).filter(Boolean).some((st) => !MIGRATION_STATEMENT_ALLOW.some((re) => re.test(st)) || (st.match(/\bINTO\b/gi)?.length ?? 0) !== (/^INSERT\b/i.test(st) ? 1 : 0) || callSmuggles(st));
};

/** Static migration SQL counts (comments/strings stripped). Released migrations (SHA-256 pinned in `migrations/RELEASED` by `checkVocabDrift`) are exempt; any migration NOT in `baseReleased` must pass strict lexical hygiene AND the closed statement-verb allowlist (`migrationSmuggles`), else `SQL_MIGRATION_SMUGGLE_FORBIDDEN`. */
export function countMigrationSqlObjects(root: string, baseReleased: ReadonlyMap<string, string> = new Map()): { tables: number; views: number; errs: string[] } {
  const out = { tables: 0, views: 0, errs: [] as string[] }, mig = join(root, "migrations");
  try { if (lstatSync(mig).isSymbolicLink()) { out.errs.push("SQL_MIGRATION_SYMLINK_FORBIDDEN: migrations"); return out; } } catch { return out; }
  if (!existsSync(mig)) return out;
  const all = (readdirSync(mig, { recursive: true }) as string[]).map((x) => x.split(sep).join("/")).filter((x) => { const l = lstatSync(join(mig, x)); if (l.isSymbolicLink()) { out.errs.push(`SQL_MIGRATION_SYMLINK_FORBIDDEN: migrations/${x}`); return false; } return !l.isDirectory(); });
  for (const f of all.filter((x) => x !== "RELEASED" && !x.endsWith(".sql")).sort()) out.errs.push(`SQL_MIGRATION_UNKNOWN_FILE: migrations/${f}`);
  for (const f of all.filter((x) => x.endsWith(".sql")).sort()) {
    const raw = readFileSync(join(mig, f), "utf8"), { sql, dollar, nested } = scanSql(raw);
    out.tables += sql.match(/\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:(?:GLOBAL|LOCAL)\s+)?(?:(?:TEMP(?:ORARY)?|UNLOGGED|VIRTUAL|FOREIGN)\s+)?TABLE\b/gi)?.length ?? 0;
    out.views += sql.match(/\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:(?:GLOBAL|LOCAL)\s+)?(?:TEMP(?:ORARY)?\s+)?(?:(?:MATERIALIZED|RECURSIVE)\s+)?VIEW\b/gi)?.length ?? 0;
    if (baseReleased.get(`migrations/${f}`) !== createHash("sha256").update(raw).digest("hex") && migrationSmuggles(raw, sql, dollar, nested)) out.errs.push(`SQL_MIGRATION_SMUGGLE_FORBIDDEN: migrations/${f}`);
  }
  return out;
}

export function checkComplexityBudget(root: string, budget: RatchetConfig["complexity_budget"], baseReleased: ReadonlyMap<string, string> = parseReleasedLedger(join(root, "migrations/RELEASED"))): { errs: string[]; productLoc: number; runtimeDeps: number; totalSqlTables: number; totalSqlViews: number; instructionBytes: number } {
  const errs: string[] = [];
  let runtimeDeps = 0, productLoc = 0, instructionBytes = 0;
  const countPkgDeps = (pkgPath: string) => {
    if (!existsSync(pkgPath)) return;
    const pkg = JSON.parse(readFileSync(pkgPath, "utf8")) as { dependencies?: Record<string, string>; optionalDependencies?: Record<string, string>; peerDependencies?: Record<string, string> };
    runtimeDeps += Object.keys(pkg.dependencies ?? {}).length + Object.keys(pkg.optionalDependencies ?? {}).length + Object.keys(pkg.peerDependencies ?? {}).length;
  };
  countPkgDeps(join(root, "package.json"));
  const walk = (d: string, inBin: boolean) => {
    if (!existsSync(d)) return;
    for (const entry of readdirSync(d, { withFileTypes: true })) {
      if (entry.name === "node_modules" || entry.name === ".git") continue;
      const full = join(d, entry.name);
      if (entry.isDirectory()) { walk(full, inBin); continue; }
      if (entry.name === "package.json") { countPkgDeps(full); continue; }
      if (!(/\.(ts|tsx|js|mjs|cjs|py|sh|sql)$/.test(entry.name) || (inBin && !entry.name.includes(".")))) continue;
      const text = readFileSync(full, "utf8");
      productLoc += text.split("\n").length;
    }
  };
  for (const dir of ["packages", "migrations", "governance", "bin", "scripts", "src"]) walk(join(root, dir), dir === "bin");
  const { tables: totalSqlTables, views: totalSqlViews, errs: smuggle } = countMigrationSqlObjects(root, baseReleased);
  errs.push(...smuggle);
  if (runtimeDeps > budget.max_runtime_dependencies) errs.push(`RUNTIME_DEPS_EXCEEDED: ${runtimeDeps} > ${budget.max_runtime_dependencies}`);
  if (productLoc > budget.max_product_loc) errs.push(`PRODUCT_LOC_EXCEEDED: ${productLoc} > ${budget.max_product_loc}`);
  if (totalSqlTables > budget.max_total_sql_tables) errs.push(`SQL_TABLES_EXCEEDED: ${totalSqlTables} > ${budget.max_total_sql_tables}`);
  const maxViews = budget.max_sql_views ?? 1;
  if (totalSqlViews > maxViews) errs.push(`SQL_VIEWS_EXCEEDED: ${totalSqlViews} > ${maxViews}`);
  errs.push(...checkLiveSqlCatalog(root, budget.max_total_sql_tables, maxViews).errs);
  if (process.env.BP_PG_URL) errs.push(...checkLivePgCatalog(process.env.BP_PG_URL, budget.max_total_sql_tables, maxViews).errs); // opt-in live PG enforcement (fails closed on any error)
  for (const instFile of ["AGENTS.md", "CLAUDE.md", ".cursorrules"]) {
    const p = join(root, instFile);
    if (existsSync(p)) instructionBytes += Buffer.byteLength(readFileSync(p, "utf8"), "utf8");
  }
  if (instructionBytes > budget.max_instruction_bytes) errs.push(`INSTRUCTION_BUDGET_EXCEEDED: ${instructionBytes}B > ${budget.max_instruction_bytes}B`);
  return { errs, productLoc, runtimeDeps, totalSqlTables, totalSqlViews, instructionBytes };
}

/** Parse authoritative Bun JUnit XML root attributes (immune to console.log forgery inside tests). */
export function parseJunitSummary(xml: string): { total: number; failures: number; errors: number; skipped: number; passed: number } | null {
  const m = /<testsuites\b([^>]*)>/.exec(xml);
  if (!m) return null;
  const attr = (name: string) => { const am = new RegExp(`\\b${name}="(\\d+)"`).exec(m[1]!); return am ? Number.parseInt(am[1]!, 10) : 0; };
  const [total, failures, errors, skipped] = [attr("tests"), attr("failures"), attr("errors"), attr("skipped")];
  return { total, failures, errors, skipped, passed: Math.max(0, total - failures - errors - skipped) };
}

/** Parse the LAST `expect() calls` summary line from Bun stderr only (never stdout). */
export function parseExpectCallsFromStderr(stderr: string): number {
  const matches = [...stderr.matchAll(/^\s*(\d+)\s+expect\(\)\s+calls\s*$/gm)];
  return matches.length === 0 ? Number.NaN : Number.parseInt(matches[matches.length - 1]![1]!, 10);
}

export type EpistemicTestVerdict = "CERTIFIED_PASS" | "CERTIFIED_FAIL" | "INCONCLUSIVE_UNKNOWN" | "CONTRADICTORY_FLAKY";
const UNKNOWN_RE = /^(?:MISSING_REQUIRED_TOOL|JUNIT_SUMMARY_MISSING|TEST_INCOMPLETE|SKIP_TODO_BAN|EXPECT_RATCHET|PASS_RATCHET)\b/;
/** Fail-closed: static violations > flaky > test failures > unknowns; PASS only when nothing fired AND tests ran. */
export function classifyVerdict(fails: readonly string[], skipTests: boolean): EpistemicTestVerdict {
  const top = Math.max(-1, ...fails.map((f) => (/^TEST_FLAKY\b/.test(f) ? 2 : /^TEST_FAIL\b/.test(f) ? 1 : UNKNOWN_RE.test(f) ? 0 : 3)));
  return top === 3 || top === 1 ? "CERTIFIED_FAIL" : top === 2 ? "CONTRADICTORY_FLAKY" : top === 0 || skipTests ? "INCONCLUSIVE_UNKNOWN" : "CERTIFIED_PASS";
}

/** Module-level `/g` or `/y` regexes are stateful: every `.test`/`.exec` must follow a non-comment `NAME.lastIndex = 0` reset. */
export function checkGlobalRegexStateLint(root: string): string[] {
  const errs: string[] = [];
  const walk = (d: string): void => {
    for (const e of existsSync(d) ? readdirSync(d, { withFileTypes: true }) : []) {
      const full = join(d, e.name);
      if (e.isDirectory() && e.name !== "node_modules") walk(full);
      if (!e.isFile() || !e.name.endsWith(".ts")) continue;
      const clean = readFileSync(full, "utf8").replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "));
      const lines = clean.split("\n").map((l) => l.replace(/^\s*\/\/.*$/, "").replace(/([ \t])\/\/[^\n]*$/, "$1"));
      const decl = /^(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*RegExp\s*)?=\s*(?:\/(?:\\.|\[(?:\\.|[^\]\\])*\]|[^/\\[*])(?:\\.|\[(?:\\.|[^\]\\])*\]|[^/\\[])*\/([a-z]*)|new RegExp\(.*,\s*["'`]([a-z]*)["'`]\s*\))/;
      const names = lines.flatMap((l) => (([, n, a, b]) => (n && /[gy]/.test(a ?? b ?? "") ? [n] : []))(decl.exec(l) ?? []));
      for (const n of names) {
        const esc = n.replace(/\$/g, "\\$"), resetRe = new RegExp(`(?<![\\w$.])${esc}\\.lastIndex\\s*=\\s*0\\b`), callRe = new RegExp(`(?<![\\w$.])${esc}\\.(test|exec)\\(`, "g");
        let lastCallLine = -1, lastCallCol = -1;
        lines.forEach((l, i) => {
          for (const call of l.matchAll(callRe)) {
            const startLine = Math.max(0, i - 3, lastCallLine);
            const win = startLine === i ? l.slice(lastCallLine === i ? lastCallCol : 0, call.index) : [lastCallLine === startLine ? lines[startLine]!.slice(lastCallCol) : lines[startLine]!, ...lines.slice(startLine + 1, i), l.slice(0, call.index)].join("\n");
            if (!resetRe.test(win)) errs.push(`GLOBAL_REGEX_STATEFUL_CALL: ${relative(root, full)}:${i + 1} ${n}.${call[1]}(`);
            lastCallLine = i;
            lastCallCol = call.index + call[0].length;
          }
        });
      }
    }
  };
  for (const d of ["packages", "governance", "scripts"]) walk(join(root, d));
  return errs;
}

const LAYER_RANK: Readonly<Record<string, number>> = {
  "packages/shared": 0, "packages/forge": 1, "packages/run": 1, "packages/overlay": 2, "packages/fact-index": 2, "packages/tenancy": 2,
  "packages/grounding": 3, "packages/query-plane": 3,
  "packages/governance": 4, "packages/ingest": 4,
};
const PURE_DOMAIN_FILES = new Set([
  "packages/shared/src/canonical.ts", "packages/shared/src/stats.ts", "packages/shared/src/provenance.ts",
  "packages/forge/truth2-traces/drift-detector.ts", "packages/forge/truth3-formal/tri-agent.ts",
]);
const FORBIDDEN_DOMAIN_IO = new Set([
  "node:fs", "fs", "node:fs/promises", "fs/promises", "node:child_process", "child_process",
  "node:net", "net", "node:http", "http", "node:https", "https", "node:os", "os",
  "node:dns", "dns", "node:tls", "tls", "node:vm", "vm", "node:worker_threads", "worker_threads", "bun", "bun:sqlite",
]);

function layerOf(relPath: string): { key: string; rank: number } | null {
  const parts = relPath.split("/");
  const key = parts[0] === "packages" && parts[1] ? `packages/${parts[1]}` : "";
  return key && Object.hasOwn(LAYER_RANK, key) ? { key, rank: LAYER_RANK[key]! } : null;
}

/** S20-05: Architecture layer DAG, cycle detection & pure-domain-no-I/O fitness gate via Bun.Transpiler.scanImports. */
export function checkArchitectureDag(root: string): string[] {
  const absRoot = resolve(root);
  const transpiler = new Bun.Transpiler({ loader: "ts" });
  const files: string[] = [];
  const walk = (d: string) => {
    if (!existsSync(d)) return;
    for (const e of readdirSync(d, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
      if (e.name === "node_modules" || e.name === ".git") continue;
      const full = join(d, e.name);
      if (e.isDirectory()) walk(full);
      else if (e.name.endsWith(".ts")) files.push(full);
    }
  };
  walk(join(absRoot, "packages"));

  const errs: string[] = [];
  const graph = new Map<string, string[]>();
  for (const abs of files) {
    const srcRel = relative(absRoot, abs).replace(/\\/g, "/");
    const srcLayer = layerOf(srcRel);
    if (!srcLayer) errs.push(`ARCH_UNREGISTERED_PACKAGE: ${srcRel}`);
    const deps: string[] = [];
    for (const imp of transpiler.scanImports(readFileSync(abs, "utf8"))) {
      if (PURE_DOMAIN_FILES.has(srcRel) && FORBIDDEN_DOMAIN_IO.has(imp.path)) errs.push(`ARCH_DOMAIN_IO_FORBIDDEN: ${srcRel} imports ${imp.path}`);
      if (!imp.path.startsWith(".")) continue;
      const base = resolve(dirname(abs), imp.path);
      const target = [base, `${base}.ts`, join(base, "index.ts")].find((p) => p.endsWith(".ts") && existsSync(p));
      if (!target) continue;
      const dstRel = relative(absRoot, target).replace(/\\/g, "/");
      deps.push(dstRel);
      const dstLayer = layerOf(dstRel);
      if (srcLayer && dstLayer && srcLayer.rank < dstLayer.rank) errs.push(`ARCH_UPWARD_IMPORT: ${srcRel} (L${srcLayer.rank}:${srcLayer.key}) -> ${dstRel} (L${dstLayer.rank}:${dstLayer.key})`);
    }
    graph.set(srcRel, [...new Set(deps)].sort());
  }
  const color = new Map<string, 0 | 1 | 2>();
  const stack: string[] = [];
  const dfs = (u: string) => {
    color.set(u, 1);
    stack.push(u);
    for (const v of graph.get(u) ?? []) {
      const c = color.get(v) ?? 0;
      if (c === 1) errs.push(`ARCH_CYCLE: ${[...stack.slice(stack.indexOf(v)), v].join(" -> ")}`);
      else if (c === 0 && graph.has(v)) dfs(v);
    }
    stack.pop();
    color.set(u, 2);
  };
  for (const node of [...graph.keys()].sort()) if ((color.get(node) ?? 0) === 0) dfs(node);
  return errs;
}

/** One authoritative JUnit-backed suite run: fails + metrics (`expects: -1` when unparseable). */
function runSuite(root: string, profile: RatchetConfig["profiles"][string]): { fails: string[]; metrics: Record<string, number> } {
  const tmpDir = mkdtempSync(join(tmpdir(), "bp-gate-junit-"));
  const xmlPath = join(tmpDir, "junit.xml");
  try {
    const r = spawnSync("bun", ["test", "--reporter=junit", `--reporter-outfile=${xmlPath}`], { cwd: root, encoding: "utf8", timeout: 480_000 }); // 903-test PG16 + 15 real C++23 Clang TUs run ~275-300s
    if (r.status === null) return { fails: [`TEST_INCOMPLETE: signal=${r.signal}`], metrics: {} }; // timeout / kill: no verdict either way
    const stderr = r.stderr ?? "";
    const junit = existsSync(xmlPath) ? parseJunitSummary(readFileSync(xmlPath, "utf8")) : null;
    if (!junit) return { fails: [`JUNIT_SUMMARY_MISSING: exit=${r.status}`], metrics: {} };
    const fails: string[] = [];
    const expects = parseExpectCallsFromStderr(stderr);
    const todoMatches = [...stderr.matchAll(/^\s*(\d+)\s+todo\s*$/gm)];
    const todo = todoMatches.length > 0 ? Number.parseInt(todoMatches[todoMatches.length - 1]![1]!, 10) : 0;
    const failTotal = junit.failures + junit.errors;
    if (r.status !== 0 || failTotal !== 0) fails.push(`TEST_FAIL: exit=${r.status} fail=${failTotal}`);
    if (!(junit.passed >= profile.min_pass)) fails.push(`PASS_RATCHET: ${junit.passed} < ${profile.min_pass}`);
    if (!(expects >= profile.min_expect)) fails.push(`EXPECT_RATCHET: ${expects} < ${profile.min_expect}`);
    if (junit.skipped > profile.max_skip || todo > profile.max_todo) fails.push(`SKIP_TODO_BAN: skip=${junit.skipped} todo=${todo}`);
    return { fails, metrics: { exit: r.status, pass: junit.passed, fail: failTotal, skip: junit.skipped, todo, expects: Number.isFinite(expects) ? expects : -1 } };
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

export function runGate(
  subjectRoot: string,
  profileName: string,
  skipTests = false,
  baseDir: string = resolve(import.meta.dir, ".."),
  verifyDeterminism = false,
): { ok: boolean; verdict: EpistemicTestVerdict; fails: string[]; observed: Record<string, unknown> } {
  const root = resolve(subjectRoot);
  const trustedBase = resolve(baseDir);
  const ratchetPath = join(trustedBase, "governance/ratchet.json");
  if (!existsSync(ratchetPath)) {
    return { ok: false, verdict: "CERTIFIED_FAIL", fails: [`MISSING_BASE_RATCHET: ${relative(trustedBase, ratchetPath)}`], observed: { verdict: "CERTIFIED_FAIL" } };
  }
  // CRITICAL: Always read ratchet limits from trusted BASE ref, NEVER from PR subject!
  const ratchet = JSON.parse(readFileSync(ratchetPath, "utf8")) as RatchetConfig;
  const fails: string[] = [];
  fails.push(...checkMigrationsIntegrity(root, trustedBase, ratchet.migrations_head));
  fails.push(...checkArchitectureDag(root));
  fails.push(...checkGlobalRegexStateLint(root));
  if (existsSync(join(trustedBase, "schemas/vocab.json"))) fails.push(...checkVocabDrift(root, trustedBase)); // registry in trusted base => subject must keep it (deletion fails closed)
  const comp = checkComplexityBudget(root, ratchet.complexity_budget, parseReleasedLedger(join(trustedBase, "migrations/RELEASED"))); // BASE ledger: PR-added migrations are "unreleased" and smuggle-checked
  fails.push(...comp.errs);
  const { productLoc, runtimeDeps, totalSqlTables, totalSqlViews, instructionBytes } = comp;
  const profile = ratchet.profiles[profileName];
  let testMetrics: Record<string, number> = {};
  if (!profile) fails.push(`UNKNOWN_PROFILE: ${profileName}`);
  const missingTools = (profile?.requires_tools ?? []).filter((tool) => !Bun.which(tool));
  for (const tool of missingTools) fails.push(`MISSING_REQUIRED_TOOL: ${tool}`);
  if (profile && !skipTests && missingTools.length === 0) {
    const first = runSuite(root, profile);
    testMetrics = first.metrics;
    fails.push(...first.fails);
    if (verifyDeterminism) {
      const second = runSuite(root, profile);
      const [m1, m2] = [JSON.stringify(first.metrics), JSON.stringify(second.metrics)];
      if (m1 === "{}" || m2 === "{}") { for (const f of second.fails) if (!fails.includes(f)) fails.push(f); }
      else if (m2 !== m1) {
        fails.push(`TEST_FLAKY: run1 ${m1} run2 ${m2}`);
        testMetrics = { ...first.metrics, pass: Math.min(first.metrics.pass!, second.metrics.pass!), fail: Math.max(first.metrics.fail!, second.metrics.fail!, first.metrics.exit !== 0 || second.metrics.exit !== 0 ? 1 : 0), skip: Math.max(first.metrics.skip!, second.metrics.skip!), todo: Math.max(first.metrics.todo!, second.metrics.todo!) };
      }
    }
  }
  const verdict = classifyVerdict(fails, skipTests);
  const { exit: _exit, ...pubMetrics } = testMetrics;
  const observed = { verdict, profile: profileName, baseDir: trustedBase, productLoc, runtimeDeps, totalSqlTables, totalSqlViews, instructionBytes, ...pubMetrics };
  return { ok: fails.length === 0 && (verdict === "CERTIFIED_PASS" || skipTests), verdict, fails, observed };
}

if (import.meta.main) {
  const subj = argVal("--subject") ?? process.cwd(), baseDir = argVal("--base-dir") ?? resolve(import.meta.dir, "..");
  const prof = process.env.BP_HOST_PROFILE ?? "macbook", skipTests = process.argv.includes("--no-tests"), start = Date.now();
  const hasReceiptFlag = process.argv.includes("--receipt"), receipt = argVal("--receipt");
  if (hasReceiptFlag && (!receipt || receipt.startsWith("-"))) { console.error("FAIL: --receipt requires a file path"); process.exit(1); }
  const res = runGate(subj, prof, skipTests, baseDir, process.argv.includes("--verify-determinism"));
  if (receipt) {
    const git = (...a: string[]) => { const r = spawnSync("git", ["-C", resolve(subj), ...a], { encoding: "utf8" }); return r.status === 0 ? r.stdout.trim() : null; };
    const sha = git("rev-parse", "HEAD"), st = sha ? git("status", "--porcelain") : null;
    const o = res.observed as Record<string, number>, [passed, failed, skipped, pending] = [o.pass ?? 0, o.fail ?? 0, o.skip ?? 0, o.todo ?? 0];
    const summary = { tests: passed + failed + skipped + pending, passed, failed, skipped, pending, other: 0, start, stop: Date.now() };
    const epistemic = { schema: "xorion.epistemic_test.v1", verdict: res.verdict, commit_sha: sha, git_dirty: st === null ? null : st !== "", bun_version: Bun.version, tz: process.env.TZ || Intl.DateTimeFormat().resolvedOptions().timeZone, profile: prof, skip_tests: skipTests, executed_assertions: o.expects ?? null, product_loc: o.productLoc, runtime_deps: o.runtimeDeps, total_sql_tables: o.totalSqlTables, instruction_bytes: o.instructionBytes, fails: res.fails };
    mkdirSync(dirname(resolve(receipt)), { recursive: true });
    writeFileSync(receipt, `${JSON.stringify({ reportFormat: "CTRF", specVersion: "0.0.0", results: { tool: { name: "blueprint-engine-gate" }, summary, tests: [] }, extra: { epistemic } }, null, 2)}\n`);
  }
  console.log(`${res.ok ? "PASS" : "FAIL"} observed: ${JSON.stringify(res.observed)}`);
  if (!res.ok) { for (const f of res.fails) console.error(`- ${f}`); process.exit(1); }
}
