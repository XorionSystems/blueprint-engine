/**
 * Track 1 — database schema intake (schema + stats shape ONLY; never user rows).
 * Postgres: pg_catalog / information_schema SELECTs inside a READ ONLY transaction.
 * SQLite: bun:sqlite opened readonly; sqlite_master + PRAGMAs; version floor guard.
 * Migrations: *.sql files hashed with a numeric-prefix-ordered chain.
 */
import { Database } from "bun:sqlite";
import { createPgPool } from "../../shared/src/pg-pool.ts";
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { canonicalJson, cmpCodeUnit as cmp, sha256Hex } from "../../shared/src/canonical.ts";

const sortRows = <T>(rows: T[]): T[] => rows.map((r) => [canonicalJson(r), r] as const).sort((a, b) => cmp(a[0], b[0])).map((x) => x[1]);

// ---------------------------------------------------------------------------
// Postgres
// ---------------------------------------------------------------------------
const NOT_SYSTEM = (col: string) =>
  `${col} NOT IN ('pg_catalog','information_schema','pg_toast') AND ${col} NOT LIKE 'pg_temp_%' AND ${col} NOT LIKE 'pg_toast_temp_%'`;

/** The complete, closed set of statements ever sent. Strictly pg_catalog.* only (never privilege-filtered information_schema). */
export const PG_INTROSPECTION_QUERIES = {
  tables: `SELECT n.nspname AS schema, c.relname AS name, c.relkind::text AS kind, c.relrowsecurity AS rls_enabled, c.relforcerowsecurity AS rls_forced, c.reltuples::float8 AS reltuples FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind IN ('r','p') AND ${NOT_SYSTEM("n.nspname")}`,
  columns: `SELECT n.nspname AS schema, c.relname AS "table", a.attname AS name, a.attnum::int AS pos, pg_catalog.format_type(a.atttypid, a.atttypmod) AS data_type, t.typname AS udt_name, (NOT a.attnotnull) AS is_nullable, pg_catalog.pg_get_expr(d.adbin, d.adrelid) AS column_default, a.attidentity::text AS is_identity, a.attgenerated::text AS is_generated FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid = a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace JOIN pg_catalog.pg_type t ON t.oid = a.atttypid LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum WHERE a.attnum > 0 AND NOT a.attisdropped AND c.relkind IN ('r','p','v','m','f') AND ${NOT_SYSTEM("n.nspname")}`,
  constraints: `SELECT n.nspname AS schema, c.relname AS "table", con.conname AS name, con.contype::text AS type, con.convalidated AS is_validated, pg_catalog.pg_get_constraintdef(con.oid) AS definition FROM pg_catalog.pg_constraint con JOIN pg_catalog.pg_class c ON c.oid = con.conrelid JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE ${NOT_SYSTEM("n.nspname")}`,
  indexes: `SELECT n.nspname AS schema, t.relname AS "table", i.relname AS name, ix.indisvalid AS is_valid, ix.indisready AS is_ready, pg_catalog.pg_get_indexdef(ix.indexrelid) AS definition FROM pg_catalog.pg_index ix JOIN pg_catalog.pg_class i ON i.oid = ix.indexrelid JOIN pg_catalog.pg_class t ON t.oid = ix.indrelid JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace WHERE ${NOT_SYSTEM("n.nspname")}`,
  triggers: `SELECT n.nspname AS schema, c.relname AS "table", t.tgname AS name, t.tgenabled::text AS enabled_mode, pg_catalog.pg_get_triggerdef(t.oid) AS definition FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE NOT t.tgisinternal AND ${NOT_SYSTEM("n.nspname")}`,
  views: `SELECT n.nspname AS schema, c.relname AS name, coalesce(c.reloptions, ARRAY[]::text[]) AS reloptions, pg_catalog.pg_get_viewdef(c.oid) AS definition FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind = 'v' AND ${NOT_SYSTEM("n.nspname")}`,
  matviews: `SELECT schemaname AS schema, matviewname AS name, definition FROM pg_catalog.pg_matviews WHERE ${NOT_SYSTEM("schemaname")}`,
  policies: `SELECT schemaname AS schema, tablename AS "table", policyname AS name, permissive, array_to_string(roles, ',') AS roles, cmd, qual, with_check FROM pg_catalog.pg_policies WHERE ${NOT_SYSTEM("schemaname")}`,
  extensions: `SELECT e.extname AS name, e.extversion AS version, n.nspname AS schema FROM pg_catalog.pg_extension e JOIN pg_catalog.pg_namespace n ON n.oid = e.extnamespace`,
} as const;

export interface PgSchema {
  kind: "postgres";
  /** Database name only — host, port and credentials are never recorded. */
  database: string;
  tables: unknown[];
  columns: unknown[];
  constraints: unknown[];
  indexes: unknown[];
  triggers: unknown[];
  views: unknown[];
  matviews: unknown[];
  policies: unknown[];
  extensions: unknown[];
  /** Advisory shape stats (order of magnitude of pg_class.reltuples). Excluded from schema_sha256: they drift without schema change. */
  stats: Array<{ schema: string; name: string; rows_magnitude: number }>;
  queries_executed: string[];
  schema_sha256: string;
}

export async function ingestPostgresSchema(connectionUrl: string, poolMax?: number): Promise<PgSchema> {
  const database = decodeURIComponent(new URL(connectionUrl).pathname.replace(/^\//, ""));
  const sql = createPgPool(connectionUrl, poolMax);
  const executed: string[] = [];
  try {
    const raw = await sql.begin(async (tx) => {
      await tx.unsafe("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY");
      await tx.unsafe("SET LOCAL search_path = ''");
      await tx.unsafe("SET LOCAL lock_timeout = '2s'");
      await tx.unsafe("SET LOCAL statement_timeout = '15s'");
      const out: Record<string, Record<string, unknown>[]> = {};
      for (const [k, q] of Object.entries(PG_INTROSPECTION_QUERIES)) {
        executed.push(q);
        out[k] = Array.from(await tx.unsafe(q)).map((r) => ({ ...(r as Record<string, unknown>) }));
      }
      return out;
    });
    const tablesRaw = raw.tables!;
    const stats = tablesRaw
      .map((t) => {
        const n = Number(t.reltuples);
        return { schema: String(t.schema), name: String(t.name), rows_magnitude: n < 0 ? -1 : Math.floor(Math.log10(n + 1)) };
      })
      .sort((a, b) => cmp(`${a.schema}.${a.name}`, `${b.schema}.${b.name}`));
    const tables = sortRows(tablesRaw.map(({ reltuples: _r, ...rest }) => rest));
    const parts = {
      tables,
      columns: sortRows(raw.columns!),
      constraints: sortRows(raw.constraints!),
      indexes: sortRows(raw.indexes!),
      triggers: sortRows(raw.triggers!),
      views: sortRows(raw.views!),
      matviews: sortRows(raw.matviews!),
      policies: sortRows(raw.policies!),
      extensions: sortRows(raw.extensions!),
    };
    const schema_sha256 = sha256Hex(canonicalJson({ v: "bp-ingest-pg/1", database, ...parts }));
    return { kind: "postgres", database, ...parts, stats, queries_executed: executed, schema_sha256 };
  } finally {
    await sql.close();
  }
}

// ---------------------------------------------------------------------------
// SQLite
// ---------------------------------------------------------------------------
export const SQLITE_VERSION_FLOOR = "3.51.3";
export const SQLITE_WITHDRAWN_VERSIONS = ["3.52.0"] as const;

const parseVer = (v: string): number[] => v.trim().split("-")[0]!.split(".").map((x) => Number.parseInt(x, 10) || 0);
export function checkSqliteVersionFloor(version: string): { ok: boolean; reason: string | null } {
  const baseVer = version.trim().split("-")[0]!;
  if ((SQLITE_WITHDRAWN_VERSIONS as readonly string[]).includes(baseVer)) {
    return { ok: false, reason: `SQLITE_VERSION_WITHDRAWN: ${version} was withdrawn upstream` };
  }
  const a = parseVer(version);
  const b = parseVer(SQLITE_VERSION_FLOOR);
  for (let i = 0; i < 3; i++) {
    if ((a[i] ?? 0) !== (b[i] ?? 0)) {
      return (a[i] ?? 0) > (b[i] ?? 0) ? { ok: true, reason: null } : { ok: false, reason: `SQLITE_VERSION_BELOW_FLOOR: ${version} < ${SQLITE_VERSION_FLOOR}` };
    }
  }
  return { ok: true, reason: null };
}

export class SqliteVersionFloorError extends Error {
  readonly code = "SQLITE_VERSION_FLOOR";
  constructor(message: string, readonly version: string) {
    super(message);
  }
}

export interface SqliteSchema {
  kind: "sqlite";
  journal_mode: string;
  objects: unknown[];
  tables: unknown[];
  schema_sha256: string;
}

export function ingestSqliteSchema(dbPath: string, opts: { sqliteVersion?: string } = {}): SqliteSchema {
  if (!existsSync(dbPath)) throw new Error(`SQLITE_NOT_FOUND: ${dbPath}`);
  const db = new Database(dbPath, { readonly: true });
  try {
    db.run("PRAGMA trusted_schema = OFF");
    db.run("BEGIN");
    const version = opts.sqliteVersion ?? (db.query("SELECT sqlite_version() AS v").get() as { v: string }).v;
    const gate = checkSqliteVersionFloor(version);
    if (!gate.ok) throw new SqliteVersionFloorError(gate.reason!, version);
    const objects = db
      .query("SELECT type, name, tbl_name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name")
      .all() as Array<{ type: string; name: string; tbl_name: string; sql: string | null }>;
    const tables = objects
      .filter((o) => o.type === "table")
      .map((t) => {
        const indexes = (db.query("SELECT * FROM pragma_index_list(?)").all(t.name) as Array<Record<string, unknown>>).map((ix) => ({
          ...ix,
          columns: db.query("SELECT seqno, cid, name FROM pragma_index_info(?)").all(String(ix.name)),
        }));
        return {
          name: t.name,
          columns: db.query("SELECT cid, name, type, \"notnull\", dflt_value, pk, hidden FROM pragma_table_xinfo(?)").all(t.name),
          foreign_keys: db.query("SELECT * FROM pragma_foreign_key_list(?)").all(t.name),
          indexes: sortRows(indexes),
        };
      });
    const journal_mode = String((db.query("PRAGMA journal_mode").get() as { journal_mode: string }).journal_mode);
    db.run("COMMIT");
    const body = { objects, tables, journal_mode };
    return { kind: "sqlite", ...body, schema_sha256: sha256Hex(canonicalJson({ v: "bp-ingest-sqlite/1", ...body })) };
  } finally {
    try { db.run("ROLLBACK"); } catch { /* already committed */ }
    db.close();
  }
}

const UNSAFE_WAL_FS_RE = /^(virtiofs|nfs|nfs4|smbfs|cifs|9p|afpfs|fuse(?:\.[^\s]+)?|fuseblk|fusefs|macfuse|osxfuse|glusterfs|gfs2|ocfs2|gpfs|beegfs|cephfs|lustre|webdav|vboxsf|fakeowner|prl_fs|vmhgfs|ceph|unknown)$/i;

function detectFilesystemType(path: string): string {
  try {
    if (process.platform === "darwin") {
      const df = spawnSync("df", ["-P", "--", path], { encoding: "utf8", timeout: 2000 });
      const mnt = df.status === 0 ? df.stdout.trim().split("\n").pop()?.trim().split(/\s+/).slice(5).join(" ") : "";
      const m = mnt ? spawnSync("mount", [], { encoding: "utf8", timeout: 2000 }) : null;
      const ln = m?.status === 0 ? m.stdout.split("\n").find((l) => l.includes(` on ${mnt} (`)) : undefined;
      return ln ? /\(([^,)\s]+)/.exec(ln)?.[1]?.toLowerCase() ?? "unknown" : "unknown";
    }
    const df = spawnSync("df", ["-PT", "--", path], { encoding: "utf8", timeout: 2000 });
    const t = df.status === 0 ? df.stdout.trim().split("\n").pop()?.trim().split(/\s+/)[1] : "";
    if (t) return t.toLowerCase();
    const st = spawnSync("stat", ["-f", "-c", "%T", "--", path], { encoding: "utf8", timeout: 2000 });
    return st.status === 0 && st.stdout.trim() ? st.stdout.trim().toLowerCase() : "unknown";
  } catch { return "unknown"; }
}

export interface SqliteSafetyAudit {
  ok: boolean; journal_mode: string; wal_bytes: number; filesystem_type: string;
  fk_orphans_found: number; fk_orphans_truncated: boolean;
  fk_orphan_sample: Array<{ table: string; rowid: number | null; parent: string; fkid: number }>; flags: string[];
}

/** W3E-06: Readonly SQLite safety audit (bounded FK orphan check, WAL starvation, unsafe WAL FS). */
export function auditSqliteSafety(
  dbPath: string, opts: { maxFkOrphans?: number; maxWalBytes?: number; maxFkScanBytes?: number; filesystemType?: string } = {},
): SqliteSafetyAudit {
  if (!existsSync(dbPath)) throw new Error(`SQLITE_NOT_FOUND: ${dbPath}`);
  const maxOrphans = Number.isFinite(opts.maxFkOrphans) ? Math.max(0, Math.floor(opts.maxFkOrphans!)) : 100;
  const maxWalBytes = Number.isFinite(opts.maxWalBytes) ? Math.max(0, Math.floor(opts.maxWalBytes!)) : 64 * 1024 * 1024;
  const maxFkScanBytes = Number.isFinite(opts.maxFkScanBytes) ? Math.max(0, Math.floor(opts.maxFkScanBytes!)) : 256 * 1024 * 1024;
  const dbBytes = statSync(dbPath).size;
  const wal_bytes = existsSync(`${dbPath}-wal`) ? statSync(`${dbPath}-wal`).size : 0;
  const filesystem_type = (opts.filesystemType ?? detectFilesystemType(dbPath)).trim() || "unknown";
  const db = new Database(dbPath, { readonly: true });
  try {
    db.run("PRAGMA trusted_schema = OFF");
    const journal_mode = String((db.query("PRAGMA journal_mode").get() as { journal_mode: string }).journal_mode);
    const fk_orphan_sample: SqliteSafetyAudit["fk_orphan_sample"] = [];
    let fk_orphans_found = 0, fk_orphans_truncated = false;
    const fkScanSkipped = dbBytes > maxFkScanBytes;
    if (!fkScanSkipped) {
      for (const r of db.query("PRAGMA foreign_key_check").iterate() as Iterable<{ table: string; rowid: number | null; parent: string; fkid: number }>) {
        if (fk_orphans_found >= maxOrphans) { fk_orphans_truncated = true; break; }
        fk_orphans_found++;
        if (fk_orphan_sample.length < 20) fk_orphan_sample.push({ table: r.table, rowid: r.rowid ?? null, parent: r.parent, fkid: r.fkid });
      }
    }
    const flags = [
      ...(fkScanSkipped ? ["SQLITE_FK_CHECK_SKIPPED_OVERSIZED"] : []),
      ...(fk_orphans_found > 0 || fk_orphans_truncated ? ["SQLITE_FK_ORPHANS_FOUND"] : []),
      ...(wal_bytes > maxWalBytes ? ["WAL_CHECKPOINT_STARVATION"] : []),
      ...(journal_mode.toLowerCase() === "wal" && UNSAFE_WAL_FS_RE.test(filesystem_type) ? ["UNSAFE_SQLITE_WAL_FILESYSTEM"] : []),
    ];
    return { ok: flags.length === 0, journal_mode, wal_bytes, filesystem_type, fk_orphans_found, fk_orphans_truncated, fk_orphan_sample, flags };
  } finally { db.close(); }
}

// ---------------------------------------------------------------------------
// Migration directories
// ---------------------------------------------------------------------------
export interface MigrationFile {
  file: string;
  prefix: number | null;
  sha256: string;
  chain_sha256: string;
}
export interface MigrationDirResult {
  kind: "migrations";
  dir_name: string;
  files: MigrationFile[];
  duplicate_prefixes: Array<{ prefix: number; files: string[] }>;
  non_numeric: string[];
  gaps: number[];
  gaps_truncated?: boolean;
  lexical_order_mismatch: boolean;
  flags: string[];
  migrations_sha256: string;
}

const MAX_MIGRATION_GAPS = 256;

export function ingestMigrationDir(dirPath: string): MigrationDirResult {
  const entries = readdirSync(dirPath, { withFileTypes: true }).filter((e) => e.name.endsWith(".sql"));
  const symlinked = entries.filter((e) => e.isSymbolicLink()).map((e) => e.name).sort(cmp);
  const names = entries.filter((e) => !e.isSymbolicLink() && e.isFile()).map((e) => e.name);
  const parsed = names.map((file) => {
    const m = /^(\d+)(?:[_\-.]|$)/.exec(file);
    const n = m ? Number(m[1]) : Number.NaN;
    return { file, prefix: Number.isSafeInteger(n) ? n : null };
  });
  const numeric = parsed.filter((p) => p.prefix !== null) as Array<{ file: string; prefix: number }>;
  numeric.sort((a, b) => a.prefix - b.prefix || cmp(a.file, b.file));
  const non_numeric = parsed.filter((p) => p.prefix === null).map((p) => p.file).sort(cmp);
  const lexical = [...numeric].sort((a, b) => cmp(a.file, b.file)).map((p) => p.file);
  const lexical_order_mismatch = lexical.join("\0") !== numeric.map((p) => p.file).join("\0");

  const byPrefix = new Map<number, string[]>();
  for (const p of numeric) byPrefix.set(p.prefix, [...(byPrefix.get(p.prefix) ?? []), p.file]);
  const duplicate_prefixes = [...byPrefix.entries()].filter(([, f]) => f.length > 1).map(([prefix, files]) => ({ prefix, files }));
  const gaps: number[] = [];
  let gaps_truncated = false;
  const uniq = [...byPrefix.keys()];
  for (let i = 1; i < uniq.length; i++) {
    const prev = uniq[i - 1]!, next = uniq[i]!;
    const rem = MAX_MIGRATION_GAPS - gaps.length;
    if (next - prev - 1 > rem) {
      for (let n = prev + 1; n < prev + 1 + rem; n++) gaps.push(n);
      gaps_truncated = true;
      break;
    }
    for (let n = prev + 1; n < next; n++) gaps.push(n);
  }

  let chain = sha256Hex("bp-ingest-migrations/1");
  const files: MigrationFile[] = [];
  for (const p of [...numeric, ...non_numeric.map((file) => ({ file, prefix: null as number | null }))]) {
    const text = readFileSync(join(dirPath, p.file), "utf8").replace(/\r\n/g, "\n");
    const sha = sha256Hex(text);
    chain = sha256Hex(`${chain}\n${p.file}\n${sha}`);
    files.push({ file: p.file, prefix: p.prefix, sha256: sha, chain_sha256: chain });
  }
  const flags = [
    ...(duplicate_prefixes.length ? ["MIGRATION_DUPLICATE_PREFIX"] : []),
    ...(non_numeric.length ? ["MIGRATION_NON_NUMERIC_PREFIX"] : []),
    ...(lexical_order_mismatch ? ["MIGRATION_LEXICAL_ORDER_MISMATCH"] : []),
    ...(gaps_truncated ? ["MIGRATION_GAP_OVERFLOW"] : []),
    ...(symlinked.length ? ["MIGRATION_SYMLINK_REJECTED"] : []),
  ];
  const dir_name = dirPath.replace(/\/+$/, "").split("/").pop() ?? dirPath;
  const body = { files, duplicate_prefixes, non_numeric, gaps, lexical_order_mismatch };
  return { kind: "migrations", dir_name, ...body, ...(gaps_truncated ? { gaps_truncated } : {}), flags, migrations_sha256: sha256Hex(canonicalJson({ v: "bp-ingest-mig/1", ...body })) };
}
