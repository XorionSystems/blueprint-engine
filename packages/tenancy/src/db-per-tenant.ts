import { createHash, createHmac, pbkdf2Sync, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve, sep } from "node:path";
import type { SQL } from "bun";
import { createPgPool } from "../../shared/src/pg-pool.ts";

async function withSql<T>(url: string, fn: (sql: SQL) => Promise<T>): Promise<T> {
  const sql = createPgPool(url, 1);
  try { return await fn(sql); } finally { await sql.close(); }
}

export const TENANT_SLUG_RE = /^[a-z][a-z0-9_]{1,24}$/;
const MARKER = ".bp-tenant";
const MIG_PREFIX = "bp_migrations:", MIG_FILE_RE = /^[A-Za-z0-9_.-]+\.sql$/;

export interface TenantHandle { slug: string; role: string; rolePassword: string; overlayDb: string; factDb: string; overlayUrl: string; factUrl: string; cloneDir: string; cacheDir: string; }
export interface ProvisionTenantOptions { workspaceRoot: string; allowExisting?: boolean; }
export interface ApplyTenantMigrationsResult { slug: string; overlayApplied: string[]; factApplied: string[]; }
export interface SuspendTenantResult { slug: string; role: string; terminatedBackends: number; }
export interface ResumeTenantResult { slug: string; role: string; databases: [string, string]; }

export function assertTenantSlug(slug: string): void {
  if (typeof slug !== "string" || !TENANT_SLUG_RE.test(slug)) throw new Error(`INVALID_TENANT_SLUG: ${String(slug).slice(0, 40)}`);
}
export function quoteIdent(id: string): string {
  if (typeof id !== "string" || id.length === 0 || id.includes("\0")) throw new Error("INVALID_IDENTIFIER");
  return `"${id.replace(/"/g, '""')}"`;
}
export const tenantNames = (slug: string) => {
  assertTenantSlug(slug);
  return { role: `bp_role_${slug}`, overlayDb: `bp_t_${slug}_overlay`, factDb: `bp_t_${slug}_fact` };
};

function urlFor(adminUrl: string, user: string, password: string, db: string): string {
  const u = new URL(adminUrl);
  u.username = user; u.password = password; u.pathname = `/${db}`;
  return u.toString();
}

function makeScramSha256Verifier(password: string, iterations = 4096): string {
  const salt = randomBytes(16), salted = pbkdf2Sync(password, salt, iterations, 32, "sha256");
  const clientKey = createHmac("sha256", salted).update("Client Key").digest();
  const storedKey = createHash("sha256").update(clientKey).digest();
  const serverKey = createHmac("sha256", salted).update("Server Key").digest();
  return `SCRAM-SHA-256$${iterations}:${salt.toString("base64")}$${storedKey.toString("base64")}:${serverKey.toString("base64")}`;
}

function resolveWithExistingAncestor(p: string): string {
  const abs = resolve(p);
  if (existsSync(abs)) return realpathSync(abs);
  const missing: string[] = [];
  let cur = abs;
  while (!existsSync(cur)) {
    const parent = dirname(cur);
    if (parent === cur) break;
    missing.unshift(cur.slice(parent.endsWith(sep) ? parent.length : parent.length + 1));
    cur = parent;
  }
  const realBase = existsSync(cur) ? realpathSync(cur) : cur;
  return missing.length ? join(realBase, ...missing) : realBase;
}

const isSep = (a: string, b: string) => a === b || a.startsWith(b.endsWith(sep) ? b : b + sep) || b.startsWith(a.endsWith(sep) ? a : a + sep);

export function assertNoSharedPaths(tenants: ReadonlyArray<Pick<TenantHandle, "slug" | "cloneDir" | "cacheDir">>): void {
  const seen: Array<{ slug: string; path: string }> = [];
  for (const t of tenants) {
    const paths = [t.cloneDir, t.cacheDir].map(resolveWithExistingAncestor);
    if (isSep(paths[0]!, paths[1]!)) throw new Error(`TENANT_PATH_OVERLAP_WITHIN: ${t.slug}`);
    for (const p of paths) for (const s of seen) if (isSep(p, s.path)) throw new Error(`TENANT_PATH_SHARED: ${t.slug} vs ${s.slug}`);
    for (const p of paths) seen.push({ slug: t.slug, path: p });
  }
}

export async function provisionTenant(adminUrl: string, slug: string, opts: ProvisionTenantOptions): Promise<TenantHandle> {
  const { role, overlayDb, factDb } = tenantNames(slug), rolePassword = randomBytes(24).toString("hex"), scramVerifier = makeScramSha256Verifier(rolePassword), root = resolve(opts.workspaceRoot);
  if (root === sep) throw new Error("INVALID_WORKSPACE_ROOT");
  return withSql(adminUrl, async (admin) => {
    const createdDbs: string[] = [];
    let createdRole = false;
    try {
      const roleRows = await admin`SELECT 1 FROM pg_roles WHERE rolname = ${role}`;
      const existingDbs = (await admin`SELECT datname FROM pg_database WHERE datname = ANY(${[overlayDb, factDb]}::text[])`) as Array<{ datname: string }>;
      if ((roleRows.length > 0 || existingDbs.length > 0) && opts.allowExisting !== true) throw new Error(`TENANT_ALREADY_EXISTS: ${slug}`);

      const sharedDbs = (await admin`SELECT datname FROM pg_database WHERE datname <> 'template0' AND NOT starts_with(datname, 'bp_t_')`) as Array<{ datname: string }>;
      // Quote every shared DB (unquoted skips `my-app` & folds `MyApp`); starts_with avoids LIKE `_` wildcard bypasses.
      for (const row of sharedDbs) await admin.unsafe(`REVOKE ALL ON DATABASE ${quoteIdent(row.datname)} FROM PUBLIC`);

      const verb = roleRows.length === 0 ? "CREATE" : "ALTER";
      await admin.unsafe(`${verb} ROLE ${role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 8 PASSWORD '${scramVerifier}'`);
      if (roleRows.length === 0) createdRole = true;
      await admin.unsafe(`ALTER ROLE ${role} SET statement_timeout = '15s'`);
      await admin.unsafe(`ALTER ROLE ${role} SET temp_file_limit = '512MB'`);
      for (const db of [overlayDb, factDb]) {
        if ((await admin`SELECT 1 FROM pg_database WHERE datname = ${db}`).length === 0) {
          await admin.unsafe(`CREATE DATABASE ${db} WITH ALLOW_CONNECTIONS false`);
          createdDbs.push(db);
        }
        await admin.unsafe(`REVOKE ALL ON DATABASE ${db} FROM PUBLIC`);
        await admin.unsafe(`GRANT CONNECT, TEMPORARY, CREATE ON DATABASE ${db} TO ${role}`);
        await admin.unsafe(`ALTER DATABASE ${db} WITH ALLOW_CONNECTIONS true`);
      }
      const au = new URL(adminUrl);
      for (const db of [overlayDb, factDb]) {
        await withSql(urlFor(adminUrl, decodeURIComponent(au.username), decodeURIComponent(au.password), db), async (inner) => {
          await inner.unsafe(`REVOKE ALL ON SCHEMA public FROM PUBLIC`);
          await inner.unsafe(`GRANT ALL ON SCHEMA public TO ${role}`);
        });
      }
      const tenantRoot = join(root, slug), cloneDir = join(tenantRoot, "clone"), cacheDir = join(tenantRoot, "cache");
      mkdirSync(cloneDir, { recursive: true, mode: 0o700 });
      mkdirSync(cacheDir, { recursive: true, mode: 0o700 });
      writeFileSync(join(tenantRoot, MARKER), slug);
      return { slug, role, rolePassword, overlayDb, factDb, overlayUrl: urlFor(adminUrl, role, rolePassword, overlayDb), factUrl: urlFor(adminUrl, role, rolePassword, factDb), cloneDir, cacheDir };
    } catch (err) {
      for (const db of createdDbs) await admin.unsafe(`DROP DATABASE IF EXISTS ${db} WITH (FORCE)`).catch(() => {});
      if (createdRole) await admin.unsafe(`DROP ROLE IF EXISTS ${role}`).catch(() => {});
      throw err;
    }
  });
}

/** Apply overlay (`0001..0005`) and fact-index (`0001..0003`) migrations, then lock tenant role to least-privilege DML. */
export async function applyTenantMigrations(adminUrl: string, slug: string, migrationsDir: string): Promise<ApplyTenantMigrationsResult> {
  const { role, overlayDb, factDb } = tenantNames(slug), overlayDir = resolve(migrationsDir, "overlay"), factDir = resolve(migrationsDir, "fact-index");
  if (!existsSync(overlayDir) || !existsSync(factDir)) throw new Error(`MIGRATIONS_DIR_INVALID: ${migrationsDir}`);
  const overlayFiles = readdirSync(overlayDir).filter((f) => f.endsWith(".sql")).sort();
  const factFiles = readdirSync(factDir).filter((f) => f.endsWith(".sql")).sort();
  if (overlayFiles.length === 0 || factFiles.length === 0) throw new Error(`MIGRATIONS_EMPTY: ${migrationsDir}`);
  for (const f of [...overlayFiles, ...factFiles]) if (!MIG_FILE_RE.test(f)) throw new Error(`INVALID_MIGRATION_FILENAME: ${f.slice(0, 60)}`);
  const au = new URL(adminUrl), adminUser = decodeURIComponent(au.username), adminPass = decodeURIComponent(au.password);
  return withSql(adminUrl, async (admin) => {
    const roleRows = await admin`SELECT 1 FROM pg_roles WHERE rolname = ${role}`;
    const dbs = (await admin`SELECT datname FROM pg_database WHERE datname = ANY(${[overlayDb, factDb]}::text[])`) as Array<{ datname: string }>;
    if (roleRows.length === 0 || dbs.length < 2) throw new Error(`TENANT_NOT_FOUND: ${slug}`);
    const applyDir = (db: string, dir: string, files: string[], initTable: string, isOverlay: boolean) =>
      withSql(urlFor(adminUrl, adminUser, adminPass, db), async (inner) => {
        const applied: string[] = [];
        const initDone = ((await inner`SELECT to_regclass(${`public.${initTable}`}) IS NOT NULL AS init_done`) as Array<{ init_done: boolean }>)[0]?.init_done === true;
        const marked = ((await inner`SELECT obj_description('public'::regnamespace, 'pg_namespace') AS c`) as Array<{ c: string | null }>)[0]?.c ?? "";
        const done = new Set(marked.startsWith(MIG_PREFIX) ? marked.slice(MIG_PREFIX.length).split(",").filter((f) => MIG_FILE_RE.test(f)) : []);
        for (const f of files) {
          if (!MIG_FILE_RE.test(f)) throw new Error(`INVALID_MIGRATION_FILENAME: ${f.slice(0, 60)}`);
          if (done.has(f) || (initDone && f === "0001_init.sql")) { done.add(f); continue; }
          await inner.unsafe(readFileSync(join(dir, f), "utf8")); applied.push(f); done.add(f);
          await inner.unsafe(`COMMENT ON SCHEMA public IS '${(MIG_PREFIX + [...done].sort().join(",")).replace(/'/g, "''")}'`);
        }
        if (applied.length === 0 && !marked.startsWith(MIG_PREFIX)) await inner.unsafe(`COMMENT ON SCHEMA public IS '${(MIG_PREFIX + [...done].sort().join(",")).replace(/'/g, "''")}'`);
        for (const stmt of [
          `REVOKE ALL ON SCHEMA public FROM PUBLIC`, `REVOKE CREATE ON SCHEMA public FROM ${role}`, `GRANT USAGE ON SCHEMA public TO ${role}`,
          `GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ${role}`, `GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ${role}`,
          ...(isOverlay ? [`REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.bp_ledger FROM ${role}`, `GRANT SELECT ON public.v_node_verdict TO ${role}`, `GRANT EXECUTE ON FUNCTION public.bp_timeline_id() TO ${role}`] : []),
        ]) await inner.unsafe(stmt);
        return applied;
      });
    const overlayApplied = await applyDir(overlayDb, overlayDir, overlayFiles, "overlay_epoch", true);
    const factApplied = await applyDir(factDb, factDir, factFiles, "fact_snapshots", false);
    for (const db of [overlayDb, factDb]) await admin.unsafe(`REVOKE CREATE ON DATABASE ${db} FROM ${role}`);
    return { slug, overlayApplied, factApplied };
  });
}

export async function suspendTenant(adminUrl: string, slug: string): Promise<SuspendTenantResult> {
  const { role, overlayDb, factDb } = tenantNames(slug);
  return withSql(adminUrl, async (admin) => {
    if ((await admin`SELECT 1 FROM pg_roles WHERE rolname = ${role}`).length === 0) throw new Error(`TENANT_NOT_FOUND: ${slug}`);
    await admin.unsafe(`ALTER ROLE ${role} NOLOGIN`);
    const existingDbs = (await admin`SELECT datname FROM pg_database WHERE datname = ANY(${[overlayDb, factDb]}::text[])`) as Array<{ datname: string }>;
    for (const { datname } of existingDbs) await admin.unsafe(`REVOKE CONNECT ON DATABASE ${datname} FROM ${role}`);
    const killed = (await admin`SELECT pg_terminate_backend(pid) AS killed FROM pg_stat_activity WHERE usename = ${role} AND pid <> pg_backend_pid()`) as Array<{ killed: boolean }>;
    return { slug, role, terminatedBackends: killed.filter((r) => r.killed).length };
  });
}

export async function resumeTenant(adminUrl: string, slug: string): Promise<ResumeTenantResult> {
  const { role, overlayDb, factDb } = tenantNames(slug);
  return withSql(adminUrl, async (admin) => {
    const roleRows = await admin`SELECT 1 FROM pg_roles WHERE rolname = ${role}`;
    const existingDbs = (await admin`SELECT datname FROM pg_database WHERE datname = ANY(${[overlayDb, factDb]}::text[])`) as Array<{ datname: string }>;
    if (roleRows.length === 0 || existingDbs.length < 2) throw new Error(`TENANT_NOT_FOUND: ${slug}`);
    await admin.unsafe(`ALTER ROLE ${role} LOGIN`);
    for (const db of [overlayDb, factDb]) await admin.unsafe(`GRANT CONNECT ON DATABASE ${db} TO ${role}`);
    return { slug, role, databases: [overlayDb, factDb] };
  });
}

export async function teardownTenant(adminUrl: string, slug: string, opts: { workspaceRoot: string }): Promise<void> {
  const { role, overlayDb, factDb } = tenantNames(slug);
  await withSql(adminUrl, async (admin) => {
    if ((await admin`SELECT 1 FROM pg_roles WHERE rolname = ${role}`).length > 0) await admin.unsafe(`ALTER ROLE ${role} NOLOGIN`);
    for (const db of [overlayDb, factDb]) {
      await admin`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = ${db} AND pid <> pg_backend_pid()`;
      await admin.unsafe(`DROP DATABASE IF EXISTS ${db} WITH (FORCE)`);
    }
    await admin.unsafe(`DROP ROLE IF EXISTS ${role}`);
  });
  const root = resolve(opts.workspaceRoot);
  if (root === sep) return;
  const tenantRoot = join(root, slug), markerPath = join(tenantRoot, MARKER);
  if (tenantRoot.startsWith(root + sep) && existsSync(markerPath) && readFileSync(markerPath, "utf8").trim() === slug) rmSync(tenantRoot, { recursive: true, force: true });
}

export async function auditNoPublicDatabaseGrants(adminUrl: string): Promise<string[]> {
  return withSql(adminUrl, async (admin) => {
    const rows = (await admin`SELECT datname FROM pg_database WHERE datname <> 'template0' AND (datacl IS NULL OR EXISTS (SELECT 1 FROM aclexplode(datacl) WHERE grantee = 0)) ORDER BY datname ASC`) as Array<{ datname: string }>;
    return rows.map((r) => r.datname);
  });
}
