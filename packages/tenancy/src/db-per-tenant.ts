import { createHash, createHmac, pbkdf2Sync, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve, sep } from "node:path";
import { SQL } from "bun";

export const TENANT_SLUG_RE = /^[a-z][a-z0-9_]{1,24}$/;
const MARKER = ".bp-tenant";

export interface TenantHandle {
  slug: string;
  role: string;
  rolePassword: string;
  overlayDb: string;
  factDb: string;
  overlayUrl: string;
  factUrl: string;
  cloneDir: string;
  cacheDir: string;
}

export function assertTenantSlug(slug: string): void {
  if (typeof slug !== "string" || !TENANT_SLUG_RE.test(slug)) throw new Error(`INVALID_TENANT_SLUG: ${String(slug).slice(0, 40)}`);
}

/** Postgres quoted identifier (`"` doubled). NUL cannot appear in a PG identifier, so it is rejected outright. */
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
  u.username = user;
  u.password = password;
  u.pathname = `/${db}`;
  return u.toString();
}

/** Generate a Postgres-compatible SCRAM-SHA-256 verifier so plaintext passwords NEVER appear in SQL DDL logs. */
function makeScramSha256Verifier(password: string, iterations = 4096): string {
  const salt = randomBytes(16);
  const saltedPassword = pbkdf2Sync(password, salt, iterations, 32, "sha256");
  const clientKey = createHmac("sha256", saltedPassword).update("Client Key").digest();
  const storedKey = createHash("sha256").update(clientKey).digest();
  const serverKey = createHmac("sha256", saltedPassword).update("Server Key").digest();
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

const isSep = (a: string, b: string) => {
  if (a === b) return true;
  const pa = a.endsWith(sep) ? a : a + sep;
  const pb = b.endsWith(sep) ? b : b + sep;
  return a.startsWith(pb) || b.startsWith(pa);
};

/** Asserts that no two tenants share, nest, or alias any workspace path (resolving symlinked parents and `/`). */
export function assertNoSharedPaths(tenants: ReadonlyArray<Pick<TenantHandle, "slug" | "cloneDir" | "cacheDir">>): void {
  const seen: Array<{ slug: string; path: string }> = [];
  for (const t of tenants) {
    const paths = [t.cloneDir, t.cacheDir].map(resolveWithExistingAncestor);
    if (isSep(paths[0]!, paths[1]!)) throw new Error(`TENANT_PATH_OVERLAP_WITHIN: ${t.slug}`);
    for (const p of paths) {
      for (const s of seen) {
        if (isSep(p, s.path)) throw new Error(`TENANT_PATH_SHARED: ${t.slug} vs ${s.slug}`);
      }
    }
    for (const p of paths) seen.push({ slug: t.slug, path: p });
  }
}

export interface ProvisionTenantOptions {
  workspaceRoot: string;
  /** Explicitly allow re-provisioning an existing slug (rotates role password). Default: false. */
  allowExisting?: boolean;
}

export interface ApplyTenantMigrationsResult {
  slug: string;
  overlayApplied: string[];
  factApplied: string[];
}

export interface SuspendTenantResult {
  slug: string;
  role: string;
  terminatedBackends: number;
}

export interface ResumeTenantResult {
  slug: string;
  role: string;
  databases: [string, string];
}

/**
 * Physical DB-per-tenant provisioning on Postgres 16:
 * two dedicated databases + one restricted LOGIN role that can reach ONLY those databases.
 * Uses SCRAM-SHA-256 pre-hashed password verifier (zero plaintext password in SQL logs),
 * refuses silent password rotation on an existing slug unless `allowExisting: true`,
 * revokes PUBLIC CONNECT on shared cluster databases, closes TOCTOU window, and rolls back on partial failure.
 */
export async function provisionTenant(adminUrl: string, slug: string, opts: ProvisionTenantOptions): Promise<TenantHandle> {
  const { role, overlayDb, factDb } = tenantNames(slug);
  const rolePassword = randomBytes(24).toString("hex");
  const scramVerifier = makeScramSha256Verifier(rolePassword);
  const root = resolve(opts.workspaceRoot);
  if (root === sep) throw new Error("INVALID_WORKSPACE_ROOT");

  const admin = new SQL(adminUrl);
  const createdDbs: string[] = [];
  let createdRole = false;
  try {
    const roleRows = await admin`SELECT 1 FROM pg_roles WHERE rolname = ${role}`;
    const existingDbs = (await admin`SELECT datname FROM pg_database WHERE datname = ANY(${[overlayDb, factDb]}::text[])`) as Array<{ datname: string }>;
    if ((roleRows.length > 0 || existingDbs.length > 0) && opts.allowExisting !== true) {
      throw new Error(`TENANT_ALREADY_EXISTS: ${slug}`);
    }

    // Lock down default/shared cluster DBs (including template1!) from PUBLIC so tenant roles reach ONLY their own DBs.
    const sharedDbs = (await admin`
      SELECT datname FROM pg_database
      WHERE datname <> 'template0' AND NOT starts_with(datname, 'bp_t_')
    `) as Array<{ datname: string }>;
    // Every shared DB, quoted: unquoted names would skip `my-app` (PUBLIC CONNECT left open) and fold `MyApp`;
    // starts_with, not LIKE 'bp_t_%' (where `_` is a wildcard that also excluded e.g. `bpxtxapp`).
    for (const row of sharedDbs) {
      await admin.unsafe(`REVOKE ALL ON DATABASE ${quoteIdent(row.datname)} FROM PUBLIC`);
    }

    if (roleRows.length === 0) {
      await admin.unsafe(
        `CREATE ROLE ${role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 24 PASSWORD '${scramVerifier}'`,
      );
      createdRole = true;
    } else {
      await admin.unsafe(
        `ALTER ROLE ${role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 24 PASSWORD '${scramVerifier}'`,
      );
    }
    await admin.unsafe(`ALTER ROLE ${role} SET statement_timeout = '15s'`);
    await admin.unsafe(`ALTER ROLE ${role} SET temp_file_limit = '512MB'`);
    for (const db of [overlayDb, factDb]) {
      const rows = await admin`SELECT 1 FROM pg_database WHERE datname = ${db}`;
      if (rows.length === 0) {
        // Close TOCTOU window: create with ALLOW_CONNECTIONS false, revoke PUBLIC, then enable connections!
        await admin.unsafe(`CREATE DATABASE ${db} WITH ALLOW_CONNECTIONS false`);
        createdDbs.push(db);
      }
      await admin.unsafe(`REVOKE ALL ON DATABASE ${db} FROM PUBLIC`);
      await admin.unsafe(`GRANT CONNECT, TEMPORARY, CREATE ON DATABASE ${db} TO ${role}`);
      await admin.unsafe(`ALTER DATABASE ${db} WITH ALLOW_CONNECTIONS true`);
    }

    // Schema-level grant inside each tenant DB so the role can create its own tables.
    const au = new URL(adminUrl);
    for (const db of [overlayDb, factDb]) {
      const inner = new SQL(urlFor(adminUrl, decodeURIComponent(au.username), decodeURIComponent(au.password), db));
      try {
        await inner.unsafe(`REVOKE ALL ON SCHEMA public FROM PUBLIC`);
        await inner.unsafe(`GRANT ALL ON SCHEMA public TO ${role}`);
      } finally {
        await inner.close();
      }
    }

    const tenantRoot = join(root, slug);
    const cloneDir = join(tenantRoot, "clone");
    const cacheDir = join(tenantRoot, "cache");
    mkdirSync(cloneDir, { recursive: true, mode: 0o700 });
    mkdirSync(cacheDir, { recursive: true, mode: 0o700 });
    writeFileSync(join(tenantRoot, MARKER), slug);

    return {
      slug,
      role,
      rolePassword,
      overlayDb,
      factDb,
      overlayUrl: urlFor(adminUrl, role, rolePassword, overlayDb),
      factUrl: urlFor(adminUrl, role, rolePassword, factDb),
      cloneDir,
      cacheDir,
    };
  } catch (err) {
    // Roll back partially created DBs/role on failure to leave zero orphaned resources.
    for (const db of createdDbs) {
      await admin.unsafe(`DROP DATABASE IF EXISTS ${db} WITH (FORCE)`).catch(() => {});
    }
    if (createdRole) {
      await admin.unsafe(`DROP ROLE IF EXISTS ${role}`).catch(() => {});
    }
    throw err;
  } finally {
    await admin.close();
  }
}

/**
 * Apply admin-owned overlay (`0001..0005`) and fact-index (`0001..0002`) migrations to a provisioned tenant,
 * then lock down `bp_role_<slug>` to least-privilege DML + `public.bp_timeline_id()` (revoking schema/DB CREATE).
 */
export async function applyTenantMigrations(adminUrl: string, slug: string, migrationsDir: string): Promise<ApplyTenantMigrationsResult> {
  const { role, overlayDb, factDb } = tenantNames(slug);
  const overlayDir = resolve(migrationsDir, "overlay");
  const factDir = resolve(migrationsDir, "fact-index");
  if (!existsSync(overlayDir) || !existsSync(factDir)) throw new Error(`MIGRATIONS_DIR_INVALID: ${migrationsDir}`);
  const overlayFiles = readdirSync(overlayDir).filter((f) => f.endsWith(".sql")).sort();
  const factFiles = readdirSync(factDir).filter((f) => f.endsWith(".sql")).sort();
  if (overlayFiles.length === 0 || factFiles.length === 0) throw new Error(`MIGRATIONS_EMPTY: ${migrationsDir}`);

  const admin = new SQL(adminUrl);
  const au = new URL(adminUrl);
  const adminUser = decodeURIComponent(au.username);
  const adminPass = decodeURIComponent(au.password);
  try {
    const roleRows = await admin`SELECT 1 FROM pg_roles WHERE rolname = ${role}`;
    const dbs = (await admin`SELECT datname FROM pg_database WHERE datname = ANY(${[overlayDb, factDb]}::text[])`) as Array<{ datname: string }>;
    if (roleRows.length === 0 || dbs.length < 2) throw new Error(`TENANT_NOT_FOUND: ${slug}`);

    const applyDir = async (db: string, dir: string, files: string[], initTable: string, isOverlay: boolean): Promise<string[]> => {
      const inner = new SQL({ url: urlFor(adminUrl, adminUser, adminPass, db), max: 1 });
      const applied: string[] = [];
      try {
        const initRows = (await inner`SELECT to_regclass(${`public.${initTable}`}) IS NOT NULL AS init_done`) as Array<{ init_done: boolean }>;
        const initDone = initRows[0]?.init_done === true;
        for (const f of files) {
          if (initDone && f === "0001_init.sql") continue;
          await inner.unsafe(readFileSync(join(dir, f), "utf8"));
          applied.push(f);
        }
        await inner.unsafe(`REVOKE ALL ON SCHEMA public FROM PUBLIC`);
        await inner.unsafe(`REVOKE CREATE ON SCHEMA public FROM ${role}`);
        await inner.unsafe(`GRANT USAGE ON SCHEMA public TO ${role}`);
        await inner.unsafe(`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ${role}`);
        await inner.unsafe(`GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ${role}`);
        if (isOverlay) {
          await inner.unsafe(`REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.bp_ledger FROM ${role}`);
          await inner.unsafe(`GRANT SELECT ON public.v_node_verdict TO ${role}`);
          await inner.unsafe(`GRANT EXECUTE ON FUNCTION public.bp_timeline_id() TO ${role}`);
        }
      } finally {
        await inner.close();
      }
      return applied;
    };

    const overlayApplied = await applyDir(overlayDb, overlayDir, overlayFiles, "overlay_epoch", true);
    const factApplied = await applyDir(factDb, factDir, factFiles, "fact_snapshots", false);

    // Revoke database-level CREATE so tenant role cannot create alternate schemas either.
    for (const db of [overlayDb, factDb]) {
      await admin.unsafe(`REVOKE CREATE ON DATABASE ${db} FROM ${role}`);
    }
    return { slug, overlayApplied, factApplied };
  } finally {
    await admin.close();
  }
}

/** Suspend a tenant symmetrically: NOLOGIN + REVOKE CONNECT on both DBs + terminate active tenant backends. */
export async function suspendTenant(adminUrl: string, slug: string): Promise<SuspendTenantResult> {
  const { role, overlayDb, factDb } = tenantNames(slug);
  const admin = new SQL(adminUrl);
  try {
    const roleRows = await admin`SELECT 1 FROM pg_roles WHERE rolname = ${role}`;
    if (roleRows.length === 0) throw new Error(`TENANT_NOT_FOUND: ${slug}`);
    await admin.unsafe(`ALTER ROLE ${role} NOLOGIN`);
    const existingDbs = (await admin`SELECT datname FROM pg_database WHERE datname = ANY(${[overlayDb, factDb]}::text[])`) as Array<{ datname: string }>;
    for (const { datname } of existingDbs) {
      await admin.unsafe(`REVOKE CONNECT ON DATABASE ${datname} FROM ${role}`);
    }
    const killed = (await admin`
      SELECT pg_terminate_backend(pid) AS killed
      FROM pg_stat_activity
      WHERE usename = ${role} AND pid <> pg_backend_pid()
    `) as Array<{ killed: boolean }>;
    return { slug, role, terminatedBackends: killed.filter((r) => r.killed).length };
  } finally {
    await admin.close();
  }
}

/** Symmetrically resume a suspended tenant: restore LOGIN + CONNECT on both overlay and fact DBs. */
export async function resumeTenant(adminUrl: string, slug: string): Promise<ResumeTenantResult> {
  const { role, overlayDb, factDb } = tenantNames(slug);
  const admin = new SQL(adminUrl);
  try {
    const roleRows = await admin`SELECT 1 FROM pg_roles WHERE rolname = ${role}`;
    const existingDbs = (await admin`SELECT datname FROM pg_database WHERE datname = ANY(${[overlayDb, factDb]}::text[])`) as Array<{ datname: string }>;
    if (roleRows.length === 0 || existingDbs.length < 2) throw new Error(`TENANT_NOT_FOUND: ${slug}`);
    await admin.unsafe(`ALTER ROLE ${role} LOGIN`);
    for (const db of [overlayDb, factDb]) {
      await admin.unsafe(`GRANT CONNECT ON DATABASE ${db} TO ${role}`);
    }
    return { slug, role, databases: [overlayDb, factDb] };
  } finally {
    await admin.close();
  }
}

/** Test/offboarding teardown: locks out role first (NOLOGIN), terminates sessions, FORCE-drops DBs, verifies marker content. */
export async function teardownTenant(adminUrl: string, slug: string, opts: { workspaceRoot: string }): Promise<void> {
  const { role, overlayDb, factDb } = tenantNames(slug);
  const admin = new SQL(adminUrl);
  try {
    const roleRows = await admin`SELECT 1 FROM pg_roles WHERE rolname = ${role}`;
    if (roleRows.length > 0) {
      await admin.unsafe(`ALTER ROLE ${role} NOLOGIN`);
    }
    for (const db of [overlayDb, factDb]) {
      await admin`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = ${db} AND pid <> pg_backend_pid()`;
      await admin.unsafe(`DROP DATABASE IF EXISTS ${db} WITH (FORCE)`);
    }
    await admin.unsafe(`DROP ROLE IF EXISTS ${role}`);
  } finally {
    await admin.close();
  }
  const root = resolve(opts.workspaceRoot);
  if (root === sep) return;
  const tenantRoot = join(root, slug);
  const markerPath = join(tenantRoot, MARKER);
  if (tenantRoot.startsWith(root + sep) && existsSync(markerPath) && readFileSync(markerPath, "utf8").trim() === slug) {
    rmSync(tenantRoot, { recursive: true, force: true });
  }
}

/**
 * S23-02 ACL invariant audit: returns any non-template0 database that still has NULL datacl
 * (default PUBLIC CONNECT) or an explicit PUBLIC (grantee = 0) grant. Must return [] after provision/restore.
 */
export async function auditNoPublicDatabaseGrants(adminUrl: string): Promise<string[]> {
  const admin = new SQL(adminUrl);
  try {
    const rows = (await admin`
      SELECT datname
      FROM pg_database
      WHERE datname <> 'template0'
        AND (datacl IS NULL OR EXISTS (SELECT 1 FROM aclexplode(datacl) WHERE grantee = 0))
      ORDER BY datname ASC
    `) as Array<{ datname: string }>;
    return rows.map((r) => r.datname);
  } finally {
    await admin.close();
  }
}
