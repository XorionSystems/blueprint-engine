import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve, sep } from "node:path";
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

const isSep = (a: string, b: string) => a === b || a.startsWith(b + sep) || b.startsWith(a + sep);

/** Asserts that no two tenants share, nest, or alias any workspace path. */
export function assertNoSharedPaths(tenants: ReadonlyArray<Pick<TenantHandle, "slug" | "cloneDir" | "cacheDir">>): void {
  const seen: Array<{ slug: string; path: string }> = [];
  for (const t of tenants) {
    const paths = [t.cloneDir, t.cacheDir].map((p) => (existsSync(p) ? realpathSync(p) : resolve(p)));
    if (isSep(paths[0]!, paths[1]!)) throw new Error(`TENANT_PATH_OVERLAP_WITHIN: ${t.slug}`);
    for (const p of paths) {
      for (const s of seen) {
        if (isSep(p, s.path)) throw new Error(`TENANT_PATH_SHARED: ${t.slug} vs ${s.slug}`);
      }
    }
    for (const p of paths) seen.push({ slug: t.slug, path: p });
  }
}

/**
 * Physical DB-per-tenant provisioning on Postgres 16:
 * two dedicated databases + one restricted LOGIN role that can reach ONLY those databases.
 * `adminUrl` must be a role with CREATEDB + CREATEROLE.
 */
export async function provisionTenant(adminUrl: string, slug: string, opts: { workspaceRoot: string }): Promise<TenantHandle> {
  const { role, overlayDb, factDb } = tenantNames(slug);
  const rolePassword = randomBytes(24).toString("hex");
  const admin = new SQL(adminUrl);
  try {
    const roleRows = await admin`SELECT 1 FROM pg_roles WHERE rolname = ${role}`;
    if (roleRows.length === 0) {
      await admin.unsafe(`CREATE ROLE ${role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '${rolePassword}'`);
    } else {
      await admin.unsafe(`ALTER ROLE ${role} PASSWORD '${rolePassword}'`);
    }
    for (const db of [overlayDb, factDb]) {
      const rows = await admin`SELECT 1 FROM pg_database WHERE datname = ${db}`;
      if (rows.length === 0) await admin.unsafe(`CREATE DATABASE ${db}`);
      await admin.unsafe(`REVOKE ALL ON DATABASE ${db} FROM PUBLIC`);
      await admin.unsafe(`GRANT CONNECT, TEMPORARY, CREATE ON DATABASE ${db} TO ${role}`);
    }
  } finally {
    await admin.close();
  }
  // Schema-level grant inside each tenant DB so the role can create its own tables.
  for (const db of [overlayDb, factDb]) {
    const au = new URL(adminUrl);
    const inner = new SQL(urlFor(adminUrl, decodeURIComponent(au.username), decodeURIComponent(au.password), db));
    try {
      await inner.unsafe(`REVOKE ALL ON SCHEMA public FROM PUBLIC`);
      await inner.unsafe(`GRANT ALL ON SCHEMA public TO ${role}`);
    } finally {
      await inner.close();
    }
  }

  const root = resolve(opts.workspaceRoot);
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
}

/** Test/offboarding teardown: drops both DBs, the role, and the marked workspace directory. */
export async function teardownTenant(adminUrl: string, slug: string, opts: { workspaceRoot: string }): Promise<void> {
  const { role, overlayDb, factDb } = tenantNames(slug);
  const admin = new SQL(adminUrl);
  try {
    for (const db of [overlayDb, factDb]) {
      await admin`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = ${db} AND pid <> pg_backend_pid()`;
      await admin.unsafe(`DROP DATABASE IF EXISTS ${db}`);
    }
    await admin.unsafe(`DROP ROLE IF EXISTS ${role}`);
  } finally {
    await admin.close();
  }
  const root = resolve(opts.workspaceRoot);
  const tenantRoot = join(root, slug);
  // Only remove a directory we created: inside the root and carrying our marker.
  if (tenantRoot.startsWith(root + sep) && existsSync(join(tenantRoot, MARKER))) {
    rmSync(tenantRoot, { recursive: true, force: true });
  }
}
