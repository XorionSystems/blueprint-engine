/**
 * blueprint-engine self-hosted query-plane daemon.
 * Applies migrations idempotently on startup and fails closed on missing PG16 data_checksums or tripped restore fence.
 */
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { SQL } from "bun";
import { PgFactIndex } from "../../packages/fact-index/src/pg-fact-index.ts";
import { GovernanceLedger } from "../../packages/governance/src/kernel.ts";
import { PgOverlayStore } from "../../packages/overlay/src/pg-store.ts";
import { type QueryPlaneDeps } from "../../packages/query-plane/src/mcp.ts";
import { PgQueryRetriever } from "../../packages/query-plane/src/retriever.ts";
import { createQueryPlaneServer } from "../../packages/query-plane/src/server.ts";
import { runStdio } from "../../packages/query-plane/src/stdio.ts";

const MIGRATIONS_DIR = resolve(import.meta.dir, "../../migrations");
const requiredEnv = (name: string) => { const v = process.env[name]?.trim(); if (!v) throw new Error(`MISSING_REQUIRED_ENV: ${name}`); return v; };

async function ensureDatabaseExists(adminUrl: string, targetUrl: string): Promise<void> {
  const targetDb = decodeURIComponent(new URL(targetUrl).pathname.replace(/^\//, ""));
  if (!/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(targetDb)) throw new Error(`INVALID_DATABASE_NAME: ${targetDb}`);
  const admin = new SQL({ url: adminUrl, max: 1 });
  try {
    if ((await admin`SELECT 1 FROM pg_database WHERE datname = ${targetDb}`).length === 0) await admin.unsafe(`CREATE DATABASE ${targetDb}`);
    await admin.unsafe(`REVOKE ALL ON DATABASE ${targetDb} FROM PUBLIC`);
  } finally { await admin.close(); }
}

function validateOptionalSecret(name: string, raw: string | undefined): string | undefined {
  const val = raw?.trim();
  if (!val) return undefined;
  if (/^CHANGE_ME/i.test(val) || val.length < 32) throw new Error(`INVALID_SECRET_PLACEHOLDER: ${name} must be empty (disabled) or >= 32 random characters without CHANGE_ME placeholder`);
  return val;
}

const LOOPBACK_BINDS = new Set(["127.0.0.1", "::1", "localhost"]);
const csv = (raw: string | undefined) => (raw ?? "").split(",").map((x) => x.trim()).filter(Boolean);
/** Fail closed: any non-loopback bind needs BOTH an explicit (non-wildcard) host allowlist AND Bearer tokens. */
export function resolveRemoteAccess(bindHost: string, allowedRaw: string | undefined, tokensRaw: string | undefined): { allowedHosts: string[]; bearerTokens: string[] } {
  const allowedHosts = csv(allowedRaw), bearerTokens = csv(tokensRaw);
  if (allowedHosts.some((h) => h.includes("*"))) throw new Error("INVALID_BP_ALLOWED_HOSTS: wildcards are not allowed");
  if (bearerTokens.some((t) => t.length < 16 || /^CHANGE_?ME/i.test(t))) throw new Error("INVALID_BP_AUTH_BEARER_TOKENS: tokens must be >= 16 characters and not a CHANGE_ME placeholder");
  if (!LOOPBACK_BINDS.has(bindHost) && (allowedHosts.length === 0 || bearerTokens.length === 0)) throw new Error(`REFUSING_NON_LOOPBACK_BIND: ${bindHost} requires BOTH BP_ALLOWED_HOSTS and BP_AUTH_BEARER_TOKENS`);
  return { allowedHosts, bearerTokens };
}

/** `--stdio` always wins: stdio never opens a TCP listener, whatever BP_BIND_HOST says. */
export const resolveServerMode = (argv: ReadonlyArray<string>, _bindHost: string): { mode: "stdio" | "http"; listen: boolean } => (argv.includes("--stdio") ? { mode: "stdio", listen: false } : { mode: "http", listen: true });

async function applyDirMigrations(dbUrl: string, subdir: "overlay" | "fact-index", initTable: string): Promise<string[]> {
  const dir = join(MIGRATIONS_DIR, subdir);
  if (!existsSync(dir)) throw new Error(`MIGRATIONS_DIR_MISSING: ${dir}`);
  const files = readdirSync(dir).filter((f) => !f.startsWith(".") && f.endsWith(".sql")).sort();
  const sql = new SQL({ url: dbUrl, max: 1 }), applied: string[] = [];
  try {
    const [row] = (await sql`SELECT to_regclass(${`public.${initTable}`}) IS NOT NULL AS init_done, obj_description(to_regclass(${`public.${initTable}`}), 'pg_class') AS marker`) as Array<{ init_done: boolean; marker: string | null }>;
    const marker = row?.marker ?? "";
    const recorded = new Set<string>(marker.startsWith("bp_migrations:") ? marker.slice("bp_migrations:".length).split(",").map((s) => s.trim()).filter(Boolean) : []);
    if (row?.init_done === true) recorded.add("0001_init.sql");
    for (const file of files) {
      if (recorded.has(file)) continue;
      await sql.unsafe(readFileSync(join(dir, file), "utf8"));
      recorded.add(file); applied.push(file);
    }
    if (applied.length > 0 || !marker.startsWith("bp_migrations:")) {
      const escaped = `bp_migrations:${[...recorded].sort().join(",")}`.replace(/'/g, "''");
      await sql.unsafe(`COMMENT ON TABLE public.${initTable} IS '${escaped}'`);
    }
  } finally { await sql.close(); }
  return applied;
}

export async function startSelfHostedServer(): Promise<void> {
  const overlayUrl = requiredEnv("BP_OVERLAY_URL"), factUrl = requiredEnv("BP_FACT_URL");
  const adminUrl = process.env.BP_ADMIN_URL?.trim();
  const port = Number.parseInt(process.env.BP_PORT ?? "4319", 10);
  const bindHost = process.env.BP_BIND_HOST?.trim() || "127.0.0.1";
  const autoMigrate = (process.env.BP_AUTO_MIGRATE ?? "true").toLowerCase() !== "false";
  const requireChecksums = (process.env.BP_REQUIRE_CHECKSUMS ?? "true").toLowerCase() !== "false";
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error(`INVALID_BP_PORT: ${process.env.BP_PORT}`);
  const argv = process.argv.slice(2), stdioMode = argv.includes("--stdio"), sqliteIdx = argv.indexOf("--sqlite");
  const remote = stdioMode ? { allowedHosts: [] as string[], bearerTokens: [] as string[] } : resolveRemoteAccess(bindHost, process.env.BP_ALLOWED_HOSTS, process.env.BP_AUTH_BEARER_TOKENS);
  if (sqliteIdx >= 0) throw new Error("SQLITE_QUERY_PLANE_NOT_IMPLEMENTED: SqliteFactIndex/SqliteOverlayStore have no QueryRetrieverPort adapter yet; refusing to serve a different backend than requested");
  const keyId = process.env.BP_OVERRIDE_KEY_ID?.trim() || undefined;
  const keySecret = validateOptionalSecret("BP_OVERRIDE_KEY_SECRET", process.env.BP_OVERRIDE_KEY_SECRET);
  if (Boolean(keyId) !== Boolean(keySecret)) throw new Error("MISCONFIGURED_OVERRIDE_KEY_PAIR: set both BP_OVERRIDE_KEY_ID and BP_OVERRIDE_KEY_SECRET or leave both empty");
  const sessionSecret = validateOptionalSecret("BP_SESSION_SECRET", process.env.BP_SESSION_SECRET);

  if (autoMigrate) {
    if (adminUrl) { await ensureDatabaseExists(adminUrl, overlayUrl); await ensureDatabaseExists(adminUrl, factUrl); }
    console.log(JSON.stringify({ event: "migrations_applied", overlay: await applyDirMigrations(overlayUrl, "overlay", "overlay_epoch"), fact_index: await applyDirMigrations(factUrl, "fact-index", "fact_snapshots") }));
  }

  const overlay = new PgOverlayStore({ connectionUrl: overlayUrl }), factIndex = new PgFactIndex(factUrl), ledger = new GovernanceLedger(overlayUrl);
  const closeAll = () => Promise.allSettled([overlay.close(), factIndex.close(), ledger.close()]);
  const checksums = await overlay.checkDataChecksums();
  if (requireChecksums && !checksums.ok) { await closeAll(); throw new Error(`DATA_CHECKSUMS_DISABLED: pg data_checksums=${checksums.data_checksums}; initdb with --data-checksums`); }
  const fence = await overlay.checkRestoreFence();
  if (!fence.ok) { await closeAll(); throw new Error(`RESTORE_FENCE_TRIPPED: stored=(tl=${fence.stored_timeline},oid=${fence.stored_db_oid}) live=(tl=${fence.live_timeline},oid=${fence.live_db_oid}); rotate overlay_epoch before serving`); }

  const deps: QueryPlaneDeps = {
    retriever: new PgQueryRetriever(overlay, factIndex),
    sessionTaintStore: ledger,
    ...(sessionSecret ? { sessionSecret } : {}),
    ...(keyId && keySecret ? { overrideKeys: { [keyId]: keySecret } } : {}),
    consumeOverrideNonce: (nonce, ev) => ledger.consumeOverrideNonce(nonce, ev),
    audit: async (ev) => {
      await ledger.append({
        kind: "AUDIT", subject_id: `override:${ev.node_id}`, state: ev.kind === "GRANTED" ? "RECORDED" : "TAINTED", actor_id: ev.actor_id,
        payload: { kind: ev.kind, node_id: ev.node_id, node_state: ev.state, reason_code: ev.reason_code, expires_at_ms: ev.expires_at_ms, ...(ev.nonce ? { nonce: ev.nonce } : {}), ...(ev.key_id ? { key_id: ev.key_id } : {}) },
      });
    },
  };

  if (!resolveServerMode(argv, bindHost).listen) { await runStdio(deps); await closeAll(); return; }
  const server = createQueryPlaneServer(deps, { hostname: bindHost, port, ...(remote.allowedHosts.length ? { allowedHosts: remote.allowedHosts } : {}), ...(remote.bearerTokens.length ? { bearerTokens: remote.bearerTokens } : {}) });
  console.log(JSON.stringify({ event: "bp_server_listening", host: server.hostname, port: server.port, data_checksums: checksums.data_checksums }));

  let closing = false;
  const shutdown = async (signal: string) => {
    if (closing) return;
    closing = true;
    console.log(JSON.stringify({ event: "bp_server_shutdown", signal }));
    server.stop(true);
    await closeAll();
    process.exit(0);
  };
  process.on("SIGINT", () => void shutdown("SIGINT"));
  process.on("SIGTERM", () => void shutdown("SIGTERM"));
}

if (import.meta.main) {
  startSelfHostedServer().catch((err) => {
    console.error(JSON.stringify({ event: "bp_server_fatal", error: err instanceof Error ? err.message : String(err) }));
    process.exit(1);
  });
}
