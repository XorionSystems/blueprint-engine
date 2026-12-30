/**
 * blueprint-engine self-hosted query-plane daemon.
 * Wraps the live PgOverlayStore, PgFactIndex, GovernanceLedger, and createQueryPlaneServer / handleQueryPlaneRequest.
 * Applies migrations idempotently on startup and fails closed on missing PG16 data_checksums or tripped restore fence.
 */
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { SQL } from "bun";
import { PgFactIndex } from "../../packages/fact-index/src/pg-fact-index.ts";
import { GovernanceLedger } from "../../packages/governance/src/kernel.ts";
import { PgOverlayStore } from "../../packages/overlay/src/pg-store.ts";
import { MCP_MAX_BODY_BYTES, type QueryPlaneDeps } from "../../packages/query-plane/src/mcp.ts";
import { PgQueryRetriever } from "../../packages/query-plane/src/retriever.ts";
import { createQueryPlaneServer, handleQueryPlaneRequest } from "../../packages/query-plane/src/server.ts";

const REPO_ROOT = resolve(import.meta.dir, "../..");
const MIGRATIONS_DIR = resolve(REPO_ROOT, "migrations");

function requiredEnv(name: string): string {
  const val = process.env[name]?.trim();
  if (!val) throw new Error(`MISSING_REQUIRED_ENV: ${name}`);
  return val;
}

async function ensureDatabaseExists(adminUrl: string, targetUrl: string): Promise<void> {
  const targetDb = decodeURIComponent(new URL(targetUrl).pathname.replace(/^\//, ""));
  if (!/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(targetDb)) throw new Error(`INVALID_DATABASE_NAME: ${targetDb}`);
  const admin = new SQL({ url: adminUrl, max: 1 });
  try {
    const rows = await admin`SELECT 1 FROM pg_database WHERE datname = ${targetDb}`;
    if (rows.length === 0) {
      await admin.unsafe(`CREATE DATABASE ${targetDb}`);
    }
    await admin.unsafe(`REVOKE ALL ON DATABASE ${targetDb} FROM PUBLIC`);
  } finally {
    await admin.close();
  }
}

function validateOptionalSecret(name: string, raw: string | undefined): string | undefined {
  const val = raw?.trim();
  if (!val) return undefined;
  if (/^CHANGE_ME/i.test(val) || val.length < 32) {
    throw new Error(
      `INVALID_SECRET_PLACEHOLDER: ${name} must be empty (disabled) or >= 32 random characters without CHANGE_ME placeholder`,
    );
  }
  return val;
}

async function applyDirMigrations(dbUrl: string, subdir: "overlay" | "fact-index", initTable: string): Promise<string[]> {
  const dir = join(MIGRATIONS_DIR, subdir);
  if (!existsSync(dir)) throw new Error(`MIGRATIONS_DIR_MISSING: ${dir}`);
  const files = readdirSync(dir).filter((f) => !f.startsWith(".") && f.endsWith(".sql")).sort();
  const sql = new SQL({ url: dbUrl, max: 1 });
  const applied: string[] = [];
  try {
    const initRows = (await sql`
      SELECT
        to_regclass(${`public.${initTable}`}) IS NOT NULL AS init_done,
        obj_description(to_regclass(${`public.${initTable}`}), 'pg_class') AS marker
    `) as Array<{ init_done: boolean; marker: string | null }>;
    const initDone = initRows[0]?.init_done === true;
    const marker = initRows[0]?.marker ?? "";
    const recorded = new Set<string>(
      marker.startsWith("bp_migrations:")
        ? marker.slice("bp_migrations:".length).split(",").map((s) => s.trim()).filter(Boolean)
        : [],
    );
    if (initDone) recorded.add("0001_init.sql");

    for (const file of files) {
      if (recorded.has(file)) continue;
      await sql.unsafe(readFileSync(join(dir, file), "utf8"));
      recorded.add(file);
      applied.push(file);
    }

    if (applied.length > 0 || !marker.startsWith("bp_migrations:")) {
      const nextMarker = `bp_migrations:${[...recorded].sort().join(",")}`;
      const escaped = nextMarker.replace(/'/g, "''");
      await sql.unsafe(`COMMENT ON TABLE public.${initTable} IS '${escaped}'`);
    }
  } finally {
    await sql.close();
  }
  return applied;
}

export async function startSelfHostedServer(): Promise<void> {
  const overlayUrl = requiredEnv("BP_OVERLAY_URL");
  const factUrl = requiredEnv("BP_FACT_URL");
  const adminUrl = process.env.BP_ADMIN_URL?.trim();
  const port = Number.parseInt(process.env.BP_PORT ?? "4319", 10);
  const bindHost = process.env.BP_BIND_HOST?.trim() || "127.0.0.1";
  const autoMigrate = (process.env.BP_AUTO_MIGRATE ?? "true").toLowerCase() !== "false";
  const requireChecksums = (process.env.BP_REQUIRE_CHECKSUMS ?? "true").toLowerCase() !== "false";

  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error(`INVALID_BP_PORT: ${process.env.BP_PORT}`);
  if (bindHost !== "127.0.0.1" && bindHost !== "0.0.0.0") {
    throw new Error(`INVALID_BP_BIND_HOST: expected 127.0.0.1 or 0.0.0.0, got ${bindHost}`);
  }

  if (autoMigrate) {
    if (adminUrl) {
      await ensureDatabaseExists(adminUrl, overlayUrl);
      await ensureDatabaseExists(adminUrl, factUrl);
    }
    const ov = await applyDirMigrations(overlayUrl, "overlay", "overlay_epoch");
    const fi = await applyDirMigrations(factUrl, "fact-index", "fact_snapshots");
    console.log(JSON.stringify({ event: "migrations_applied", overlay: ov, fact_index: fi }));
  }

  const overlay = new PgOverlayStore({ connectionUrl: overlayUrl });
  const factIndex = new PgFactIndex(factUrl);
  const ledger = new GovernanceLedger(overlayUrl);

  const checksums = await overlay.checkDataChecksums();
  if (requireChecksums && !checksums.ok) {
    await Promise.allSettled([overlay.close(), factIndex.close(), ledger.close()]);
    throw new Error(`DATA_CHECKSUMS_DISABLED: pg data_checksums=${checksums.data_checksums}; initdb with --data-checksums`);
  }

  const fence = await overlay.checkRestoreFence();
  if (!fence.ok) {
    await Promise.allSettled([overlay.close(), factIndex.close(), ledger.close()]);
    throw new Error(
      `RESTORE_FENCE_TRIPPED: stored=(tl=${fence.stored_timeline},oid=${fence.stored_db_oid}) live=(tl=${fence.live_timeline},oid=${fence.live_db_oid}); rotate overlay_epoch before serving`,
    );
  }

  const retriever = new PgQueryRetriever(overlay, factIndex);
  const keyId = process.env.BP_OVERRIDE_KEY_ID?.trim();
  const keySecret = validateOptionalSecret("BP_OVERRIDE_KEY_SECRET", process.env.BP_OVERRIDE_KEY_SECRET);
  const sessionSecret = validateOptionalSecret("BP_SESSION_SECRET", process.env.BP_SESSION_SECRET);

  const deps: QueryPlaneDeps = {
    retriever,
    sessionTaintStore: ledger,
    ...(sessionSecret ? { sessionSecret } : {}),
    ...(keyId && keySecret ? { overrideKeys: { [keyId]: keySecret } } : {}),
    consumeOverrideNonce: (nonce, ev) => ledger.consumeOverrideNonce(nonce, ev),
    audit: async (ev) => {
      await ledger.append({
        kind: "AUDIT",
        subject_id: `override:${ev.node_id}`,
        state: ev.kind === "GRANTED" ? "RECORDED" : "TAINTED",
        actor_id: ev.actor_id,
        payload: {
          kind: ev.kind,
          node_id: ev.node_id,
          node_state: ev.state,
          reason_code: ev.reason_code,
          expires_at_ms: ev.expires_at_ms,
          ...(ev.nonce ? { nonce: ev.nonce } : {}),
          ...(ev.key_id ? { key_id: ev.key_id } : {}),
        },
      });
    },
  };

  const server =
    bindHost === "127.0.0.1"
      ? createQueryPlaneServer(deps, { port })
      : Bun.serve({
          hostname: bindHost,
          port,
          maxRequestBodySize: MCP_MAX_BODY_BYTES + 1024,
          fetch: (req) => handleQueryPlaneRequest(deps, req),
        });

  console.log(JSON.stringify({ event: "bp_server_listening", host: server.hostname, port: server.port, data_checksums: checksums.data_checksums }));

  let closing = false;
  const shutdown = async (signal: string) => {
    if (closing) return;
    closing = true;
    console.log(JSON.stringify({ event: "bp_server_shutdown", signal }));
    server.stop(true);
    await Promise.allSettled([overlay.close(), factIndex.close(), ledger.close()]);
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
