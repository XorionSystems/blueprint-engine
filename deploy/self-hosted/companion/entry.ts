/**
 * Container entrypoint for the Blueprint platform companions that ship NO TCP listener of their own:
 *   vault   -> blueprint-vault hub (unix-socket MCP/LSP/admin + loopback TCP).  Public surface: GET /healthz only.
 *   planner -> blueprint-planner `bp-plan mcp` (stdio JSON-RPC).               Public surface: GET /healthz, POST /mcp (Bearer).
 *   shield  -> mcpshield-proxy (loopback-only unless TLS).                     Public surface: GET /healthz + transparent loopback forward.
 *   health  -> `entry.ts health <port>` container HEALTHCHECK probe.
 * Every /healthz answers 200 ONLY after a real round-trip to the wrapped service. Zero secrets baked: all from env.
 */
import { createHash, timingSafeEqual } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { SQL } from "bun";

const env = (n: string, d?: string): string => {
  const v = (process.env[n] ?? d ?? "").trim();
  if (!v) throw new Error(`MISSING_REQUIRED_ENV: ${n}`);
  return v;
};
const log = (o: Record<string, unknown>) => console.log(JSON.stringify(o));
const json = (o: unknown, status = 200) => new Response(JSON.stringify(o), { status, headers: { "content-type": "application/json" } });
const quoteIdent = (n: string): string => { if (!/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(n)) throw new Error(`INVALID_DATABASE_NAME: ${n}`); return `"${n}"`; };
const PUBLIC_HOST = "0.0.0.0"; // container-internal; the host publishes it on 127.0.0.1 only (compose)
const sha = (v: string): Buffer => createHash("sha256").update(v).digest();
/** Constant-time string equality over SHA-256 digests (no length/prefix timing signal). */
const tokenEq = (a: string, b: string): boolean => timingSafeEqual(sha(a), sha(b));
/** Reject unset, placeholder (CHANGE_ME*) and weak secrets; `hexMin` demands >= N hex characters. */
const strongSecret = (name: string, v: string, hexMin = 0): string => {
  if (/^CHANGE_?ME/i.test(v)) throw new Error(`INVALID_SECRET: ${name} is a CHANGE_ME placeholder`);
  if (hexMin && !new RegExp(`^[0-9a-fA-F]{${hexMin},}$`).test(v)) throw new Error(`INVALID_SECRET: ${name} must be >= ${hexMin} hex chars`);
  return v;
};
/** Fail-closed Host allowlist (DNS-rebinding defence): BP_COMPANION_ALLOWED_HOSTS plus loopback names on the listener port. */
const allowedHostsFor = (port: number): Set<string> => new Set([
  `127.0.0.1:${port}`, `localhost:${port}`, ...(process.env.BP_COMPANION_ALLOWED_HOSTS ?? "").split(",").map((h) => h.trim().toLowerCase()).filter(Boolean),
]);

function serveHealth(port: number, service: string, probe: () => Promise<void>, extra?: (req: Request) => Promise<Response | null>): void {
  const hosts = allowedHostsFor(port);
  Bun.serve({
    hostname: PUBLIC_HOST, port,
    async fetch(req) {
      if (!hosts.has((req.headers.get("host") ?? "").toLowerCase())) return json({ ok: false, code: "E_HOST_NOT_ALLOWED" }, 421);
      const path = new URL(req.url).pathname;
      if (path === "/healthz" && req.method === "GET") {
        try { await probe(); return json({ ok: true, service }); }
        catch (e) { console.error(JSON.stringify({ event: "healthz_failed", service, error: String((e as Error).message ?? e).slice(0, 500) })); return json({ ok: false, code: "E_UNHEALTHY" }, 503); }
      }
      return (await extra?.(req)) ?? json({ ok: false, error: "NOT_FOUND" }, 404);
    },
  });
  log({ event: "companion_listening", service, host: PUBLIC_HOST, port });
}

async function withTimeout<T>(p: Promise<T>, ms: number, what: string): Promise<T> {
  let t: ReturnType<typeof setTimeout> | undefined;
  try { return await Promise.race([p, new Promise<never>((_, rej) => { t = setTimeout(() => rej(new Error(`TIMEOUT: ${what}`)), ms); })]); }
  finally { if (t) clearTimeout(t); }
}

// ------------------------------------------------------------------------------------------------ vault
async function runVault(): Promise<void> {
  const root = env("BP_VAULT_ROOT_CODE", "/app/vault"), engineMig = env("BP_ENGINE_MIGRATIONS", "/opt/engine/migrations/overlay");
  const adminUrl = env("BP_VAULT_ADMIN_URL");
  const hubPw = env("BP_VAULT_HUB_PASSWORD"), readerPw = env("BP_VAULT_READER_PASSWORD"), ackHex = env("BP_VAULT_ACK_KEY_HEX");
  for (const [n, v] of [["BP_VAULT_HUB_PASSWORD", hubPw], ["BP_VAULT_READER_PASSWORD", readerPw]] as const) {
    if (!/^[0-9a-zA-Z]{16,128}$/.test(v)) throw new Error(`INVALID_SECRET: ${n} must be 16-128 alphanumeric chars`);
  }
  if (!/^[0-9a-fA-F]{64}$/.test(ackHex)) throw new Error("INVALID_SECRET: BP_VAULT_ACK_KEY_HEX must be 64 hex chars");
  const port = Number(env("BP_VAULT_PORT", "4321")), pgHostDb = new URL(adminUrl);

  mkdirSync(env("BP_VAULT_WORKSPACE", "/data/vault-workspace"), { recursive: true, mode: 0o700 });
  const admin = new SQL({ url: adminUrl, max: 1 });
  try {
    const [o] = (await admin`SELECT to_regclass('public.overlay_epoch') IS NOT NULL AS ok`) as Array<{ ok: boolean }>;
    if (!o?.ok) for (const f of ["0001_init.sql", "0002_operational_tables.sql", "0003_governance_kernel.sql", "0004_engine_wiring.sql", "0005_hosted_hardening.sql"]) await admin.unsafe(readFileSync(join(engineMig, f), "utf8"));
    const [v] = (await admin`SELECT to_regclass('bp_vault.schema_meta') IS NOT NULL AS ok`) as Array<{ ok: boolean }>;
    if (!v?.ok) for (const f of ["0001_vault_core.sql", "0002_v02_artifacts_views.sql", "0003_v03_general_purpose_vault.sql"]) await admin.unsafe(readFileSync(join(root, "migrations", "vault", f), "utf8"));
    await admin.unsafe(`ALTER ROLE bp_vault_hub LOGIN PASSWORD '${hubPw}'; ALTER ROLE bp_vault_reader LOGIN PASSWORD '${readerPw}'; GRANT CONNECT ON DATABASE ${quoteIdent(decodeURIComponent(pgHostDb.pathname.slice(1)))} TO bp_vault_hub, bp_vault_reader;`);
  } finally { await admin.close(); }

  const dsn = (user: string, pw: string) => { const u = new URL(pgHostDb.toString()); u.username = user; u.password = pw; return u.toString(); };
  const hubDb = new SQL({ url: dsn("bp_vault_hub", hubPw), max: 4 }), readerDb = new SQL({ url: dsn("bp_vault_reader", readerPw), max: 2 });
  const [ep] = (await hubDb`SELECT overlay_epoch_uuid::text AS ep, public.bp_timeline_id() AS tl FROM public.overlay_epoch WHERE id = 1`) as Array<{ ep: string; tl: number }>;
  if (!ep) throw new Error("OVERLAY_EPOCH_MISSING");

  const { startVaultHub } = await import(join(root, "src/hub/server.ts"));
  const hub = startVaultHub({
    vaultRoot: env("BP_VAULT_WORKSPACE", "/data/vault-workspace"), runtimeBaseOverride: env("BP_VAULT_RUNTIME_DIR", "/run/bp-vault"),
    hubDb, readerDb, ackKeys: new Map([["k1", Buffer.from(ackHex, "hex")]]), activeKid: "k1",
    fallbackEpochUuid: ep.ep, fallbackTimelineId: Number(ep.tl), enableOptInTcpPort: 14321,
  });
  log({ event: "vault_hub_started", workspace_id: hub.workspaceId, tcp: hub.tcpUrl });
  serveHealth(port, "blueprint-vault", async () => {
    await withTimeout(hubDb`SELECT 1`, 2000, "vault db");
    const r = await withTimeout(fetch(`${hub.tcpUrl}/mcp`, { method: "POST", headers: { authorization: `Bearer ${hub.tokens.mcp}`, "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 0, method: "initialize", params: {} }) }), 2500, "vault mcp");
    if (r.status !== 200 || !(r.headers.get("mcp-session-id") ?? "").startsWith("sess_")) throw new Error(`VAULT_MCP_INIT_${r.status}`);
  });
  const stop = () => { try { hub.stop(); } catch { /* best effort */ } process.exit(0); };
  process.on("SIGTERM", stop); process.on("SIGINT", stop);
}

// ---------------------------------------------------------------------------------------------- planner
async function runPlanner(): Promise<void> {
  const root = env("BP_PLANNER_ROOT_CODE", "/app/planner"), port = Number(env("BP_PLANNER_PORT", "4322")), token = process.env.BP_PLANNER_TOKEN?.trim() ?? "";
  if (token) strongSecret("BP_PLANNER_TOKEN", token, 32);
  const child = Bun.spawn(["bun", join(root, "bin/bp-plan.ts"), "mcp"], { stdin: "pipe", stdout: "pipe", stderr: "inherit", env: { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "/tmp" } });
  // Replies are routed by JSON-RPC id: every client request is rewritten to a unique internal id, the waiter is removed on
  // timeout, and any stdout line with no/unknown id (notification, log, late reply) is ignored. No arrival-order coupling.
  const pending = new Map<string, (line: string) => void>();
  let seq = 0, buf = "";
  const onLine = (line: string): void => {
    let m: { id?: unknown } | null = null;
    try { m = JSON.parse(line); } catch { return; }
    if (!m || typeof m.id !== "string") return;
    const done = pending.get(m.id);
    if (done) { pending.delete(m.id); done(line); }
  };
  void (async () => {
    const dec = new TextDecoder();
    for await (const chunk of child.stdout) {
      buf += dec.decode(chunk, { stream: true });
      for (let i = buf.indexOf("\n"); i >= 0; i = buf.indexOf("\n")) { const line = buf.slice(0, i); buf = buf.slice(i + 1); onLine(line); }
    }
  })();
  const rpc = async (msg: Record<string, unknown>): Promise<string | null> => {
    if (child.exitCode !== null) throw new Error("PLANNER_CHILD_EXITED");
    if (msg.id === undefined) { child.stdin.write(`${JSON.stringify(msg)}\n`); child.stdin.flush(); return null; }
    const internal = `bp:${++seq}`, origId = msg.id;
    const reply = new Promise<string>((res) => pending.set(internal, res));
    child.stdin.write(`${JSON.stringify({ ...msg, id: internal })}\n`); child.stdin.flush();
    try {
      const line = await withTimeout(reply, 5000, "planner mcp");
      const parsed = JSON.parse(line) as Record<string, unknown>; parsed.id = origId;
      return JSON.stringify(parsed);
    } finally { pending.delete(internal); }
  };
  serveHealth(port, "blueprint-planner", async () => {
    const line = await rpc({ jsonrpc: "2.0", id: "hc", method: "initialize", params: {} });
    if (JSON.parse(line ?? "{}")?.result?.serverInfo?.name !== "blueprint-planner") throw new Error("PLANNER_BAD_INITIALIZE");
  }, async (req) => {
    if (new URL(req.url).pathname !== "/mcp" || req.method !== "POST") return null;
    if (!token) return json({ ok: false, code: "E_MCP_DISABLED" }, 503);
    if (!tokenEq(req.headers.get("authorization") ?? "", `Bearer ${token}`)) return json({ ok: false, code: "E_AUTH_REQUIRED" }, 401);
    const body = (await req.json().catch(() => null)) as Record<string, unknown> | null;
    if (!body || body.jsonrpc !== "2.0" || typeof body.method !== "string") return json({ ok: false, code: "E_BAD_JSONRPC" }, 400);
    try {
      const line = await rpc(body);
      return line === null ? new Response(null, { status: 202 }) : new Response(line, { headers: { "content-type": "application/json" } });
    } catch (e) { console.error(JSON.stringify({ event: "planner_rpc_failed", error: String((e as Error).message ?? e).slice(0, 300) })); return json({ ok: false, code: "E_UPSTREAM" }, 502); }
  });
  const stop = () => { try { child.kill(); } catch { /* ignore */ } process.exit(0); };
  process.on("SIGTERM", stop); process.on("SIGINT", stop);
  void child.exited.then((c) => { log({ event: "planner_child_exited", code: c }); process.exit(1); });
}

// ------------------------------------------------------------------------------------------------ shield
async function runShield(): Promise<void> {
  const root = env("BP_SHIELD_ROOT_CODE", "/app/shield"), port = Number(env("BP_SHIELD_PORT", "4323"));
  const clientTok = env("BP_SHIELD_TOKEN"), upstream = new URL(env("BP_SHIELD_UPSTREAM_URL", "http://bp-engine:4319/mcp")), upstreamTok = process.env.BP_SHIELD_UPSTREAM_TOKEN?.trim() ?? "";
  strongSecret("BP_SHIELD_TOKEN", clientTok, 32);
  if (upstreamTok) strongSecret("BP_SHIELD_UPSTREAM_TOKEN", upstreamTok);
  const INNER = 14323, HOP = 14319;
  // mcpshield's HttpUpstream cannot attach an Authorization header, so a loopback hop injects the engine bearer token.
  Bun.serve({ hostname: "127.0.0.1", port: HOP, async fetch(req) {
    const u = new URL(req.url), h = new Headers(req.headers);
    // Never let a crafted path (e.g. //evil/x) re-target the hop: the engine bearer is only ever sent to the configured origin+path.
    if (u.pathname.startsWith("//") || !(u.pathname === upstream.pathname || u.pathname.startsWith(`${upstream.pathname}/`))) return json({ ok: false, code: "E_PATH_NOT_ALLOWED" }, 400);
    h.delete("host"); if (upstreamTok) h.set("authorization", `Bearer ${upstreamTok}`);
    return fetch(upstream.origin + u.pathname + u.search, { method: req.method, headers: h, body: req.method === "GET" || req.method === "HEAD" ? undefined : await req.arrayBuffer(), redirect: "manual" });
  } });
  const cfgPath = join(env("BP_SHIELD_CONFIG_DIR", "/tmp"), "mcpshield.config.json");
  writeFileSync(cfgPath, JSON.stringify({
    team_id: env("BP_SHIELD_TEAM_ID", "bp-platform"), data_dir: env("BP_SHIELD_DATA_DIR", "/data/shield"),
    listen: { host: "127.0.0.1", client_port: INNER, admin_port: 14324, allow_non_loopback: false, tls: null },
    tokens: [{ sha256: createHash("sha256").update(clientTok).digest("hex"), principal: "platform-client" }],
    upstreams: [{ server_id: "bp-engine", kind: "http", url: `http://127.0.0.1:${HOP}${upstream.pathname}`, allow_private: true }],
  }), { mode: 0o600 });
  const { loadConfig } = await import(join(root, "src/shared/config.ts"));
  const { startServer } = await import(join(root, "src/app.ts"));
  const running = await startServer(loadConfig(cfgPath));
  log({ event: "mcpshield_started", client_port: running.client.port });
  serveHealth(port, "mcpshield-proxy", async () => {
    // Fail-closed probe: an unauthenticated MCP frame MUST be refused with E_AUTH_REQUIRED by the live pipeline.
    const r = await withTimeout(fetch(`http://127.0.0.1:${INNER}/mcp`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }) }), 2500, "shield probe");
    const txt = await r.text();
    if (r.status === 200 || !txt.includes("E_AUTH_REQUIRED")) throw new Error(`SHIELD_NOT_FAIL_CLOSED_${r.status}`);
  }, async (req) => {
    const u = new URL(req.url);
    if (!(u.pathname === "/mcp" || u.pathname.startsWith("/mcp/"))) return null;
    const h = new Headers(req.headers); h.set("host", `127.0.0.1:${INNER}`);
    return fetch(`http://127.0.0.1:${INNER}${u.pathname}${u.search}`, { method: req.method, headers: h, body: req.method === "GET" || req.method === "HEAD" ? undefined : await req.arrayBuffer(), redirect: "manual" });
  });
  const stop = () => { void running.stop().finally(() => process.exit(0)); };
  process.on("SIGTERM", stop); process.on("SIGINT", stop);
}

// ------------------------------------------------------------------------------------------------- main
const [role, arg] = process.argv.slice(2);
try {
  if (role === "health") {
    const r = await fetch(`http://127.0.0.1:${arg}/healthz`, { signal: AbortSignal.timeout(4000) });
    process.exit(r.ok ? 0 : 1);
  } else if (role === "vault") await runVault();
  else if (role === "planner") await runPlanner();
  else if (role === "shield") await runShield();
  else { console.error("usage: entry.ts vault|planner|shield|health <port>"); process.exit(2); }
} catch (e) {
  if (role === "health") process.exit(1);
  console.error(JSON.stringify({ event: "companion_fatal", role, error: e instanceof Error ? e.message : String(e) }));
  process.exit(1);
}
