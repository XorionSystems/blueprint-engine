import { errorResult, handleMcpRequest, MCP_MAX_BODY_BYTES, parseOverride, parseSnapshotPin, runTool, type OperationResult, type QueryPlaneDeps, type RequestContext } from "./mcp.ts";

export interface QueryPlaneServerOptions { hostname?: "127.0.0.1" | "0.0.0.0"; port?: number; }

const JSON_HEADERS = { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } as const;
const respond = (result: OperationResult, extra?: Record<string, string>) => new Response(result.body, { status: result.status, headers: { ...JSON_HEADERS, ...result.headers, ...extra } });
const clipPath = (path: string) => path.replace(/[^\x20-\x7e]/g, "?").slice(0, 120);

function snapshotFromQuery(url: URL): { overlay_epoch_uuid: string; logical_seq: number } | undefined | "invalid" {
  const epoch = url.searchParams.get("snapshot_epoch"), seq = url.searchParams.get("snapshot_seq");
  if (epoch === null && seq === null) return undefined;
  if (epoch === null || seq === null || !/^\d{1,16}$/.test(seq)) return "invalid";
  const parsed = parseSnapshotPin({ overlay_epoch_uuid: epoch, logical_seq: Number(seq) });
  return parsed.ok && parsed.pin ? parsed.pin : "invalid";
}

function overrideFromHeaders(req: Request): { actor_id: string; reason_code: string; expires_at_ms: number; token?: string } | undefined | "invalid" {
  const actor = req.headers.get("x-override-actor"), reason = req.headers.get("x-override-reason"), expires = req.headers.get("x-override-expires-ms"), token = req.headers.get("x-override-token");
  if (actor === null && reason === null && expires === null && token === null) return undefined;
  if (actor === null || reason === null || expires === null || !/^\d{1,16}$/.test(expires)) return "invalid";
  const parsed = parseOverride({ actor_id: actor, reason_code: reason, expires_at_ms: Number(expires), ...(token !== null ? { token } : {}) });
  return parsed.ok && parsed.override ? parsed.override : "invalid";
}

function sessionFromHeaders(req: Request, method: string, path: string): RequestContext {
  const sid = req.headers.get("x-blueprint-session-id"), ack = req.headers.get("x-blueprint-ack-token");
  return { method, path, ...(sid ? { session_id: sid } : {}), ...(ack ? { ack_token: ack } : {}) };
}

async function readBody(req: Request): Promise<string | "too_large" | "invalid_utf8"> {
  if (Number(req.headers.get("content-length") ?? "0") > MCP_MAX_BODY_BYTES) return "too_large";
  if (!req.body) return "";
  const reader = req.body.getReader(), chunks: Uint8Array[] = [];
  for (let total = 0; ; ) {
    const { done, value } = await reader.read();
    if (done) break;
    if ((total += value.byteLength) > MCP_MAX_BODY_BYTES) { await reader.cancel().catch(() => undefined); return "too_large"; }
    chunks.push(value);
  }
  try { return new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks)); } catch { return "invalid_utf8"; }
}

const LOOPBACK_HOST = /^(127\.0\.0\.1|localhost|\[::1\])(?::([1-9]\d{0,4}))?$/i;
const LOOPBACK_ORIGIN = /^(https?):\/\/(127\.0\.0\.1|localhost|\[::1\])(?::([1-9]\d{0,4}))?$/i;
interface LoopbackHost { hostname: string; port: number | null; }
const defaultPort = (scheme: "http" | "https") => (scheme === "https" ? 443 : 80);

function parseLoopbackHost(raw: string): LoopbackHost | null {
  const m = LOOPBACK_HOST.exec(raw);
  const port = m?.[2] === undefined ? null : Number(m[2]);
  return !m || (port !== null && port > 65535) ? null : { hostname: m[1]!.toLowerCase(), port };
}

function parseLoopbackOrigin(raw: string): { scheme: "http" | "https"; hostname: string; port: number | null } | null {
  const m = LOOPBACK_ORIGIN.exec(raw);
  const port = m?.[3] === undefined ? null : Number(m[3]);
  return !m || (port !== null && port > 65535) ? null : { scheme: m[1]!.toLowerCase() as "http" | "https", hostname: m[2]!.toLowerCase(), port };
}

function isAllowedOrigin(req: Request, reqUrl: URL, host: LoopbackHost): boolean {
  const site = req.headers.get("sec-fetch-site");
  if (site !== null && site !== "same-origin" && site !== "none") return false;
  const raw = req.headers.get("origin");
  if (raw === null) return true;
  const reqProto = reqUrl.protocol === "https:" ? "https" : reqUrl.protocol === "http:" ? "http" : null;
  const origin = reqProto ? parseLoopbackOrigin(raw) : null;
  if (!reqProto || !origin) return false;
  return origin.scheme === reqProto && origin.hostname === host.hostname && (origin.port ?? defaultPort(origin.scheme)) === (host.port ?? defaultPort(reqProto));
}

const isJsonContentType = (req: Request) => (req.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase() ?? "") === "application/json";
const decodeSegment = (raw: string): string | null => { try { return decodeURIComponent(raw); } catch { return null; } };

export async function handleQueryPlaneRequest(deps: QueryPlaneDeps, req: Request): Promise<Response> {
  try {
    const url = new URL(req.url), path = url.pathname, method = req.method;
    const host = parseLoopbackHost(req.headers.get("host") ?? "");
    if (!host) return respond(await errorResult(deps, 403, "FORBIDDEN_HOST", "Host header must be a loopback address"));
    if (!isAllowedOrigin(req, url, host)) return respond(await errorResult(deps, 403, "FORBIDDEN_ORIGIN", "Origin must be absent or exactly this loopback origin; Sec-Fetch-Site must be same-origin or none"));
    const notAllowed = async (allow: string) => respond(await errorResult(deps, 405, "METHOD_NOT_ALLOWED", `${method} not allowed on ${clipPath(path)}`), { Allow: allow });

    if (path === "/healthz") return method === "GET" ? new Response(JSON.stringify({ status: "ok" }), { status: 200, headers: JSON_HEADERS }) : notAllowed("GET");
    const ctx = sessionFromHeaders(req, method, path);

    const contractMatch = /^\/v1\/contracts\/([^/]+)$/.exec(path);
    if (contractMatch) {
      if (method !== "GET") return notAllowed("GET");
      const nodeId = decodeSegment(contractMatch[1]!);
      if (nodeId === null) return respond(await errorResult(deps, 400, "INVALID_ARGUMENT", "node id is not valid percent-encoding"));
      const snapshot = snapshotFromQuery(url); if (snapshot === "invalid") return respond(await errorResult(deps, 400, "INVALID_ARGUMENT", "snapshot_epoch and snapshot_seq must be given together"));
      const override = overrideFromHeaders(req); if (override === "invalid") return respond(await errorResult(deps, 400, "INVALID_OVERRIDE", "X-Override-Actor, X-Override-Reason and X-Override-Expires-Ms are required together"));
      return respond(await runTool(deps, "bp_get_contract", { node_id: nodeId, ...(snapshot ? { snapshot } : {}), ...(override ? { override } : {}) }, ctx));
    }

    const blastMatch = /^\/v1\/blast-radius\/([^/]+)$/.exec(path);
    if (blastMatch) {
      if (method !== "GET") return notAllowed("GET");
      const nodeId = decodeSegment(blastMatch[1]!);
      if (nodeId === null) return respond(await errorResult(deps, 400, "INVALID_ARGUMENT", "node id is not valid percent-encoding"));
      const snapshot = snapshotFromQuery(url); if (snapshot === "invalid") return respond(await errorResult(deps, 400, "INVALID_ARGUMENT", "snapshot_epoch and snapshot_seq must be given together"));
      const depth = url.searchParams.get("max_depth");
      return respond(await runTool(deps, "bp_blast_radius", { node_id: nodeId, ...(depth !== null ? { max_depth: /^\d{1,3}$/.test(depth) ? Number(depth) : -1 } : {}), ...(snapshot ? { snapshot } : {}) }, ctx));
    }

    if (path === "/v1/handles") {
      if (method !== "GET") return notAllowed("GET");
      const snapshot = snapshotFromQuery(url); if (snapshot === "invalid") return respond(await errorResult(deps, 400, "INVALID_ARGUMENT", "snapshot_epoch and snapshot_seq must be given together"));
      const override = overrideFromHeaders(req); if (override === "invalid") return respond(await errorResult(deps, 400, "INVALID_OVERRIDE", "X-Override-Actor, X-Override-Reason and X-Override-Expires-Ms are required together"));
      return respond(await runTool(deps, "bp_get_handle", { handle: url.searchParams.get("handle") ?? "", ...(snapshot ? { snapshot } : {}), ...(override ? { override } : {}) }, ctx));
    }

    if (path === "/v1/search") {
      if (method !== "POST") return notAllowed("POST");
      if (!isJsonContentType(req)) return respond(await errorResult(deps, 415, "UNSUPPORTED_MEDIA_TYPE", "Content-Type must be application/json"));
      const text = await readBody(req);
      if (text === "too_large") return respond(await errorResult(deps, 413, "REQUEST_TOO_LARGE", "body exceeds the size limit"));
      if (text === "invalid_utf8") return respond(await errorResult(deps, 400, "INVALID_UTF8", "body is not valid UTF-8"));
      let body: unknown;
      try { body = JSON.parse(text); } catch { return respond(await errorResult(deps, 400, "INVALID_JSON", "body is not valid JSON")); }
      return respond(await runTool(deps, "bp_search_contracts", body, ctx));
    }

    if (path === "/mcp") {
      if (method !== "POST") return notAllowed("POST");
      const rpcErr = (status: number, code: number, message: string) => new Response(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code, message } }), { status, headers: JSON_HEADERS });
      if (!isJsonContentType(req)) return rpcErr(415, -32600, "Content-Type must be application/json");
      const text = await readBody(req);
      if (text === "too_large") return rpcErr(413, -32600, "request too large");
      if (text === "invalid_utf8") return rpcErr(400, -32700, "invalid UTF-8");
      const out = await handleMcpRequest(deps, text, ctx);
      return new Response(out.body === "" ? null : out.body, { status: out.status, headers: JSON_HEADERS });
    }

    return respond(await errorResult(deps, 404, "ROUTE_NOT_FOUND", `no route for ${method} ${clipPath(path)}`));
  } catch {
    return respond(await errorResult(deps, 500, "INTERNAL", "unexpected error; failing closed"));
  }
}

export function createQueryPlaneServer(deps: QueryPlaneDeps, opts: QueryPlaneServerOptions = {}): ReturnType<typeof Bun.serve> {
  return Bun.serve({ hostname: opts.hostname ?? "127.0.0.1", port: opts.port ?? 0, maxRequestBodySize: MCP_MAX_BODY_BYTES + 1024, fetch: (req) => handleQueryPlaneRequest(deps, req) });
}
