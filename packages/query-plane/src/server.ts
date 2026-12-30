import {
  errorResult,
  handleMcpRequest,
  MCP_MAX_BODY_BYTES,
  parseOverride,
  parseSnapshotPin,
  runTool,
  type OperationResult,
  type QueryPlaneDeps,
  type RequestContext,
} from "./mcp.ts";

export interface QueryPlaneServerOptions {
  /** Bind host (default `127.0.0.1`; only loopback or `0.0.0.0` for container port forwarding). */
  hostname?: "127.0.0.1" | "0.0.0.0";
  /** Port to bind; `0` picks an ephemeral port. */
  port?: number;
}

const JSON_HEADERS = { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } as const;

function respond(result: OperationResult, extra?: Record<string, string>): Response {
  return new Response(result.body, { status: result.status, headers: { ...JSON_HEADERS, ...result.headers, ...extra } });
}

function snapshotFromQuery(url: URL): { overlay_epoch_uuid: string; logical_seq: number } | undefined | "invalid" {
  const epoch = url.searchParams.get("snapshot_epoch");
  const seq = url.searchParams.get("snapshot_seq");
  if (epoch === null && seq === null) return undefined;
  if (epoch === null || seq === null || !/^\d{1,16}$/.test(seq)) return "invalid";
  const parsed = parseSnapshotPin({ overlay_epoch_uuid: epoch, logical_seq: Number(seq) });
  return parsed.ok && parsed.pin ? parsed.pin : "invalid";
}

function overrideFromHeaders(req: Request): { actor_id: string; reason_code: string; expires_at_ms: number; token?: string } | undefined | "invalid" {
  const actor = req.headers.get("x-override-actor");
  const reason = req.headers.get("x-override-reason");
  const expires = req.headers.get("x-override-expires-ms");
  const token = req.headers.get("x-override-token");
  if (actor === null && reason === null && expires === null && token === null) return undefined;
  if (actor === null || reason === null || expires === null || !/^\d{1,16}$/.test(expires)) return "invalid";
  const parsed = parseOverride({ actor_id: actor, reason_code: reason, expires_at_ms: Number(expires), ...(token !== null ? { token } : {}) });
  return parsed.ok && parsed.override ? parsed.override : "invalid";
}

function sessionFromHeaders(req: Request, method: string, path: string): RequestContext {
  const sid = req.headers.get("x-blueprint-session-id");
  const ack = req.headers.get("x-blueprint-ack-token");
  return {
    method,
    path,
    ...(sid ? { session_id: sid } : {}),
    ...(ack ? { ack_token: ack } : {}),
  };
}

async function readBody(req: Request): Promise<string | "too_large" | "invalid_utf8"> {
  const declared = Number(req.headers.get("content-length") ?? "0");
  if (declared > MCP_MAX_BODY_BYTES) return "too_large";
  if (!req.body) return "";
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MCP_MAX_BODY_BYTES) {
      await reader.cancel().catch(() => undefined);
      return "too_large";
    }
    chunks.push(value);
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks));
  } catch {
    return "invalid_utf8";
  }
}

const LOOPBACK_HOST = /^(127\.0\.0\.1|localhost|\[::1\])(?::([1-9]\d{0,4}))?$/i;
const LOOPBACK_ORIGIN = /^(https?):\/\/(127\.0\.0\.1|localhost|\[::1\])(?::([1-9]\d{0,4}))?$/i;

interface LoopbackHost {
  hostname: string;
  port: number | null;
}

/** Loopback Host header with an optional port strictly in 1..65535 (no `:0`, `:65536`, leading zeros). */
function parseLoopbackHost(raw: string): LoopbackHost | null {
  const m = LOOPBACK_HOST.exec(raw);
  if (m === null) return null;
  const port = m[2] === undefined ? null : Number(m[2]);
  if (port !== null && port > 65535) return null;
  return { hostname: m[1]!.toLowerCase(), port };
}

/**
 * Bare loopback serialized origin, matched textually (never via WHATWG `URL.origin`, which drops `:80`/`:443`):
 * rejects userinfo, path, query, fragment, leading-zero or out-of-range ports, non-canonical IPs and `null`.
 */
function parseLoopbackOrigin(raw: string): { scheme: "http" | "https"; hostname: string; port: number | null } | null {
  const m = LOOPBACK_ORIGIN.exec(raw);
  if (m === null) return null;
  const port = m[3] === undefined ? null : Number(m[3]);
  if (port !== null && port > 65535) return null;
  return { scheme: m[1]!.toLowerCase() as "http" | "https", hostname: m[2]!.toLowerCase(), port };
}

const defaultPort = (scheme: "http" | "https") => (scheme === "https" ? 443 : 80);

/**
 * CSRF / DNS-rebinding guard. Requests without Origin (curl, MCP stdio bridges) pass; a present Origin must be a
 * bare http(s) loopback origin whose RFC 6454 tuple (scheme, host, effective port) equals the request's, where the
 * request scheme is the listener's and its port is the Host port or the scheme default. So `http://localhost` ==
 * `http://localhost:80`, but http vs https, 80 vs 443, or another loopback dev-server port is cross-origin.
 * Sec-Fetch-Site, when sent, must be same-origin/none.
 */
function isAllowedOrigin(req: Request, reqUrl: URL, host: LoopbackHost): boolean {
  const site = req.headers.get("sec-fetch-site");
  if (site !== null && site !== "same-origin" && site !== "none") return false;
  const raw = req.headers.get("origin");
  if (raw === null) return true;
  const reqProto = reqUrl.protocol === "https:" ? "https" : reqUrl.protocol === "http:" ? "http" : null;
  if (reqProto === null) return false;
  const origin = parseLoopbackOrigin(raw);
  if (origin === null) return false;
  const hostPort = host.port ?? defaultPort(reqProto);
  const originPort = origin.port ?? defaultPort(origin.scheme);
  return origin.scheme === reqProto && origin.hostname === host.hostname && originPort === hostPort;
}

function isJsonContentType(req: Request): boolean {
  const ct = req.headers.get("content-type");
  if (ct === null) return false;
  return ct.split(";")[0]!.trim().toLowerCase() === "application/json";
}

function decodeSegment(raw: string): string | null {
  try {
    return decodeURIComponent(raw);
  } catch {
    return null;
  }
}

export async function handleQueryPlaneRequest(deps: QueryPlaneDeps, req: Request): Promise<Response> {
  try {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;
    const host = parseLoopbackHost(req.headers.get("host") ?? "");
    if (host === null) {
      return respond(await errorResult(deps, 403, "FORBIDDEN_HOST", "Host header must be a loopback address"));
    }
    if (!isAllowedOrigin(req, url, host)) {
      return respond(await errorResult(deps, 403, "FORBIDDEN_ORIGIN", "Origin must be absent or exactly this loopback origin; Sec-Fetch-Site must be same-origin or none"));
    }
    const notAllowed = async (allow: string) =>
      respond(await errorResult(deps, 405, "METHOD_NOT_ALLOWED", `${method} not allowed on ${clipPath(path)}`), { Allow: allow });

    if (path === "/healthz") {
      if (method !== "GET") return notAllowed("GET");
      return new Response(JSON.stringify({ status: "ok" }), { status: 200, headers: JSON_HEADERS });
    }

    const ctx = sessionFromHeaders(req, method, path);

    const contractMatch = /^\/v1\/contracts\/([^/]+)$/.exec(path);
    if (contractMatch) {
      if (method !== "GET") return notAllowed("GET");
      const nodeId = decodeSegment(contractMatch[1]!);
      if (nodeId === null) return respond(await errorResult(deps, 400, "INVALID_ARGUMENT", "node id is not valid percent-encoding"));
      const snapshot = snapshotFromQuery(url);
      if (snapshot === "invalid") return respond(await errorResult(deps, 400, "INVALID_ARGUMENT", "snapshot_epoch and snapshot_seq must be given together"));
      const override = overrideFromHeaders(req);
      if (override === "invalid") return respond(await errorResult(deps, 400, "INVALID_OVERRIDE", "X-Override-Actor, X-Override-Reason and X-Override-Expires-Ms are required together"));
      return respond(await runTool(deps, "bp_get_contract", { node_id: nodeId, ...(snapshot ? { snapshot } : {}), ...(override ? { override } : {}) }, ctx));
    }

    const blastMatch = /^\/v1\/blast-radius\/([^/]+)$/.exec(path);
    if (blastMatch) {
      if (method !== "GET") return notAllowed("GET");
      const nodeId = decodeSegment(blastMatch[1]!);
      if (nodeId === null) return respond(await errorResult(deps, 400, "INVALID_ARGUMENT", "node id is not valid percent-encoding"));
      const snapshot = snapshotFromQuery(url);
      if (snapshot === "invalid") return respond(await errorResult(deps, 400, "INVALID_ARGUMENT", "snapshot_epoch and snapshot_seq must be given together"));
      const depth = url.searchParams.get("max_depth");
      return respond(
        await runTool(
          deps,
          "bp_blast_radius",
          {
            node_id: nodeId,
            ...(depth !== null ? { max_depth: /^\d{1,3}$/.test(depth) ? Number(depth) : -1 } : {}),
            ...(snapshot ? { snapshot } : {}),
          },
          ctx,
        ),
      );
    }

    if (path === "/v1/handles") {
      if (method !== "GET") return notAllowed("GET");
      const snapshot = snapshotFromQuery(url);
      if (snapshot === "invalid") return respond(await errorResult(deps, 400, "INVALID_ARGUMENT", "snapshot_epoch and snapshot_seq must be given together"));
      const override = overrideFromHeaders(req);
      if (override === "invalid") return respond(await errorResult(deps, 400, "INVALID_OVERRIDE", "X-Override-Actor, X-Override-Reason and X-Override-Expires-Ms are required together"));
      return respond(await runTool(deps, "bp_get_handle", { handle: url.searchParams.get("handle") ?? "", ...(snapshot ? { snapshot } : {}), ...(override ? { override } : {}) }, ctx));
    }

    if (path === "/v1/search") {
      if (method !== "POST") return notAllowed("POST");
      if (!isJsonContentType(req)) return respond(await errorResult(deps, 415, "UNSUPPORTED_MEDIA_TYPE", "Content-Type must be application/json"));
      const text = await readBody(req);
      if (text === "too_large") return respond(await errorResult(deps, 413, "REQUEST_TOO_LARGE", "body exceeds the size limit"));
      if (text === "invalid_utf8") return respond(await errorResult(deps, 400, "INVALID_UTF8", "body is not valid UTF-8"));
      let body: unknown;
      try {
        body = JSON.parse(text);
      } catch {
        return respond(await errorResult(deps, 400, "INVALID_JSON", "body is not valid JSON"));
      }
      return respond(await runTool(deps, "bp_search_contracts", body, ctx));
    }

    if (path === "/mcp") {
      if (method !== "POST") return notAllowed("POST");
      if (!isJsonContentType(req)) {
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Content-Type must be application/json" } }), { status: 415, headers: JSON_HEADERS });
      }
      const text = await readBody(req);
      if (text === "too_large") {
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "request too large" } }), { status: 413, headers: JSON_HEADERS });
      }
      if (text === "invalid_utf8") {
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "invalid UTF-8" } }), { status: 400, headers: JSON_HEADERS });
      }
      const out = await handleMcpRequest(deps, text, ctx);
      return new Response(out.body === "" ? null : out.body, { status: out.status, headers: JSON_HEADERS });
    }

    return respond(await errorResult(deps, 404, "ROUTE_NOT_FOUND", `no route for ${method} ${clipPath(path)}`));
  } catch {
    return respond(await errorResult(deps, 500, "INTERNAL", "unexpected error; failing closed"));
  }
}

function clipPath(path: string): string {
  return path.replace(/[^\x20-\x7e]/g, "?").slice(0, 120);
}

/** Bun HTTP server (defaults to loopback `127.0.0.1`; Host/Origin guard still enforces loopback). Stop with `server.stop(true)`. */
export function createQueryPlaneServer(deps: QueryPlaneDeps, opts: QueryPlaneServerOptions = {}): ReturnType<typeof Bun.serve> {
  return Bun.serve({
    hostname: opts.hostname ?? "127.0.0.1",
    port: opts.port ?? 0,
    maxRequestBodySize: MCP_MAX_BODY_BYTES + 1024,
    fetch: (req) => handleQueryPlaneRequest(deps, req),
  });
}
