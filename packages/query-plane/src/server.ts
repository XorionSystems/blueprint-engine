import { errorResult, handleMcpRequest, MCP_MAX_BODY_BYTES, runTool, type OperationResult, type QueryPlaneDeps } from "./mcp.ts";

export interface QueryPlaneServerOptions {
  /** Port to bind on 127.0.0.1; `0` picks an ephemeral port. */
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
  if (epoch === null || seq === null || !/^\d{1,15}$/.test(seq)) return "invalid";
  return { overlay_epoch_uuid: epoch, logical_seq: Number(seq) };
}

/** Audited override headers. All three must be present together; anything else is a 400, never a silent ignore. */
function overrideFromHeaders(req: Request): { actor_id: string; reason_code: string; expires_at_ms: number } | undefined | "invalid" {
  const actor = req.headers.get("x-override-actor");
  const reason = req.headers.get("x-override-reason");
  const expires = req.headers.get("x-override-expires-ms");
  if (actor === null && reason === null && expires === null) return undefined;
  if (actor === null || reason === null || expires === null || !/^\d{1,16}$/.test(expires)) return "invalid";
  return { actor_id: actor, reason_code: reason, expires_at_ms: Number(expires) };
}

async function readBody(req: Request): Promise<string | "too_large"> {
  const declared = Number(req.headers.get("content-length") ?? "0");
  if (declared > MCP_MAX_BODY_BYTES) return "too_large";
  const text = await req.text();
  return Buffer.byteLength(text, "utf8") > MCP_MAX_BODY_BYTES ? "too_large" : text;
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
    const notAllowed = (allow: string) => respond(errorResult(deps, 405, "METHOD_NOT_ALLOWED", `${method} not allowed on ${path}`), { Allow: allow });

    if (path === "/healthz") {
      if (method !== "GET") return notAllowed("GET");
      return new Response(JSON.stringify({ status: "ok" }), { status: 200, headers: JSON_HEADERS });
    }

    const contractMatch = /^\/v1\/contracts\/([^/]+)$/.exec(path);
    if (contractMatch) {
      if (method !== "GET") return notAllowed("GET");
      const nodeId = decodeSegment(contractMatch[1]!);
      if (nodeId === null) return respond(errorResult(deps, 400, "INVALID_ARGUMENT", "node id is not valid percent-encoding"));
      const snapshot = snapshotFromQuery(url);
      if (snapshot === "invalid") return respond(errorResult(deps, 400, "INVALID_ARGUMENT", "snapshot_epoch and snapshot_seq must be given together"));
      const override = overrideFromHeaders(req);
      if (override === "invalid") return respond(errorResult(deps, 400, "INVALID_OVERRIDE", "X-Override-Actor, X-Override-Reason and X-Override-Expires-Ms are required together"));
      return respond(runTool(deps, "bp_get_contract", { node_id: nodeId, ...(snapshot ? { snapshot } : {}), ...(override ? { override } : {}) }));
    }

    const blastMatch = /^\/v1\/blast-radius\/([^/]+)$/.exec(path);
    if (blastMatch) {
      if (method !== "GET") return notAllowed("GET");
      const nodeId = decodeSegment(blastMatch[1]!);
      if (nodeId === null) return respond(errorResult(deps, 400, "INVALID_ARGUMENT", "node id is not valid percent-encoding"));
      const snapshot = snapshotFromQuery(url);
      if (snapshot === "invalid") return respond(errorResult(deps, 400, "INVALID_ARGUMENT", "snapshot_epoch and snapshot_seq must be given together"));
      const depth = url.searchParams.get("max_depth");
      return respond(
        runTool(deps, "bp_blast_radius", {
          node_id: nodeId,
          ...(depth !== null ? { max_depth: /^\d{1,3}$/.test(depth) ? Number(depth) : -1 } : {}),
          ...(snapshot ? { snapshot } : {}),
        }),
      );
    }

    if (path === "/v1/handles") {
      if (method !== "GET") return notAllowed("GET");
      const snapshot = snapshotFromQuery(url);
      if (snapshot === "invalid") return respond(errorResult(deps, 400, "INVALID_ARGUMENT", "snapshot_epoch and snapshot_seq must be given together"));
      const override = overrideFromHeaders(req);
      if (override === "invalid") return respond(errorResult(deps, 400, "INVALID_OVERRIDE", "X-Override-Actor, X-Override-Reason and X-Override-Expires-Ms are required together"));
      return respond(runTool(deps, "bp_get_handle", { handle: url.searchParams.get("handle") ?? "", ...(snapshot ? { snapshot } : {}), ...(override ? { override } : {}) }));
    }

    if (path === "/v1/search") {
      if (method !== "POST") return notAllowed("POST");
      const text = await readBody(req);
      if (text === "too_large") return respond(errorResult(deps, 413, "REQUEST_TOO_LARGE", "body exceeds the size limit"));
      let body: unknown;
      try {
        body = JSON.parse(text);
      } catch {
        return respond(errorResult(deps, 400, "INVALID_JSON", "body is not valid JSON"));
      }
      return respond(runTool(deps, "bp_search_contracts", body));
    }

    if (path === "/mcp") {
      if (method !== "POST") return notAllowed("POST");
      const text = await readBody(req);
      if (text === "too_large") {
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "request too large" } }), { status: 413, headers: JSON_HEADERS });
      }
      const out = handleMcpRequest(deps, text);
      return new Response(out.body === "" ? null : out.body, { status: out.status, headers: JSON_HEADERS });
    }

    return respond(errorResult(deps, 404, "ROUTE_NOT_FOUND", `no route for ${method} ${clipPath(path)}`));
  } catch {
    return respond(errorResult(deps, 500, "INTERNAL", "unexpected error; failing closed"));
  }
}

function clipPath(path: string): string {
  return path.replace(/[^\x20-\x7e]/g, "?").slice(0, 120);
}

/** Loopback-only Bun HTTP server. Stop with `server.stop(true)`. */
export function createQueryPlaneServer(deps: QueryPlaneDeps, opts: QueryPlaneServerOptions = {}): ReturnType<typeof Bun.serve> {
  return Bun.serve({
    hostname: "127.0.0.1",
    port: opts.port ?? 0,
    maxRequestBodySize: MCP_MAX_BODY_BYTES + 1024,
    fetch: (req) => handleQueryPlaneRequest(deps, req),
  });
}
