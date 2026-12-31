/** Canonical, deterministic, repo-neutral boundary IDs + per-repo boundary map + RD-3 anchor authority. Zero-dep, no network. */
import { existsSync, readFileSync, realpathSync } from "node:fs";
import { join, sep } from "node:path";

export const BOUNDARY_MAP_REQUIRED = "BOUNDARY_MAP_REQUIRED";
export type BoundaryParts =
  | { kind: "db"; logical_db: string; schema: string; table: string; column?: string }
  | { kind: "http"; service: string; method: string; path: string }
  | { kind: "event"; bus: string; topic: string }
  | { kind: "rpc"; pkg: string; service: string; method: string }
  | { kind: "gql"; type: string; field: string }
  | { kind: "env"; service: string; name: string }
  | { kind: "ext"; provider: string; api_version: string; endpoint: string };
export interface RepoBoundaryMap {
  service: string; logical_db?: string; db_aliases?: Record<string, string>; upstream_base_urls?: Record<string, string>; event_bus?: string;
}
const SAFE = /^[^\s\u0000-\u001f\u007f]+$/;
const seg = (v: string, what: string): string => { if (!SAFE.test(v) || v.includes("#")) throw new Error(`BOUNDARY_ID_INVALID: ${what}`); return v; };
const HTTP_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);

/** Strips query/fragment; numeric/UUID/`:id`/`{id}` segments -> `{param}`; always a leading `/`, no trailing `/`. */
export function normalizeHttpPathTemplate(p: string): string {
  const path = p.replace(/^[a-z][a-z0-9+.-]*:\/\/[^/]*/i, "").split(/[?#]/)[0]!;
  const segs = path.split("/").filter(Boolean).map((s) => (/^\d+$/.test(s) || /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s) || /^:\w+$/.test(s) || /^\{[^{}/]*\}$/.test(s) ? "{param}" : s));
  return "/" + segs.join("/");
}
export function makeBoundaryId(p: BoundaryParts): string {
  switch (p.kind) {
    case "db": return `db:${seg(p.logical_db, "logical_db")}/${seg(p.schema, "schema")}.${seg(p.table, "table")}${p.column !== undefined ? `.${seg(p.column, "column")}` : ""}`;
    case "http": { const m = p.method.toUpperCase(); if (!HTTP_METHODS.has(m)) throw new Error("BOUNDARY_ID_INVALID: method"); return `http:${seg(p.service, "service")}/${m}${seg(normalizeHttpPathTemplate(p.path), "path")}`; }
    case "event": return `event:${seg(p.bus, "bus")}/${seg(p.topic, "topic")}`;
    case "rpc": return `rpc:${seg(p.pkg, "pkg")}.${seg(p.service, "service")}/${seg(p.method, "method")}`;
    case "gql": return `gql:${seg(p.type, "type")}.${seg(p.field, "field")}`;
    case "env": return `env:${seg(p.service, "service")}/${seg(p.name, "name")}`;
    case "ext": return `ext:${seg(p.provider, "provider")}/${seg(p.api_version, "api_version")}/${seg(p.endpoint, "endpoint")}`;
  }
}
export function parseBoundaryId(id: string): BoundaryParts | null {
  let m: RegExpExecArray | null;
  if ((m = /^db:([^/]+)\/([^./]+)\.([^./]+)(?:\.([^./]+))?$/.exec(id))) return { kind: "db", logical_db: m[1]!, schema: m[2]!, table: m[3]!, ...(m[4] ? { column: m[4] } : {}) };
  if ((m = /^http:([^/]+)\/([A-Z]+)(\/.*)$/.exec(id)) && HTTP_METHODS.has(m[2]!)) return { kind: "http", service: m[1]!, method: m[2]!, path: m[3]! };
  if ((m = /^event:([^/]+)\/(.+)$/.exec(id))) return { kind: "event", bus: m[1]!, topic: m[2]! };
  if ((m = /^rpc:([^/]+)\.([^./]+)\/(.+)$/.exec(id))) return { kind: "rpc", pkg: m[1]!, service: m[2]!, method: m[3]! };
  if ((m = /^gql:([^./]+)\.(.+)$/.exec(id))) return { kind: "gql", type: m[1]!, field: m[2]! };
  if ((m = /^env:([^/]+)\/(.+)$/.exec(id))) return { kind: "env", service: m[1]!, name: m[2]! };
  if ((m = /^ext:([^/]+)\/([^/]+)\/(.+)$/.exec(id))) return { kind: "ext", provider: m[1]!, api_version: m[2]!, endpoint: m[3]! };
  return null;
}
export const isCanonicalBoundaryId = (id: string): boolean => { const p = parseBoundaryId(id); try { return p !== null && makeBoundaryId(p) === id; } catch { return false; } };

/** Reads optional `.blueprint/boundary-map.json` (symlink-confined). null = unmapped; malformed => throws (fail closed). */
export function loadRepoBoundaryMap(repoRoot: string): RepoBoundaryMap | null {
  const f = join(repoRoot, ".blueprint", "boundary-map.json");
  if (!existsSync(f)) return null;
  const real = realpathSync(f), root = realpathSync(repoRoot);
  if (!real.startsWith(root + sep)) throw new Error("BOUNDARY_MAP_ESCAPES_REPO");
  const m = JSON.parse(readFileSync(real, "utf8")) as RepoBoundaryMap;
  const rec = (v: unknown) => v === undefined || (typeof v === "object" && v !== null && !Array.isArray(v) && Object.values(v).every((x) => typeof x === "string"));
  if (typeof m?.service !== "string" || !m.service || !rec(m.db_aliases) || !rec(m.upstream_base_urls) || [m.logical_db, m.event_bus].some((x) => x !== undefined && typeof x !== "string")) throw new Error("BOUNDARY_MAP_INVALID");
  return m;
}
/** Fail-closed namespace: an unmapped repo gets `unmapped:<repo>` (tagged BOUNDARY_MAP_REQUIRED) so two repos' `public.users` never collide. */
export const resolveLogicalDb = (map: RepoBoundaryMap | null | undefined, repoId: string, override?: string): string => override ?? map?.logical_db ?? `unmapped:${repoId}`;
export const resolveService = (map: RepoBoundaryMap | null | undefined, repoId: string, override?: string): string => override ?? map?.service ?? `unmapped:${repoId}`;
export const isUnmappedNamespace = (id: string): boolean => /^[a-z]+:unmapped:/.test(id);

export type BoundaryAuthority = "SCHEMA_VERIFIED" | "RUNTIME_TRACE_VERIFIED" | "COMPILER_EXACT" | "HYPOTHESIS";
const SCHEMA_EXTRACTORS = new Set(["pg_catalog", "sql_ast", "openapi", "protobuf", "graphql", "json_schema"]);
/** RD-3: only real extractors yield a verified tier; anything else (incl. LLM proposals) is HYPOTHESIS. */
export function classifyBoundaryAuthority(sourceKind: string | null | undefined): BoundaryAuthority {
  if (sourceKind && SCHEMA_EXTRACTORS.has(sourceKind)) return "SCHEMA_VERIFIED";
  if (sourceKind === "scip_compiler_exact") return "COMPILER_EXACT";
  if (sourceKind === "runtime_trace_sanitized") return "RUNTIME_TRACE_VERIFIED";
  return "HYPOTHESIS";
}
export function assertBoundaryAnchor(claimed: string, sourceKind: string | null | undefined): void {
  if (claimed !== "HYPOTHESIS" && classifyBoundaryAuthority(sourceKind) !== claimed) throw new Error(`BOUNDARY_UNANCHORED: ${claimed} requires a real extractor (got ${sourceKind ?? "none"})`);
}
