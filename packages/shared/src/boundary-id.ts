/** Canonical, deterministic, repo-neutral boundary IDs + per-repo boundary map + RD-3 anchor authority. Zero-dep, no network. */
import { lstatSync, readFileSync, realpathSync, statSync } from "node:fs";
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
const HTTP_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "ANY"]);
const bad = (what: string): never => { throw new Error(`BOUNDARY_ID_INVALID: ${what}`); };
const UNMAPPED = "unmapped:";
/** Injective segment encoding: `[A-Za-z0-9_-]` (+`keep`) stay readable, everything else (incl. `%`, `/`, `.`, `#`, `:`, whitespace, non-ASCII) -> uppercase `%XX` UTF-8 bytes. Only `unmapped:` namespace prefix keeps its `:`. */
export function encodeSeg(v: string, what = "segment", keep = ""): string {
  if (typeof v !== "string" || v === "") bad(what);
  const enc = (x: string) => Array.from(new TextEncoder().encode(x), (b) => { const c = String.fromCharCode(b); return /[A-Za-z0-9_-]/.test(c) || (keep && keep.includes(c) && b < 128) ? c : `%${b.toString(16).toUpperCase().padStart(2, "0")}`; }).join("");
  return v.startsWith(UNMAPPED) ? UNMAPPED + enc(v.slice(UNMAPPED.length)) : enc(v);
}
export function decodeSeg(v: string, what = "segment"): string {
  if (/%(?![0-9A-F]{2})/.test(v)) bad(`${what} malformed percent-encoding`);
  const pre = v.startsWith(UNMAPPED) ? UNMAPPED : "", rest = v.slice(pre.length);
  if (rest.includes(":")) bad(`${what} raw colon`);
  const out: number[] = [];
  for (let i = 0; i < rest.length;) { if (rest[i] === "%") { out.push(parseInt(rest.slice(i + 1, i + 3), 16)); i += 3; } else { const ch = String.fromCodePoint(rest.codePointAt(i)!); out.push(...new TextEncoder().encode(ch)); i += ch.length; } }
  try { return pre + new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(out)); } catch { return bad(`${what} invalid utf-8`); }
}
const seg = (v: string, what: string): string => encodeSeg(v, what);
const dotted = (v: string, what: string): string => { if (typeof v !== "string" || v === "") bad(what); return v.split(".").map((x) => (x === "" ? "" : encodeSeg(x, what))).join("."); };
const undotted = (v: string, what: string): string => v.split(".").map((x) => (x === "" ? "" : decodeSeg(x, what))).join(".");
const pathSegs = (v: string, what: string): string => v.split("/").map((x) => (x === "" || x === "{param}" ? x : encodeSeg(x, what, ".~"))).join("/");
const unpathSegs = (v: string, what: string): string => v.split("/").map((x) => (x === "" || x === "{param}" ? x : decodeSeg(x, what))).join("/");

/** Strips query/fragment; numeric/UUID/opaque-id/`:id`/`{id}` segments -> `{param}`; always a leading `/`, no trailing `/`. */
export function normalizeHttpPathTemplate(p: string): string {
  const path = p.replace(/^[a-z][a-z0-9+.-]*:\/\/[^/]*/i, "").split(/[?#]/)[0]!;
  const segs = path.split("/").filter(Boolean).map((s) => (/^\d+$/.test(s) || /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s) || /^[a-z]{2,6}_(?=[a-z0-9]*\d)[a-z0-9]{3,}$/i.test(s) || /^:\w+$/.test(s) || /^\{[^{}/]*\}$/.test(s) ? "{param}" : s));
  return "/" + segs.join("/");
}
export function makeBoundaryId(p: BoundaryParts): string {
  switch (p.kind) {
    case "db": return `db:${seg(p.logical_db, "logical_db")}/${seg(p.schema, "schema")}.${seg(p.table, "table")}${p.column !== undefined ? `.${seg(p.column, "column")}` : ""}`;
    case "http": { const m = p.method.toUpperCase(); if (!HTTP_METHODS.has(m)) bad("method"); return `http:${seg(p.service, "service")}/${m}${pathSegs(normalizeHttpPathTemplate(p.path), "path")}`; }
    case "event": return `event:${seg(p.bus, "bus")}/${dotted(p.topic, "topic")}`;
    case "rpc": return `rpc:${dotted(p.pkg, "pkg")}.${seg(p.service, "service")}/${seg(p.method, "method")}`;
    case "gql": return `gql:${seg(p.type, "type")}.${seg(p.field, "field")}`;
    case "env": return `env:${seg(p.service, "service")}/${seg(p.name, "name")}`;
    case "ext": return `ext:${seg(p.provider, "provider")}/${seg(p.api_version, "api_version")}/${p.endpoint === "" ? bad("endpoint") : pathSegs(p.endpoint, "endpoint")}`;
  }
}
export function parseBoundaryId(id: string): BoundaryParts | null {
  let m: RegExpExecArray | null;
  try {
    if ((m = /^db:([^/]+)\/([^./]+)\.([^./]+)(?:\.([^./]+))?$/.exec(id))) return { kind: "db", logical_db: decodeSeg(m[1]!), schema: decodeSeg(m[2]!), table: decodeSeg(m[3]!), ...(m[4] ? { column: decodeSeg(m[4]) } : {}) };
    if ((m = /^http:([^/]+)\/([A-Z]+)(\/.*)$/.exec(id)) && HTTP_METHODS.has(m[2]!)) return { kind: "http", service: decodeSeg(m[1]!), method: m[2]!, path: unpathSegs(m[3]!, "path") };
    if ((m = /^event:([^/]+)\/([^/]+)$/.exec(id))) return { kind: "event", bus: decodeSeg(m[1]!), topic: undotted(m[2]!, "topic") };
    if ((m = /^rpc:([^/]+)\.([^./]+)\/([^/]+)$/.exec(id))) return { kind: "rpc", pkg: undotted(m[1]!, "pkg"), service: decodeSeg(m[2]!), method: decodeSeg(m[3]!) };
    if ((m = /^gql:([^./]+)\.([^./]+)$/.exec(id))) return { kind: "gql", type: decodeSeg(m[1]!), field: decodeSeg(m[2]!) };
    if ((m = /^env:([^/]+)\/([^/]+)$/.exec(id))) return { kind: "env", service: decodeSeg(m[1]!), name: decodeSeg(m[2]!) };
    if ((m = /^ext:([^/]+)\/([^/]+)\/(.+)$/.exec(id))) return { kind: "ext", provider: decodeSeg(m[1]!), api_version: decodeSeg(m[2]!), endpoint: unpathSegs(m[3]!, "endpoint") };
  } catch { return null; }
  return null;
}
export const isCanonicalBoundaryId = (id: string): boolean => { const p = parseBoundaryId(id); try { return p !== null && makeBoundaryId(p) === id; } catch { return false; } };

/** Reads `.blueprint/<name>` with lstat (dangling/escaping symlinks throw `<code>_SYMLINK_ESCAPE`); null only on ENOENT. */
export function readBlueprintFile(repoRoot: string, name: string, code: string): string | null {
  const chk = (p: string): string | null => {
    let st; try { st = lstatSync(p); } catch (e) { if ((e as NodeJS.ErrnoException).code === "ENOENT") return null; throw e; }
    if (!st.isSymbolicLink()) return p;
    const root = realpathSync(repoRoot); let real: string; try { real = realpathSync(p); } catch { throw new Error(`${code}_SYMLINK_ESCAPE: dangling symlink ${name}`); }
    if (real !== root && !real.startsWith(root + sep)) throw new Error(`${code}_SYMLINK_ESCAPE: ${name} resolves outside repo`);
    return real;
  };
  const dir = chk(join(repoRoot, ".blueprint")), f = dir && chk(join(dir, name));
  if (!f) return null;
  const ts = statSync(f); if (!ts.isFile() || ts.size > 262144) throw new Error(`${code}_NOT_REGULAR_OR_TOO_LARGE: ${name} must be a regular file <= 256 KiB`);
  return readFileSync(f, "utf8");
}
/** Reads optional `.blueprint/boundary-map.json` (symlink-confined). null = unmapped; malformed => throws (fail closed). */
export function loadRepoBoundaryMap(repoRoot: string): RepoBoundaryMap | null {
  const raw = readBlueprintFile(repoRoot, "boundary-map.json", "BOUNDARY_MAP");
  if (raw === null) return null;
  const m = JSON.parse(raw) as RepoBoundaryMap;
  const rec = (v: unknown) => v === undefined || (typeof v === "object" && v !== null && !Array.isArray(v) && Object.values(v).every((x) => typeof x === "string"));
  if (typeof m !== "object" || m === null || Array.isArray(m) || Object.keys(m).some((k) => !["service", "logical_db", "db_aliases", "upstream_base_urls", "event_bus"].includes(k))) throw new Error("BOUNDARY_MAP_INVALID: unknown key");
  if (typeof m.service !== "string" || !m.service || !rec(m.db_aliases) || !rec(m.upstream_base_urls) || [m.logical_db, m.event_bus].some((x) => x !== undefined && typeof x !== "string")) throw new Error("BOUNDARY_MAP_INVALID");
  const un = (x: unknown) => typeof x === "string" && (x === "" || /^unmapped:/i.test(x));
  if ([m.service, m.logical_db, m.event_bus, ...Object.values(m.db_aliases ?? {}), ...Object.values(m.upstream_base_urls ?? {})].some(un)) throw new Error("BOUNDARY_MAP_INVALID: empty or unmapped: namespace");
  return m;
}
/** Fail-closed namespace: an unmapped repo gets `unmapped:<repo>` (tagged BOUNDARY_MAP_REQUIRED) so two repos' `public.users` never collide. */
export const resolveLogicalDb = (map: RepoBoundaryMap | null | undefined, repoId: string, override?: string): string => override ?? map?.logical_db ?? `unmapped:${repoId}`;
export const resolveService = (map: RepoBoundaryMap | null | undefined, repoId: string, override?: string): string => override ?? map?.service ?? `unmapped:${repoId}`;
export const isUnmappedNamespace = (id: string): boolean => /^[a-z]+:unmapped:/.test(id);

export type BoundaryAuthority = "SCHEMA_VERIFIED" | "RUNTIME_TRACE_VERIFIED" | "COMPILER_EXACT" | "LEXICAL_CANDIDATE" | "HYPOTHESIS";
export interface BoundaryAnchor { sourceKind?: string | null; artifactSha256?: string | null }
const SCHEMA_EXTRACTORS = new Set(["pg_catalog", "sqlite_catalog", "openapi_ast", "protobuf_ast", "graphql_ast", "openapi", "protobuf", "graphql", "json_schema"]);
/** RD-3: a verified tier needs a real extractor AND the 64-hex sha256 of the artifact it parsed; regex seams are LEXICAL_CANDIDATE; anything else is HYPOTHESIS. */
export function classifyBoundaryAuthority(a: BoundaryAnchor): BoundaryAuthority {
  const sha = typeof a.artifactSha256 === "string" && /^[0-9a-f]{64}$/.test(a.artifactSha256), k = a.sourceKind;
  if (k && SCHEMA_EXTRACTORS.has(k)) return sha ? "SCHEMA_VERIFIED" : "HYPOTHESIS";
  if (k === "runtime_trace_sanitized") return sha ? "RUNTIME_TRACE_VERIFIED" : "HYPOTHESIS";
  if (k === "scip_compiler_exact") return "COMPILER_EXACT";
  return k === "regex_seam" || k === "migration_regex" ? "LEXICAL_CANDIDATE" : "HYPOTHESIS";
}
export function assertBoundaryAnchor(claimed: string, a: BoundaryAnchor): void {
  if (claimed !== "HYPOTHESIS" && classifyBoundaryAuthority(a) !== claimed) throw new Error(`BOUNDARY_UNANCHORED: ${claimed} requires a real extractor + artifact sha256 (got ${a.sourceKind ?? "none"})`);
}
