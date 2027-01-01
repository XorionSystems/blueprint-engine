/** Pure directional boundary compatibility diff + rollout choreography (ENG-5). Zero deps, network-free. */
import { createHash } from "node:crypto";
import { parseBoundaryId } from "../../shared/src/boundary-id.ts";

export interface Semantic { unit?: "cents" | "usd" | "ms" | "s" | "bytes"; tz?: "UTC" | "local"; idempotency_key?: boolean; auth_scope?: string; tenant_isolation?: boolean; ordering?: "monotonic" | "unordered"; side_effect?: "pure" | "read" | "write" | "external_send" | "money" }
export interface Field {
  type: string; nullable?: boolean; default?: unknown; enum?: string[]; sem?: Semantic; renamed_from?: string;
  /** http/openapi: who sends this field. graphql: input = request, output = response. */
  direction?: "request" | "response"; role?: "input" | "output";
  required?: boolean;
  /** protobuf wire tag number. */
  tag?: number;
}
export const BOUNDARY_KINDS = ["sql", "http", "openapi", "protobuf", "graphql", "env", "event", "ext"] as const;
export type BoundaryKind = (typeof BOUNDARY_KINDS)[number];
export interface BoundarySpec { id: string; kind: BoundaryKind; fields: Record<string, Field>; migration?: string[] }
export interface ConsumerContract { reader: string; reads: Record<string, { type?: string; nullable?: boolean; exhaustive_enum?: boolean; dual_read?: string }>; new_reads?: ConsumerContract["reads"] }
export type CompatCode = "BREAKING" | "SEMANTIC_DRIFT" | "ENV_MISSING" | "BREAKING_CUTOVER" | "UNSAFE_MIGRATION" | "PROTOBUF_TAG_CHANGED";
export interface CompatResult { ok: boolean; code?: CompatCode; direction: string; witness?: string; warnings: string[]; destroys_live_data: boolean }

// ---- type narrowing / widening ----
const NARROW: Record<string, string[]> = { bigint: ["int", "integer", "smallint"], int: ["smallint"], integer: ["smallint"], text: ["varchar"], double: ["float", "real"] };
const SIZED = new Set(["varchar", "char", "numeric", "decimal"]);
const base = (t: string) => t.toLowerCase().replace(/\(.*$/, "").trim();
const params = (t: string): number[] | undefined => {
  const m = /\(([\d,\s]+)\)/.exec(t);
  return m ? m[1]!.split(",").map((x) => Number(x.trim())) : undefined;
};
/** True when going from type `o` to type `n` can lose values (e.g. bigint -> int, varchar(20) -> varchar(10), numeric(10,2) -> numeric(8,2)). */
const narrows = (o: string, n: string): boolean => {
  if ((NARROW[base(o)] ?? []).includes(base(n))) return true;
  if (base(o) !== base(n) || !SIZED.has(base(o))) return false;
  const np = params(n), op = params(o);
  if (!np) return false;
  return !op || np.some((v, i) => v < (op[i] ?? Infinity));
};
const hasDefault = (f: Field) => f.default !== undefined && f.default !== null;
const isRequired = (f: Field) => (f.required ?? !f.nullable) && !hasDefault(f);
const dirOf = (f: Field | undefined): "request" | "response" | undefined => f?.direction ?? (f?.role === "input" ? "request" : f?.role === "output" ? "response" : undefined);
const SEM_STRICT: (keyof Semantic)[] = ["idempotency_key", "tenant_isolation"];
const SEM_ANY: (keyof Semantic)[] = ["unit", "tz", "auth_scope", "ordering", "side_effect"];

// ---- migration scan ----
const DROP_COLUMN_RE = /\bDROP\s+(?:COLUMN\s+)?(?:IF EXISTS\s+)?(?!(?:CONSTRAINT|DEFAULT|NOT|IDENTITY|EXPRESSION|TABLE|SCHEMA|INDEX|VIEW|TRIGGER|COLUMN)\b)\[?([\w.]+)/gi;
/** Linear comment stripper (line and block comments) run before statement splitting. */
function stripSqlComments(src: string): string {
  let out = "", i = 0;
  while (i < src.length) {
    if (src.startsWith("--", i)) { const e = src.indexOf("\n", i); i = e < 0 ? src.length : e; }
    else if (src.startsWith("/*", i)) { const e = src.indexOf("*/", i + 2); out += " "; i = e < 0 ? src.length : e + 2; }
    else out += src[i++];
  }
  return out;
}
const DESTRUCTIVE_RE = /\b(?:DROP (?:TABLE|SCHEMA|DATABASE|TYPE|MATERIALIZED VIEW|OWNED)|TRUNCATE|DELETE FROM)\b/i;
function scanMigration(stmts: string[], reads: ConsumerContract["reads"], id: string, reader: string): { bad?: string; destroys: boolean } {
  let destroys = false, bad: string | undefined;
  const readsColumn = (name: string) => Object.keys(reads).some((r) => r.toLowerCase() === name.toLowerCase());
  for (const raw of stmts) for (const part of stripSqlComments(raw).split(";")) {
    const s = part.replace(/["`]/g, "").replace(/\s+/g, " ").trim();
    if (!s) continue;
    // Dropping/truncating live data blocks rollback regardless of who reads it.
    if (DESTRUCTIVE_RE.test(s)) destroys = true;
    if (/^ALTER TABLE\b/i.test(s)) for (const m of s.matchAll(DROP_COLUMN_RE)) {
      destroys = true;
      const col = m[1]!.split(".").pop()!;
      if (readsColumn(col)) bad ??= `${reader} reads ${id}.${col}; migration drops it: ${s.slice(0, 80)}`;
    }
    if (/\bADD\s+(?:CONSTRAINT\s+\S+\s+)?(?:CHECK|UNIQUE)\b/i.test(s) && !/NOT VALID/i.test(s)) bad ??= `${reader} reads ${id}; unvalidated constraint blocks writers: ${s.slice(0, 80)}`;
    if (/ON (DELETE|UPDATE) CASCADE/i.test(s)) bad ??= `${reader} reads ${id}; FK cascade change: ${s.slice(0, 80)}`;
  }
  bad ??= destroys ? `${reader} reads ${id}; migration destroys live data` : undefined;
  return { ...(bad ? { bad } : {}), destroys };
}

// ---- field diff ----
function diff(kind: BoundaryKind, id: string, o: Record<string, Field>, n: Record<string, Field>, c: ConsumerContract, reads: ConsumerContract["reads"], direction: string, checkAdds: boolean, migration?: string[]): CompatResult {
  const res: CompatResult = { ok: true, direction, warnings: [], destroys_live_data: false };
  const fail = (code: CompatCode, witness: string) => { if (res.ok) { res.ok = false; res.code = code; res.witness = witness; } };
  const rd = (name: string) => `${c.reader} reads ${id}.${name} as ${o[name]?.type ?? reads[name]?.type ?? "?"}${o[name]?.nullable ? "|null" : ""}`;
  if (kind === "env") {
    for (const name of Object.keys(reads)) {
      if (n[name]) continue;
      const ren = Object.entries(n).find(([, f]) => f.renamed_from === name);
      if (ren && reads[name]!.dual_read !== ren[0]) fail("BREAKING_CUTOVER", `${c.reader} reads env ${name}; renamed to ${ren[0]} without dual-read`);
      else if (!ren) fail("ENV_MISSING", `${c.reader} reads env ${name}; missing from deploy config`);
    }
    return res;
  }
  if (migration) {
    const mg = scanMigration(migration, reads, id, c.reader);
    res.destroys_live_data = mg.destroys;
    if (mg.bad) fail("UNSAFE_MIGRATION", mg.bad);
  }
  if (kind === "protobuf") {
    const oldByTag = new Map<number, string>();
    for (const [name, f] of Object.entries(o)) if (f.tag !== undefined) oldByTag.set(f.tag, name);
    for (const [name, nf] of Object.entries(n)) {
      if (nf.tag === undefined) continue;
      const prior = o[name];
      if (prior?.tag !== undefined && prior.tag !== nf.tag) fail("PROTOBUF_TAG_CHANGED", `${id}.${name} wire tag ${prior.tag} -> ${nf.tag}`);
      const holder = oldByTag.get(nf.tag);
      if (holder !== undefined && holder !== name) fail("PROTOBUF_TAG_CHANGED", `${id} tag ${nf.tag} reused by ${name} (was ${holder})`);
    }
  }
  for (const [name, of] of Object.entries(o)) {
    const nf = n[name];
    if (!nf) {
      if (kind === "sql") res.destroys_live_data = true;
      if (reads[name]) fail("BREAKING", `${rd(name)}; field removed/renamed`);
      continue;
    }
    const dir = dirOf(nf) ?? dirOf(of);
    if (dir === "request" && of.required !== true && nf.required === true) fail("BREAKING_CUTOVER", `${c.reader} writes ${id}.${name}; request field optional -> required`);
    if (dir === "response" && of.required === true && nf.required !== true) fail("BREAKING_CUTOVER", `${c.reader} reads ${id}.${name}; response field may now be omitted`);
    if (!reads[name] && !of.sem && dir !== "request") continue;
    if (narrows(of.type, nf.type) || (base(of.type) !== base(nf.type) && !narrows(nf.type, of.type))) fail("BREAKING", `${rd(name)}; type ${of.type} -> ${nf.type}`);
    else if (dir !== "request" && !!nf.nullable && !of.nullable && !reads[name]?.nullable) fail("BREAKING", `${rd(name)}; migration drops NOT NULL (now nullable)`);
    else if (!nf.nullable && of.nullable && dir === "request") fail("BREAKING", `${c.reader} writes ${id}.${name}; optional request field is now required`);
    else if (!nf.nullable && of.nullable && !hasDefault(nf) && kind === "sql" && checkAdds) fail("BREAKING", `${rd(name)}; NULL -> NOT NULL without default`);
    if (of.enum && nf.enum) {
      const gone = of.enum.filter((v) => !nf.enum!.includes(v)), added = nf.enum.filter((v) => !of.enum!.includes(v));
      if (gone.length) fail("BREAKING", `${rd(name)}; enum value ${gone[0]} removed`);
      if (added.length && reads[name]?.exhaustive_enum) res.warnings.push(`${c.reader} treats ${id}.${name} enum as exhaustive; new value ${added[0]}`);
    }
    for (const k of SEM_ANY) if (of.sem?.[k] !== undefined && of.sem[k] !== nf.sem?.[k]) fail("SEMANTIC_DRIFT", `${rd(name)}; ${k} ${of.sem[k]} -> ${nf.sem?.[k] ?? "unset"} (same structural type)`);
    for (const k of SEM_STRICT) if (of.sem?.[k] === true && nf.sem?.[k] !== true) fail("SEMANTIC_DRIFT", `${rd(name)}; ${k} dropped (same structural type)`);
  }
  const addable = kind === "http" || kind === "openapi" || kind === "graphql" || kind === "sql";
  if (checkAdds && addable) for (const [name, nf] of Object.entries(n)) {
    if (o[name] || !isRequired(nf)) continue;
    const dir = dirOf(nf);
    if (dir === "response") continue; // new response fields are backward-compatible
    if (dir === "request" || !reads[name]) fail("BREAKING", `${c.reader} writes ${id}; new required field ${name} without default`);
  }
  return res;
}

export function isCompatible(producerOld: BoundarySpec, producerNew: BoundarySpec, consumer: ConsumerContract): CompatResult {
  const k = producerNew.kind, id = producerNew.id;
  const fwd = diff(k, id, producerOld.fields, producerNew.fields, consumer, consumer.reads, k === "event" ? "newProducer->oldConsumer" : "producer->consumer", true, producerNew.migration);
  if (k !== "event" || !consumer.new_reads) return fwd;
  const asShape = Object.fromEntries(Object.entries(consumer.new_reads).map(([f, r]) => [f, { type: r.type ?? producerOld.fields[f]?.type ?? "any", nullable: r.nullable } as Field]));
  const back = diff(k, id, asShape, producerOld.fields, { ...consumer, reads: consumer.new_reads }, consumer.new_reads, "oldQueuedMessage->newConsumer", false);
  const r = fwd.ok ? back : fwd;
  return { ...r, warnings: [...fwd.warnings, ...back.warnings], destroys_live_data: fwd.destroys_live_data };
}

export interface UpstreamChange { id: string; field?: string; detail: string }
export function checkExternalApiDrift(upstream: UpstreamChange[], calls: Record<string, string[]>): { id: string; witness: string }[] {
  return upstream.filter((u) => parseBoundaryId(u.id)?.kind === "ext" && calls[u.id] && (u.field === undefined || calls[u.id]!.includes(u.field)))
    .map((u) => ({ id: u.id, witness: `repo calls ${u.id}${u.field ? `.${u.field}` : ""}; upstream: ${u.detail}` }));
}

const SEM_HAZARDS: [RegExp, string][] = [
  [/^-.*WHERE\s+tenant_id\s*=/im, "tenant_id filter removed"], [/^[-+].*(\*|\/)\s*100\b.*(cents|price|amount|usd)|^[-+].*(cents|price|amount|usd).*(\*|\/)\s*100\b/im, "currency/cents multiplier altered"],
  [/^-.*(ON CONFLICT|FOR UPDATE)/im, "ON CONFLICT/FOR UPDATE dropped"], [/^-.*UTC[\s\S]*^\+.*(local|localtime|getTimezoneOffset)/im, "UTC -> local conversion"],
];
export const detectSemanticPrDrift = (diffText: string): string[] => SEM_HAZARDS.filter(([re]) => re.test(diffText)).map(([, w]) => w);

// ---- Step 3: live deploy pointers (overlay nodes, zero new SQL tables) + 4-pair choreography ----
export interface DeployPointer { git_commit_sha: string; boundary_contract_shas: string[]; overlay_seq: number }
const HEX64 = /^[0-9a-f]{64}$/, COMMIT_SHA = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
export const deployPointerId = (envName: string, service: string) => `deploy:${encodeURIComponent(envName)}:${encodeURIComponent(service)}`;
const sha = (s: string) => createHash("sha256").update(s).digest("hex");
export function makeDeployPointerNode(envName: string, service: string, p: Omit<DeployPointer, "overlay_seq">) {
  if (!envName || !service) throw new Error("deploy pointer requires an environment name and service");
  if (!COMMIT_SHA.test(p.git_commit_sha)) throw new Error("git_commit_sha must be 40 or 64 lowercase hex");
  if (!p.boundary_contract_shas.every((x) => HEX64.test(x))) throw new Error("boundary_contract_shas must be 64 lowercase hex");
  const shas = [...p.boundary_contract_shas].sort();
  const h = sha(JSON.stringify([envName, service, p.git_commit_sha, shas]));
  return {
    logical_node_id: deployPointerId(envName, service), repo_id: service, git_commit_sha: p.git_commit_sha, dep_closure_sha: h,
    ir_schema_version: "deploy-pointer/1", canonical_sha256: h, is_confirmed: true, source_time: new Date(0).toISOString(),
    deps: [] as { to_node_id: string; precision: "EXACT" }[], closure_complete: true, drift_flags: shas.map((s) => `bcsha:${s}`),
  };
}
export async function upsertDeployPointer(store: { ingestNode(input: ReturnType<typeof makeDeployPointerNode>, actorId: string): Promise<{ overlay_seq: number }> }, envName: string, service: string, p: Omit<DeployPointer, "overlay_seq">, actor = "bp-gate"): Promise<DeployPointer> {
  const n = await store.ingestNode(makeDeployPointerNode(envName, service, p), actor);
  return { ...p, boundary_contract_shas: [...p.boundary_contract_shas].sort(), overlay_seq: n.overlay_seq };
}
export const readDeployPointer = (n: { git_commit_sha: string; drift_flags?: string[]; overlay_seq: number }): DeployPointer => ({ git_commit_sha: n.git_commit_sha, boundary_contract_shas: (n.drift_flags ?? []).filter((f) => f.startsWith("bcsha:")).map((f) => f.slice(6)), overlay_seq: n.overlay_seq });

export type RolloutVerdict = "SAFE_ANY_ORDER" | "DEPLOY_APP_FIRST_THEN_MIGRATE" | "MIGRATE_EXPAND_FIRST_THEN_DEPLOY_APP" | "EXPAND_CONTRACT_REQUIRED" | "ROLLBACK_UNSAFE" | "DEPLOY_CONSUMER_FIRST" | "DEPLOY_PRODUCER_FIRST" | "UNKNOWN";
/** Verdicts a CI gate may pass (exit 0). Everything else (incl. UNKNOWN) fails closed. */
export const PASSING_ROLLOUT_VERDICTS: ReadonlySet<RolloutVerdict> = new Set<RolloutVerdict>(["SAFE_ANY_ORDER", "DEPLOY_APP_FIRST_THEN_MIGRATE", "MIGRATE_EXPAND_FIRST_THEN_DEPLOY_APP", "DEPLOY_CONSUMER_FIRST", "DEPLOY_PRODUCER_FIRST"]);
export const PAIRS = ["pNew_cLive", "pLive_cNew", "dbNew_appLive", "dbLive_appNew"] as const;
export type RolloutInput = Partial<Record<(typeof PAIRS)[number], CompatResult>>;
export interface RolloutResult { verdict: RolloutVerdict; pNew_cLive: boolean; pLive_cNew: boolean; dbNew_appLive: boolean; dbLive_appNew: boolean; witnesses: string[] }
const unknownRollout = (witness: string): RolloutResult => ({ verdict: "UNKNOWN", pNew_cLive: false, pLive_cNew: false, dbNew_appLive: false, dbLive_appNew: false, witnesses: [witness] });

export function evaluateRolloutChoreography(i: RolloutInput): RolloutResult {
  if (!PAIRS.some((k) => i[k])) return unknownRollout("no rollout pairs evaluated");
  if (Boolean(i.dbNew_appLive) !== Boolean(i.dbLive_appNew) || Boolean(i.pNew_cLive) !== Boolean(i.pLive_cNew)) return unknownRollout("incomplete axis: both pairs of an active axis are required");
  const ok = (k: (typeof PAIRS)[number]) => i[k]?.ok !== false;
  const [p1, p2, d3, d4] = PAIRS.map(ok) as [boolean, boolean, boolean, boolean];
  const destroys = PAIRS.some((k) => i[k]?.destroys_live_data === true);
  // Deploy order cannot fix a table-locking or validation-failing migration.
  const unsafeMigration = PAIRS.some((k) => i[k]?.ok === false && (i[k]?.code === "UNSAFE_MIGRATION" || i[k]?.code === "PROTOBUF_TAG_CHANGED"));
  const dbFails = !d3 || !d4, serviceFails = !p1 || !p2;
  let verdict: RolloutVerdict;
  if (destroys) verdict = "ROLLBACK_UNSAFE";
  else if (unsafeMigration || (!d3 && !d4) || (!p1 && !p2) || (dbFails && serviceFails)) verdict = "EXPAND_CONTRACT_REQUIRED";
  else if (!d3) verdict = "DEPLOY_APP_FIRST_THEN_MIGRATE";
  else if (!d4) verdict = "MIGRATE_EXPAND_FIRST_THEN_DEPLOY_APP";
  else if (!p1) verdict = "DEPLOY_CONSUMER_FIRST";
  else if (!p2) verdict = "DEPLOY_PRODUCER_FIRST";
  else verdict = "SAFE_ANY_ORDER";
  return { verdict, pNew_cLive: p1, pLive_cNew: p2, dbNew_appLive: d3, dbLive_appNew: d4, witnesses: PAIRS.flatMap((k) => (i[k]?.witness ? [`${k}: ${i[k]!.witness}`] : [])) };
}

// ---- MCP output: strict UTF-8 byte cap ----
export const MCP_MAX_BYTES = 2048;
const UNSAFE_TEXT = /[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g;
export const cleanMcpText = (s: string, maxChars: number) => Array.from(s.replace(UNSAFE_TEXT, " ")).slice(0, maxChars).join("");
/** Shrinks witness length, then item count, until JSON.stringify(result) fits MCP_MAX_BYTES UTF-8 bytes. */
export function fitMcpBytes<T extends object>(build: (maxChars: number, maxItems: number) => T, maxItems: number): T {
  for (let items = maxItems; items >= 0; items--) for (let chars = 200; chars >= 0; chars -= 20) {
    const sc = build(chars, items);
    if (Buffer.byteLength(JSON.stringify(sc), "utf8") <= MCP_MAX_BYTES) return sc;
  }
  return build(0, 0);
}
export const CHECK_ROLLOUT_OUTPUT_SCHEMA = { type: "object", required: ["_prefix", "verdict"], properties: { _prefix: { type: "string" }, verdict: { type: "string" }, pNew_cLive: { type: "boolean" }, pLive_cNew: { type: "boolean" }, dbNew_appLive: { type: "boolean" }, dbLive_appNew: { type: "boolean" }, witnesses: { type: "array", items: { type: "string" } } } } as const;
/** MCP `bp_check_rollout` result: <=2048 UTF-8 bytes, `_prefix` first. */
export function formatCheckRolloutMcpResult(r: RolloutResult) {
  const structuredContent = fitMcpBytes((chars, items) => ({
    _prefix: `bp_check_rollout ${r.verdict}`, verdict: r.verdict, pNew_cLive: r.pNew_cLive, pLive_cNew: r.pLive_cNew, dbNew_appLive: r.dbNew_appLive, dbLive_appNew: r.dbLive_appNew,
    witnesses: r.witnesses.slice(0, items).map((w) => cleanMcpText(w, chars)),
  }), 4);
  return { content: [{ type: "text" as const, text: JSON.stringify(structuredContent) }], structuredContent };
}

export type RolloutSpecs = Partial<Record<(typeof PAIRS)[number], { old: BoundarySpec; new: BoundarySpec; consumer: ConsumerContract }>>;
const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const closed = (o: Record<string, unknown>, allow: ReadonlySet<string>) => Object.keys(o).every((k) => allow.has(k));
const FIELD_KEYS: ReadonlySet<string> = new Set(["type", "nullable", "default", "enum", "sem", "renamed_from", "direction", "role", "required", "tag"]);
const SPEC_KEYS: ReadonlySet<string> = new Set(["id", "kind", "fields", "migration"]);
const CONSUMER_KEYS: ReadonlySet<string> = new Set(["reader", "reads", "new_reads"]);
const READ_KEYS: ReadonlySet<string> = new Set(["type", "nullable", "exhaustive_enum", "dual_read"]);
const isField = (f: unknown): boolean => isObj(f) && closed(f, FIELD_KEYS) && typeof f.type === "string" && (f.nullable === undefined || typeof f.nullable === "boolean") && (f.required === undefined || typeof f.required === "boolean")
  && (f.direction === undefined || f.direction === "request" || f.direction === "response") && (f.role === undefined || f.role === "input" || f.role === "output");
const isSpec = (v: unknown): v is BoundarySpec => isObj(v) && closed(v, SPEC_KEYS) && typeof v.id === "string" && isObj(v.fields) && (BOUNDARY_KINDS as readonly unknown[]).includes(v.kind)
  && (v.migration === undefined || (Array.isArray(v.migration) && v.migration.every((x) => typeof x === "string"))) && Object.values(v.fields).every(isField);
const isReads = (r: unknown): boolean => isObj(r) && Object.values(r).every((x) => isObj(x) && closed(x, READ_KEYS) && (x.type === undefined || typeof x.type === "string")
  && (x.nullable === undefined || typeof x.nullable === "boolean") && (x.exhaustive_enum === undefined || typeof x.exhaustive_enum === "boolean") && (x.dual_read === undefined || typeof x.dual_read === "string"));
const isConsumer = (v: unknown): v is ConsumerContract => isObj(v) && closed(v, CONSUMER_KEYS) && typeof v.reader === "string" && isReads(v.reads) && (v.new_reads === undefined || isReads(v.new_reads));
/** Fails closed (verdict UNKNOWN) on non-objects, empty input, unknown pair keys, unknown kinds or malformed specs. */
export function rolloutFromSpecs(s: unknown): RolloutResult {
  if (!isObj(s)) return unknownRollout("rollout specs must be a JSON object");
  const keys = Object.keys(s);
  if (!keys.length) return unknownRollout("rollout specs are empty");
  const stray = keys.find((k) => !(PAIRS as readonly string[]).includes(k));
  if (stray !== undefined) return unknownRollout(`unknown rollout pair: ${stray.slice(0, 40)}`);
  const results: RolloutInput = {};
  for (const k of PAIRS) {
    const v = s[k];
    if (v === undefined) continue;
    if (!isObj(v) || !isSpec(v.old) || !isSpec(v.new) || !isConsumer(v.consumer)) return unknownRollout(`malformed or unknown-kind spec for ${k}`);
    results[k] = isCompatible(v.old, v.new, v.consumer);
  }
  return evaluateRolloutChoreography(results);
}
