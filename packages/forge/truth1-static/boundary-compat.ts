/** Pure directional boundary compatibility diff + rollout choreography (ENG-5). Zero deps, network-free. */
import { createHash } from "node:crypto";
import { parseBoundaryId } from "../../shared/src/boundary-id.ts";

export interface Semantic { unit?: "cents" | "usd" | "ms" | "s" | "bytes"; tz?: "UTC" | "local"; idempotency_key?: boolean; auth_scope?: string; tenant_isolation?: boolean; ordering?: "monotonic" | "unordered"; side_effect?: "pure" | "read" | "write" | "external_send" | "money" }
export interface Field { type: string; nullable?: boolean; default?: unknown; enum?: string[]; sem?: Semantic; renamed_from?: string }
export interface BoundarySpec { id: string; kind: "sql" | "http" | "env" | "event"; fields: Record<string, Field>; migration?: string[] }
export interface ConsumerContract { reader: string; reads: Record<string, { type?: string; nullable?: boolean; exhaustive_enum?: boolean; dual_read?: string }>; new_reads?: ConsumerContract["reads"] }
export type CompatCode = "BREAKING" | "SEMANTIC_DRIFT" | "ENV_MISSING" | "BREAKING_CUTOVER" | "UNSAFE_MIGRATION";
export interface CompatResult { ok: boolean; code?: CompatCode; direction: string; witness?: string; warnings: string[]; destroys_live_data: boolean }

const NARROW: Record<string, string[]> = { bigint: ["int", "integer", "smallint"], int: ["smallint"], integer: ["smallint"], text: ["varchar"], double: ["float", "real"] };
const base = (t: string) => t.toLowerCase().replace(/\(.*$/, "").trim();
const narrows = (o: string, n: string) => (NARROW[base(o)] ?? []).includes(base(n)) || (base(o) === "varchar" && base(n) === "varchar" && /\(\d+\)/.test(n) && (!/\(\d+\)/.test(o) || +/\((\d+)\)/.exec(n)![1]! < +/\((\d+)\)/.exec(o)![1]!));
const SEM_STRICT: (keyof Semantic)[] = ["idempotency_key", "tenant_isolation"];
const SEM_ANY: (keyof Semantic)[] = ["unit", "tz", "auth_scope", "ordering", "side_effect"];

function scanMigration(stmts: string[], reads: ConsumerContract["reads"], id: string, reader: string): { bad?: string; destroys: boolean } {
  let destroys = false, bad: string | undefined;
  const readTouched = (name: string) => Object.keys(reads).some((r) => name.toLowerCase().split(".").pop() === r.toLowerCase());
  for (const raw of stmts) {
    const s = raw.replace(/\s+/g, " ").trim();
    let m: RegExpExecArray | null;
    if ((m = /^DROP TABLE (?:IF EXISTS )?(\S+)/i.exec(s))) destroys ||= true;
    if ((m = /DROP COLUMN (?:IF EXISTS )?(\S+)/i.exec(s)) && readTouched(m[1]!)) destroys = true;
    if (/^(TRUNCATE|DELETE FROM)\b/i.test(s) && !/WHERE/i.test(s)) destroys = true;
    if (/ADD CONSTRAINT .*\b(CHECK|UNIQUE)\b/i.test(s) && !/NOT VALID/i.test(s)) bad ??= `${reader} reads ${id}; unvalidated constraint blocks writers: ${s.slice(0, 80)}`;
    if (/ON (DELETE|UPDATE) CASCADE/i.test(s)) bad ??= `${reader} reads ${id}; FK cascade change: ${s.slice(0, 80)}`;
  }
  return { ...(destroys ? { bad: bad ?? `${reader} reads ${id}; migration destroys live data` } : bad ? { bad } : {}), destroys };
}

function diff(kind: BoundarySpec["kind"], id: string, o: Record<string, Field>, n: Record<string, Field>, c: ConsumerContract, reads: ConsumerContract["reads"], direction: string, checkAdds: boolean, migration?: string[]): CompatResult {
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
  if (migration) { const mg = scanMigration(migration, reads, id, c.reader); res.destroys_live_data = mg.destroys; if (mg.bad) fail("UNSAFE_MIGRATION", mg.bad); }
  for (const [name, of] of Object.entries(o)) {
    const nf = n[name];
    if (!nf) { if (reads[name]) { fail("BREAKING", `${rd(name)}; field removed/renamed`); if (kind === "sql") res.destroys_live_data = true; } continue; }
    if (!reads[name] && !of.sem) continue;
    if (base(of.type) !== base(nf.type) || narrows(of.type, nf.type)) fail("BREAKING", `${rd(name)}; type ${of.type} -> ${nf.type}`);
    else if (!!nf.nullable && !of.nullable && !reads[name]?.nullable) fail("BREAKING", `${rd(name)}; migration drops NOT NULL (now nullable)`);
    else if (!nf.nullable && of.nullable && nf.default === undefined && kind === "sql" && checkAdds) fail("BREAKING", `${rd(name)}; NULL -> NOT NULL without default`);
    if (of.enum && nf.enum) {
      const gone = of.enum.filter((v) => !nf.enum!.includes(v)), added = nf.enum.filter((v) => !of.enum!.includes(v));
      if (gone.length) fail("BREAKING", `${rd(name)}; enum value ${gone[0]} removed`);
      if (added.length && reads[name]?.exhaustive_enum) res.warnings.push(`${c.reader} treats ${id}.${name} enum as exhaustive; new value ${added[0]}`);
    }
    for (const k of SEM_ANY) if (of.sem?.[k] !== undefined && of.sem[k] !== nf.sem?.[k]) fail("SEMANTIC_DRIFT", `${rd(name)}; ${k} ${of.sem[k]} -> ${nf.sem?.[k] ?? "unset"} (same structural type)`);
    for (const k of SEM_STRICT) if (of.sem?.[k] === true && nf.sem?.[k] !== true) fail("SEMANTIC_DRIFT", `${rd(name)}; ${k} dropped (same structural type)`);
  }
  if (checkAdds) for (const [name, nf] of Object.entries(n)) if (!o[name] && !nf.nullable && nf.default === undefined && (kind === "http" || kind === "sql") && !reads[name]) fail("BREAKING", `${c.reader} writes ${id}; new required field ${name} without default`);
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
export const deployPointerId = (env: string, service: string) => `deploy:${env}:${service}`;
const sha = (s: string) => createHash("sha256").update(s).digest("hex");
export function makeDeployPointerNode(env: string, service: string, p: Omit<DeployPointer, "overlay_seq">) {
  const shas = [...p.boundary_contract_shas].sort(), h = sha(`${p.git_commit_sha}\n${shas.join("\n")}`);
  return { logical_node_id: deployPointerId(env, service), repo_id: service, git_commit_sha: p.git_commit_sha, dep_closure_sha: h, ir_schema_version: "deploy-pointer/1", canonical_sha256: h, is_confirmed: true, source_time: new Date(0).toISOString(), deps: [] as { to_node_id: string; precision: "EXACT" }[], closure_complete: true, drift_flags: shas.map((s) => `bcsha:${s}`) };
}
export async function upsertDeployPointer(store: { ingestNode(input: ReturnType<typeof makeDeployPointerNode>, actorId: string): Promise<{ overlay_seq: number }> }, env: string, service: string, p: Omit<DeployPointer, "overlay_seq">, actor = "bp-gate"): Promise<DeployPointer> {
  const n = await store.ingestNode(makeDeployPointerNode(env, service, p), actor);
  return { ...p, boundary_contract_shas: [...p.boundary_contract_shas].sort(), overlay_seq: n.overlay_seq };
}
export const readDeployPointer = (n: { git_commit_sha: string; drift_flags?: string[]; overlay_seq: number }): DeployPointer => ({ git_commit_sha: n.git_commit_sha, boundary_contract_shas: (n.drift_flags ?? []).filter((f) => f.startsWith("bcsha:")).map((f) => f.slice(6)), overlay_seq: n.overlay_seq });

export type RolloutVerdict = "SAFE_ANY_ORDER" | "DEPLOY_APP_FIRST_THEN_MIGRATE" | "MIGRATE_EXPAND_FIRST_THEN_DEPLOY_APP" | "EXPAND_CONTRACT_REQUIRED" | "ROLLBACK_UNSAFE" | "DEPLOY_CONSUMER_FIRST" | "DEPLOY_PRODUCER_FIRST";
export const PAIRS = ["pNew_cLive", "pLive_cNew", "dbNew_appLive", "dbLive_appNew"] as const;
export type RolloutInput = Partial<Record<(typeof PAIRS)[number], CompatResult>>;
export interface RolloutResult { verdict: RolloutVerdict; pNew_cLive: boolean; pLive_cNew: boolean; dbNew_appLive: boolean; dbLive_appNew: boolean; witnesses: string[] }
export function evaluateRolloutChoreography(i: RolloutInput): RolloutResult {
  const ok = (k: (typeof PAIRS)[number]) => i[k]?.ok !== false;
  const [p1, p2, d3, d4] = PAIRS.map(ok) as [boolean, boolean, boolean, boolean];
  const destroys = i.dbNew_appLive?.destroys_live_data === true;
  const verdict: RolloutVerdict = destroys ? "ROLLBACK_UNSAFE" : !d3 && !d4 ? "EXPAND_CONTRACT_REQUIRED" : !d3 ? "DEPLOY_APP_FIRST_THEN_MIGRATE" : !d4 ? "MIGRATE_EXPAND_FIRST_THEN_DEPLOY_APP"
    : !p1 && !p2 ? "EXPAND_CONTRACT_REQUIRED" : !p1 ? "DEPLOY_CONSUMER_FIRST" : !p2 ? "DEPLOY_PRODUCER_FIRST" : "SAFE_ANY_ORDER";
  return { verdict, pNew_cLive: p1, pLive_cNew: p2, dbNew_appLive: d3, dbLive_appNew: d4, witnesses: PAIRS.flatMap((k) => (i[k]?.witness ? [`${k}: ${i[k]!.witness}`] : [])) };
}

export const CHECK_ROLLOUT_OUTPUT_SCHEMA = { type: "object", required: ["_prefix", "verdict"], properties: { _prefix: { type: "string" }, verdict: { type: "string" }, pNew_cLive: { type: "boolean" }, pLive_cNew: { type: "boolean" }, dbNew_appLive: { type: "boolean" }, dbLive_appNew: { type: "boolean" }, witnesses: { type: "array", items: { type: "string" } } } } as const;
/** MCP `bp_check_rollout` result: <2 KB, `_prefix` first. */
export function formatCheckRolloutMcpResult(r: RolloutResult) {
  const clean = (s: string) => s.replace(/[\u0000-\u001f\u007f‪-‮⁦-⁩]/g, " ").slice(0, 200);
  const structuredContent = { _prefix: `bp_check_rollout ${r.verdict}`, verdict: r.verdict, pNew_cLive: r.pNew_cLive, pLive_cNew: r.pLive_cNew, dbNew_appLive: r.dbNew_appLive, dbLive_appNew: r.dbLive_appNew, witnesses: r.witnesses.slice(0, 4).map(clean) };
  return { content: [{ type: "text" as const, text: JSON.stringify(structuredContent) }], structuredContent };
}
export type RolloutSpecs = Partial<Record<(typeof PAIRS)[number], { old: BoundarySpec; new: BoundarySpec; consumer: ConsumerContract }>>;
export const rolloutFromSpecs = (s: RolloutSpecs): RolloutResult => evaluateRolloutChoreography(Object.fromEntries(Object.entries(s).map(([k, v]) => [k, isCompatible(v.old, v.new, v.consumer)])));
