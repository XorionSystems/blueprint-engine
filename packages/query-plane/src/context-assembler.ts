/**
 * Tier-0 deterministic context assembler (curation S1): 0 LLM calls, 0 network, 0 deps.
 * Merkle-skip cache -> ADR-01 taint<=2 + bi-temporal admission -> topology-routed ranking (segmented RRF for discrete items,
 * whole-section preservation for prose) -> edge-anchored packing (Band 1-2 at 0%, query + best evidence at 100%) under HARD byte caps.
 */
import { createHash } from "node:crypto";
import { fitEnvelope, type CanonicalEnvelope } from "./envelope.ts";
import { RRF_K } from "./retriever.ts";

export type Topology = "code" | "symbol" | "ticket" | "prose" | "doc";
export type SlotKind = "rule_band1" | "rule_band2" | "rule_band3" | "rule_band4" | "context" | "evidence";
export interface ContextCandidate {
  id: string; text: string; content_sha256: string;
  /** ADR-01 monotone taint 0..4; anything but an integer in [0, 2] is never admitted. */
  taint_rank: number;
  topology: Topology;
  /** Default "evidence". Band 1-2 rules are pinned at the top; band 3-4 rules and "context" are trimmed first. */
  kind?: SlotKind;
  /** Bi-temporal validity window [t_valid, t_invalid) as RFC3339 WITH an explicit offset (`Z` or `+-HH:MM`; TZ-independent); either bound may be omitted. */
  t_valid?: string; t_invalid?: string;
  /** 1-based positions in each upstream ranking list (RRF input); absent = input order. */
  ranks?: readonly number[];
  /** Prose/doc only: section unit identity; units are kept or dropped whole and emitted in document order. */
  unit?: { doc: string; section: number };
}
export interface AssembleOptions { query: string; budgetBytes: number; as_of?: string | number; k?: number; evidence?: number }
export interface Slot { slot_id: string; source_ref: string; kind: SlotKind | "query"; anchor_pct: number; taint_rank: number }
export interface ContextPacketHeader {
  schema: "bp-context-packet/2.0"; merkle_sha256: string; topology_mode: "segmented_rrf" | "contiguous_ast_section" | "mixed" | "none";
  taint_ceiling: 2; max_admitted_taint_rank: number; dropped_tainted_count: number; dropped_invalid_count: number; dropped_expired_count: number; dropped_budget_count: number;
  budget_bytes: number; byte_length: number; k: number; as_of: string; llm_calls: 0;
  top_anchor_ids: string[]; bottom_anchor_ids: string[]; pinned_rules: Array<{ id: string; kind: SlotKind; text: string }>;
}
export interface AssembledContext { header: ContextPacketHeader; /** Packed lines, 1:1 with `slots`. */ lines: readonly string[]; header_json: string; header_bytes: number; slots: Slot[]; text: string; llm_calls: 0; merkle_cache_hit: boolean; elapsed_ms: number }

export const TAINT_CEILING = 2, HEADER_MAX_BYTES = 4096, MCP_ENVELOPE_MAX_BYTES = 2048, CACHE_MAX_ENTRIES = 32;
const TOPOLOGIES: ReadonlySet<string> = new Set(["code", "symbol", "ticket", "prose", "doc"]);
const KINDS: ReadonlySet<string> = new Set(["rule_band1", "rule_band2", "rule_band3", "rule_band4", "context", "evidence"]);
const RFC3339 = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/;
const parseTs = (s: unknown): number => (typeof s === "string" && RFC3339.test(s) ? Date.parse(s) : Number.NaN); // TZ-independent: an explicit offset is mandatory
const posInt = (x: unknown): boolean => typeof x === "number" && Number.isInteger(x) && x >= 1;
const isProse = (t: Topology) => t === "prose" || t === "doc";
const bytes = (s: string) => Buffer.byteLength(s, "utf8");
const sha = (d: string | Buffer) => createHash("sha256").update(d).digest();

// ---- Merkle skip hashing ------------------------------------------------------------------------------------------
/** Per-candidate leaf: digest over EVERY output-affecting field; sha256 is recomputed from `text`, never trusted from the caller. */
interface Leaf { id: unknown; text: unknown; csha: unknown; taint: unknown; topo: unknown; kind: unknown; tv: unknown; ti: unknown; hasU: boolean; ud: unknown; us: unknown; ranks: unknown; ok: boolean; digest: Buffer }
const LEAF = Symbol("bp.merkle.leaf"); // memo (symbol-keyed: invisible to JSON/Object.keys); reused only while EVERY field is still identical, so a mutated candidate is always re-hashed
const sameRanks = (a: unknown, b: unknown): boolean => (Array.isArray(b) ? Array.isArray(a) && a.length === b.length && b.every((x, i) => Object.is(a[i], x)) : Object.is(a, b));
function leafOf(c: ContextCandidate): Leaf {
  const m = (c as { [LEAF]?: Leaf })[LEAF], u = c.unit;
  if (m && m.id === c.id && m.text === c.text && m.csha === c.content_sha256 && Object.is(m.taint, c.taint_rank) && m.topo === c.topology && m.kind === c.kind && m.tv === c.t_valid && m.ti === c.t_invalid && m.hasU === (u !== undefined) && m.ud === u?.doc && m.us === u?.section && sameRanks(m.ranks, c.ranks)) return m;
  const shaText = typeof c.text === "string" ? sha(c.text).toString("hex") : null;
  const digest = sha(JSON.stringify([c.id, shaText, c.content_sha256 ?? null, Number.isNaN(c.taint_rank) ? "NaN" : (c.taint_rank ?? null), c.topology, c.kind ?? null, c.t_valid ?? null, c.t_invalid ?? null, u === undefined ? null : [u?.doc, u?.section], c.ranks ?? null]));
  const leaf: Leaf = { id: c.id, text: c.text, csha: c.content_sha256, taint: c.taint_rank, topo: c.topology, kind: c.kind, tv: c.t_valid, ti: c.t_invalid, hasU: u !== undefined, ud: u?.doc, us: u?.section, ranks: Array.isArray(c.ranks) ? [...c.ranks] : c.ranks, ok: shaText !== null && shaText === c.content_sha256, digest };
  if (Object.isExtensible(c)) (c as { [LEAF]?: Leaf })[LEAF] = Object.freeze(leaf); // frozen memo: a caller can never poison the cached digest/ok flag
  if (Array.isArray(leaf.ranks)) Object.freeze(leaf.ranks);
  return leaf;
}

/** Root over all leaves in INPUT order (default ranks depend on position, so order is output-affecting): flat two-level Merkle (leaf digests -> root). */
export function computeCorpusMerkle(cands: readonly ContextCandidate[]): string {
  return sha(Buffer.concat(cands.map((c) => leafOf(c).digest))).toString("hex");
}

interface CacheEntry { asOf: number; validUntil: number; packet: AssembledContext }
const deepFreeze = <T>(o: T): T => { if (o !== null && typeof o === "object" && !Object.isFrozen(o)) { Object.freeze(o); for (const v of Object.values(o)) deepFreeze(v); } return o; }; // packets are pure JSON data: freeze every level so a caller can never corrupt a cached packet
const CACHE = new Map<string, CacheEntry>(); // insertion order = LRU order (re-inserted on hit)
export const clearContextCache = (): void => CACHE.clear();

// ---- assembly -----------------------------------------------------------------------------------------------------
interface Scored { c: ContextCandidate; score: number }
const byScoreDesc = (a: Scored, b: Scored) => b.score - a.score || (a.c.id < b.c.id ? -1 : a.c.id > b.c.id ? 1 : 0);
const cmpStr = (x: string, y: string) => (x < y ? -1 : x > y ? 1 : 0);
const byDocOrder = (a: Scored, b: Scored) => { const [x, y] = [a.c.unit, b.c.unit]; return x && y ? cmpStr(x.doc, y.doc) || x.section - y.section || cmpStr(a.c.id, b.c.id) : x ? -1 : y ? 1 : byScoreDesc(a, b); }; // total order: units (document order) before unit-less prose (score order)
/** Discrete items by score; prose units contiguous in document order (discrete first, prose last). `asc` puts the best discrete item last. */
const layout = (xs: Scored[], asc: boolean): Scored[] => [...xs.filter((s) => !isProse(s.c.topology)).sort(asc ? (a, b) => byScoreDesc(b, a) : byScoreDesc), ...xs.filter((s) => isProse(s.c.topology)).sort(byDocOrder)];
const fail = (code: string, detail: string): never => { throw new Error(`${code}: ${detail}`); };

export function assembleContext(cands: readonly ContextCandidate[], o: AssembleOptions): AssembledContext {
  const t0 = performance.now(), asOf = o.as_of === undefined ? Date.now() : typeof o.as_of === "number" ? o.as_of : parseTs(o.as_of);
  if (!Number.isFinite(asOf) || Number.isNaN(new Date(asOf).getTime())) fail("E_AS_OF_INVALID", `${String(o.as_of)} (number, or RFC3339 with Z/+-HH:MM)`);
  if (typeof o.query !== "string" || !(Number.isFinite(o.budgetBytes) && o.budgetBytes > 0) || (o.evidence !== undefined && !posInt(o.evidence))) fail("E_OPTION_INVALID", "query string, finite budgetBytes > 0, integer evidence >= 1 required");
  const k = Number.isFinite(o.k) ? Math.min(1000, Math.max(1, Math.trunc(o.k!))) : RRF_K, nEvidence = o.evidence ?? 4;
  // The root is ALWAYS recomputed from the live candidates (no caller-supplied override): a warm hit needs every output-affecting field unchanged.
  const root = computeCorpusMerkle(cands), key = [root, o.query, o.budgetBytes, k, nEvidence].join("\u0000");
  const hit = CACHE.get(key);
  if (hit && asOf >= hit.asOf && asOf < hit.validUntil) {
    CACHE.delete(key); CACHE.set(key, hit);
    const iso = new Date(asOf).toISOString(), header = hit.packet.header.as_of === iso ? hit.packet.header : { ...hit.packet.header, as_of: iso }; // inside the validity window the packet is identical except for the reported as_of
    return deepFreeze({ ...hit.packet, header, header_json: header === hit.packet.header ? hit.packet.header_json : JSON.stringify(header), merkle_cache_hit: true, elapsed_ms: performance.now() - t0 });
  }

  // ADR-01 + bi-temporal admission (fail closed): never admit a candidate we cannot positively validate.
  let tainted = 0, invalid = 0, expired = 0, maxRank = 0, validUntil = Infinity;
  const admitted: Scored[] = [];
  for (const c of cands) {
    const r = c.taint_rank;
    if (!Number.isInteger(r) || r < 0 || r > TAINT_CEILING || (r > 0 && (c.kind === "rule_band1" || c.kind === "rule_band2"))) { tainted++; continue; } // Band 1-2 rules are pinned verbatim at the top: only taint 0 (first-party) may ever pin itself
    const tv = c.t_valid === undefined ? -Infinity : parseTs(c.t_valid), ti = c.t_invalid === undefined ? Infinity : parseTs(c.t_invalid), u = c.unit;
    const badUnit = u !== undefined && (typeof u !== "object" || u === null || typeof u.doc !== "string" || !Number.isFinite(u.section));
    const badRanks = c.ranks !== undefined && (!Array.isArray(c.ranks) || c.ranks.length === 0 || !c.ranks.every(posInt));
    if (typeof c.id !== "string" || !TOPOLOGIES.has(c.topology) || typeof c.text !== "string" || !leafOf(c).ok || (c.kind !== undefined && !KINDS.has(c.kind)) || badUnit || badRanks || Number.isNaN(tv) || Number.isNaN(ti)) { invalid++; continue; } // unknown kind / forged content_sha256 / malformed fields fail closed
    if (asOf < tv) { expired++; validUntil = Math.min(validUntil, tv); continue; }
    if (asOf >= ti) { expired++; continue; }
    validUntil = Math.min(validUntil, ti);
    maxRank = Math.max(maxRank, r);
    const ranks = c.ranks ?? [admitted.length + 1];
    let score = 0;
    for (const p of ranks) score += 1 / (k + p);
    admitted.push({ c, score });
  }

  const kindOf = (s: Scored) => s.c.kind ?? "evidence";
  const pinned = admitted.filter((s) => kindOf(s) === "rule_band1" || kindOf(s) === "rule_band2").sort((a, b) => (kindOf(a) < kindOf(b) ? -1 : kindOf(a) > kindOf(b) ? 1 : byScoreDesc(a, b)));
  const evidencePool = admitted.filter((s) => kindOf(s) === "evidence").sort(byScoreDesc);
  const background = admitted.filter((s) => ["rule_band3", "rule_band4", "context"].includes(kindOf(s)));
  let remaining = o.budgetBytes - pinned.reduce((n, s) => n + bytes(s.c.text) + 1, 0) - bytes(o.query) - 1, budgetDropped = 0;
  if (remaining < 0) fail("E_BUDGET_PINNED_EXCEEDED", `Band 1-2 rules + query need ${o.budgetBytes - remaining} B > ${o.budgetBytes} B`);
  const take = (xs: Scored[]): Scored[] => xs.filter((s) => { const n = bytes(s.c.text) + 1; if (n > remaining) { budgetDropped++; return false; } remaining -= n; return true; }); // whole units only: never split mid-sentence
  const evidence = take(evidencePool.slice(0, nEvidence)), middle = take([...background, ...evidencePool.slice(nEvidence)].sort(byScoreDesc));

  const top = pinned.map((s) => s.c.text), mid = layout(middle, false), bot = layout(evidence, true);
  const lines = [...top, ...mid.map((s) => s.c.text), ...bot.map((s) => s.c.text), o.query], text = lines.join("\n"), total = Math.max(1, bytes(text));
  let off = 0;
  const slot = (s: Scored | null, kind: Slot["kind"], line: string, pct?: number): Slot => { const a = off; off += bytes(line) + 1; return { slot_id: `slot:${s?.c.id ?? "query"}`, source_ref: s?.c.id ?? "query", kind, anchor_pct: pct ?? Math.min(99, Math.max(1, Math.round((a / total) * 100))), taint_rank: s?.c.taint_rank ?? 0 }; };
  const slots = [...pinned.map((s) => slot(s, kindOf(s) as SlotKind, s.c.text, 0)), ...mid.map((s) => slot(s, kindOf(s) === "evidence" ? "context" : (kindOf(s) as SlotKind), s.c.text)), ...bot.map((s) => slot(s, "evidence", s.c.text, 100)), slot(null, "query", o.query, 100)];
  const topos = new Set([...mid, ...bot].map((s) => (isProse(s.c.topology) ? "contiguous_ast_section" : "segmented_rrf")));
  const header: ContextPacketHeader = {
    schema: "bp-context-packet/2.0", merkle_sha256: root, topology_mode: topos.size === 0 ? "none" : topos.size === 2 ? "mixed" : ([...topos][0] as ContextPacketHeader["topology_mode"]),
    taint_ceiling: TAINT_CEILING, max_admitted_taint_rank: maxRank, dropped_tainted_count: tainted, dropped_invalid_count: invalid, dropped_expired_count: expired, dropped_budget_count: budgetDropped,
    budget_bytes: o.budgetBytes, byte_length: bytes(text), k, as_of: new Date(asOf).toISOString(), llm_calls: 0,
    top_anchor_ids: pinned.map((s) => s.c.id), bottom_anchor_ids: [...bot.map((s) => s.c.id), "query"],
    pinned_rules: pinned.map((s) => ({ id: s.c.id, kind: kindOf(s) as SlotKind, text: s.c.text })), // never truncated: oversize fails closed below
  };
  const header_json = JSON.stringify(header), header_bytes = bytes(header_json);
  if (header_bytes > HEADER_MAX_BYTES) fail("E_HEADER_BUDGET_EXCEEDED", `${header_bytes} > ${HEADER_MAX_BYTES} B (Band 1-2 rules are never silently truncated)`);
  const packet: AssembledContext = deepFreeze({ header, lines, header_json, header_bytes, slots, text, llm_calls: 0 as const, merkle_cache_hit: false, elapsed_ms: performance.now() - t0 });
  CACHE.set(key, { asOf, validUntil, packet });
  if (CACHE.size > CACHE_MAX_ENTRIES) CACHE.delete(CACHE.keys().next().value!);
  return packet;
}

const jb = (v: unknown): number => bytes(JSON.stringify(v));
const esc = (s: string): number => jb(s) - 2; // JSON-escaped UTF-8 size of a string body

/**
 * MCP envelope, edges-first, hard `<= 2,048 B` UTF-8: pinned Band 1-2 rules (0% top) + active query (100% bottom) are NON-NEGOTIABLE;
 * the best evidence that still fits sits next to the query. If rules + query alone cannot fit, fail closed (never clip a rule or drop the query).
 * Pinned rule ids ride in `advisory_headers` (`non_omittable_risks` is a closed schema enum of risk kinds, not rule ids).
 */
export function formatAssembledContextMcpEnvelope(p: AssembledContext): string {
  const h = p.header, n = p.lines.length, np = h.pinned_rules.length, query = p.lines[n - 1]!;
  const prefix: CanonicalEnvelope["_prefix"] = {
    overlay_cursor: { overlay_epoch_uuid: "00000000-0000-0000-0000-000000000000", logical_seq: 0 }, contract_sha256: `sha256:${h.merkle_sha256}`, ir_schema_version: "2.0.0", freshness_state: "FRESH",
    taint_flags: h.dropped_tainted_count > 0 ? ["TAINTED_CANDIDATES_DROPPED"] : [], non_omittable_risks: [], drift_flags: h.dropped_budget_count > 0 ? ["BUDGET_TRIMMED"] : [], omitted_sections_count: h.dropped_budget_count, retrieval_precedence: "CONFIRMED_FIRST", advisory_headers: h.pinned_rules.map((r) => `PINNED:${r.id}`),
  };
  // Size the fixed part against the worst case fitEnvelope can add when it trims handles (LOSSY_COMPRESSION + one omitted section).
  const fixed = jb({ _prefix: { ...prefix, drift_flags: [...prefix.drift_flags, "LOSSY_COMPRESSION"], omitted_sections_count: prefix.omitted_sections_count + 1 }, summary: "", handles: {} });
  const top = p.lines.slice(0, np);
  let room = MCP_ENVELOPE_MAX_BYTES - fixed - esc([...top, query].join("\n"));
  if (room < 0) fail("E_ENVELOPE_PINNED_EXCEEDED", `Band 1-2 rules + query need ${MCP_ENVELOPE_MAX_BYTES - room} B > ${MCP_ENVELOPE_MAX_BYTES} B envelope`);
  const picked: number[] = [];
  for (let i = n - 2; i >= np; i--) { const c = esc(p.lines[i]!) + 2; if (p.slots[i]!.kind === "evidence" && c <= room) { room -= c; picked.push(i); } } // best evidence first (closest to the query)
  picked.reverse();
  const summary = [...top, ...picked.map((i) => p.lines[i]!), query].join("\n"), handles: Record<string, string> = {};
  room = MCP_ENVELOPE_MAX_BYTES - fixed - esc(summary);
  for (const i of [...Array(np).keys(), ...picked, n - 1]) { const s = p.slots[i]!, v = `bp://handle/context/${encodeURIComponent(s.source_ref)}`, c = jb(s.slot_id) + jb(v) + 2; if (c <= room) { room -= c; handles[s.slot_id] = v; } }
  const json = fitEnvelope({ _prefix: prefix, summary, handles }, { maxTotalBytes: MCP_ENVELOPE_MAX_BYTES }).json;
  if ((JSON.parse(json) as { summary: string }).summary !== summary) fail("E_ENVELOPE_PINNED_EXCEEDED", "envelope fitting would clip pinned rules or the query");
  if (bytes(json) > MCP_ENVELOPE_MAX_BYTES) fail("E_ENVELOPE_SIZE_EXCEEDED", `${bytes(json)} B > ${MCP_ENVELOPE_MAX_BYTES} B`);
  return json;
}
