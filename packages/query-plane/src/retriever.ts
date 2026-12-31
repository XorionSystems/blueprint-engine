/** Live Postgres 16 Hybrid Query Plane Retriever (RRF/tokenization + PgOverlayStore + PgFactIndex). */
import type { FactNodeRecord, PgFactIndex } from "../../fact-index/src/pg-fact-index.ts";
import type { PgOverlayStore } from "../../overlay/src/pg-store.ts";
import type { OverlayCursor, OverlayNode, PrecisionTier, TrustState } from "../../overlay/src/types.ts";
import { FAIL_CLOSED_STATES } from "../../overlay/src/types.ts";
import { cmpCodeUnit } from "../../shared/src/canonical.ts";
import { rankEligibleCandidates, type RetrievalCandidate } from "./envelope.ts";

export interface OverlayReaderAsync {
  getCursor(): Promise<OverlayCursor>;
  getNode(logicalNodeId: string): Promise<OverlayNode | undefined>;
  getNodesBatch(logicalNodeIds: ReadonlyArray<string>): Promise<Map<string, OverlayNode>>;
}
export interface ContractDocument { node_id: string; text: string; summary: string; handles?: Record<string, string>; taint_flags?: ReadonlyArray<string>; non_omittable_risks?: ReadonlyArray<string>; drift_flags?: ReadonlyArray<string>; }
export type SnapshotCheck = { readonly ok: true; readonly cursor: OverlayCursor; readonly live_seq: number; readonly pinned: boolean } | { readonly ok: false; readonly code: "STALE_EPOCH" | "SNAPSHOT_FUTURE"; readonly detail: string };

export async function resolveSnapshot(overlay: Pick<OverlayReaderAsync, "getCursor">, pin?: OverlayCursor): Promise<SnapshotCheck> {
  const current = await overlay.getCursor();
  if (!pin) return { ok: true, cursor: current, live_seq: current.logical_seq, pinned: false };
  if (pin.overlay_epoch_uuid !== current.overlay_epoch_uuid) return { ok: false, code: "STALE_EPOCH", detail: "overlay_epoch_uuid mismatch (possible PITR/failover fork)" };
  if (pin.logical_seq > current.logical_seq) return { ok: false, code: "SNAPSHOT_FUTURE", detail: `pinned seq ${pin.logical_seq} is ahead of overlay seq ${current.logical_seq}` };
  return { ok: true, cursor: { overlay_epoch_uuid: pin.overlay_epoch_uuid, logical_seq: pin.logical_seq }, live_seq: current.logical_seq, pinned: true };
}

export const RRF_K = 60;
const SEMANTIC_PRECISIONS: ReadonlySet<PrecisionTier> = new Set(["COMPILER_EXACT", "SCHEMA_VERIFIED", "RUNTIME_TRACE_VERIFIED"]);
export const isSemanticEdge = (precision: PrecisionTier): boolean => SEMANTIC_PRECISIONS.has(precision);
export const tokenize = (text: string): string[] => text.toLowerCase().match(/[a-z0-9]+/g) ?? [];
export class FactIndexSkewError extends Error { readonly code = "FACT_INDEX_SKEW" as const; constructor(msg: string, readonly lag: number | null = null) { super(msg); } }

/** Deterministic Personalized PageRank over SEMANTIC edges only (LEXICAL_CANDIDATE never traversed); dangling mass teleports back to seeds. */
export function personalizedPageRank(
  seeds: ReadonlyArray<{ id: string; weight?: number }>,
  edges: ReadonlyArray<{ from: string; to: string; weight?: number; precision: PrecisionTier }>,
  opts: { damping?: number; iterations?: number } = {},
): Array<{ id: string; score: number }> {
  const d = Number.isFinite(opts.damping) ? Math.min(0.99, Math.max(0.01, opts.damping!)) : 0.85;
  const iters = Number.isFinite(opts.iterations) ? Math.min(50, Math.max(1, Math.floor(opts.iterations!))) : 12;
  const goodW = (w: number | undefined) => w === undefined || (Number.isFinite(w) && w > 0);
  const tele = new Map<string, number>();
  let total = 0;
  const goodSeeds = seeds.filter((s) => goodW(s.weight)).sort((a, b) => cmpCodeUnit(a.id, b.id) || (a.weight ?? 1) - (b.weight ?? 1)); // sorted => order-independent float sums
  for (const s of goodSeeds) { tele.set(s.id, (tele.get(s.id) ?? 0) + (s.weight ?? 1)); total += s.weight ?? 1; }
  if (total === 0) return [];
  for (const [id, w] of tele) tele.set(id, w / total);
  const out = new Map<string, Array<[string, number]>>(), ids = new Set<string>(tele.keys());
  for (const e of edges) {
    if (!isSemanticEdge(e.precision) || !goodW(e.weight)) continue;
    ids.add(e.from); ids.add(e.to);
    const row = out.get(e.from) ?? []; row.push([e.to, e.weight ?? 1]); out.set(e.from, row);
  }
  const order = [...ids].sort(cmpCodeUnit);
  const targets = new Map([...out].map(([from, row]) => {
    row.sort((a, b) => cmpCodeUnit(a[0], b[0]) || a[1] - b[1]);
    const to: Array<[string, number]> = [];
    for (const [t, w] of row) { const last = to[to.length - 1]; if (last && last[0] === t) last[1] += w; else to.push([t, w]); }
    return [from, { sum: to.reduce((a, [, w]) => a + w, 0), to }];
  }));
  let rank = new Map(order.map((id) => [id, tele.get(id) ?? 0]));
  for (let i = 0; i < iters; i++) {
    const next = new Map(order.map((id) => [id, (1 - d) * (tele.get(id) ?? 0)]));
    let dangling = 0;
    for (const id of order) {
      const r = rank.get(id)!, t = targets.get(id);
      if (!t) { dangling += r; continue; }
      for (const [to, w] of t.to) next.set(to, next.get(to)! + (d * r * w) / t.sum);
    }
    for (const [id, w] of tele) next.set(id, next.get(id)! + d * dangling * w);
    rank = next;
  }
  return order.map((id) => ({ id, score: rank.get(id)! })).sort((a, b) => b.score - a.score || cmpCodeUnit(a.id, b.id));
}

export function reciprocalRankFusion(lists: ReadonlyArray<ReadonlyArray<string>>, k = RRF_K): Map<string, number> {
  const fused = new Map<string, number>();
  for (const list of lists) list.forEach((id, i) => fused.set(id, (fused.get(id) ?? 0) + 1 / (k + i + 1)));
  return fused;
}

export interface SearchHit { node_id: string; is_confirmed: boolean; state: TrustState; score: number; lexical_rank: number | null; graph_rank: number | null; node: OverlayNode; }
export interface SearchResult { cursor: OverlayCursor; hits: SearchHit[]; excluded_fail_closed: number; excluded_after_pin: number; }
export interface SearchOptions { limit?: number; pin?: OverlayCursor; queryVector?: ReadonlyArray<number>; }
export interface BlastDependent { node_id: string; hop: number; state: TrustState; is_confirmed: boolean; via_precision: PrecisionTier; }
export interface BlastRadiusResult { cursor: OverlayCursor; dependents: BlastDependent[]; ignored_lexical_edges: number; excluded_after_pin: number; lexical_candidates?: string[]; }
export interface QueryRetrieverPort {
  readonly overlay: OverlayReaderAsync;
  resolveOverlayNode?(nodeId: string): Promise<OverlayNode | undefined>;
  getDocuments(nodeIds: ReadonlyArray<string>, opts?: { cursor?: OverlayCursor; liveSeq?: number }): Promise<Map<string, ContractDocument>>;
  search(query: string, opts?: SearchOptions): Promise<SearchResult | { ok: false; code: string; detail: string }>;
  blastRadius(rootId: string, opts?: { maxDepth?: number; pin?: OverlayCursor; includeLexical?: boolean }): Promise<BlastRadiusResult | { ok: false; code: string; detail: string }>;
}

const isSubSymbol = (id: string) => /^(?:sym|hdr|mod|seam):/.test(id);
const inheritRepoOverlay = (id: string, canonicalSha: string, repoOv: OverlayNode, retracted: boolean): OverlayNode => ({
  ...repoOv, logical_node_id: id, canonical_sha256: canonicalSha, is_confirmed: false,
  ...(retracted ? { state: "RETRACTED_NO_REPLACEMENT" as const, verdict: "RETRACTED" as const, taint_flags: [...new Set([...(repoOv.taint_flags ?? []), "OUTPUT_HASH_RETRACTED"])] } : {}),
});
const applyRepoFailClosed = (ov: OverlayNode, repoOv?: OverlayNode): OverlayNode => {
  if (!repoOv || ov.state === "RETRACTED_NO_REPLACEMENT" || ov.verdict === "RETRACTED") return ov;
  const repoRet = repoOv.state === "RETRACTED_NO_REPLACEMENT" || repoOv.verdict === "RETRACTED";
  if ((FAIL_CLOSED_STATES.has(repoOv.state) || repoRet) && (!FAIL_CLOSED_STATES.has(ov.state) || repoRet)) {
    return {
      ...ov, state: repoRet ? "RETRACTED_NO_REPLACEMENT" : repoOv.state,
      ...(repoRet ? { verdict: "RETRACTED" as const } : repoOv.verdict ? { verdict: repoOv.verdict } : {}),
      is_confirmed: false,
      taint_flags: [...new Set([...(ov.taint_flags ?? []), ...(repoOv.taint_flags ?? [])])],
      drift_flags: [...new Set([...(ov.drift_flags ?? []), ...(repoOv.drift_flags ?? [])])],
      non_omittable_risks: [...new Set([...(ov.non_omittable_risks ?? []), ...(repoOv.non_omittable_risks ?? [])])],
    };
  }
  return ov;
};

export class PgQueryRetriever implements QueryRetrieverPort {
  readonly overlay: PgOverlayStore;
  readonly factIndex: PgFactIndex;
  constructor(overlay: PgOverlayStore, factIndex: PgFactIndex) { this.overlay = overlay; this.factIndex = factIndex; }

  async resolveOverlayNode(nodeId: string): Promise<OverlayNode | undefined> {
    const direct = await this.overlay.getNode(nodeId);
    if (!isSubSymbol(nodeId)) return direct;
    if (direct) return applyRepoFailClosed(direct, await this.overlay.getNode(`repo:${direct.repo_id}`));
    const fact = await this.factIndex.getNode(nodeId);
    if (!fact) return undefined;
    const [repoOv, ret] = await Promise.all([this.overlay.getNode(`repo:${fact.repo_id}`), this.overlay.getRetractedOutputShas([fact.canonical_sha256])]);
    return repoOv ? inheritRepoOverlay(nodeId, fact.canonical_sha256, repoOv, ret.has(fact.canonical_sha256)) : undefined;
  }

  private async overlaysFor(facts: ReadonlyArray<FactNodeRecord>): Promise<Map<string, OverlayNode>> {
    const raw = await this.overlay.getNodesBatch([...new Set(facts.flatMap((f) => (isSubSymbol(f.logical_node_id) ? [f.logical_node_id, `repo:${f.repo_id}`] : [f.logical_node_id])))]);
    const fallbackShas = facts.filter((f) => !raw.has(f.logical_node_id) && isSubSymbol(f.logical_node_id)).map((f) => f.canonical_sha256);
    const retracted = fallbackShas.length > 0 ? await this.overlay.getRetractedOutputShas(fallbackShas) : new Set<string>();
    const out = new Map<string, OverlayNode>();
    for (const f of facts) {
      const direct = raw.get(f.logical_node_id), repoOv = isSubSymbol(f.logical_node_id) ? raw.get(`repo:${f.repo_id}`) : undefined;
      const ov = direct ? applyRepoFailClosed(direct, repoOv) : repoOv ? inheritRepoOverlay(f.logical_node_id, f.canonical_sha256, repoOv, retracted.has(f.canonical_sha256)) : undefined;
      if (ov) out.set(f.logical_node_id, ov);
    }
    return out;
  }

  async getDocuments(nodeIds: ReadonlyArray<string>, opts?: { cursor?: OverlayCursor; liveSeq?: number }): Promise<Map<string, ContractDocument>> {
    const docs = new Map<string, ContractDocument>();
    if (nodeIds.length === 0) return docs;
    const liveCur = opts?.cursor && opts.liveSeq !== undefined ? null : await this.overlay.getCursor();
    const expectedCur = opts?.cursor ?? liveCur!, liveSeq = opts?.liveSeq ?? liveCur!.logical_seq;
    const wm = await this.factIndex.verifyWatermark(expectedCur, undefined, { maxOverlaySeq: liveSeq, repoSeqs: await this.overlay.getRepoMaxSeqs() });
    if (!wm.ok) throw new FactIndexSkewError(wm.detail);
    const facts = await this.factIndex.getNodesByIds(nodeIds), ovs = await this.overlaysFor(facts);
    for (const fact of facts) {
      const ov = ovs.get(fact.logical_node_id);
      if (!ov || ov.dep_closure_sha !== fact.dep_closure_sha) throw new FactIndexSkewError(!ov ? `overlay node missing for ${fact.logical_node_id}` : `dep_closure_sha mismatch for ${fact.logical_node_id}`);
      docs.set(fact.logical_node_id, { node_id: fact.logical_node_id, text: `${fact.symbol_name} ${fact.summary_text}`, summary: fact.summary_text, handles: fact.handles, taint_flags: ov.taint_flags ?? [], non_omittable_risks: ov.non_omittable_risks ?? [], drift_flags: ov.drift_flags ?? [] });
    }
    return docs;
  }

  async search(query: string, opts: SearchOptions = {}): Promise<SearchResult | { ok: false; code: string; detail: string }> {
    const snap = await resolveSnapshot(this.overlay, opts.pin);
    if (!snap.ok) return snap;
    const wm = await this.factIndex.verifyWatermark(snap.cursor, undefined, { maxOverlaySeq: snap.live_seq, repoSeqs: await this.overlay.getRepoMaxSeqs() });
    if (!wm.ok) return wm;

    const limit = opts.limit !== undefined && Number.isFinite(opts.limit) ? Math.max(1, Math.floor(opts.limit)) : 10, budget = Math.max(limit * 5, 50);
    const qTokens = [...new Set(tokenize(query))];
    const [lexRaw, exactFacts] = await Promise.all([this.factIndex.searchLexical(query, budget), this.factIndex.findExactIdentifierNodes(qTokens, budget * 4)]);
    const ovMap = new Map<string, OverlayNode>(), visibleFacts = new Map<string, FactNodeRecord>();
    let afterPin = 0;
    const admit = async (batch: FactNodeRecord[]): Promise<{ ok: false; code: string; detail: string } | null> => {
      const fresh = batch.filter((f) => !ovMap.has(f.logical_node_id)).sort((a, b) => cmpCodeUnit(a.logical_node_id, b.logical_node_id));
      const ovs = await this.overlaysFor(fresh);
      for (const f of fresh) {
        const ov = ovs.get(f.logical_node_id);
        if (!ov) return { ok: false, code: "FACT_INDEX_SKEW", detail: `fact node ${f.logical_node_id} missing from overlay` };
        ovMap.set(f.logical_node_id, ov);
        if (opts.pin && ov.overlay_seq > opts.pin.logical_seq) { afterPin++; continue; }
        if (ov.dep_closure_sha !== f.dep_closure_sha) return { ok: false, code: "FACT_INDEX_SKEW", detail: `dep_closure_sha mismatch for ${f.logical_node_id}` };
        visibleFacts.set(f.logical_node_id, f);
      }
      return null;
    };
    const exactIds = new Set(exactFacts.map((f) => f.logical_node_id));
    const skew = await admit([...exactFacts, ...(await this.factIndex.getNodesByIds(lexRaw.map((h) => h.logical_node_id).filter((id) => !exactIds.has(id))))]);
    if (skew) return skew;

    const lexMatchedSet = new Set(lexRaw.map((h) => h.logical_node_id)), excludedIds = new Set<string>();
    for (const [id, f] of visibleFacts) {
      if (FAIL_CLOSED_STATES.has(ovMap.get(id)!.state) && (lexMatchedSet.has(id) || qTokens.some((t) => `${f.logical_node_id} ${f.symbol_name} ${f.summary_text}`.toLowerCase().includes(t)))) excludedIds.add(id);
    }
    const lexScored: Array<{ id: string; s: number }> = [], seenLex = new Set<string>();
    for (const h of lexRaw) {
      const ov = ovMap.get(h.logical_node_id);
      if (ov && visibleFacts.has(h.logical_node_id) && !FAIL_CLOSED_STATES.has(ov.state)) { lexScored.push({ id: h.logical_node_id, s: h.rank_score }); seenLex.add(h.logical_node_id); }
    }
    for (const [id, f] of visibleFacts) {
      if (seenLex.has(id) || FAIL_CLOSED_STATES.has(ovMap.get(id)!.state)) continue;
      const hay = new Set(tokenize(`${f.logical_node_id} ${f.symbol_name} ${f.summary_text}`));
      const hits = qTokens.filter((qt) => hay.has(qt)).length;
      if (hits > 0) lexScored.push({ id, s: hits * 0.01 });
    }
    const lexIds = lexScored.sort((a, b) => b.s - a.s || cmpCodeUnit(a.id, b.id)).map((x) => x.id);
    const neighbors = await this.factIndex.semanticNeighbors(lexIds.slice(0, 5), 2, budget * 4);
    const nSkew = await admit(await this.factIndex.getNodesByIds(neighbors.map((n) => n.node_id).filter((id) => !ovMap.has(id))));
    if (nSkew) return nSkew;
    for (const n of neighbors) if (visibleFacts.has(n.node_id) && FAIL_CLOSED_STATES.has(ovMap.get(n.node_id)!.state)) excludedIds.add(n.node_id);
    const eligibleNb = new Set(neighbors.filter((n) => visibleFacts.has(n.node_id) && !FAIL_CLOSED_STATES.has(ovMap.get(n.node_id)!.state)).map((n) => n.node_id));
    const okId = (id: string) => visibleFacts.has(id) && ovMap.has(id) && !FAIL_CLOSED_STATES.has(ovMap.get(id)!.state);
    const pprSeeds = lexIds.slice(0, 5).filter(okId), pprEdges = await this.factIndex.semanticEdgesAmong([...pprSeeds, ...eligibleNb]);
    const pprScore = new Map(personalizedPageRank(pprSeeds.map((id) => ({ id })), [...pprEdges, ...pprEdges.map((e) => ({ ...e, from: e.to, to: e.from }))]).map((r) => [r.id, r.score]));
    const nbIdx = new Map([...eligibleNb].map((id, i) => [id, i]));
    const graphIds = [...eligibleNb].sort((a, b) => (pprScore.get(b) ?? 0) - (pprScore.get(a) ?? 0) || nbIdx.get(a)! - nbIdx.get(b)! || cmpCodeUnit(a, b));

    const exactEligible = exactFacts.map((f) => f.logical_node_id).filter((id) => visibleFacts.has(id) && !FAIL_CLOSED_STATES.has(ovMap.get(id)!.state));
    let vecIds: string[] = [];
    if (opts.queryVector && opts.queryVector.length > 0) {
      const vec = await this.factIndex.searchSemanticVector(opts.queryVector, budget);
      const vSkew = await admit(await this.factIndex.getNodesByIds(vec.map((v) => v.logical_node_id).filter((id) => !ovMap.has(id))));
      if (vSkew) return vSkew;
      vecIds = vec.map((v) => v.logical_node_id).filter((id) => visibleFacts.has(id) && !FAIL_CLOSED_STATES.has(ovMap.get(id)!.state));
    }
    const fused = reciprocalRankFusion([exactEligible, lexIds, graphIds, vecIds]); // hybrid RRF: exact_id + lexical + graph + vector
    const rankOf = (ids: string[], id: string) => { const i = ids.indexOf(id); return i < 0 ? null : i + 1; };
    const candidates: RetrievalCandidate[] = [...fused.entries()].sort((a, b) => cmpCodeUnit(a[0], b[0])).map(([id, score]) => ({ id, is_confirmed: ovMap.get(id)!.is_confirmed, state: ovMap.get(id)!.state, score }));
    const hits: SearchHit[] = rankEligibleCandidates(candidates).slice(0, limit).map((c) => ({ node_id: c.id, is_confirmed: c.is_confirmed, state: c.state, score: c.score, lexical_rank: rankOf(lexIds, c.id), graph_rank: rankOf(graphIds, c.id), node: ovMap.get(c.id)! }));
    return { cursor: snap.cursor, hits, excluded_fail_closed: excludedIds.size, excluded_after_pin: afterPin };
  }

  async blastRadius(rootId: string, opts: { maxDepth?: number; pin?: OverlayCursor; includeLexical?: boolean } = {}): Promise<BlastRadiusResult | { ok: false; code: string; detail: string }> {
    const snap = await resolveSnapshot(this.overlay, opts.pin);
    if (!snap.ok) return snap;
    const wm = await this.factIndex.verifyWatermark(snap.cursor, undefined, { maxOverlaySeq: snap.live_seq, repoSeqs: await this.overlay.getRepoMaxSeqs() });
    if (!wm.ok) return wm;
    const [rootFact, rootOv] = await Promise.all([this.factIndex.getNode(rootId), this.resolveOverlayNode(rootId)]);
    if (!rootFact || !rootOv) return { ok: false, code: "FACT_INDEX_SKEW", detail: `root ${rootId} missing from ${!rootFact ? "fact_index" : "overlay"}` };
    if (rootOv.dep_closure_sha !== rootFact.dep_closure_sha) return { ok: false, code: "FACT_INDEX_SKEW", detail: `dep_closure_sha mismatch for ${rootId}` };
    const raw = await this.factIndex.semanticBlastRadiusDetailed(rootId, opts.maxDepth ?? 3, { includeLexical: opts.includeLexical === true });
    const ovMap = await this.overlay.getNodesBatch(raw.dependents.map((d) => d.node_id));
    const repoOvMap = await this.overlay.getNodesBatch([...new Set([...ovMap.values()].filter((n) => isSubSymbol(n.logical_node_id)).map((n) => `repo:${n.repo_id}`))]);
    const dependents: BlastDependent[] = [];
    let afterPin = 0;
    for (const d of raw.dependents) {
      const rawOv = ovMap.get(d.node_id);
      const ov = rawOv ? (isSubSymbol(d.node_id) ? applyRepoFailClosed(rawOv, repoOvMap.get(`repo:${rawOv.repo_id}`)) : rawOv) : (isSubSymbol(d.node_id) ? await this.resolveOverlayNode(d.node_id) : undefined);
      if (!ov) return { ok: false, code: "FACT_INDEX_SKEW", detail: `dependent ${d.node_id} missing from overlay` };
      if (opts.pin && ov.overlay_seq > opts.pin.logical_seq) { afterPin++; continue; }
      dependents.push({ node_id: d.node_id, hop: d.hop, state: ov.state, is_confirmed: ov.is_confirmed, via_precision: d.via_precision });
    }
    dependents.sort((a, b) => a.hop - b.hop || cmpCodeUnit(a.node_id, b.node_id));
    return { cursor: snap.cursor, dependents, ignored_lexical_edges: raw.ignored_lexical_edges, excluded_after_pin: afterPin, ...(opts.includeLexical === true ? { lexical_candidates: raw.lexical_candidates.map((l) => l.node_id).sort(cmpCodeUnit) } : {}) };
  }
}
