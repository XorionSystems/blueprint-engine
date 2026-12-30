/**
 * Live Postgres 16 Hybrid Query Plane Retriever (SUB-04 / S09-01 / W3E-04).
 * Pure RRF/cosine/tokenization + async `PgQueryRetriever` backed by `PgOverlayStore` + `PgFactIndex`.
 */
import type { PgFactIndex } from "../../fact-index/src/pg-fact-index.ts";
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
export interface ContractDocument { node_id: string; text: string; summary: string; handles?: Record<string, string>; vector?: ReadonlyArray<number>; taint_flags?: ReadonlyArray<string>; non_omittable_risks?: ReadonlyArray<string>; drift_flags?: ReadonlyArray<string>; }
export type SnapshotCheck =
  | { readonly ok: true; readonly cursor: OverlayCursor; readonly live_seq: number; readonly pinned: boolean }
  | { readonly ok: false; readonly code: "STALE_EPOCH" | "SNAPSHOT_FUTURE"; readonly detail: string };

export async function resolveSnapshot(overlay: Pick<OverlayReaderAsync, "getCursor">, pin?: OverlayCursor): Promise<SnapshotCheck> {
  const current = await overlay.getCursor();
  if (!pin) return { ok: true, cursor: current, live_seq: current.logical_seq, pinned: false };
  if (pin.overlay_epoch_uuid !== current.overlay_epoch_uuid) {
    return { ok: false, code: "STALE_EPOCH", detail: "overlay_epoch_uuid mismatch (possible PITR/failover fork)" };
  }
  if (pin.logical_seq > current.logical_seq) {
    return { ok: false, code: "SNAPSHOT_FUTURE", detail: `pinned seq ${pin.logical_seq} is ahead of overlay seq ${current.logical_seq}` };
  }
  return { ok: true, cursor: { overlay_epoch_uuid: pin.overlay_epoch_uuid, logical_seq: pin.logical_seq }, live_seq: current.logical_seq, pinned: true };
}

export const RRF_K = 60;
const VECTOR_MIN_SIM = 0.2;
const SEMANTIC_PRECISIONS: ReadonlySet<PrecisionTier> = new Set(["COMPILER_EXACT", "SCHEMA_VERIFIED", "RUNTIME_TRACE_VERIFIED"]);
export const isSemanticEdge = (precision: PrecisionTier): boolean => SEMANTIC_PRECISIONS.has(precision);
export const tokenize = (text: string): string[] => text.toLowerCase().match(/[a-z0-9]+/g) ?? [];

export class VectorDimensionError extends Error {
  constructor(a: number, b: number) {
    super(`VECTOR_DIM_MISMATCH: ${a} vs ${b}`);
  }
}

export class FactIndexSkewError extends Error {
  readonly code = "FACT_INDEX_SKEW" as const;
}

export function cosine(a: ReadonlyArray<number>, b: ReadonlyArray<number>): number {
  if (a.length !== b.length) throw new VectorDimensionError(a.length, b.length);
  let ma = 0, mb = 0;
  for (const x of a) ma = Math.max(ma, Math.abs(x));
  for (const x of b) mb = Math.max(mb, Math.abs(x));
  if (!Number.isFinite(ma) || !Number.isFinite(mb) || ma === 0 || mb === 0) return 0;
  let dot = 0, na = 0, nb = 0;
  for (let i = 0; i < a.length; i++) { const x = a[i]! / ma, y = b[i]! / mb; dot += x * y; na += x * x; nb += y * y; }
  if (na === 0 || nb === 0) return 0;
  const c = dot / (Math.sqrt(na) * Math.sqrt(nb));
  return Number.isFinite(c) ? Math.max(-1, Math.min(1, c)) : 0;
}

export function reciprocalRankFusion(lists: ReadonlyArray<ReadonlyArray<string>>, k = RRF_K): Map<string, number> {
  const fused = new Map<string, number>();
  for (const list of lists) list.forEach((id, i) => fused.set(id, (fused.get(id) ?? 0) + 1 / (k + i + 1)));
  return fused;
}

export interface SearchHit {
  node_id: string;
  is_confirmed: boolean;
  state: TrustState;
  score: number;
  lexical_rank: number | null;
  vector_rank: number | null;
  graph_rank: number | null;
  node: OverlayNode;
}
export interface SearchResult {
  cursor: OverlayCursor;
  hits: SearchHit[];
  excluded_fail_closed: number;
  excluded_after_pin: number;
}
export interface SearchOptions {
  limit?: number;
  pin?: OverlayCursor;
  queryVector?: ReadonlyArray<number>;
}
export interface BlastDependent {
  node_id: string;
  hop: number;
  state: TrustState;
  is_confirmed: boolean;
  via_precision: PrecisionTier;
}
export interface BlastRadiusResult {
  cursor: OverlayCursor;
  dependents: BlastDependent[];
  ignored_lexical_edges: number;
  excluded_after_pin: number;
}

export interface QueryRetrieverPort {
  readonly overlay: OverlayReaderAsync;
  resolveOverlayNode?(nodeId: string): Promise<OverlayNode | undefined>;
  getDocument(nodeId: string, opts?: { cursor?: OverlayCursor; liveSeq?: number }): Promise<ContractDocument | undefined>;
  search(query: string, opts?: SearchOptions): Promise<SearchResult | { ok: false; code: string; detail: string }>;
  blastRadius(rootId: string, opts?: { maxDepth?: number; pin?: OverlayCursor }): Promise<BlastRadiusResult | { ok: false; code: string; detail: string }>;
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
      ...ov,
      state: repoRet ? "RETRACTED_NO_REPLACEMENT" : repoOv.state,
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

  async getDocument(nodeId: string, opts?: { cursor?: OverlayCursor; liveSeq?: number }): Promise<ContractDocument | undefined> {
    const liveCur = opts?.cursor && opts.liveSeq !== undefined ? null : await this.overlay.getCursor();
    const expectedCur = opts?.cursor ?? liveCur!, liveSeq = opts?.liveSeq ?? liveCur!.logical_seq;
    const wm = await this.factIndex.verifyWatermark(expectedCur, undefined, { maxOverlaySeq: liveSeq, repoSeqs: await this.overlay.getRepoMaxSeqs() });
    if (!wm.ok) throw new FactIndexSkewError(wm.detail);
    const [fact, directOv] = await Promise.all([this.factIndex.getNode(nodeId), this.overlay.getNode(nodeId)]);
    if (!fact) return undefined;
    let ov = directOv;
    if (isSubSymbol(nodeId)) {
      if (ov) ov = applyRepoFailClosed(ov, await this.overlay.getNode(`repo:${fact.repo_id}`));
      else {
        const [repoOv, ret] = await Promise.all([this.overlay.getNode(`repo:${fact.repo_id}`), this.overlay.getRetractedOutputShas([fact.canonical_sha256])]);
        if (repoOv) ov = inheritRepoOverlay(nodeId, fact.canonical_sha256, repoOv, ret.has(fact.canonical_sha256));
      }
    }
    if (!ov || ov.dep_closure_sha !== fact.dep_closure_sha) {
      throw new FactIndexSkewError(!ov ? `overlay node missing for ${nodeId}` : `dep_closure_sha mismatch for ${nodeId}`);
    }
    return { node_id: fact.logical_node_id, text: `${fact.symbol_name} ${fact.summary_text}`, summary: fact.summary_text, handles: fact.handles, ...(fact.embedding ? { vector: fact.embedding } : {}), taint_flags: ov.taint_flags ?? [], non_omittable_risks: ov.non_omittable_risks ?? [], drift_flags: ov.drift_flags ?? [] };
  }

  async search(query: string, opts: SearchOptions = {}): Promise<SearchResult | { ok: false; code: string; detail: string }> {
    const snap = await resolveSnapshot(this.overlay, opts.pin);
    if (!snap.ok) return snap;
    const wm = await this.factIndex.verifyWatermark(snap.cursor, undefined, { maxOverlaySeq: snap.live_seq, repoSeqs: await this.overlay.getRepoMaxSeqs() });
    if (!wm.ok) return wm;

    const limit = opts.limit ?? 10;
    const [lexRaw, allFacts] = await Promise.all([this.factIndex.searchLexical(query, Math.max(limit * 5, 50)), this.factIndex.listAllNodes()]);
    const batchIds = [...new Set(allFacts.flatMap((f) => (isSubSymbol(f.logical_node_id) ? [f.logical_node_id, `repo:${f.repo_id}`] : [f.logical_node_id])))];
    const rawOvMap = await this.overlay.getNodesBatch(batchIds);
    const fallbackShas = allFacts.filter((f) => !rawOvMap.has(f.logical_node_id) && isSubSymbol(f.logical_node_id)).map((f) => f.canonical_sha256);
    const retractedShas = fallbackShas.length > 0 ? await this.overlay.getRetractedOutputShas(fallbackShas) : new Set<string>();
    const ovMap = new Map<string, OverlayNode>();

    const visibleFacts = new Map<string, (typeof allFacts)[number]>();
    let afterPin = 0;
    for (const f of allFacts) {
      const direct = rawOvMap.get(f.logical_node_id);
      const repoOv = isSubSymbol(f.logical_node_id) ? rawOvMap.get(`repo:${f.repo_id}`) : undefined;
      const ov = direct ? applyRepoFailClosed(direct, repoOv) : repoOv ? inheritRepoOverlay(f.logical_node_id, f.canonical_sha256, repoOv, retractedShas.has(f.canonical_sha256)) : undefined;
      if (!ov) return { ok: false, code: "FACT_INDEX_SKEW", detail: `fact node ${f.logical_node_id} missing from overlay` };
      ovMap.set(f.logical_node_id, ov);
      if (opts.pin && ov.overlay_seq > opts.pin.logical_seq) {
        afterPin++;
        continue;
      }
      if (ov.dep_closure_sha !== f.dep_closure_sha) {
        return { ok: false, code: "FACT_INDEX_SKEW", detail: `dep_closure_sha mismatch for ${f.logical_node_id}` };
      }
      visibleFacts.set(f.logical_node_id, f);
    }

    const qTokens = [...new Set(tokenize(query))];
    const lexMatchedSet = new Set(lexRaw.map((h) => h.logical_node_id));
    let excluded = 0;
    const vectorScored: Array<{ id: string; s: number }> = [];
    for (const [id, f] of visibleFacts) {
      const ov = ovMap.get(id)!;
      let vecScore = 0;
      if (opts.queryVector && f.embedding) {
        try {
          vecScore = cosine(opts.queryVector, f.embedding);
        } catch (e) {
          if (e instanceof VectorDimensionError) return { ok: false, code: "VECTOR_DIM_MISMATCH", detail: e.message };
          throw e;
        }
      }
      if (FAIL_CLOSED_STATES.has(ov.state)) {
        const hay = `${f.logical_node_id} ${f.symbol_name} ${f.summary_text}`.toLowerCase();
        if (lexMatchedSet.has(id) || qTokens.some((t) => hay.includes(t)) || vecScore >= VECTOR_MIN_SIM) excluded++;
      } else if (vecScore >= VECTOR_MIN_SIM) {
        vectorScored.push({ id, s: vecScore });
      }
    }

    const lexScored: Array<{ id: string; s: number }> = [];
    const seenLex = new Set<string>();
    for (const h of lexRaw) {
      const ov = ovMap.get(h.logical_node_id);
      if (!ov || !visibleFacts.has(h.logical_node_id) || FAIL_CLOSED_STATES.has(ov.state)) continue;
      lexScored.push({ id: h.logical_node_id, s: h.rank_score });
      seenLex.add(h.logical_node_id);
    }
    for (const [id, f] of visibleFacts) {
      if (seenLex.has(id) || FAIL_CLOSED_STATES.has(ovMap.get(id)!.state)) continue;
      const hay = new Set(tokenize(`${f.logical_node_id} ${f.symbol_name} ${f.summary_text}`));
      let hits = 0;
      for (const qt of qTokens) if (hay.has(qt)) hits++;
      if (hits > 0) lexScored.push({ id, s: hits * 0.01 });
    }

    const byScore = (a: { id: string; s: number }, b: { id: string; s: number }) => b.s - a.s || cmpCodeUnit(a.id, b.id);
    const lexIds = lexScored.sort(byScore).map((x) => x.id);
    const vecIds = vectorScored.sort(byScore).map((x) => x.id);
    const seeds = [...reciprocalRankFusion([lexIds, vecIds]).entries()].sort((a, b) => b[1] - a[1] || cmpCodeUnit(a[0], b[0])).slice(0, 5).map(([id]) => id);
    const graphIds = (await this.factIndex.semanticNeighbors(seeds, 2))
      .filter((n) => {
        const ov = ovMap.get(n.node_id);
        return ov !== undefined && visibleFacts.has(n.node_id) && !FAIL_CLOSED_STATES.has(ov.state);
      })
      .map((n) => n.node_id);

    const fused = reciprocalRankFusion([lexIds, vecIds, graphIds]);
    const rankOf = (ids: string[], id: string) => { const i = ids.indexOf(id); return i < 0 ? null : i + 1; };
    const candidates: RetrievalCandidate[] = [...fused.entries()].sort((a, b) => cmpCodeUnit(a[0], b[0])).map(([id, score]) => ({
      id, is_confirmed: ovMap.get(id)!.is_confirmed, state: ovMap.get(id)!.state, score,
    }));
    const hits: SearchHit[] = rankEligibleCandidates(candidates).slice(0, limit).map((c) => ({
      node_id: c.id, is_confirmed: c.is_confirmed, state: c.state, score: c.score,
      lexical_rank: rankOf(lexIds, c.id), vector_rank: rankOf(vecIds, c.id), graph_rank: rankOf(graphIds, c.id), node: ovMap.get(c.id)!,
    }));
    return { cursor: snap.cursor, hits, excluded_fail_closed: excluded, excluded_after_pin: afterPin };
  }

  async blastRadius(rootId: string, opts: { maxDepth?: number; pin?: OverlayCursor } = {}): Promise<BlastRadiusResult | { ok: false; code: string; detail: string }> {
    const snap = await resolveSnapshot(this.overlay, opts.pin);
    if (!snap.ok) return snap;
    const wm = await this.factIndex.verifyWatermark(snap.cursor, undefined, { maxOverlaySeq: snap.live_seq, repoSeqs: await this.overlay.getRepoMaxSeqs() });
    if (!wm.ok) return wm;
    const [rootFact, rootOv] = await Promise.all([this.factIndex.getNode(rootId), this.resolveOverlayNode(rootId)]);
    if (!rootFact || !rootOv) return { ok: false, code: "FACT_INDEX_SKEW", detail: `root ${rootId} missing from ${!rootFact ? "fact_index" : "overlay"}` };
    if (rootOv.dep_closure_sha !== rootFact.dep_closure_sha) return { ok: false, code: "FACT_INDEX_SKEW", detail: `dep_closure_sha mismatch for ${rootId}` };
    const raw = await this.factIndex.semanticBlastRadiusDetailed(rootId, opts.maxDepth ?? 3);
    const ovMap = await this.overlay.getNodesBatch(raw.dependents.map((d) => d.node_id));
    const repoOvMap = await this.overlay.getNodesBatch([...new Set([...ovMap.values()].filter((n) => isSubSymbol(n.logical_node_id)).map((n) => `repo:${n.repo_id}`))]);
    const dependents: BlastDependent[] = [];
    let afterPin = 0;
    for (const d of raw.dependents) {
      const rawOv = ovMap.get(d.node_id);
      const ov = rawOv ? (isSubSymbol(d.node_id) ? applyRepoFailClosed(rawOv, repoOvMap.get(`repo:${rawOv.repo_id}`)) : rawOv) : (isSubSymbol(d.node_id) ? await this.resolveOverlayNode(d.node_id) : undefined);
      if (!ov) return { ok: false, code: "FACT_INDEX_SKEW", detail: `dependent ${d.node_id} missing from overlay` };
      if (opts.pin && ov.overlay_seq > opts.pin.logical_seq) {
        afterPin++;
        continue;
      }
      dependents.push({ node_id: d.node_id, hop: d.hop, state: ov.state, is_confirmed: ov.is_confirmed, via_precision: d.via_precision });
    }
    dependents.sort((a, b) => a.hop - b.hop || cmpCodeUnit(a.node_id, b.node_id));
    return { cursor: snap.cursor, dependents, ignored_lexical_edges: raw.ignored_lexical_edges, excluded_after_pin: afterPin };
  }
}
