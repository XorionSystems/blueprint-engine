import type { OverlayCursor, OverlayNode, PrecisionTier, TrustState } from "../../overlay/src/types.ts";
import { FAIL_CLOSED_STATES } from "../../overlay/src/types.ts";
import { cmpCodeUnit } from "../../shared/src/canonical.ts";
import { rankEligibleCandidates, type RetrievalCandidate } from "./envelope.ts";

/** Read-only view of the Overlay Plane (OverlayStore satisfies this structurally). */
export interface OverlayReader {
  getCursor(): OverlayCursor;
  getNode(logicalNodeId: string): OverlayNode | undefined;
}

export interface ContractDocument {
  node_id: string;
  /** Searchable text (lexical + vector). */
  text: string;
  /** Serve-time summary (clipped to the 2048-byte envelope limit by the server). */
  summary: string;
  /** Extra handles; every value must start with `bp://handle/`. */
  handles?: Record<string, string>;
  /** Optional precomputed embedding; otherwise `embed(text)` is used. */
  vector?: ReadonlyArray<number>;
  taint_flags?: ReadonlyArray<string>;
  non_omittable_risks?: ReadonlyArray<string>;
  drift_flags?: ReadonlyArray<string>;
}

/** `from` depends on / calls `to`. */
export interface GraphEdge {
  from: string;
  to: string;
  precision: PrecisionTier;
}

export type SnapshotCheck =
  | { readonly ok: true; readonly cursor: OverlayCursor; readonly pinned: boolean }
  | { readonly ok: false; readonly code: "STALE_EPOCH" | "SNAPSHOT_FUTURE"; readonly detail: string };

/** Pin a read to `(overlay_epoch_uuid, logical_seq)`; epoch mismatch or a future seq fails closed. */
export function resolveSnapshot(overlay: OverlayReader, pin?: OverlayCursor): SnapshotCheck {
  const current = overlay.getCursor();
  if (!pin) return { ok: true, cursor: current, pinned: false };
  if (pin.overlay_epoch_uuid !== current.overlay_epoch_uuid) {
    return { ok: false, code: "STALE_EPOCH", detail: "overlay_epoch_uuid mismatch (possible PITR/failover fork)" };
  }
  if (pin.logical_seq > current.logical_seq) {
    return { ok: false, code: "SNAPSHOT_FUTURE", detail: `pinned seq ${pin.logical_seq} is ahead of overlay seq ${current.logical_seq}` };
  }
  return { ok: true, cursor: { overlay_epoch_uuid: pin.overlay_epoch_uuid, logical_seq: pin.logical_seq }, pinned: true };
}

export const RRF_K = 60;
const BM25_K1 = 1.5;
const BM25_B = 0.75;
const GRAPH_SEED_COUNT = 5;
const GRAPH_MAX_DEPTH = 2;
const EMBED_DIM = 128;
/** Similarity floor so hash-collision noise never counts as a vector hit. */
const VECTOR_MIN_SIM = 0.2;

const SEMANTIC_PRECISIONS: ReadonlySet<PrecisionTier> = new Set<PrecisionTier>([
  "COMPILER_EXACT",
  "SCHEMA_VERIFIED",
  "RUNTIME_TRACE_VERIFIED",
]);

/** LEXICAL_CANDIDATE edges are never followed for semantic expansion or blast radius. */
export function isSemanticEdge(precision: PrecisionTier): boolean {
  return SEMANTIC_PRECISIONS.has(precision);
}

export function tokenize(text: string): string[] {
  return text.toLowerCase().match(/[a-z0-9]+/g) ?? [];
}

function fnv1a(s: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h >>> 0;
}

/** Deterministic hashed bag-of-words embedding (signed feature hashing, L2-normalised). */
export function defaultEmbed(text: string): number[] {
  const v = new Array<number>(EMBED_DIM).fill(0);
  for (const tok of tokenize(text)) {
    const h = fnv1a(tok);
    const idx = h % EMBED_DIM;
    v[idx] = (v[idx] ?? 0) + ((h >>> 16) & 1 ? 1 : -1);
  }
  return v;
}

export class VectorDimensionError extends Error {
  constructor(a: number, b: number) {
    super(`VECTOR_DIM_MISMATCH: ${a} vs ${b}`);
  }
}

function maxAbs(v: ReadonlyArray<number>): number {
  let m = 0;
  for (const x of v) m = Math.max(m, Math.abs(x));
  return m;
}

/** Cosine similarity; vectors are scaled by their max-abs first so huge magnitudes (1e200) cannot overflow to Infinity/NaN. */
export function cosine(a: ReadonlyArray<number>, b: ReadonlyArray<number>): number {
  if (a.length !== b.length) throw new VectorDimensionError(a.length, b.length);
  const ma = maxAbs(a);
  const mb = maxAbs(b);
  if (!Number.isFinite(ma) || !Number.isFinite(mb) || ma === 0 || mb === 0) return 0;
  let dot = 0;
  let na = 0;
  let nb = 0;
  for (let i = 0; i < a.length; i++) {
    const x = a[i]! / ma;
    const y = b[i]! / mb;
    dot += x * y;
    na += x * x;
    nb += y * y;
  }
  if (na === 0 || nb === 0) return 0;
  const c = dot / (Math.sqrt(na) * Math.sqrt(nb));
  return Number.isFinite(c) ? Math.max(-1, Math.min(1, c)) : 0;
}

/** Reciprocal Rank Fusion over ranked id lists (1-based ranks). */
export function reciprocalRankFusion(lists: ReadonlyArray<ReadonlyArray<string>>, k = RRF_K): Map<string, number> {
  const fused = new Map<string, number>();
  for (const list of lists) {
    list.forEach((id, i) => fused.set(id, (fused.get(id) ?? 0) + 1 / (k + i + 1)));
  }
  return fused;
}

export interface SearchHit {
  node_id: string;
  is_confirmed: boolean;
  state: TrustState;
  /** RRF score. */
  score: number;
  lexical_rank: number | null;
  vector_rank: number | null;
  graph_rank: number | null;
  node: OverlayNode;
}

export interface SearchResult {
  cursor: OverlayCursor;
  hits: SearchHit[];
  /** Fail-closed docs matching the query that were withheld. */
  excluded_fail_closed: number;
  /** Docs invisible because their node changed after the pinned seq. */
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
  /** Lexical-only inbound edges that were deliberately ignored. */
  ignored_lexical_edges: number;
  excluded_after_pin: number;
}

interface IndexedDoc {
  doc: ContractDocument;
  tf: Map<string, number>;
  len: number;
  vector: ReadonlyArray<number>;
}

export class HybridRetriever {
  readonly overlay: OverlayReader;
  private readonly embed: (text: string) => ReadonlyArray<number>;
  private readonly docs = new Map<string, IndexedDoc>();
  private readonly edges = new Map<string, GraphEdge>();

  constructor(overlay: OverlayReader, embed: (text: string) => ReadonlyArray<number> = defaultEmbed) {
    this.overlay = overlay;
    this.embed = embed;
  }

  upsertDocument(doc: ContractDocument): void {
    for (const [k, v] of Object.entries(doc.handles ?? {})) {
      if (!v.startsWith("bp://handle/")) throw new Error(`INVALID_HANDLE: ${k}`);
    }
    const tokens = tokenize(doc.text);
    const tf = new Map<string, number>();
    for (const t of tokens) tf.set(t, (tf.get(t) ?? 0) + 1);
    this.docs.set(doc.node_id, { doc, tf, len: tokens.length, vector: doc.vector ?? this.embed(doc.text) });
  }

  addEdge(edge: GraphEdge): void {
    this.edges.set(`${edge.from}\u0000${edge.to}\u0000${edge.precision}`, edge);
  }

  getDocument(nodeId: string): ContractDocument | undefined {
    return this.docs.get(nodeId)?.doc;
  }

  /** Semantic adjacency (undirected) and reverse-dependent adjacency, lexical edges excluded. */
  private adjacency(): { undirected: Map<string, Set<string>>; dependents: Map<string, Array<{ id: string; precision: PrecisionTier }>>; lexicalInbound: Map<string, number> } {
    const undirected = new Map<string, Set<string>>();
    const dependents = new Map<string, Array<{ id: string; precision: PrecisionTier }>>();
    const lexicalInbound = new Map<string, number>();
    const link = (a: string, b: string) => {
      const s = undirected.get(a) ?? new Set<string>();
      s.add(b);
      undirected.set(a, s);
    };
    const sorted = [...this.edges.values()].sort((x, y) => cmpCodeUnit(`${x.from}|${x.to}|${x.precision}`, `${y.from}|${y.to}|${y.precision}`));
    for (const e of sorted) {
      if (!isSemanticEdge(e.precision)) {
        lexicalInbound.set(e.to, (lexicalInbound.get(e.to) ?? 0) + 1);
        continue;
      }
      link(e.from, e.to);
      link(e.to, e.from);
      const list = dependents.get(e.to) ?? [];
      list.push({ id: e.from, precision: e.precision });
      dependents.set(e.to, list);
    }
    return { undirected, dependents, lexicalInbound };
  }

  private visible(pin: OverlayCursor | undefined): { nodes: Map<string, OverlayNode>; afterPin: number } {
    const nodes = new Map<string, OverlayNode>();
    let afterPin = 0;
    for (const id of this.docs.keys()) {
      const node = this.overlay.getNode(id);
      if (!node) continue;
      if (pin && node.overlay_seq > pin.logical_seq) {
        afterPin += 1;
        continue;
      }
      nodes.set(id, node);
    }
    return { nodes, afterPin };
  }

  search(query: string, opts: SearchOptions = {}): SearchResult | { ok: false; code: string; detail: string } {
    const snap = resolveSnapshot(this.overlay, opts.pin);
    if (!snap.ok) return snap;
    const limit = opts.limit ?? 10;
    const { nodes, afterPin } = this.visible(opts.pin);
    const qTokens = [...new Set(tokenize(query))];
    const qVec = opts.queryVector ?? this.embed(query);

    const eligibleIds = [...nodes.keys()].filter((id) => !FAIL_CLOSED_STATES.has(nodes.get(id)!.state)).sort();
    let excluded = 0;
    for (const [id, node] of nodes) {
      if (!FAIL_CLOSED_STATES.has(node.state)) continue;
      const d = this.docs.get(id)!;
      let vecMatch = false;
      try {
        vecMatch = cosine(qVec, d.vector) >= VECTOR_MIN_SIM;
      } catch (e) {
        if (e instanceof VectorDimensionError) return { ok: false, code: "VECTOR_DIM_MISMATCH", detail: e.message };
        throw e;
      }
      if (vecMatch || qTokens.some((t) => d.tf.has(t))) excluded += 1;
    }

    // BM25 over the eligible corpus.
    const n = eligibleIds.length;
    const avgLen = n === 0 ? 0 : eligibleIds.reduce((s, id) => s + this.docs.get(id)!.len, 0) / n;
    const df = new Map<string, number>();
    for (const t of qTokens) {
      let c = 0;
      for (const id of eligibleIds) if (this.docs.get(id)!.tf.has(t)) c += 1;
      df.set(t, c);
    }
    const lexical: Array<{ id: string; s: number }> = [];
    const vector: Array<{ id: string; s: number }> = [];
    for (const id of eligibleIds) {
      const d = this.docs.get(id)!;
      let bm = 0;
      for (const t of qTokens) {
        const f = d.tf.get(t) ?? 0;
        if (f === 0) continue;
        const idf = Math.log(1 + (n - df.get(t)! + 0.5) / (df.get(t)! + 0.5));
        const norm = f + BM25_K1 * (1 - BM25_B + (BM25_B * d.len) / (avgLen || 1));
        bm += (idf * f * (BM25_K1 + 1)) / norm;
      }
      if (bm > 0) lexical.push({ id, s: bm });
      let cs: number;
      try {
        cs = cosine(qVec, d.vector);
      } catch (e) {
        if (e instanceof VectorDimensionError) return { ok: false, code: "VECTOR_DIM_MISMATCH", detail: e.message };
        throw e;
      }
      if (cs >= VECTOR_MIN_SIM) vector.push({ id, s: cs });
    }
    const byScore = (a: { id: string; s: number }, b: { id: string; s: number }) => b.s - a.s || a.id.localeCompare(b.id);
    lexical.sort(byScore);
    vector.sort(byScore);
    const lexIds = lexical.map((x) => x.id);
    const vecIds = vector.map((x) => x.id);

    // Semantic graph expansion from the best base seeds; LEXICAL_CANDIDATE edges are never followed.
    const base = reciprocalRankFusion([lexIds, vecIds]);
    const seeds = [...base.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, GRAPH_SEED_COUNT).map(([id]) => id);
    const eligibleSet = new Set(eligibleIds);
    const { undirected } = this.adjacency();
    const reached = new Map<string, { hop: number; seedRank: number }>();
    const seen = new Set<string>(seeds);
    let frontier = seeds.map((id, i) => ({ id, seedRank: i }));
    for (let hop = 1; hop <= GRAPH_MAX_DEPTH && frontier.length > 0; hop++) {
      const next: Array<{ id: string; seedRank: number }> = [];
      for (const { id, seedRank } of frontier) {
        for (const nb of [...(undirected.get(id) ?? [])].sort()) {
          if (seen.has(nb) || !eligibleSet.has(nb)) continue; // never traverse through ineligible nodes
          seen.add(nb);
          reached.set(nb, { hop, seedRank });
          next.push({ id: nb, seedRank });
        }
      }
      frontier = next;
    }
    const graphIds = [...reached.entries()]
      .sort((a, b) => a[1].hop - b[1].hop || a[1].seedRank - b[1].seedRank || a[0].localeCompare(b[0]))
      .map(([id]) => id);

    const fused = reciprocalRankFusion([lexIds, vecIds, graphIds]);
    const rankOf = (ids: string[], id: string): number | null => {
      const i = ids.indexOf(id);
      return i < 0 ? null : i + 1;
    };
    const candidates: RetrievalCandidate[] = [...fused.entries()]
      .sort((a, b) => a[0].localeCompare(b[0]))
      .map(([id, score]) => ({ id, is_confirmed: nodes.get(id)!.is_confirmed, state: nodes.get(id)!.state, score }));
    const ranked = rankEligibleCandidates(candidates).slice(0, limit);
    const hits: SearchHit[] = ranked.map((c) => ({
      node_id: c.id,
      is_confirmed: c.is_confirmed,
      state: c.state,
      score: c.score,
      lexical_rank: rankOf(lexIds, c.id),
      vector_rank: rankOf(vecIds, c.id),
      graph_rank: rankOf(graphIds, c.id),
      node: nodes.get(c.id)!,
    }));
    return { cursor: snap.cursor, hits, excluded_fail_closed: excluded, excluded_after_pin: afterPin };
  }

  /** Reverse-transitive semantic dependents; LEXICAL_CANDIDATE edges are never a fallback. */
  blastRadius(rootId: string, opts: { maxDepth?: number; pin?: OverlayCursor } = {}): BlastRadiusResult | { ok: false; code: string; detail: string } {
    const snap = resolveSnapshot(this.overlay, opts.pin);
    if (!snap.ok) return snap;
    const maxDepth = opts.maxDepth ?? 3;
    const { dependents, lexicalInbound } = this.adjacency();
    const out: BlastDependent[] = [];
    let afterPin = 0;
    let ignored = lexicalInbound.get(rootId) ?? 0;
    const seen = new Set<string>([rootId]);
    let frontier = [rootId];
    for (let hop = 1; hop <= maxDepth && frontier.length > 0; hop++) {
      const next: string[] = [];
      for (const cur of frontier) {
        for (const dep of dependents.get(cur) ?? []) {
          if (seen.has(dep.id)) continue;
          seen.add(dep.id);
          const node = this.overlay.getNode(dep.id);
          if (!node) continue;
          if (opts.pin && node.overlay_seq > opts.pin.logical_seq) {
            afterPin += 1;
            continue;
          }
          ignored += lexicalInbound.get(dep.id) ?? 0;
          out.push({ node_id: dep.id, hop, state: node.state, is_confirmed: node.is_confirmed, via_precision: dep.precision });
          next.push(dep.id);
        }
      }
      frontier = next;
    }
    out.sort((a, b) => a.hop - b.hop || a.node_id.localeCompare(b.node_id));
    return { cursor: snap.cursor, dependents: out, ignored_lexical_edges: ignored, excluded_after_pin: afterPin };
  }
}
