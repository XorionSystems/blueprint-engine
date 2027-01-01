import { randomBytes } from "node:crypto";
import type { SQL } from "bun";
import type { OverlayCursor, PrecisionTier } from "../../overlay/src/types.ts";
import { canonicalJson, cmpCodeUnit, sanitizeUntrustedText, splitIdentifierTokens } from "../../shared/src/canonical.ts";
import { createPgPool } from "../../shared/src/pg-pool.ts";
import { cosineSimilarity, embedTextDeterministic } from "./embedding.ts";

export interface FactSnapshotInput {
  snapshot_id: string; repo_id: string; git_commit_sha: string; tree_sha: string; overlay_cursor?: OverlayCursor;
  nodes: ReadonlyArray<{ logical_node_id: string; file_path: string; symbol_name: string; dep_closure_sha: string; ir_schema_version: string; canonical_sha256: string; summary_text: string; handles: Record<string, string>; embedding?: number[] }>;
  edges: ReadonlyArray<{ from_node_id: string; to_node_id: string; edge_kind: string; precision_tier: PrecisionTier }>;
}
export type FactNodeRecord = Omit<FactSnapshotInput["nodes"][number], "embedding"> & { snapshot_id: string; repo_id: string; git_commit_sha: string; embedding: number[] | null };
export type FactSearchHit = Pick<FactNodeRecord, "logical_node_id" | "symbol_name" | "file_path" | "canonical_sha256" | "summary_text" | "handles"> & { rank_score: number };
export interface FactBlastDependent { node_id: string; hop: number; via_precision: PrecisionTier; }
export interface FactLexicalCandidate { node_id: string; precision_tier: "LEXICAL_CANDIDATE"; }
export interface CrossRepoDependent { repo_id: string; node_id: string; boundary_id: string; edge_kind: string; precision_tier: PrecisionTier; }
const BOUNDARY_PREFIX_RE = /^(db|http|event|rpc|gql|env|ext):/;

const parseHandles = (v: unknown): Record<string, string> => (!v ? {} : typeof v === "string" ? JSON.parse(v) : (v as Record<string, string>));
const mapFactRow = (r: Omit<FactNodeRecord, "handles"> & { handles_json: unknown }): FactNodeRecord => ({ ...r, handles: parseHandles(r.handles_json), embedding: r.embedding ?? null });

const SIMPLE_TSV_EXPR = `to_tsvector('simple', coalesce(logical_node_id,'') || ' ' || coalesce(symbol_name,'') || ' ' || coalesce(summary_text,'') || ' ' || regexp_replace(regexp_replace(regexp_replace(coalesce(logical_node_id,'') || ' ' || coalesce(symbol_name,'') || ' ' || coalesce(summary_text,''), '([a-z0-9])([A-Z])', E'\\\\1 \\\\2', 'g'), '([A-Z]+)([A-Z][a-z])', E'\\\\1 \\\\2', 'g'), '[_:./\\\\#-]+', ' ', 'g'))`;
const sanSummary = (s: string) => sanitizeUntrustedText(s).text;
const sanMeta = (s: string) => sanitizeUntrustedText(s, { redactPii: false }).text;
const sanHandles = (h: Record<string, string>) => Object.fromEntries(Object.entries(h).map(([k, v]) => [sanMeta(k), sanSummary(v)]));

type SnapshotRef = Omit<FactSnapshotInput, "nodes" | "edges">;
type SqlRunner = Pick<SQL, "unsafe">;
const NODE_COLS = ["logical_node_id", "file_path", "symbol_name", "dep_closure_sha", "ir_schema_version", "canonical_sha256", "summary_text", "handles_json", "embedding", "snapshot_id", "repo_id", "git_commit_sha"];
const NODE_UPSERT = `ON CONFLICT (logical_node_id) DO UPDATE SET ${NODE_COLS.slice(1).map((c) => `${c} = EXCLUDED.${c}`).join(", ")}`;

async function writeNodes(q: SqlRunner, table: string, snap: SnapshotRef, nodes: FactSnapshotInput["nodes"], onConflict = ""): Promise<void> {
  if (nodes.length === 0) return;
  const cols = [
    nodes.map((n) => n.logical_node_id), nodes.map((n) => sanMeta(n.file_path)), nodes.map((n) => sanMeta(n.symbol_name)),
    nodes.map((n) => n.dep_closure_sha), nodes.map((n) => n.ir_schema_version), nodes.map((n) => n.canonical_sha256),
    nodes.map((n) => sanSummary(n.summary_text)), nodes.map((n) => JSON.stringify(sanHandles(n.handles))),
    nodes.map((n) => (n.embedding ? `{${n.embedding.join(",")}}` : null)),
  ];
  await q.unsafe(
    `INSERT INTO ${table} (${NODE_COLS.join(", ")})
     SELECT a, b, c, d, e, f, g, h::jsonb, i::double precision[], $10, $11, $12
     FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[]) AS t(a, b, c, d, e, f, g, h, i) ${onConflict}`,
    [...cols, snap.snapshot_id, snap.repo_id, snap.git_commit_sha],
  );
}

async function writeEdges(q: SqlRunner, table: string, edges: FactSnapshotInput["edges"]): Promise<number> {
  if (edges.length === 0) return 0;
  return ((await q.unsafe(
    `INSERT INTO ${table} (from_node_id, to_node_id, edge_kind, precision_tier)
     SELECT * FROM unnest($1::text[], $2::text[], $3::text[], $4::text[]) ON CONFLICT DO NOTHING RETURNING from_node_id`,
    [edges.map((e) => e.from_node_id), edges.map((e) => e.to_node_id), edges.map((e) => e.edge_kind), edges.map((e) => e.precision_tier)],
  )) as unknown[]).length;
}

async function upsertSnapshot(tx: SQL, snap: SnapshotRef): Promise<void> {
  await tx`
    INSERT INTO fact_snapshots (snapshot_id, repo_id, git_commit_sha, tree_sha, overlay_epoch_uuid, synced_logical_seq)
    VALUES (${snap.snapshot_id}, ${snap.repo_id}, ${snap.git_commit_sha}, ${snap.tree_sha}, ${snap.overlay_cursor?.overlay_epoch_uuid ?? null}::uuid, ${snap.overlay_cursor?.logical_seq ?? 0})
    ON CONFLICT (snapshot_id) DO UPDATE SET
      overlay_epoch_uuid = COALESCE(EXCLUDED.overlay_epoch_uuid, fact_snapshots.overlay_epoch_uuid),
      synced_logical_seq = CASE WHEN EXCLUDED.overlay_epoch_uuid IS NOT NULL AND fact_snapshots.overlay_epoch_uuid IS DISTINCT FROM EXCLUDED.overlay_epoch_uuid
        THEN EXCLUDED.synced_logical_seq ELSE GREATEST(fact_snapshots.synced_logical_seq, EXCLUDED.synced_logical_seq) END
  `;
}

/** Rebuildable Git-anchored Fact Index (separate Postgres DB: bp_fact_index). */
const TIER_RANK: Record<string, number> = { LEXICAL_CANDIDATE: 0, RUNTIME_TRACE_VERIFIED: 1, SCHEMA_VERIFIED: 2, COMPILER_EXACT: 3 };
/** Weakest tier on a path; strongest among parallel alternatives. */
export const minPrecisionTier = <T extends string>(a: T, b: T): T => ((TIER_RANK[a] ?? 0) <= (TIER_RANK[b] ?? 0) ? a : b);
export const maxPrecisionTier = <T extends string>(a: T, b: T): T => ((TIER_RANK[a] ?? 0) >= (TIER_RANK[b] ?? 0) ? a : b);
export class PgFactIndex {
  readonly sql: SQL;
  private trgmConfirmed = false;
  private readonly cacheTtlMs: number;
  private readonly wmCache = new Map<string, { at: number; v: unknown }>();
  constructor(connectionUrl: string, poolMax?: number, opts: { cacheTtlMs?: number } = {}) {
    this.sql = createPgPool(connectionUrl, poolMax);
    this.cacheTtlMs = Math.max(0, Math.min(5000, opts.cacheTtlMs ?? 250));
  }
  invalidateWatermarkCache(): void { this.wmCache.clear(); }
  /** Bounded (64) short-TTL read cache; writers in this process invalidate it immediately. */
  private async cached<T>(key: string, fn: () => Promise<T>): Promise<T> {
    if (this.cacheTtlMs === 0) return fn();
    const hit = this.wmCache.get(key);
    if (hit && Date.now() - hit.at < this.cacheTtlMs) return hit.v as T;
    const v = await fn();
    this.wmCache.set(key, { at: Date.now(), v });
    while (this.wmCache.size > 64) this.wmCache.delete(this.wmCache.keys().next().value as string);
    return v;
  }
  async close(): Promise<void> { await this.sql.close(); }

  private async hasPgTrgm(): Promise<boolean> {
    if (this.trgmConfirmed) return true;
    const r = (await this.sql`SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_trgm') AS ok`) as Array<{ ok: boolean }>;
    if (r[0]?.ok) this.trgmConfirmed = true;
    return Boolean(r[0]?.ok);
  }

  async rebuildFromSnapshots(snapshots: ReadonlyArray<FactSnapshotInput>, opts: { overlayCursor?: OverlayCursor; lockTimeoutMs?: number } = {}) {
    const tag = randomBytes(4).toString("hex");
    const [sSnap, sNode, sEdge] = [`fact_snapshots_sh_${tag}`, `fact_nodes_sh_${tag}`, `fact_edges_sh_${tag}`];
    const rawLock = opts.lockTimeoutMs ?? 2000;
    const lockMs = Number.isFinite(rawLock) ? Math.max(200, Math.min(10_000, Math.floor(rawLock))) : 2000;
    let totalNodes = 0, totalEdges = 0;

    try {
      await this.sql.unsafe(`
        CREATE TABLE ${sSnap} (snapshot_id text PRIMARY KEY, repo_id text NOT NULL, git_commit_sha text NOT NULL, tree_sha text NOT NULL, indexed_at timestamptz NOT NULL DEFAULT clock_timestamp(), overlay_epoch_uuid uuid, synced_logical_seq bigint NOT NULL DEFAULT 0);
        CREATE TABLE ${sNode} (logical_node_id text PRIMARY KEY, snapshot_id text NOT NULL REFERENCES ${sSnap}(snapshot_id) ON DELETE CASCADE, repo_id text NOT NULL, git_commit_sha text NOT NULL, file_path text NOT NULL, symbol_name text NOT NULL, dep_closure_sha text NOT NULL, ir_schema_version text NOT NULL, canonical_sha256 text NOT NULL, summary_text text NOT NULL, handles_json jsonb NOT NULL DEFAULT '{}'::jsonb, embedding double precision[], tsv tsvector GENERATED ALWAYS AS (${SIMPLE_TSV_EXPR}) STORED);
        CREATE TABLE ${sEdge} (from_node_id text NOT NULL REFERENCES ${sNode}(logical_node_id) ON DELETE CASCADE, to_node_id text NOT NULL, edge_kind text NOT NULL, precision_tier text NOT NULL CHECK (precision_tier IN ('COMPILER_EXACT','SCHEMA_VERIFIED','RUNTIME_TRACE_VERIFIED','LEXICAL_CANDIDATE')), PRIMARY KEY (from_node_id, to_node_id, edge_kind, precision_tier));
      `);
      for (const snap of snapshots) {
        const cur = snap.overlay_cursor ?? opts.overlayCursor;
        await this.sql.unsafe(`INSERT INTO ${sSnap} (snapshot_id, repo_id, git_commit_sha, tree_sha, overlay_epoch_uuid, synced_logical_seq) VALUES ($1,$2,$3,$4,$5::uuid,$6)`, [snap.snapshot_id, snap.repo_id, snap.git_commit_sha, snap.tree_sha, cur?.overlay_epoch_uuid ?? null, cur?.logical_seq ?? 0]);
        await writeNodes(this.sql, sNode, snap, snap.nodes);
        totalNodes += snap.nodes.length;
        totalEdges += await writeEdges(this.sql, sEdge, snap.edges);
      }
      const indexes: Array<[string, string]> = [
        ["idx_fact_snapshots_watermark", `${sSnap} (overlay_epoch_uuid, synced_logical_seq DESC)`],
        ["idx_fact_nodes_tsv", `${sNode} USING GIN (tsv)`],
        ["idx_fact_nodes_closure", `${sNode} (dep_closure_sha)`],
        ["idx_fact_nodes_snapshot", `${sNode} (snapshot_id)`],
        ["idx_fact_edges_to", `${sEdge} (to_node_id, precision_tier)`],
      ];
      if (await this.hasPgTrgm()) indexes.push(["idx_fact_nodes_symbol_trgm", `${sNode} USING GIN (symbol_name gin_trgm_ops)`], ["idx_fact_nodes_id_trgm", `${sNode} USING GIN (logical_node_id gin_trgm_ops)`]);
      await this.sql.unsafe(indexes.map(([name, on]) => `CREATE INDEX ${name}_${tag} ON ${on};`).join("\n"));
      await this.sql.begin(async (tx) => {
        await tx.unsafe(`SET LOCAL lock_timeout = '${lockMs}ms'`);
        await tx.unsafe(`DROP TABLE IF EXISTS fact_edges, fact_nodes, fact_snapshots CASCADE`);
        await tx.unsafe(`ALTER TABLE ${sSnap} RENAME TO fact_snapshots; ALTER TABLE ${sNode} RENAME TO fact_nodes; ALTER TABLE ${sEdge} RENAME TO fact_edges;\n${indexes.map(([name]) => `ALTER INDEX ${name}_${tag} RENAME TO ${name};`).join("\n")}`);
      });
      this.invalidateWatermarkCache();
      return { snapshots: snapshots.length, nodes: totalNodes, edges: totalEdges };
    } catch (err) {
      await this.sql.unsafe(`DROP TABLE IF EXISTS ${sEdge}, ${sNode}, ${sSnap} CASCADE`).catch(() => {});
      throw err;
    }
  }

  async upsertNode(snap: SnapshotRef, node: FactSnapshotInput["nodes"][number], edges: FactSnapshotInput["edges"] = []): Promise<void> {
    await this.sql.begin(async (tx) => { await upsertSnapshot(tx, snap); await writeNodes(tx, "fact_nodes", snap, [node], NODE_UPSERT); await writeEdges(tx, "fact_edges", edges); });
    this.invalidateWatermarkCache();
  }

  async upsertSnapshotBatch(snap: SnapshotRef, nodes: FactSnapshotInput["nodes"], edges: FactSnapshotInput["edges"] = []) {
    const unique = [...new Map(nodes.map((n) => [n.logical_node_id, n])).values()];
    let insertedEdges = 0;
    await this.sql.begin(async (tx) => {
      await upsertSnapshot(tx, snap);
      await writeNodes(tx, "fact_nodes", snap, unique, NODE_UPSERT);
      await tx`DELETE FROM fact_nodes WHERE repo_id = ${snap.repo_id} AND NOT (logical_node_id = ANY(${unique.map((n) => n.logical_node_id)}::text[]))`;
      await tx`DELETE FROM fact_edges WHERE from_node_id IN (SELECT logical_node_id FROM fact_nodes WHERE repo_id = ${snap.repo_id})`;
      await tx`DELETE FROM fact_snapshots WHERE repo_id = ${snap.repo_id} AND snapshot_id <> ${snap.snapshot_id}`;
      insertedEdges = await writeEdges(tx, "fact_edges", edges);
    });
    this.invalidateWatermarkCache();
    return { nodes: nodes.length, edges: insertedEdges };
  }

  getWatermark(): Promise<OverlayCursor | null> { return this.cached("wm", () => this.getWatermarkUncached()); }
  private async getWatermarkUncached(): Promise<OverlayCursor | null> {
    const rows = (await this.sql`SELECT overlay_epoch_uuid::text AS ep, synced_logical_seq FROM fact_snapshots WHERE overlay_epoch_uuid IS NOT NULL ORDER BY synced_logical_seq DESC, snapshot_id ASC LIMIT 1`) as Array<{ ep: string; synced_logical_seq: string | number }>;
    return rows.length === 0 ? null : { overlay_epoch_uuid: rows[0]!.ep, logical_seq: Number(rows[0]!.synced_logical_seq) };
  }

  verifyWatermark(expectedCursor: OverlayCursor, expectedClosures?: Readonly<Record<string, string>>, opts: { maxOverlaySeq?: number; repoSeqs?: ReadonlyMap<string, number> } = {}) {
    const key = `v:${canonicalJson({ c: expectedCursor, e: expectedClosures ?? null, m: opts.maxOverlaySeq ?? null, r: opts.repoSeqs ? [...opts.repoSeqs.entries()].sort(([a], [b]) => cmpCodeUnit(a, b)) : null })}`;
    return this.cached(key, () => this.verifyWatermarkUncached(expectedCursor, expectedClosures, opts));
  }
  private async verifyWatermarkUncached(
    expectedCursor: OverlayCursor,
    expectedClosures?: Readonly<Record<string, string>>,
    opts: { maxOverlaySeq?: number; repoSeqs?: ReadonlyMap<string, number> } = {},
  ): Promise<{ ok: true } | { ok: false; code: "FACT_INDEX_SKEW"; detail: string }> {
    const agg = (await this.sql`
      SELECT count(*)::int AS total_cnt, count(*) FILTER (WHERE overlay_epoch_uuid IS NULL)::int AS null_ep_cnt,
             count(*) FILTER (WHERE overlay_epoch_uuid IS NOT NULL AND overlay_epoch_uuid::text <> ${expectedCursor.overlay_epoch_uuid})::int AS wrong_ep_cnt,
             MIN(synced_logical_seq) AS min_seq, MAX(synced_logical_seq) AS max_seq FROM fact_snapshots
    `) as Array<{ total_cnt: number; null_ep_cnt: number; wrong_ep_cnt: number; min_seq: string | number | null; max_seq: string | number | null }>;
    const a = agg[0]!;
    const skew = (detail: string) => ({ ok: false as const, code: "FACT_INDEX_SKEW" as const, detail });
    if (Number(a.total_cnt) > 0) {
      if (Number(a.null_ep_cnt) > 0) return skew("fact_snapshots present without overlay_epoch_uuid watermark");
      if (Number(a.wrong_ep_cnt) > 0) return skew(`epoch mismatch across ${a.wrong_ep_cnt} fact_snapshots row(s)`);
      const minSeq = Number(a.min_seq ?? 0), maxSeq = Number(a.max_seq ?? 0), maxAllowed = opts.maxOverlaySeq ?? expectedCursor.logical_seq;
      if (maxSeq < expectedCursor.logical_seq) return skew(`index lag: max_synced_seq=${maxSeq} < overlay_seq=${expectedCursor.logical_seq}`);
      if (maxSeq > maxAllowed) return skew(`index ahead of overlay: max_synced_seq=${maxSeq} > overlay_seq=${maxAllowed}`);
      if (!opts.repoSeqs) {
        if (minSeq < expectedCursor.logical_seq) return skew(`index lag: min_synced_seq=${minSeq} < overlay_seq=${expectedCursor.logical_seq}`);
      } else {
        const byRepo = (await this.sql`SELECT repo_id, MIN(synced_logical_seq) AS min_seq, MAX(synced_logical_seq) AS max_seq FROM fact_snapshots GROUP BY repo_id`) as Array<{ repo_id: string; min_seq: string | number; max_seq: string | number }>;
        for (const r of byRepo) {
          const rMin = Number(r.min_seq), rMax = Number(r.max_seq), reqSeq = Math.min(opts.repoSeqs.get(r.repo_id) ?? expectedCursor.logical_seq, expectedCursor.logical_seq);
          if (rMin < rMax || rMin < reqSeq) return skew(`repo ${r.repo_id} lag: min_synced_seq=${rMin} < required=${reqSeq}`);
        }
      }
    }
    if (expectedClosures && Object.keys(expectedClosures).length > 0) {
      const rows = (await this.sql`SELECT logical_node_id, dep_closure_sha FROM fact_nodes WHERE logical_node_id = ANY(${Object.keys(expectedClosures)}::text[])`) as Array<{ logical_node_id: string; dep_closure_sha: string }>;
      const byId = new Map(rows.map((r) => [r.logical_node_id, r.dep_closure_sha]));
      for (const [id, want] of Object.entries(expectedClosures)) if (byId.get(id) !== want) return skew(`closure skew for ${id}`);
    }
    return { ok: true };
  }

  async getNode(logicalNodeId: string): Promise<FactNodeRecord | undefined> { return (await this.getNodesByIds([logicalNodeId]))[0]; }

  async getNodesByIds(ids: ReadonlyArray<string>): Promise<FactNodeRecord[]> {
    if (ids.length === 0) return [];
    const rows = (await this.sql`SELECT logical_node_id, snapshot_id, repo_id, git_commit_sha, file_path, symbol_name, dep_closure_sha, ir_schema_version, canonical_sha256, summary_text, handles_json, embedding FROM fact_nodes WHERE logical_node_id = ANY(${[...new Set(ids)]}::text[]) ORDER BY logical_node_id ASC`) as Array<Omit<FactNodeRecord, "handles"> & { handles_json: unknown }>;
    return rows.map(mapFactRow);
  }

  async findExactIdentifierNodes(tokens: ReadonlyArray<string>, cap: number): Promise<FactNodeRecord[]> {
    const safe = [...new Set(tokens)].filter((t) => /^[a-z0-9]+$/.test(t)).slice(0, 32);
    if (safe.length === 0) return [];
    const safeCap = Number.isFinite(cap) ? Math.max(1, Math.floor(cap)) : 200;
    const candCap = 5000; // bounded GIN candidate fetch; whole-token verification happens in linear JS so camelCase prefilter hits cannot crowd out true matches
    const rows = (await this.sql`
      SELECT logical_node_id, snapshot_id, repo_id, git_commit_sha, file_path, symbol_name, dep_closure_sha, ir_schema_version, canonical_sha256, summary_text, handles_json, embedding
      FROM fact_nodes WHERE lower(symbol_name) = ANY(${safe}::text[]) OR tsv @@ to_tsquery('simple', ${safe.join(" | ")})
      ORDER BY logical_node_id COLLATE "C" ASC LIMIT ${candCap}
    `) as Array<Omit<FactNodeRecord, "handles"> & { handles_json: unknown }>;
    const scored = rows.map((r) => {
      const words = new Set(`${r.logical_node_id} ${r.symbol_name} ${r.summary_text}`.toLowerCase().split(/[^a-z0-9]+/));
      return { r, hits: safe.filter((t) => words.has(t)).length };
    }).filter((x) => x.hits > 0);
    scored.sort((x, y) => y.hits - x.hits || cmpCodeUnit(x.r.logical_node_id, y.r.logical_node_id));
    return scored.slice(0, safeCap).map((x) => mapFactRow(x.r));
  }

  /** Cosine scan over stored deterministic embeddings (bounded to 5000 candidate rows). */
  async searchSemanticVector(queryVec: ReadonlyArray<number>, cap = 20): Promise<Array<{ logical_node_id: string; score: number }>> {
    const rows = (await this.sql`SELECT logical_node_id, embedding FROM fact_nodes WHERE embedding IS NOT NULL ORDER BY logical_node_id COLLATE "C" ASC LIMIT 5000`) as Array<{ logical_node_id: string; embedding: number[] }>;
    return rows.map((r) => ({ logical_node_id: r.logical_node_id, score: cosineSimilarity(queryVec, r.embedding.map(Number)) }))
      .filter((r) => r.score > 0).sort((a, b) => b.score - a.score || cmpCodeUnit(a.logical_node_id, b.logical_node_id)).slice(0, Math.max(1, Math.floor(cap)));
  }

  /** Reciprocal-rank fusion (k=60) of lexical and deterministic-vector rankings. */
  async searchHybrid(query: string, cap = 20, k = 60): Promise<Array<{ logical_node_id: string; rrf: number }>> {
    const [lex, vec] = await Promise.all([this.searchLexical(query, cap * 2), this.searchSemanticVector(embedTextDeterministic(query), cap * 2)]);
    const score = new Map<string, number>();
    for (const list of [lex.map((h) => h.logical_node_id), vec.map((h) => h.logical_node_id)]) list.forEach((id, i) => score.set(id, (score.get(id) ?? 0) + 1 / (k + i + 1)));
    return [...score].map(([logical_node_id, rrf]) => ({ logical_node_id, rrf })).sort((a, b) => b.rrf - a.rrf || cmpCodeUnit(a.logical_node_id, b.logical_node_id)).slice(0, cap);
  }

  async searchLexical(query: string, limit = 20): Promise<FactSearchHit[]> {
    const trimmed = query.trim();
    if (!trimmed) return [];
    const expanded = splitIdentifierTokens(trimmed);
    const rows = ((await this.hasPgTrgm())
      ? await this.sql`
          SELECT logical_node_id, symbol_name, file_path, canonical_sha256, summary_text, handles_json,
                 (GREATEST(ts_rank_cd(tsv, plainto_tsquery('simple', ${expanded})), ts_rank_cd(tsv, plainto_tsquery('simple', ${trimmed}))) + GREATEST(word_similarity(${trimmed}, symbol_name), word_similarity(${trimmed}, logical_node_id)) * 0.5) AS rank_score
          FROM fact_nodes
          WHERE tsv @@ plainto_tsquery('simple', ${expanded}) OR tsv @@ plainto_tsquery('simple', ${trimmed})
             OR (${trimmed} <% symbol_name AND word_similarity(${trimmed}, symbol_name) >= 0.6)
             OR (${trimmed} <% logical_node_id AND word_similarity(${trimmed}, logical_node_id) >= 0.6)
          ORDER BY rank_score DESC, logical_node_id ASC LIMIT ${limit}`
      : await this.sql`
          SELECT logical_node_id, symbol_name, file_path, canonical_sha256, summary_text, handles_json,
                 GREATEST(ts_rank_cd(tsv, plainto_tsquery('simple', ${expanded})), ts_rank_cd(tsv, plainto_tsquery('simple', ${trimmed}))) AS rank_score
          FROM fact_nodes WHERE tsv @@ plainto_tsquery('simple', ${expanded}) OR tsv @@ plainto_tsquery('simple', ${trimmed})
          ORDER BY rank_score DESC, logical_node_id ASC LIMIT ${limit}`) as Array<{ logical_node_id: string; symbol_name: string; file_path: string; canonical_sha256: string; summary_text: string; handles_json: unknown; rank_score: number }>;
    return rows.map((r) => ({ ...r, handles: parseHandles(r.handles_json), rank_score: Number(r.rank_score) }));
  }

  async semanticNeighbors(seedIds: ReadonlyArray<string>, maxDepth = 2, cap = 1000): Promise<Array<{ node_id: string; hop: number }>> {
    return (await this.semanticNeighborsDetailed(seedIds, maxDepth, cap)).neighbors;
  }

  async semanticNeighborsDetailed(seedIds: ReadonlyArray<string>, maxDepth = 2, cap = 1000, opts: { includeLexical?: boolean } = {}): Promise<{ neighbors: Array<{ node_id: string; hop: number }>; lexical_candidates: FactLexicalCandidate[] }> {
    if (seedIds.length === 0) return { neighbors: [], lexical_candidates: [] };
    const safeDepth = Number.isFinite(maxDepth) ? Math.max(1, Math.min(8, Math.floor(maxDepth))) : 2;
    const safeCap = Number.isFinite(cap) ? Math.max(1, Math.floor(cap)) : 1000;
    const rows = (await this.sql`
      WITH RECURSIVE reach(node_id, hop) AS (
        SELECT unnest(${[...seedIds]}::text[]), 0 UNION
        SELECT CASE WHEN e.from_node_id = r.node_id THEN e.to_node_id ELSE e.from_node_id END, r.hop + 1
        FROM fact_edges e JOIN reach r ON (e.from_node_id = r.node_id OR e.to_node_id = r.node_id)
        WHERE r.hop < ${safeDepth} AND e.precision_tier <> 'LEXICAL_CANDIDATE'
      )
      SELECT node_id, MIN(hop)::int AS hop FROM reach WHERE hop > 0 AND node_id <> ALL(${[...seedIds]}::text[])
      GROUP BY node_id ORDER BY hop ASC, node_id COLLATE "C" ASC LIMIT ${safeCap}
    `) as Array<{ node_id: string; hop: number }>;
    const neighbors = rows.map((r) => ({ node_id: r.node_id, hop: Number(r.hop) }));
    if (opts.includeLexical !== true) return { neighbors, lexical_candidates: [] };
    const known = [...seedIds, ...neighbors.map((n) => n.node_id)];
    const lex = (await this.sql`
      SELECT DISTINCT CASE WHEN e.from_node_id = ANY(${known}::text[]) THEN e.to_node_id ELSE e.from_node_id END AS node_id FROM fact_edges e
      WHERE e.precision_tier = 'LEXICAL_CANDIDATE' AND (e.from_node_id = ANY(${[...seedIds]}::text[]) OR e.to_node_id = ANY(${[...seedIds]}::text[])) ORDER BY 1 LIMIT ${Math.min(safeCap, 200)}
    `) as Array<{ node_id: string }>;
    return { neighbors, lexical_candidates: lex.filter((l) => !known.includes(l.node_id)).map((l) => ({ node_id: l.node_id, precision_tier: "LEXICAL_CANDIDATE" as const })) };
  }

  /** Semantic (non-LEXICAL_CANDIDATE) edges whose endpoints both lie in `ids`; used for graph ranking. */
  async semanticEdgesAmong(ids: ReadonlyArray<string>, cap = 5000): Promise<Array<{ from: string; to: string; precision: PrecisionTier }>> {
    if (ids.length === 0) return [];
    const rows = (await this.sql`SELECT from_node_id, to_node_id, precision_tier FROM fact_edges WHERE from_node_id = ANY(${[...ids]}::text[]) AND to_node_id = ANY(${[...ids]}::text[]) AND precision_tier <> 'LEXICAL_CANDIDATE' ORDER BY from_node_id COLLATE "C", to_node_id COLLATE "C" LIMIT ${cap}`) as Array<{ from_node_id: string; to_node_id: string; precision_tier: PrecisionTier }>;
    return rows.map((r) => ({ from: r.from_node_id, to: r.to_node_id, precision: r.precision_tier }));
  }

  async semanticBlastRadius(targetNodeId: string, maxDepth = 5): Promise<string[]> {
    return (await this.semanticBlastRadiusDetailed(targetNodeId, maxDepth)).dependents.map((d) => d.node_id).sort();
  }

  async semanticBlastRadiusDetailed(targetNodeId: string, maxDepth = 5, opts: { includeLexical?: boolean } = {}): Promise<{ dependents: FactBlastDependent[]; ignored_lexical_edges: number; lexical_candidates: FactLexicalCandidate[]; cross_repo_dependents: CrossRepoDependent[] }> {
    const safeMaxDepth = Math.max(1, Math.min(64, Math.floor(maxDepth)));
    const rows = (await this.sql`
      WITH RECURSIVE impacted(node_id, depth, via_precision) AS (
        SELECT e.from_node_id, 1, e.precision_tier FROM fact_edges e WHERE e.to_node_id = ${targetNodeId} AND e.precision_tier <> 'LEXICAL_CANDIDATE' AND e.from_node_id <> ${targetNodeId}
        UNION
        SELECT e.from_node_id, i.depth + 1, e.precision_tier FROM fact_edges e JOIN impacted i ON e.to_node_id = i.node_id WHERE i.depth < ${safeMaxDepth} AND e.precision_tier <> 'LEXICAL_CANDIDATE' AND e.from_node_id <> ${targetNodeId}
      )
      SELECT DISTINCT ON (node_id) node_id, depth, via_precision FROM impacted ORDER BY node_id ASC, depth ASC, via_precision ASC
    `) as Array<{ node_id: string; depth: number; via_precision: PrecisionTier }>;
    const lex = (await this.sql`SELECT count(*)::int AS cnt FROM fact_edges WHERE to_node_id = ANY(${[targetNodeId, ...rows.map((r) => r.node_id)]}::text[]) AND precision_tier = 'LEXICAL_CANDIDATE'`) as Array<{ cnt: number }>;
    const dependents = rows.map((r) => ({ node_id: r.node_id, hop: Number(r.depth), via_precision: r.via_precision })).sort((a, b) => a.hop - b.hop || (a.node_id < b.node_id ? -1 : a.node_id > b.node_id ? 1 : 0));
    const impacted = [targetNodeId, ...dependents.map((d) => d.node_id)], lexical = opts.includeLexical === true;
    const lexRows = lexical ? (await this.sql`SELECT DISTINCT from_node_id AS node_id FROM fact_edges WHERE to_node_id = ANY(${impacted}::text[]) AND precision_tier = 'LEXICAL_CANDIDATE' AND NOT (from_node_id = ANY(${impacted}::text[])) ORDER BY 1 LIMIT 200`) as Array<{ node_id: string }> : [];
    // Step 4B: producer --IMPLEMENTS_SEAM--> boundary <--CONSUMES_BOUNDARY-- consumer, across repo_id boundaries.
    const seams = (await this.sql`SELECT to_node_id AS b, precision_tier FROM fact_edges WHERE from_node_id = ANY(${impacted}::text[]) AND edge_kind = 'IMPLEMENTS_SEAM' AND (${lexical} OR precision_tier <> 'LEXICAL_CANDIDATE')`) as Array<{ b: string; precision_tier: PrecisionTier }>;
    const seamTier = new Map<string, PrecisionTier>();
    for (const r of seams) seamTier.set(r.b, seamTier.has(r.b) ? maxPrecisionTier(seamTier.get(r.b)!, r.precision_tier) : r.precision_tier);
    const boundaries = [...new Set([...seamTier.keys(), ...(BOUNDARY_PREFIX_RE.test(targetNodeId) ? [targetNodeId] : [])])];
    const cross: CrossRepoDependent[] = boundaries.length === 0 ? [] : ((await this.sql`
      SELECT c.repo_id, e.from_node_id AS node_id, e.to_node_id AS boundary_id, e.edge_kind, e.precision_tier
      FROM fact_edges e JOIN fact_nodes c ON c.logical_node_id = e.from_node_id
      WHERE e.edge_kind = 'CONSUMES_BOUNDARY' AND e.to_node_id = ANY(${boundaries}::text[]) AND (${lexical} OR e.precision_tier <> 'LEXICAL_CANDIDATE')
        AND c.repo_id IS DISTINCT FROM (SELECT repo_id FROM fact_nodes WHERE logical_node_id = ${targetNodeId})
      ORDER BY c.repo_id COLLATE "C", e.from_node_id COLLATE "C", e.to_node_id COLLATE "C" LIMIT 500`) as CrossRepoDependent[]).map((c) => ({ ...c, precision_tier: seamTier.has(c.boundary_id) ? minPrecisionTier(c.precision_tier, seamTier.get(c.boundary_id)!) : c.precision_tier }));
    return { dependents, ignored_lexical_edges: Number(lex[0]?.cnt ?? 0), lexical_candidates: lexRows.map((r) => ({ node_id: r.node_id, precision_tier: "LEXICAL_CANDIDATE" as const })), cross_repo_dependents: cross };
  }
}
