import { randomBytes } from "node:crypto";
import type { SQL } from "bun";
import { createPgPool } from "../../shared/src/pg-pool.ts";
import { sanitizeUntrustedText, splitIdentifierTokens } from "../../shared/src/canonical.ts";
import type { OverlayCursor, PrecisionTier } from "../../overlay/src/types.ts";

export interface FactSnapshotInput {
  snapshot_id: string;
  repo_id: string;
  git_commit_sha: string;
  tree_sha: string;
  overlay_cursor?: OverlayCursor;
  nodes: ReadonlyArray<{
    logical_node_id: string;
    file_path: string;
    symbol_name: string;
    dep_closure_sha: string;
    ir_schema_version: string;
    canonical_sha256: string;
    summary_text: string;
    handles: Record<string, string>;
    embedding?: number[];
  }>;
  edges: ReadonlyArray<{ from_node_id: string; to_node_id: string; edge_kind: string; precision_tier: PrecisionTier }>;
}

export interface FactNodeRecord {
  logical_node_id: string;
  snapshot_id: string;
  repo_id: string;
  git_commit_sha: string;
  file_path: string;
  symbol_name: string;
  dep_closure_sha: string;
  ir_schema_version: string;
  canonical_sha256: string;
  summary_text: string;
  handles: Record<string, string>;
  embedding: number[] | null;
}

export interface FactSearchHit {
  logical_node_id: string;
  symbol_name: string;
  file_path: string;
  canonical_sha256: string;
  summary_text: string;
  handles: Record<string, string>;
  rank_score: number;
}

export interface FactBlastDependent {
  node_id: string;
  hop: number;
  via_precision: PrecisionTier;
}

const parseHandles = (v: unknown): Record<string, string> => (!v ? {} : typeof v === "string" ? JSON.parse(v) : (v as Record<string, string>));
const mapFactRow = (r: Omit<FactNodeRecord, "handles"> & { handles_json: unknown }): FactNodeRecord => ({
  ...r,
  handles: parseHandles(r.handles_json),
  embedding: r.embedding ?? null,
});

/**
 * Rebuildable Git-anchored Fact Index (separate Postgres DB: bp_fact_index).
 * Zero-blackout shadow-table atomic swap (W3E-04 / S24-01), watermark parity checks,
 * total-order tie-breaks, and LEXICAL_CANDIDATE quarantine on semantic traversal.
 */
const SIMPLE_TSV_EXPR = `to_tsvector('simple', coalesce(logical_node_id,'') || ' ' || coalesce(symbol_name,'') || ' ' || coalesce(summary_text,'') || ' ' || regexp_replace(regexp_replace(regexp_replace(coalesce(logical_node_id,'') || ' ' || coalesce(symbol_name,'') || ' ' || coalesce(summary_text,''), '([a-z0-9])([A-Z])', E'\\\\1 \\\\2', 'g'), '([A-Z]+)([A-Z][a-z])', E'\\\\1 \\\\2', 'g'), '[_:./\\\\#-]+', ' ', 'g'))`;
const sanSummary = (s: string) => sanitizeUntrustedText(s).text;
const sanMeta = (s: string) => sanitizeUntrustedText(s, { redactPii: false }).text;
const sanHandles = (h: Record<string, string>) => {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(h)) out[sanMeta(k)] = sanSummary(v);
  return out;
};

export class PgFactIndex {
  readonly sql: SQL;
  private trgmConfirmed = false;

  constructor(connectionUrl: string, poolMax?: number) {
    this.sql = createPgPool(connectionUrl, poolMax);
  }
  private async hasPgTrgm(): Promise<boolean> {
    if (this.trgmConfirmed) return true;
    const r = (await this.sql`SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_trgm') AS ok`) as Array<{ ok: boolean }>;
    if (r[0]?.ok) this.trgmConfirmed = true;
    return Boolean(r[0]?.ok);
  }
  async close(): Promise<void> {
    await this.sql.close();
  }

  async rebuildFromSnapshots(
    snapshots: ReadonlyArray<FactSnapshotInput>,
    opts: { overlayCursor?: OverlayCursor; lockTimeoutMs?: number } = {},
  ): Promise<{ snapshots: number; nodes: number; edges: number }> {
    const tag = randomBytes(4).toString("hex");
    const [sSnap, sNode, sEdge] = [`fact_snapshots_sh_${tag}`, `fact_nodes_sh_${tag}`, `fact_edges_sh_${tag}`];
    const rawLock = opts.lockTimeoutMs ?? 2000;
    const lockMs = Number.isFinite(rawLock) ? Math.max(200, Math.min(10_000, Math.floor(rawLock))) : 2000;
    let totalNodes = 0;
    let totalEdges = 0;

    try {
      await this.sql.unsafe(`
        CREATE TABLE ${sSnap} (
          snapshot_id text PRIMARY KEY, repo_id text NOT NULL, git_commit_sha text NOT NULL, tree_sha text NOT NULL,
          indexed_at timestamptz NOT NULL DEFAULT clock_timestamp(), overlay_epoch_uuid uuid, synced_logical_seq bigint NOT NULL DEFAULT 0
        );
        CREATE TABLE ${sNode} (
          logical_node_id text PRIMARY KEY, snapshot_id text NOT NULL REFERENCES ${sSnap}(snapshot_id) ON DELETE CASCADE,
          repo_id text NOT NULL, git_commit_sha text NOT NULL, file_path text NOT NULL, symbol_name text NOT NULL,
          dep_closure_sha text NOT NULL, ir_schema_version text NOT NULL, canonical_sha256 text NOT NULL,
          summary_text text NOT NULL, handles_json jsonb NOT NULL DEFAULT '{}'::jsonb, embedding double precision[],
          tsv tsvector GENERATED ALWAYS AS (${SIMPLE_TSV_EXPR}) STORED
        );
        CREATE TABLE ${sEdge} (
          from_node_id text NOT NULL REFERENCES ${sNode}(logical_node_id) ON DELETE CASCADE,
          to_node_id text NOT NULL, edge_kind text NOT NULL,
          precision_tier text NOT NULL CHECK (precision_tier IN ('COMPILER_EXACT','SCHEMA_VERIFIED','RUNTIME_TRACE_VERIFIED','LEXICAL_CANDIDATE')),
          PRIMARY KEY (from_node_id, to_node_id, edge_kind, precision_tier)
        );
      `);

      for (const snap of snapshots) {
        const cur = snap.overlay_cursor ?? opts.overlayCursor;
        await this.sql.unsafe(
          `INSERT INTO ${sSnap} (snapshot_id, repo_id, git_commit_sha, tree_sha, overlay_epoch_uuid, synced_logical_seq) VALUES ($1,$2,$3,$4,$5::uuid,$6)`,
          [snap.snapshot_id, snap.repo_id, snap.git_commit_sha, snap.tree_sha, cur?.overlay_epoch_uuid ?? null, cur?.logical_seq ?? 0],
        );
        for (const n of snap.nodes) {
          await this.sql.unsafe(
            `INSERT INTO ${sNode} (logical_node_id, snapshot_id, repo_id, git_commit_sha, file_path, symbol_name, dep_closure_sha, ir_schema_version, canonical_sha256, summary_text, handles_json, embedding)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12)`,
            [n.logical_node_id, snap.snapshot_id, snap.repo_id, snap.git_commit_sha, sanMeta(n.file_path), sanMeta(n.symbol_name), n.dep_closure_sha, n.ir_schema_version, n.canonical_sha256, sanSummary(n.summary_text), JSON.stringify(sanHandles(n.handles)), n.embedding ?? null],
          );
          totalNodes++;
        }
        for (const e of snap.edges) {
          const ins = (await this.sql.unsafe(
            `INSERT INTO ${sEdge} (from_node_id, to_node_id, edge_kind, precision_tier) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING RETURNING from_node_id`,
            [e.from_node_id, e.to_node_id, e.edge_kind, e.precision_tier],
          )) as Array<{ from_node_id: string }>;
          totalEdges += ins.length;
        }
      }

      const trgm = await this.hasPgTrgm();
      await this.sql.unsafe(`
        CREATE INDEX idx_fact_snapshots_watermark_${tag} ON ${sSnap} (overlay_epoch_uuid, synced_logical_seq DESC);
        CREATE INDEX idx_fact_nodes_tsv_${tag} ON ${sNode} USING GIN (tsv);
        ${trgm ? `CREATE INDEX idx_fact_nodes_symbol_trgm_${tag} ON ${sNode} USING GIN (symbol_name gin_trgm_ops);
        CREATE INDEX idx_fact_nodes_id_trgm_${tag} ON ${sNode} USING GIN (logical_node_id gin_trgm_ops);` : ""}
        CREATE INDEX idx_fact_nodes_closure_${tag} ON ${sNode} (dep_closure_sha);
        CREATE INDEX idx_fact_nodes_snapshot_${tag} ON ${sNode} (snapshot_id);
        CREATE INDEX idx_fact_edges_to_${tag} ON ${sEdge} (to_node_id, precision_tier);
      `);

      await this.sql.begin(async (tx) => {
        await tx.unsafe(`SET LOCAL lock_timeout = '${lockMs}ms'`);
        await tx.unsafe(`DROP TABLE IF EXISTS fact_edges, fact_nodes, fact_snapshots CASCADE`);
        await tx.unsafe(`
          ALTER TABLE ${sSnap} RENAME TO fact_snapshots;
          ALTER TABLE ${sNode} RENAME TO fact_nodes;
          ALTER TABLE ${sEdge} RENAME TO fact_edges;
          ALTER INDEX idx_fact_snapshots_watermark_${tag} RENAME TO idx_fact_snapshots_watermark;
          ALTER INDEX idx_fact_nodes_tsv_${tag} RENAME TO idx_fact_nodes_tsv;
          ${trgm ? `ALTER INDEX idx_fact_nodes_symbol_trgm_${tag} RENAME TO idx_fact_nodes_symbol_trgm;
          ALTER INDEX idx_fact_nodes_id_trgm_${tag} RENAME TO idx_fact_nodes_id_trgm;` : ""}
          ALTER INDEX idx_fact_nodes_closure_${tag} RENAME TO idx_fact_nodes_closure;
          ALTER INDEX idx_fact_nodes_snapshot_${tag} RENAME TO idx_fact_nodes_snapshot;
          ALTER INDEX idx_fact_edges_to_${tag} RENAME TO idx_fact_edges_to;
        `);
      });
      return { snapshots: snapshots.length, nodes: totalNodes, edges: totalEdges };
    } catch (err) {
      await this.sql.unsafe(`DROP TABLE IF EXISTS ${sEdge}, ${sNode}, ${sSnap} CASCADE`).catch(() => {});
      throw err;
    }
  }

  async upsertNode(
    snap: { snapshot_id: string; repo_id: string; git_commit_sha: string; tree_sha: string; overlay_cursor?: OverlayCursor },
    node: FactSnapshotInput["nodes"][number],
    edges: FactSnapshotInput["edges"] = [],
  ): Promise<void> {
    await this.sql.begin(async (tx) => {
      await tx`
        INSERT INTO fact_snapshots (snapshot_id, repo_id, git_commit_sha, tree_sha, overlay_epoch_uuid, synced_logical_seq)
        VALUES (${snap.snapshot_id}, ${snap.repo_id}, ${snap.git_commit_sha}, ${snap.tree_sha},
                ${snap.overlay_cursor?.overlay_epoch_uuid ?? null}::uuid, ${snap.overlay_cursor?.logical_seq ?? 0})
        ON CONFLICT (snapshot_id) DO UPDATE SET
          overlay_epoch_uuid = COALESCE(EXCLUDED.overlay_epoch_uuid, fact_snapshots.overlay_epoch_uuid),
          synced_logical_seq = CASE
            WHEN EXCLUDED.overlay_epoch_uuid IS NOT NULL AND fact_snapshots.overlay_epoch_uuid IS DISTINCT FROM EXCLUDED.overlay_epoch_uuid
              THEN EXCLUDED.synced_logical_seq
            ELSE GREATEST(fact_snapshots.synced_logical_seq, EXCLUDED.synced_logical_seq)
          END
      `;
      await tx`
        INSERT INTO fact_nodes (logical_node_id, snapshot_id, repo_id, git_commit_sha, file_path, symbol_name, dep_closure_sha, ir_schema_version, canonical_sha256, summary_text, handles_json, embedding)
        VALUES (${node.logical_node_id}, ${snap.snapshot_id}, ${snap.repo_id}, ${snap.git_commit_sha}, ${sanMeta(node.file_path)}, ${sanMeta(node.symbol_name)},
                ${node.dep_closure_sha}, ${node.ir_schema_version}, ${node.canonical_sha256}, ${sanSummary(node.summary_text)}, ${JSON.stringify(sanHandles(node.handles))}::jsonb, ${node.embedding ?? null})
        ON CONFLICT (logical_node_id) DO UPDATE SET
          snapshot_id = EXCLUDED.snapshot_id, repo_id = EXCLUDED.repo_id, git_commit_sha = EXCLUDED.git_commit_sha, file_path = EXCLUDED.file_path,
          symbol_name = EXCLUDED.symbol_name, dep_closure_sha = EXCLUDED.dep_closure_sha, ir_schema_version = EXCLUDED.ir_schema_version,
          canonical_sha256 = EXCLUDED.canonical_sha256, summary_text = EXCLUDED.summary_text, handles_json = EXCLUDED.handles_json, embedding = EXCLUDED.embedding
      `;
      for (const e of edges) {
        await tx`INSERT INTO fact_edges (from_node_id, to_node_id, edge_kind, precision_tier)
                 VALUES (${e.from_node_id}, ${e.to_node_id}, ${e.edge_kind}, ${e.precision_tier}) ON CONFLICT DO NOTHING`;
      }
    });
  }

  async upsertSnapshotBatch(
    snap: { snapshot_id: string; repo_id: string; git_commit_sha: string; tree_sha: string; overlay_cursor?: OverlayCursor },
    nodes: FactSnapshotInput["nodes"],
    edges: FactSnapshotInput["edges"] = [],
  ): Promise<{ nodes: number; edges: number }> {
    let insertedEdges = 0;
    await this.sql.begin(async (tx) => {
      await tx`
        INSERT INTO fact_snapshots (snapshot_id, repo_id, git_commit_sha, tree_sha, overlay_epoch_uuid, synced_logical_seq)
        VALUES (${snap.snapshot_id}, ${snap.repo_id}, ${snap.git_commit_sha}, ${snap.tree_sha},
                ${snap.overlay_cursor?.overlay_epoch_uuid ?? null}::uuid, ${snap.overlay_cursor?.logical_seq ?? 0})
        ON CONFLICT (snapshot_id) DO UPDATE SET
          overlay_epoch_uuid = COALESCE(EXCLUDED.overlay_epoch_uuid, fact_snapshots.overlay_epoch_uuid),
          synced_logical_seq = CASE
            WHEN EXCLUDED.overlay_epoch_uuid IS NOT NULL AND fact_snapshots.overlay_epoch_uuid IS DISTINCT FROM EXCLUDED.overlay_epoch_uuid
              THEN EXCLUDED.synced_logical_seq
            ELSE GREATEST(fact_snapshots.synced_logical_seq, EXCLUDED.synced_logical_seq)
          END
      `;
      for (const node of nodes) {
        await tx`
          INSERT INTO fact_nodes (logical_node_id, snapshot_id, repo_id, git_commit_sha, file_path, symbol_name, dep_closure_sha, ir_schema_version, canonical_sha256, summary_text, handles_json, embedding)
          VALUES (${node.logical_node_id}, ${snap.snapshot_id}, ${snap.repo_id}, ${snap.git_commit_sha}, ${sanMeta(node.file_path)}, ${sanMeta(node.symbol_name)},
                  ${node.dep_closure_sha}, ${node.ir_schema_version}, ${node.canonical_sha256}, ${sanSummary(node.summary_text)}, ${JSON.stringify(sanHandles(node.handles))}::jsonb, ${node.embedding ?? null})
          ON CONFLICT (logical_node_id) DO UPDATE SET
            snapshot_id = EXCLUDED.snapshot_id, repo_id = EXCLUDED.repo_id, git_commit_sha = EXCLUDED.git_commit_sha, file_path = EXCLUDED.file_path,
            symbol_name = EXCLUDED.symbol_name, dep_closure_sha = EXCLUDED.dep_closure_sha, ir_schema_version = EXCLUDED.ir_schema_version,
            canonical_sha256 = EXCLUDED.canonical_sha256, summary_text = EXCLUDED.summary_text, handles_json = EXCLUDED.handles_json, embedding = EXCLUDED.embedding
        `;
      }
      const keepIds = nodes.map((n) => n.logical_node_id);
      await tx`DELETE FROM fact_nodes WHERE repo_id = ${snap.repo_id} AND NOT (logical_node_id = ANY(${keepIds}::text[]))`;
      await tx`DELETE FROM fact_edges WHERE from_node_id IN (SELECT logical_node_id FROM fact_nodes WHERE repo_id = ${snap.repo_id})`;
      await tx`DELETE FROM fact_snapshots WHERE repo_id = ${snap.repo_id} AND snapshot_id <> ${snap.snapshot_id}`;
      for (const e of edges) {
        const ins = (await tx`INSERT INTO fact_edges (from_node_id, to_node_id, edge_kind, precision_tier)
                 VALUES (${e.from_node_id}, ${e.to_node_id}, ${e.edge_kind}, ${e.precision_tier}) ON CONFLICT DO NOTHING RETURNING from_node_id`) as Array<{ from_node_id: string }>;
        insertedEdges += ins.length;
      }
    });
    return { nodes: nodes.length, edges: insertedEdges };
  }

  async getWatermark(): Promise<OverlayCursor | null> {
    const rows = (await this.sql`
      SELECT overlay_epoch_uuid::text AS ep, synced_logical_seq FROM fact_snapshots
      WHERE overlay_epoch_uuid IS NOT NULL ORDER BY synced_logical_seq DESC, snapshot_id ASC LIMIT 1
    `) as Array<{ ep: string; synced_logical_seq: string | number }>;
    return rows.length === 0 ? null : { overlay_epoch_uuid: rows[0]!.ep, logical_seq: Number(rows[0]!.synced_logical_seq) };
  }

  async verifyWatermark(
    expectedCursor: OverlayCursor,
    expectedClosures?: Readonly<Record<string, string>>,
    opts: { maxOverlaySeq?: number; repoSeqs?: ReadonlyMap<string, number> } = {},
  ): Promise<{ ok: true } | { ok: false; code: "FACT_INDEX_SKEW"; detail: string }> {
    const agg = (await this.sql`
      SELECT
        count(*)::int AS total_cnt,
        count(*) FILTER (WHERE overlay_epoch_uuid IS NULL)::int AS null_ep_cnt,
        count(*) FILTER (WHERE overlay_epoch_uuid IS NOT NULL AND overlay_epoch_uuid::text <> ${expectedCursor.overlay_epoch_uuid})::int AS wrong_ep_cnt,
        MIN(synced_logical_seq) AS min_seq,
        MAX(synced_logical_seq) AS max_seq
      FROM fact_snapshots
    `) as Array<{ total_cnt: number; null_ep_cnt: number; wrong_ep_cnt: number; min_seq: string | number | null; max_seq: string | number | null }>;
    const a = agg[0]!;
    if (Number(a.total_cnt) > 0) {
      if (Number(a.null_ep_cnt) > 0) return { ok: false, code: "FACT_INDEX_SKEW", detail: "fact_snapshots present without overlay_epoch_uuid watermark" };
      if (Number(a.wrong_ep_cnt) > 0) return { ok: false, code: "FACT_INDEX_SKEW", detail: `epoch mismatch across ${a.wrong_ep_cnt} fact_snapshots row(s)` };
      const minSeq = Number(a.min_seq ?? 0), maxSeq = Number(a.max_seq ?? 0), maxAllowed = opts.maxOverlaySeq ?? expectedCursor.logical_seq;
      if (maxSeq < expectedCursor.logical_seq) return { ok: false, code: "FACT_INDEX_SKEW", detail: `index lag: max_synced_seq=${maxSeq} < overlay_seq=${expectedCursor.logical_seq}` };
      if (maxSeq > maxAllowed) return { ok: false, code: "FACT_INDEX_SKEW", detail: `index ahead of overlay: max_synced_seq=${maxSeq} > overlay_seq=${maxAllowed}` };
      if (!opts.repoSeqs) {
        if (minSeq < expectedCursor.logical_seq) return { ok: false, code: "FACT_INDEX_SKEW", detail: `index lag: min_synced_seq=${minSeq} < overlay_seq=${expectedCursor.logical_seq}` };
      } else {
        const byRepo = (await this.sql`SELECT repo_id, MIN(synced_logical_seq) AS min_seq, MAX(synced_logical_seq) AS max_seq FROM fact_snapshots GROUP BY repo_id`) as Array<{ repo_id: string; min_seq: string | number; max_seq: string | number }>;
        for (const r of byRepo) {
          const rMin = Number(r.min_seq), rMax = Number(r.max_seq);
          const reqSeq = Math.min(opts.repoSeqs.get(r.repo_id) ?? expectedCursor.logical_seq, expectedCursor.logical_seq);
          if (rMin < rMax || rMin < reqSeq) return { ok: false, code: "FACT_INDEX_SKEW", detail: `repo ${r.repo_id} lag: min_synced_seq=${rMin} < required=${reqSeq}` };
        }
      }
    }
    if (expectedClosures && Object.keys(expectedClosures).length > 0) {
      const rows = (await this.sql`SELECT logical_node_id, dep_closure_sha FROM fact_nodes WHERE logical_node_id = ANY(${Object.keys(expectedClosures)}::text[])`) as Array<{
        logical_node_id: string; dep_closure_sha: string;
      }>;
      const byId = new Map(rows.map((r) => [r.logical_node_id, r.dep_closure_sha]));
      for (const [id, want] of Object.entries(expectedClosures)) {
        if (byId.get(id) !== want) return { ok: false, code: "FACT_INDEX_SKEW", detail: `closure skew for ${id}` };
      }
    }
    return { ok: true };
  }

  async getNode(logicalNodeId: string): Promise<FactNodeRecord | undefined> {
    const rows = (await this.sql`
      SELECT logical_node_id, snapshot_id, repo_id, git_commit_sha, file_path, symbol_name, dep_closure_sha, ir_schema_version, canonical_sha256, summary_text, handles_json, embedding
      FROM fact_nodes WHERE logical_node_id = ${logicalNodeId}
    `) as Array<Omit<FactNodeRecord, "handles"> & { handles_json: unknown }>;
    return rows.length === 0 ? undefined : mapFactRow(rows[0]!);
  }

  async listAllNodes(): Promise<FactNodeRecord[]> {
    const rows = (await this.sql`
      SELECT logical_node_id, snapshot_id, repo_id, git_commit_sha, file_path, symbol_name, dep_closure_sha, ir_schema_version, canonical_sha256, summary_text, handles_json, embedding
      FROM fact_nodes ORDER BY logical_node_id ASC
    `) as Array<Omit<FactNodeRecord, "handles"> & { handles_json: unknown }>;
    return rows.map(mapFactRow);
  }

  async searchLexical(query: string, limit = 20): Promise<FactSearchHit[]> {
    const trimmed = query.trim();
    if (!trimmed) return [];
    const expanded = splitIdentifierTokens(trimmed);
    const trgm = await this.hasPgTrgm();
    const rows = (trgm
      ? await this.sql`
          SELECT logical_node_id, symbol_name, file_path, canonical_sha256, summary_text, handles_json,
                 (GREATEST(ts_rank_cd(tsv, plainto_tsquery('simple', ${expanded})), ts_rank_cd(tsv, plainto_tsquery('simple', ${trimmed})))
                  + GREATEST(word_similarity(${trimmed}, symbol_name), word_similarity(${trimmed}, logical_node_id)) * 0.5) AS rank_score
          FROM fact_nodes
          WHERE tsv @@ plainto_tsquery('simple', ${expanded})
             OR tsv @@ plainto_tsquery('simple', ${trimmed})
             OR (${trimmed} <% symbol_name AND word_similarity(${trimmed}, symbol_name) >= 0.6)
             OR (${trimmed} <% logical_node_id AND word_similarity(${trimmed}, logical_node_id) >= 0.6)
          ORDER BY rank_score DESC, logical_node_id ASC LIMIT ${limit}
        `
      : await this.sql`
          SELECT logical_node_id, symbol_name, file_path, canonical_sha256, summary_text, handles_json,
                 GREATEST(ts_rank_cd(tsv, plainto_tsquery('simple', ${expanded})), ts_rank_cd(tsv, plainto_tsquery('simple', ${trimmed}))) AS rank_score
          FROM fact_nodes
          WHERE tsv @@ plainto_tsquery('simple', ${expanded}) OR tsv @@ plainto_tsquery('simple', ${trimmed})
          ORDER BY rank_score DESC, logical_node_id ASC LIMIT ${limit}
        `) as Array<{ logical_node_id: string; symbol_name: string; file_path: string; canonical_sha256: string; summary_text: string; handles_json: unknown; rank_score: number }>;
    return rows.map((r) => ({ ...r, handles: parseHandles(r.handles_json), rank_score: Number(r.rank_score) }));
  }

  async semanticNeighbors(seedIds: ReadonlyArray<string>, maxDepth = 2): Promise<Array<{ node_id: string; hop: number }>> {
    if (seedIds.length === 0) return [];
    const safeDepth = Math.max(1, Math.min(8, Math.floor(maxDepth)));
    const rows = (await this.sql`
      WITH RECURSIVE reach(node_id, hop) AS (
        SELECT unnest(${[...seedIds]}::text[]), 0
        UNION
        SELECT CASE WHEN e.from_node_id = r.node_id THEN e.to_node_id ELSE e.from_node_id END, r.hop + 1
        FROM fact_edges e JOIN reach r ON (e.from_node_id = r.node_id OR e.to_node_id = r.node_id)
        WHERE r.hop < ${safeDepth} AND e.precision_tier <> 'LEXICAL_CANDIDATE'
      )
      SELECT node_id, MIN(hop)::int AS hop FROM reach WHERE hop > 0 AND node_id <> ALL(${[...seedIds]}::text[])
      GROUP BY node_id ORDER BY hop ASC, node_id ASC
    `) as Array<{ node_id: string; hop: number }>;
    return rows.map((r) => ({ node_id: r.node_id, hop: Number(r.hop) }));
  }

  async semanticBlastRadius(targetNodeId: string, maxDepth = 5): Promise<string[]> {
    return (await this.semanticBlastRadiusDetailed(targetNodeId, maxDepth)).dependents.map((d) => d.node_id).sort();
  }

  async semanticBlastRadiusDetailed(targetNodeId: string, maxDepth = 5): Promise<{ dependents: FactBlastDependent[]; ignored_lexical_edges: number }> {
    const safeMaxDepth = Math.max(1, Math.min(64, Math.floor(maxDepth)));
    const rows = (await this.sql`
      WITH RECURSIVE impacted(node_id, depth, via_precision) AS (
        SELECT e.from_node_id, 1, e.precision_tier FROM fact_edges e
        WHERE e.to_node_id = ${targetNodeId} AND e.precision_tier <> 'LEXICAL_CANDIDATE' AND e.from_node_id <> ${targetNodeId}
        UNION
        SELECT e.from_node_id, i.depth + 1, e.precision_tier FROM fact_edges e JOIN impacted i ON e.to_node_id = i.node_id
        WHERE i.depth < ${safeMaxDepth} AND e.precision_tier <> 'LEXICAL_CANDIDATE' AND e.from_node_id <> ${targetNodeId}
      )
      SELECT DISTINCT ON (node_id) node_id, depth, via_precision FROM impacted ORDER BY node_id ASC, depth ASC, via_precision ASC
    `) as Array<{ node_id: string; depth: number; via_precision: PrecisionTier }>;
    const lex = (await this.sql`
      SELECT count(*)::int AS cnt FROM fact_edges
      WHERE to_node_id = ANY(${[targetNodeId, ...rows.map((r) => r.node_id)]}::text[]) AND precision_tier = 'LEXICAL_CANDIDATE'
    `) as Array<{ cnt: number }>;
    const dependents = rows
      .map((r) => ({ node_id: r.node_id, hop: Number(r.depth), via_precision: r.via_precision }))
      .sort((a, b) => a.hop - b.hop || (a.node_id < b.node_id ? -1 : a.node_id > b.node_id ? 1 : 0));
    return { dependents, ignored_lexical_edges: Number(lex[0]?.cnt ?? 0) };
  }
}
