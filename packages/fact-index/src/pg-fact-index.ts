import { SQL } from "bun";
import type { PrecisionTier } from "../../overlay/src/types.ts";

export interface FactSnapshotInput {
  snapshot_id: string;
  repo_id: string;
  git_commit_sha: string;
  tree_sha: string;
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
  edges: ReadonlyArray<{
    from_node_id: string;
    to_node_id: string;
    edge_kind: string;
    precision_tier: PrecisionTier;
  }>;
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

/**
 * Rebuildable Git-anchored Fact Index (separate Postgres DB: bp_fact_index).
 * Can be completely wiped and rebuilt from Git IR snapshots without touching bp_overlay.
 * Quarantines LEXICAL_CANDIDATE edges from semantic blast-radius queries.
 */
export class PgFactIndex {
  private readonly sql: SQL;

  constructor(connectionUrl: string) {
    this.sql = new SQL(connectionUrl);
  }

  async close(): Promise<void> {
    await this.sql.close();
  }

  /** Wipe and deterministically rebuild the entire Fact Index from immutable Git snapshots. */
  async rebuildFromSnapshots(snapshots: ReadonlyArray<FactSnapshotInput>): Promise<{ snapshots: number; nodes: number; edges: number }> {
    return await this.sql.begin(async (tx) => {
      await tx`TRUNCATE TABLE fact_edges, fact_nodes, fact_snapshots CASCADE`;
      let totalNodes = 0;
      let totalEdges = 0;

      for (const snap of snapshots) {
        await tx`
          INSERT INTO fact_snapshots (snapshot_id, repo_id, git_commit_sha, tree_sha)
          VALUES (${snap.snapshot_id}, ${snap.repo_id}, ${snap.git_commit_sha}, ${snap.tree_sha})
        `;
        for (const n of snap.nodes) {
          await tx`
            INSERT INTO fact_nodes (
              logical_node_id, snapshot_id, repo_id, git_commit_sha, file_path, symbol_name,
              dep_closure_sha, ir_schema_version, canonical_sha256, summary_text, handles_json, embedding
            )
            VALUES (
              ${n.logical_node_id}, ${snap.snapshot_id}, ${snap.repo_id}, ${snap.git_commit_sha},
              ${n.file_path}, ${n.symbol_name}, ${n.dep_closure_sha}, ${n.ir_schema_version},
              ${n.canonical_sha256}, ${n.summary_text}, ${JSON.stringify(n.handles)}::jsonb,
              ${n.embedding ?? null}
            )
          `;
          totalNodes += 1;
        }
        for (const e of snap.edges) {
          const inserted = (await tx`
            INSERT INTO fact_edges (from_node_id, to_node_id, edge_kind, precision_tier)
            VALUES (${e.from_node_id}, ${e.to_node_id}, ${e.edge_kind}, ${e.precision_tier})
            ON CONFLICT DO NOTHING
            RETURNING from_node_id
          `) as Array<{ from_node_id: string }>;
          totalEdges += inserted.length;
        }
      }
      return { snapshots: snapshots.length, nodes: totalNodes, edges: totalEdges };
    });
  }

  /** Full-text search over indexed Fact nodes (BM25-like ts_rank_cd). */
  async searchLexical(query: string, limit = 20): Promise<FactSearchHit[]> {
    const trimmed = query.trim();
    if (!trimmed) return [];
    const rows = (await this.sql`
      SELECT logical_node_id, symbol_name, file_path, canonical_sha256, summary_text,
             handles_json, ts_rank_cd(tsv, plainto_tsquery('english', ${trimmed})) AS rank_score
      FROM fact_nodes
      WHERE tsv @@ plainto_tsquery('english', ${trimmed})
      ORDER BY rank_score DESC, logical_node_id ASC
      LIMIT ${limit}
    `) as Array<{
      logical_node_id: string;
      symbol_name: string;
      file_path: string;
      canonical_sha256: string;
      summary_text: string;
      handles_json: Record<string, string>;
      rank_score: number;
    }>;
    return rows.map((r) => ({
      logical_node_id: r.logical_node_id,
      symbol_name: r.symbol_name,
      file_path: r.file_path,
      canonical_sha256: r.canonical_sha256,
      summary_text: r.summary_text,
      handles: r.handles_json,
      rank_score: Number(r.rank_score),
    }));
  }

  /**
   * Semantic blast-radius traversal.
   * Structurally FORBIDS falling back to quarantined LEXICAL_CANDIDATE edges, and uses
   * set-deduplicated UNION over (node_id, depth) — O(V * maxDepth) bounded, immune to O(2^D) diamond blowup.
   */
  async semanticBlastRadius(targetNodeId: string, maxDepth = 5): Promise<string[]> {
    const safeMaxDepth = Math.max(1, Math.min(64, Math.floor(maxDepth)));
    const rows = (await this.sql`
      WITH RECURSIVE impacted(node_id, depth) AS (
        SELECT e.from_node_id, 1
        FROM fact_edges e
        WHERE e.to_node_id = ${targetNodeId}
          AND e.precision_tier <> 'LEXICAL_CANDIDATE'
          AND e.from_node_id <> ${targetNodeId}
        UNION
        SELECT e.from_node_id, i.depth + 1
        FROM fact_edges e
        JOIN impacted i ON e.to_node_id = i.node_id
        WHERE i.depth < ${safeMaxDepth}
          AND e.precision_tier <> 'LEXICAL_CANDIDATE'
          AND e.from_node_id <> ${targetNodeId}
      )
      SELECT DISTINCT node_id FROM impacted ORDER BY node_id ASC
    `) as Array<{ node_id: string }>;
    return rows.map((r) => r.node_id);
  }
}
