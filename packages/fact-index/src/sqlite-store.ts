import { Database } from "bun:sqlite";
import { cmpCodeUnit } from "../../shared/src/canonical.ts";
import { cosineSimilarity, embedTextDeterministic } from "./embedding.ts";
import { minPrecisionTier, maxPrecisionTier } from "./pg-fact-index.ts";
import type { CrossRepoDependent, FactSnapshotInput } from "./pg-fact-index.ts";

/** Zero-setup embedded stores (bun:sqlite, WAL, FK on). All SQL is parameterised; no PG tables are created. */
const open = (path: string): Database => { const db = new Database(path, { create: true }); db.run("PRAGMA journal_mode = WAL"); db.run("PRAGMA foreign_keys = ON"); return db; };
const BOUNDARY_RE = /^(db|http|event|rpc|gql|env|ext):/;

export class SqliteFactIndex {
  readonly db: Database;
  constructor(path = ":memory:") {
    this.db = open(path);
    this.db.run(`CREATE TABLE IF NOT EXISTS sfi_nodes (logical_node_id TEXT PRIMARY KEY, repo_id TEXT NOT NULL, file_path TEXT NOT NULL, symbol_name TEXT NOT NULL, dep_closure_sha TEXT NOT NULL, canonical_sha256 TEXT NOT NULL, summary_text TEXT NOT NULL, embedding TEXT NOT NULL)`);
    this.db.run(`CREATE TABLE IF NOT EXISTS sfi_edges (from_node_id TEXT NOT NULL, to_node_id TEXT NOT NULL, edge_kind TEXT NOT NULL, precision_tier TEXT NOT NULL CHECK (precision_tier IN ('COMPILER_EXACT','SCHEMA_VERIFIED','RUNTIME_TRACE_VERIFIED','LEXICAL_CANDIDATE')), PRIMARY KEY (from_node_id, to_node_id, edge_kind, precision_tier))`);
    this.db.run(`CREATE TABLE IF NOT EXISTS sfi_snapshots (snapshot_id TEXT PRIMARY KEY, repo_id TEXT NOT NULL, overlay_epoch_uuid TEXT, synced_logical_seq INTEGER NOT NULL DEFAULT 0)`);
    this.db.run("CREATE INDEX IF NOT EXISTS sfi_edges_to ON sfi_edges (to_node_id, precision_tier)");
  }
  close(): void { this.db.close(); }

  upsertSnapshotBatch(snap: Pick<FactSnapshotInput, "snapshot_id" | "repo_id" | "overlay_cursor">, nodes: FactSnapshotInput["nodes"], edges: FactSnapshotInput["edges"] = []): { nodes: number; edges: number } {
    this.db.transaction(() => {
      this.db.query("DELETE FROM sfi_edges WHERE from_node_id IN (SELECT logical_node_id FROM sfi_nodes WHERE repo_id = ?)").run(snap.repo_id);
      this.db.query("DELETE FROM sfi_nodes WHERE repo_id = ?").run(snap.repo_id);
      this.db.query("DELETE FROM sfi_snapshots WHERE repo_id = ?").run(snap.repo_id);
      this.db.query("INSERT INTO sfi_snapshots VALUES (?, ?, ?, ?)").run(snap.snapshot_id, snap.repo_id, snap.overlay_cursor?.overlay_epoch_uuid ?? null, snap.overlay_cursor?.logical_seq ?? 0);
      const ins = this.db.query("INSERT OR REPLACE INTO sfi_nodes VALUES (?, ?, ?, ?, ?, ?, ?, ?)");
      for (const n of nodes) ins.run(n.logical_node_id, snap.repo_id, n.file_path, n.symbol_name, n.dep_closure_sha, n.canonical_sha256, n.summary_text, JSON.stringify(n.embedding ?? embedTextDeterministic(`${n.symbol_name} ${n.summary_text}`)));
      const e = this.db.query("INSERT OR IGNORE INTO sfi_edges VALUES (?, ?, ?, ?)");
      for (const x of edges) e.run(x.from_node_id, x.to_node_id, x.edge_kind, x.precision_tier);
    })();
    return { nodes: nodes.length, edges: edges.length };
  }

  getNode(id: string) { return this.db.query("SELECT logical_node_id, repo_id, file_path, symbol_name, dep_closure_sha, canonical_sha256, summary_text FROM sfi_nodes WHERE logical_node_id = ?").get(id) as Record<string, string> | null; }

  getWatermark(): { overlay_epoch_uuid: string; logical_seq: number } | null {
    const r = this.db.query("SELECT overlay_epoch_uuid AS ep, synced_logical_seq AS seq FROM sfi_snapshots WHERE overlay_epoch_uuid IS NOT NULL ORDER BY synced_logical_seq DESC, snapshot_id ASC LIMIT 1").get() as { ep: string; seq: number } | null;
    return r ? { overlay_epoch_uuid: r.ep, logical_seq: r.seq } : null;
  }

  verifyWatermark(expected: { overlay_epoch_uuid: string; logical_seq: number }): { ok: true } | { ok: false; code: "FACT_INDEX_SKEW"; detail: string } {
    const bad = this.db.query("SELECT count(*) AS c FROM sfi_snapshots WHERE overlay_epoch_uuid IS NOT ? OR synced_logical_seq < ?").get(expected.overlay_epoch_uuid, expected.logical_seq) as { c: number };
    return bad.c > 0 ? { ok: false, code: "FACT_INDEX_SKEW", detail: `${bad.c} snapshot(s) behind or on another epoch` } : { ok: true };
  }

  searchLexical(query: string, limit = 20): Array<{ logical_node_id: string; rank_score: number }> {
    const toks = [...new Set(query.replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean))].slice(0, 16);
    const rows = this.db.query("SELECT logical_node_id, lower(logical_node_id || ' ' || symbol_name || ' ' || summary_text) AS t FROM sfi_nodes").all() as Array<{ logical_node_id: string; t: string }>;
    return rows.map((r) => ({ logical_node_id: r.logical_node_id, rank_score: toks.filter((t) => r.t.includes(t)).length })).filter((r) => r.rank_score > 0)
      .sort((a, b) => b.rank_score - a.rank_score || cmpCodeUnit(a.logical_node_id, b.logical_node_id)).slice(0, limit);
  }

  searchSemanticVector(queryVec: ReadonlyArray<number>, cap = 20): Array<{ logical_node_id: string; score: number }> {
    return (this.db.query("SELECT logical_node_id, embedding FROM sfi_nodes").all() as Array<{ logical_node_id: string; embedding: string }>)
      .map((r) => ({ logical_node_id: r.logical_node_id, score: cosineSimilarity(queryVec, JSON.parse(r.embedding)) })).filter((r) => r.score > 0)
      .sort((a, b) => b.score - a.score || cmpCodeUnit(a.logical_node_id, b.logical_node_id)).slice(0, cap);
  }

  semanticBlastRadiusDetailed(target: string, maxDepth = 5, opts: { includeLexical?: boolean } = {}) {
    const depth = Math.max(1, Math.min(64, Math.floor(maxDepth))), lexical = opts.includeLexical === true ? 1 : 0;
    const deps = this.db.query(`WITH RECURSIVE imp(node_id, depth) AS (
        SELECT from_node_id, 1 FROM sfi_edges WHERE to_node_id = ?1 AND precision_tier <> 'LEXICAL_CANDIDATE' AND from_node_id <> ?1
        UNION SELECT e.from_node_id, i.depth + 1 FROM sfi_edges e JOIN imp i ON e.to_node_id = i.node_id WHERE i.depth < ?2 AND e.precision_tier <> 'LEXICAL_CANDIDATE' AND e.from_node_id <> ?1)
      SELECT node_id, MIN(depth) AS hop FROM imp GROUP BY node_id ORDER BY hop, node_id`).all(target, depth) as Array<{ node_id: string; hop: number }>;
    const impacted = [target, ...deps.map((d) => d.node_id)], marks = impacted.map(() => "?").join(",");
    const lexical_candidates = lexical ? (this.db.query(`SELECT DISTINCT from_node_id AS node_id FROM sfi_edges WHERE precision_tier = 'LEXICAL_CANDIDATE' AND to_node_id IN (${marks}) AND from_node_id NOT IN (${marks}) ORDER BY 1 LIMIT 200`).all(...impacted, ...impacted) as Array<{ node_id: string }>).map((r) => ({ node_id: r.node_id, precision_tier: "LEXICAL_CANDIDATE" as const })) : [];
    const seamTier = new Map<string, string>();
    for (const r of this.db.query(`SELECT to_node_id AS b, precision_tier AS t FROM sfi_edges WHERE edge_kind = 'IMPLEMENTS_SEAM' AND (?1 = 1 OR precision_tier <> 'LEXICAL_CANDIDATE') AND from_node_id IN (${impacted.map((_, i) => `?${i + 2}`).join(",")})`).all(lexical, ...impacted) as Array<{ b: string; t: string }>) seamTier.set(r.b, seamTier.has(r.b) ? maxPrecisionTier(seamTier.get(r.b)!, r.t) : r.t);
    const bounds = [...new Set([...seamTier.keys(), ...(BOUNDARY_RE.test(target) ? [target] : [])])];
    const cross_repo_dependents: CrossRepoDependent[] = bounds.length === 0 ? [] : (this.db.query(`SELECT c.repo_id, e.from_node_id AS node_id, e.to_node_id AS boundary_id, e.edge_kind, e.precision_tier FROM sfi_edges e JOIN sfi_nodes c ON c.logical_node_id = e.from_node_id
      WHERE e.edge_kind = 'CONSUMES_BOUNDARY' AND e.to_node_id IN (${bounds.map(() => "?").join(",")}) AND (? = 1 OR e.precision_tier <> 'LEXICAL_CANDIDATE') AND c.repo_id IS NOT COALESCE((SELECT repo_id FROM sfi_nodes WHERE logical_node_id = ?), '')
      ORDER BY c.repo_id, e.from_node_id LIMIT 500`).all(...bounds, lexical, target) as CrossRepoDependent[]).map((c) => ({ ...c, precision_tier: seamTier.has(c.boundary_id) ? minPrecisionTier(c.precision_tier, seamTier.get(c.boundary_id)!) as CrossRepoDependent["precision_tier"] : c.precision_tier }));
    return { dependents: deps.map((d) => ({ node_id: d.node_id, hop: d.hop })), lexical_candidates, cross_repo_dependents };
  }
}

/** Embedded overlay with pointer nodes and boundary-scoped taint (same semantics as PgOverlayStore.taintBoundaryDependents). */
export class SqliteOverlayStore {
  readonly db: Database;
  constructor(path = ":memory:") {
    this.db = open(path);
    this.db.run(`CREATE TABLE IF NOT EXISTS sov_nodes (logical_node_id TEXT PRIMARY KEY, repo_id TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'FRESH', drift_flags TEXT NOT NULL DEFAULT '', canonical_sha256 TEXT NOT NULL, seq INTEGER NOT NULL)`);
    this.db.run(`CREATE TABLE IF NOT EXISTS sov_edges (from_node_id TEXT NOT NULL REFERENCES sov_nodes(logical_node_id), to_node_id TEXT NOT NULL REFERENCES sov_nodes(logical_node_id), PRIMARY KEY (from_node_id, to_node_id))`);
    this.db.run(`CREATE TABLE IF NOT EXISTS sov_events (seq INTEGER PRIMARY KEY, kind TEXT NOT NULL, subject TEXT NOT NULL, actor TEXT NOT NULL, payload TEXT NOT NULL)`);
  }
  close(): void { this.db.close(); }
  private nextSeq(): number { return ((this.db.query("SELECT COALESCE(MAX(seq), 0) AS s FROM sov_events").get() as { s: number }).s) + 1; }

  ingestNode(n: { logical_node_id: string; repo_id: string; canonical_sha256: string; deps?: ReadonlyArray<string> }, actor: string): void {
    this.db.transaction(() => {
      const seq = this.nextSeq();
      this.db.query("INSERT INTO sov_nodes (logical_node_id, repo_id, canonical_sha256, seq) VALUES (?, ?, ?, ?) ON CONFLICT(logical_node_id) DO UPDATE SET repo_id = excluded.repo_id, canonical_sha256 = excluded.canonical_sha256, seq = excluded.seq").run(n.logical_node_id, n.repo_id, n.canonical_sha256, seq);
      this.db.query("DELETE FROM sov_edges WHERE from_node_id = ?").run(n.logical_node_id);
      for (const d of n.deps ?? []) this.db.query("INSERT OR IGNORE INTO sov_edges SELECT ?1, logical_node_id FROM sov_nodes WHERE logical_node_id = ?2").run(n.logical_node_id, d);
      this.db.query("INSERT INTO sov_events VALUES (?, 'NODE_INGESTED', ?, ?, '{}')").run(seq, n.logical_node_id, actor);
    })();
  }
  getState(id: string): string | undefined { return (this.db.query("SELECT state FROM sov_nodes WHERE logical_node_id = ?").get(id) as { state: string } | null)?.state; }

  taintBoundaryDependents(boundaryId: string, p: { sourceRepoId: string; reason: string; actor: string; deployPointers?: ReadonlyArray<string> }): string[] {
    if (!BOUNDARY_RE.test(boundaryId) || !p.sourceRepoId?.trim() || !p.reason?.trim() || !p.actor?.trim()) throw new Error("INVALID_BOUNDARY_TAINT_REQUEST");
    const ptrs = JSON.stringify([...(p.deployPointers ?? [])]);
    return this.db.transaction(() => {
      const roots = (this.db.query("SELECT DISTINCT n.logical_node_id AS id FROM sov_edges e JOIN sov_nodes n ON n.logical_node_id = e.from_node_id WHERE e.to_node_id = ?1 AND (n.repo_id <> ?2 OR n.logical_node_id IN (SELECT value FROM json_each(?3)))").all(boundaryId, p.sourceRepoId, ptrs) as Array<{ id: string }>).map((r) => r.id);
      const all = (this.db.query("WITH RECURSIVE rev(id) AS (SELECT value FROM json_each(?1) UNION SELECT e.from_node_id FROM sov_edges e JOIN rev r ON e.to_node_id = r.id) SELECT id FROM rev ORDER BY id").all(JSON.stringify(roots)) as Array<{ id: string }>).map((r) => r.id);
      const seq = this.nextSeq();
      this.db.query("UPDATE sov_nodes SET state = CASE WHEN state IN ('FRESH','SUSPECTED','STALE','TAINTED_PENDING_REVERIFY') THEN 'TAINTED_PENDING_REVERIFY' ELSE state END, drift_flags = CASE WHEN state IN ('DISPUTED','PROVISIONAL_HOLD','LEASE_EXPIRED_UNVERIFIED') AND instr(drift_flags, 'BOUNDARY_CHANGED') = 0 THEN trim(drift_flags || ',BOUNDARY_CHANGED', ',') ELSE drift_flags END, seq = ?1 WHERE logical_node_id IN (SELECT value FROM json_each(?2))").run(seq, JSON.stringify(all));
      this.db.query("INSERT INTO sov_events VALUES (?, 'BOUNDARY_TAINTED', ?, ?, ?)").run(seq, boundaryId, p.actor, JSON.stringify({ reason: p.reason, tainted: all }));
      return all;
    })();
  }
}
