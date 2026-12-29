-- blueprint-forge: Rebuildable Git-Anchored Fact Index Schema (0001_init.sql)
-- Lives in its own separate database (bp_fact_index).
-- Strictly rebuildable from Git snapshots without touching bp_overlay.

CREATE TABLE fact_snapshots (
  snapshot_id      text PRIMARY KEY,
  repo_id          text NOT NULL,
  git_commit_sha   text NOT NULL,
  tree_sha         text NOT NULL,
  indexed_at       timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE fact_nodes (
  logical_node_id  text PRIMARY KEY,
  snapshot_id      text NOT NULL REFERENCES fact_snapshots(snapshot_id) ON DELETE CASCADE,
  repo_id          text NOT NULL,
  git_commit_sha   text NOT NULL,
  file_path        text NOT NULL,
  symbol_name      text NOT NULL,
  dep_closure_sha  text NOT NULL,
  ir_schema_version text NOT NULL,
  canonical_sha256 text NOT NULL,
  summary_text     text NOT NULL,
  handles_json     jsonb NOT NULL DEFAULT '{}'::jsonb,
  embedding        double precision[],
  tsv              tsvector GENERATED ALWAYS AS (
    to_tsvector('english', coalesce(logical_node_id, '') || ' ' || coalesce(symbol_name, '') || ' ' || coalesce(summary_text, ''))
  ) STORED
);
CREATE INDEX idx_fact_nodes_tsv ON fact_nodes USING GIN (tsv);
CREATE INDEX idx_fact_nodes_closure ON fact_nodes (dep_closure_sha);

CREATE TABLE fact_edges (
  from_node_id     text NOT NULL REFERENCES fact_nodes(logical_node_id) ON DELETE CASCADE,
  to_node_id       text NOT NULL,
  edge_kind        text NOT NULL,
  precision_tier   text NOT NULL CHECK (
    precision_tier IN ('COMPILER_EXACT', 'SCHEMA_VERIFIED', 'RUNTIME_TRACE_VERIFIED', 'LEXICAL_CANDIDATE')
  ),
  PRIMARY KEY (from_node_id, to_node_id, edge_kind, precision_tier)
);
CREATE INDEX idx_fact_edges_to ON fact_edges (to_node_id, precision_tier);
