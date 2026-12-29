-- blueprint-forge: Fact Index Watermark & Atomic Shadow Swap Metadata (0002_watermark_and_swap.sql)
-- Adds 0 new SQL tables (keeps total SQL tables at 15 <= Complexity Budget cap).
-- Never mutates 0001_init.sql. Safe to re-apply idempotently.

ALTER TABLE fact_snapshots
  ADD COLUMN IF NOT EXISTS overlay_epoch_uuid uuid,
  ADD COLUMN IF NOT EXISTS synced_logical_seq bigint NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_fact_snapshots_watermark
  ON fact_snapshots (overlay_epoch_uuid, synced_logical_seq DESC);

CREATE INDEX IF NOT EXISTS idx_fact_nodes_snapshot
  ON fact_nodes (snapshot_id);
