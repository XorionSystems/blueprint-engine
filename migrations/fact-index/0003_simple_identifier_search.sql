-- blueprint-engine: Identifier-Safe Simple FTS + pg_trgm GIN Search (0003_simple_identifier_search.sql)
-- Adds 0 new SQL tables (keeps total SQL tables at 15 <= Complexity Budget cap).
-- Never mutates 0001_init.sql. Safe to re-apply idempotently.

CREATE EXTENSION IF NOT EXISTS pg_trgm;

DO $$
DECLARE
  expr text;
BEGIN
  SELECT pg_get_expr(d.adbin, d.adrelid) INTO expr
  FROM pg_attribute a
  LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
  WHERE a.attrelid = to_regclass('fact_nodes') AND a.attname = 'tsv' AND NOT a.attisdropped;
  IF expr IS NULL OR position('''simple''' in expr) = 0 THEN
    ALTER TABLE fact_nodes DROP COLUMN IF EXISTS tsv;
    ALTER TABLE fact_nodes ADD COLUMN tsv tsvector GENERATED ALWAYS AS (
      to_tsvector('simple',
        coalesce(logical_node_id, '') || ' ' || coalesce(symbol_name, '') || ' ' || coalesce(summary_text, '') || ' ' ||
        regexp_replace(
          regexp_replace(
            regexp_replace(coalesce(logical_node_id, '') || ' ' || coalesce(symbol_name, '') || ' ' || coalesce(summary_text, ''), '([a-z0-9])([A-Z])', E'\\1 \\2', 'g'),
            '([A-Z]+)([A-Z][a-z])', E'\\1 \\2', 'g'
          ),
          '[_:./\\#-]+', ' ', 'g'
        )
      )
    ) STORED;
  END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_fact_nodes_tsv ON fact_nodes USING GIN (tsv);
CREATE INDEX IF NOT EXISTS idx_fact_nodes_symbol_trgm ON fact_nodes USING GIN (symbol_name gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_fact_nodes_id_trgm ON fact_nodes USING GIN (logical_node_id gin_trgm_ops);
