-- blueprint-forge: Wave 6 Additive Engine Wiring Migration (0004_engine_wiring.sql)
-- Adds 0 new SQL tables (keeps total SQL tables at 15 <= Complexity Budget cap).
-- Never mutates 0001..0003. Safe to re-apply idempotently.

-- 1. Restore-timeline fence on overlay_epoch (V-04, S23-03).
ALTER TABLE overlay_epoch
  ADD COLUMN IF NOT EXISTS pg_timeline_id bigint,
  ADD COLUMN IF NOT EXISTS db_oid oid;

UPDATE overlay_epoch
SET pg_timeline_id = COALESCE(pg_timeline_id, (SELECT timeline_id FROM pg_control_checkpoint())),
    db_oid = COALESCE(db_oid, (SELECT oid FROM pg_database WHERE datname = current_database()))
WHERE id = 1;

-- 2. S25 output-hash retraction + negative-dependency probe metadata on bp_overlay_nodes (S25-02/03).
ALTER TABLE bp_overlay_nodes
  ADD COLUMN IF NOT EXISTS retracted_output_sha256 text,
  ADD COLUMN IF NOT EXISTS negative_dep_probes_json jsonb NOT NULL DEFAULT '[]'::jsonb;

CREATE INDEX IF NOT EXISTS idx_bp_overlay_nodes_retracted_sha
  ON bp_overlay_nodes (retracted_output_sha256)
  WHERE retracted_output_sha256 IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_bp_overlay_nodes_canonical_sha
  ON bp_overlay_nodes (canonical_sha256);

CREATE INDEX IF NOT EXISTS idx_bp_overlay_edges_from_kind
  ON bp_overlay_edges (from_node_id, kind);

-- 3. Approval pause & decision receipt informed-consent / independent-family binding (S21-04, W3E-13).
ALTER TABLE approval_pauses
  ADD COLUMN IF NOT EXISTS render_sha256 text,
  ADD COLUMN IF NOT EXISTS shown_order text[] NOT NULL DEFAULT '{}',
  ADD COLUMN IF NOT EXISTS expected_dep_shas_json jsonb NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS author_model_family text;

ALTER TABLE decision_receipts
  ADD COLUMN IF NOT EXISTS author_model_family text,
  ADD COLUMN IF NOT EXISTS render_sha256 text,
  ADD COLUMN IF NOT EXISTS expected_dep_shas_json jsonb NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS worst_downside_ack boolean NOT NULL DEFAULT false;

DO $$
BEGIN
  ALTER TABLE decision_receipts DROP CONSTRAINT IF EXISTS chk_decision_receipt_independent_family;
  ALTER TABLE decision_receipts
    ADD CONSTRAINT chk_decision_receipt_independent_family CHECK (
      NOT independent_family
      OR (
        author_model_family IS NOT NULL
        AND length(trim(author_model_family)) > 0
        AND length(trim(critic_model_family)) > 0
        AND lower(trim(critic_model_family)) <> lower(trim(author_model_family))
      )
    ) NOT VALID;
END $$;

-- 4. Single-use override nonce uniqueness, output-hash retraction lookup & session taint indexes on bp_ledger (S17-04, S25-03, W3E-11).
CREATE UNIQUE INDEX IF NOT EXISTS idx_bp_ledger_override_nonce_unique
  ON bp_ledger (subject_id)
  WHERE kind = 'AUDIT' AND subject_id LIKE 'override_nonce:%';

CREATE INDEX IF NOT EXISTS idx_bp_ledger_retracted_output
  ON bp_ledger (subject_id)
  WHERE kind = 'AUDIT' AND state = 'TAINTED' AND subject_id LIKE 'retracted_output:%';

CREATE INDEX IF NOT EXISTS idx_bp_ledger_session_taint
  ON bp_ledger (subject_id, seq DESC)
  WHERE kind = 'SESSION_TAINT';

-- 5. Activate provisional_holds & fetch_ticket_ledger DB-enforced constraints (SUB-08, S23-09).
ALTER TABLE provisional_holds
  ADD COLUMN IF NOT EXISTS audit_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS allowed_humans text[] NOT NULL DEFAULT ARRAY['carter']::text[];

DO $$
BEGIN
  ALTER TABLE provisional_holds DROP CONSTRAINT IF EXISTS provisional_holds_status_check;
  ALTER TABLE provisional_holds
    ADD CONSTRAINT provisional_holds_status_check CHECK (
      status IN ('ACTIVE', 'ESCALATED_EXPIRED', 'RENEWED', 'RESOLVED_S1', 'DISMISSED')
    );
END $$;

ALTER TABLE fetch_ticket_ledger
  ADD COLUMN IF NOT EXISTS window_bucket text NOT NULL DEFAULT 'default',
  ADD COLUMN IF NOT EXISTS used integer NOT NULL DEFAULT 1,
  ADD COLUMN IF NOT EXISTS cap integer NOT NULL DEFAULT 5;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conname = 'chk_fetch_ticket_budget'
      AND connamespace = current_schema()::regnamespace
  ) THEN
    ALTER TABLE fetch_ticket_ledger
      ADD CONSTRAINT chk_fetch_ticket_budget CHECK (used >= 0 AND cap > 0 AND used <= cap);
  END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_fetch_tickets_tenant_claim_window
  ON fetch_ticket_ledger (tenant_id, claim_id, window_bucket);

-- 6. S25-06 3-valued (+ RETRACTED/TAINTED) SQL node verdict view using live clock_timestamp() (SUB-17).
CREATE OR REPLACE VIEW v_node_verdict AS
WITH base AS (
  SELECT
    n.*,
    EXISTS (
      SELECT 1 FROM verification_leases l
      WHERE l.logical_node_id = n.logical_node_id
    ) AS has_any_lease,
    EXISTS (
      SELECT 1 FROM verification_leases l
      WHERE l.logical_node_id = n.logical_node_id
        AND l.dep_closure_sha = n.dep_closure_sha
        AND clock_timestamp() < l.expires_at
    ) AS has_live_lease,
    (
      n.retracted_output_sha256 IS NOT NULL
      OR EXISTS (
        SELECT 1 FROM bp_overlay_nodes r
        WHERE r.retracted_output_sha256 = n.canonical_sha256
      )
      OR EXISTS (
        SELECT 1 FROM bp_ledger gl
        WHERE gl.kind = 'AUDIT'
          AND gl.state = 'TAINTED'
          AND gl.subject_id = ('retracted_output:' || n.canonical_sha256)
      )
    ) AS output_hash_retracted
  FROM bp_overlay_nodes n
),
eff AS (
  SELECT
    b.*,
    CASE
      WHEN b.state IN (
        'DISPUTED',
        'PROVISIONAL_HOLD',
        'STALE',
        'TAINTED_PENDING_REVERIFY',
        'CLOSURE_INCOMPLETE_UNVERIFIED',
        'LEASE_EXPIRED_UNVERIFIED',
        'RETRACTED_NO_REPLACEMENT'
      ) THEN b.state
      WHEN b.output_hash_retracted THEN 'RETRACTED_NO_REPLACEMENT'::trust_state
      WHEN b.has_any_lease AND NOT b.has_live_lease THEN 'LEASE_EXPIRED_UNVERIFIED'::trust_state
      ELSE b.state
    END AS effective_state
  FROM base b
)
SELECT
  e.logical_node_id,
  e.repo_id,
  e.git_commit_sha,
  e.dep_closure_sha,
  e.ir_schema_version,
  e.canonical_sha256,
  e.is_confirmed,
  e.source_time,
  e.valid_from,
  e.valid_to,
  e.state AS stored_state,
  e.effective_state,
  CASE
    WHEN e.effective_state = 'RETRACTED_NO_REPLACEMENT' OR e.output_hash_retracted THEN 'RETRACTED'
    WHEN e.effective_state IN ('TAINTED_PENDING_REVERIFY', 'DISPUTED', 'PROVISIONAL_HOLD') THEN 'TAINTED'
    WHEN e.effective_state = 'STALE' THEN 'STALE'
    WHEN e.effective_state IN ('CLOSURE_INCOMPLETE_UNVERIFIED', 'LEASE_EXPIRED_UNVERIFIED', 'SUSPECTED', 'PENDING_SUPERSESSION') THEN 'UNKNOWN'
    ELSE 'FRESH'
  END AS verdict,
  e.replaced_by_node_id,
  e.overlay_seq,
  e.non_omittable_risks,
  e.drift_flags,
  e.taint_flags,
  e.negative_dep_probes_json,
  e.retracted_output_sha256,
  e.output_hash_retracted
FROM eff e;
