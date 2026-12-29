-- blueprint-forge: Unified Minimal Governance, Assumption, Goal, Calibration & Fenced-Job Kernel
-- Collapses 19+ proposed Wave 2 tables into exactly 2 orthogonal Postgres 16 tables (W3-D Complexity Budget <= 15 total).
-- Never mutates 0001_init.sql or 0002_operational_tables.sql.

DO $$
BEGIN
  CREATE TYPE bp_ledger_kind AS ENUM (
    'ASSUMPTION',
    'DIRECTIVE',
    'GOAL',
    'RECEIPT',
    'CALIBRATION_PRED',
    'CALIBRATION_OUTCOME',
    'AUDIT',
    'SESSION_TAINT'
  );
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

-- Unified hash-chained append-only ledger (covers S04, S05, S06, S07-16, S22, W3E-11).
CREATE TABLE IF NOT EXISTS bp_ledger (
  seq                bigserial PRIMARY KEY,
  prev_hash          text NOT NULL,
  entry_hash         text NOT NULL UNIQUE,
  kind               bp_ledger_kind NOT NULL,
  subject_id         text NOT NULL CHECK (length(trim(subject_id)) > 0),
  state              text NOT NULL CHECK (state IN (
    'UNTESTED_PREMISE', 'VERIFIED_ON_TARGET', 'DISPROVED_ASSUMPTION',
    'ACTIVE', 'RETIRED',
    'OPEN', 'ACHIEVED', 'REGRESSED',
    'PASS', 'FAIL', 'UNKNOWN', 'AMBIGUITY_ERROR',
    'RECORDED', 'TAINTED'
  )),
  proof_class        text CHECK (proof_class IS NULL OR proof_class IN (
    'UNIT', 'EXIT_CODE', 'HTTP_STATUS', 'INTEGRATION', 'E2E_OUTCOME', 'LIVE_TELEMETRY'
  )),
  abstain_reason     text CHECK (abstain_reason IS NULL OR abstain_reason IN (
    'SPEC_GAP', 'TOOL_MISSING', 'TIMEOUT', 'CONFLICT'
  )),
  host_fp            text,
  probe_sha          text,
  overlay_epoch_uuid uuid,
  overlay_seq        bigint,
  actor_id           text NOT NULL CHECK (length(trim(actor_id)) > 0),
  payload_json       jsonb NOT NULL DEFAULT '{}'::jsonb,
  expires_at         timestamptz,
  created_at         timestamptz NOT NULL DEFAULT clock_timestamp(),
  -- S04-01: VERIFIED_ON_TARGET requires non-empty executable probe_sha + host_fp
  CONSTRAINT chk_verified_assumption_evidence CHECK (
    kind <> 'ASSUMPTION' OR state <> 'VERIFIED_ON_TARGET'
    OR (host_fp IS NOT NULL AND length(trim(host_fp)) > 0 AND probe_sha IS NOT NULL AND length(trim(probe_sha)) > 0)
  ),
  -- S06-03: Achieved goals require non-NULL strong proof_class (guards PG 3-valued NULL CHECK trap!)
  CONSTRAINT chk_goal_proof_class CHECK (
    kind <> 'GOAL' OR state <> 'ACHIEVED'
    OR (proof_class IS NOT NULL AND proof_class IN ('INTEGRATION', 'E2E_OUTCOME', 'LIVE_TELEMETRY'))
  ),
  -- S22-03: Abstaining calibration predictions MUST carry a typed abstain_reason
  CONSTRAINT chk_calibration_abstain_reason CHECK (
    kind <> 'CALIBRATION_PRED'
    OR ((state IN ('UNKNOWN', 'AMBIGUITY_ERROR')) = (abstain_reason IS NOT NULL))
  )
);
CREATE INDEX IF NOT EXISTS idx_bp_ledger_kind_subject ON bp_ledger (kind, subject_id, seq DESC);

-- Database-enforced append-only immutability on bp_ledger (S07-16 / S24-14).
CREATE OR REPLACE FUNCTION bp_ledger_deny_mutation() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'BP_LEDGER_APPEND_ONLY: UPDATE and DELETE are forbidden on bp_ledger';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_bp_ledger_append_only ON bp_ledger;
CREATE TRIGGER trg_bp_ledger_append_only
  BEFORE UPDATE OR DELETE ON bp_ledger
  FOR EACH ROW EXECUTE FUNCTION bp_ledger_deny_mutation();

-- S07-01/02/04/07/09: Fenced job ledger with DB-time leases (clock_timestamp()), priority lanes, and DB-derived causal depth <= 3.
CREATE SEQUENCE IF NOT EXISTS bp_ops_fence_seq;

CREATE TABLE IF NOT EXISTS bp_ops_job (
  job_id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  kind               text NOT NULL,
  flight_key         text NOT NULL,
  input_hash         text NOT NULL,
  lane               smallint NOT NULL DEFAULT 1 CHECK (lane IN (0, 1, 2)),
  state              text NOT NULL DEFAULT 'ready' CHECK (state IN ('ready', 'leased', 'done', 'dead', 'superseded')),
  attempts           integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  max_attempts       integer NOT NULL DEFAULT 5 CHECK (max_attempts > 0),
  fence              bigint,
  run_after          timestamptz NOT NULL DEFAULT clock_timestamp(),
  lease_until        timestamptz,
  cause_id           bigint REFERENCES bp_ops_job(job_id),
  depth              smallint NOT NULL DEFAULT 0 CHECK (depth >= 0 AND depth <= 3),
  payload_json       jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at         timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_bp_ops_job_one_ready ON bp_ops_job (flight_key) WHERE state = 'ready';
CREATE UNIQUE INDEX IF NOT EXISTS idx_bp_ops_job_one_leased ON bp_ops_job (flight_key) WHERE state = 'leased';
CREATE INDEX IF NOT EXISTS idx_bp_ops_job_claim ON bp_ops_job (lane, run_after) WHERE state = 'ready';

-- Derive causal depth mechanically from parent cause_id so callers cannot spoof depth = 0 on nested chains (S07-09).
CREATE OR REPLACE FUNCTION bp_ops_job_derive_depth() RETURNS trigger AS $$
DECLARE
  parent_depth smallint;
BEGIN
  IF NEW.cause_id IS NOT NULL THEN
    SELECT depth INTO parent_depth FROM bp_ops_job WHERE job_id = NEW.cause_id;
    IF parent_depth IS NULL THEN
      RAISE EXCEPTION 'BP_OPS_INVALID_CAUSE: parent job % not found', NEW.cause_id;
    END IF;
    NEW.depth := parent_depth + 1;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_bp_ops_job_derive_depth ON bp_ops_job;
CREATE TRIGGER trg_bp_ops_job_derive_depth
  BEFORE INSERT ON bp_ops_job
  FOR EACH ROW EXECUTE FUNCTION bp_ops_job_derive_depth();
