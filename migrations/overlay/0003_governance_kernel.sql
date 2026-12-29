-- blueprint-forge: Unified Minimal Governance, Assumption, Goal, Calibration & Fenced-Job Kernel
-- Collapses 19+ proposed Wave 2 tables into exactly 2 orthogonal Postgres 16 tables (W3-D Complexity Budget <= 15 total).
-- Never mutates 0001_init.sql or 0002_operational_tables.sql.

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

-- Unified hash-chained append-only ledger (covers S04, S05, S06, S07-16, S22, W3E-11).
CREATE TABLE IF NOT EXISTS bp_ledger (
  seq                bigserial PRIMARY KEY,
  prev_hash          text NOT NULL,
  entry_hash         text NOT NULL UNIQUE,
  kind               bp_ledger_kind NOT NULL,
  subject_id         text NOT NULL,
  state              text NOT NULL,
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
  actor_id           text NOT NULL,
  payload_json       jsonb NOT NULL DEFAULT '{}'::jsonb,
  expires_at         timestamptz,
  created_at         timestamptz NOT NULL DEFAULT clock_timestamp(),
  -- S04-01: VERIFIED_ON_TARGET requires executable probe_sha + host_fp
  CONSTRAINT chk_verified_assumption_evidence CHECK (
    kind <> 'ASSUMPTION' OR state <> 'VERIFIED_ON_TARGET'
    OR (host_fp IS NOT NULL AND probe_sha IS NOT NULL)
  ),
  -- S06-03: Achieved goals may NEVER rely solely on UNIT / EXIT_CODE / HTTP_STATUS
  CONSTRAINT chk_goal_proof_class CHECK (
    kind <> 'GOAL' OR state <> 'ACHIEVED'
    OR proof_class IN ('INTEGRATION', 'E2E_OUTCOME', 'LIVE_TELEMETRY')
  ),
  -- S22-03: Abstaining calibration predictions MUST carry a typed abstain_reason
  CONSTRAINT chk_calibration_abstain_reason CHECK (
    kind <> 'CALIBRATION_PRED'
    OR ((state IN ('UNKNOWN', 'AMBIGUITY_ERROR')) = (abstain_reason IS NOT NULL))
  )
);
CREATE INDEX IF NOT EXISTS idx_bp_ledger_kind_subject ON bp_ledger (kind, subject_id, seq DESC);

-- S07-01/02/04/07/09: Fenced job ledger with DB-time leases (clock_timestamp()), priority lanes, and causal depth <= 3.
CREATE SEQUENCE IF NOT EXISTS bp_ops_fence_seq;

CREATE TABLE IF NOT EXISTS bp_ops_job (
  job_id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  kind               text NOT NULL,
  flight_key         text NOT NULL,
  input_hash         text NOT NULL,
  lane               smallint NOT NULL DEFAULT 1 CHECK (lane IN (0, 1, 2)),
  state              text NOT NULL DEFAULT 'ready' CHECK (state IN ('ready', 'leased', 'done', 'dead', 'superseded')),
  attempts           integer NOT NULL DEFAULT 0,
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
