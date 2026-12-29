-- blueprint-forge: Durable Overlay Plane Schema (0001_init.sql)
-- Separate DB from the rebuildable Git-anchored Fact Index.
-- Rotate overlay_epoch_uuid on any PITR restore or failover fork.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TYPE source_tier AS ENUM ('S1_AUTHORITATIVE', 'S2_WEB_DISCOVERY');
CREATE TYPE risk_tier   AS ENUM ('R0', 'R1', 'R2', 'R3');
CREATE TYPE isolation_tier AS ENUM ('MICROVM_ISOLATED', 'TARGET_VM_ISOLATED', 'HOST_CONFINED');
CREATE TYPE lease_level AS ENUM (
  'RAW',
  'STATIC_VERIFIED',
  'SEMANTIC_VERIFIED',
  'ORACLE_VERIFIED',
  'HW_BUDGET_VERIFIED'
);
CREATE TYPE trust_state AS ENUM (
  'FRESH',
  'SUSPECTED',
  'PENDING_SUPERSESSION',
  'DISPUTED',
  'PROVISIONAL_HOLD',
  'STALE',
  'TAINTED_PENDING_REVERIFY',
  'CLOSURE_INCOMPLETE_UNVERIFIED',
  'LEASE_EXPIRED_UNVERIFIED',
  'RETRACTED_NO_REPLACEMENT'
);
CREATE TYPE edge_kind AS ENUM (
  'DEPENDS_ON',
  'SUPERSEDES',
  'RETRACTS_ERROR',
  'IMPLEMENTS_SEAM'
);

-- Monotonic durable logical cursor (never use physical Postgres tx_id externally).
CREATE TABLE overlay_epoch (
  id                  smallint PRIMARY KEY CHECK (id = 1),
  overlay_epoch_uuid  uuid NOT NULL DEFAULT gen_random_uuid(),
  logical_seq         bigint NOT NULL DEFAULT 0,
  updated_at          timestamptz NOT NULL DEFAULT now()
);

-- Immutable append-only event log paired synchronously with head updates in one ACID txn.
CREATE TABLE bp_overlay_events (
  event_seq           bigint PRIMARY KEY,
  overlay_epoch_uuid  uuid NOT NULL,
  event_kind          text NOT NULL,
  logical_node_id     text NOT NULL,
  actor_id            text NOT NULL,
  payload_json        jsonb NOT NULL,
  created_at          timestamptz NOT NULL DEFAULT now()
);

-- Bitemporal node heads: source_time (when authored) != valid_from/valid_to (when believed).
CREATE TABLE bp_overlay_nodes (
  logical_node_id      text PRIMARY KEY,
  repo_id              text NOT NULL,
  git_commit_sha       text NOT NULL,
  dep_closure_sha      text NOT NULL,
  ir_schema_version    text NOT NULL,
  canonical_sha256     text NOT NULL,
  is_confirmed         boolean NOT NULL DEFAULT false, -- confirmed engineering knowledge vs inferred
  source_time          timestamptz NOT NULL,
  valid_from           timestamptz NOT NULL DEFAULT now(),
  valid_to             timestamptz,
  state                trust_state NOT NULL,
  replaced_by_node_id  text,
  overlay_seq          bigint NOT NULL,
  CONSTRAINT retracted_head_exclusive CHECK (
    state <> 'RETRACTED_NO_REPLACEMENT' OR replaced_by_node_id IS NULL
  )
);

-- Explicit dependency edges for reverse-transitive taint sweeps & ingest taint inheritance.
CREATE TABLE bp_overlay_edges (
  from_node_id         text NOT NULL REFERENCES bp_overlay_nodes(logical_node_id),
  to_node_id           text NOT NULL REFERENCES bp_overlay_nodes(logical_node_id),
  kind                 edge_kind NOT NULL,
  precision_tier       text NOT NULL CHECK (
    precision_tier IN ('COMPILER_EXACT', 'SCHEMA_VERIFIED', 'RUNTIME_TRACE_VERIFIED', 'LEXICAL_CANDIDATE')
  ),
  created_seq          bigint NOT NULL,
  PRIMARY KEY (from_node_id, to_node_id, kind)
);
CREATE INDEX idx_bp_overlay_edges_reverse ON bp_overlay_edges (to_node_id, kind);

-- Verification leases bound to toolchain, HW profile, closure hash, and UTC expiry.
CREATE TABLE verification_leases (
  lease_id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  logical_node_id      text NOT NULL REFERENCES bp_overlay_nodes(logical_node_id),
  level                lease_level NOT NULL,
  isolation            isolation_tier NOT NULL,
  toolchain_sha        text NOT NULL,
  env_hw_profile_sha   text NOT NULL,
  dep_closure_sha      text NOT NULL,
  expires_at           timestamptz NOT NULL,
  created_seq          bigint NOT NULL
);
CREATE INDEX idx_leases_node_expiry ON verification_leases (logical_node_id, expires_at DESC);

-- External claims keyed on immutable pinned refs (floating aliases stored separately).
CREATE TABLE s1_claims (
  claim_id             text PRIMARY KEY,
  subject_id           text NOT NULL,
  pinned_ref_sha       text NOT NULL,
  target_platform_abi  text NOT NULL,
  claim_scope          text NOT NULL,
  tier                 source_tier NOT NULL,
  typed_payload_json   jsonb NOT NULL, -- deterministic parser output ONLY
  untrusted_quote_env  jsonb,          -- isolated untrusted-data envelope (never drives governance)
  verified_at          timestamptz NOT NULL,
  source_ttl_secs      integer NOT NULL CHECK (source_ttl_secs > 0),
  watcher_heartbeat    timestamptz NOT NULL,
  state                trust_state NOT NULL,
  base_revision_id     bigint NOT NULL DEFAULT 1,
  CHECK (tier <> 'S2_WEB_DISCOVERY' OR state <> 'FRESH')
);

-- Restart-surviving approval gate pauses and de-biased decision receipts.
CREATE TABLE approval_pauses (
  pause_id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  decision_id                text NOT NULL UNIQUE,
  approved_ir_schema_version text NOT NULL,
  approved_contract_sha256   text NOT NULL,
  risk                       risk_tier NOT NULL,
  status                     text NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'INVALIDATED_BY_TAINT')),
  non_omittable_risks        text[] NOT NULL DEFAULT '{}',
  created_at                 timestamptz NOT NULL DEFAULT now(),
  resolved_at                timestamptz,
  CONSTRAINT resolved_pause_timestamp CHECK (
    status NOT IN ('APPROVED', 'REJECTED') OR resolved_at IS NOT NULL
  )
);

CREATE TABLE decision_receipts (
  receipt_id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  decision_id                   text NOT NULL REFERENCES approval_pauses(decision_id),
  reviewer_id                   text NOT NULL,
  approved_ir_schema_version    text NOT NULL,
  approved_contract_sha256      text NOT NULL,
  shown_order                   text[] NOT NULL,
  chosen_option_id              text NOT NULL,
  status_quo_baseline_ref       text NOT NULL,
  decision_context_snapshot_sha text NOT NULL,
  critic_model_family           text NOT NULL,
  independent_family            boolean NOT NULL,
  risk                          risk_tier NOT NULL,
  attribution_scope             text NOT NULL DEFAULT 'CORRELATED_ONLY',
  created_at                    timestamptz NOT NULL DEFAULT now()
);
