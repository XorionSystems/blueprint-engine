-- blueprint-forge: Additive Overlay Plane Migration (0002_operational_tables.sql)
-- Never mutates 0001_init.sql. Adds singleton epoch seed, provisional holds,
-- fetch ticket budgets, and non-omittable risk tracking on overlay nodes.

INSERT INTO overlay_epoch (id, logical_seq)
VALUES (1, 0)
ON CONFLICT (id) DO NOTHING;

ALTER TABLE bp_overlay_nodes
  ADD COLUMN IF NOT EXISTS non_omittable_risks text[] NOT NULL DEFAULT '{}',
  ADD COLUMN IF NOT EXISTS drift_flags text[] NOT NULL DEFAULT '{}',
  ADD COLUMN IF NOT EXISTS taint_flags text[] NOT NULL DEFAULT '{}';

CREATE TABLE IF NOT EXISTS provisional_holds (
  hold_id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  claim_id             text NOT NULL REFERENCES s1_claims(claim_id),
  mode                 text NOT NULL CHECK (mode IN ('PAUSE_CONSUMERS', 'WARN_ONLY')),
  triggered_by         text NOT NULL,
  origin_domains       text[] NOT NULL DEFAULT '{}',
  expires_at           timestamptz NOT NULL,
  status               text NOT NULL CHECK (status IN ('ACTIVE', 'ESCALATED_EXPIRED', 'RENEWED', 'DISMISSED')),
  resolved_by          text,
  resolved_at          timestamptz,
  created_at           timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS fetch_ticket_ledger (
  ticket_id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id            text NOT NULL,
  claim_id             text NOT NULL,
  target_platform_abi  text NOT NULL,
  reproducer_hash      text NOT NULL,
  dedupe_key           text NOT NULL,
  emergency_lane       boolean NOT NULL DEFAULT false,
  created_at           timestamptz NOT NULL DEFAULT now(),
  UNIQUE (dedupe_key)
);
CREATE INDEX IF NOT EXISTS idx_fetch_tickets_claim ON fetch_ticket_ledger (claim_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_fetch_tickets_tenant ON fetch_ticket_ledger (tenant_id, created_at DESC);
