-- blueprint-forge: Hosted Multi-Tenant Hardening Migration (0005_hosted_hardening.sql)
-- Adds 0 new SQL tables (keeps total SQL tables at 15 <= Complexity Budget cap).
-- Never mutates 0001..0004. Safe to re-apply idempotently.

-- 1. Admin-owned SECURITY DEFINER timeline reader so NOSUPERUSER tenant roles
--    can enforce restore-timeline fencing without SUPERUSER or pg_monitor privileges.
CREATE OR REPLACE FUNCTION public.bp_timeline_id()
RETURNS integer
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
  SELECT timeline_id::integer FROM pg_catalog.pg_control_checkpoint()
$$;

REVOKE ALL ON FUNCTION public.bp_timeline_id() FROM PUBLIC;

-- 2. Remove hardcoded single-operator default on provisional_holds.allowed_humans.
ALTER TABLE provisional_holds
  ALTER COLUMN allowed_humans SET DEFAULT ARRAY[]::text[];
