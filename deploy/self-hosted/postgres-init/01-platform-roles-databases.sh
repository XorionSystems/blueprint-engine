#!/bin/sh
# Runs once on an empty data directory as the bootstrap superuser (bpforge). Creates NON-superuser, least-privilege service roles
# so no web-facing service ever holds cluster-superuser credentials. bpforge stays bootstrap/operator-only.
#   bp_engine_app : owns bp_overlay + bp_fact_index (engine migrations/queries)
#   bp_vault_app  : owns bp_vault; CREATEROLE only to provision its own bp_vault_* roles (vault migrations)
#   bp_cloud_app  : owns bp_control; CREATEDB+CREATEROLE only to provision per-tenant bp_t_* roles/databases
set -eu
for v in BP_ENGINE_DB_PASSWORD BP_VAULT_DB_PASSWORD BP_CLOUD_DB_PASSWORD POSTGRES_PASSWORD; do
  eval "val=\${$v:-}"
  case "$val" in CHANGE_ME*|change_me*|"") echo "FATAL: $v is empty or a CHANGE_ME placeholder" >&2; exit 1 ;; esac
  [ "${#val}" -ge 24 ] || { echo "FATAL: $v must be >= 24 characters" >&2; exit 1; }
done
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
  -v eng="$BP_ENGINE_DB_PASSWORD" -v vlt="$BP_VAULT_DB_PASSWORD" -v cld="$BP_CLOUD_DB_PASSWORD" <<'SQL'
SET password_encryption = 'scram-sha-256';
CREATE ROLE bp_engine_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'eng';
CREATE ROLE bp_vault_app  LOGIN NOSUPERUSER NOCREATEDB CREATEROLE   NOREPLICATION NOBYPASSRLS PASSWORD :'vlt';
CREATE ROLE bp_cloud_app  LOGIN NOSUPERUSER CREATEDB   CREATEROLE   NOREPLICATION NOBYPASSRLS PASSWORD :'cld';
ALTER DATABASE bp_overlay OWNER TO bp_engine_app;
CREATE DATABASE bp_fact_index OWNER bp_engine_app;
CREATE DATABASE bp_control    OWNER bp_cloud_app;
CREATE DATABASE bp_vault      OWNER bp_vault_app;
REVOKE ALL ON DATABASE bp_overlay, bp_fact_index, bp_control, bp_vault FROM PUBLIC;
-- cloud provisions tenant DBs/roles through the maintenance DB
GRANT CONNECT ON DATABASE postgres TO bp_cloud_app;
REVOKE CONNECT ON DATABASE postgres FROM PUBLIC;
SQL
