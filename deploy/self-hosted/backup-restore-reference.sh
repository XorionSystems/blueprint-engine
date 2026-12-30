#!/usr/bin/env bash
# blueprint-engine encrypted PG16 backup & restore reference with mandatory overlay_epoch re-fencing.
#
# Recommended authenticated encryption alternative (preferred when `age` is installed):
#   pg_dump --format=custom --no-owner --no-privileges --dbname="$BP_OVERLAY_URL" \
#     | age --encrypt --recipient "$BP_BACKUP_AGE_RECIPIENT" --output /path/to/overlay.dump.age
#   age --decrypt --identity "$BP_BACKUP_AGE_KEY_FILE" /path/to/overlay.dump.age \
#     | pg_restore --clean --if-exists --single-transaction --no-owner --no-privileges --dbname="$BP_OVERLAY_URL"
#
# Default OpenSSL AES-256-CBC + mandatory SHA-256 integrity manifest usage:
#   BP_OVERLAY_URL="postgres://..." BP_BACKUP_PASSPHRASE="..." ./backup-restore-reference.sh backup /path/to/overlay.dump.enc
#   BP_OVERLAY_URL="postgres://..." BP_BACKUP_PASSPHRASE="..." ./backup-restore-reference.sh restore /path/to/overlay.dump.enc
#
# Privilege restoration (RT-W3-BP-01b): dumps/restores use --no-privileges for portability across roles.
# That strips ALL ACLs: 0005's `REVOKE ALL ON FUNCTION public.bp_timeline_id() FROM PUBLIC` (leaving that
# SECURITY DEFINER function executable by PUBLIC) and every table/view/sequence DML grant to tenant roles.
# The post-restore transaction below re-applies the REVOKE and asserts PUBLIC has no EXECUTE before COMMIT;
# table/view/sequence DML grants are NOT restored here: re-run applyTenantMigrations / the tenant grant
# scripts after restore.
#
# Optional BP_TENANT_ROLE: the NOSUPERUSER tenant role (e.g. bp_role_<slug>) that needs EXECUTE on
# public.bp_timeline_id() after restore. Fails closed (exit 1, value never echoed) unless it:
#   - matches ^[a-z_][a-z0-9_]{0,62}$ under LC_ALL=C (no locale-dependent ranges),
#   - is not public / none / pg_* (PG16 maps even a quoted "public" to PUBLIC, undoing the REVOKE),
#   - exists in pg_roles as a non-superuser (checked BEFORE pg_restore, so a typo cannot leave a
#     committed restore with PUBLIC EXECUTE behind a rolled-back privilege transaction).
# It is granted via psql's quoted-identifier interpolation (:"tenant_role"), never by string splicing.
# Unset/empty = no grant (PUBLIC stays revoked).
set -euo pipefail
umask 077

usage() {
  echo "Usage: $0 {backup|restore} <encrypted-dump-path>" >&2
  exit 2
}

[ "$#" -eq 2 ] || usage
cmd="$1"
archive="$2"

: "${BP_OVERLAY_URL:?set BP_OVERLAY_URL (e.g. postgres://<user>:<password>@127.0.0.1:55432/bp_overlay)}"
: "${BP_BACKUP_PASSPHRASE:?set BP_BACKUP_PASSPHRASE in environment (never pass secrets as CLI flags)}"

require_tool() {
  command -v "$1" >/dev/null 2>&1 || { echo "ERROR: required tool '$1' not found on PATH" >&2; exit 1; }
}

case "$cmd" in
  backup)
    require_tool pg_dump
    require_tool openssl
    require_tool sha256sum
    mkdir -p "$(dirname "$archive")"
    tmp="${archive}.tmp.$$"
    trap 'rm -f "$tmp"' EXIT
    pg_dump --format=custom --no-owner --no-privileges --dbname="$BP_OVERLAY_URL" \
      | openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -pass env:BP_BACKUP_PASSPHRASE -out "$tmp"
    mv "$tmp" "$archive"
    sha256sum "$archive" > "${archive}.sha256"
    echo "PASS backup written: ${archive} (sha256 manifest: ${archive}.sha256)"
    ;;

  restore)
    # Fail closed on a malformed BP_TENANT_ROLE before any destructive step (value is never echoed).
    tenant_role="${BP_TENANT_ROLE:-}"
    grant_tenant=false
    if [ -n "$tenant_role" ]; then
      # Subshell scopes LC_ALL=C to the regex so [a-z] is strictly ASCII regardless of caller locale.
      if ! (export LC_ALL=C; [[ "$tenant_role" =~ ^[a-z_][a-z0-9_]{0,62}$ ]]); then
        echo "ERROR: BP_TENANT_ROLE must match ^[a-z_][a-z0-9_]{0,62}\$ (fail closed)" >&2
        exit 1
      fi
      case "$tenant_role" in
        public|none|pg_*)
          echo "ERROR: BP_TENANT_ROLE names a reserved or predefined role (fail closed)" >&2
          exit 1
          ;;
      esac
      grant_tenant=true
    fi
    require_tool pg_restore
    require_tool psql
    require_tool openssl
    require_tool sha256sum
    [ -f "$archive" ] || { echo "ERROR: archive not found: $archive" >&2; exit 1; }
    if [ ! -f "${archive}.sha256" ]; then
      echo "ERROR: mandatory integrity manifest missing: ${archive}.sha256 (fail closed)" >&2
      exit 1
    fi
    sha256sum -c "${archive}.sha256"
    # Pre-verify the tenant role BEFORE pg_restore commits: a GRANT to a missing role would otherwise roll back
    # the post-restore REVOKE/re-fence after the restore itself is already committed.
    # Query goes via stdin, not -c: psql does not interpolate :'var' inside -c strings.
    if [ "$grant_tenant" = true ]; then
      role_ok="$(psql -X -v ON_ERROR_STOP=1 -v tenant_role="$tenant_role" -tA --dbname="$BP_OVERLAY_URL" <<'SQL'
SELECT 1 FROM pg_roles WHERE rolname = :'tenant_role' AND NOT rolsuper;
SQL
      )" || role_ok=""
      if [ "$role_ok" != "1" ]; then
        echo "ERROR: BP_TENANT_ROLE does not exist as a non-superuser role in pg_roles (fail closed)" >&2
        exit 1
      fi
    fi
    openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -pass env:BP_BACKUP_PASSPHRASE -in "$archive" \
      | pg_restore --clean --if-exists --single-transaction --no-owner --no-privileges --dbname="$BP_OVERLAY_URL"

    # Mandatory post-restore transaction:
    # 1) Re-apply 0005 privileges lost to --no-privileges: REVOKE PUBLIC on SECURITY DEFINER bp_timeline_id(),
    #    and (only if BP_TENANT_ROLE is set) GRANT EXECUTE to that role as a psql-quoted identifier.
    #    Then assert in-SQL (defense in depth) that PUBLIC has no EXECUTE, or the whole transaction rolls back.
    # 2) overlay_epoch re-fencing (S23-03 / V-04): rotates overlay_epoch_uuid, bumps logical_seq,
    #    binds live pg_timeline_id + db_oid, and logs EPOCH_ROTATED.
    # All options precede --dbname so POSIXLY_CORRECT or a leading-dash URL cannot break option parsing.
    psql -X -v ON_ERROR_STOP=1 -v grant_tenant="$grant_tenant" -v tenant_role="$tenant_role" \
      --dbname="$BP_OVERLAY_URL" <<'SQL'
BEGIN;
REVOKE ALL ON FUNCTION public.bp_timeline_id() FROM PUBLIC;
\if :grant_tenant
GRANT EXECUTE ON FUNCTION public.bp_timeline_id() TO :"tenant_role";
\endif
DO $$
BEGIN
  IF has_function_privilege('public', 'public.bp_timeline_id()', 'EXECUTE') THEN
    RAISE EXCEPTION 'post-restore invariant failed: PUBLIC retains EXECUTE on public.bp_timeline_id()';
  END IF;
END $$;
WITH rot AS (
  UPDATE overlay_epoch
  SET overlay_epoch_uuid = gen_random_uuid(),
      logical_seq = logical_seq + 1,
      pg_timeline_id = public.bp_timeline_id(),
      db_oid = (SELECT oid FROM pg_database WHERE datname = current_database()),
      updated_at = clock_timestamp()
  WHERE id = 1
  RETURNING overlay_epoch_uuid, logical_seq
)
INSERT INTO bp_overlay_events (event_seq, overlay_epoch_uuid, event_kind, logical_node_id, actor_id, payload_json)
SELECT logical_seq, overlay_epoch_uuid, 'EPOCH_ROTATED', '__epoch__', 'backup-restore-reference', '{"reason":"post_restore_refence"}'::jsonb
FROM rot;
COMMIT;
SQL
    echo "PASS restore complete: bp_timeline_id() PUBLIC EXECUTE revoked, overlay_epoch re-fenced on live timeline/db_oid"
    ;;

  *)
    usage
    ;;
esac
