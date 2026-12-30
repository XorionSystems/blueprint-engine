#!/usr/bin/env bash
# blueprint-engine encrypted PG16 backup & restore reference with mandatory overlay_epoch re-fencing.
#
# Default OpenSSL AES-256-CBC + mandatory SHA-256 integrity manifest usage:
#   BP_OVERLAY_URL="postgres://..." BP_BACKUP_PASSPHRASE="..." ./backup-restore-reference.sh backup /path/to/overlay.dump.enc
#   BP_OVERLAY_URL="postgres://..." BP_BACKUP_PASSPHRASE="..." ./backup-restore-reference.sh restore /path/to/overlay.dump.enc
#
# Authenticated encryption alternative (preferred when `age` is installed): swap ONLY the encrypt/decrypt steps,
#   backup:  pg_dump -w --format=custom --no-owner --no-privileges --dbname="$BP_OVERLAY_URL" 2>/dev/null \
#              | age --encrypt --recipient "$BP_BACKUP_AGE_RECIPIENT" --output /path/to/overlay.dump.age
#   restore: replace each `openssl enc -d ...` below with `age --decrypt --identity "$BP_BACKUP_AGE_KEY_FILE" <archive>`
#            and keep the rest of the restore flow unchanged (preflights + the single atomic psql transaction).
#
# Restore is ONE atomic transaction in ONE psql session (RT-W4-BP-01):
#   BEGIN; <pg_restore --clean --if-exists -f - script> <REVOKE/GRANT + invariants + overlay_epoch re-fence> COMMIT;
# A decrypt, pg_restore or SQL failure at any point rolls back the restore, privileges and epoch rotation together,
# so there is never a committed restore with PUBLIC EXECUTE on bp_timeline_id() or a stale overlay_epoch.
# Archives with large objects are refused (pg_restore scripts them inside their own BEGIN;/COMMIT;).
#
# Privilege restoration (RT-W3-BP-01b): dumps/restores use --no-privileges for portability across roles.
# That strips ALL ACLs: 0005's `REVOKE ALL ON FUNCTION public.bp_timeline_id() FROM PUBLIC` (leaving that
# SECURITY DEFINER function executable by PUBLIC) and every table/view/sequence DML grant to tenant roles.
# The restore transaction re-applies the REVOKE and asserts PUBLIC has no EXECUTE before COMMIT;
# table/view/sequence DML grants are NOT restored here: re-run applyTenantMigrations / the tenant grant
# scripts after restore.
#
# Optional BP_TENANT_ROLE: the NOSUPERUSER tenant role (e.g. bp_role_<slug>) that needs EXECUTE on
# public.bp_timeline_id() after restore. Fails closed (exit 1, value never echoed) unless it:
#   - matches ^[a-z_][a-z0-9_]{0,62}$ under LC_ALL=C (no locale-dependent ranges),
#   - is not public / none / pg_* (PG16 maps even a quoted "public" to PUBLIC, undoing the REVOKE),
#   - exists in pg_roles as a non-superuser (checked in the DB preflight, before any restore work; a psql
#     connection/auth failure is reported separately from a missing role).
# It is granted via psql's quoted-identifier interpolation (:"tenant_role"), never by string splicing.
# Unset/empty = no grant (PUBLIC stays revoked).
#
# URL/password safety (RT-W5-BP-01): libpq echoes a malformed connection URI verbatim to stderr, password
# included (verified on PG16.14, e.g. `postgresql://u:pw@[::1`). Both backup and restore therefore run the
# same stderr-silenced psql DB preflight before any pg_dump/restore work, and pg_dump's stderr is discarded
# (failures report exit codes only). Every psql/pg_dump runs with -w (--no-password): a URL without a usable
# password (no PGPASSFILE/.pgpass entry) fails fast instead of blocking on a /dev/tty prompt nobody can see.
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

# DB preflight BEFORE anything destructive or any pg_dump. One query, stdin (psql never interpolates :'var'
# inside -c): with grant_tenant=true it confirms tenant_role exists as a non-superuser; otherwise SELECT 1.
# psql's exit code is kept separate from its output so a connection/auth/query failure is never misreported
# as a missing role. stderr is discarded (see URL/password safety above): errors name the exit code, never the URL.
# Reads globals grant_tenant / tenant_role.
db_preflight() {
  local psql_rc=0 out what="run DB preflight"
  [ "$grant_tenant" = true ] && what="query pg_roles"
  out="$(psql -X -w -v ON_ERROR_STOP=1 -v grant_tenant="$grant_tenant" -v tenant_role="$tenant_role" -tA \
    --dbname="$BP_OVERLAY_URL" 2>/dev/null <<'SQL'
\if :grant_tenant
SELECT count(*) FROM pg_roles WHERE rolname = :'tenant_role' AND NOT rolsuper;
\else
SELECT 1;
\endif
SQL
  )" || psql_rc=$?
  if [ "$psql_rc" -ne 0 ]; then
    echo "ERROR: psql failed to connect/${what} via BP_OVERLAY_URL (psql exit ${psql_rc}; URL not echoed, check host/credentials/password source) (fail closed)" >&2
    exit 1
  fi
  if [ "$out" != "1" ]; then
    if [ "$grant_tenant" = true ]; then
      echo "ERROR: BP_TENANT_ROLE does not exist as a non-superuser role in pg_roles (fail closed)" >&2
    else
      echo "ERROR: DB preflight returned unexpected output (fail closed)" >&2
    fi
    exit 1
  fi
}

case "$cmd" in
  backup)
    require_tool psql
    require_tool pg_dump
    require_tool openssl
    require_tool sha256sum
    grant_tenant=false
    tenant_role=""
    db_preflight
    mkdir -p "$(dirname "$archive")"
    tmp="${archive}.tmp.$$"
    # INT/TERM too: bash skips the EXIT trap on an untrapped fatal signal, which would leave ${archive}.tmp.$$.
    cleanup_tmp() { rm -f "$tmp"; }
    trap cleanup_tmp EXIT
    trap 'cleanup_tmp; exit 130' INT
    trap 'cleanup_tmp; exit 143' TERM
    # pg_dump stderr is discarded so it can never echo BP_OVERLAY_URL; both exit codes are reported instead.
    set +e
    pg_dump -w --format=custom --no-owner --no-privileges --dbname="$BP_OVERLAY_URL" 2>/dev/null \
      | openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -pass env:BP_BACKUP_PASSPHRASE -out "$tmp"
    dump_rcs=("${PIPESTATUS[@]}")
    set -e
    if [ "${dump_rcs[0]}" -ne 0 ] || [ "${dump_rcs[1]}" -ne 0 ]; then
      echo "ERROR: backup failed (pg_dump exit ${dump_rcs[0]}, openssl exit ${dump_rcs[1]}; pg_dump stderr suppressed so BP_OVERLAY_URL is never echoed) (fail closed)" >&2
      exit 1
    fi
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
    require_tool awk
    [ -f "$archive" ] || { echo "ERROR: archive not found: $archive" >&2; exit 1; }
    if [ ! -f "${archive}.sha256" ]; then
      echo "ERROR: mandatory integrity manifest missing: ${archive}.sha256 (fail closed)" >&2
      exit 1
    fi
    sha256sum -c "${archive}.sha256"
    db_preflight

    # Archive preflight (no DB writes): full decrypt + TOC read. A wrong passphrase or corrupt archive fails here.
    # Large objects are refused: in script mode pg_restore wraps them in its own BEGIN;/COMMIT; (verified on
    # PG16.14), which would commit the restore half-way through the single transaction below.
    # `cat` drains the rest of the stream so openssl's exit status reflects the whole decrypt, not SIGPIPE.
    lo_count="$(openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -pass env:BP_BACKUP_PASSPHRASE -in "$archive" \
      | { pg_restore -l && cat >/dev/null; } \
      | awk '$1 !~ /^;/ && $4 ~ /^BLOBS?$/ {n++} END {print n+0}')" || {
      echo "ERROR: archive decrypt/TOC read failed (wrong BP_BACKUP_PASSPHRASE or corrupt archive) (fail closed)" >&2
      exit 1
    }
    if [ "$lo_count" != "0" ]; then
      echo "ERROR: archive contains large objects; pg_restore would emit its own COMMIT and break the atomic restore (fail closed)" >&2
      exit 1
    fi

    # ONE atomic transaction, ONE psql session: restore SQL + privilege re-application + invariants + re-fence.
    #   BEGIN; <pg_restore script, which brackets itself in \restrict ... \unrestrict> <post-restore SQL> COMMIT;
    # COMMIT is only written after decrypt and pg_restore both succeed. Any upstream failure exits the group
    # before COMMIT (explicit `|| exit 1`: errexit is not relied on inside a pipeline group), psql hits EOF
    # inside the open transaction and the server rolls EVERYTHING back. Any SQL error stops psql
    # (ON_ERROR_STOP) before COMMIT, same rollback. pipefail turns either side's failure into a non-zero exit.
    # Post-restore steps:
    # 0) Assert no stray COMMIT ended the transaction mid-stream (the SET LOCAL marker only survives inside it),
    #    then RESET ALL to undo the dump's session SETs (search_path='', row_security=off, ...). RESET returns to
    #    the admin role's defaults, which may itself be search_path = '', so every relation below is public.-qualified.
    # 1) Re-apply 0005 privileges lost to --no-privileges: REVOKE PUBLIC on SECURITY DEFINER bp_timeline_id(),
    #    and (only if BP_TENANT_ROLE is set) GRANT EXECUTE to that role as a psql-quoted identifier.
    #    Then assert in-SQL that PUBLIC has no EXECUTE.
    # 2) overlay_epoch re-fencing (S23-03 / V-04): rotates overlay_epoch_uuid, bumps logical_seq,
    #    binds live pg_timeline_id + db_oid, logs EPOCH_ROTATED, and asserts exactly 1 row (id = 1) rotated.
    # All options precede --dbname so POSIXLY_CORRECT or a leading-dash URL cannot break option parsing.
    if ! {
      printf "BEGIN;\nSET LOCAL bp.atomic_restore = 'on';\n" || exit 1
      openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -pass env:BP_BACKUP_PASSPHRASE -in "$archive" \
        | pg_restore --clean --if-exists --no-owner --no-privileges -f - || exit 1
      cat <<'SQL' || exit 1
DO $$
BEGIN
  IF current_setting('bp.atomic_restore', true) IS DISTINCT FROM 'on' THEN
    RAISE EXCEPTION 'post-restore invariant failed: restore stream committed mid-transaction (partial restore may be visible; re-run restore)';
  END IF;
END $$;
RESET ALL;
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
DO $$
DECLARE
  rotated bigint;
BEGIN
  WITH rot AS (
    UPDATE public.overlay_epoch
    SET overlay_epoch_uuid = gen_random_uuid(),
        logical_seq = logical_seq + 1,
        pg_timeline_id = public.bp_timeline_id(),
        db_oid = (SELECT oid FROM pg_database WHERE datname = current_database()),
        updated_at = clock_timestamp()
    WHERE id = 1
    RETURNING overlay_epoch_uuid, logical_seq
  )
  INSERT INTO public.bp_overlay_events (event_seq, overlay_epoch_uuid, event_kind, logical_node_id, actor_id, payload_json)
  SELECT logical_seq, overlay_epoch_uuid, 'EPOCH_ROTATED', '__epoch__', 'backup-restore-reference', '{"reason":"post_restore_refence"}'::jsonb
  FROM rot;
  GET DIAGNOSTICS rotated = ROW_COUNT;
  IF rotated <> 1 THEN
    RAISE EXCEPTION 'post-restore invariant failed: overlay_epoch id = 1 re-fence rotated % rows (expected 1)', rotated;
  END IF;
END $$;
COMMIT;
SQL
    } | psql -X -w -v ON_ERROR_STOP=1 -v grant_tenant="$grant_tenant" -v tenant_role="$tenant_role" \
      --dbname="$BP_OVERLAY_URL"; then
      echo "ERROR: restore failed; the restore transaction was not committed and was rolled back (fail closed)" >&2
      exit 1
    fi
    echo "PASS restore complete (single atomic transaction): bp_timeline_id() PUBLIC EXECUTE revoked, overlay_epoch re-fenced on live timeline/db_oid"
    ;;

  *)
    usage
    ;;
esac
