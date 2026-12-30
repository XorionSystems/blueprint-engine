#!/usr/bin/env bash
# blueprint-forge encrypted PG16 backup & restore reference with mandatory overlay_epoch re-fencing.
#
# Recommended authenticated encryption alternative (preferred when `age` is installed):
#   pg_dump --format=custom --no-owner --no-privileges "$BP_OVERLAY_URL" \
#     | age --encrypt --recipient "$BP_BACKUP_AGE_RECIPIENT" --output /path/to/overlay.dump.age
#   age --decrypt --identity "$BP_BACKUP_AGE_KEY_FILE" /path/to/overlay.dump.age \
#     | pg_restore --clean --if-exists --single-transaction --no-owner --no-privileges --dbname="$BP_OVERLAY_URL"
#
# Default OpenSSL AES-256-CBC + mandatory SHA-256 integrity manifest usage:
#   BP_OVERLAY_URL="postgres://..." BP_BACKUP_PASSPHRASE="..." ./backup-restore-reference.sh backup /path/to/overlay.dump.enc
#   BP_OVERLAY_URL="postgres://..." BP_BACKUP_PASSPHRASE="..." ./backup-restore-reference.sh restore /path/to/overlay.dump.enc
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
    pg_dump --format=custom --no-owner --no-privileges "$BP_OVERLAY_URL" \
      | openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -pass env:BP_BACKUP_PASSPHRASE -out "$tmp"
    mv "$tmp" "$archive"
    sha256sum "$archive" > "${archive}.sha256"
    echo "PASS backup written: ${archive} (sha256 manifest: ${archive}.sha256)"
    ;;

  restore)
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
    openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -pass env:BP_BACKUP_PASSPHRASE -in "$archive" \
      | pg_restore --clean --if-exists --single-transaction --no-owner --no-privileges --dbname="$BP_OVERLAY_URL"

    # Mandatory post-restore overlay_epoch re-fencing (S23-03 / V-04):
    # Rotates overlay_epoch_uuid, bumps logical_seq, binds live pg_timeline_id + db_oid, and logs EPOCH_ROTATED.
    psql "$BP_OVERLAY_URL" -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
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
    echo "PASS restore complete and overlay_epoch re-fenced on live timeline/db_oid"
    ;;

  *)
    usage
    ;;
esac
