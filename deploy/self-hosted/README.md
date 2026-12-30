# blueprint-engine Self-Hosted OSS Kit

Run the full Postgres 16 Overlay Plane, rebuildable Fact Index, and loopback-guarded Query Plane (`HTTP + MCP`) locally with Docker Compose.

## Prerequisites
- Docker Engine / Docker Desktop with Compose v2
- `openssl`, `pg_dump`, `pg_restore`, `psql` (for encrypted backup/restore drills)

## Quickstart
```bash
cd deploy/self-hosted
cp .env.example .env
# Edit .env and replace every CHANGE_ME_* value with high-entropy secrets.
docker compose up -d --build
```

Verify health:
```bash
curl -fsS http://127.0.0.1:4319/healthz
```

## Security & Durability Defaults
- **PG16 data checksums:** `postgres:16-alpine` initializes with `POSTGRES_INITDB_ARGS="--data-checksums --auth-host=scram-sha-256 --auth-local=scram-sha-256"`. `bp-server` refuses to boot if `SHOW data_checksums` is not `on` (`BP_REQUIRE_CHECKSUMS=true`).
- **Hardened `pg_hba.conf`:** SCRAM-SHA-256 only, `sameuser` matching for tenant roles, and a fail-closed final `reject` catch-all.
- **Loopback publishing:** Both Postgres (`127.0.0.1:55432`) and `bp-server` (`127.0.0.1:4319`) bind host loopback only; `handleQueryPlaneRequest` rejects non-loopback `Host` and `Origin` headers.
- **Read-only container root:** `bp-server` runs as non-root UID `10001` with `read_only: true`, `tmpfs: /tmp`, and `no-new-privileges:true`.
- **Restore fencing:** If the overlay DB is restored to a new timeline or OID, `bp-server` fails closed until `overlay_epoch` is rotated.

## Encrypted Backup & Restore (with `overlay_epoch` Re-Fencing)
```bash
chmod +x backup-restore-reference.sh
export BP_OVERLAY_URL="postgres://bpforge:${BP_PG_PASSWORD}@127.0.0.1:55432/bp_overlay"
export BP_BACKUP_PASSPHRASE="$(openssl rand -hex 32)"

# Encrypted custom-format dump + SHA-256 manifest
./backup-restore-reference.sh backup ./backups/bp_overlay.dump.enc

# Decrypt, verify SHA-256, restore, and atomically rotate/re-fence overlay_epoch
./backup-restore-reference.sh restore ./backups/bp_overlay.dump.enc
```

After restoring the overlay DB, rebuild the separate Fact Index DB (`bp_fact_index`) from Git snapshots so watermarks match the rotated `overlay_epoch_uuid`.
