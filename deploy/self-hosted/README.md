# blueprint-engine Self-Hosted OSS Kit

Run the full Postgres 16 Overlay Plane, rebuildable Fact Index, and loopback-guarded Query Plane (`HTTP + MCP`) locally with Docker Compose.

## Prerequisites
- Docker Engine / Docker Desktop with Compose v2
- `openssl`, `pg_dump`, `pg_restore`, `psql` (for encrypted backup/restore drills)

## Quickstart
```bash
cd deploy/self-hosted
cp .env.example .env
# Edit .env: set a strong BP_PG_PASSWORD (hex/alphanumeric).
# Leave BP_SESSION_SECRET / BP_OVERRIDE_KEY_SECRET blank to disable, or set 32+ random chars (e.g. `openssl rand -hex 32`).
docker compose up -d --build
```

Verify health & MCP readiness:
```bash
curl -fsS http://127.0.0.1:${BP_PORT:-4319}/healthz
curl -fsS -X POST http://127.0.0.1:${BP_PORT:-4319}/mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

## Ingest a Repository & Connect an MCP Client
Run `bp-ingest` from the host against the loopback Postgres 16 databases (or inside `bp-server` where `/app/bin` is on `PATH`):
```bash
set -a; . ./.env; set +a
../../bin/bp-ingest \
  --repo /path/to/your/repo \
  --overlay-url "postgres://${BP_PG_USER:-bpforge}:${BP_PG_PASSWORD}@127.0.0.1:${BP_PG_PORT:-55432}/bp_overlay" \
  --fact-url "postgres://${BP_PG_USER:-bpforge}:${BP_PG_PASSWORD}@127.0.0.1:${BP_PG_PORT:-55432}/bp_fact_index"
```

Point Claude Code, Cursor, Antigravity, or Windsurf at your local Streamable HTTP MCP endpoint:
```json
{
  "mcpServers": {
    "xorion-blueprint": {
      "type": "http",
      "url": "http://127.0.0.1:4319/mcp"
    }
  }
}
```

## Security & Durability Defaults
- **PG16 data checksums:** `postgres:16-alpine` initializes with `POSTGRES_INITDB_ARGS="--data-checksums --auth-host=scram-sha-256 --auth-local=scram-sha-256"`. `bp-server` refuses to boot if `SHOW data_checksums` is not `on` (`BP_REQUIRE_CHECKSUMS=true`).
- **Hardened `pg_hba.conf`:** SCRAM-SHA-256 only, `sameuser` matching for tenant roles, and a fail-closed final `reject` catch-all.
- **Placeholder secret rejection:** `bp-server` refuses to start if `BP_SESSION_SECRET` or `BP_OVERRIDE_KEY_SECRET` is set to a `CHANGE_ME*` placeholder or fewer than 32 characters.
- **Loopback publishing:** Both Postgres (`127.0.0.1:55432`) and `bp-server` (`127.0.0.1:4319`) bind host loopback only; `handleQueryPlaneRequest` rejects non-loopback `Host` and `Origin` headers. Note: containers on the same Docker bridge can reach `bp-server:4319` directly; run untrusted workloads on separate Docker networks.
- **Read-only container root:** `bp-server` runs as non-root UID `10001` with `read_only: true`, `tmpfs: /tmp`, and `no-new-privileges:true`.
- **Restore fencing:** If the overlay DB is restored to a new timeline or OID, `bp-server` fails closed until `overlay_epoch` is rotated.

## Encrypted Backup & Restore (with `overlay_epoch` Re-Fencing)
```bash
set -a; . ./.env; set +a
chmod +x backup-restore-reference.sh
export BP_OVERLAY_URL="postgres://${BP_PG_USER:-bpforge}:${BP_PG_PASSWORD}@127.0.0.1:${BP_PG_PORT:-55432}/bp_overlay"
export BP_BACKUP_PASSPHRASE="$(openssl rand -hex 32)"

# Encrypted custom-format dump + SHA-256 manifest
./backup-restore-reference.sh backup ./backups/bp_overlay.dump.enc

# Decrypt, verify SHA-256, restore, and atomically rotate/re-fence overlay_epoch
./backup-restore-reference.sh restore ./backups/bp_overlay.dump.enc
```

After restoring the overlay DB, rebuild the separate Fact Index DB (`bp_fact_index`) from Git snapshots so watermarks match the rotated `overlay_epoch_uuid`.
