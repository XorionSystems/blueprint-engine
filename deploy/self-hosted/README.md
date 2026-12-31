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

The standalone engine-only stack needs `BP_PG_PASSWORD` and `BP_ENGINE_TOKEN` (>= 16 chars; `.env.example` lists both). Its container binds `0.0.0.0`, so the server fails closed unless `BP_ALLOWED_HOSTS` and a bearer token are set; the compose file sets both. Send `Authorization: Bearer $BP_ENGINE_TOKEN` on `/mcp` (`/healthz` needs none).

## Full Platform Stack (one command)
`docker-compose.platform.yml` boots the whole local Xorion Blueprint platform: Postgres 16, the engine (with the static C++23 `bp-native`), vault, planner, the MCPShield firewall, and the cloud API + web UI.

```bash
cd deploy/self-hosted
cp .env.example .env     # fill every empty value (generators inside); compose refuses empty secrets; never commit .env
docker compose -f docker-compose.platform.yml up --build
```

| Service | Host port (loopback only) | Image target | Real entrypoint | Health |
|---|---|---|---|---|
| `postgres` | `127.0.0.1:${BP_PG_PORT:-55432}` | `postgres:16-alpine@sha256:…` | `--data-checksums`, SCRAM, `pg_hba.platform.conf`, `postgres-init/` creates the non-superuser roles `bp_engine_app`/`bp_vault_app`/`bp_cloud_app` and their databases | `pg_isready` |
| `bp-engine` | `${BP_ENGINE_PORT:-4319}` | `Dockerfile` | `bun deploy/self-hosted/bp-server.ts` + `/usr/local/bin/bp-native` | `GET /healthz` |
| `bp-vault` | `${BP_VAULT_PORT:-4321}` | `Dockerfile.companion` `vault` | `blueprint-vault` `startVaultHub` (unix-socket MCP/LSP/admin, loopback TCP) via `companion/entry.ts vault` | `GET /healthz` (real DB + MCP `initialize` round-trip) |
| `bp-planner` | `${BP_PLANNER_PORT:-4322}` | `Dockerfile.companion` `planner` | `bp-plan mcp` (stdio) behind an HTTP wrapper; `POST /mcp` needs `BP_PLANNER_TOKEN` | `GET /healthz` (real MCP `initialize`) |
| `mcpshield-proxy` | `${BP_SHIELD_PORT:-4323}` | `Dockerfile.companion` `mcpshield` | `mcpshield-proxy` `startServer` (loopback core), bearer-injecting hop to `bp-engine` | `GET /healthz` (proves the pipeline refuses unauthenticated frames with `E_AUTH_REQUIRED`) |
| `bp-cloud` | `${BP_CLOUD_PORT:-4320}` | `Dockerfile.companion` `cloud` | `bun run src/index.ts` (API + compiled `web/dist`: `/app/`, `/app/duet.html`, `/marketplace/`, `/audit/`) | `GET /healthz` |
| `bp-bridge` (profile `bridge`) | none | `Dockerfile.companion` `bridge` | `bp join <hub-url>` BYO-compute enrollment (hub must be `https://` or loopback `http://`) | none (one-shot) |

**Build contexts.** The engine builds from this repo (`context: ../..`). The five sibling repos (`blueprint-vault`, `blueprint-planner`, `mcpshield-proxy`, `blueprint-forge-cloud-m4-duet`, `bp-cli`) are *named* build contexts (`additional_contexts`) resolved under `BP_WORKSPACE_ROOT` (default `../../..`, the directory that contains this checkout), so the whole workspace is never sent to the Docker daemon. Set `BP_WORKSPACE_ROOT` if your checkouts live elsewhere. The images are built from each sibling's **working tree as it is on disk**; pin your siblings to the commits you want before building.

**Hardening on every service:** `cap_drop: [ALL]`, `no-new-privileges`, `read_only: true` + bounded `tmpfs`, non-root user (uid `10001`; Postgres uses the image's own non-root uid `70` so the data volume stays owned correctly), explicit healthcheck, pinned base image digests, host ports on `127.0.0.1` only, no `docker.sock`, no secrets in any image or file (all from env).

**Least privilege & network.** No application service holds the cluster superuser (`bpforge` is bootstrap/operator-only; reach it with `docker exec` or the published loopback port). Engine, vault and cloud each connect as their own non-superuser role. The compose network is pinned to `172.29.77.0/24` and `pg_hba.platform.conf` allows only that range. Engine and cloud use separate `BP_ENGINE_SESSION_SECRET` / `BP_CLOUD_SESSION_SECRET`. Shield and planner tokens must be >= 32 hex chars, `CHANGE_ME*` values are refused, and every companion listener rejects a `Host` header outside its allowlist (421, DNS-rebinding defence). Note the engine is also published on `127.0.0.1:${BP_ENGINE_PORT}`: holders of the engine token can bypass the shield's policy; unpublish that port if the shield must be mandatory.

**Real-Docker smoke test** (isolated `-p bp-platform-smoke-$$` project, free loopback ports from `14319`, PG on `15532`+, throwaway in-memory secrets, `docker compose down -v` in an `EXIT` trap):
```bash
bash deploy/self-hosted/smoke-platform.sh   # prints PASS/FAIL per check, ends with SMOKE_EXIT=0
```
It audits every container (`Uid != 0`, `CapEff == 0000000000000000`, `NoNewPrivs`, `CapDrop ALL`, read-only rootfs, loopback port binds), runs `bp-native self-test|mcp-test|retriever-test` inside `bp-engine`, checks `bp-native` has no `libsqlite3.so`, probes every `/healthz`, and asserts HTTP `200` for `/app/duet.html`, `/app/index.html`, `/marketplace/index.html` plus `401` on unauthenticated `/v1/duet/loops`.

**`bp-native` supply chain.** The `native-builder` stage compiles `native/` with `cmake` + `g++` (C++23) against the official SQLite **3.55.0** amalgamation, pinned by SHA-256 (`c3408626…d782`; sqlite.org's published SHA3-256 `d1ae05ff…4214` was cross-checked), then runs `--version`, `self-test`, `retriever-test`, `mcp-test` and fails the build if `ldd` shows `libsqlite3` or an unresolved library. SQLite is linked statically; the runtime floor (`>= 3.51.3`, `!= 3.52.0`) is also enforced by `bp-native` itself.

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
