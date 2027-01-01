#!/usr/bin/env bash
# Real end-to-end smoke for docker-compose.platform.yml: isolated project, ephemeral loopback ports, throwaway secrets
# (generated in memory, never written to disk or printed), full hardening audit via docker inspect, deterministic teardown.
#   bash deploy/self-hosted/smoke-platform.sh            # exit 0 only if EVERY check passes
#   BP_SMOKE_KEEP=1 ...                                  # leave the stack up for debugging (teardown skipped)
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT="bp-platform-smoke-$$"
COMPOSE=(docker compose -p "$PROJECT" -f "$HERE/docker-compose.platform.yml")
FAILS=0
STARTED=0

pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; FAILS=$((FAILS + 1)); }
check() { local name="$1" out; shift; if out="$("$@" 2>&1)"; then pass "$name"; else fail "$name"; printf '%s\n' "$out" | tail -n 8 | sed 's/^/      | /'; fi; }

teardown() {
  local rc=$?
  [ "$FAILS" -gt 0 ] && rc=1
  if [ "${BP_SMOKE_KEEP:-0}" = "1" ]; then echo "KEEP  stack left running: project=$PROJECT"; exit "$rc"; fi
  if [ "$STARTED" = "1" ]; then
    echo "--- teardown: docker compose down -v --remove-orphans ($PROJECT)"
    "${COMPOSE[@]}" down -v --remove-orphans --timeout 20 >/dev/null 2>&1
    local left_c left_v
    left_c="$(docker ps -a -q --filter "label=com.docker.compose.project=$PROJECT" | wc -l | tr -d ' ')"
    left_v="$(docker volume ls -q --filter "label=com.docker.compose.project=$PROJECT" | wc -l | tr -d ' ')"
    if [ "$left_c" = "0" ] && [ "$left_v" = "0" ]; then echo "PASS  teardown clean: containers=0 volumes=0 (project $PROJECT)"
    else echo "FAIL  teardown left containers=$left_c volumes=$left_v"; rc=1; fi
  fi
  echo "SMOKE_EXIT=$rc"
  exit "$rc"
}
trap teardown EXIT

command -v docker >/dev/null || { echo "docker not found"; exit 1; }
command -v openssl >/dev/null || { echo "openssl not found"; exit 1; }
command -v curl >/dev/null || { echo "curl not found"; exit 1; }
echo "docker: $(docker version --format '{{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}}')  project: $PROJECT"

# --- ephemeral loopback ports that do not collide with anything already listening --------------------------------------
free_port() { local p="$1"; while (echo >/dev/tcp/127.0.0.1/"$p") 2>/dev/null; do p=$((p + 1)); done; echo "$p"; }
base="$(free_port "${BP_SMOKE_PORT_BASE:-14319}")"
export BP_ENGINE_PORT="$base" BP_CLOUD_PORT="$((base + 1))" BP_VAULT_PORT="$((base + 2))" BP_PLANNER_PORT="$((base + 3))" BP_SHIELD_PORT="$((base + 4))"
for p in "$BP_CLOUD_PORT" "$BP_VAULT_PORT" "$BP_PLANNER_PORT" "$BP_SHIELD_PORT"; do
  if (echo >/dev/tcp/127.0.0.1/"$p") 2>/dev/null; then BP_ENGINE_PORT=0; fi
done
[ "$BP_ENGINE_PORT" = "0" ] && { echo "port block starting at $base is not free"; exit 1; }
export BP_PG_PORT="$(free_port "${BP_SMOKE_PG_PORT:-15532}")"

# --- throwaway secrets (process env only) -------------------------------------------------------------------------------
export BP_PG_USER=bpforge BP_PG_PASSWORD="$(openssl rand -hex 16)" BP_ENGINE_TOKEN="$(openssl rand -hex 16)" BP_SHIELD_TOKEN="$(openssl rand -hex 16)"
export BP_PLANNER_TOKEN="$(openssl rand -hex 16)" BP_VAULT_HUB_PASSWORD="$(openssl rand -hex 16)" BP_VAULT_READER_PASSWORD="$(openssl rand -hex 16)"
export BP_VAULT_ACK_KEY_HEX="$(openssl rand -hex 32)" BP_CLOUD_MASTER_KEK_HEX="$(openssl rand -hex 32)"
export BP_ENGINE_SESSION_SECRET="$(openssl rand -hex 32)" BP_CLOUD_SESSION_SECRET="$(openssl rand -hex 32)"
export BP_ENGINE_DB_PASSWORD="$(openssl rand -hex 16)" BP_VAULT_DB_PASSWORD="$(openssl rand -hex 16)" BP_CLOUD_DB_PASSWORD="$(openssl rand -hex 16)"
SECRET_NAMES=(BP_PG_PASSWORD BP_ENGINE_TOKEN BP_SHIELD_TOKEN BP_PLANNER_TOKEN BP_VAULT_HUB_PASSWORD BP_VAULT_READER_PASSWORD BP_VAULT_ACK_KEY_HEX BP_CLOUD_MASTER_KEK_HEX BP_ENGINE_SESSION_SECRET BP_CLOUD_SESSION_SECRET BP_ENGINE_DB_PASSWORD BP_VAULT_DB_PASSWORD BP_CLOUD_DB_PASSWORD)
export BP_WORKSPACE_ROOT="${BP_WORKSPACE_ROOT:-$HERE/../../..}"
echo "ports: engine=$BP_ENGINE_PORT cloud=$BP_CLOUD_PORT vault=$BP_VAULT_PORT planner=$BP_PLANNER_PORT shield=$BP_SHIELD_PORT pg=$BP_PG_PORT"

check "compose config valid" "${COMPOSE[@]}" config -q
check "engine and cloud use DISTINCT session secrets" bash -c '[ "$BP_ENGINE_SESSION_SECRET" != "$BP_CLOUD_SESSION_SECRET" ]'
check "compose network pins subnet 172.29.77.0/24" bash -c "${COMPOSE[*]} config --format json | python3 -c 'import json,sys; c=json.load(sys.stdin); sys.exit(0 if c[\"networks\"][\"default\"][\"ipam\"][\"config\"][0][\"subnet\"]==\"172.29.77.0/24\" else 1)'"
check "bridge (profile) is hardened + has a real healthcheck" bash -c "${COMPOSE[*]} --profile bridge config --format json | python3 -c '
import json,sys
b=json.load(sys.stdin)[\"services\"][\"bp-bridge\"]
ok=b.get(\"read_only\") and \"ALL\" in b.get(\"cap_drop\",[]) and \"no-new-privileges:true\" in b.get(\"security_opt\",[]) and \"exit(0)\" not in \" \".join(b[\"healthcheck\"][\"test\"][-1:]) and \"/proc/1/cmdline\" in \" \".join(b[\"healthcheck\"][\"test\"])
sys.exit(0 if ok else 1)'"

# --- build + boot -----------------------------------------------------------------------------------------------------
STARTED=1
"${COMPOSE[@]}" up -d --build > "${TMPDIR:-/tmp}/$PROJECT.up.log" 2>&1; up_rc=$?
tail -n 25 "${TMPDIR:-/tmp}/$PROJECT.up.log"
[ "$up_rc" = 0 ] && pass "compose up --build" || { fail "compose up --build exit $up_rc"; exit 1; }
SERVICES=(postgres bp-engine bp-vault bp-planner mcpshield-proxy bp-cloud)

for svc in "${SERVICES[@]}"; do
  cid=""; deadline=$((SECONDS + ${BP_SMOKE_TIMEOUT:-150}))
  while [ "$SECONDS" -lt "$deadline" ]; do
    cid="$("${COMPOSE[@]}" ps -q "$svc" 2>/dev/null | head -n1)"
    st="$([ -n "$cid" ] && docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}nohealth{{end}}' "$cid" 2>/dev/null || echo none)"
    [ "$st" = "healthy" ] && break
    [ "$(docker inspect -f '{{.State.Status}}' "$cid" 2>/dev/null)" = "exited" ] && break
    sleep 2
  done
  st="$([ -n "$cid" ] && docker inspect -f '{{.State.Health.Status}}' "$cid" 2>/dev/null || echo none)"
  if [ "$st" = "healthy" ]; then pass "docker health: $svc healthy"; else fail "docker health: $svc = $st"; "${COMPOSE[@]}" logs --no-color --tail 25 "$svc" 2>&1 | sed 's/^/      /'; fi
done

# --- /healthz over the published loopback ports -----------------------------------------------------------------------
code() { curl -sS -o /dev/null -m 8 -w '%{http_code}' "$@" 2>/dev/null || echo 000; }
body() { curl -sS -m 8 "$@" 2>/dev/null; }
for pair in "bp-engine:$BP_ENGINE_PORT" "bp-cloud:$BP_CLOUD_PORT" "bp-vault:$BP_VAULT_PORT" "bp-planner:$BP_PLANNER_PORT" "mcpshield-proxy:$BP_SHIELD_PORT"; do
  name="${pair%%:*}"; port="${pair##*:}"; c="$(code "http://127.0.0.1:$port/healthz")"
  [ "$c" = "200" ] && pass "GET 127.0.0.1:$port/healthz -> 200 ($name): $(body "http://127.0.0.1:$port/healthz" | cut -c1-90)" || fail "GET 127.0.0.1:$port/healthz -> $c ($name)"
done
pg_cid="$("${COMPOSE[@]}" ps -q postgres | head -n1)"
psql_su() { docker exec -e PGPASSWORD="$BP_PG_PASSWORD" "$pg_cid" psql -h 127.0.0.1 -U bpforge -d bp_overlay -Atc "$1"; }
check "postgres data_checksums=on" bash -c "[ \"\$(docker exec -e PGPASSWORD='$BP_PG_PASSWORD' $pg_cid psql -h 127.0.0.1 -U bpforge -d bp_overlay -Atc 'SHOW data_checksums')\" = on ]"
check "postgres password_encryption=scram-sha-256" bash -c "[ \"\$(docker exec -e PGPASSWORD='$BP_PG_PASSWORD' $pg_cid psql -h 127.0.0.1 -U bpforge -d bp_overlay -Atc 'SHOW password_encryption')\" = scram-sha-256 ]"
check "postgres: every stored role password is SCRAM-SHA-256" bash -c "[ \"\$(docker exec -e PGPASSWORD='$BP_PG_PASSWORD' $pg_cid psql -h 127.0.0.1 -U bpforge -d bp_overlay -Atc \"select count(*) from pg_authid where rolpassword is not null and rolpassword not like 'SCRAM-SHA-256\\$%'\")\" = 0 ]"
check "postgres: service roles are NOT superuser (bp_engine_app,bp_vault_app,bp_cloud_app)" bash -c "[ \"\$(docker exec -e PGPASSWORD='$BP_PG_PASSWORD' $pg_cid psql -h 127.0.0.1 -U bpforge -d bp_overlay -Atc \"select count(*) from pg_roles where rolname in ('bp_engine_app','bp_vault_app','bp_cloud_app') and (rolsuper or rolreplication or rolbypassrls)\")\" = 0 ]"
check "postgres: wrong password for bp_engine_app is rejected over TCP" bash -c "! docker exec -e PGPASSWORD=wrong-password-wrong-password $pg_cid psql -h postgres -U bp_engine_app -d bp_overlay -Atc 'select 1' >/dev/null 2>&1"
check "postgres: bp_engine_app (service role) logs in with its own password" bash -c "docker exec -e PGPASSWORD='$BP_ENGINE_DB_PASSWORD' $pg_cid psql -h postgres -U bp_engine_app -d bp_overlay -Atc 'select 1' | grep -qx 1"
check "postgres: bp_engine_app cannot read pg_authid / COPY PROGRAM (no superuser)" bash -c "! docker exec -e PGPASSWORD='$BP_ENGINE_DB_PASSWORD' $pg_cid psql -h postgres -U bp_engine_app -d bp_overlay -Atc \"select rolpassword from pg_authid limit 1\" >/dev/null 2>&1 && ! docker exec -e PGPASSWORD='$BP_ENGINE_DB_PASSWORD' $pg_cid psql -h postgres -U bp_engine_app -d bp_overlay -Atc \"create temp table t(x text); copy t from program 'id'\" >/dev/null 2>&1"
check "postgres databases bp_overlay,bp_fact_index,bp_control,bp_vault exist" bash -c "[ \"\$(docker exec -e PGPASSWORD='$BP_PG_PASSWORD' $pg_cid psql -h 127.0.0.1 -U bpforge -d bp_overlay -Atc \"select count(*) from pg_database where datname in ('bp_overlay','bp_fact_index','bp_control','bp_vault')\")\" = 4 ]"

# --- container hardening audit (EVERY compose container) --------------------------------------------------------------
for svc in "${SERVICES[@]}"; do
  cid="$("${COMPOSE[@]}" ps -q "$svc" | head -n1)"; [ -n "$cid" ] || { fail "hardening: $svc has no container"; continue; }
  uid="$(docker exec "$cid" id -u 2>/dev/null)"
  capeff="$(docker exec "$cid" sh -c "grep '^CapEff' /proc/1/status | awk '{print \$2}'" 2>/dev/null)"
  nnp="$(docker exec "$cid" sh -c "grep '^NoNewPrivs' /proc/1/status | awk '{print \$2}'" 2>/dev/null)"
  capdrop="$(docker inspect -f '{{json .HostConfig.CapDrop}}' "$cid")"; secopt="$(docker inspect -f '{{json .HostConfig.SecurityOpt}}' "$cid")"
  rorootfs="$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$cid")"; privileged="$(docker inspect -f '{{.HostConfig.Privileged}}' "$cid")"
  binds="$(docker inspect -f '{{range .NetworkSettings.Ports}}{{range .}}{{.HostIp}} {{end}}{{end}}' "$cid")"
  ok=1
  [ -n "$uid" ] && [ "$uid" != "0" ] || ok=0
  [ "$capeff" = "0000000000000000" ] || ok=0
  [ "$nnp" = "1" ] || ok=0
  case "$capdrop" in *ALL*) ;; *) ok=0 ;; esac
  case "$secopt" in *no-new-privileges*) ;; *) ok=0 ;; esac
  [ "$rorootfs" = "true" ] && [ "$privileged" = "false" ] || ok=0
  for h in $binds; do [ "$h" = "127.0.0.1" ] || ok=0; done
  line="$svc: Uid=$uid CapEff=$capeff NoNewPrivs=$nnp CapDrop=$capdrop SecurityOpt=$secopt ReadonlyRootfs=$rorootfs Privileged=$privileged HostIp=[${binds% }]"
  [ "$ok" = 1 ] && pass "hardening $line" || fail "hardening $line"
done

# --- engine: bp-native inside the running container --------------------------------------------------------------------
eng="$("${COMPOSE[@]}" ps -q bp-engine | head -n1)"
check "bp-native --version (sqlite 3.55.0)" bash -c "docker exec $eng bp-native --version | grep -q '\"sqlite_version\":\"3.55.0\"'"
check "bp-native self-test" docker exec "$eng" bp-native self-test
check "bp-native mcp-test" docker exec "$eng" bp-native mcp-test
check "bp-native retriever-test" docker exec "$eng" bp-native retriever-test
check "bp-native has ZERO libsqlite3.so dynamic dependency" bash -c "docker exec $eng ldd /usr/local/bin/bp-native | grep -q libc.so && ! docker exec $eng ldd /usr/local/bin/bp-native | grep -qi libsqlite3"
check "engine process runs as non-root uid 10001" bash -c "[ \"\$(docker exec $eng id -u)\" = 10001 ]"

# --- HTTP truth table --------------------------------------------------------------------------------------------------
cloud="http://127.0.0.1:$BP_CLOUD_PORT"
for path in /app/duet.html /app/index.html /marketplace/index.html; do
  c="$(code "$cloud$path")"; [ "$c" = "200" ] && pass "GET $path -> 200" || fail "GET $path -> $c"
done
c="$(code "$cloud/v1/duet/loops")"; [ "$c" = "401" ] && pass "GET /v1/duet/loops (no auth) -> 401" || fail "GET /v1/duet/loops (no auth) -> $c (want 401)"
c="$(code -X POST -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' "http://127.0.0.1:$BP_ENGINE_PORT/mcp")"; [ "$c" = "401" ] && pass "POST engine /mcp (no bearer) -> 401" || fail "POST engine /mcp (no bearer) -> $c"
c="$(code -X POST -H "authorization: Bearer $BP_ENGINE_TOKEN" -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' "http://127.0.0.1:$BP_ENGINE_PORT/mcp")"; [ "$c" = "200" ] && pass "POST engine /mcp (bearer) tools/list -> 200" || fail "POST engine /mcp (bearer) -> $c"
RPC='{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
c="$(code -X POST -H 'content-type: application/json' -d "$RPC" "http://127.0.0.1:$BP_SHIELD_PORT/mcp")"
b="$(body -X POST -H 'content-type: application/json' -d "$RPC" "http://127.0.0.1:$BP_SHIELD_PORT/mcp")"
{ [ "$c" = "401" ] && printf '%s' "$b" | grep -q E_AUTH_REQUIRED; } && pass "POST shield /mcp (no token) -> exactly 401 E_AUTH_REQUIRED" || fail "POST shield /mcp (no token) -> $c (want 401 E_AUTH_REQUIRED)"
SH="http://127.0.0.1:$BP_SHIELD_PORT/mcp"; AUTH="authorization: Bearer $BP_SHIELD_TOKEN"; JT='content-type: application/json'
INIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"smoke","version":"0"}}}'
b="$(body -X POST -H "$AUTH" -H "$JT" -d "$INIT" "$SH")"; c="$(code -X POST -H "$AUTH" -H "$JT" -d "$INIT" "$SH")"
{ [ "$c" = "503" ] && printf '%s' "$b" | grep -q E_ALLOWLIST_INVALID; } && pass "shield: valid client token passes auth, then fails CLOSED (503 E_ALLOWLIST_INVALID) until an operator-signed allowlist is applied" || fail "shield valid-token initialize -> $c $(printf '%s' "$b" | cut -c1-100) (want 503 E_ALLOWLIST_INVALID)"
# The bearer-injecting loopback hop -> bp-engine leg, proven inside the shield container (token never leaves the container / argv)
shield_cid0="$("${COMPOSE[@]}" ps -q mcpshield-proxy | head -n1)"
hop="$(docker exec "$shield_cid0" bun -e '
const j={"content-type":"application/json"},b=JSON.stringify({jsonrpc:"2.0",id:1,method:"tools/list"}),h="http://127.0.0.1:14319";
const ok=(await fetch(h+"/mcp",{method:"POST",headers:j,body:b})).status;
const rel=(await fetch(h+"//evil.example/x",{method:"POST",headers:j,body:b})).status;
console.log(ok,rel);' 2>&1)"
[ "$hop" = "200 400" ] && pass "shield hop -> bp-engine: bearer injected (tools/list 200 with no client auth) and //protocol-relative path refused (400)" || fail "shield hop result '$hop' (want '200 400')"
c="$(code -X POST -H 'authorization: Bearer wrong-token-wrong-token-wrong-token' -H 'content-type: application/json' -d "$RPC" "http://127.0.0.1:$BP_SHIELD_PORT/mcp")"; [ "$c" = "401" ] && pass "POST shield /mcp (wrong token) -> 401" || fail "POST shield /mcp (wrong token) -> $c"
c="$(code -X POST -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":7,"method":"tools/list"}' "http://127.0.0.1:$BP_PLANNER_PORT/mcp")"; [ "$c" = "401" ] && pass "POST planner /mcp (no bearer) -> exactly 401" || fail "POST planner /mcp (no bearer) -> $c"
c="$(code -X POST -H "authorization: Bearer $BP_PLANNER_TOKEN" -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":7,"method":"tools/list"}' "http://127.0.0.1:$BP_PLANNER_PORT/mcp")"; [ "$c" = "200" ] && pass "POST planner /mcp (bearer) tools/list -> 200" || fail "POST planner /mcp (bearer) -> $c"
b="$(body -X POST -H "authorization: Bearer $BP_PLANNER_TOKEN" -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":"abc-42","method":"tools/list"}' "http://127.0.0.1:$BP_PLANNER_PORT/mcp")"
printf '%s' "$b" | grep -q '"id":"abc-42"' && pass "planner reply routed by JSON-RPC id (client id preserved)" || fail "planner reply id mismatch: $(printf '%s' "$b" | cut -c1-120)"
# desync regression: a notification + garbage must not break later requests or /healthz
code -X POST -H "authorization: Bearer $BP_PLANNER_TOKEN" -H 'content-type: application/json' -d '{"jsonrpc":"2.0","method":"notifications/initialized"}' "http://127.0.0.1:$BP_PLANNER_PORT/mcp" >/dev/null
c1="$(code -X POST -H "authorization: Bearer $BP_PLANNER_TOKEN" -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":9,"method":"tools/list"}' "http://127.0.0.1:$BP_PLANNER_PORT/mcp")"
c2="$(code "http://127.0.0.1:$BP_PLANNER_PORT/healthz")"
{ [ "$c1" = "200" ] && [ "$c2" = "200" ]; } && pass "planner stays in sync after a notification (tools/list=$c1 healthz=$c2)" || fail "planner desynced (tools/list=$c1 healthz=$c2)"
# DNS-rebinding defence: hostile Host header refused on every companion listener
for pair in "planner:$BP_PLANNER_PORT" "shield:$BP_SHIELD_PORT" "vault:$BP_VAULT_PORT"; do
  c="$(code -H 'Host: attacker.example:80' "http://127.0.0.1:${pair##*:}/healthz")"; [ "$c" = "421" ] && pass "hostile Host header refused on ${pair%%:*} -> 421" || fail "hostile Host on ${pair%%:*} -> $c (want 421)"
done
c="$(code -X POST -H 'Host: attacker.example:80' -H "authorization: Bearer $BP_SHIELD_TOKEN" -H 'content-type: application/json' -d "$RPC" "http://127.0.0.1:$BP_SHIELD_PORT/mcp")"; [ "$c" = "421" ] && pass "rebinding POST /mcp with a valid shield token still refused -> 421" || fail "rebinding POST /mcp -> $c (want 421)"
# placeholder / weak secrets are rejected at boot (throwaway placeholder values, separate throwaway port)
plan_cid="$("${COMPOSE[@]}" ps -q bp-planner | head -n1)"; shield_cid="$("${COMPOSE[@]}" ps -q mcpshield-proxy | head -n1)"
check "planner refuses a CHANGE_ME placeholder token" bash -c "o=\$(docker exec -e BP_PLANNER_PORT=4999 -e BP_PLANNER_TOKEN=CHANGE_ME_0123456789abcdef0123456789 $plan_cid bun /opt/companion/entry.ts planner 2>&1); echo \"\$o\" | grep -q INVALID_SECRET"
check "shield refuses a short/placeholder token" bash -c "o=\$(docker exec -e BP_SHIELD_PORT=4998 -e BP_SHIELD_TOKEN=CHANGE_ME_openssl_rand_hex_16 $shield_cid bun /opt/companion/entry.ts shield 2>&1); echo \"\$o\" | grep -q INVALID_SECRET"
check "/healthz failure path is generic (E_UNHEALTHY; no error text in response body)" bash -c "grep -q E_UNHEALTHY '$HERE/companion/entry.ts' && ! grep -q 'json({ ok: false, service, error' '$HERE/companion/entry.ts'"

# --- no baked secrets: image config env/labels/history must contain none of this run's secret values -----------------------
check "images: zero baked secrets (docker inspect Env/Labels + docker history)" bash -c '
for img in bp-platform/bp-engine bp-platform/bp-vault bp-platform/bp-planner bp-platform/mcpshield-proxy bp-platform/bp-cloud; do
  dump="$(docker image inspect "$img:local" --format "{{json .Config.Env}} {{json .Config.Labels}} {{json .Config.Cmd}}"; docker history --no-trunc "$img:local")"
  for n in '"${SECRET_NAMES[*]}"'; do v="${!n}"; if printf "%s" "$dump" | grep -qF -- "$v"; then echo "image $img bakes $n"; exit 1; fi; done
  if printf "%s" "$dump" | grep -qiE "CHANGE_?ME"; then echo "image $img contains a CHANGE_ME placeholder"; exit 1; fi
done'
# --- images ------------------------------------------------------------------------------------------------------------
echo "--- image sizes"
for img in bp-platform/bp-engine bp-platform/bp-vault bp-platform/bp-planner bp-platform/mcpshield-proxy bp-platform/bp-cloud; do
  docker image ls "$img:local" --format '    {{.Repository}}:{{.Tag}}  {{.Size}}'
done
exit 0
