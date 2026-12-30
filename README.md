# Xorion Blueprint Core Engine (`blueprint-engine`)

Decoupled **4-Layer Verification Engine** (Static Check, Runtime Check, Outside Review, Build Check), incremental memo verification kernel, and **Fast Progressive Agent Query Plane (HTTP + MCP)** for software code contracts.

> **Zero runtime npm dependencies · 15 Postgres 16 SQL tables · Clang 19 C++23 AST + Polyglot intake · Compact (< 2 KB) MCP responses.**
> Hosted platform & documentation: [https://xorionsystems.cloud](https://xorionsystems.cloud)

---

## Architecture

- **Zero Dual Write-Authority (`migrations/`):**
  - *Immutable Fact Plane (Git-only):* canonical IR anchored to `repo@commit_sha:path#symbol`.
  - *Durable Overlay Plane (Postgres 16 `bp_overlay`):* [`migrations/overlay/0001_init.sql`](migrations/overlay/0001_init.sql)–[`0005_hosted_hardening.sql`](migrations/overlay/0005_hosted_hardening.sql) — monotonic `(overlay_epoch_uuid, logical_seq)` cursor with restore-timeline/DB-OID fencing, `v_node_verdict` 3-valued verdict view, output-hash retraction, single-CTE `FOR SHARE` ancestor checks, `clock_timestamp()` leases, tamper-evident `bp_ledger`, fenced `bp_ops_job` queue, DB-enforced independent-family `decision_receipts`, and least-privilege `bp_timeline_id()`.
  - *Rebuildable Fact Index (Postgres 16 `bp_fact_index`):* [`migrations/fact-index/0001_init.sql`](migrations/fact-index/0001_init.sql)–[`0003_simple_identifier_search.sql`](migrations/fact-index/0003_simple_identifier_search.sql) — zero-blackout shadow-table atomic swap, overlay watermark parity (`FACT_INDEX_SKEW`), lexical + exact-identifier + semantic symbol-graph retrieval, and `LEXICAL_CANDIDATE` quarantine.
- **4-Layer Verification & Incremental Memo Kernel:** [`forge/`](forge/) & [`packages/memo-kernel/`](packages/memo-kernel/) — RFC 8785 JCS closure hashing, streaming Clang 19 `clang++` C++23 STL AST & ABI extraction (`compile_commands.json` aware + realpath confinement), polyglot TypeScript/Go/Python/Rust/non-git intake, Runtime Check trace drift detection, Outside Review independent-family blind critic & witness verification, Build Check host-fingerprinted performance gate, and persistent `VerifyingMemoKernel`.
- **Fast Progressive Query Plane (HTTP/JSON + Streamable HTTP MCP):** [`packages/query-plane/`](packages/query-plane/) — loopback-guarded server with deterministic `_prefix`-first `< 2 KB` envelopes validated against [`schemas/envelope.schema.json`](schemas/envelope.schema.json), `MCP_TOOLS_SHA256` pin (re-pinned when `query_vector` was removed — see [`CHANGELOG.md`](CHANGELOG.md)), candidate-scoped `O(K + log N)` hybrid search (lexical FTS + exact-identifier GIN lookup + top-5 semantic neighbors; unknown tool arguments fail closed `400`), HMAC-SHA256 single-use-nonce overrides, and monotone post-compaction session recheck tokens.
- **Grounding, Tenancy & CLIs:** [`packages/grounding/`](packages/grounding/), [`packages/tenancy/`](packages/tenancy/), [`bin/bp-ingest`](bin/bp-ingest), [`bin/bp-gate`](bin/bp-gate) — fail-closed `503` advisory scanning, independent source validation, PG-backed holds & rate limiting, DB-per-tenant SCRAM-SHA-256 isolation, approval receipt verification (`bp-gate verify-receipt`), cross-branch conflict checking (`bp-gate check-merge`), test-impact routing (`bp-gate test-impact`), and check-layer enforcement (`bp-gate check-truth`).

---

## Self-Hosted Quickstart (Docker Compose)

```bash
git clone https://github.com/XorionSystems/blueprint-engine.git
cd blueprint-engine/deploy/self-hosted
cp .env.example .env
# Edit .env and set a strong BP_PG_PASSWORD (leave optional HMAC secrets blank or set 32+ random chars).
docker compose up -d --build
curl -fsS http://127.0.0.1:4319/healthz
```

Index a repository into your self-hosted databases and connect an MCP client:

```bash
# Load your local .env so BP_PG_PASSWORD is available
set -a; . ./.env; set +a

# Ingest a local repository into Postgres 16 overlay + fact index
../../bin/bp-ingest \
  --repo /path/to/your/repo \
  --overlay-url "postgres://${BP_PG_USER:-bpforge}:${BP_PG_PASSWORD}@127.0.0.1:${BP_PG_PORT:-55432}/bp_overlay" \
  --fact-url "postgres://${BP_PG_USER:-bpforge}:${BP_PG_PASSWORD}@127.0.0.1:${BP_PG_PORT:-55432}/bp_fact_index"
```

MCP client configuration (Claude Code, Cursor, Antigravity, Windsurf):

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

See [`deploy/self-hosted/README.md`](deploy/self-hosted/README.md) for encrypted backup/restore drills and `overlay_epoch` re-fencing.

---

## CLI Reference

### `bin/bp-ingest`
Ingests a Git repository or directory (C++23 via `clang++` + polyglot symbol graph), optionally inspects Postgres/SQLite/migration directories, and writes verified snapshots into `bp_overlay` and `bp_fact_index`.

```bash
bin/bp-ingest --repo <DIR> [--overlay-url <PG_URL>] [--fact-url <PG_URL>] [--pg <URL>] [--sqlite <FILE>] [--migrations <DIR>] [--max-clang-files <N>] [--frontend-timeout-ms <N>] [--tu-cache-dir <DIR|off>] [--json]
```

Clean `clang++` extractions are cached per translation unit, in a separate `0700` directory for each repo root, under `~/.cache/blueprint-engine/tu`. Set `BP_TU_CACHE_DIR` to move the cache, or to `off` / `0` to disable it. A location inside the ingested repo is refused. The C++ frontend facts report `clang_cache_hits` and `clang_cache_misses`.

### `bin/bp-gate`
Enforces fail-closed merge, receipt, impact, and truth checks:

```bash
# Verify a Decision Card approval receipt against current overlay state
bin/bp-gate verify-receipt --receipt receipt.json --overlay-url "$BP_OVERLAY_URL"

# Verify cross-branch semantic OCC merge plan (JSON with {base_branch, head_branch, node_ids})
bin/bp-gate check-merge --plan merge-plan.json --overlay-url "$BP_OVERLAY_URL"

# Compute impacted test files from changed source files
bin/bp-gate test-impact --repo . --changed src/foo.ts,src/bar.cpp [--tu-cache-dir <DIR|off>] [--run]

# Run Runtime (raw_records, otel_spans, strace_log, explain_plan, sanitizer_log), Outside Review, or Build Check layers
bin/bp-gate check-truth --layer runtime --input trace-input.json [--mode shadow] [--sarif]
bin/bp-gate check-truth --kind formal --input formal-input.json [--mode shadow] [--sarif]
```

---

## Developer Verification & Local Test Setup

Running the full Postgres 16 test suite requires **Bun 1.5+**, **Clang (`clang++`)**, **`psql`**, and a local Postgres 16 instance:

```bash
# 1. Start a disposable PG16 test container
docker run -d --name bp-forge-pg-test \
  -e POSTGRES_USER=bpforge \
  -e POSTGRES_PASSWORD=bpforge_test_only \
  -e POSTGRES_DB=bp_overlay \
  -p 127.0.0.1:55432:5432 postgres:16

# 2. Initialize bp_fact_index and apply migrations
psql "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/postgres" -v ON_ERROR_STOP=1 -c "CREATE DATABASE bp_fact_index;"
for f in migrations/overlay/*.sql; do psql "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_overlay" -v ON_ERROR_STOP=1 -f "$f"; done
for f in migrations/fact-index/*.sql; do psql "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_fact_index" -v ON_ERROR_STOP=1 -f "$f"; done

# 3. Run tests and the base-ref governance gate
bun test --randomize
/bin/bash bin/gate
```

On Linux hosts without macOS Xcode clang, set `BP_HOST_PROFILE=spark` when running `bin/gate`.

---

## Contributing & Security

- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) for DCO sign-off, complexity budgets, and dual-licensing contribution terms.
- **Security:** See [SECURITY.md](SECURITY.md) for vulnerability reporting and fail-closed security invariants.

## License

Licensed under the **GNU Affero General Public License v3.0 (`AGPL-3.0-only`)**. See [LICENSE](LICENSE) for the full text.

**Commercial License:** Teams and organizations that require non-copyleft commercial terms can use hosted **Xorion Blueprint (Hosted)** or request a commercial license from **Xorion Systems LLC** ([https://xorionsystems.cloud/pricing/](https://xorionsystems.cloud/pricing/) · `contact@xorionsystems.com`).
