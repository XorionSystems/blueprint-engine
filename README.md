# blueprint-engine

Decoupled **4-Truth Mechanical Forge + S25 Verifying-Trace Hybrid Kernel + Fast Progressive Agent Query Plane** for software code contracts.

> **Status:** Headless Wave 6 engine (Postgres 16 dual-plane storage, 4-Truth Forge + S25 Hybrid Memo Kernel, HTTP/JSON + MCP Query Plane, `bp-ingest` / `bp-gate` CLIs, and base-ref governance gate). Strictly standalone and isolated from other Xorion repositories.

## Architecture
- **Zero Dual Write-Authority (15 SQL tables, 0 runtime npm dependencies):**
  - *Immutable Fact Plane (Git-only):* canonical IR anchored to `repo@commit_sha:path#symbol`.
  - *Durable Overlay Plane (Postgres 16 `bp_overlay`):* [`migrations/overlay/0001_init.sql`](migrations/overlay/0001_init.sql)–[`0004_engine_wiring.sql`](migrations/overlay/0004_engine_wiring.sql) — monotonic `(overlay_epoch_uuid, logical_seq)` cursor with restore-timeline/DB-OID fencing, `v_node_verdict` 3-valued verdict view, output-hash retraction, single-CTE `FOR SHARE` ancestor checks, `clock_timestamp()` leases, tamper-evident `bp_ledger`, fenced `bp_ops_job` queue, and DB-enforced independent-family `decision_receipts`.
  - *Rebuildable Fact Index (Postgres 16 `bp_fact_index`):* [`migrations/fact-index/0001_init.sql`](migrations/fact-index/0001_init.sql)–[`0002_watermark_and_swap.sql`](migrations/fact-index/0002_watermark_and_swap.sql) — zero-blackout shadow-table atomic swap, overlay watermark parity (`FACT_INDEX_SKEW`), lexical + semantic-graph retrieval, and `LEXICAL_CANDIDATE` quarantine.
- **4-Truth Forge + S25 Hybrid Memo Kernel:** [`forge/`](forge/) & [`packages/memo-kernel/`](packages/memo-kernel/) — RFC 8785 JCS closure hashing with `clang++ -H -v` negative-dependency probes, realpath-confined `clang++` ABI/AST extraction, sanitized Truth 2 runtime traces + drift wire, Truth 3 blind critic & witness verification, Truth 4 host-fingerprinted physics gate, and persistent `VerifyingMemoKernel`.
- **Fast Progressive Query Plane (HTTP/JSON + MCP):** [`packages/query-plane/`](packages/query-plane/) — loopback-only server with deterministic `_prefix`-first `< 2 KB` envelopes validated against [`schemas/envelope.schema.json`](schemas/envelope.schema.json), `MCP_TOOLS_SHA256` pin, HMAC-SHA256 single-use-nonce overrides, and monotone post-compaction `SESSION_TAINT` ack tokens.
- **Grounding, Tenancy & CLIs:** [`packages/grounding/`](packages/grounding/), [`packages/tenancy/`](packages/tenancy/), [`bin/bp-ingest`](bin/bp-ingest), [`bin/bp-gate`](bin/bp-gate) — fail-closed `503` advisory scanning, ICANN-only PSL Sybil defense, PG-backed `PROVISIONAL_HOLD` / `FetchTicketLimiter` / `S2` quarantine, DB-per-tenant SCRAM-SHA-256 isolation, actuation TOCTOU verification (`bp-gate verify-receipt`), and cross-branch semantic OCC (`bp-gate check-merge`).

## Quick Verification
```bash
bun test --randomize
/bin/bash bin/gate
bun benchmarks/paradigm_head_to_head.ts
bun benchmarks/run_quality_benchmark.ts
```

## License

Licensed under the **GNU Affero General Public License v3.0 (`AGPL-3.0-only`)**. See [LICENSE](LICENSE) for the full text.

**Commercial License:** Teams and organizations that require non-copyleft commercial terms can use hosted **Xorion Blueprint Cloud** or request a commercial license from **Xorion Systems LLC** (https://xorionsystems.cloud/pricing/).
