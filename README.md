# blueprint-forge

Decoupled **4-Truth Mechanical Forge + Fast Progressive Agent Query Plane** for software code contracts (v5 architecture, converged across 4 adversarial review waves).

> **Status:** Standalone incubator repository (Phases 0–1 foundation + invariant tests + C++23 4-truth spike). Kept strictly separate from other Xorion repositories until all Phase 0–4 gaps are closed.

## Architecture
- **Two non-overlapping planes:**
  - *Immutable Fact Plane (Git-only):* canonical IR anchored to `repo@commit_sha:path#symbol`.
  - *Durable Overlay Plane (Postgres):* [`migrations/overlay/0001_init.sql`](migrations/overlay/0001_init.sql) — monotonic logical cursor `(overlay_epoch_uuid, logical_seq)`, dual bitemporal timestamps (`source_time` vs `valid_from`/`valid_to`), inline lease expiry, taint inheritance, `S1`/`S2` claims, and de-biased decision receipts.
- **Fast Progressive Query Plane:** [`packages/query-plane/`](packages/query-plane/) — deterministic key-ordered prefix-safe `< 2 KB` slices shared across HTTP/JSON and MCP, confirmed-over-inferred retrieval precedence, and fail-closed non-`FRESH` read contract table.
- **Grounding & Governance:** [`packages/grounding/`](packages/grounding/) — `S1_AUTHORITATIVE` fail-closed `503` contract, max-of-min-fixes CVE solver, `R0` same-source-SHA gate, `PROVISIONAL_HOLD` trigger/expiry, `SUSPECTED`/`DISPUTED` Fetch Ticket budgets, and `canary -> stable` gate.
- **Decision Cards:** [`packages/decision-cards/`](packages/decision-cards/) — hash-locked 3-layer Consequence-First Decision Cards with deterministic `omitted_fields_manifest`, inline non-omittable risk classes, `(decision_id, reviewer_id)` shuffle, and mandatory `Status Quo / Defer` baseline.
- **Phase 0 Spike:** [`scripts/run_phase0_spike.py`](scripts/run_phase0_spike.py) — compiles and runs a real 4-truth extraction against a local copy of `wal_spsc_core.cpp`, producing a `< 2 KB` prefix-safe progressive contract slice.

## Quick Verification
```bash
bun test
python3 scripts/run_phase0_spike.py
```
