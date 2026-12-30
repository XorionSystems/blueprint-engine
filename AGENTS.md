# blueprint-engine — Agent Instructions

Isolated prototype & core service repository for the **4-Truth Blueprint Contract Platform (v5)**. Kept completely separate from other Xorion repositories until all Phase 0–4 verification gaps are closed.

## Scope & Hard Rules
- **Isolation:** Do not modify `xorion-systems-llc`, `cpp-blueprints`, `xorion-dialer`, or `agent-control` from this repository.
- **Zero secrets / PII:** Never commit keys, tokens, `.env` files, customer data, or unredacted runtime traces.
- **Zero dual write-authority:** Git owns the Immutable Fact Plane (`repo@commit_sha:path#symbol`). Postgres holds the rebuildable Fact Index (separate DB) and the durable backed-up Overlay Plane (`migrations/overlay/`).
- **Fail closed everywhere:** Unknown states map to `BLOCK`, upstream scanner failures return `503` (never empty/clean), incomplete closures fail to `CLOSURE_INCOMPLETE_UNVERIFIED`, and `HOST_CONFINED` receipts are rejected for untrusted/PR and release verification.
- **Prefix-safe contracts:** All HTTP/JSON and MCP envelopes place `_prefix` (`overlay_cursor`, `freshness_state`, `taint_flags`, `non_omittable_risks`, `omitted_sections_count`) at the head of serialized payloads.

## Commands
- Typecheck & tests: `bun test --randomize`
- Governance & complexity gate: `/bin/bash bin/gate`
