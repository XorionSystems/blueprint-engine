# blueprint-engine — Agent Instructions

Standalone core engine for the **Xorion Blueprint 4-Truth Verification Platform** (GNU AGPL-3.0-only with optional commercial license).

## Scope & Hard Rules
- **Standalone repo:** Keep this repository self-contained with zero runtime npm dependencies and zero references to private or host-specific infrastructure.
- **Zero secrets / PII:** Never commit keys, tokens, `.env` files, customer data, or unredacted runtime traces.
- **Zero dual write-authority:** Git owns the Immutable Fact Plane (`repo@commit_sha:path#symbol`). Postgres holds the rebuildable Fact Index (separate DB) and the durable backed-up Overlay Plane (`migrations/overlay/`).
- **Fail closed everywhere:** Unknown states map to `BLOCK`, upstream scanner failures return `503` (never empty/clean), incomplete closures fail to `CLOSURE_INCOMPLETE_UNVERIFIED`, and `HOST_CONFINED` receipts are rejected for untrusted/PR and release verification.
- **Prefix-safe contracts:** All HTTP/JSON and MCP envelopes place `_prefix` (`overlay_cursor`, `freshness_state`, `taint_flags`, `non_omittable_risks`, `omitted_sections_count`) at the head of serialized payloads.

## Commands
- Full test suite: `bun test --randomize`
- Typecheck: `bunx tsc --noEmit` (when TypeScript is installed)
- Base-ref governance & complexity gate: `/bin/bash bin/gate`
