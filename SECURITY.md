# Security Policy

## Reporting a Vulnerability
Please report security vulnerabilities privately by emailing **contact@xorionsystems.com** with the subject line:

`Security Report — blueprint-engine`

Do not open public GitHub issues for undisclosed vulnerabilities. Xorion Systems LLC acknowledges reports within 2 business days and provides triage updates within 10 business days.

## Security Invariants
- **Fail-closed verification:** Unknown, stale, tainted, or incomplete contract closures never coerce to `PASS`.
- **Confinement:** Clang AST extraction verifies realpath confinement (`UNSAFE_INCLUDE_OR_EMBED`) and scrubs host path diagnostics.
- **No dual write-authority:** Git owns immutable facts; Postgres 16 enforces restore-timeline fencing (`overlay_epoch`) and append-only `bp_ledger`.
- **Loopback & SCRAM-SHA-256 defaults:** Self-hosted Compose publishes loopback-only ports, enforces `data_checksums = on`, and rejects placeholder `CHANGE_ME*` HMAC secrets at startup.
