# Contributing to Xorion Blueprint Engine

Thank you for your interest in contributing to `XorionSystems/blueprint-engine`.

## Architecture & Governance Ratchet
Every pull request is verified by `/bin/bash bin/gate`, which runs the **base branch's** `governance/gate.ts` and `governance/ratchet.json` against your PR:
- **Zero runtime npm dependencies** (`max_runtime_dependencies: 0`).
- **Bounded product LOC** (`complexity_budget.max_product_loc` across `packages/`, `forge/`, `migrations/`, `governance/`, `bin/`, `scripts/`, `src/`).
- **15-table SQL budget** (`max_total_sql_tables: 15`) and immutable released migrations recorded in `migrations/RELEASED`.
- **Layered import DAG** (zero cycles, zero upward layer imports, zero I/O in pure domain modules).
- **Zero skipped or TODO tests** (`max_skip: 0`, `max_todo: 0`).

Run locally before opening a PR:
```bash
bun test --randomize
/bin/bash bin/gate
```

## Developer Certificate of Origin & Dual-Licensing Terms
`XorionSystems/blueprint-engine` is licensed under **GNU AGPL-3.0-only**, and **Xorion Systems LLC** also offers commercial licensing and hosted **Xorion Blueprint Cloud** (`https://xorionsystems.cloud/pricing/`).

By submitting a pull request, you agree that:
1. You certify the [Developer Certificate of Origin (DCO 1.1)](https://developercertificate.org/) (`git commit -s`), confirming you have the right to submit the contribution.
2. You grant **Xorion Systems LLC** a perpetual, worldwide, non-exclusive, royalty-free, irrevocable copyright and patent license to reproduce, modify, distribute, and sublicense your contribution under both `AGPL-3.0-only` and commercial license terms.

If you cannot grant dual-licensing rights for a proposed change, please open an issue to discuss it before submitting code.
