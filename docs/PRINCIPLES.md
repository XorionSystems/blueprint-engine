# Growth-Safe Core Principles

Format: **Protects** · **Backfires when** · **Yields when**.

1. **Quality Is Speed** — Protects: durable green over fast red. Backfires when: ceremony is applied to trivial edits. Yields when: tier is R0/R1 (semantic-diff classified).
2. **Fail Closed on Actuation / Stay Open on Exploration** — Protects: prod, money, data, outbound. Backfires when: exploration is blocked. Yields when: `lifecycle_stage: explore` or `prototype` profile.
3. **Match Rigor to Verifiability** — Protects: proof strength matching claim strength (`PROVEN` needs ref+sha256+ttl). Backfires when: unverifiable claims are dressed up as proven (S2 web text is never `PROVEN`). Yields when: a cheap spike can settle it.
4. **Extend at Clean Seams / Replace Overlapping Paths** — Protects: one path per concern. Backfires when: layers pile up. Yields when: a seam is genuinely absent.
5. **Earn Heavy Armor in 3 Stages: Explore / Validate / Harden** — Protects: velocity early, safety late. Backfires when: armor is demanded before the idea is validated. Yields when: the feature is promoted a stage.
6. **Own the Cracks Between Layers** — Protects: boundary symmetry and `INV-*` 4-hop threads (spec, code, test, caller). Backfires when: each layer assumes another owns the seam. Yields when: a boundary has a single declared owner.
7. **Budgets Are Review Tripwires, Not Cliffs** — Protects: attention on growth. Backfires when: a budget is gamed or loosened silently. Yields when: a reviewed, documented ratchet change lands.
8. **Unify Contracts & Standards / Keep Products Independent** — Protects: canonical `boundary:*` ids shared across repos. Backfires when: products are coupled through internals. Yields when: only the contract is shared.
9. **Freedom With Accountability** — Protects: audited escape hatches. Backfires when: overrides are anonymous or immortal. Yields when: an override carries `owner + reason + expiry + audit` and has not expired.
10. **Compound Memory & Progressive Disclosure** — Protects: scars and calibration (`CALIBRATION_OUTCOME`, Brier) feeding the next run. Backfires when: noisy rules cause alert fatigue (`DEMOTE_NOISY_RULE`). Yields when: a bug class recurs (`PROMOTE_TO_INVARIANT`).

## 4-Step Feature Promotion Path
1. **Explore** — local, isolated, one hypothesis.
2. **Validate** — repeatable test, sealed red-before-green.
3. **Harden** — full failure matrix, wire checks, strong proof class.
4. **Promote** — canonical boundary id + scoped scar/invariant recorded in `.blueprint/contracts.jsonl`.
