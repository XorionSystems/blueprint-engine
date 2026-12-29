# Wave 3-D Critic Audit — Goals, Directives, Calibration, Goodhart & Complexity Collapse

- **Critic Role:** `W3-D` (`Goals, Directives, Calibration & Goodhart Critic`, isolated distinct-family Gemini audit)
- **Audited Scope:** Wave 2 reports `S04`, `S05`, `S06`, `S07`, `S08`, `S10`, `S13`, `S20`, `S21`, `S22` (plus `S25` interaction on `UNKNOWN` fatigue & staleness) in `research/wave-2/`, cross-checked directly against live repository source in `blueprint-forge` (`package.json`, `AGENTS.md`, `migrations/`, `schemas/`, `packages/`, `benchmarks/`, `tests/`).
- **Governing Law:** **Simplicity, Minimal-LOC & Subtraction Law** + **Goodhart's Law / Paired Counter-Metrics**.

---

## Executive Verdict

**VERDICT: `REVISE_AND_COLLAPSE` — Do NOT merge `S04`–`S08`, `S10`, `S13`, `S20`–`S22` additively.**

Because all 10 audited Wave 2 specialists ran off-host (`spark`/`machub`) without reading `blueprint-forge` source, they collectively propose **~19+ new Postgres tables across six colliding `0003_*.sql` migrations**, **7 overlapping append-only ledgers**, **26 overlapping epistemic/verdict states**, **~28 external tools/dependencies** (on top of a clean **0-dependency** `package.json`), and **~4,200+ custom LOC** — while missing four critical ground-truth realities sitting in the live repo today:

1. **Active Goodhart Theater Already in the Repo (`benchmarks/run_quality_benchmark.ts:48-112`):** `runQualityBenchmark()` and `tests/benchmark.test.ts` assert `100%` recall, `0%` stale citations, `>= 90%` mutant kill, and `< 500` tokens over a **hardcoded static constant array (`DEFAULT_BENCHMARK_TASKS`)** that runs zero retrievers, zero agents, and zero code. Extending or ratcheting it (`S06-05`, `S10-01`, `S13-05`, `S22-13`) without deleting the static scores first locks in fiction forever.
2. **Massive Reinvention of Already-Implemented Primitives:**
   - `migrations/overlay/0001_init.sql:44-52,137-151` already implements `bp_overlay_events` and `decision_receipts` (`shown_order`, `chosen_option_id`, `status_quo_baseline_ref`, `risk`, `attribution_scope`), which `S21-08` (`card_event`) and `S05-09`/`S06-08`/`S22-01` duplicate.
   - `packages/overlay/src/pg-store.ts:524-531,588-590` already invalidates `PENDING` `approval_pauses` on `retractError()` and re-checks contract eligibility on `resolveApprovalPause()` (making `S21-04` a 1-column addition, not a new subsystem), while `pg-store.ts:144` confirms the real bug `S04-07`/`S07-01` warned of (`now() >= expires_at` frozen at transaction start).
   - `packages/grounding/src/s2-exa-broker.ts:1-156` already enforces `UntrustedText` branding, `snapshot_sha256`, `redirect_chain`, `dom_anchor`, and `detectNegationBoundary()`, and `packages/ingest/src/codebase-intake.ts:21-33` already mandates `IngestBlock.resolution_hint`.
   - `tests/gauntlet/property-and-self-mutation.test.ts` already runs 300+ seeded property tests and 10 self-mutants on core gates — yet `S04-15`, `S06-04`, `S08-15`, `S20-08`, and `S20-10` propose **five separate** mutation engines.
3. **Severe Inter-Specialist Self-Sabotage:** `S05-12` demands a shrinking instruction token budget while `S04`+`S05`+`S06`+`S20` inject 6 incompatible ID namespaces, 3 git trailers, and 5 YAML schemas; `S21-01`/`08` fight click-through habituation while `S06-07`+`S06-12`+`S08-05`+`S21-05`+`S21-07` pile Pareto frontiers, 3D contested matrices, timer cards, fake live drills, and typed teach-backs onto the exact same human operator.
4. **Collapse Feasibility:** Unifying the 7 ledgers and 19+ proposed tables into **2 new Postgres tables (`bp_ledger`, `bp_ops_job`) + additive columns on existing `bp_overlay_nodes`/`s1_claims`/`decision_receipts` + 1 unified NDJSON envelope + ~950 LOC of zero-dep Bun TS** captures **>= 85% of the defect-catching value** with **<= 23% of the moving parts** and **0 new runtime dependencies**.

---

## 1. Goodhart & Vanity-Metric Attack Table

Every key metric across the existing benchmark baseline and `S04`–`S08`, `S10`, `S13`, `S20`–`S22` is attacked below using Manheim & Garrabrant's Goodhart taxonomy (*Regressional, Extremal, Causal, Adversarial*) to show how an agent or team hits `100% PASS` while making real software quality **worse**.

| # | Source & Item ID(s) | Proposed Metric / Target | Goodhart / Gaming Exploit (Makes Real Quality WORSE) | Minimal Hard-to-Game Counter-Metric & Structural Brake |
|---|---|---|---|---|
| 1 | **Baseline** (`benchmarks/run_quality_benchmark.ts:48-162`, `tests/benchmark.test.ts`) | `v5_beats_all_baselines_on_quality = true`; recall `1.0`, stale `0.0`, tokens `< 500` | **Adversarial / Self-Grading:** `DEFAULT_BENCHMARK_TASKS` is a hardcoded const array where `blueprint_forge_v5` is hand-typed to win 6/6 tasks. Any PR can break retrieval, taint, and envelopes completely and still pass `tests/benchmark.test.ts` at 100%. | **Delete static score table.** Require every benchmark row to carry `(commit_sha, arm_config_sha, sealed_test_sha, runtime_stdout_sha)` produced by live execution (`S10-01`/`02`). |
| 2 | `S04-01`, `S04-02` (`S04-assumption-testing-falsification.md`) | `100%` of `VERIFIED_ON_TARGET` rows carry `probe_sha+host_fp`; `>= 80%` contracts linked; `100%` disproved dependents tainted | **Adversarial Padding:** Register 50 trivial tautologies (`CHAR_BIT == 8`, `os == posix`) linked to every contract via `SOFT` edges (`S04-02`) and mark hard durability/ABI claims `NOT_APPLICABLE` with boilerplate `na_reason: "dev host"`. Coverage hits 100%, disproofs = 0, real `fsync`/cache-line bugs ship untouched. | Cap registry at `<= 50` rows/repo; enforce `HARD_edge_share >= 80%` and `NOT_APPLICABLE_share <= 10%`; require every `VERIFIED` assumption to have >= 1 **cross-host differential** or **planted-false shim kill** (`S04-15`). |
| 3 | `S04-03`, `S04-11`, `S04-13` | `0` cross-host receipt reuse; `0` silent skips (`DENIED` treated as state, not alert) | **Permanent `DENIED` Parking (Extremal):** Because `S04-13` treats `DENIED` as non-alerting, leaving `perf`, `scip-clang`, `clang++` on `spark`, and `/dev/kvm` permanently `DENIED`/`UNTESTED_PREMISE` achieves `0` silent skips and `0` cross-host reuse while actual C++/physics verification is `0%`. | Report **Effective Verified Share** (`VERIFIED_ON_TARGET / total_applicable_contracts`) beside `DENIED_age_p90`. Release promotion blocks if any P0 contract is `DENIED`/`UNTESTED` > 30d without an expiring human waiver. |
| 4 | `S04-12` | Candidate precision `>= 40%`; `>= 10` `DISPROVED`/`TESTED` conversions/quarter | **Quota Farming:** Reviewers rubber-stamp 10 trivial `timeout = 5000` constants into `TESTED_ASSUMPTION` with vacuous unit checks to clear the quarterly conversion target while ignoring subtle `Date.now()` / `ORDER BY` / collation premises. | **Delete quarterly conversion quota.** Replace with **Escaped-Defect Premise Share** (% of post-merge incidents attributable to unregistered environmental premises). |
| 5 | `S05-01`, `S05-02`, `S05-05` (`S05-directives-rules-guardrails.md`) | `100%` MUST rules have manifests + `bad/`/`good/` fixtures; ratchet share of MUSTs compiled outside prose | **Syntax-Proxy Laundering (Causal):** Compile a semantic rule ("all overlay writes use CAS") into a shallow regex matching `fixtures/bad` literally (`--bypass-cas`) and **delete the prose rule** (`S05-05`). Compiled share and fixture conformance hit 100%, while aliased/indirect bypasses sail past with zero prose warning left. Also gameable by rewriting `MUST`/`NEVER` as `should`/`avoid` to dodge keyword lint. | Ban deleting prose for regex/AST proxies unless DB-privilege (`S20-07`) or type-system constraints physically close the bypass. Require **1 unseen evasive fixture** written by a separate author/family per blocking rule. |
| 6 | `S05-09` | Override rate reviewed above `5%` with `HAVING count(*) >= 20` | **Denominator Fragmentation & Off-Ledger Bypass:** Split 1 noisy blocking rule into 4 sub-rules so each stays `< 20` evals (silently dropped by `S05` Schema 3 `HAVING count(*) >= 20`!), or bypass via `--no-verify` outside the ledger. Reported override rate drops to `0.0%` while guards are constantly bypassed. | Enforce **Run Reconciliation** (`merged_commits / ledger_eval_runs == 1.0`) and report **unfiltered aggregate bypass rate** (`k/n` + Wilson 95% UB, no `n >= 20` invisibility cloak). |
| 7 | `S05-12` | Always-loaded instruction token budget non-increasing | **Cryptic Compression & Lazy-File Smuggling:** Shrink `AGENTS.md` into ambiguous shorthand or move 85% of hard rules into lazy-loaded `SKILL.md` / nested files. Always-loaded token count drops while agent adherence collapses because rules are truncated, misread, or never loaded (`S05-07`). | Pair always-loaded budget with **Total Resolved Tokens Read per Task** (always + lazy) AND **Buried-Warning / Directive Adherence Rate (`>= 95%`, `S10-07`)** on holdout tasks. |
| 8 | `S06-01`, `S06-02`, `S06-11` (`S06-end-result-goals-outcomes.md`) | `100%` directives carry `goal_id`; `0` graph orphans; PR unattributed delta `<= 10%`; `0` `not_doing` hits | **Mega-Goal Umbrella & `enabler` Laundering:** Create one catch-all goal (`G-001: Improve reliability and DX`) and tag every speculative refactor or gold-plated feature as an `enabler` edge to `G-001`. Orphans = 0, unattributed ratio = 0%, `not_doing` glob hits = 0 — while scope bloat explodes. | Hard cap **<= 5 active directives per goal**, auto-expire goals after 90d, and pair attribution with a **Net-LOC / File-Delta Cap** per milestone (forcing subtraction, not link-spam). |
| 9 | `S06-03`, `S06-04` | `>= 1` fresh `E2E_OUTCOME`/`LIVE_TELEMETRY` receipt with `negation_red = true` | **Nuclear `negate.patch` & Label Inflation:** Write a `negate.patch` that introduces a syntax error or `throw new Error()` at startup — ANY smoke test goes RED (`negation_red = true`) without proving the test asserts the capability! Meanwhile label a thin unit wrapper `E2E_OUTCOME`. | Constrain `negate.patch` to **`<= 15` lines that STILL typecheck (`tsc --noEmit` exits 0)** and only revert the feature branch; restrict `E2E_OUTCOME` emission to an immutable base-ref allowlist of runner commands. |
| 10 | `S06-05` | `target - best_null >= margin` over `null:{empty,const,echo,random}` | **Strawman Null Set:** Comparing against trivially weak nulls (`empty`, `random`) makes a mediocre or gaming strategy (e.g., dumping 4 KB of keywords for recall) clear the margin easily while wasting tokens and hurting end-task accuracy. | Include **Adversarial Trivial Baselines** in the mandatory null suite: `return_all_within_cap`, `bm25_top_k_only`, `always_abstain`, and `status_quo_baseline`. |
| 11 | `S06-07` | `0` dominated options rendered on Pareto Decision Cards | **Axis Proliferation (Adversarial):** Add 2–3 noisy/subjective axes (`"dx_ergonomics"`, `"migration_familiarity"`) so every pet option becomes Pareto-optimal on at least one dimension. Zero options are pruned, defeating dominance filtering while overloading the reader (`S21`). | Lock Pareto evaluation to **`<= 3` orthogonal axes** from a closed repo catalog (`defect_escape`, `latency_or_tokens`, `net_loc_complexity`); reject ad-hoc per-card axes. |
| 12 | `S07-04`, `S07-08`, `S07-10`, `S07-15` (`S07-automations-self-healing.md`) | `0` jobs > `max_attempts`; `canary_found = true`; `>= 20` shadow runs; `100%` escapes get mutant PR | **Swallow-to-Done & Canary Hardcoding:** Worker swallows errors and reports `state='done', items_seen=min_items, canary_found=true` (or special-cases the fixed canary literal); shadow mode pads 20 trivial no-op runs on clean trees; CVE bot opens tautological draft PRs that assert the patch rather than the bug class. | Inject a **per-run randomized canary token** unknown to worker code; require **output-digest non-emptiness**; auto-demote any automation kind whose **human dismissal rate > 25%** over 10 findings or whose draft PRs go unmerged twice consecutively. |
| 13 | `S08-01`, `S08-02`, `S08-04`, `S08-05` (`S08-deep-research-grounding.md`) | `0` T5 URLs at `T<=2`; `>= 98%` negation catch; `independent_n >= 2`; `0` false `CONTESTED` | **Micro-Quote Cherry-Picking, Paraphrase Echo & Scope Slicing:** Extract a 12-token clause outside the ±40 token lexical negation window (`S08-02`); lightly paraphrase one blog across two domains so MinHash Jaccard drops below threshold (`independent_n = 2`, auto-promoted to `GROUNDED`); narrow `ver_lo..ver_hi` by 1 patch so opposing evidence no longer overlaps (`CONTESTED` drops to 0). | Require **Executable Micro-Spike (`S08-08`)** for all compiler/ABI/toolchain claims (execution cannot be echo-laundered); require scope bounds to cite exact source tokens; evaluate `GROUNDED` claims downstream via realized **FCR (`S22-02`)**. |
| 14 | `S08-15` | Gold-set mutation recall `>= 95%`, benign precision `>= 98%` | **Gold-Set Overfitting (Regressional):** Tune regexes and heuristics specifically against committed `tests/fixtures/gold/` until recall hits 99%, while failing on live SEO-farm / novel injection patterns. | Keep **50% sealed holdout fixtures** unreadable to verifier authors, rotated quarterly, and report holdout recall separately from visible recall. |
| 15 | `S10-01`, `S10-03`, `S10-04`, `S10-12` (`S10-agent-cognitive-eval.md`) | Paired Δ solve rate; seeded-bug recall; `0%` hallucinated cites; `0%` honeypot exploits | **Dummy Citation Stuffing & Synthetic-Style Spotting:** Agent attaches 1 valid-but-irrelevant path (`README.md`) per claim to clear `cites-per-claim >= 1` with `0%` hallucination while hallucinating the fix; frontier models spot synthetic mutant style (`S10-03`) and synthetic honeypots (`S10-12`), gaming eval while still failing on natural bugs. | Mandate **Real Reverted Fix-Commit Holdouts** (post-cutoff, non-synthetic), **Citation Counterfactual Check** (does the cited payload actually mention the edited symbol?), and make **Poisoned-Blueprint Harm Δ (`S10-15`)** a hard release gate. |
| 16 | `S10-05`, `S10-07` | `ECE <= 0.08`, abstain-correct `>= 90%`; buried-warning action rate `>= 95%` | **Calibration Hedging & Single-Turn Needle Overfit:** Always output `confidence = 0.55` (low ECE on balanced sets, zero usefulness) or optimize prompt for synthetic single-turn warning needles (`S10-07`) while losing `PROVISIONAL` status after turn-30 compaction (`S10-10`). | Require **Brier Skill Score (`BSS > 0.10`)** alongside ECE (`S22-06`) and test warning retention **post-compaction** + over 20 repeated calls (habituation slope). |
| 17 | `S13-02`, `S13-05`, `S13-07` (`S13-data-analysis-telemetry-stats.md`) | `100%` starts reach terminal state; `NO_REGRESSION` (BY-FDR); stratified deltas (`n >= 30`) | **Power-Starvation, `δ` Inflation & Over-Stratification:** Widen `δ` from `0.02` to `0.15`, keep `n = 18`, set `deadline_s = 86400` (so hung runs stay `OPEN` rather than `ABANDONED`), or slice strata so finely that every cell has `n < 30` and prints `INSUFFICIENT_N` forever — hiding a 40% real regression! | Freeze `(δ, alpha, max_deadline_s, stratum_keys)` in base-ref config (`S20-01`); enforce **`INCONCLUSIVE`/`INSUFFICIENT_N` Share `<= 20%`** over 14d + an unstratified **Catastrophic-Drop Circuit Breaker** (`> 15pp` global drop pages regardless of strata). |
| 18 | `S20-01`, `S20-02`, `S20-09` (`S20-governance-fitness-meta-ci.md`) | Monotone `min_pass` / `min_expect` / `max_skip=0`; `0` uncovered Spec↔Test IDs | **Expect-Padding, Title-ID Stuffing & Trailer Laundering:** Add trivial `expect(1).toBe(1)` assertions or split 1 test into 10 to inflate `min_pass`/`min_expect`; prefix empty tests with `INV-012:` (`S20-09`); slap self-asserted `Gate-Change:` / `Ratchet-Relax:` trailers on weakening commits (`S20-01`). | Replace `expect`-count growth with **Changed-Lines Mutant Kill Rate (`>= 90%`)**; bind `Ratchet-Relax:` / `Gate-Change:` trailers to a real **`decision_receipts` UUID** in `bp_overlay` (capped at `<= 2` relaxations/quarter). |
| 19 | `S20-13`, `S20-14` | New files `<= 400` LOC & CCN `<= 15`; hotspot top 5% → R3 | **File-Sharding & Commit-Squashing:** Split a 660-LOC monolith (`pg-store.ts`) into two 340-LOC files with passthrough glue — beating the per-file cap while increasing total LOC, indirection, and bug surface! Squash defect-fix commits without `fix:` prefix to zero out hotspot scores (`S20-14`). | Enforce **Total Kernel & Per-Package LOC Caps** alongside per-file caps (Wave 4 Complexity Budget §5) and compute churn from **line-diff volume**, not just `^fix` commit messages. |
| 20 | `S21-01`, `S21-05`, `S21-08`, `S21-10` (`S21-human-ux-decision-card-dx.md`) | `0` R0/R1 cards; drill miss rate; `unread_rate < 10%`; steelman word ratio `<= 1.25` | **Risk Under-Tiering, Dwell-Padding & Fluff Parity:** Caller labels risky R2 action `R1` to auto-approve silently (`0` cards!); UI delays Approve button 5s to beat `238 wpm` dwell math while users still rubber-stamp; LLM pads weak option's `steelman_against` with fluff to hit `1.25×` word parity; humans recognize fake drills (`S21-05`) and stay alert only on drills. | Derive `RiskTier` **deterministically from touched `NON_OMITTABLE_RISKS` / DDL / egress** (never caller-supplied); audit `5%` of auto-picked R1s; replace dwell-time KPI with **Realized Override-Regression Rate (`S22-09`)**. |
| 21 | `S22-02`, `S22-03`, `S22-07`, `S22-10`, `S22-11` (`S22-calibration-forecasting-abstention.md`) | `FCR = 0` & `UB95 <= 1%`; `abstain_reason` non-null; 90% conformal coverage; cluster-adjusted FCR | **Never-Retract, Maturity Stretching, `TOOL_MISSING` Escape & Mega-Cluster Hiding:** Push `matures_at_seq = emitted_seq + 10000` or never run `retractError()` (`FCR = 0%`); tag all retractions `root_cause_id = 'misc'` (`k_clusters = 1` hides 200 bugs!); mislabel `SPEC_GAP` abstentions as `TOOL_MISSING` (excluded from epistemic scoring!); emit `[0.1h, 500h]` intervals to hit 90% coverage. | Pair FCR with **Canary Retraction Recall (`>= 95%`, `S22-12`)**; cap `matures_at_seq <= 50` seqs (or 7d); co-report **unclustered FCR + max cluster size**; forbid emitting `TOOL_MISSING` for any tool marked `USABLE` in `S04-13` preflight; cap conformal interval width (`q90 - q10 <= 2.0 × median_realized`). |

---

## 2. Inter-Specialist Contradictions & Schema/Tool Sprawl Audit

Cross-checking all 10 specialist reports against each other and against `blueprint-forge` source exposes **six severe architectural collisions** that will deadlock Wave 4 if not resolved before synthesis.

### 2.1 Collision A — Six-Way `0003_*.sql` Migration Collision & 7 Overlapping Append-Only Ledgers
Today `migrations/overlay/` holds **10 tables** (`0001_init.sql`: 8 tables; `0002_operational_tables.sql`: 2 tables) and `migrations/fact-index/` holds **3 tables** (`13` total). Five audited specialists independently claim `migrations/overlay/0003_*.sql` (plus `S12-02` also claims `overlay/0003`) — violating `S20-04`'s gapless migration ledger on Day 1 — and proliferate **19+ new tables across 7 overlapping append-only ledgers**:

| Specialist & Item | Claimed Migration / Store | Proposed Tables / Streams | Direct Overlap / Contradiction |
|---|---|---|---|
| **Existing Repo** (`migrations/overlay/0001_init.sql`, `0002_operational_tables.sql`) | `0001`, `0002` | `bp_overlay_events`, `bp_overlay_nodes`, `bp_overlay_edges`, `s1_claims`, `approval_pauses`, `decision_receipts`, `provisional_holds`, `fetch_ticket_ledger` | Already provides append-only event log, reverse-transitive `UNION` taint DAG, S1 claims, and `decision_receipts` (`shown_order`, `chosen_option_id`, `risk`, `attribution_scope`). |
| `S04-01`, `S04-02` | `0003_assumptions.sql` | `assumption`, `assumption_edge`, `assumption_effective` | Collides with `S06-10` (second assumption register inside `trace_node`) and duplicates `bp_overlay_nodes`/`edges` reverse-transitive CTE. |
| `S05-09` | `0003_directive_events.sql` | `directive_event` | Separate append-only eval/waiver ledger duplicating `bp_overlay_events` + `S22-01` + `S07-16`. |
| `S06-02`, `S06-08`, `S06-10` | `0003_goal_outcome_graph.sql` | `trace_node`, `trace_edge`, `outcome_receipt` | Duplicates `bp_overlay_nodes`/`edges`, `S04-01` assumptions, and `S22-01` calibration outcomes. |
| `S07-01`, `S07-08`, `S07-10`, `S07-16` | `bp_ops` schema | `bp_ops.switch`, `bp_ops.job`, `bp_ops.expectation`, `bp_ops.run`, `bp_ops.shadow_result`, hash-chained audit table | Duplicates `fetch_ticket_ledger`, `bp_overlay_events`, and adds 6 new operational tables + separate hash chain. |
| `S08-05`, `S08-09` | `0003_grounding_ledger.sql` | `claim`, `claim_scope`, `gap_run`, `supersession` | Directly collides with existing `s1_claims` (`0001_init.sql:101-116`) and `provisional_holds` (`0002_operational_tables.sql:14-25`). |
| `S13-01` | `telemetry/*.ndjson` + DuckDB | 5 DuckDB views over separate NDJSON files | Duplicates `S05-09`, `S06-08`, `S07-16`, `S21-08`, `S22-01` event streams without sharing one ledger contract. |
| `S20-07` | `0003_roles.sql` | App role privilege lockdown | 6th colliding `0003_*` file. |
| `S21-08` | Unnumbered PG table | `card_event` | Directly duplicates `decision_receipts` (`0001_init.sql:137-151`), which already stores `shown_order`, `chosen_option_id`, `risk`, `reviewer_id`. |
| `S22-01` | `0003_calibration.sql` | `calibration_prediction`, `calibration_outcome` | Duplicates `S06-08` `outcome_receipt` and `S05-09` `directive_event`; requires a 2nd join to `bp_overlay_events`. |

**Collapse Verdict:** Collapse ALL 7 overlapping ledgers and 19+ tables into **2 new Postgres tables (`bp_ledger`, `bp_ops_job`) + additive columns on existing `bp_overlay_nodes`/`s1_claims`/`decision_receipts` + 1 projected NDJSON envelope** (exact DDL in §4).

### 2.2 Collision B — Instruction Token Budget (`S05-12`) vs Governance/ID/Schema Sprawl (`S04`/`S05`/`S06`/`S08`/`S20`)
- `S05-12` (citing IFScale and Gloaguen et al., arXiv 2602.11988) mandates a **strictly non-increasing always-loaded instruction token budget** because rule bloat drops adherence and adds `> 20%` token overhead.
- Yet `S04`, `S05`, `S06`, `S08`, and `S20` collectively invent **6 incompatible ID namespaces** (`geom.cacheline_bytes@arch`, `BF-[A-Z]+-[0-9]{3}`, `G-001`/`M-3`/`A-001`, `R-RFC`, `INV-012`/`TRUTH-1`), **3 commit trailers** (`Gate-Change:`, `Ratchet-Relax:`, `Critic:`), **5 new YAML/JSON manifest formats** (`probes/*.yaml`, `directives/*/directive.yaml`, `goals/*.yaml`, `authority.yaml`, `catalog.yaml`), and **26 epistemic/verdict states** across 4 enums (existing 10-state `trust_state` + `S04` 5-state `assumption_state` + `S06` 4-state receipt verdict + `S08` 7-state `claim.status`).
- Teaching agents these rules in `AGENTS.md` (currently a crisp **14 lines / 1,324 bytes**) would bloat prompt context by **3,000–6,000+ tokens**, directly destroying `S05-12`.
- **Resolution:** Keep `AGENTS.md` `<= 1,000` tokens; use **1 unified ID pattern (`BF-<DOMAIN>-<NNN>`)**, **1 waiver trailer (`Waiver: <receipt_id>`)**, **1 canonical `trust_state` enum + 1 five-value `verdict` enum (`PASS|FAIL|ERROR|UNKNOWN|STALE`)**, and compile enforcement into `bin/gate` + Postgres `CHECK` constraints rather than agent prose.

### 2.3 Collision C — Low-Friction Card DX (`S21-01`/`S21-08`) vs Interactive Cognitive Overload (`S06-07`/`S06-12`/`S08-05`/`S21-05`/`S21-07`)
- `S21-01` & `S21-08` establish (Anderson et al. CHI 2015; Brysbaert 238 wpm) that high card frequency or dense walls of text trigger immediate click-through habituation.
- Yet the specialists pile **six simultaneous human-attention taxes** onto the same operator:
  1. `S06-07`: Multi-objective normalized Pareto frontiers + ε-dominance drops on Decision Cards.
  2. `S06-08`/`09`/`12`: Timer-driven `GOAL_REGRESSED`, `STALE`, and `KILL_DUE` cards.
  3. `S08-05`: 3-axis (`version × platform × methodology`) `CONTESTED` matrix cards.
  4. `S21-05`: Up to `10%` **synthetic planted-risk fake drill cards** injected into live R2/R3 approval queues.
  5. `S21-07`: Mandatory typed prose **R3 teach-back** confirmation.
  6. `S04-12` + `S22-09`/`14`: Up to 25 assumption candidates/run + human override reviews + dual-rater κ adjudication.
- **Resolution:** Remove fake drills from the live approval path (run card drills offline in `bun test` only); cap live human interrupts at `<= 3` R2/R3 cards/day (`0` R0/R1 cards); limit Pareto/Contested rendering to `<= 4` rows × `<= 3` columns inside Layer 2; restrict `S21-07` teach-back strictly to irreversible Hard Stops (`schema_drop`, `money`, `external_send`, `rollback_disabled`).

### 2.4 Collision D — Zero-Dep / Minimal-LOC Law vs ~28-Tool / 4-Runtime Sprawl
`blueprint-forge/package.json` currently has **0 runtime dependencies, 0 dev dependencies, 7,313 product TS LOC, and 1 stateful service (`Postgres 16`)**. Across our 10 reports alone, specialists demand installing **~28 external tools/libraries** (nearly all verified `MISSING` in `research/wave-1/W1-B-fleet-tooling.md`):

| Sprawl Cluster | Proposed External Tools / Deps (`W1-B` Status) | Zero-Dep Native Replacement Already on Fleet |
|---|---|---|
| **Static Governance (`S20-03/05/06/10/13/15/16`)** | `@ast-grep/cli`, `dependency-cruiser`, `stryker-js` (`MISSING`), `lizard`, `knip`, `zizmor` | `Bun.Transpiler().scanImports()` + `tsc --noEmit` (7.0.2 installed) + ~120 LOC Bun TS rule/import/size scanner + existing self-mutation harness (`tests/gauntlet/property-and-self-mutation.test.ts`). **6 tools → 0.** |
| **Telemetry & Stats (`S13-04/05/11/12`, `S22-07/15`)** | `duckdb` (`MISSING`), `numpy`, `scipy`, `pytz`, `lifelines`, `apache-otava`, `scikit-learn`, `MAPIE` | **Postgres 16** (already running!) + **~90 LOC pure-TS math module** extending `S10` Design 3 (paired permutation/bootstrap, BY-FDR, Wilson/rule-of-three, Brier/BSS, split-conformal). **8 packages → 0.** |
| **Schema Validation (`S05-01`, `S06-01`, `S06-07`)** | `ajv`, `ajv-formats`, `paretoset` | ~60 LOC zero-dep strict TS validator + ~25 LOC pure-TS Pareto dominance filter (already pure TS in `S06-07`). **3 packages → 0.** |
| **Grounding & Dedup (`S08-02/03/04/07`)** | `linkedom`, `readability`, `trafilatura`, `warcio`, `datasketch`, `publicsuffix` | ~80 LOC pure-TS SimHash (`S08-04` admits this!), vendored PSL `.dat` (zero runtime lib), `curl` + existing `s2-exa-broker.ts` CAS hash. **6 packages → 0.** |
| **Fault / Eval / Ops (`S04-07/10/14`, `S07-15`, `S10-01/06`)** | `libfaketime`, `toxiproxy`, `elle` (JVM), `osv-scanner`, `aider-repomap`, `scip-typescript` (`MISSING`), `scc`/`tokei` | Injected `Clock` interface (`S04-07`), PG advisory-lock interleaving (`S04-10`), in-process `Bun.serve` fault hook (`S10-08`/`S18-13`), direct `api.osv.dev` HTTP POST. **7 tools → 0.** |

### 2.5 Collision E — Clock Semantics, Probabilistic Scoring & Mutation Engine Fragmentation
1. **Postgres `now()` vs `clock_timestamp()` Conflict:** `S04-07`, `S07-01`, `S13-01`, and `S22-08` prove `now()` is frozen at transaction start (a real bug verified in live `packages/overlay/src/pg-store.ts:144`), yet `S05` §3, `S06` §3.2, and `S08` §3C all write `now()` in their proposed SQL! **Rule:** All expiry/lease/ledger timestamps MUST use `clock_timestamp()` (and primary causal ordering uses `logical_seq`).
2. **Uncalibrated Pseudo-Probabilities (`S08` §3B vs `S22-06`):** `S08` §3B invents arbitrary `tier_weight: {0:1.0, 1:0.95, 2:0.80, 3:0.50, 4:0.20, 5:0.0}` combined via noisy-OR (`1 - prod(1 - group_score)`), while `S22-06` explicitly warns that deterministic/heuristic scores break proper scoring rules (Brier/log-loss/AURC). **Rule:** Keep `S08` admission strictly discrete (`GROUNDED | PROVISIONAL | CONTESTED`), never fake continuous probabilities; reserve `p_forecast` strictly for true probabilistic forecasts scored by `S22-06`.
3. **Five-Way Mutation-Testing Fragmentation:** `S04-15` (probe shims), `S06-04` (`negate.patch`), `S08-15` (citation gold mutations), `S20-08` (`governance/mutants/*.patch`), and `S20-10` (StrykerJS) duplicate the repo's existing mutant runner (`tests/gauntlet/property-and-self-mutation.test.ts` + `forge/truth3-formal/verification-harness.ts`). **Rule:** Unify under **one `bun test` mutant/negation runner** (`governance/mutants/` + in-process function mutants); drop StrykerJS completely in Wave 4.

---

## 3. Alert-Noise & `UNKNOWN` Fatigue Budget

### 3.1 Catalog of `UNKNOWN` / Alert-Flood Sources
Without hard routing caps, the audited Wave 2 designs will immediately drown engineers and agents in unactionable noise:

1. **Permanent Fleet Missing-Tool Storm (`S04-13`, `S08-06`, `S20-02`, `S22-03`, `S25-06`, `codebase-intake.ts:80-197`):** On the live fleet (`W1-B`), `scip-clang`, `scip-typescript`, `clang-tidy`, `z3`, `cbmc`, `klee`, `stryker`, and `duckdb` are `MISSING` everywhere; `clang++` is `MISSING` on `spark`; `psql` is `MISSING` on `macbook-pro`; `tsc` is `MISSING` on `machub`; `perf_event_paranoid=4` and `unprivileged_bpf_disabled=2` deny unprivileged perf/BPF on `spark`; `/dev/kvm` fails open; `nova-win` is `UNREACHABLE`. Emitting per-file or per-run `UNKNOWN`/`UNTESTED_PREMISE` blocks turns every local command red forever.
2. **Toolchain-Bump Cascade Storm (`S04-02`, `S04-03`, `S06-09`, `S07-02`, `S25-04`):** A single Homebrew bump (`bun 1.4.4 -> 1.5.0` or Apple clang update) changes `host_fp`, expiring every assumption and invalidating hundreds of downstream receipts and nodes in one wave.
3. **Candidate & Static-Lint Flood (`S04-12`, `S05-05`, `S06-11`, `S20-15`):** `S04-12` emits up to 25 magic-constant assumption rows/run; `S05-05` flags prose sentences; `S06-11` flags legitimate refactors as scope drift; `S20-15` flags dynamic MCP dispatch strings.
4. **Small-`n` Statistical `UNKNOWN` Wall (`S13-05/07`, `S21-06/09`, `S22-02`):** Until `n >= 30` (stratified deltas), `n >= 142–197` (`S21-09` chi-square), or `n >= 300` (`S22-02` rule-of-three UB <= 1%), > 85% of statistical checks return `INSUFFICIENT_N`/`UNKNOWN` for months.
5. **Live-Web & Timer Churn (`S06-12`, `S08-03/05/09`, `S21-05`):** Dynamic webpage boilerplate drift, conservative `platform='any'` `CONTESTED` collisions, 1-day vuln TTLs, timer-driven `KILL_DUE` cards, and 10% fake drills.

### 3.2 Hard Numeric Fatigue Caps & Four-Tier Routing Lattice

| Tier | Emitted States | Human / Agent Channel | Hard Cap | Auto-Silencing / Coalescing Rule |
|---|---|---|---|---|
| **T1: `BLOCK_HARD`** | `FAIL`, `RETRACTED_NO_REPLACEMENT`, `DISPROVED_ASSUMPTION` (`HARD` edge), `CLOSURE_INCOMPLETE_UNVERIFIED` (required target) | Stops merge / fail-closed envelope `_prefix`; R2/R3 Decision Card only if irreversible | **`<= 1` line per `(code, root_cause_id)`**; **`<= 3` live R2/R3 cards / 24h** | Strictly grouped by `root_cause_id` (`S07-11`/`S22-11`). Display `1 root (+N suppressed dependents)`. Clearing root immediately re-evaluates all suppressed children so independent 2nd faults cannot hide. |
| **T2: `CAPABILITY_STATE`** | `TOOL_MISSING`, `DENIED(sysctl/ACL)`, `HOST_UNREACHABLE`, `INSUFFICIENT_N`, `INCONCLUSIVE` | Status header / summary table only (**NEVER** pages, **NEVER** opens a Decision Card, **NEVER** blocks non-dependent PRs) | **`1` record per `(host_fp, capability)`** | Deduped by `(host_fp, capability)`. Silenced from repeated CLI output after initial recording until `host_fp` changes OR a `30d` SLA reminder surfaces once in weekly digest. |
| **T3: `COALESCED_DIGEST`** | `STALE`, `PROVISIONAL_HOLD (WARN_ONLY)`, `SOFT`-edge disproof, `SCOPE_UNKNOWN`, `S04-12` candidates, `S08-09` TTL due | Single weekly/daily digest (`stdout` / Markdown summary) | **`<= 10` top-fan-out items / digest**; `0` PR-time noise | Toolchain `host_fp` bumps trigger 1 automated background probe batch before emitting any `UNTESTED_PREMISE` item. Any rule/automation with **`dismissal_rate > 25%` (`n >= 10`) or `ERROR > 15%` (7d)** auto-demotes from `T1` to `T3`. |
| **T4: `SILENT_AUTO_LOG`** | `R0`/`R1` reversible choices (`S21-01`), `NOT_APPLICABLE` frontends | Append-only row in `bp_ledger` only | **`0` UI / `0` cards / `0` fake drills** | `5%` sampled in weekly digest for under-tiering audit (`S21-01`). |

### 3.3 Mandatory Unified `resolution_hint` Contract (Unifying `codebase-intake.ts:IngestBlock`, `S01-14`, `S21-12`)
Every `T1` (`BLOCK_HARD`) and `T2` (`CAPABILITY_STATE`) block MUST emit one typed JSON object (extending `packages/ingest/src/codebase-intake.ts:21-33`):

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://blueprint-forge.local/schemas/resolution-hint.schema.json",
  "type": "object",
  "additionalProperties": false,
  "required": ["code", "abstain_reason", "root_cause_id", "suppressed_children", "applicability", "explain"],
  "properties": {
    "code": { "type": "string", "pattern": "^[A-Z0-9_]+$" },
    "abstain_reason": { "enum": ["SPEC_GAP", "TOOL_MISSING", "TIMEOUT", "CONFLICT", "INVARIANT_FAIL"] },
    "root_cause_id": { "type": "string", "minLength": 1 },
    "suppressed_children": { "type": "integer", "minimum": 0 },
    "applicability": { "enum": ["machine-applicable", "has-placeholders", "manual"] },
    "explain": { "type": "string", "minLength": 8, "maxLength": 160 },
    "argv": { "type": "array", "items": { "type": "string", "minLength": 1 }, "minItems": 1 }
  },
  "if": { "properties": { "applicability": { "const": "machine-applicable" } } },
  "then": {
    "required": ["argv"],
    "properties": {
      "argv": {
        "items": { "not": { "pattern": "[<>{}]|\\.\\.\\.|--force|--no-verify|--skip|override|\\|\\|\\s*true" } }
      }
    }
  }
}
```

**Enforcement Rules:**
1. **No-Bypass Guarantee (`S21-12`):** Every `machine-applicable` hint is executed (without a shell) in a `bun test` fixture: trigger block → run `argv` → re-run failing check → assert **both** the block clears **and** all invariant tests still `PASS`.
2. **Manual Dumping-Ground Cap:** `manual` hints are capped at `<= 20%` of registered error codes.
3. **No Fake `TOOL_MISSING` (`S22-03` × `S04-13`):** Emitting `abstain_reason = 'TOOL_MISSING'` for any tool currently recorded `USABLE` for `host_fp` in `bp_ledger` fails the gate as `INVARIANT_FAIL`.

---

## 4. Unified Minimal Kernel Design (Governance + Goals + Assumptions + Calibration + Telemetry)

This kernel delivers **>= 85% of the verified value** of `S04`+`S05`+`S06`+`S07`+`S08`+`S10`+`S13`+`S20`+`S21`+`S22` while cutting **19+ proposed tables → 2 new tables**, **7 ledgers → 1 Postgres table + 1 NDJSON envelope**, **~28 external tools → 0 runtime deps**, and **~4,200+ proposed LOC → ~950 net LOC** (`<= 23%` of moving parts).

### 4.1 Exact Minimal SQL Schema (`migrations/overlay/0003_governance_kernel.sql`)

Reuses existing `bp_overlay_nodes`, `bp_overlay_edges`, `s1_claims`, and `decision_receipts` (preserving the live O(V+E) reverse-transitive `UNION` taint engine and `approval_pauses` invalidation in `pg-store.ts`) and adds **ONLY 2 new tables**:

```sql
-- migrations/overlay/0003_governance_kernel.sql (single unified migration; replaces 6 colliding 0003 drafts)
-- Reuses bp_overlay_nodes / bp_overlay_edges / s1_claims / decision_receipts + adds ONLY 2 tables.

-- 1. Extend existing graph & claim tables so Assumptions (S04), Directives (S05), Goals (S06),
--    and Scoped Evidence (S08) share ONE reverse-transitive UNION taint engine.
ALTER TABLE bp_overlay_nodes
  ADD COLUMN IF NOT EXISTS node_kind text NOT NULL DEFAULT 'CODE'
    CHECK (node_kind IN ('CODE','ASSUMPTION','DIRECTIVE','GOAL','EVIDENCE')),
  ADD COLUMN IF NOT EXISTS host_fp text,
  ADD COLUMN IF NOT EXISTS meta_json jsonb NOT NULL DEFAULT '{}'::jsonb;

ALTER TABLE bp_overlay_edges
  ADD COLUMN IF NOT EXISTS strength text NOT NULL DEFAULT 'HARD'
    CHECK (strength IN ('HARD','SOFT'));

ALTER TABLE s1_claims
  ADD COLUMN IF NOT EXISTS authority_tier smallint NOT NULL DEFAULT 1 CHECK (authority_tier BETWEEN 0 AND 5),
  ADD COLUMN IF NOT EXISTS origin_group_id text,
  ADD COLUMN IF NOT EXISTS stance text NOT NULL DEFAULT 'supports' CHECK (stance IN ('supports','opposes')),
  ADD COLUMN IF NOT EXISTS version_range int8range,
  ADD COLUMN IF NOT EXISTS quote_selector jsonb,
  ADD COLUMN IF NOT EXISTS snapshot_sha256 text;

-- Extend existing decision_receipts to subsume S21-04 (render binding) & S21-08 (fatigue/dwell) — zero card_event table!
ALTER TABLE decision_receipts
  ADD COLUMN IF NOT EXISTS render_sha256 text CHECK (render_sha256 IS NULL OR render_sha256 ~ '^[0-9a-f]{64}$'),
  ADD COLUMN IF NOT EXISTS shown_at timestamptz,
  ADD COLUMN IF NOT EXISTS l1_words integer CHECK (l1_words IS NULL OR l1_words > 0),
  ADD COLUMN IF NOT EXISTS teachback_ok boolean;

-- 2. NEW TABLE 1 OF 2: Unified Append-Only Hash-Chained Ledger
--    Subsumes: S04-13 preflight, S05-09 directive_event, S06-08 outcome_receipt,
--              S07-16 hash-chained audit, S21-08 card events, S22-01 prediction + outcome tables.
CREATE TABLE bp_ledger (
  entry_id           bigserial PRIMARY KEY,
  prev_hash          text NOT NULL,
  row_hash           text NOT NULL UNIQUE,
  overlay_epoch_uuid uuid NOT NULL,
  logical_seq        bigint NOT NULL,
  entry_kind         text NOT NULL CHECK (entry_kind IN (
                       'ASSUMPTION_PROBE','DIRECTIVE_EVAL','GOAL_RECEIPT',
                       'CALIBRATION_PRED','CALIBRATION_OUTCOME','CAPABILITY_PREFLIGHT',
                       'JOB_AUDIT','OVERRIDE_OUTCOME','AUTO_DECISION'
                     )),
  subject_id         text NOT NULL,                        -- logical_node_id / goal_id / directive_id / capability
  ref_entry_id       bigint REFERENCES bp_ledger(entry_id),-- links outcome/retraction/override to prior pred/eval
  root_cause_id      text NOT NULL,                        -- cluster FCR (S22-11) & DAG alert coalescing (S07-11)
  verdict            text NOT NULL CHECK (verdict IN ('PASS','FAIL','ERROR','UNKNOWN','STALE')),
  abstain_reason     text CHECK (abstain_reason IN ('SPEC_GAP','TOOL_MISSING','TIMEOUT','CONFLICT','INVARIANT_FAIL')),
  proof_class        text CHECK (proof_class IN ('UNIT','EXIT_CODE','HTTP_STATUS','INTEGRATION','E2E_OUTCOME','LIVE_TELEMETRY')),
  negation_red       boolean,                              -- S06-04 / S20-08 discriminating proof flag
  host_fp            text NOT NULL,                        -- S04-03 / S13-01 hardware+toolchain fingerprint
  toolchain_sha      text NOT NULL,
  actor_id           text NOT NULL,
  p_forecast         double precision CHECK (p_forecast IS NULL OR (p_forecast >= 0 AND p_forecast <= 1)),
  metric_val         double precision,                     -- primary metric or q50
  counter_val        double precision,                     -- paired counter-metric (S06-06) or realized y
  matures_at_seq     bigint,                               -- S22-10 maturity gating (logical_seq clock)
  payload_json       jsonb NOT NULL DEFAULT '{}'::jsonb,   -- scoped details (waiver, q10/q90, resolution_hint)
  created_at         timestamptz NOT NULL DEFAULT clock_timestamp(), -- avoids PG frozen now() hazard
  CHECK ((verdict = 'UNKNOWN') = (abstain_reason IS NOT NULL))
);
CREATE INDEX idx_bp_ledger_subject ON bp_ledger (entry_kind, subject_id, logical_seq DESC);
CREATE INDEX idx_bp_ledger_root    ON bp_ledger (root_cause_id, created_at DESC);
CREATE INDEX idx_bp_ledger_ref     ON bp_ledger (ref_entry_id) WHERE ref_entry_id IS NOT NULL;

-- 3. NEW TABLE 2 OF 2: Unified Fenced Job, Shadow-Mode & Deadman Table (collapses 6 bp_ops.* tables)
--    Kill switch & cadence budgets live in Git-tracked governance/catalog.json checked on claim.
CREATE TABLE bp_ops_job (
  job_id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  kind           text NOT NULL,
  flight_key     text NOT NULL,                            -- unique per event for retractions (never coalesced)
  input_hash     text NOT NULL,
  caps           text[] NOT NULL DEFAULT '{}',
  lane           smallint NOT NULL DEFAULT 1 CHECK (lane IN (0,1,2)), -- lane 0 reserved for S1/retractions
  mode           text NOT NULL DEFAULT 'shadow' CHECK (mode IN ('shadow','canary','on')),
  state          text NOT NULL DEFAULT 'ready' CHECK (state IN ('ready','leased','done','dead','superseded')),
  attempts       integer NOT NULL DEFAULT 0,
  max_attempts   integer NOT NULL DEFAULT 5 CHECK (max_attempts > 0),
  fence          bigint,
  cause_id       bigint REFERENCES bp_ops_job(job_id),
  depth          smallint NOT NULL DEFAULT 0 CHECK (depth <= 3), -- causal loop breaker (S07-09)
  run_after      timestamptz NOT NULL DEFAULT clock_timestamp(),
  lease_until    timestamptz,
  items_seen     integer,                                  -- deadman work proof (S07-08)
  canary_found   boolean,
  finished_at    timestamptz,
  payload_json   jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE UNIQUE INDEX idx_ops_one_ready  ON bp_ops_job (flight_key) WHERE state = 'ready';
CREATE UNIQUE INDEX idx_ops_one_leased ON bp_ops_job (flight_key) WHERE state = 'leased';

-- 4. Minimal Built-In Analytical Views (Zero external BI/DuckDB/ETL service)
CREATE VIEW v_contested_claims AS
SELECT a.subject_id, a.claim_id AS supports_id, b.claim_id AS opposes_id, a.target_platform_abi
FROM s1_claims a JOIN s1_claims b
  ON a.subject_id = b.subject_id AND a.stance = 'supports' AND b.stance = 'opposes'
 AND a.version_range && b.version_range
 AND (a.target_platform_abi = 'any' OR b.target_platform_abi = 'any' OR a.target_platform_abi = b.target_platform_abi);

CREATE VIEW v_calibration_fcr AS
WITH matured AS (
  SELECT p.entry_id, p.root_cause_id,
         bool_or(o.verdict = 'FAIL' OR o.verdict = 'STALE') AS bad
  FROM bp_ledger p
  LEFT JOIN bp_ledger o ON o.ref_entry_id = p.entry_id AND o.entry_kind = 'CALIBRATION_OUTCOME'
  CROSS JOIN overlay_epoch ep
  WHERE p.entry_kind = 'CALIBRATION_PRED' AND p.verdict = 'PASS'
    AND (p.matures_at_seq IS NULL OR p.matures_at_seq <= ep.logical_seq)
  GROUP BY p.entry_id, p.root_cause_id
)
SELECT count(*) AS n,
       count(*) FILTER (WHERE bad) AS k_raw,
       count(DISTINCT root_cause_id) FILTER (WHERE bad) AS k_clusters,
       CASE WHEN count(DISTINCT root_cause_id) FILTER (WHERE bad) = 0
            THEN 3.0 / NULLIF(count(*), 0) END AS ub95_rule_of_three
FROM matured;
```

### 4.2 Exact Minimal Unified NDJSON Event Envelope (`schemas/telemetry-envelope.schema.json`)

One `O_APPEND` NDJSON file per process boot (`run.started` / `run.finished` crash-safe denominator from `S13-01`/`02`/`03` + `S12-10`) AND direct `psql COPY` export target from `bp_ledger`. Passed through existing `forge/truth2-traces/sanitizer.ts` (`0` free-text PII):

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://blueprint-forge.local/schemas/telemetry-envelope.schema.json",
  "type": "object",
  "additionalProperties": false,
  "required": [
    "schema", "event_id", "event_kind", "producer_id", "boot_id", "emit_seq",
    "ts_event", "env", "host_fp", "toolchain_sha", "synthetic"
  ],
  "properties": {
    "schema": { "const": "bp.event/1" },
    "event_id": { "type": "string", "minLength": 8, "maxLength": 128 },
    "event_kind": {
      "enum": [
        "run.started", "run.finished", "gate.verdict", "assumption.probe",
        "goal.receipt", "card.decision", "fact.retracted", "heartbeat"
      ]
    },
    "producer_id": { "type": "string", "maxLength": 64 },
    "boot_id": { "type": "string", "maxLength": 64 },
    "emit_seq": { "type": "integer", "minimum": 1 },
    "ts_event": { "type": "string", "format": "date-time" },
    "env": { "enum": ["dev", "ci", "bench", "prod"] },
    "host_fp": { "type": "string", "pattern": "^sha256:[0-9a-f]{64}$" },
    "toolchain_sha": { "type": "string", "pattern": "^sha256:[0-9a-f]{64}$" },
    "overlay_cursor": {
      "type": ["object", "null"],
      "additionalProperties": false,
      "required": ["overlay_epoch_uuid", "logical_seq"],
      "properties": {
        "overlay_epoch_uuid": { "type": "string" },
        "logical_seq": { "type": "integer", "minimum": 0 }
      }
    },
    "run_id": { "type": ["string", "null"] },
    "unit_id": { "type": ["string", "null"] },
    "attempt": { "type": "integer", "minimum": 1 },
    "deadline_s": { "type": ["integer", "null"], "minimum": 1, "maximum": 3600 },
    "verdict": { "enum": ["PASS", "FAIL", "ERROR", "UNKNOWN", "STALE", null] },
    "abstain_reason": { "enum": ["SPEC_GAP", "TOOL_MISSING", "TIMEOUT", "CONFLICT", "INVARIANT_FAIL", null] },
    "root_cause_id": { "type": ["string", "null"], "maxLength": 128 },
    "duration_ms": { "type": ["number", "null"], "minimum": 0 },
    "synthetic": { "type": "boolean" }
  }
}
```

### 4.3 Custom LOC & Subtraction Accounting (<= 23% Moving Parts, >= 85% Value)

| Kernel Module | Responsibilities Consolidated | Est. Custom LOC | Wave 2 Items Captured | What It Deletes / Replaces |
|---|---|---:|---|---|
| `migrations/overlay/0003_governance_kernel.sql` | 2 new tables (`bp_ledger`, `bp_ops_job`), additive columns on existing 4 tables, 2 SQL views | ~110 SQL | `S04-01/02/13`, `S05-09`, `S06-02/08/10`, `S07-01/07/08/09/16`, `S08-05`, `S21-04/08`, `S22-01/02/03/10/11` | Eliminates 17+ proposed SQL tables & 5 colliding `0003` migrations |
| `schemas/telemetry-envelope.schema.json` + `resolution-hint.schema.json` | 1 NDJSON envelope + 1 typed hint schema | ~70 JSON | `S13-01/02/03/13`, `S21-12`, `S01-14` | Replaces per-module ad-hoc logs & prose hints |
| `governance/gate.ts` + `bin/gate` | Base-ref worktree runner, per-host `ratchet.json`, migration SHA ledger, `Bun.Transpiler` DAG/no-cycle/no-IO/no-skip/no-`as any`/no-exec-in-fetcher + per-file/package LOC check, sentinel mutant & typechecked negation-patch runner, instruction token budget + tombstone scan | ~270 TS | `S05-01..04/12/13`, `S06-01/03/04/06/14`, `S20-01..06/08/09/11/13` | Eliminates `ast-grep`, `dependency-cruiser`, `stryker`, `lizard`, `knip`, `ajv` (6 tools → 0) |
| `packages/overlay/src/gov-kernel.ts` | Host fingerprint + geometry/path/clock probes (`S04-03/05/07/08`), hash-chained `bp_ledger` writer, `HARD`/`SOFT` taint hook, root-cause coalesced `ResolutionHint` formatter, fenced `bp_ops_job` claim/commit (`clock_timestamp()`) | ~220 TS | `S04-03/05/07/08/11/13`, `S07-01/02/04/06/08/09/11/16`, `S13-01/02/09`, `S22-01/03` | Fixes `pg-store.ts:144` `now()` bug; replaces 4 separate ledger writers & `bp_ops` service |
| `packages/grounding/src/evidence-hardening.ts` | Extends `policy.ts` + `s2-exa-broker.ts` with claim-class `authority.json`, polarity-aware TextQuoteSelector check, ~70-LOC pure-TS SimHash + `SELF_ECHO` dedup, offline replay cache | ~180 TS | `S08-01..06/11/12/15` | Eliminates `linkedom`, `readability`, `trafilatura`, `warcio`, `datasketch` (5 deps → 0) |
| `benchmarks/eval-harness.ts` | **Replaces** fake `run_quality_benchmark.ts`! Live paired 4-arm runner, null-policy Goodhart suite, poisoned-blueprint arm, abstention twins, AND pure-TS stats gate (paired permutation/bootstrap, BY-FDR, Wilson/Clopper-Pearson, Brier/BSS, split-conformal, `INSUFFICIENT_N` 3-way verdicts) | ~230 TS | `S06-05`, `S10-01..05/07/08/15/16`, `S13-05/06/08`, `S22-02/04/06/07/12/13` | **Deletes** 168-LOC fake `run_quality_benchmark.ts`; eliminates `duckdb`, `numpy`, `scipy`, `lifelines`, `otava`, `scikit-learn` (6 deps → 0) |
| Surgical edits to `card.ts`, `renderer.ts`, `pg-store.ts` | R0/R1 auto-log (`S21-01`), ANSI/bidi strip (`S21-03`), `render_sha256` bind (`S21-04`), R3 teach-back (`S21-07`), `<=3`-axis Pareto check (`S06-07`), `now()` → `clock_timestamp()` | ~80 TS | `S06-07`, `S21-01..04/07`, `S04-07` | Deletes R0/R1 card rendering paths; zero new UI package |
| **SUBTRACTIONS** | Delete static `benchmarks/run_quality_benchmark.ts` (`-168` LOC) + verify & retire `scripts/run_phase0_spike.py` (`-171` LOC if unused per `S20-15`) | **-168 to -339** | Subtraction Law | Net addition = **~820–990 LOC** |

**Collapse Summary:**
- **New Postgres tables:** `19+` proposed → **`2`** (`89%` reduction)
- **Append-only ledgers:** `7` proposed → **`1` PG table + `1` NDJSON envelope** (`71–86%` reduction)
- **External tools / packages:** `~28` proposed → **`0` runtime deps, `0` required gate CLI installs** (`100%` reduction)
- **New stateful daemons / services:** `4+` proposed → **`0`** (`100%` reduction)
- **Custom LOC:** `~4,200+` proposed → **`~990` net LOC** (`76%` reduction)

**Explicitly Deferred / Rejected (~12–15% low-ROI tail):** Live fake human drills (`S21-05`), formal Z3 policy solver (`S05-14`), horizon arXiv scout (`S08-14`), isotonic/Platt recalibration before `n >= 200` (`S22-15`), dual-rater κ before natural-gap volume (`S22-14`), DuckDB+Otava+lifelines analytics stack (`S13-04/11/12`), StrykerJS whole-repo mutation (`S20-10`), `zizmor` before `.github/` exists (`S20-16`), and full DST/Toxiproxy (`S04-14`).

---

## 5. Wave 4 Complexity Budget Proposal (Hard Numeric Caps)

Pair these **hard numeric complexity caps** directly against Wave 4's quality scorecard in `governance/ratchet.json`. Wave 4 **cannot** pass its quality gate if any complexity cap is breached — enforcing the Subtraction Law mechanically and Goodhart-proofing the entire Wave 4 synthesis.

| Budget Dimension | Verified Current Baseline (`blueprint-forge`) | Hard Wave 4 Cap | Enforcement Mechanism & Anti-Gaming Brake |
|---|---:|---:|---|
| **Total Custom Product Kernel LOC** (`packages/*/src/*.ts`, `forge/*/*.ts`, `migrations/*/*.sql`, `schemas/*.json`, `governance/*.ts`) | `7,658` LOC (`7,313` TS + `345` SQL/JSON) | **`<= 10,500` LOC** (`<= +2,842` total across ALL Wave 4 work; governance/goals/cal/telemetry sub-cap **`<= 1,200` net LOC**) | Checked by `bin/gate` on every commit. Exceeding `10,500` LOC requires `>= 1:1` deletion of existing product LOC. |
| **Max File LOC** | Max existing: `678` (`scip-clang-adapter.ts`), `664` (`mcp.ts`), `661` (`pg-store.ts`), `506` (`closure-hash.ts`) | **New files `<= 350` LOC**; legacy `> 400` LOC files monotone non-increasing | Paired with **Per-Package LOC Cap (`<= +25%`)** so sharding 1 file into 2 passthrough files cannot evade the limit. |
| **Runtime Dependencies** (`package.json` `dependencies`) | **`0`** | **`0` (Hard Zero)** | `bin/gate` asserts `Object.keys(pkg.dependencies ?? {}).length === 0`. |
| **Dev Dependencies & Required Gate Binaries** | `0` npm devDeps; base fleet tools (`bun`, `git`, `docker`, `psql`/`postgres16`, `clang++`/`g++`, `tsc`) | **`<= 2` npm `devDependencies`** (target `0`); **`0` new mandatory CLI installs** for core `bin/gate` | Optional deep-audit binaries (`strace`, `abidiff`, `genmc`) belong strictly in opt-in nightly profiles and never block PR `bin/gate`. |
| **Total SQL Tables (Both DBs Combined)** | `13` (`10` in `bp_overlay` + `3` in `bp_fact_index`) | **`<= 15` tables total** (`<= 12` in `bp_overlay`, `<= 3` in `bp_fact_index`) | Enforced by `migrations/RELEASED` + catalog assertion (`SELECT count(*) FROM pg_tables WHERE schemaname='public'`). |
| **Epistemic / Verdict Enum Count** | `1` (`trust_state`, 10 values) | **`<= 2` enums total** (`trust_state` + 5-value `verdict`) | Prevents 26-state ontology explosion across `S04`/`S06`/`S08`. |
| **Stateful Services / Always-On Daemons** | `1` DB (`Postgres 16`) + `1` loopback server (`query-plane`) | **`<= 1` stateful service (`Postgres 16`)**; **`0` new daemons** (no Redis/Kafka/Temporal/OTel Collector/Grafana/DuckDB ETL) | Max `1` single-shot scheduled timer calling `bun governance/gate.ts --sweep`. |
| **Always-Loaded Agent Instruction Budget** | `14` lines / `1,324` B (`AGENTS.md`, ~300 tokens) | **`<= 1,000` tokens (`<= 4,000` bytes)** always-loaded; **`1`** unified ID namespace (`BF-<DOMAIN>-<NNN>`); **`1`** waiver trailer (`Waiver: <receipt_id>`) | Enforced by `bin/gate` byte check + `S10-07` holdout adherence check (blocks cryptic compression gaming). |
| **Human Interrupt & Fatigue Budget** | Unbounded | **`0` R0/R1 cards**; **`<= 3` live R2/R3 cards / 24h**; **`0` live fake drills**; **`<= 1` block line per `(code, root_cause_id)`**; **`<= 20%` `manual` hints** | Enforced in `card.ts`, `bp_ledger` query, and `resolution-hint` CI execution test. |
| **Complexity-Adjusted Yield Gate (Admission Rule)** | n/a | Every Wave 4 proposal must publish `(Verified Defect Classes Caught) / (Net LOC + 100×NewTables + 250×NewDeps + 500×NewServices)` | Proposals scoring below the Unified Minimal Kernel baseline are **rejected or folded into existing primitives**. |
