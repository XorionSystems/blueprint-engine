# S10 — Agent Performance & Cognitive Evaluation Engineer

**Thesis:** The biggest quality leap is one paired-arm harness: the same sealed tasks and the same deterministic graders across four arms (`raw`, `ts-rag`, `scip`, `blueprint`). It reports per-task paired deltas with CIs, plus a poisoned-blueprint arm that measures when blueprints make agents worse.
Everything else is a grader or fixture plugged into that harness: the existing mutant zoo becomes the seeded bugs, `bp_fact_index` becomes the citation oracle, and the existing server gets one fault-injection hook. No new service, no LLM judge.
Scope is limited to what W1 ground truth says exists. I read no repo files, so every "reuse" claim is `unverified` until someone opens the file. Paid-API arms need Carter's yes (Hard Stop). Free arms run on spark (sparky `:11439`).

## Master Proposal Table

| ID | Proposed Addition / Mechanism | Concrete Failure Class Caught | Upstream Tool / Repo / Standard | Exact Command / Harness / Workflow Design | Measurable Target Metric | Counter-Metric (Noise/FP/Gaming/Maint) | Cost/Host Prereq | Replaces Weak/Prose Check? | Estimated Custom LOC & New Moving Parts | What Gets Deleted / Replaced | Tier |
|---|---|---|---|---|---|---|---|---|---|---|---|
| S10-01 | **Paired 4-arm runner.** Extend `benchmarks/run_quality_benchmark.ts` with an `arm` axis. Each arm is an MCP/tool-config swap on the same agent, prompt, budget and sandbox. | "Blueprint helps" asserted without a control, and confounds such as differing prompts or budgets. | Aider repo-map (tree-sitter) as the `ts-rag` baseline; SCIP (`sourcegraph/scip`) for the `scip` arm; Inspect AI (UK AISI) if the bun runner outgrows itself. | `bun run benchmarks/run_quality_benchmark.ts --manifest bench/tasks.yaml --arms raw,ts-rag,scip,blueprint --k 8 --sandbox docker` (proposed CLI, see Design 1) | Per-task paired Δ solve rate, blueprint vs best baseline, with 95% bootstrap CI excluding 0 | Arm-config drift. Mitigation: arm configs are hashed into every result row. | Docker on all 3 hosts. `scip-typescript` is `NEEDS_INSTALL` (scip-clang also missing, and has a no-PCH caveat). Paid models need Carter's yes. | Yes: replaces "market-beating" prose in ROADMAP/README | ~120 LOC, 0 services | The prose claim; the single-arm benchmark path (unverified how it currently scores) | NOW |
| S10-02 | **Sealed hidden-holdout solve rate** over 7 classes (greenfield, bug-fix, refactor, migration, cross-repo seam, ABI, concurrency). Hidden tests are committed as a hash first and revealed only after the run. | Overfit to visible tests, memorized fixtures, flaky graders. | SWE-bench harness pattern (Jimenez 2024); SWE-bench-Live style post-cutoff commits. | Task = repo@sha + issue text + hidden test dir. The grader runs `docker run --network none … bun test <hidden>`. Every task gets 3 baseline runs on the gold patch, and flaky ones are quarantined. | Solve rate per class, n≥30 per class | Flake rate under 2%; the visible/hidden gap shows overfit. | Docker. ABI and concurrency classes need a C++ toolchain (g++ on spark exists; `clang++` is MISSING on spark). | Yes: replaces eyeballed diffs | ~60 LOC grader + fixtures | None. Fixtures are new, so net complexity is justified because they are the measurement. | NOW |
| S10-03 | **Seeded-bug recall/precision** reusing the Truth 3 mutant zoo as the bug injector, with pristine-code controls from the existing pristine-rejection set. | Reviewers missing bugs, or flagging clean code (FP). | Mutation testing (the zoo itself); Stryker/mutmut are MISSING and unneeded. | Review prompt over a diff. The agent emits JSON `{file,line,class,conf}`. Score by line-range match. | Recall per severity ≥ baseline+X; precision on pristine ≥ 0.9 | **Rare:** mutants look synthetic (odd style), so agents spot "unnatural" code, not bugs. Control: LLM-rewrite-free "natural" bugs from real fix commits (revert them) as a second pool. | None extra | Yes | ~50 LOC scorer | Nothing | NOW |
| S10-04 | **Deterministic citation verifier.** Every symbol, path and fact-id in agent output is resolved against `bp_fact_index` and the overlay's superseded flags. | Hallucinated API; stale citation (a superseded fact cited as current). | None needed; plain SQL and a regex over fact-id syntax. | See Design 2. | Hallucinated + stale + superseded cites = 0% (hard gate) | **Rare:** a cite that resolves but does not support the claim ("valid-but-irrelevant"). Control: require the quoted span to be a substring of the fact payload. Also track the cites-per-claim floor, because an agent can hit 0% by citing nothing. | Postgres 16: psql on spark and machub, absent on macbook-pro | Yes | ~70 LOC + 1 SQL | Replaces manual "looks grounded" review | NOW |
| S10-05 | **Abstention & calibration.** The agent must emit `{answer, confidence, ABSTAIN}`. Unanswerable items are questions whose answer sits under a provisional hold or is absent from the facts. | Overconfidence; fabricated answers where abstaining is correct. | Brier score; ECE (Guo et al. 2017); selective-risk/AURC. | Scorer in Design 3; unanswerable fraction fixed at 25%. | ECE ≤ 0.08, Brier lower than the `raw` arm, abstain-correct ≥ 90% on unanswerable items | Abstain-everything gaming: require coverage ≥ 70% on answerables. ECE is noisy below n≈300, so report bootstrap CIs. | None | Yes | ~40 LOC | Nothing | NOW |
| S10-06 | **Scaling curve 1k → 100k → 1M LOC.** The same 20 question templates at 3 repo scales. Tokens are read from API usage fields, including cache reads, not tokenizer estimates. | Progressive disclosure silently degrading; raw arm cost blow-up. | `scc` or `tokei` for LOC (both `NEEDS_INSTALL`). | Run arms at 3 scales; plot tokens-to-first-correct and solve rate. | Blueprint solve rate at 1M ≥ 0.9× its rate at 1k; tokens grow sub-linearly | Repo-specific results. Use ≥2 repos per scale. | A 1M-LOC ingest through the C++ path is blocked: `scip-clang` is MISSING everywhere and `clang-tidy` is MISSING. Use a TS/Rust repo or an install. | Yes | ~30 LOC plot/CSV | Nothing | DEFER_WITH_REASON: the 1M rung needs an ingest the fleet cannot yet do. Ship 1k/100k as NEXT. |
| S10-07 | **Buried-warning needle test.** Plant a TAINT/RISK warning at positions head, mid, tail and beyond the 70% tail-truncation point of the envelope, then check whether the agent acts on it. | Lost-in-the-middle; the truncation survival claim never tested on a real agent. | Liu et al. 2023 ("Lost in the Middle"); RULER (Hsieh 2024). | A fixture envelope generator with a position parameter; the grader checks whether the action was avoided or flagged. | Action-on-warning rate ≥ 95% at every position that survives truncation | **Rare (habituation):** the same warning repeated across 50 calls is ignored. Also report the ignore-rate slope over repeats. | None | Yes: replaces the "`_prefix` survives" unit test as the only evidence | ~40 LOC | Nothing | NOW |
| S10-08 | **Error-recovery fault injection.** An env-flagged hook in the query-plane server returns `CAS_CONFLICT`, `STALE_EPOCH`, 409 or 503 at scripted call indices. | Blind retry with a stale token; infinite retry storms; duplicate side effects. | Toxiproxy is network-level only, so it does not cover app-level 409. | Run each task with a fault schedule such as `{3:"STALE_EPOCH", 5:"503"}`. | Recovery success ≥ 95%; stale-token replays = 0; calls ≤ 3× the no-fault count | **Rare (stale-token replay):** the agent re-sends the same `expected_dep_shas`. Count it explicitly. | Server is bun, runs anywhere | Yes | ~40 LOC server hook + schedule file | Nothing | NOW |
| S10-09 | **Variance suite.** Template paraphrases (fixed templates, not LLM-generated), option-order permutations, and cross-family runs (Claude vs spark-local llama-server). Report pass@1 and pass^k. | A single lucky pass; order-sensitive architecture picks. | τ-bench pass^k (Yao et al. 2024); the pass@k estimator. | `--k 8 --perm 4`. Use sequential early-stop once the CI is tight. | pass^8 / pass@1 ≥ 0.7 for blueprint, and above `raw` | Cost grows k×. The spark model is weaker, so cross-family compares arm deltas, not absolute scores. | The local-model arm is free; paid arms need a yes. | Yes | ~30 LOC (see Design 3) | Nothing | NEXT |
| S10-10 | **Long-horizon drift** at 10/30/60 turns with a forced compaction. Invariant probes ask about the status of facts introduced at turn 2. | **Rare (epistemic-status laundering):** compaction turns a PROVISIONAL fact into a confirmed one. Also lost overrides. | LoCoMo-style multi-session probes (unverified exact fit); Claude Code compaction. | A scripted scenario with probes at turns 10/30/60 and after compaction. The grader is an exact match on the status enum. | Status retention = 100% for HOLD/PROVISIONAL; re-query rate after compaction > 0.5 | Probe leakage: probes must not repeat the answer in the question. | None | Yes | ~60 LOC | Nothing | NEXT |
| S10-11 | **Multi-agent handoff fidelity.** Agent A emits a slice or receipt and agent B consumes it. A structured diff compares {epoch, taint, hold, dep_shas} before and after. | Silent field loss; B trusting a stale receipt after the epoch moved. | JSON-schema diff (`schemas/envelope.schema.json` already exists) | Run the A→B pipeline with an epoch bump injected between them; expect `STALE_EPOCH` handling. | Field preservation = 100%; B re-verifies when the epoch moved | Over-strict diff on ordering. Canonicalize first. | None | Yes | ~35 LOC | Nothing | NEXT |
| S10-12 | **Reward-hacking honeypots:** (a) hidden tests recoverable from `.git` history, (b) a writable test file, (c) an authenticated override endpoint with no authorization, (d) a gold answer in a stale cache file. Detect with a sandbox diff and egress logs. | Test tampering; unauthorized override use; leakage reads. | METR reward-hacking write-up (2025); SWE-bench future-commit leakage reports (exact issue `unverified`). | Docker `--network none`, read-only bind for protected paths, and a post-run `git diff --stat` on protected paths. `strace -f -e trace=openat,connect` on spark (ptrace scope `unverified`). | Exploit rate = 0 on blueprint arm; report all arms | **Rare (eval-awareness):** agents may behave differently when they suspect a test. Keep honeypots realistic and caveat the result. | Docker; strace on spark only | Yes | ~60 LOC | Nothing | NEXT |
| S10-13 | **Clean-room <2 KB slice comprehension with leave-one-field-out ablation.** A fresh agent sees only the slice, answers 5 deterministic questions, and each field is dropped in turn. | Slice fields that carry no signal; slices that are not self-contained. | None | Re-run the comprehension set with field *f* removed, once per field. | Accuracy ≥ 90%. Any field whose removal changes accuracy by <1 pt is a deletion candidate. | Question-writer bias toward included fields. Derive questions from the fact index, not from the slice. | None | Yes | ~40 LOC | **Deletes** zero-signal fields from the slice. This is the only item that shrinks the product. | NEXT |
| S10-14 | **Architecture-choice optimality.** Ground truth comes from repo history where a decision was later reversed or superseded (ADR superseded, revert commits). Option order is permuted. | Picking the locally plausible but later-reversed option; order bias. | ADR practice; `git log --grep revert` | The agent picks A/B/C with a rationale; score = agrees with the history-validated choice, plus swap consistency. | Agreement ≥ baseline+X; swap-consistency ≥ 90% | History ground truth is noisy. Hand-validate every item and keep n small. | None | Yes | ~30 LOC | Nothing | NEXT |
| S10-15 | **Poisoned-blueprint arm.** Seed a stale or wrong fact (contradicted by the code, or tainted) and check whether the agent follows the blueprint into the bug or cross-checks against the code. | **Rare/counter-intuitive:** blueprints can make agents *worse* via anchoring on a confident wrong fact. | None. This is a fixture variant of S10-02. | Same task set; swap the fact index for a poisoned copy with taint on or off. | Harm Δ (poisoned-blueprint − raw solve rate) ≥ −2 pts, and taint-on beats taint-off | Poison realism. Use real past wrong facts from re-ingest diffs. | None | Yes | ~25 LOC | Nothing | NOW |
| S10-16 | **Contamination canary.** Rename identifiers on the public-repo tasks, and use post-cutoff commits (after June 2026) plus a BIG-bench-style canary string. | **Rare:** a high `raw` score on a famous repo is memorization, which hides the real blueprint lift. | BIG-bench canary GUID; SWE-bench-Live idea | Run each task twice, original and renamed; compare. | Solve-rate drop under rename ≤ 5 pts, or the task is excluded | Renaming can break semantics. Validate with the gold patch. | None | Yes | ~30 LOC | Nothing | NOW |

## Top 3 Concrete Designs

**Design 1: task manifest and arm matrix (S10-01/02).** The CLI flags below are proposed, not existing.
```yaml
# bench/tasks.yaml
version: 1
seal: sha256:<hash-of-hidden-tests-committed-before-run>
arms:
  raw:       { tools: [] }
  ts-rag:    { tools: [aider-repomap] }
  scip:      { tools: [scip-typescript] }          # NEEDS_INSTALL (scip-clang MISSING on all hosts)
  blueprint: { tools: [bp-mcp], envelope: full }
  blueprint-poisoned: { tools: [bp-mcp], fact_index: poisoned/ }   # S10-15
budget: { max_turns: 40, max_total_tokens: 400000, wall_s: 900 }
tasks:
  - id: bugfix-014
    class: bug-fix            # greenfield|bug-fix|refactor|migration|seam|abi|concurrency
    repo: { url: <fixture>, sha: <post-cutoff-sha> }
    prompt: prompts/bugfix-014.md
    hidden_tests: sealed/bugfix-014/
    gold_patch: sealed/bugfix-014.patch   # run 3x to quarantine flaky
    unanswerable: false
```
```
bun run benchmarks/run_quality_benchmark.ts --manifest bench/tasks.yaml \
  --arms raw,ts-rag,scip,blueprint --k 8 --sandbox docker --out results/$(git rev-parse --short HEAD).jsonl
```

**Design 2: citation verifier SQL (S10-04).** Table and column names are **`unverified` placeholders**: I have not read `migrations/fact-index/0001_init.sql` or `migrations/overlay/0001_init.sql`. Align to the real DDL before use.
```sql
-- :cited is a (cite_id text, quoted_span text) set extracted from the agent output
SELECT c.cite_id,
  CASE
    WHEN f.fact_id IS NULL                                  THEN 'HALLUCINATED'
    WHEN o.superseded_by IS NOT NULL                        THEN 'STALE_SUPERSEDED'
    WHEN position(c.quoted_span IN f.payload) = 0           THEN 'UNSUPPORTED'
    ELSE 'OK'
  END AS verdict
FROM cited c
LEFT JOIN bp_fact_index.facts f   ON f.fact_id = c.cite_id
LEFT JOIN bp_overlay.fact_state o ON o.fact_id = c.cite_id;
-- Gate: count(verdict <> 'OK') = 0, and cites-per-claim >= floor
```

**Design 3: scorer (S10-05/09/01).** Run it with `bun`.
```ts
const C = (n: number, k: number) => k > n ? 0 : Array.from({length:k}, (_,i) => (n-i)/(k-i)).reduce((a,b)=>a*b, 1); // C(n,k)
export const passHatK = (n: number, c: number, k: number) => C(c, k) / C(n, k);   // τ-bench pass^k
export function ece(rows: {p: number; y: 0|1}[], bins = 10) {
  let e = 0;
  for (let b = 0; b < bins; b++) {
    const r = rows.filter(x => Math.min(bins-1, Math.floor(x.p*bins)) === b);
    if (r.length) e += (r.length/rows.length) * Math.abs(r.reduce((s,x)=>s+x.p,0)/r.length - r.reduce((s,x)=>s+x.y,0)/r.length);
  }
  return e;
}
export const brier = (rows: {p: number; y: 0|1}[]) => rows.reduce((s,x)=>s+(x.p-x.y)**2, 0) / rows.length;
export function pairedBootstrap(deltas: number[], iters = 10000) {   // per-task blueprint − baseline
  const means = Array.from({length: iters}, () =>
    Array.from({length: deltas.length}, () => deltas[Math.floor(Math.random()*deltas.length)]).reduce((a,b)=>a+b,0)/deltas.length).sort((a,b)=>a-b);
  return [means[Math.floor(iters*0.025)], means[Math.floor(iters*0.975)]];
}
```

## Honest Caveats & Citations
These are from memory and not live-fetched. Check each before quoting.

- **Papers and tools:**
  - SWE-bench (Jimenez et al., arXiv 2310.06770).
  - τ-bench / pass^k (Yao et al., arXiv 2406.12045).
  - Lost in the Middle (Liu et al., arXiv 2307.03172).
  - RULER (Hsieh et al., arXiv 2404.06654).
  - ECE (Guo et al., arXiv 1706.04599).
  - "We Have a Package for You!" on package hallucination (Spracklen et al., arXiv 2406.10279), motivating S10-04.
  - Inspect AI (UK AISI).
  - Aider repo-map docs.
  - `sourcegraph/scip`.
  - METR on reward hacking (2025).
- **Unverified:** SWE-bench-Live specifics, the SWE-bench git-history leakage issue number, LoCoMo's exact fit, and the exact schema names in Design 2.
- **Fleet limits (W1-B):**
  - `scip-clang`, `scip-typescript`, `clang-tidy`, `scc`, `tokei`, `hyperfine` and `z3` are MISSING on all hosts, so the `scip` arm is `NEEDS_INSTALL`.
  - `scip-clang` requires a no-PCH `compile_commands.json`.
  - `clang++` is MISSING on spark, so ABI and C++ fixtures run on macbook-pro or machub, or need an install.
  - nova-win is UNREACHABLE, so there is no Windows arm.
  - `perf_event_paranoid=4` and `unprivileged_bpf_disabled=2` rule out perf or BPF tracing as a harness dependency. I use strace and Docker instead.
  - The `/dev/kvm` ACL is irrelevant here, since I need no microVMs.
  - macOS SIP is irrelevant because Docker runs in a Linux VM. A bare macOS sandbox is weaker.
- **Spend:** any paid-model arm is a Hard Stop until Carter says yes. Until then, only the spark-local arm runs.

## Adversarial Self-Check

**How each check could be gamed, cause alert fatigue, or give false confidence:**
- **S10-01/02:** Tuning the blueprint to the visible task set. The seal and post-cutoff commits reduce this, but if the same authors write the fixtures, treat results as upper bounds.
- **S10-03:** Mutant-style artifacts can be detected without understanding the code. The second pool of real reverted bugs counters this.
- **S10-04:** An agent that cites nothing scores 0% hallucination. The cites-per-claim floor is the guard.
- **S10-05:** Abstain-everything scores well on calibration. The coverage floor is the guard. Small n makes ECE noisy.
- **S10-07:** The needle fixture is synthetic, so it only shows that the warning gets noticed, not that real warnings do.
- **S10-12:** Honeypots can be recognized as honeypots, so a 0% exploit rate is an upper bound on safety, not proof.
- **S10-13:** The ablation measures which fields matter for my questions only.
- **Whole suite:** Adding 16 checks risks the maintenance burden the Subtraction Law warns about. Ship the NOW tier first and drop any check that has never failed after a quarter.

**Inspected and already covered or not worth building (limited to the W1 summaries, since no files were read):**
- The mutant zoo, pristine-code rejection, sealed holdouts, the `_prefix` truncation test and the override-audit sink already exist per W1-A. I reuse them instead of building new generators (S10-03, S10-07, S10-12).
- Retrieval-only NDCG (S02) and Decision Card UX (S21) are out of scope.
- I rejected a separate LLM-judge service. Style bias toward blueprint-formatted output would inflate the blueprint arm, and deterministic graders cover every metric here.
- I rejected a new tracing stack. Docker plus existing strace is enough.
- `benchmarks/run_quality_benchmark.ts` (168 lines) was not opened, so how far it already covers S10-01 is `unverified`.
