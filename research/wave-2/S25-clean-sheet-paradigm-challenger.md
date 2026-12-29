# S25 — Clean-Sheet Paradigm Challenger (Anti-Additive Inversion)

**Thesis:** The biggest quality leap is one derivation rule: a claim is valid only while the hash of **every** input, including the checker, toolchain and absent files, still matches.
Staleness then becomes a key mismatch instead of mutable state that someone must remember to update; retraction stays an explicit append-only fact.
Collapse the state machinery, not the independent sources of evidence: four projections of one IR share that IR's mistakes.

**Verdict:** adopt P1 + P5 behind a differential spike, use P4 as the query layer, use P3 only as a measurement, and reject P2 as a replacement. A 5–10x cut in *invalidation mechanisms* is plausible but unmeasured. A 5–10x cut in code is not supported.

## 1b. Paradigm dossiers

Line counts come from the `W1-A` census. "Deletes" means candidate deletions, valid only if the spike passes.

**Common scorer for all spikes.** Build a labelled corpus of changes. For each change, record which claims *should* go stale. Each arm is scored on:

- false-fresh count (must be 0)
- false-stale rate
- surviving mutants
- number of persistent stores, services and separate invalidation code paths

| Paradigm | Physics / information advantage | Where it LOSES to v5 | Head-to-head micro-spike | Deletes if adopted |
| --- | --- | --- | --- | --- |
| **P1. Content-addressed incremental query graph** (Salsa, Nix, Bazel) | Cache, staleness, taint and blast radius all come from one dependency trace. Early cutoff stops propagation when an output is byte-identical. | Undeclared inputs give silent false-fresh. Traces, LLM output and `perf` numbers are not pure functions. Human overrides and leases are not derivable. | Replay blueprint-forge's own history through a memo kernel and through `bp-ingest`; compare invalidated sets. | Staleness, epoch and reverse-taint logic in `pg-store.ts` (661) and `store.ts` (318); fact-index rebuild (149 + 42 SQL). |
| **P2. Unified executable IR** (tests, checks, asserts, cards as projections) | One definition, so projections cannot drift from each other. | **Common-mode failure.** A wrong IR yields a matching wrong test, assert, proof and card. Four projections carry no independent evidence. | On the SPSC ring, seed 10 faults into the *spec*, not the code. Count how many each arm reports. | Parts of `card.ts` (108), `renderer.ts` (88), `verification-harness.ts` (266). |
| **P3. Spec-as-source, code disposable** | The reviewed artifact is smaller than the code. Drift from spec to code is removed by construction. | Underspecification: memory order, cache-line layout, UB, ABI and behaviour callers rely on without it being written down. Regeneration is nondeterministic. | Regenerate the ring 20 times from its spec. Run sealed holdouts, TSan and ABI/layout checks. Disagreement between builds measures what the spec leaves open. | Little today. `drift-detector.ts` (191) only if all code is generated. |
| **P4. Datalog / Egglog relational proof engine** (Soufflé, DBSP) | Recursive rules give taint, blast radius and "why" proofs; provenance semirings give retraction. | Closed-world negation can read "no fact" as "safe". C++ semantics exist only as far as an extractor emits them. | Port the taint and drift rules; diff verdicts against v5 SQL on randomized graphs. | Recursive taint CTEs, union logic in `drift-detector.ts`, parts of `policy.ts` (204). |
| **P5. Git-native Merkle DAG + embedded SQLite projection** | History, integrity, replication and snapshot identity come free. The database becomes a disposable index. | Multi-writer leases across hosts, erasure of a committed secret, and hard tenant isolation inside one repo. | Race 32 writers: `git update-ref <ref> <new> <old>` versus Postgres CAS. Kill processes mid-write. | `pg-store.ts`, `pg-fact-index.ts`, `db-per-tenant.ts` and 3 SQL files: 1,174 lines, about 11% of tracked lines, minus the replacement code. |
| **P6. Falsifier-first: receipts plus a small trusted checker** (proof-carrying code, CEGIS) | A new counterexample that separates two candidates adds information; one more passing run of the same test adds almost none. Only the checker is trusted. | Weak for properties with no executable falsifier (intent, liveness, physics). A small corpus looks like safety. | Store only counterexamples and receipts for the ring. Compare mutant survival with the v5 tri-agent loop on an equal budget. | Ranking and confidence layers for code claims; possibly much of `retriever.ts` (394), though free-text search would be lost. |

## 2. Master Proposal Table

`[RARE]` marks a counter-intuitive failure mode. All targets are proposed and unmeasured.

| ID | Proposed Addition / Mechanism | Concrete Failure Class Caught | Upstream Tool / Repo / Standard | Exact Command / Harness / Workflow Design | Measurable Target Metric | Counter-Metric (Noise/FP/Gaming/Maint) | Cost/Host Prereq | Replaces Weak/Prose Check? | Tier |
|---|---|---|---|---|---|---|---|---|---|
| S25-01 | Verifying-trace memo kernel as the only staleness mechanism | Claim stays fresh after a dependency changed | Build Systems à la Carte; salsa-rs/salsa | §3A, run in shadow beside the v5 invalidator | 0 false-fresh over 500 labelled mutations | False-stale rate; kernel line count | bun only | Replaces several invalidation paths | NOW (shadow) |
| S25-02 | [RARE] Negative dependencies: record files probed and **not found** | A new header earlier on the include path shadows the old one; all recorded hashes still match | Ninja/Clang depfiles omit this; Bazel sandboxing limits it | Add a shadow header in an earlier `-I` directory; assert claim goes stale. Derive probe list from `clang++ -H -v` search order | 100% of shadow fixtures invalidate | Long probe lists; over-invalidation | clang++ on macbook-pro or machub | Yes, "dependency list is complete" | NOW |
| S25-03 | [RARE] Retraction keyed on output hash, checked after every cache hit | Reverting code resurrects a retracted claim from cache without re-running anything | Nix content addressing; append-only log | §3A `revert` step ran no rules. Add a retraction table consulted on hit, fast path included | 0 retracted outputs served after revert | A legitimately restored claim needs an explicit un-retract | None | Yes | NOW |
| S25-04 | [RARE] Checker, rule code, flags and toolchain in every key | Checker bug fixed or compiler upgraded, old PASS survives | Nix derivation closure; Bazel action key | Hash rule module closure, `clang++ --version`, argv, env allowlist. Mutate each, expect a miss | Every single-field mutation misses | Mass invalidation on upgrades | None | Yes, manual version bumps | NOW |
| S25-05 | [RARE] Never memoize one PASS of a nondeterministic check | A lucky interleaving of a concurrency test is cached forever as proof | Flaky-test literature; TSan is dynamic only | Receipt carries `determinism: exhaustive, sampled or observed` plus trial count and seeds; `sampled` never renders as PROVEN | 0 sampled results labelled proven | Label inflation; reruns cost compute | None | Yes | NOW |
| S25-06 | Three-valued verdicts in the relational layer | Missing fact read as "no violation" | Soufflé; SQL recursive CTE | §3B; delete an extractor's output and require UNKNOWN, not PASS | 100% of dropped-fact fixtures UNKNOWN | UNKNOWN fatigue | sqlite3 present | Yes | NOW |
| S25-07 | Differential shadow run: v5 SQL versus Datalog rules | A taint or blast-radius bug that only one implementation has | Soufflé; egglog; DBSP/Feldera | Random DAGs with retract and reingest sequences; diff the verdict sets | 0 unexplained diffs over 10k sequences | Both can share a wrong rule definition | §3B none; Soufflé NEEDS_INSTALL | No | NEXT |
| S25-08 | Regeneration-variance probe (P3 as a measurement) | Spec silent on memory order, capacity, wraparound or layout | N-version programming; sealed holdouts | 20 regenerations, then holdouts, `-fsanitize=thread`, `static_assert` on `sizeof`/`alignof` | Every divergence becomes a spec clause or a declared free choice | Same model gives correlated builds, so variance looks low | Model spend needs approval if paid; TSan on spark aarch64 unverified | Yes, "spec is complete" | NEXT |
| S25-09 | Memory-model check of the SPSC ring | Release/acquire weakened to relaxed; passes on x86, fails on ARM | GenMC; herd7 | `genmc -- ring_harness.c` on a C11-atomics port; mutate each order | All weakened-order mutants that are real bugs are reported | Bounded loops; a C port is not the C++ source | NEEDS_INSTALL | Yes, over stress tests | NEXT |
| S25-10 | Common-mode audit between truth pipelines | "Four truths agree" when all used one extractor or one prompt | Knight and Leveson 1986 | Store each evidence root set; agreement counts only for disjoint roots | Every corroboration lists at least 2 disjoint roots, or says 1 | Roots split artificially to look independent | None | Yes | NOW |
| S25-11 | [RARE] Early-cutoff soundness fuzz | Normalizer drops something semantic (`__LINE__`, pragma, annotation comment), so downstream never re-runs | Salsa backdating | Every N commits build from empty cache and compare with incremental outputs byte for byte | 0 clean-versus-incremental mismatches | Cannot see bugs common to both builds | Compute only | Yes, "incremental equals clean" | NOW |
| S25-12 | Git-native authority with SQLite projection | Index and authority diverge; unreproducible snapshot | git `update-ref` CAS; SQLite | Delete the projection, rebuild from refs, compare verdicts; 32-writer race | Identical rebuild; 0 lost updates | Ref contention; repo growth | git, sqlite3 | No | DEFER_WITH_REASON: single-host CAS only; multi-tenant and multi-host unsolved |
| S25-13 | [RARE] Secret gate **before** hashing into an immutable store | A leaked token in a trace is content-addressed and replicated permanently | gitleaks (NEEDS_INSTALL); v5 trace sanitizer | Sanitizer runs before any object write; planted canary must never appear in `git cat-file --batch-all-objects --batch` | 0 canaries in all objects | Canaries cover known shapes only | None for canary test | No | Required gate for S25-12 |
| S25-14 | Falsifier corpus as first-class state | A fixed bug returns; new tests add volume but no discrimination | libFuzzer corpus; CEGIS | Keep an input only if it kills a mutant no other input kills | Surviving mutants fall at equal budget | Easy trivial mutants inflate the kill rate; report equivalents | Own mutator; mutation tools MISSING | Yes, over test counts | NEXT |

## 3. Top 3 Runnable Designs

### A. Memo kernel (S25-01, 03, 04): executed on machub, in memory

```ts
// bun kernel.ts : no installs
import { Database } from "bun:sqlite";
const db = new Database(":memory:");
db.run("CREATE TABLE trace(node TEXT, deps TEXT, out TEXT, PRIMARY KEY(node,deps))");
const H = (s: string) => new Bun.CryptoHasher("sha256").update(s).digest("hex");
const files = new Map([["ring.h", "memory_order_release // v1"]]);
let runs: string[] = [];
type Get = { file(p: string): Promise<string>; rule(r: string, k: string): Promise<string> };
// v is manual here; real code must use a closure hash (S25-04)
const rules: Record<string, { v: string; fn: (k: string, g: Get) => Promise<string> }> = {
  orders: { v: "1", fn: async (k, g) => (await g.file(k)).replace(/\/\/.*$/gm, "").trim() },
  card:   { v: "1", fn: async (k, g) => "card:" + await g.rule("orders", k) },
};
async function build(rule: string, key: string, stack = new Set<string>(), memo = new Map<string, string>()): Promise<string> {
  const node = `${rule}@${rules[rule].v}:${key}`;
  if (memo.has(node)) return memo.get(node)!;
  if (stack.has(node)) throw new Error("cycle " + node);
  stack.add(node);
  const read = (p: string) => files.has(p) ? H("F" + files.get(p)) : "ABSENT";
  let result: string | undefined;
  outer: for (const row of db.query("SELECT deps,out FROM trace WHERE node=?").all(node) as any[]) {
    for (const [kind, a, b, h] of JSON.parse(row.deps)) {
      const now = kind === "file" ? read(a) : H(await build(a, b, stack, memo));
      if (now !== h) continue outer;
    }
    result = row.out; break;
  }
  if (result === undefined) {
    const deps: string[][] = [];
    runs.push(rule);
    result = await rules[rule].fn(key, {
      file: async p => { deps.push(["file", p, "", read(p)]); return files.get(p) ?? ""; },
      rule: async (r, k) => { const o = await build(r, k, stack, memo); deps.push(["rule", r, k, H(o)]); return o; },
    });
    db.run("INSERT OR REPLACE INTO trace VALUES(?,?,?)", [node, JSON.stringify(deps), result]);
  }
  stack.delete(node); memo.set(node, result); return result;
}
const step = async (label: string, src?: string) => {
  if (src) files.set("ring.h", src);
  runs = []; await build("card", "ring.h"); console.log(label, runs.join(",") || "-");
};
await step("cold");
await step("noop");
await step("comment-only", "memory_order_release // v2");
await step("semantic", "memory_order_relaxed // v2");
await step("revert", "memory_order_release // v1");
```

Observed from the untyped JavaScript form of this kernel (the listing adds type annotations and was not re-run):

```text
cold card,orders
noop -
comment-only orders      <- early cutoff: card not rebuilt
semantic orders,card
revert -                 <- old output served with no run: S25-03
```

This shows the mechanism only. It does not show that real C++ dependencies are captured, and it omits the retraction check.

### B. Verdict view (S25-06, 07): executed with `sqlite3 :memory:`

```sql
CREATE TABLE edge(src TEXT, dst TEXT, pinned TEXT, PRIMARY KEY(src,dst)); -- src depends on dst
CREATE TABLE current(id TEXT PRIMARY KEY, hash TEXT);
CREATE TABLE retracted(id TEXT PRIMARY KEY);
CREATE VIEW verdict AS
WITH RECURSIVE taint(id, why, root) AS (
  SELECT id, 'RETRACTED', id FROM retracted
  UNION
  SELECT e.src, CASE WHEN c.hash IS NULL THEN 'UNKNOWN' ELSE 'STALE' END, e.dst
    FROM edge e LEFT JOIN current c ON c.id = e.dst
   WHERE c.hash IS NOT e.pinned
  UNION
  SELECT e.src, t.why, t.root FROM edge e JOIN taint t ON e.dst = t.id
)
SELECT id, why, root FROM taint;
```

A fixture gave the expected STALE (direct and transitive), UNKNOWN (missing input) and RETRACTED (direct and inherited) rows. A claim absent from `verdict` is only as good as its edge list, so require a minimum expected edge set per claim kind before rendering PASS.

### C. Spike contract that settles the debate (not yet run)

```yaml
spike: paradigm-headtohead-v1
targets:
  repo: blueprint-forge@45a23d0
  cpp: wal_spsc_core.cpp        # not located from this session; pin path and sha first
arms: [v5_pg, memo_git_sqlite, souffle_rules]   # souffle: NEEDS_INSTALL
corpus:
  labels_frozen_before_run: true
  labeller: not_the_arm_author
  mutations: [comment_only, rename, memory_order_weaken, include_shadow, flag_change,
              compiler_upgrade, delete_dep, revert_after_retract, extractor_output_dropped]
  per_class: 50
score:
  false_fresh: {max: 0, gate: hard}
  false_stale_rate: {report: true}
  clean_vs_incremental_mismatch: {max: 0, gate: hard}
  invalidation_code_paths: {report: true}
  persistent_stores: {report: true}
  replacement_loc_vs_deleted_loc: {report: true}
decision:
  adopt_if: hard gates pass AND invalidation paths fall >= 5x AND false_stale <= v5
  else: keep v5, import the failing fixtures as v5 tests
```

The `else` branch matters: the corpus is useful even if every challenger loses.

## 4. Honest Caveats & Citations

**What I could not inspect**

- `~/dev/blueprint-forge` is not on machub, the host this session ran on. The SSH attempt to macbook-pro timed out, and a check of two likely paths on spark printed nothing.
- I read **no v5 source**. Every statement about v5 behaviour or coverage rests on the `W1-A` summary and file names.
- v5 may already handle S25-02, 04, 05, 10 or 11. Check each before building.
- `wal_spsc_core.cpp` was not seen; the ring spikes assume it is a single-producer, single-consumer queue.

**Fleet limits**

- spark has `perf_event_paranoid=4` and `unprivileged_bpf_disabled=2`, so unprivileged `perf stat` and eBPF tracing are blocked there. Check how the v5 Tier-2 gate actually runs.
- macOS has SIP enabled, which limits `dtrace`.
- `/dev/kvm` access on spark is unclear from the truncated probe.
- `scip-clang` is MISSING on all three probed hosts.
- Soufflé, GenMC, herd7, egglog and gitleaks are NEEDS_INSTALL or unverified here.

**Sources** (cited from background knowledge, not re-fetched)

- Mokhov, Mitchell, Peyton Jones, *Build Systems à la Carte*, ICFP 2018.
- [salsa-rs/salsa](https://github.com/salsa-rs/salsa); Dolstra, *The Purely Functional Software Deployment Model*, 2006. Nix content-addressed derivations are experimental.
- Bazel Skyframe: hermeticity depends on sandbox settings.
- [souffle-lang/souffle](https://github.com/souffle-lang/souffle); [egraphs-good/egglog](https://github.com/egraphs-good/egglog); Budiu et al., *DBSP*, VLDB 2023.
- Green, Karvounarakis, Tannen, *Provenance Semirings*, PODS 2007.
- Necula, *Proof-Carrying Code*, POPL 1997.
- Knight and Leveson, 1986: independently written versions still failed together more often than independence predicts.
- [facebookincubator/Glean](https://github.com/facebookincubator/Glean): prior art for incremental code facts.
- [MPI-SWS/genmc](https://github.com/MPI-SWS/genmc): bounded model checking; C++ support limits unverified.

## 5. Adversarial Self-Check

**How these can be gamed or mislead**

| Item | Gaming or false confidence | Guard |
|---|---|---|
| Zero false-fresh | Invalidate everything on every change | Always report false-stale and rebuild count beside it |
| Labelled corpus | Author writes mutations their arm handles | Separate labeller, frozen labels, held-out classes |
| Cache hit rate | Rewards under-declared dependencies | Do not use it as a target |
| 5x fewer invalidation paths | Several paths hidden behind one dispatcher | Count distinct rules that can change a verdict |
| Negative dependencies, UNKNOWN | Alert fatigue leads people to ignore them | Group by root cause; one item per changed input |
| Disjoint evidence roots | Same model or assumption under different file names | Treat model and prompt as roots |
| Clean-versus-incremental | Both read the same undeclared input and agree | Run the clean build in a container with an empty environment |
| Mutant kill rate | Trivial or equivalent mutants | Publish survivors and equivalents |
| Deletion estimates | Replacement code grows to match | Report net lines and whole-suite results |

**Already covered per `W1-A`, so not proposed as new**

- Reverse-transitive retraction and taint inheritance.
- Cross-plane CAS and lease expiry.
- Trace secret sanitizing. S25-13 only moves it ahead of immutable writes.
- Sealed holdouts, mutant zoo, pristine-code rejection and 3x clean-clone receipts.
- Closure hashing and live `clang++` AST extraction.

**Not worth building**

- A rewrite before the corpus exists.
- A custom database or a new IR language: large maintenance cost and no new evidence.
- Spec-as-source for the whole repo.
- Vector or ranking changes: outside this charter's quality ceiling.
- Removing any of the four truth pipelines. No paradigm here shows that one of them is redundant.
