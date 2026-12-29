# S15 — Fuzzing, Mutation, Metamorphic & DST Specialist

1. **Biggest leap:** one seeded `fast-check` command model driving `store.ts` against `pg-store.ts`, since two implementations of the overlay give a ready differential oracle for one dev dependency.
2. **Next:** test closure-hash soundness with `clang++` ("equal hash ⇒ equal IR") and mutate the SQL, which JavaScript mutators largely leave untested.
3. **Limit on this report:** I could not read the source (`UNKNOWN`), so API names, file internals and coverage gaps below are **unverified** and nothing was run.

## Master Proposal Table

| ID | Proposed Addition / Mechanism | Concrete Failure Class Caught | Upstream Tool / Repo / Standard | Exact Command / Harness / Workflow Design | Measurable Target Metric | Counter-Metric (Noise/FP/Gaming/Maint) | Cost/Host Prereq | Replaces Weak/Prose Check? | Estimated Custom LOC & New Moving Parts | What Gets Deleted / Replaced | Tier (NOW/NEXT/DEFER_WITH_REASON) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| S15-01 | Stateful differential fuzz: memory store vs PG store | Sequence bugs in CAS, `logical_seq`, approval, retract, re-ingest | `fast-check` `commands`, `asyncModelRun` | `bun test tests/fuzz/overlay.fuzz.test.ts`; design 1 | 0 divergences in 10k sequences; every command succeeds and is rejected at least once | Shared bug in both stores passes; generator may mostly hit rejects | `NEEDS_INSTALL` fast-check; PG16 on Spark or machub | Yes: hand-picked sequences | ~150 LOC, 1 devDependency | Example-only state tests the model subsumes. If `store.ts` has no production caller, keep it only as the model | NOW |
| S15-02 | DST layer: one seed for op order, interleaving, simulated time, restarts | Lease expiry races, stale-epoch writes, commit succeeded but ack lost, retry double-apply | `fc.scheduler`; FoundationDB and TigerBeetle method | Add to 01: two clients, age lease timestamps in rows, `pg_terminate_backend`, `lock_timeout='200ms'` | Same seed gives same operation and outcome log in 100/100 replays | PG internal scheduling is not seeded; do not call it full determinism | Disposable PG database | Yes: sleep-based lease tests | ~80 LOC, no service | Sleep/timing tests | NEXT (after 01 is green) |
| S15-03 | Metamorphic soundness: equal closure hash ⇒ equal LLVM IR | False freshness: semantic edit that keeps the hash | Metamorphic testing, EMI; `clang++` | Generate program plus edit; hash both; compare `-emit-llvm` output; design 2 | 0 unsound pairs in 5k; report over-invalidation rate separately | Declaration or ABI changes may not show in IR; IR equality is one-directional evidence | clang on macbook or machub; absent on Spark | Yes: fixed golden hashes | ~100 LOC | Golden-hash cases that assert only string stability | NOW |
| S15-04 | **Rare:** lexer trap corpus plus raw-token differential | `#define A (x)` vs `A(x)`; `#x` stringification whitespace; `1'000'000` read as a char literal; `//` line ending in `\` swallows the next line; raw strings holding `//` or `#include`; `__LINE__` after an inserted comment | McKeeman differential testing; `clang -Xclang -dump-raw-tokens` | Grammar splices traps into sources; compare token spellings for `closure-hash`, `seam-extractor`, `stripPch` | All 6 trap classes generated each run; 0 unexplained token diffs | Token dump format varies by clang version; whitespace and comment tokens need filtering | macbook (clang 21) and machub (16) | Partly: hand-written lexer cases | ~90 LOC, shares generator with 03 | Per-bug lexer tests folded into one corpus. If clang tokens can replace the custom lexer, delete the lexer | NOW |
| S15-05 | **Rare:** SQL and DDL mutator | High JS mutation score while lease `>`, tenant filter, `UNION`, row locks or constraints are untested | Mutation analysis | Mutate one SQL fragment in a temp copy, run PG tests; design 3 | 100% of listed safety mutants killed or recorded as equivalent with reason | Equivalent mutants; regex patterns rot, so a pattern matching nothing must fail | PG16 plus bun | Yes: "isolation is tested" claims | ~60 LOC, 1 script | Nothing. Pays because Stryker does not rewrite operators inside SQL strings | NOW |
| S15-06 | TS mutation testing with a ratchet | Tests that execute code but assert nothing about it | StrykerJS, command runner | `npx stryker run`; mutate `store`, `envelope`, `policy`, `sanitizer`, `closure-hash` | Set baseline first; score per file never drops; no new survivors on changed lines | Score chasing, string-literal noise, timeouts counted as kills | `NEEDS_INSTALL`; Node on macbook or Spark; slow with coverage analysis off | Yes: test count as quality proxy | ~15 lines config | Any coverage-percentage gate | NEXT (baseline runtime unknown) |
| S15-07 | Order, repetition and timezone perturbation | Inter-test state leaks, local-time lease math, flaky passes | `bun test --randomize --seed`, `--rerun-each` | `TZ=Pacific/Kiritimati bun test --randomize --rerun-each 3`; print the seed | 0 failures over 20 seeds and 3 zones | Flakes cause fatigue; failures must be replayed by seed, never retried away | None; confirm flags on bun 1.4.4 | No | 0 LOC | Manual reruns | NOW |
| S15-08 | **Rare:** anti-cheat ratchet | Suite "passes" because PG tests skipped; weakened assertions; `.only`/`.skip`; code branching on test env; holdout paths read by builder | JUnit reporter in bun | `bun test --reporter=junit --reporter-outfile=r.xml`; fail if skipped > 0 or tests < 180; grep diff for env branching | 0 skips; test and assertion floors only move by reviewed change | `expect()` count is easy to pad; floor is a tripwire, not a quality score | None | Yes: trusting `exit 0` | ~25 LOC | Prose "do not weaken tests" rules | NOW |
| S15-09 | HTTP vs MCP differential plus malformed protocol sequences | Auth or override enforced on one transport only; audit row missing; 500 on out-of-order calls | `fast-check`; JSON-RPC 2.0, MCP spec | Same generated intent through both; compare envelope and audit rows | 0 parity diffs; 0 unhandled errors; 0 unauthenticated mutations | Legitimate transport differences need a small normalizer that can hide bugs | In-process server, PG | Yes: paired parity examples | ~80 LOC, reuses 01 generators | Duplicated HTTP and MCP parity cases | NEXT (needs 01 generators) |
| S15-10 | Envelope truncation property | Cut splits a surrogate pair or multibyte char; `_prefix` lost for large or unicode payloads | `fast-check` `fc.string({unit:'binary'})` | Serialize, cut at every byte within the stated budget, parse the prefix | Verdict fields recoverable in 100% of cuts | Lone surrogates may be unreachable from real input | fast-check | Yes: single 70% fixture | ~30 LOC | The fixed truncation fixtures | NOW |
| S15-11 | Sanitizer metamorphic canaries | Secret leaks when base64, URL-encoded, split across spans, in keys, nested JSON or SQL literals | Metamorphic relation: no canary in any decoding | Inject synthetic canary, apply transforms, scan all output | 0 canaries recovered in 10k cases | Allowlist that drops everything passes; also assert required fields survive | fast-check | Yes: "0 leaks" over fixed fixtures | ~50 LOC | Redundant leak fixtures | NOW |
| S15-12 | Tenant non-interference | Cross-tenant cache, epoch, hold or pool bleed | Metamorphic/noninterference relation | Run trace A alone, then interleaved with B; A's observations must match | 0 differences in 1k paired traces | Nondeterministic IDs and times must be normalized | PG with 2 tenant databases | Partly | ~40 LOC on top of 01 | Single-scenario isolation test if subsumed | NEXT |
| S15-13 | Ingest and retraction order relations | Order-dependent taint, cycle hang, non-idempotent re-ingest, ranking ties | Metamorphic testing | Permute and duplicate facts on a random DAG with cycles; compare against naive in-memory reachability | Taint set equals reachability in 100%; permutation invariant | Some order dependence may be intended; write it down | fast-check, PG | Yes: fixed-graph tests | ~60 LOC | Fixed-graph CTE cases | NOW |
| S15-14 | **Rare:** escape loop with holdout burn budget | Same defect returns; holdout leaks one bit per pass/fail query until overfit | Existing mutant zoo and holdouts | Each escape adds shrunk seed/path, public contract test, mutant, sealed sibling; log holdout queries, rotate at cap | 100% escapes have a mutant that the new test kills; queries per holdout ≤ 3 | Zoo bloat; retire mutants whose code is gone | Existing harness | Yes: postmortem prose | ~30 LOC, no service | Ad-hoc regression notes | NEXT (needs first escapes from 01–05) |
| S15-15 | Blind N-version verdict cross-check | Correlated blind spots between spec, formalizer and tests | N-version programming | Second isolated agent writes oracle from spec only; diff verdicts | Disagreement triage yields real defects | Versions fail on the same ambiguities; high token and triage cost | Agent pool | No | Workflow only | Nothing | DEFER_WITH_REASON: 01, 03 and 05 give mechanical oracles first |
| S15-16 | **Rare:** numeric and time boundary generators | `int8` read as string (`"10" < "9"`) or past 2^53; PG microseconds truncated to JS milliseconds flips CAS or lease equality | `fc.bigInt`; PG16 date/time types | Seed `logical_seq` near 9, 2^31, 2^53; lease expiry at ±1 µs | 0 comparison disagreements between SQL and TS | Unreachable magnitudes add noise; driver behavior unverified | Part of 01 | No | ~20 LOC | Nothing; small generator addition | NOW |

## Top 3 Runnable Designs

All three need their adapter lines bound to the real exports, which I have not seen.

### 1. Differential overlay model (`NEEDS_INSTALL: bun add -d fast-check`)

```ts
import { test, expect } from "bun:test";
import fc from "fast-check";
import { makeMem, makePg, type Sut } from "./adapters"; // to write: maps both stores to apply(op), snapshot(), close()

const id = fc.constantFrom("a", "b", "c", "d"); // small space forces collisions
const op = fc.oneof(
  fc.record({ k: fc.constant("ingest"), id, deps: fc.uniqueArray(id, { maxLength: 3 }) }),
  fc.record({ k: fc.constant("approve"), id, staleBy: fc.nat(2) }),
  fc.record({ k: fc.constant("retract"), id }),
  fc.record({ k: fc.constant("lease"), id, ttlMs: fc.constantFrom(0, 1, 60_000) }),
  fc.record({ k: fc.constant("advance"), ms: fc.constantFrom(1, 59_999, 60_000, 60_001) }),
);

class Step implements fc.AsyncCommand<{}, { mem: Sut; pg: Sut }> {
  constructor(readonly o: any) {}
  check = () => true; // invalid ops are wanted: both sides must reject alike
  async run(_: {}, r: { mem: Sut; pg: Sut }) {
    const a = await r.mem.apply(this.o), b = await r.pg.apply(this.o); // {ok, code}
    expect(b).toEqual(a);
    expect(await r.pg.snapshot()).toEqual(await r.mem.snapshot()); // sorted; random IDs stripped
  }
  toString = () => JSON.stringify(this.o);
}

test("overlay: memory == postgres", async () => {
  await fc.assert(
    fc.asyncProperty(fc.commands([op.map(o => new Step(o))], { maxCommands: 40 }), async cmds => {
      const real = { mem: await makeMem(), pg: await makePg() }; // fresh schema per run
      try { await fc.asyncModelRun(() => ({ model: {}, real }), cmds); }
      finally { await real.mem.close(); await real.pg.close(); }
    }),
    { numRuns: Number(process.env.FUZZ_RUNS ?? 100),
      seed: process.env.FUZZ_SEED ? Number(process.env.FUZZ_SEED) : undefined,
      path: process.env.FUZZ_PATH },
  );
}, 600_000);
```

- On pull requests, replay the committed failing seeds and paths plus 100 fresh runs. Run 10k on a schedule.
- `fast-check` seeds are 32-bit. To meet the one-64-bit-seed charter, derive sub-seeds by hashing the 64-bit value and log it.
- Replaying a shrunk command sequence may also need `replayPath` on `fc.commands`.

### 2. Closure-hash soundness oracle (macbook or machub)

```ts
import fc from "fast-check";
import { closureHashOf } from "./adapters"; // to write: source text -> repo closure hash of symbol f

const ir = (src: string) => {
  const p = Bun.spawnSync(
    ["clang++", "-std=c++20", "-O1", "-g0", "-fno-ident", "-S", "-emit-llvm", "-x", "c++", "-", "-o", "-"],
    { stdin: Buffer.from(src) });
  return p.exitCode === 0 ? p.stdout.toString() : null;
};

const base = `#define K 3
#define S(x) #x
struct alignas(16) T { int a; };
int f(int v) { const char* s = S(a b); return v * K + sizeof(T) + s[1] + 1'000; }`;

const edits: ((s: string) => string)[] = [
  s => s.replace("K 3", "K 4"),
  s => s.replace("S(a b)", "S(a  b)"),   // same IR expected
  s => s.replace("S(a b)", "S(ab)"),
  s => s.replace("alignas(16)", "alignas(32)"),
  s => s.replace("int f", "// c \\\nint f"), // swallows the declaration: must not compile
  s => s.replace("return", "/* c */ return"),
  s => s.replace("1'000", "1000"),
];

fc.assert(fc.property(fc.shuffledSubarray(edits, { minLength: 1, maxLength: 3 }), es => {
  const mutated = es.reduce((s, e) => e(s), base);
  const [x, y] = [ir(base), ir(mutated)];
  if (x === null) throw new Error("base must compile");
  if (y === null) return;                 // non-compiling variants are out of scope
  return closureHashOf(base) !== closureHashOf(mutated) || x === y;
}), { numRuns: 200 });
```

This is a starting corpus. Reaching 5k distinct pairs needs a generated base program rather than this fixed one.

### 3. SQL mutator (`scripts/sql-mutants.ts`)

```ts
import { $ } from "bun";
const M = [ // [file, exact fragment, replacement]; fill from real SQL
  ["packages/overlay/src/pg-store.ts", "FOR UPDATE", ""],
  ["packages/overlay/src/pg-store.ts", "lease_expires_at >", "lease_expires_at >="],
  ["packages/overlay/src/pg-store.ts", "UNION\n", "UNION ALL\n"],
  ["migrations/overlay/0001_init.sql", "UNIQUE", ""],
];
const dir = (await $`mktemp -d`.text()).trim();
await $`git archive HEAD | tar -x -C ${dir}`;
await $`ln -s ${process.cwd()}/node_modules ${dir}/node_modules`.nothrow();
const run = async () => (await $`timeout 600 bun test`.cwd(dir).quiet().nothrow()).exitCode;
if (await run() !== 0) throw new Error("baseline red");
let bad = 0;
for (const [f, from, to] of M) {
  const path = `${dir}/${f}`, orig = await Bun.file(path).text();
  if (!orig.includes(from)) { console.log("STALE", f, from); bad++; continue; }
  await Bun.write(path, orig.replace(from, to));
  const code = await run();
  console.log(code === 0 ? "SURVIVED" : "KILLED", f, JSON.stringify(from), code);
  if (code === 0) bad++;
  await Bun.write(path, orig);
}
process.exit(bad ? 1 : 0);
```

A syntax-breaking mutant also reads as `KILLED`, so inspect each mutant's failure once when adding it. Use a `timeout` binary that exists on the chosen host (`gtimeout` on macOS).

## Honest Caveats & Citations

**Source access (`UNKNOWN`)**
- `observed:` `machub` has no clone under `~/dev`.
- `observed:` SSH to `macbook-pro` timed out twice.
- `observed:` a shallow search on Spark found no `blueprint-forge` directory.
- `observed:` `gh` could not resolve `Cschaefer732/blueprint-forge`.
- Coverage statements rest on the Wave 1 census. Before building any item, check that the existing tests do not already do it.

**Tool and host limits**
- **Stryker:** I know of no official bun runner, so the command runner reruns the suite per mutant. Its TypeScript checker may not work with TypeScript 7 (unverified).
- **Hosts:** Spark has no clang, so designs 2 and S15-04 run on macOS. None of these items need `perf`, BPF, KVM or SIP changes.
- **`scip-clang`:** it is missing on the fleet, so nothing here depends on it. Its no-PCH limit means `stripPch` needs its own with/without-PCH relation on a compilable fixture.

**References** (from memory, not re-fetched)
- [fast-check](https://github.com/dubzzz/fast-check): model-based and race-condition testing.
- [StrykerJS](https://github.com/stryker-mutator/stryker-js).
- Zhou et al., FoundationDB, SIGMOD 2021; [TigerBeetle](https://github.com/tigerbeetle/tigerbeetle) simulator.
- McKeeman, "Differential Testing for Software", 1998.
- Chen et al., metamorphic testing survey, ACM Computing Surveys 2018.
- Le et al., Equivalence Modulo Inputs, PLDI 2014.
- Zeller and Hildebrandt, delta debugging, IEEE TSE 2002.
- Jia and Harman, mutation testing survey, IEEE TSE 2011.
- Yang et al., Csmith, PLDI 2011; Livinskii et al., YARPGen, OOPSLA 2020.

## Adversarial Self-Check

**How each check can be gamed or mislead**

| Check | Weakness | Guard |
|---|---|---|
| 01, 02 | An adapter normalizes away the difference, or both stores share the bug | Review adapter diffs; keep explicit invariants such as "retracted never reads as approved" |
| 01 | All runs end in rejects and look green | Fail if any command's success rate is zero (`fc.statistics`) |
| 03 | A hash that changes on every edit passes soundness | Track over-invalidation alongside it |
| 04 | Token filtering hides real differences | Keep the filter list short and versioned |
| 05, 06 | Survivors get labelled "equivalent"; assertions overfit to mutants | Each exemption carries a reason and gets blind review |
| 07 | Flaky failures get rerun until green | Any failure records its seed and blocks |
| 08 | `expect(true)` pads the floor | Mutation results catch this; the floor alone does not |
| 11 | Dropping all output gives zero leaks | Assert required fields survive |
| 14 | Holdouts copied into public tests | Builder gets no read path to holdouts |

Large `numRuns` figures also give false confidence if the generator space is tiny. Report distinct states reached, not only run counts.

**Already covered (per the census; unverified in source), so extend rather than rebuild:** mutant zoo, pristine-code rejection, sealed holdouts, feedback firewall, 3× clean-clone receipt, static-vs-dynamic drift detection and the seam dynamic oracle.

**Not worth building now**
- **Custom `ddmin`:** `fast-check` already shrinks. Add `cvise` only if a real C++ counterexample stays too large (`NEEDS_INSTALL`).
- **Hypothesis:** it adds a second language for a TypeScript repo.
- **Csmith or YARPGen:** they stress compiler code generation, not this hasher's preprocessor edge cases.
- **SQLancer:** it tests the database engine itself.
- **Coverage-guided byte fuzzing:** grammar-based generators fit these structured inputs better.
- **A fuzzing service or dashboard:** committed seeds and `bun test` are enough.
