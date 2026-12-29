# S20 — Anti-Drift Governance, Architecture Fitness & Meta-CI Specialist

**Thesis (3 lines):**
1. The biggest quality leap is a gate that can't be weakened by the change it judges. `bin/gate` runs the base ref's gate against the head tree and enforces one monotone `governance/ratchet.json`. It covers per-host test, expect and skip counts, ban counts, size and the migration ledger.
2. W1-A lists no tracked CI workflow, lockfile, `.gitattributes` or lint config, so the 180-pass baseline is protected only by convention. About 250 LOC of custom code plus ast-grep and dependency-cruiser closes most of the gap. Mutation scoring, hotspots and orphan GC build on that.
3. Governance here catches regressions and weakening, not novel logic bugs. The 4 "close critic P0/P1/P2" fix commits in the recent 15 are that second class and still need `R2`/`R3` blind review.

No command below was executed (read-only brief). Every command, flag and count is `unverified` until its first run.

---

## 2. Master Proposal Table

| ID | Proposed Addition / Mechanism | Concrete Failure Class Caught | Upstream Tool / Repo / Standard | Exact Command / Harness / Workflow Design | Measurable Target Metric | Counter-Metric (Noise/FP/Gaming/Maint) | Cost/Host Prereq | Replaces Weak/Prose Check? | Estimated Custom LOC & New Moving Parts | What Gets Deleted / Replaced | Tier (NOW/NEXT/DEFER_WITH_REASON) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| S20-01 | **Gate-from-base entrypoint.** `bin/gate` checks out the base ref in a temp worktree and runs that ref's `governance/gate.ts` against the head tree. Changes under `governance/` or `bin/gate` need a `Gate-Change:` trailer. It also runs `tsc --noEmit`. | **Rare:** a change weakens the gate and passes under the weakened gate. | git worktree; Neal Ford, *Building Evolutionary Architectures* (fitness functions) | See Schema A: `bin/gate` runs `bun governance/gate.ts --subject $PWD --base $BASE`. For merge commits, `BASE=HEAD^1`. | 0 gate-weakening commits land without a trailer. Gate wall-clock ≤ the suite's own time + 20%. | The base gate lacks new checks, so they bind only after landing (bootstrap gap). Trailer rubber-stamping. | bun, git, tsc on macbook and spark. **machub has no `tsc`**, so gate it by profile. | Replaces convention. W1-A shows nothing tracked. | ~12 LOC sh plus ~90 LOC `gate.ts`. 1 JSON file. | Nothing exists to delete. | NOW |
| S20-02 | **Per-host-profile test/expect/skip ratchet.** `ratchet.json` holds `min_pass`, `max_skip`, `max_todo`, `min_expect` and `requires_tools` per `BP_HOST_PROFILE`. Counts come from `bun test` summary lines. | **Rare:** green-by-missing-tool, where a prerequisite is absent so tests skip, or a deleted test keeps the suite green. The Wave 1 matrix shows `clang++` missing on spark and `scip-clang`, `clang-tidy` and `z3` missing everywhere. | `bun test` summary (`N pass / N fail / N expect() calls`) | `BP_HOST_PROFILE=macbook bun governance/gate.ts …`. Fails if `!(pass >= min_pass)`, `skip > max_skip`, or `Bun.which(tool)` is null for any required tool. | The 180 pass / 2004 expect baseline is monotone non-decreasing per profile. Skip count is 0. | A legit test rewrite lowers the expect count (needs `Ratchet-Relax:`). Padding with trivial `expect`s games it. S20-08 and S20-10 counter that. | None beyond bun. The profile table needs one first run per host to record baselines. | Replaces "180 pass" stated only in the census. | ~35 LOC inside `gate.ts` | None | NOW |
| S20-03 | **Hygiene bans in core gates** (`.skip/.only/.todo`, `.skipIf/.if`, empty `catch`, `as any`/`<any>`, `@ts-ignore/@ts-nocheck/@ts-expect-error`). Rules are fixture-tested with `sg test`. | Silent test disablement and swallowed errors. The conditional-skip form is the "green-by-missing-tool" vector. | ast-grep (`sg scan`, `sg test`) | `bunx @ast-grep/cli scan -c governance/sgconfig.yml packages forge tests`, plus `sg test` in the gate. | 0 violations in `packages/`, `forge/` and `tests/`. Rule fixtures all pass. | Legit best-effort cleanup `catch {}` (e.g. temp dir rm). No escape hatch except a count-only entry in `ratchet.json` (`max_empty_catch_allowed`, may only fall). | `@ast-grep/cli` has npm arm64 binaries (`unverified` on all 3 hosts). | Replaces prose "no skips". | ~45 LOC YAML (5 rules, 5 fixtures). 1 tool. | None | NOW |
| S20-04 | **Migration ledger** `migrations/RELEASED`: one `git hash-object` blob SHA per released file, plus a single `#HEAD overlay=0002 fact-index=0001` line. Names must match `^\d{4}_[a-z0-9_]+\.sql$` and be gapless and unique per directory. Add `.gitattributes` with `*.sql text eol=lf`. | **Rare:** two branches each add `0003_*` and merge cleanly because the names differ, giving a duplicate prefix. Also silent edits to a released migration, and CRLF byte drift. | Atlas `atlas.sum` model (atlasgo.io, migration directory integrity); Flyway `validate` | See Schema B. Contiguity makes `0003_a`/`0003_b` fail. The shared `#HEAD` line makes parallel branches conflict in git. | 0 modified released files. 0 duplicate or gapped prefixes. Parallel-branch conflict rate on the `#HEAD` line is 100%. | The conflict is friction on every legit parallel migration, but that is the desired signal. The ledger needs hand-curation at release. | None. Pure git and bash 3.2, so portable to macOS. | Replaces review of migration files by eye. | ~25 LOC sh plus 1 ledger file | None | NOW |
| S20-05 | **Layer DAG, cycle and pure-domain-no-I/O rules.** The "pure" file set is conservative (types, store, policy, s1-parsers, provisional-holds, envelope, card, sanitizer, drift-detector). | Import cycles, upward dependencies (overlay → query-plane) and I/O creeping into pure code. | dependency-cruiser (`sverweij/dependency-cruiser`) | See Schema C. `bunx dependency-cruiser --config .dependency-cruiser.cjs packages forge`. | 0 `no-circular`, 0 upward edges, 0 core-module imports in the pure set. | The "pure" list may be wrong, so the first run likely flags real violations to triage (`unverified`). `bun:*` specifiers need `exclude`. The rule can't see the `Bun.*` globals (see S20-06). | Node 22/24 on all hosts. | Replaces any prose layering rule. | ~25 LOC `.cjs`. 1 tool. | None | NOW |
| S20-06 | **Global-call fitness rules.** `fetch`/`WebSocket`/`Bun.connect` banned in domain packages. `Bun.spawn*`/`eval`/`new Function` banned in `s2-exa-broker.ts` and `s1-parsers.ts`. SQL client constructors are allowed only in `db-per-tenant.ts` and the two PG adapters. | Egress in the pure domain, exec in the zero-exec fetcher, and a **tenant-routing or CAS bypass** via a new DB connection in the wrong file. | ast-grep rule `files:`/`ignores:` | Same `sg scan` run as S20-03; rules in Schema C. | 0 hits. The exec allowlist (`forge/truth1-static`, `forge/truth4-physics`, ingest) is explicit and fixture-tested. | The exact driver call (`Bun.sql` vs `pg`) is `unverified`, so the constructor pattern needs one confirming grep. Aliased imports evade pattern rules. | Same as S20-03. | Replaces prose "zero-exec fetcher". | ~25 LOC YAML | None | NOW |
| S20-07 | **DB-privilege CAS-bypass test.** The app role has no direct DML on `bp_overlay` tables, only `EXECUTE` on the repository functions. A test asserts it with `has_table_privilege` over `pg_catalog`. | Direct `UPDATE`/`INSERT` that skips `overlay_epoch_uuid`, `logical_seq` and `expected_dep_shas` CAS. | PostgreSQL privileges (Config/Constraint rung) | `SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='bp_overlay' AND c.relkind='r' AND has_table_privilege('bp_app', c.oid, 'INSERT,UPDATE,DELETE');` must return 0 rows. | 0 writable tables for the app role. | Whether `pg-store.ts` already writes through functions is `unverified`. If it writes directly, this needs a refactor, not just a test. The superuser test harness hides violations unless the test connects as `bp_app`. | Postgres 16 on spark and machub (`psql` present; none on macbook). | Replaces code-review of "all writes go through CAS". | ~15 LOC test, possibly a `0003_roles.sql` migration | None | NEXT |
| S20-08 | **Sentinel mutant patches.** `governance/mutants/<INV-id>.patch` is a hand-written one-hunk break of an invariant. The runner applies it, runs only the named test, and requires FAIL. A patch that no longer applies is a hard failure. | Tests that pass vacuously. Spec↔Test↔Mutant leg 3 on the repo's own code. | `git apply`, `bun test -t` (analogue of the repo's mutant zoo, aimed at its own code) | `for p in governance/mutants/*.patch; do git apply "$p" && ! bun test -t "$(basename $p .patch)"; git checkout -- .; done` (loop in `gate.ts`). | ≥1 sentinel per P0 invariant. Kill rate 100%. Patch-rot count 0. | Patch rot on refactor (loud by design). A patch on dead code is meaningless, so require it to touch lines in `bun test --coverage` lcov. Author-written mutants bias toward easy kills. | None. Isolated worktree copy. | Replaces "trust the 180". | ~30 LOC runner, 1 patch file per invariant | None | NOW |
| S20-09 | **Spec↔Test traceability.** Test titles carry IDs (`INV-012: …`), taken from existing titles if they already follow that form. `docs/invariants.md` lists IDs. The gate regex-extracts both sides. | Spec rule with no test, and test with no spec (orphan on either side). | Plain regex; optional `sg` with `test($T,$$$)` | `bun governance/gate.ts --trace`: diffs `\b(INV\|TRUTH)-\d+` sets between `tests/*.ts` titles and `docs/`. | 0 uncovered IDs, 0 orphan test IDs. | ID stuffing in titles games it (S20-08 checks the substance). The title convention in `tests/invariants.test.ts` is `unverified`. | None. | Replaces prose coverage claims. | ~40 LOC | None | NOW |
| S20-10 | **Mutation-score ratchet** with Stryker, scoped to pure modules (`closure-hash`, `policy`, `envelope`, `s1-parsers`, `sanitizer`, `drift-detector`, `card`). Uses the command runner and incremental mode. | Tests that execute code but don't assert on it. | Stryker (`stryker-mutator.io`, command runner, incremental) | `bunx stryker run` with `testRunner:"command"`, `commandRunner.command:"bun test <paired file>"`, `mutate:[…]`, `thresholds.break` read from the ratchet. | Initial break = measured baseline minus 2pp, then monotone up. Target ≥ 80% on pure modules (`unverified`). | Equivalent mutants. Runtime on live-PG tests (so it excludes PG-bound modules). Bun interop and `tsc` 7 checker compatibility are `unverified`. | `NEEDS_INSTALL` (node). Run on spark or machub. | Replaces expect-count as a quality proxy. | ~30 LOC config. 1 tool. | None | NEXT |
| S20-11 | **First-parent merge attestation.** After a green gate on a merge commit, `git notes --ref=gate add -m "pass=… expect=… profile=…"`. `bin/gate --audit` fails on any first-parent commit since the last tag without a note. | **Rare:** parents are green but the merge result is broken (semantic merge conflict). The repo uses `merge:` commits throughout. | `git notes` | Retro-audit: for each `git rev-list --first-parent --merges`, run the gate in a temp worktree, then note it. | 100% of first-parent merges attested green. | Notes aren't pushed by default (needs `refs/notes/gate` refspec). Notes are forgeable by the same actor. | None. | Replaces "the lane said it was green". | ~20 LOC | None | NOW |
| S20-12 | **Hermeticity and 3× clean-clone.** `bun install --frozen-lockfile` against a tracked lockfile (W1-A lists none, so first check whether `package.json` has any deps). Then 3 `git clone --local` runs with `TZ=UTC`, `TZ=Asia/Tokyo` and a random seed, comparing the digest of the sorted `pass`/`skip` summary. Repeat cross-host on spark (Linux) and macbook (Darwin, 16K page, 128B cacheline). | **Rare:** passes that depend on order, time zone, locale, leftover ephemeral PG state or host ABI. | bun lockfile; `git clone --local` | `for tz in UTC Asia/Tokyo America/New_York; do TZ=$tz bun governance/gate.ts …; done`. Digest of the summary must match across all runs. | 3/3 digest-equal. Cross-host delta is an explicit, enumerated allowlist. | `--randomize` support in Bun 1.5 is `unverified`. Cross-host differences in ABI-flavored truth1 tests are legitimate, so they need per-profile allowlists. | nova-win is `UNREACHABLE`, so its behavior is `unverified`. | Replaces "works on my host". | ~30 LOC | Possible: an unused dev-deps block if the audit finds any | NEXT |
| S20-13 | **Size and complexity monotone caps.** New files ≤ 400 lines and CCN ≤ 15. Existing offenders are pinned at today's value and can only fall (`pg-store.ts` 661, `mcp.ts` 664, `scip-clang-adapter.ts` 678, `closure-hash.ts` 506). | Silent bloat of the highest-risk files. | lizard (`terryyin/lizard`) | `uvx lizard --csv packages forge` compared with `ratchet.json` `max_lines`/`max_ccn` per path. | Monotone non-increasing per file. | Splitting a file to dodge the cap moves the problem. The directory rollup in S20-14 counters that. | `uv` is on all 3 hosts. | Replaces ad-hoc "keep files small". | ~25 LOC | None | NEXT |
| S20-14 | **Hotspot weighting → R2/R3 escalation.** Score = churn × max CCN × (1 + fix-commit count). Top 5% maps to `R3`, top 20% to `R2` (the `R2`/`R3` semantics are defined outside S20, so assumed). A touched hotspot needs a `Critic:` trailer. | A high-churn, complex, defect-prone file ships without blind review. | Tornhill, *Your Code as a Crime Scene* / `adamtornhill/code-maat`; lizard | `git log --format= --numstat` for churn, `git log -E --grep='^fix' --name-only` for defects, lizard for CCN. Output is `governance/hotspots.json`. | Every R3 touch has a recorded critic reference. | Few commits make the stats thin, so use relative top-N, not absolute thresholds. Squashing changes churn counts. Test files must be excluded. | None beyond S20-13. | Replaces "pick the risky ones by feel". | ~40 LOC | None | NEXT |
| S20-15 | **Orphan GC.** knip finds unused files, exports and deps. A custom check flags schemas in `schemas/` not referenced by code or tests, tables in `migrations/` not referenced by any package, and dangling `ratchet.json` entries (path no longer exists). | Dead contracts and governance entries pointing at nothing. | knip (`webpro-nl/knip`) | `bunx knip --production` with `entry` covering `bin/`, `tests/` and `packages/ingest/src/cli.ts`. | 0 orphans. Dangling ratchet entries 0. | Dynamic dispatch (MCP tools by string) causes false positives (`ignore` list). Python files are not seen by knip. | `NEEDS_INSTALL` (node). | Replaces manual sweeps. | ~20 LOC for the custom part | Candidate: `scripts/run_phase0_spike.py` (171 lines), if no caller (`unverified`) | NEXT |
| S20-16 | **40-hex SHA-pinned actions and workflow audit.** | Mutable action tags (compromise class: CVE-2025-30066, `tj-actions/changed-files`, Mar 2025). | zizmor (`zizmorcore/zizmor`, `unpinned-uses`); GitHub Actions hardening docs | `uvx zizmor .github/workflows` | Unpinned `uses:` count 0. | A vacuous pass when no workflow exists. | `uv` on all hosts | Replaces nothing yet. | ~3 LOC | None | DEFER_WITH_REASON: W1-A lists no `.github/` at all, so there is nothing to pin. Revisit when the first workflow lands. `bin/gate` stays the CI contract. |

**Net-complexity justification:** nothing shrinks, because the repo has no governance layer to subtract from (W1-A: 52 tracked files, none CI or lint). The additions are bounded to one JSON file (`ratchet.json`) and two third-party tools in NOW (ast-grep, dependency-cruiser). That is about 250 custom LOC for items 01–09 and 11. They convert the ten "conventions" in the charter into failing exits.

---

## 3. Top 3 Concrete Schemas / Runnable Designs

### Schema A — `bin/gate` + `governance/ratchet.json` + `gate.ts` core (S20-01/02)

```sh
#!/usr/bin/env bash
# bin/gate — runs the BASE ref's gate against the HEAD tree
set -euo pipefail
if git rev-parse -q --verify HEAD^2 >/dev/null; then base=$(git rev-parse HEAD^1)
else base=${BP_BASE:-$(git merge-base HEAD origin/main 2>/dev/null || git rev-parse HEAD~1)}; fi
t=$(mktemp -d); trap 'git worktree remove --force "$t" >/dev/null 2>&1 || true' EXIT
git worktree add --detach -q "$t" "$base"
if [ -f "$t/governance/gate.ts" ]; then g="$t/governance/gate.ts"
else g="governance/gate.ts"; echo "WARN bootstrap: base has no gate, using HEAD's"; fi
bun "$g" --subject "$PWD" --base "$base"
```

```json
{
  "profiles": {
    "macbook": { "min_pass": 180, "max_skip": 0, "max_todo": 0, "min_expect": 2004, "requires_tools": ["bun","git","clang++"] },
    "spark":   { "min_pass": 0,   "max_skip": 0, "max_todo": 0, "min_expect": 0,    "requires_tools": ["bun","git","psql","perf"] },
    "machub":  { "min_pass": 0,   "max_skip": 0, "max_todo": 0, "min_expect": 0,    "requires_tools": ["bun","git","psql","clang++"] }
  },
  "ban": { "max_empty_catch_allowed": 0 },
  "size": { "packages/overlay/src/pg-store.ts": { "max_lines": 661 } }
}
```
The `180` and `2004` values come from W1-A, whose host is unrecorded, so they sit under `macbook` as a guess. The `0` placeholders for spark and machub are replaced by `bun governance/gate.ts --init` on first run on each host. A `min_pass` of 0 does not lock in anything until it is measured.

```ts
// governance/gate.ts (core, ≈ the first 40 of ~90 LOC)
import { $ } from "bun";
const arg = (k: string) => process.argv[process.argv.indexOf(k) + 1];
const subj = arg("--subject"), base = arg("--base");
const prof = process.env.BP_HOST_PROFILE ?? "unknown";
const fails: string[] = [];
const R = await Bun.file(`${subj}/governance/ratchet.json`).json();
const B = JSON.parse((await $`git -C ${subj} show ${base}:governance/ratchet.json`.nothrow().text()) || "null");
const relaxed = (await $`git -C ${subj} log -1 --format=%B`.text()).includes("Ratchet-Relax:");
const walk = (a: any, b: any, p = "") => { for (const k in b ?? {}) {
  if (typeof b[k] === "object") walk(a?.[k], b[k], `${p}${k}.`);
  else if (!relaxed && ((k.startsWith("min_") && !(a?.[k] >= b[k])) || (k.startsWith("max_") && !(a?.[k] <= b[k]))))
    fails.push(`ratchet loosened: ${p}${k} ${b[k]} -> ${a?.[k]}`); } };
if (B) walk(R, B);
const out = await $`cd ${subj} && bun test 2>&1`.nothrow().text();
const n = (re: RegExp) => Number(out.match(re)?.[1] ?? NaN);
const m = { pass: n(/(\d+) pass/), fail: n(/(\d+) fail/), skip: n(/(\d+) skip/) || 0, todo: n(/(\d+) todo/) || 0, expect: n(/(\d+) expect\(\) calls/) };
const P = R.profiles[prof];
if (!P) fails.push(`unknown BP_HOST_PROFILE=${prof}`);
else {
  if (m.fail !== 0) fails.push(`fail=${m.fail}`);
  if (!(m.pass >= P.min_pass)) fails.push(`pass ${m.pass} < ${P.min_pass}`);
  if (!(m.expect >= P.min_expect)) fails.push(`expect ${m.expect} < ${P.min_expect}`);
  if (m.skip > P.max_skip || m.todo > P.max_todo) fails.push(`skip/todo ${m.skip}/${m.todo}`);
  for (const t of P.requires_tools) if (!Bun.which(t)) fails.push(`profile ${prof} lacks ${t}`);
}
console.log(fails.length ? `FAIL observed: ${JSON.stringify(m)}\n${fails.join("\n")}` : `PASS observed: ${JSON.stringify(m)}`);
process.exit(fails.length ? 1 : 0);
```
Two details matter. `!(x >= y)` fails on `NaN`, so an unparseable summary fails the gate. And a deleted ratchet key reads `undefined` and counts as loosening.

### Schema B — Migration ledger check (S20-04)

`migrations/RELEASED` has one `<git-blob-sha> <path>` per released file, plus the last line:
`#HEAD overlay=0002 fact-index=0001`

```sh
#!/usr/bin/env bash
set -euo pipefail; fail=0
for d in migrations/*/; do
  n=0
  for f in $(ls "$d" | LC_ALL=C sort); do
    [[ $f =~ ^([0-9]{4})_[a-z0-9_]+\.sql$ ]] || { echo "BAD NAME $d$f"; fail=1; continue; }
    n=$((n+1)); p=$((10#${BASH_REMATCH[1]}))
    [ "$p" -eq "$n" ] || { echo "GAP/DUP prefix $d$f expected $(printf %04d $n)"; fail=1; }
  done
done
while read -r sha path; do
  [[ -z ${sha:-} || $sha == \#* ]] && continue
  [ "$(git hash-object "$path" 2>/dev/null)" = "$sha" ] || { echo "RELEASED MIGRATION CHANGED/MISSING $path"; fail=1; }
done < migrations/RELEASED
exit $fail
```
`0003_a.sql` followed by `0003_b.sql` fails at `0003_b` (expected `0004`). `git hash-object` applies the path's clean filter, so with `*.sql text eol=lf` the hash is stable across nova-win checkouts (`unverified`, unreachable). Append-only: `git diff --numstat $BASE -- migrations/RELEASED` must show 0 deletions, except the `#HEAD` line.

### Schema C — Fitness rules (S20-05/06)

```js
// .dependency-cruiser.cjs
module.exports = { options: { tsConfig: { fileName: "tsconfig.json" }, exclude: "^bun:" }, forbidden: [
  { name: "no-circular", severity: "error", from: {}, to: { circular: true } },
  { name: "lower-not-upward", severity: "error",
    from: { path: "^packages/(overlay|fact-index|tenancy)/" },
    to:   { path: "^packages/(query-plane|ingest|decision-cards)/|^forge/" } },
  { name: "pure-domain-no-io", severity: "error",
    from: { path: "^packages/(overlay/src/(types|store)|grounding/src/(policy|s1-parsers|provisional-holds)|query-plane/src/envelope|decision-cards/src/card)\\.ts$|^forge/truth2-traces/(sanitizer|drift-detector)\\.ts$" },
    to:   { dependencyTypes: ["core"], path: "^(node:)?(fs|net|http|https|tls|dgram|dns|child_process|worker_threads)$" } },
  { name: "fetcher-no-exec", severity: "error",
    from: { path: "^packages/grounding/src/s2-exa-broker\\.ts$" },
    to:   { dependencyTypes: ["core"], path: "^(node:)?child_process$" } }
] };
```

```yaml
# governance/rules/no-exec-no-egress.yml  (sgconfig.yml: ruleDirs: [rules], testConfigs: [{testDir: rule-tests}])
id: no-exec-in-fetcher
language: typescript
severity: error
files: ["packages/grounding/src/s2-exa-broker.ts", "packages/grounding/src/s1-parsers.ts"]
rule:
  any:
    - pattern: Bun.spawn($$$)
    - pattern: Bun.spawnSync($$$)
    - pattern: eval($$$)
    - pattern: new Function($$$)
---
id: no-egress-in-domain
language: typescript
severity: error
files: ["packages/overlay/**", "packages/decision-cards/**", "packages/tenancy/**", "packages/fact-index/**"]
rule:
  any:
    - pattern: fetch($$$)
    - pattern: new WebSocket($$$)
    - pattern: Bun.connect($$$)
---
id: no-skip-only
language: typescript
severity: error
files: ["tests/**"]
rule:
  any:
    - pattern: $T.skip($$$)
    - pattern: $T.only($$$)
    - pattern: $T.todo($$$)
    - pattern: $T.skipIf($$$)
    - pattern: $T.if($$$)
---
id: no-as-any
language: typescript
severity: error
rule: { pattern: "$X as any" }
```
The tenant-routing rule `sql-ctor-only-in-adapters` is the same shape. Its pattern is `unverified` until the driver (`Bun.sql` vs `pg`) is confirmed from `pg-store.ts`.

---

## 4. Honest Caveats & Citations

- **Host limits (W1-B):**
  - Nothing here needs `perf`, bpf or `/dev/kvm`. Spark's `perf_event_paranoid=4`, `unprivileged_bpf_disabled=2` and the `/dev/kvm` ACL (`crw-rw----+`, open fails) bind only truth4 and physics, which are out of S20's scope.
  - macOS SIP is irrelevant because nothing uses dtrace.
  - `tsc` is missing on machub, so the typecheck step is profile-conditional.
  - `psql` is missing on macbook, so PG-bound tests (S20-07) run on spark or machub.
  - nova-win is `UNREACHABLE`, so CRLF and ledger behavior there is `unverified`.
- **Never verified here:**
  - ast-grep and dependency-cruiser binaries on arm64 Linux and Darwin.
  - Stryker on Bun (the command runner has no per-test coverage, so mutant-to-test linkage is unavailable; this is why S20-08 exists).
  - Bun 1.5 `--randomize`, and whether `skip`/`todo` summary lines match my regexes (only `N pass/fail/expect() calls` is attested by W1-A).
  - The test-title ID convention.
- **Citations:**
  - Atlas migration directory integrity (`atlas.sum`), atlasgo.io
  - Flyway `validate`
  - `sverweij/dependency-cruiser`
  - ast-grep (`sg scan`, `sg test`, rule `files`/`ignores`), ast-grep.github.io
  - `stryker-mutator/stryker-js` (command runner, incremental)
  - `webpro-nl/knip`
  - `terryyin/lizard`
  - `zizmorcore/zizmor`
  - GitHub Actions security hardening (pin to full-length SHA)
  - CVE-2025-30066 (tj-actions)
  - Tornhill, *Your Code as a Crime Scene*; `adamtornhill/code-maat`
  - Ford/Parsons/Kua, *Building Evolutionary Architectures*
  - `git-notes(1)`

---

## 5. Adversarial Self-Check

**Gaming, fatigue and false confidence, per item:**
- **01:** The `Gate-Change:` trailer is self-asserted, so a malicious author can add it. It only makes weakening visible and auditable. During bootstrap and for new checks, the base gate doesn't enforce them yet.
- **02:** Padding trivial `expect`s or tests satisfies the counts. Counts prove non-decay, not quality, so S20-08 and S20-10 are the substance check. A per-host baseline recorded while a tool is missing locks in the degraded state, which is why `requires_tools` is part of the profile.
- **03/06:** Aliased imports (`const f = fetch`) evade pattern rules. A fixture suite keeps the rules honest but is only as good as its fixtures. A broad `catch` allowance via the ratchet count could be raised under `Ratchet-Relax:`.
- **04:** The ledger is hand-maintained. If someone updates the ledger and the migration in the same commit, immutability is gone. Mitigate by making the ledger append-only in S20-01's diff check. The `#HEAD` line produces conflicts on every legit parallel migration.
- **05:** The "pure" file set is a guess, and the first run may show many violations that are really misclassified files. The risk is a long allowlist that rots.
- **07:** A passing test as the superuser proves nothing, so the test must connect as the app role.
- **08:** The authors choose the mutants, so easy kills inflate confidence. Keep each patch to one semantic flip on covered lines.
- **09:** Title-ID stuffing is easy. It checks existence, not that a test exercises the invariant.
- **10:** Equivalent mutants and flaky PG-bound tests cause noise. Restrict to pure modules, or the gate gets muted.
- **11:** Git notes are local and forgeable. They are an audit trail, not a security boundary.
- **12:** A cross-host digest mismatch for legit ABI reasons creates alert fatigue unless the allowlist is explicit.
- **13/14:** Split-to-dodge-cap and squash-to-hide-churn both game these. With few commits the hotspot ranking is statistically weak, so treat it as a triage list, not truth.
- **15:** knip false positives on string-dispatched MCP tools will train people to ignore it. Allowlist them once, explicitly.
- **16:** With no workflows it would pass vacuously, which is why it is deferred rather than shipped.

**Already covered or not worth building:**
- Already present per W1-A:
  - The repo has 180 passing tests, a 483-line `tests/invariants.test.ts`, and a mutant zoo, sealed holdouts and 3× clean-clone receipt in Truth 3/4. Those aim at generated or ingested code, not the repo's own tests, so S20-08, S20-10 and S20-12 don't duplicate them.
  - The DDL already has CAS columns, the `RETRACTS_ERROR` closure and lease expiry. S20-07 asserts that writers can't bypass them; it doesn't rebuild them.
  - `bun test` exits non-zero on failure, so I did not add a wrapper for that.
- Not worth building:
  - A custom AST complexity analyzer (lizard exists).
  - An ArchUnit-style architecture DSL (dependency-cruiser plus ast-grep suffice).
  - Whole-suite mutation per mutant against live PG (hours of runtime, mostly equivalent-mutant noise).
  - Stryker per-test coverage (no Bun plugin; unverified).
  - CODEOWNERS (a single-owner repo makes it a no-op).
  - SBOM or SLSA provenance (no distributed artifact).
  - Prose-rule garbage collection (S05's scope).
- One delete candidate needs a caller check first: `scripts/run_phase0_spike.py` (171 lines). It may be historical, but I did not verify it has no references.
