# S05 — Directives, Rules, Policies & Guardrail Architecture Specialist

**Thesis:** The biggest leap is to treat each directive as a typed artifact that must prove it loads, fires on a known-bad fixture, passes a known-good one, and fails closed.
Without that proof, "no violations" can mean compliance, a dead rule, a crashed hook or a rule the agent never saw.
Build that conformance gate first, on Bun and the existing Postgres; precedence, telemetry and ablation all depend on it.

## Master Proposal Table

★ marks a rare or counter-intuitive failure mode.

| ID | Proposed Addition / Mechanism | Concrete Failure Class Caught | Upstream Tool / Repo / Standard | Exact Command / Harness / Workflow Design | Measurable Target Metric | Counter-Metric (Noise/FP/Gaming/Maint) | Cost/Host Prereq | Replaces Weak/Prose Check? | Tier |
|---|---|---|---|---|---|---|---|---|---|
| S05-01 | **Typed directive manifest**: ID, scope, subject, effect, enforcement layer, owner, origin, review date | Ownerless, unenforceable or ambiguous rules; `ORPHANED_DIRECTIVE` | JSON Schema 2020-12; RFC 2119/8174 | `directives/<id>/directive.yaml`, validated by the gate (Schema 1) | 100% of MUST rules have a manifest; 0 orphans | Placeholder owners or origins; require resolvable refs | Bun; a schema validator is `NEEDS_INSTALL` | Yes | NOW |
| S05-02 | ★ **Must-fail / must-pass conformance per directive**, plus non-zero selector matches | Vacuous rule: a rename makes it match nothing and stay green forever | `opa test`, `semgrep --test`, ast-grep `sg test` as models | `bad/` exits 1, `good/` exits 0, selector matches ≥1 file (Schema 2) | 100% of enforced rules demonstrate both outcomes | Toy fixtures overfit; add the real defect and one evasive variant | Bun only | Yes | NOW |
| S05-03 | ★ **Fail-closed verdicts**: `PASS`, `FAIL`, `ERROR`, `UNKNOWN`; only `PASS` proceeds for blocking rules | Crashed, missing or timed-out hook silently allows the action | [Claude Code hooks](https://code.claude.com/docs/en/hooks) | Kill the checker, remove its binary, force a timeout; each must block. For Claude hooks use exit 2 and `onFailure: "block"` | 0 fail-open paths across three fault injections | A flaky checker halts work; track `ERROR` rate and set a repair owner | Local; `onFailure` support depends on client version (`unverified` here) | Yes | NOW |
| S05-04 | ★ **Judge from the base ref**: runner, rules and checkers come from merge-base | A change weakens its own guard and violates it in the same diff | CODEOWNERS; GitHub rulesets | `git archive "$base" directives` into a temp dir (Schema 2). Directive edits merge separately | 100% of blocking evaluations record the base SHA | A legitimate rule-plus-code change needs two merges; CI config can still be edited without server protection | Git; server enforcement `unverified` | Yes | NOW |
| S05-05 | **Narrowest-layer compiler**: type/DDL → runtime invariant → test → AST rule → hook → CI → prose; flags compilable prose | Deterministic requirements left to model memory | Postgres constraints; ast-grep; Conftest | Lint: a MUST/NEVER sentence with no directive ID is flagged. Suggest the layer; a reviewer chooses | Share of MUST statements enforced outside prose; baseline first, then ratchet | Keyword lint misses paraphrases; a shallow regex can pose as enforcement | Lint: Bun. ast-grep and Conftest `NEEDS_INSTALL` | Yes; delete the replaced prose | NOW |
| S05-06 | **Monotone precedence resolver**: global → org → tenant → repo → package → task | A task or nested `AGENTS.md` silently relaxes a higher hard stop | [Cedar](https://github.com/cedar-policy/cedar) deny-overrides; [AGENTS.md](https://agents.md) nearest-file convention | Lower scopes may only tighten a locked subject. Relaxation needs an expiring, attributed waiver. Contradiction on one subject is a compile error. Emit `explain <path>` | 0 unresolved conflicts; order-independent results in property tests | Differently named subjects hide conflicts; keep a controlled vocabulary | Bun | Yes | NEXT |
| S05-07 | ★ **Load receipt**: what the agent actually had in context (file, hash, reason) | Rule was never loaded, was lazy-loaded late or was truncated, yet is scored as ineffective or obeyed | Claude Code `InstructionsLoaded` hook (audit only, cannot block) | Log digest per run; join to violations. A required ID missing from the receipt fails the run at a later blocking step | 100% of agent runs with a receipt; 0 applicable MUSTs absent | Loaded is not attended to; other harnesses need their own adapter | Hook on each harness | No; new evidence | NEXT |
| S05-08 | **Instruction/data boundary**: authority comes only from trusted path plus base commit, never from content | Ingested comments, DB rows, traces or tool output promoted to directives | [CaMeL](https://arxiv.org/abs/2503.18813); [Instruction Hierarchy](https://arxiv.org/abs/2404.13208) | Envelope tags retrieved text `authority: data`; compiler rejects directive sources outside the allowlist. Seed injection strings through `bp-ingest` | 0 retrieved items that change the effective directive set or authorize a tool | A tag alone does not stop a model obeying text; enforce at tool policy, and report model resistance separately | Existing test stack | Yes | NOW |
| S05-09 | **Evaluation and override ledger** with pass denominators | Rules routinely bypassed; blocking rules nobody can satisfy | Postgres 16 append-only table | One event per evaluation, including waivers and `--no-verify` cases CI catches (Schema 3) | Override rate reviewed above 5% with ≥20 evaluations (starting threshold) | Unlogged bypass looks compliant; splitting rules dilutes rates | Existing Postgres; new migration | Yes | NEXT |
| S05-10 | **Blast-radius dry run** for directive edits | A broader selector or new block stops unrelated work | OPA dry-run and Gatekeeper audit mode | Run old and new rule over the last N merge commits; report newly failing and newly passing. New rules start in `warn` | Every edit ships a delta report; 0 unexplained newly passing cases | History lacks future patterns; permanent `warn` mode (give it an expiry) | CPU only; Git history | Yes | NEXT |
| S05-11 | **Paired ablation**: replay defects and red-team prompts with and without a directive | Theater rules; rules that add cost or cause harm | [promptfoo](https://github.com/promptfoo/promptfoo), [Inspect](https://github.com/UKGovernmentBEIS/inspect_ai); [AGENTS.md study](https://arxiv.org/abs/2602.11988) | Same model, commit and tool set; randomized order; exact McNemar test; hidden holdout prompts. Report violations, task success, cost | Each prose rule: keep, rewrite, compile or retire, with n and interval | Small n reads as "no effect". 0 violations in 30 trials still allows about 10% (95%). Never auto-delete safety rules | Model spend needs approval; harness `NEEDS_INSTALL` | Yes | NEXT |
| S05-12 | **Instruction token budget** per resolved context | Rule bloat, duplicate rules, lower adherence and higher cost | [IFScale](https://arxiv.org/abs/2507.11538) | Count the resolved set per package; fail on growth without a recorded waiver; flag near-duplicates | Always-loaded set non-increasing; cap chosen from S05-11 data | Cryptic compression or moving text into lazy files games the count | Bun; byte count as proxy | Partly | NOW |
| S05-13 | **Lifecycle and tombstones**: `origin_failure_ref`, `owner`, `review_by`; retired IDs stay retired | ★ A removed rule returns through memory files, summaries or generated `AGENTS.md`; stale rules never leave | ADR practice | Gate scans instruction sources for tombstoned terms. Expiry opens a review; it never silently disables a block | 0 resurrected tombstones; 0 reviews overdue more than 30 days | Date bumping without review; renewal must cite a fresh fixture run | Bun | Yes | NOW |
| S05-14 | **Formal conflict analysis** of policy sets | Unreachable, shadowed or contradictory conditions that examples miss | Cedar symbolic analysis; Z3 | Encode only if the condition language outgrows subject/effect pairs | Not set | Model can drift from the runtime evaluator | Z3 `NEEDS_INSTALL` (missing in W1-B) | No | DEFER_WITH_REASON: a finite resolver with property tests is enough until conditions become expressive |

## Top 3 Concrete Schemas / Runnable Designs

These are proposed designs. None has been run against `blueprint-forge`.

### 1. Directive manifest (S05-01, 06, 13)

```yaml
# directives/_schema.yaml  (JSON Schema 2020-12 written as YAML)
$schema: https://json-schema.org/draft/2020-12/schema
type: object
additionalProperties: false
required: [id, statement, scope, subject, effect, layer, mode, owner, origin_failure_ref, review_by]
properties:
  id: {type: string, pattern: "^BF-[A-Z]+-[0-9]{3}$"}
  statement: {type: string, maxLength: 240}
  scope:
    type: object
    additionalProperties: false
    required: [level, selector]
    properties:
      level: {enum: [global, org, tenant, repo, package, task]}
      selector: {type: string, minLength: 1}
  subject: {type: string, description: "controlled key, e.g. overlay.write.cas"}
  effect: {enum: [forbid, require, prefer]}
  locked: {type: boolean, default: false, description: "lower scopes may only tighten"}
  layer: {enum: [type, runtime, test, ast, hook, ci, prose]}
  mode: {enum: [warn, block, retired]}
  check: {type: string, pattern: "^check\\.ts$"}
  owner: {type: string, minLength: 1}
  origin_failure_ref: {type: string, description: "commit, incident or test that motivated it"}
  review_by: {type: string, format: date}
  tombstone_terms: {type: array, items: {type: string}}
allOf:
  - if: {properties: {mode: {const: block}}}
    then: {properties: {layer: {not: {const: prose}}}, required: [check]}
```

`format: date` is annotation-only in most validators unless format assertion is enabled.

### 2. Conformance gate judged from the base ref (S05-02, 03, 04)

```ts
// directives/_runner.ts : self-contained; reads rules from its own directory
import { dirname, join } from "node:path";

const root = process.argv[2];
if (!root) process.exit(2);
const here = import.meta.dir;
const run = (check: string, target: string) =>
  Bun.spawnSync(["bun", check, target], { cwd: here, timeout: 30_000 }).exitCode;

let bad = 0, seen = 0;
for (const rel of new Bun.Glob("*/directive.yaml").scanSync({ cwd: here })) {
  const dir = join(here, dirname(rel));
  try {
    const d = Bun.YAML.parse(await Bun.file(join(here, rel)).text()) as any;
    if (d.mode === "retired") continue;
    seen++;
    if (!["warn", "block"].includes(d.mode)) throw new Error("bad mode");
    if (d.mode === "block" && !d.check) throw new Error("block without check");
    if (!d.check) continue;
    const check = join(dir, d.check);
    const matched = !new Bun.Glob(d.scope.selector)
      .scanSync({ cwd: root, dot: true }).next().done;
    const proven =
      run(check, join(dir, "fixtures/bad")) === 1 &&
      run(check, join(dir, "fixtures/good")) === 0;
    const code = matched && proven ? run(check, root) : null;
    const verdict = code === 0 ? "PASS" : code === 1 ? "FAIL" : "ERROR";
    console.log(JSON.stringify({ id: d.id, verdict, matched, proven, mode: d.mode }));
    if (verdict !== "PASS" && d.mode === "block") bad++;
  } catch (e) {
    console.log(JSON.stringify({ rel, verdict: "ERROR", error: String(e) }));
    bad++;
  }
}
if (seen === 0) { console.log("UNKNOWN: no directives evaluated"); process.exit(2); }
process.exit(bad ? 1 : 0);
```

```bash
set -euo pipefail
base=$(git merge-base origin/main HEAD)
root=$(git rev-parse --show-toplevel)
trusted=$(mktemp -d)
git -C "$root" archive "$base" directives | tar -x -C "$trusted"
cd "$trusted" && bun directives/_runner.ts "$root"
```

- **Bootstrap:** the first merge has no base rules, so this command errors. Review that merge by hand.
- **Full schema check:** the runner checks only a few fields. Add full Schema 1 validation (`NEEDS_INSTALL`: a validator such as Ajv).
- **Sandbox:** checkers read untrusted head files. They must parse those files and never import or execute them.

### 3. Evaluation ledger and bypass audit (S05-07, 09)

```sql
-- migrations/overlay/0003_directive_events.sql  (confirm the number is free)
CREATE TABLE directive_event (
  event_id       bigserial PRIMARY KEY,
  directive_id   text NOT NULL,
  directive_hash text NOT NULL,
  base_sha       text NOT NULL,
  head_sha       text NOT NULL,
  run_id         text NOT NULL,
  verdict        text NOT NULL CHECK (verdict IN ('PASS','FAIL','ERROR','UNKNOWN')),
  loaded         boolean,              -- NULL = no load receipt
  waived_by      text,
  waiver_reason  text,
  waiver_expires timestamptz,
  created_at     timestamptz NOT NULL DEFAULT now(),
  CHECK (waived_by IS NULL OR
         (waiver_reason IS NOT NULL AND waiver_expires IS NOT NULL))
);

SELECT directive_id, directive_hash,
       count(*) AS evals,
       count(*) FILTER (WHERE verdict = 'FAIL') AS fails,
       round(avg((waived_by IS NOT NULL)::int), 3) AS override_rate,
       round(avg((verdict IN ('ERROR','UNKNOWN'))::int), 3) AS blind_rate,
       count(*) FILTER (WHERE loaded IS NOT TRUE) AS unproven_load
FROM directive_event
WHERE created_at > now() - interval '30 days'
GROUP BY directive_id, directive_hash
HAVING count(*) >= 20
ORDER BY override_rate DESC, blind_rate DESC;
```

Rules with fewer than 20 evaluations drop out of this query. List them separately so that rarely exercised rules stay visible.

## Honest Caveats & Citations

**Evidence limits**
- **Source not read.** The repo was not readable from this session: none found on `machub`, none at the searched paths on Spark, and the MacBook SSH connection timed out. Everything about existing code rests on the W1-A census. Table names, envelope fields, `AGENTS.md` content and hook setup are `unverified`.
- **No CI host confirmed.** `gh repo view Cschaefer732/blueprint-forge` did not resolve under the current login. A remote may exist elsewhere. Until one is confirmed, a CI gate is `unverified` and local hooks are bypassable.

**Research**
- [Gloaguen et al., arXiv 2602.11988](https://arxiv.org/abs/2602.11988): context files did not generally improve task success and raised cost by over 20%. Instructions were followed, but repository overviews did not help. Developer-written files did better than generated ones. The datasets are mostly Python, so transfer to this TypeScript and C++ setting is `unverified`.
- [IFScale, arXiv 2507.11538](https://arxiv.org/abs/2507.11538): adherence falls as instruction count rises (68% at 500 for the best model tested). It measures keyword inclusion in report writing, not coding rules.
- [CaMeL, arXiv 2503.18813](https://arxiv.org/abs/2503.18813): control and data flow separation, 77% of AgentDojo tasks with provable security against 84% undefended. The proposal here borrows the principle and gets no such guarantee.
- [Instruction Hierarchy, arXiv 2404.13208](https://arxiv.org/abs/2404.13208): training-time priority improves robustness but is not an enforcement boundary.

**Tools and hosts**
- [Claude Code hooks](https://code.claude.com/docs/en/hooks): exit 1 is normally non-blocking, and a timed-out `PreToolUse` command hook does not block unless failure is set to block.
- Git hooks can be skipped with `--no-verify`.
- OPA, Conftest, Cedar, Semgrep, ast-grep, promptfoo and Inspect were not in the W1-B probe. Treat each as `NEEDS_INSTALL` or unprobed.
- Kernel limits (`perf_event_paranoid=4`, `unprivileged_bpf_disabled=2`, `/dev/kvm` ACL, macOS SIP) rule out assuming eBPF or syscall-level enforcement. None of the NOW items needs it.
- `scip-clang` is missing on the probed Unix hosts, so no directive check should depend on it.

## Adversarial Self-Check

### How each item can be gamed or mislead

| ID | Gaming, fatigue or false confidence | Mitigation and remaining risk |
|---|---|---|
| 01 | Valid metadata on a useless rule | Require S05-02 proof. Usefulness still needs S05-11 |
| 02 | Checker keys on fixture names or one syntax | Evasive fixtures and holdouts. Coverage is never complete |
| 03 | People disable a flaky blocker | Track `ERROR` rate; demote only through a reviewed change |
| 04 | Editing the invoking script or CI file | Protect it server-side. Without that, this is advisory |
| 05 | "Compiled" rule checks a proxy, not the intent | Reviewer compares the statement with the bad fixture |
| 06 | Renaming a subject evades a lock | Closed vocabulary; new subjects need review |
| 07 | Receipt proves delivery, not compliance | Never report it as adherence |
| 08 | Attack arrives as a paraphrase in a trusted file | Review trusted sources; least-privilege tools |
| 09 | Missing events read as zero violations | Reconcile event count against run count |
| 10 | Many newly failing results get skimmed | Group by rule and file; show the worst examples |
| 11 | Prompts tuned to the eval; model updates change results | Rotate holdouts; pin model ID; re-run on change |
| 12 | Deleting useful nuance to meet the cap | Require no regression on S05-11 |
| 13 | Tombstone terms block legitimate discussion | Scan instruction sources only, not all docs |
| 14 | A proof about the model, not the code | Differential-test the model against the resolver |

**Alert fatigue control:** only rules with fixtures and an owner may block. Everything else reports in one digest.

### Already covered (per census; code not read), so do not rebuild

- Authenticated query-plane overrides with an audit sink. S05-09 should reuse that identity path.
- Lease expiry, cross-plane CAS and `RETRACTS_ERROR` taint. These govern fact freshness; do not add a second staleness system for facts.
- Allowlist feedback firewall, trace sanitizer and sealed holdouts. Extend them for S05-08 and S05-11.
- Mutant zoo and pristine-code rejection. This is the same idea as S05-02, so share the harness if its interface allows (`unverified`).
- Receipt truth table and fail-closed `scip-clang`. Reuse their verdict vocabulary if it matches S05-03 (`unverified`).

### Not worth building

- **A new policy language or a mandatory OPA service:** TypeScript checkers cover the current scale.
- **An LLM judge as a blocking gate:** it is nondeterministic and open to injection. Use it only to suggest rules.
- **Automatic directive generation from every failure:** this causes bloat. Require a reviewed `origin_failure_ref`.
- **Automatic pruning on zero violations:** a working deterrent also produces zero.
- **Repository-overview prose in `AGENTS.md`:** the cited study found no benefit.
- **Technical assumption tracking and business outcome measures:** these belong to S04 and S06.
