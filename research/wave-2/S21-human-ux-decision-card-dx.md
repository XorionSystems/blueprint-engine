# S21 — Human UX, Decision-Card DX & Cognitive-Load Tester

**Thesis:** Show fewer cards: auto-decide and log reversible choices, so every card that appears is worth reading.
Then make each card's risk line tamper-proof and bound to what was actually displayed, using render tests and one append-only event table.
Measure real attention with drills that cannot commit, and report `UNKNOWN` until the sample can support a verdict.

> **Evidence limit:** I could not inspect the source. It isn't on `machub`, Spark's home, `/srv` or `/tmp` (search depth 4), or under `Cschaefer732` on GitHub, and `macbook-pro` timed out over SSH. Every statement about current card behavior is `unverified`, and LOC figures are estimates. `R2` is assumed to mean costly to reverse and `R3` irreversible.

## Master Proposal Table

| ID | Proposed Addition / Mechanism | Concrete Failure Class Caught | Upstream Tool / Repo / Standard | Exact Command / Harness / Workflow Design | Measurable Target Metric | Counter-Metric (Noise/FP/Gaming/Maint) | Cost/Host Prereq | Replaces Weak/Prose Check? | Estimated Custom LOC & New Moving Parts | What Gets Deleted / Replaced | Tier |
|---|---|---|---|---|---|---|---|---|---|---|---|
| S21-01 | **No card for reversible choices.** Only R2/R3 interrupt; R0/R1 auto-pick the recommendation and log it | Click-through habituation from low-value cards | Anderson et al., CHI 2015 | Branch on tier before render; test that R0/R1 emit a log row and no card | 0 R0/R1 cards rendered; cards per session trends down | Under-tiering hides real risk; sample 5% of auto-picks for later review | None | Yes: "keep cards light" | ~15 LOC, 0 services | R0/R1 card paths | NOW |
| S21-02 | **Layer-1 invariant tests:** tier, "cannot be undone", default outcome and consequence appear first | **Rare:** truncation or narrow terminals drop the risk line but keep the Approve option | Existing `bun test`; existing `_prefix`-first convention | Render every fixture at 40/80 columns; assert fields fall in the first 30% of output; option labels start with a verb and state the resulting action | 100% of fixtures pass | String presence isn't comprehension; boilerplate can satisfy it | None | Yes: visual review of renderer | ~40 test LOC | Snapshot-only card assertions, if any | NOW |
| S21-03 | **Strip terminal controls and bidi characters** from all ingested card text | **Rare:** a repo comment or DB value containing ANSI or bidi codes hides or reorders the risk text | Trojan Source, CVE-2021-42574; regex, stdlib only | One sanitizer at the renderer boundary, plus hostile fixtures | 0 forbidden code points in any output | Also strips zero-width joiners used by some scripts and emoji; renderer colors must be added after sanitizing | None | New check | ~10 LOC | Any per-field escaping | NOW |
| S21-04 | **Bind approval to what was shown:** store `render_sha256` and dependency SHAs at render; submit fails on mismatch | **Rare:** evidence changes between reading and clicking, so the person approves something they never saw | Existing CAS (`expected_dep_shas`); HTTP `If-Match` pattern | Test: render, mutate a dependency, submit, expect rejection and a fresh card | 100% of stale submits rejected | Timestamps or width changes cause false stales; hash canonical content, not layout | None | Extends CAS to the human step (`unverified` whether already done) | ~25 LOC | Re-reading current SHAs at submit, if done | NOW |
| S21-05 | **Planted-risk drills that cannot commit** | Approving without spotting the risk | TSA Threat Image Projection; defect seeding | Drill cards have no backing overlay claim. Approve one, then assert overlay rows and `logical_seq` are unchanged. Reveal and give feedback after the choice | Miss rate and seconds to flag, per class. 0 misses in 30 gives a 95% upper bound of about 10% | Drills recognized by ID, missing links or style; drills erode trust. Cap at 10% of R2/R3 cards and disclose that drills exist | A human reader | Yes: "cards are clear" | ~60 LOC, fixture set | Subjective card sign-off | NOW |
| S21-06 | **Score drills per risk class** (data loss, auth, money, outbound, schema) | **Rare:** good scores on frequent risks hide misses on rare ones | Wolfe et al., Nature 2005 | Rotate classes; `GROUP BY drill_class`; no pooled headline score | Each class reports n and misses; `UNKNOWN` below n=30 | Small n stays `UNKNOWN` for a long time; do not pool to force a verdict | Same as S21-05 | Replaces a single average | ~10 LOC SQL | Aggregate "comprehension score" | NOW |
| S21-07 | **R3 teach-back:** type or pick what will be lost, instead of clicking Approve | Reflex approval of irreversible actions | Type-the-resource-name pattern (GitHub repo deletion); Bravo-Lillo et al., SOUPS 2013 | R3 only; answer must match a consequence token from the card; wrong answer re-shows Layer 1 | Wrong-first-answer rate tracked; 0 R3 commits without a match | Copy-paste defeats it; put the token in prose and vary the question | Non-interactive use needs an explicit, audited override | Yes: yes/no confirm | ~30 LOC | R3 yes/no prompt | NOW |
| S21-08 | **Fatigue counters** from one append-only event row | Rubber-stamping: unread approvals, streaks, default-picking | Brysbaert 2019 reading rate (238 wpm) | SQL below; `unread` means dwell shorter than the time to read Layer 1 | `unread_rate` under 10% on R2/R3 (proposed, no baseline) | Idle tabs inflate dwell; fast experts look unread. Use as a signal, never to block | Postgres 16 | Yes: self-reported fatigue | ~20 SQL + ~15 TS, 1 table | Any ad hoc card logs | NOW |
| S21-09 | **Position-bias audit** with a power gate, plus a separate shuffle check | First-option bias; a shuffler that keeps the recommendation first | Pearson chi-square, α=0.05 | SQL below on chosen position; same test on the recommended option's position | `UNKNOWN` below n=197/158/142 for 2/3/4 options | Not rejecting is not proof of no bias; repeated peeking inflates false alarms, so evaluate once per n block | S21-08 table | Yes: "options are shuffled" | ~15 SQL | Manual order inspection | NEXT (needs data; capture `shown_order` NOW) |
| S21-10 | **Steelman parity and leak test** | The recommended option is persuasive by length or tone rather than merit | Wang et al. (order bias); Khan et al. (debate) | Lint word-count ratio ≤1.25. Write each steelman in a separate context without the recommendation. A blind judge guesses the recommendation in every option order | Guess rate near chance (1/k) over ≥50 cards | A correct recommendation may be legitimately identifiable, so review hits rather than auto-fail; padding games the ratio | Model calls; no new host | Yes: "be balanced" prompt text | ~10 lint + ~40 eval | Balance prose in prompts | NEXT |
| S21-11 | **Lens panel graded by seeded defects** (security, DR, compliance, maintainability, physics) | Five reviewers that all find the same things | Perspective-based reading (Basili et al. 1996) | Seed one defect per lens into a spec; run lenses in isolation; record unique finds | Each lens finds its own seed; delete lenses with 0 unique finds over 20 specs | Seeds easier than real defects; same-model lenses correlate | Model calls | Yes: unscored multi-review | ~40 LOC | Lenses with no unique yield | NEXT |
| S21-12 | **Typed, executed `resolution_hint`** | **Rare:** the hint "fixes" the error by bypassing the check; also uncopyable placeholders | rustc `Applicability`; RFC 9457 `detail` | Schema below; per error code: trigger, run the hint in a temp clone, assert error cleared and invariants still pass | 100% of `machine-applicable` hints pass; every error code has a hint | Fixtures drift; `manual` becomes a dumping ground, so cap its share at 20% | Ephemeral Postgres 16 | Yes: prose hints | ~50 test LOC | Free-text hints | NOW |
| S21-13 | **Run docs snippets by default** | README or runbook commands that no longer work, or work only with the author's environment | `bun test`; markdown fences | Extract every `sh` block; run in a fresh clone with `env -i` and temp `HOME`; opt out only with `no-test: reason` | 100% executed or explicitly skipped | Skip creep; destructive snippets need a sandbox and no production credentials | Docker or temp Postgres | Yes: manual README upkeep | ~35 LOC | Untested command blocks | NOW |
| S21-14 | **Time-to-First-Truth clean-room run** | Hidden prerequisites: a global tool, an existing DB, an undocumented env var | Fresh container; `/usr/bin/time` (`hyperfine` is `MISSING`) | Clone, follow only the README, run `bp-ingest`, get one correct envelope. Reuses S21-13 | Under 10 min, 0 undocumented steps (proposed) | Cached images and packages flatter the time; report cold and warm | Docker on Spark or machub | Yes: "easy to set up" | ~15 LOC on top of S21-13 | Separate onboarding checklist | NEXT |
| S21-15 | **Short non-specialist reading test** before trusting any card layout | Jargon that the author and models understand but a "vibe coder" doesn't | Teach-back; 5-user usability testing (Nielsen) | 8 cards, 4 planted R2/R3; reader says aloud what happens if approved; time to flag | Every R3 plant flagged; median ≤30 s (proposed) | 5 readers finds problems but proves no rate; readers try harder when watched | **Needs Carter's yes to contact anyone** | Yes: LLM or author judging clarity | 0 LOC | LLM readability scoring | DEFER: needs real people and stable fixtures |

**Net complexity:** S21-05, 07, 08 and 12 add code. They pay for themselves only by replacing claims like "readers notice the risk" with counts. If nobody reads the counts after 90 days, delete drills and the event table.

## Top 3 Concrete Schemas / Runnable Designs

### 1. Card lint (S21-02, 03, 10)

The logic ran under `bun` on `machub` against synthetic input. The card shape is assumed, so adapt it to `card.ts`.

```ts
const BAD = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u200B-\u200F\u2028-\u202E\u2060-\u2069\uFEFF]/u;
const words = (s: string) => s.trim().split(/\s+/).length;

export function lintCard(
  c: { risk_tier: string; irreversible: boolean; options: { steelman: string }[] },
  out: string, // rendered text, before color codes are applied
) {
  const e: string[] = [];
  if (BAD.test(out)) e.push("control_or_bidi");
  const head = out.slice(0, Math.floor(out.length * 0.3));
  for (const s of [c.risk_tier, c.irreversible ? "CANNOT BE UNDONE" : "CAN BE UNDONE"])
    if (!head.includes(s)) e.push("l1_missing:" + s);
  const n = c.options.map((o) => words(o.steelman));
  if (Math.max(...n) / Math.min(...n) > 1.25) e.push("steelman_length_skew");
  return e;
}
```

### 2. Event table, bias audit, fatigue counters (S21-06, 08, 09)

This ran on a throwaway local Postgres cluster with temp tables and synthetic rows. It returned `FAIL` for a planted 60/20/20 skew.

```sql
CREATE TABLE card_event(
  card_id uuid NOT NULL, actor text NOT NULL,
  risk_tier text NOT NULL CHECK (risk_tier IN ('R0','R1','R2','R3')),
  render_sha256 text NOT NULL CHECK (render_sha256 ~ '^[0-9a-f]{64}$'),
  shown_order text[] NOT NULL CHECK (cardinality(shown_order) BETWEEN 2 AND 4),
  chosen text NOT NULL, l1_words int NOT NULL CHECK (l1_words > 0),
  drill_class text,
  shown_at timestamptz NOT NULL,
  decided_at timestamptz NOT NULL CHECK (decided_at >= shown_at),
  PRIMARY KEY (card_id, actor), CHECK (chosen = ANY(shown_order)));

-- position bias, per option count
WITH d AS (SELECT cardinality(shown_order) k, array_position(shown_order,chosen) pos
           FROM card_event WHERE drill_class IS NULL),
n AS (SELECT k, count(*)::numeric n FROM d GROUP BY k),
c AS (SELECT n.k, p.pos, n.n, count(d.pos)::numeric o
      FROM n CROSS JOIN LATERAL generate_series(1,n.k) p(pos)
      LEFT JOIN d ON d.k=n.k AND d.pos=p.pos GROUP BY n.k,p.pos,n.n),
s AS (SELECT k, n, sum((o-n/k)^2/(n/k)) chi2 FROM c GROUP BY k,n)
SELECT k, n, round(chi2,2) chi2,
  CASE WHEN n < (ARRAY[197,158,142])[k-1] THEN 'UNKNOWN'
       WHEN chi2 > (ARRAY[3.841,5.991,7.815])[k-1] THEN 'FAIL' ELSE 'PASS' END verdict
FROM s;

-- fatigue, drills excluded
SELECT actor, count(*) n,
  round(avg((extract(epoch FROM decided_at-shown_at) < l1_words*60.0/238)::int),3) unread_rate,
  round(avg((array_position(shown_order,chosen)=1)::int),3) first_pos_rate
FROM card_event WHERE drill_class IS NULL GROUP BY actor;
```

The sample thresholds give about 80% power to detect first-position shares of 60% (2 options), 45% (3) and 37% (4), with the other positions equal.

### 3. `resolution_hint` contract (S21-12)

Design only; not run.

```json
{
  "type": "object",
  "required": ["applicability", "explain"],
  "additionalProperties": false,
  "properties": {
    "applicability": {"enum": ["machine-applicable", "has-placeholders", "maybe-incorrect", "manual"]},
    "explain": {"type": "string", "maxLength": 200},
    "argv": {"type": "array", "items": {"type": "string"}, "minItems": 1}
  },
  "if": {"properties": {"applicability": {"const": "machine-applicable"}}},
  "then": {
    "required": ["argv"],
    "properties": {"argv": {"items": {"not": {"pattern": "[<>{}]|\\.\\.\\.|--force|--no-verify|override"}}}}
  }
}
```

Harness, per error code:
1. Create a fixture that raises the error.
2. Run `argv` without a shell.
3. Re-run the original command and expect the error to be gone.
4. Run the invariant tests and expect them to pass.

## Honest Caveats & Citations

- **Prevalence effect:** [Wolfe, Horowitz & Kenner 2005](https://www.nature.com/articles/435439a) found 7% misses at 50% target prevalence and 30% at 1%. Mixing in common targets did not rescue very rare ones (52% missed). This was visual search, so transfer to text cards is `unverified`.
- **Habituation:** [Anderson et al. 2015](https://dl.acm.org/doi/10.1145/2702123.2702322) found a sharp drop in visual processing by the second exposure. Their varied warnings resisted habituation, but they did not show lower click-through.
- **Order bias:** [Wang et al.](https://arxiv.org/abs/2305.17926) showed LLM judges change verdicts when answer order is swapped. It says nothing direct about human order bias.
- **Debate:** [Khan et al.](https://arxiv.org/abs/2402.06782) found debate helps non-experts judge. Independent steelmans without rebuttal are a weaker setup.
- **Hint conventions:** [rustc `Applicability`](https://doc.rust-lang.org/stable/nightly-rustc/rustc_errors/enum.Applicability.html), [RFC 9457](https://www.rfc-editor.org/info/rfc9457/).
- **Cited from memory, not fetched (`unverified`):** Trojan Source, Brysbaert 2019, Bravo-Lillo 2013, Basili 1996, Nielsen's 5-user heuristic, TSA image projection, GitHub's delete confirmation.
- **Statistics:** chi-square assumes independent decisions. With one or two users it describes those users only.
- **Fleet limits:** none of these need `perf`, eBPF, KVM or `scip-clang`. `runme` is not installed on `machub` and is not needed.
- **Leftover:** the SQL test left `/tmp/s21pg.LAtzQm` on `machub`, with the server stopped. A safety hook blocked my recursive delete, so I did not remove it. No repo files were edited.

## Adversarial Self-Check

### How each could be gamed or mislead

| Check | Gaming, fatigue or false confidence |
|---|---|
| 01 | An agent labels a risky action R1. Tier must come from deterministic rules on the effect, not from the card author. |
| 02, 03 | A card passes every lint and is still incomprehensible. |
| 04 | It proves the same content was rendered, not that it was read or scrolled into view. |
| 05, 06 | Readers learn the drill style, or hunt for drills and skim real cards. Obvious plants inflate catch rates. |
| 07 | It becomes muscle memory, or gets scripted with the override. |
| 08 | A dwell-time target teaches people to wait before clicking. Never show it as a score. |
| 09 | `PASS` can coexist with strong bias toward wording or length. |
| 10, 11 | The judge and writers share a model and its blind spots. |
| 12, 13, 14 | A command can succeed and still do the wrong thing. Assert state, not exit code. |
| 15 | A friendly reader tries harder than a tired one at midnight. |

### Already covered, per the census only
- Cross-plane CAS and `expected_dep_shas`: S21-04 only extends them to the displayed card.
- `_prefix`-first truncation survival in the envelope: S21-02 applies the rule to cards.
- Authenticated overrides with an audit sink: reuse them for S21-07.
- The trace sanitizer targets secrets. Whether it also strips terminal controls is `unverified`.
- Before building, check `card.ts`, `renderer.ts` and the overlay migrations for existing `shown_order`, hint or event fields, and reuse them.

### Not worth building
- **Dashboard or analytics service:** two SQL queries are enough.
- **Eye tracking or an A/B platform:** there are too few users.
- **Flesch score gate:** easy to satisfy without improving comprehension.
- **LLM as the stand-in novice:** it gives false confidence about human reading.
- **Confirmation prompts on everything:** they cause the fatigue this work is meant to reduce.
- **A new snippet framework:** a small `bun test` covers it.
