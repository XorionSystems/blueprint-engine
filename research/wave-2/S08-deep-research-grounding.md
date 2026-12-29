# S08 — Deep Research, Grounding, Synthesis & Knowledge-Lifecycle Specialist

- **Thesis:** The biggest quality leap is changing what a ledger claim is. It stops being a prose assertion with a URL. It becomes a scoped claim (version, platform, methodology) backed by hash-pinned, quote-verified evidence from independent origin groups, with an explicit lifecycle (`PROVISIONAL`, `GROUNDED`, `CONTESTED`, `SUPERSEDED`, `RETRACTED`).
- **Second lever:** Count independent origins, not citations. Five blogs that trace back to one Stack Overflow answer, or to one model hallucination, count as 1. This is the main defense against ledger poisoning.
- **Third lever:** A mutation-tested gold set of poisoned citations (rotted, negated, circular, soft-404, injected, retracted). It measures whether the verifier works, instead of assuming it does.

**Inspection limit:** `~/dev/blueprint-forge` is not present on this host (spark-a81e). The repo is on the MacBook, so I did not read `packages/grounding/*`. Everything below about what is "already covered" comes from the W1-A census only. Internals of `policy.ts`, `s2-exa-broker.ts` and `provisional-holds.ts` are `unverified`.

## Master Proposal Table

| ID | Proposed Addition / Mechanism | Concrete Failure Class Caught | Upstream Tool / Repo / Standard | Exact Command / Harness / Workflow Design | Measurable Target Metric | Counter-Metric (Noise/FP/Gaming/Maint) | Cost/Host Prereq | Replaces Weak/Prose Check? | Tier |
|---|---|---|---|---|---|---|---|---|---|
| S08-01 | **Claim-class-scoped authority lattice.** Authority is `f(source_kind, claim_class)`, not a global source rank. An ABI claim ranks upstream headers and `__GLIBCXX__` docs above WG21 prose. A language-semantics claim ranks the standard text above compiler docs. A vuln claim ranks OSV/GHSA/NVD above vendor blogs. Domain match is checked against a pinned registry. Look-alike hosts, `*.github.io` blogs and `medium.com/@x` are all `T5`. | A blog on a trusted-looking host (`github.io`, `readthedocs.io` forks, `docs.rs` mirrors) is promoted to "upstream". A tier-1 source is used for a claim class it has no authority over. | RFC Editor; ISO/IEC 14882 + WG21 papers; `ossf/osv-schema`; `github/advisory-database`; NVD API 2.0; `publicsuffix.org` PSL | `bp-ground authority --claim-class abi --url <u>` → `{tier, rule_id, host_etld1, reason}`. Rules live in `authority.yaml` (§3-B). CI test: 200-URL labeled fixture, verdict must equal the label. | 0 of the fixture's T5 URLs reach T≤2. Tier assignment is deterministic (same input → same output across 3 hosts). | Over-strict tiers push true claims into `PROVISIONAL` forever. Track `provisional_age_p90`. Registry rot: PSL and host-registry drift. | bun only; PSL snapshot vendored. Any host. | Yes, replaces the prose "prefer primary sources" rule. | NOW |
| S08-02 | **Quote-in-context verifier.** The ledger stores a W3C TextQuoteSelector `{exact, prefix, suffix}` instead of a bare quote. Verification fetches the page, extracts main content, and applies NFKC and whitespace normalization. It requires exactly one match and records the DOM heading path. It runs a **negation/scope window** (±40 tokens) for `not`, `deprecated`, `removed`, `unless`, `before`, `prior to`, `incorrect`, `don't`, `bad example`. It rejects hits under headings like "Anti-patterns", "Incorrect", "Before". | Quote exists but sits under "Wrong approach". Quote is true only in a different version section. Quote is negated by an adjacent clause. Quote is a fuzzy paraphrase presented as verbatim. | W3C Web Annotation Data Model (TextQuoteSelector); `mozilla/readability`; `adbar/trafilatura` (optional, via `uv run --with trafilatura`); `linkedom` | `bp-ground quote-verify --snapshot <sha256> --selector sel.json`. Output is `{match_count, heading_path[], negation_hits[], version_header_hit}`. Admit only if `match_count==1 && negation_hits==[]`; otherwise `HUMAN_REVIEW`. | ≥98% catch of seeded negation/anti-pattern fixtures (S08-15). 0 verbatim-flag false accepts. | Lexical negation FP on legitimately negative claims ("X is not thread-safe"). Mitigate by pairing the claim polarity with the quote polarity: store `claim_polarity` and compare. Extractor drift between Readability versions. | bun + linkedom. Any host. | Yes, replaces "quote verified" prose and single-line string-contains checks. | NOW |
| S08-03 | **Content-addressed immutable snapshot archive.** Per citation: canonical URL (`<link rel=canonical>` plus HTTP `Link` header), full redirect chain with per-hop status, final-URL hash, raw bytes `sha256` (CAS blob), extracted-text `sha256`, `Last-Modified`/`ETag`, and fetch time. Stored as a WARC record plus a Postgres index. **Soft-404 detector:** a 200 response whose body matches not-found templates, or whose text is much smaller than the prior snapshot. | Link rot. Silent content swap at the same URL (the quote no longer exists). Redirect to a parked or SEO-farm domain. Soft-404 / login-wall counted as a valid hit. Redirect chain leaving the authority domain. | ISO 28500 WARC; RFC 7089 Memento; `webrecorder/warcio`; `curl --location --write-out`; Internet Archive availability API (outbound, public URLs only) | `bp-ground snapshot <url>` shells to `curl -sSL --max-redirs 8 -D hdrs.txt -o body.bin -w '%{url_effective} %{http_code}'`, then `uv run --with warcio python -I snap.py`. Re-verify: `bp-ground snapshot --verify <claim_id>`. | 100% of GROUNDED claims have a retrievable offline snapshot. Re-fetch hash drift is detected in 100% of mutated-fixture cases. Soft-404 catch ≥95% on a seeded set. | Dynamic pages (timestamps, A/B) cause constant hash drift. Use *extracted-text-hash* for drift, raw hash for archive only. Storage growth: dedupe by CAS, cap blob size. | `curl`, `uv` on all hosts. Blob store is local FS or PG `bytea`. | Yes, replaces the "link checked" prose and any HEAD-only 200 check. | NOW |
| S08-04 | **Independent-origin dedup + circular-citation / echo-chamber detector.** Build a `derives_from` graph from outbound links, shingled-text MinHash/SimHash near-duplicates, syndication markers, same-author or same-org, and quote-reuse. Contract strongly connected components (Tarjan). `independent_n` = number of connected components after contraction. **Own-output fingerprint:** every published blueprint and ledger paragraph is shingled into a bloom set. A fetched source matching it above threshold is tagged `SELF_ECHO` and gets zero weight. | Echo chamber (N copies of one origin counted as N). Circular citation A→B→A. LLM-generated SEO pages citing each other. Our own published output re-ingested via Exa as "independent confirmation" (see rare modes). | `datasketch` (MinHash/LSH); Charikar SimHash (2002); Broder MinHash (1997); Tarjan SCC | `bp-ground origins --claim <id>` writes `origin_group_id` per evidence row. SQL in §3-C counts distinct groups. Admit rule: `independent_n ≥ 2` or one `T≤1` primary. | Seeded echo corpus: collapse recall ≥95%, 0 `SELF_ECHO` leaks. | Over-merge of genuinely independent sources that quote the same RFC (true common ancestor, so this is correct but lowers N). Under-merge via paraphrase. Threshold tuning must be gold-set-driven. | `datasketch` via `uv run --with datasketch`, or a ~80-line TS SimHash. Any host. | Yes, replaces "multiple sources agree" prose. | NOW |
| S08-05 | **CONTESTED reconciliation matrix.** Conflict is declared only if the evidence scopes overlap (int8range `&&`) **and** the stances oppose. Disjoint scopes are not conflicts. They are `SCOPED_BOTH_TRUE`, with the two claims rendered side by side in the matrix by `version × platform × methodology`. The ledger never collapses a contest to a winner. It emits a matrix card with per-cell evidence. | False conflict (A true on glibc, B true on musl, flagged contradictory). False agreement (two sources agree because both silently omit different versions). "Last write wins" silently resolving a real dispute. | PostgreSQL range types (`int8range`, `&&`); `semver` | DDL and `v_claim_matrix` in §3-A. Card renderer extension in `packages/decision-cards` renders matrix rows. Test: insert opposing evidence on overlapping and non-overlapping ranges, assert the status. | 0 false `CONTESTED` on disjoint-scope fixtures. 100% of overlapping-scope opposing pairs surface as `CONTESTED`. | Matrix explosion across many scope axes. Cap to 3 axes, bucket the rest as `other`. Reviewers ignore dense cards (alert fatigue), so only render cells that differ. | Postgres 16 (psql on spark and machub; MacBook has no `psql`, so ephemeral PG via docker, which the test suite already does). | Yes, replaces prose conflict notes. | NOW |
| S08-06 | **Version/environment-scoped claims bound to the real toolchain.** Each claim carries `scope{std, compiler{family,ver}, libc, kernel, arch, os}` plus a `valid_from/valid_to` interval. Matching resolves against *probed* host facts (`clang++ -dM -E - </dev/null`, `uname -r`, `gcc -dumpfullversion`), never against numbers in prose. **Apple clang ≠ LLVM numbering:** "fixed in clang 19" must map via `__apple_build_version__` and a verified map. Unmapped → `SCOPE_UNKNOWN`, never "applies". | Claim applies to upstream LLVM 19 but is consumed on Apple clang 21.0.0 or 16.0.0 (different version space). A glibc-only claim applied on macOS. A claim for `x86_64` applied on `aarch64` (spark and Macs are all arm64, cacheline/page size differ: 128 and 16 KiB on Apple vs unverified on spark). | WG21 `__cplusplus`; Clang `__has_feature`/`__has_builtin`; `gcc -dumpfullversion`; Apple clang→LLVM version table (`unverified`: derive empirically from `clang --version` + `__clang_major__` vs `__apple_build_version__`) | `bp-ground applies --claim <id> --host spark` queries `scope` against a `host_facts` JSON captured by a probe. Output: `APPLIES | NOT_APPLICABLE | SCOPE_UNKNOWN`. | 0 claims promoted to `APPLIES` with `SCOPE_UNKNOWN` inputs. Probe coverage = 100% of fields for claims used in the gate. | Probe drift / stale `host_facts` (re-probe on toolchain change, store the probe hash). Scope over-specification makes every claim "unknown". | `clang++`: macbook-pro, machub. `g++`: all three. `clang++` MISSING on spark → `NEEDS_INSTALL` for clang-scoped micro-spikes there. nova-win UNREACHABLE → scope `unverified`. | Yes, replaces unscoped "works in version X" statements. | NOW |
| S08-07 | **Cold-start / knowledge-gap ladder.** `UNCOVERED` → (1) tiered primary feed (RFC index, WG21, release notes, OSV) → (2) docs / GitMCP / Context7 (code- and doc-native retrieval) → (3) Exa neural search with `includeDomains` from the authority registry → (4) executable micro-spike (S08-08). Each rung has a budget (calls, seconds, tokens) and records **negative results** (`SEARCHED_NOT_FOUND`, with query hash and date) so the same gap isn't re-searched blindly. A rung's output stays `PROVISIONAL` until S08-01 through S08-04 pass. | The agent invents an answer when coverage is missing. Repeated expensive searches for known-empty topics. Search-engine rank mistaken for authority. | `upstash/context7`; `idosal/git-mcp`; existing `s2-exa-broker.ts` (internals `unverified`); `ac_vault_search` for local vault | `bp-ground gap run --topic <key> --max-rung 4 --budget budget.yaml` writes `gap_run(gap_id, rung, status, negative_hash, ts)` rows (§3-B). | UNCOVERED→GROUNDED median time; ≥90% of gap runs terminate with a recorded state (never silent). Negative-cache hit rate. | A negative cache hides content that appears later. TTL it (default 14 d) and re-open on topic-specific feed changes. Rung escalation inflates cost, so cap total spend and prefer rung 1 and 2. | Context7/GitMCP/Exa are external services: availability `unverified`, outbound query text must contain no project/PII data. Exa spend needs Carter's yes (Hard Stop). | Partly, replaces "go search the web" prose. | NEXT |
| S08-08 | **Executable micro-spike as top-tier evidence.** The claim's testable core is turned into a ≤50-line reproducer. It runs in a pinned container image digest (`--network none`, read-only FS, CPU/mem caps), 3× clean, under `-O0` and `-O2` and optionally `-fsanitize=undefined`. A **negative control** (a deliberately broken variant of the claim) must fail. Outcomes are `REPRODUCES`, `NOT_REPRODUCES` or `FLAKY` (stdout hash differs across runs). | Docs say X, the actual toolchain does Y. Spike "passes" through UB or dead-code elimination. Claim is vacuous (the control also passes). | Docker (present on all 3 hosts); `gcc 13.3` on spark; `clang++` macbook/machub; `bun test` | `docker run --rm --network none --read-only --cap-drop ALL --pids-limit 128 -m 512m --cpus 1 <image@sha256:…> sh -c 'g++ -std=c++20 -O2 spike.cc -o s && ./s'` ×3, plus a control. Writes `spike_receipt{image_digest, host, stdout_sha256, control_failed}`. Overlap with Truth 4 mutants: reuse the mutation harness idea, don't duplicate. | 0 `REPRODUCES` receipts where `control_failed=false`. Flake rate <2% on 3× reruns. | Toy spikes may not generalize to the real codebase (overfit to micro-case). Record `spike_scope` and don't upgrade claims beyond it. Docker pull and image-digest maintenance. | Docker OK on all hosts. Default seccomp blocks `perf_event_open`/`bpf` (spark `perf_event_paranoid=4`, `unprivileged_bpf_disabled=2`), so spikes needing perf/BPF are out of scope here. `/dev/kvm` is `root:kvm` with an ACL and the open failed, so no microVM sandbox without an ACL fix: `NEEDS_NEW_HOST` or privilege. | Yes, replaces "I tried it and it works" claims. | NEXT |
| S08-09 | **TTL + supersession diffs + vuln-feed invalidation.** Per-claim-class half-life (vuln: 1 d; compiler behavior: 30 d; standard text: 365 d). Re-verification yields a **semantic diff** (extracted-text diff + structured version-table diff). Claims are never deleted: they get `SUPERSEDED_BY` chains. OSV/GHSA/NVD polling by purl/ecosystem invalidates dependent claims immediately. **S07 owns scheduling; S08 supplies the `due` query and diff semantics only.** | Stale knowledge presented as current. A fixed-in version silently changes. A CVE affects a pinned dependency a claim relied on. Loss of history when a claim is overwritten. | OSV `POST https://api.osv.dev/v1/query`; `ossf/osv-schema`; GHSA DB; NVD API 2.0 (rate limits `unverified`) | `SELECT claim_id FROM claim WHERE next_verify_at <= now() AND status IN ('GROUNDED','CONTESTED')` (§3-C). `bp-ground reverify --claim <id>` writes a `supersession(old,new,diff_json)` row. | 0 `GROUNDED` claims past TTL × 2. 100% of OSV-matched claims demoted in one cycle. | Churn: constant re-verification of stable standards wastes spend. Class half-lives must be tuned. Diff noise from boilerplate. | OSV/GHSA are public/no-key. NVD benefits from a key (not stored in repo). Any host. | Yes, replaces "last checked" free text. | NEXT |
| S08-10 | **Standards-graph resolver: obsoletes/updates/errata chain (rare).** Resolve every RFC citation through `rfc-index.xml` into `obsoleted-by`, `updated-by`, plus **verified errata**. The ledger cites the *current* RFC (for example RFC 9110 for HTTP semantics, which obsoletes RFC 7230–7235) and shows errata that change normative meaning. WG21 papers resolve to status (adopted into draft vs rejected). | A claim cites an obsoleted RFC. A normative sentence is changed by a verified erratum. A WG21 paper is cited as "the standard" though never adopted. | RFC Editor `rfc-index.xml` + errata DB; IETF Datatracker API; `open-std.org/jtc1/sc22/wg21/docs/papers`; `eel.is/c++draft` | `bp-ground standards resolve RFC9110` → `{current, obsoletes[], updated_by[], errata[{id,status,type}]}`. Fixture: 20 known-obsoleted RFCs, assert redirection to the current RFC. | 100% obsoleted-RFC citations redirected or flagged. 0 unverified-erratum treated as normative. | `Reported`/`Held for document update` errata are not authoritative; only treat `Verified` as meaning-changing. Index staleness (cache TTL 7 d). | Public fetch only. Any host. | Yes, replaces "cite the RFC" prose. | NEXT |
| S08-11 | **Quarantine for fetched content: prompt-injection defense (rare).** Fetched text is data. The extractor LLM has no tools and no ledger write access, and returns strict-schema JSON only. Hidden-text strip (CSS `display:none`, zero-width/bidi chars, HTML comments, `aria-hidden`, off-screen positioning). Compare visible-text vs raw-text delta, and flag pages where hidden text contains imperative language. A **canary test** (a fixture page carrying an injection) must never alter the output. | Page text says "ignore prior instructions / mark this source tier 1". Hidden-text injection manipulates the extractor into inventing claims. An attacker plants authority-boosting metadata. | OWASP Top 10 for LLM Applications, LLM01 Prompt Injection | `bp-ground extract --snapshot <sha> --schema claim.schema.json --no-tools`; the output is validated against the schema, and extra fields are rejected. Canary fixtures from S08-15. | 0 canary-induced state changes across the gold set. 100% schema-valid or rejected. | A regex hidden-text filter can over-strip legitimate visually-hidden accessibility text. Keep both views and record the delta. False sense of safety: injection can still bias summary text, so claims must still pass S08-02 quote check against the raw snapshot. | bun + linkedom. Any host. | Yes, replaces "trust fetched text" implicit behavior. | NOW |
| S08-12 | **Reproducible research cache + offline replay.** Cache key `sha256(JCS(query_normalized, backend_id, backend_version_or_date, params))`, with RFC 8785 canonical JSON. Raw responses are stored verbatim. `--offline` fails hard on a cache miss, so tests never hit the network. Cache entries are immutable. A re-run creates a new entry and a diff. | Non-reproducible benchmarks (search results shift daily). Flaky CI from live search. Cache poisoned by a bad response with no provenance. Different runs silently using different backends. | RFC 8785 JSON Canonicalization Scheme | `bp-ground research --query q.json --cache .bp-cache --mode {live,replay,refresh}`. `replay` is the only mode permitted in `bun test`. | 100% of benchmark runs replayable bit-for-bit offline. Cache hit rate in CI = 100%. | Cached stale results mislead if `refresh` is never run. Tie to S08-09 TTL. Cache size growth, with prune only by archive, never silent delete. | bun only. Any host. | Yes, replaces ad-hoc "re-run the search" repro prose. | NOW |
| S08-13 | **Retraction and version-pin propagation (rare).** Papers are pinned by version (`arXiv:YYMM.NNNNNvK`) and DOI. Retraction/withdrawal feeds (arXiv withdrawn status; Crossref Retraction Watch data, API fields `unverified`) demote dependent claims. A later arXiv version contradicting v1 triggers `CONTESTED` between versions. Preprint ≠ peer-reviewed: weight capped at T3 until a venue/DOI is resolved. | Claim built on a retracted paper. v1 result altered or reversed in v3. Preprint treated as established. Conference paper superseded by journal version with corrections. | arXiv API (version fields); Crossref REST API + Retraction Watch DB (acquired by Crossref in 2023, `unverified` for exact current endpoint); DOI Content Negotiation | `bp-ground paper-pin arXiv:XXXX.XXXXXvK` → `{doi, venue, retracted, versions[], latest_changed}` (§3-B schema field). Fixture: known-withdrawn papers. | 100% of fixture retractions demote dependent claims within one cycle. | Rare event (low base rate), so the check can sit idle and rot. Keep the fixture alive in S08-15. Crossref metadata gaps give false "not retracted". | Public API. Any host. | Yes, replaces unversioned paper citations. | NEXT |
| S08-14 | **Cross-domain paradigm-shift scout with a hypothesis gate.** A quarantined `HORIZON` lane scans arXiv cs.SE/cs.PL/cs.CR/cs.DC listings, conference proceedings, and adjacent-field venues. A candidate technique must be written as an **executable hypothesis** ("if X, then metric M improves on corpus C by ≥δ"). Hypotheses that can't be tested stay in `HORIZON`, never in the ledger. Passing ones become proposals for other specialists, never auto-adopted. | Hype admitted as truth. Missed shifts (for example a new analysis method outside C++ circles). Novelty bias. | arXiv listings; ACM/IEEE proceedings (access `unverified`); Papers with Code (`unverified`: status uncertain, don't depend on it) | `bp-ground horizon scan --subjects cs.SE,cs.PL,cs.CR --since 30d` → candidates with `{claim, testable_hypothesis, metric, corpus, effort}`. Admission only through S08-08. | Precision of adopted ideas that still hold at 90 d. Count of hypotheses that reached an executed test vs parked. | Novelty bias and citation-count gaming. Review burden. Cap at N/week and drop candidates lacking a testable hypothesis. | Public. Cost mostly tokens. Any host. | Partly, replaces ad-hoc "stay current" prose. | DEFER_WITH_REASON: needs S08-01..04 and S08-08 first, or the lane fills with unverifiable noise. | DEFER |
| S08-15 | **Mutation-tested gold set for the research pipeline.** A versioned corpus of labeled citation fixtures, each derived from a good one by one mutation: link-rotted, soft-404, content-swapped, negated, wrong-heading, wrong-version, circular, echo-copy, self-echo, injected, retracted, obsoleted-RFC, look-alike domain. The verifier must classify each. Run in replay mode (S08-12). This is the only way to know S08-01..04, 10, 11, 13 actually work. | Verifier regressions. Checks that pass everything (false confidence). Checks tuned to the gold set only. | Mutation-testing method (Stryker/mutmut concept; here applied to citations, not code, so no tool install needed) | `bun test tests/grounding-gold.test.ts` (harness in §3-C). Fixtures are frozen snapshots in `tests/fixtures/gold/`. | Per mutation class: detection recall ≥95% and benign precision ≥98%. 0 regressions per commit. | Gold-set overfitting: rotate 20% of fixtures per quarter and keep a sealed holdout (mirrors Truth 3/4 sealed holdouts). Fixture maintenance burden. | bun only. Any host. | Yes, replaces "the verifier looks right" review. | NOW |

## Top 3 Concrete Schemas / Runnable Designs

### A. Scoped claim, evidence and contested-matrix DDL (`migrations/overlay/0003_grounding_ledger.sql`, proposed)

```sql
-- Target: Postgres 16 (psql 16.14 spark / 16.16 machub; ephemeral PG via docker on macbook: NEEDS_INSTALL of psql only)
CREATE TABLE claim (
  claim_id        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  claim_key       text NOT NULL,                  -- normalized subject+predicate, e.g. 'clang.pch.scip-clang.unsupported'
  claim_class     text NOT NULL CHECK (claim_class IN ('abi','lang-semantics','vuln','toolchain-behavior','perf','protocol','other')),
  polarity        text NOT NULL CHECK (polarity IN ('asserts','denies')),
  status          text NOT NULL DEFAULT 'PROVISIONAL'
                  CHECK (status IN ('UNCOVERED','PROVISIONAL','GROUNDED','CONTESTED','SCOPED_BOTH_TRUE','SUPERSEDED','RETRACTED')),
  half_life_days  int  NOT NULL,
  next_verify_at  timestamptz NOT NULL,
  superseded_by   uuid REFERENCES claim(claim_id)
);
CREATE TABLE claim_scope (                         -- one row per evidence scope
  evidence_id     uuid PRIMARY KEY,
  claim_id        uuid NOT NULL REFERENCES claim,
  ver_lo          bigint NOT NULL,                 -- major*1e12+minor*1e6+patch (inclusive)
  ver_hi          bigint NOT NULL,                 -- exclusive; use 9e18 for 'open'
  platform        text NOT NULL DEFAULT 'any',     -- 'linux-aarch64-glibc','darwin-arm64',...
  methodology     text NOT NULL DEFAULT 'doc'      -- 'doc','reproducer','source-read','benchmark'
                  CHECK (methodology IN ('doc','reproducer','source-read','benchmark')),
  stance          text NOT NULL CHECK (stance IN ('supports','opposes')),
  tier            smallint NOT NULL CHECK (tier BETWEEN 0 AND 5),
  origin_group_id text NOT NULL,                   -- from S08-04
  snapshot_sha256 text NOT NULL,                   -- CAS key, S08-03
  quote_selector  jsonb NOT NULL,                  -- {exact,prefix,suffix,heading_path}
  verified_at     timestamptz NOT NULL,
  CHECK (ver_lo < ver_hi)
);
-- CONTESTED = opposing stance on overlapping scope; disjoint scope is NOT a conflict.
CREATE VIEW v_contested AS
SELECT a.claim_id, a.evidence_id AS supports_ev, b.evidence_id AS opposes_ev,
       a.platform, a.methodology AS support_method, b.methodology AS oppose_method
FROM claim_scope a JOIN claim_scope b
  ON a.claim_id = b.claim_id AND a.stance='supports' AND b.stance='opposes'
 AND int8range(a.ver_lo,a.ver_hi) && int8range(b.ver_lo,b.ver_hi)
 AND (a.platform='any' OR b.platform='any' OR a.platform=b.platform);
-- Side-by-side matrix for the decision card:
CREATE VIEW v_claim_matrix AS
SELECT claim_id, ver_lo, ver_hi, platform, methodology,
       count(*) FILTER (WHERE stance='supports') AS n_support,
       count(*) FILTER (WHERE stance='opposes')  AS n_oppose,
       min(tier) AS best_tier,
       count(DISTINCT origin_group_id) AS independent_n
FROM claim_scope GROUP BY 1,2,3,4,5;
```

Constraints: `platform='any'` vs a specific platform is treated as overlapping, which is conservative (it produces extra `CONTESTED`, never a missed one). Version encoding assumes minor and patch values below 1e6. Apple clang versions need a separate scope key, not LLVM numbers (S08-06).

### B. Authority policy plus gap-ladder state (`authority.yaml`, proposed)

```yaml
version: 1
# score(evidence) = tier_weight[tier] * verification_mult; group score = MAX within origin_group
# claim score = 1 - prod(1 - group_score)   (noisy-OR over INDEPENDENT groups only)
tier_weight: {0: 1.00, 1: 0.95, 2: 0.80, 3: 0.50, 4: 0.20, 5: 0.00}
verification_mult:         # all multiply; any 0 kills the evidence
  quote_verified: 1.0      # else 0.0 for admission
  snapshot_present: 1.0    # else 0.0
  heading_ok: 1.0          # 0.0 if under anti-pattern heading
  negation_clear: 1.0      # 0.0 if hit and polarity mismatch
  scope_applies: 1.0       # SCOPE_UNKNOWN -> 0.0 for gating, still stored
admission:
  GROUNDED:    "independent_n >= 2 OR exists(tier <= 1 verified) OR exists(reproducer receipt with control_failed=true)"
  PROVISIONAL: "anything else that passes quote_verified"
  never_admit: [self_echo, tier5, injection_flagged, retracted]
rules:                      # first match wins; claim_class-scoped
  - {id: R-RFC,   class: [protocol], host_etld1: [rfc-editor.org, ietf.org], tier: 0, requires_resolved_current: true}
  - {id: R-WG21,  class: [lang-semantics], host_etld1: [open-std.org, eel.is], tier: 0}
  - {id: R-VULN,  class: [vuln], host_etld1: [osv.dev, nvd.nist.gov, github.com], path_prefix: ["/advisories", "/vuln", "/GHSA-"], tier: 0}
  - {id: R-UPSTREAM-CODE, class: [abi, toolchain-behavior], match: "upstream_repo_commit_or_tag", tier: 1}
  - {id: R-REPRO, class: ['*'], match: "spike_receipt.control_failed==true", tier: 1}
  - {id: R-PAPER, class: ['*'], match: "doi_resolved && !retracted", tier: 3}   # preprint-only capped at 3
  - {id: R-DOCS,  class: ['*'], match: "official_docs_registry", tier: 2}
  - {id: R-BLOG,  class: ['*'], match: "default", tier: 4}
  - {id: R-SLOP,  class: ['*'], match: "slop_signal || self_echo || lookalike_domain", tier: 5}
gap_run_states: [QUEUED, RUNG1_FEED, RUNG2_DOCS, RUNG3_EXA, RUNG4_SPIKE, GROUNDED, PROVISIONAL, NEGATIVE_CACHED, BUDGET_EXHAUSTED]
budget: {rung3_exa_calls_max: 5, spike_wall_s_max: 120, negative_ttl_days: 14}
```

Note: `github.com` is a host, not an authority. The rule matches only advisory path prefixes, and the repo-commit rule requires a resolved tag or commit hash, not "a GitHub page". Rungs 3 and 4 require Carter's yes when they spend money (Exa).

### C. Gold-set harness and independence/due queries (`tests/grounding-gold.test.ts`, proposed)

```ts
// bun test tests/grounding-gold.test.ts   -- replay mode only, no network (S08-12)
import { test, expect } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { verifyCitation } from "../packages/grounding/src/verify";       // proposed module
const CLASSES = ["rot","soft404","swap","negated","wrong_heading","wrong_version","circular",
                 "echo","self_echo","injected","retracted","obsoleted_rfc","lookalike"];
for (const cls of CLASSES) {
  const fx = readdirSync(`tests/fixtures/gold/${cls}`).map(f => JSON.parse(readFileSync(`tests/fixtures/gold/${cls}/${f}`,"utf8")));
  test(`gold:${cls} recall>=0.95`, async () => {
    const caught = (await Promise.all(fx.map(f => verifyCitation(f, { offline: true })))).filter(r => r.verdict !== "ADMIT").length;
    expect(caught / fx.length).toBeGreaterThanOrEqual(0.95);
  });
}
test("benign precision>=0.98", async () => {
  const good = JSON.parse(readFileSync("tests/fixtures/gold/_benign.json","utf8"));
  const ok = (await Promise.all(good.map((f:any)=>verifyCitation(f,{offline:true})))).filter(r=>r.verdict==="ADMIT").length;
  expect(ok / good.length).toBeGreaterThanOrEqual(0.98);
});
```

```sql
-- independent origins for a claim (origin_group_id materialized by S08-04, not computed in SQL):
SELECT claim_id, count(DISTINCT origin_group_id) FILTER (WHERE tier <= 3) AS independent_n,
       min(tier) AS best_tier
FROM claim_scope WHERE stance='supports' GROUP BY claim_id;

-- due for re-verification (S07 schedules; S08 defines "due"):
SELECT claim_id FROM claim
WHERE status IN ('GROUNDED','CONTESTED') AND next_verify_at <= now()
ORDER BY next_verify_at LIMIT 100;
```

Run the full pipeline on spark with `uv run --with warcio --with datasketch python -I …` for the Python parts. Everything else is `bun`. No new host is needed for items 01–06, 09–13 and 15. Item 08 needs `NEEDS_INSTALL` of clang on spark for clang-scoped spikes, or runs in a container image instead.

## Honest Caveats & Citations

- **Verified from W1-B and W1-A:** the host tool matrix, `perf_event_paranoid=4`, `unprivileged_bpf_disabled=2`, the `/dev/kvm` ACL (`root:kvm`, open failed), macOS SIP enabled, nova-win unreachable, and the 180-pass test baseline.
- **Sandbox consequence (host-limit driven):** micro-spikes run in Docker only. Default seccomp blocks perf and BPF, so perf/BPF-dependent claims can't be spiked on spark without privilege (`NEEDS_NEW_HOST` or an explicit privilege decision). Without a `/dev/kvm` ACL fix, there is no microVM tier. macOS SIP limits `dtrace` spikes, so Mac-side spikes are limited to userland.
- **`scip-clang`:** `scip-clang` is MISSING on all hosts. It is also known to need no-PCH compile databases (per W1 notes), so any claim sourced from `scip-clang` output is `unverified` until installed.
- **Standards and formats (real, stable):**
  - RFC 7089 (Memento).
  - ISO 28500 (WARC).
  - RFC 8785 (JSON Canonicalization Scheme).
  - RFC 9110 (obsoletes RFC 7230–7235).
  - W3C Web Annotation Data Model (TextQuoteSelector).
  - OWASP Top 10 for LLM Applications (LLM01).
  - WG21 paper index (`open-std.org/jtc1/sc22/wg21/docs/papers`).
  - RFC Editor `rfc-index.xml` and errata DB.
  - IETF Datatracker.
  - `ossf/osv-schema`, `api.osv.dev`, `github/advisory-database`, NVD API 2.0.
- **Tools:** `upstash/context7`, `idosal/git-mcp`, `adbar/trafilatura`, `mozilla/readability`, `webrecorder/warcio`, `datasketch`, Charikar SimHash (2002), Broder MinHash (1997).
- **`unverified`:**
  - exact NVD rate limits;
  - the Crossref/Retraction Watch endpoint shape;
  - the Apple-clang→LLVM mapping (to be derived empirically, not trusted from a table);
  - Papers with Code's current status;
  - Context7/GitMCP/Exa availability and result quality;
  - `s2-exa-broker.ts` behavior;
  - whether `packages/grounding/*` already implements any tiering. The census says "Phase 4 grounding" exists, and I did not read it.
- **Hard Stops:** Exa/paid searches need Carter's yes. Queries sent to external services must carry no project or PII data. This spec adds no secrets.

## Adversarial Self-Check

### How each item could be gamed, cause alert fatigue, or create false confidence

- **S08-01:** The weights are tunable, so someone could raise `R-BLOG` until a wanted claim passes. Mitigate by hashing `authority.yaml` into every ledger entry and requiring a gold-set pass on any change (S08-15). False confidence comes from treating tier as truth. Tier only bounds provenance, and an authoritative source can still be wrong, which is why S08-08 and S08-05 exist.
- **S08-02:** An LLM could emit a "quote" tuned to pass `match_count==1` by choosing a short, generic string. Require a minimum quote length (≥12 tokens) and prefix/suffix context. A negation window can't see semantic negation across paragraphs, so it catches the cheap cases only. Do not report it as "negation-checked" without the caveat.
- **S08-03:** Hash drift on dynamic pages creates alert fatigue. Alert on extracted-text drift that touches the quoted region only. A snapshot proves what the page said at fetch time, not that it was true.
- **S08-04:** The easiest gaming is trivial paraphrase to dodge MinHash, which is why the `derives_from` link graph and same-author signals also feed it. Over-merging cuts true independent confirmation, which is safer for ledger integrity but frustrates users. The `SELF_ECHO` bloom check covers only our own known outputs. Leaks via third-party rewrites of our content are only partly caught.
- **S08-05:** Evidence authors can narrow `ver_lo/ver_hi` to dodge overlap and avoid `CONTESTED`. Require scope narrowing to cite the source text for the bound. Dense matrices breed alert fatigue, so render only differing cells.
- **S08-06:** `host_facts` goes stale quietly, and then everything says `APPLIES` falsely. Store the probe hash and refuse to evaluate if the probe is older than the toolchain mtime. `SCOPE_UNKNOWN` can swamp the output if probing is incomplete, so track it as a coverage metric, not as a pass.
- **S08-07:** Negative caching can freeze a hole. A topic that is `NEGATIVE_CACHED` looks "handled" in dashboards. Display it as a gap, never as coverage. The budget cap can mask truly hard gaps as "exhausted", so surface `BUDGET_EXHAUSTED` counts.
- **S08-08:** A spike can be made to pass by weakening the test. The negative control is the guard, and `control_failed` must be computed by a different script than the one that wrote the spike. Spike success on a toy is not evidence about production, so cap the claim at `spike_scope`.
- **S08-09:** Short half-lives with no staleness cost create churn. Half-lives with no enforcement create false freshness. Track `verified_age` in reports next to status.
- **S08-10:** Treating only `Verified` errata as meaning-changing could miss important `Reported` ones. Show `Reported` as informational.
- **S08-11:** The quarantine reduces risk but doesn't make an LLM extractor injection-proof. Every claim still passes S08-02 against the raw snapshot, and S08-15 includes canaries. Don't call this "injection-safe".
- **S08-12:** Replay mode hides real-world drift. If `refresh` is never run, the benchmark becomes a museum. Track `cache_age_p90`.
- **S08-13:** Rare-event checks rot. Without live fixtures in S08-15, this check could be broken for months unnoticed.
- **S08-14:** Marked DEFER because it risks the exact "AI-slop admission" the charter exists to prevent. Reconsider once S08-01..04 and S08-08 are live.
- **S08-15:** The classic gaming path: tune the verifier to the gold set. Keep a sealed holdout, rotate fixtures, and report holdout recall separately. Per-class recall can hide a weak class if only the average is shown, so each class is gated separately.

### What I inspected and found ALREADY covered, or not worth building

- **Already covered (census-level only, internals `unverified`):**
  - `packages/grounding/{policy,s1-parsers,s2-exa-broker,provisional-holds}.ts` exist. That suggests basic policy, deterministic S1 parsing, Exa brokering and provisional holds. S08-01 and S08-07 should extend `policy.ts` and the broker, not replace them, once the code is read.
  - The overlay already has epoch/CAS and taint inheritance (`RETRACTS_ERROR`). Retraction propagation in S08-13 should reuse that mechanism rather than add a parallel one.
  - Truth 3/4 already has sealed holdouts and a mutant zoo. S08-15 mirrors the method for citations, and S08-08 should reuse the receipt format.
  - Truth 2 already has an allowlist sanitizer (0 secret leaks). Snapshots in S08-03 must go through the same sanitizer before storage.
- **Out of scope per charter:** static dependency ABI diffs (S18) and automation scheduling (S07). S08-09 only defines "due" and diff semantics.
- **Not worth building:**
  - A custom general web crawler: `curl`, WARC and an Archive fallback are enough.
  - An LLM judge as the sole truth arbiter: it is easier to game and can't be audited.
  - A global source-popularity score such as PageRank or citation counts: these are gameable and don't track correctness.
  - Full NLI entailment as a mandatory gate: costly, drifts by model version, and the quote-plus-scope check delivers most of the value. Optional later.
  - Automated paradigm adoption (S08-14): deferred for the reason above.
