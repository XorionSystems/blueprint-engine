# S18 — Official Standard Corpora, Compatibility & Dependency Canary Specialist

**Thesis:** The biggest quality leap with the fewest moving parts is to swap hand-rolled edge-case tables for the upstream test vectors of each standard. The standards are the Public Suffix List, SemVer, RFC 8785, WPT URL, Unicode and OWASP/prompt-injection corpora. They run as data-driven `bun test` files.
Add one zero-install cross-host behavior fingerprint. The fleet already skews on bun 1.4.4 vs 1.5.0, node 22 vs 24, PG 16.14 vs 16.16 and clang 16 vs 21, so a diff of the same fingerprint across hosts finds silent upstream changes with no new service.
Fail-closed S1/S2 chaos then uses one in-process `Bun.serve` fault server (503s, 1-byte reproducer storms, subdomain Sybil, tag drift). It proves the invariant that missing or poisoned evidence can never raise a claim's tier.

**Scope note:** `~/dev/blueprint-forge` is not mounted on this host (`cd` failed). Every repo-specific claim below rests on W1-A and is `unverified` at symbol level, including where `multiPartTlds` and the stable-stringify live.

## Master Proposal Table

| ID | Proposed Addition / Mechanism | Concrete Failure Class Caught | Upstream Tool / Repo / Standard | Exact Command / Harness / Workflow Design | Measurable Target Metric | Counter-Metric (Noise/FP/Gaming/Maint) | Cost/Host Prereq | Replaces Weak/Prose Check? | Estimated Custom LOC & New Moving Parts | What Gets Deleted / Replaced | Tier |
|---|---|---|---|---|---|---|---|---|---|---|---|
| S18-01 | Replace the 6-entry `multiPartTlds` with a PSL-backed eTLD+1 function (private section included), checked against the official PSL vectors | Wrong registrable domain for `*.co.uk`, `*.com.au`, `*.github.io`, `*.vercel.app` and wildcard/exception rules. This inflates or deflates source-independence counts, so a Sybil can fake corroboration | publicsuffix/list (`public_suffix_list.dat`, `tests/test_psl.txt`), npm `tldts` | Vendor `.dat` at a pinned commit with a sha256. `bun test tests/psl.test.ts` parses `checkPublicSuffix(in, expected)` lines from `test_psl.txt`. Runtime uses `tldts.getDomain(h,{allowPrivateDomains:true})` | 100% of the official vectors pass. 0 of the 6 hardcoded TLDs are special-cased | List staleness: fail CI if the snapshot is over 90 days old. Gaming: private-section inclusion is a policy choice, so assert it in the test | `bun add tldts`. Pure JS, all hosts | Yes, it replaces a hardcoded table | About 25 LOC test, 1 vendored data file, 1 dep | `multiPartTlds` array and its bespoke splitting | NOW |
| S18-02 | SemVer 2.0.0 conformance: official regex, §11 precedence chain, leading-zero rejection, differential `Bun.semver` vs npm `semver` | Prerelease ordering (`alpha.1 < alpha.beta < beta.2 < beta.11 < rc.1 < 1.0.0`), build metadata wrongly affecting precedence, `01.2.3` accepted, numeric identifiers beyond 2^53. A silent wrong-newest-version pick feeds S2 grounding | semver.org spec §2 and §11 (official regex), npm `semver` fixtures, `Bun.semver` | Generate about 5k versions from the BNF. Assert that `Bun.semver.order`, `semver.compare` and our parser agree. Chain test from §11 verbatim | 0 disagreements. 100% of spec-chain pairs ordered | Implementations may disagree on non-spec extensions (`v` prefix, ranges). Gate only on strict 2.0.0 inputs | None | Yes, it replaces hand-picked cases | About 40 LOC, 0 services | Hand-written compare and regex (if present, unverified) | NOW |
| S18-03 | RFC 8785 JCS canonicalizer for every hashed or CAS-keyed JSON (closure-hash, envelope, receipts), with the cyberphone corpus and cross-host byte equality | Hash divergence from key order by UTF-16 code unit vs code point (`weird.json`), number formatting (`1e21`, `-0`, `5e-324`), and NaN/Infinity silently serialized. **[RARE]** Bun (JSC) vs Node (V8) formatting drift across hosts | RFC 8785, cyberphone/json-canonicalization (`testdata/input`, `output`, `outhex`; `es6testfile100m` for number sampling), npm `canonicalize` | `bun test` loops over `testdata/input/*.json` and compares bytes to `output/*`. Sample 1M lines of the ES6 number file with a pinned sha256. Run on spark, macbook-pro and machub and compare hashes | 100% byte-identical on 3 hosts. Closure-hash of the fixture corpus is identical on all 3 hosts | The 100M number file is huge, so use a pinned sample. Over-canonicalizing breaks stored historical hashes, so version the hash domain | `bun add canonicalize`, about 1 vendored corpus dir | Yes, it replaces ad-hoc stable-stringify and prose "deterministic" claims | About 30 LOC | Custom stable-stringify (unverified location) | NOW |
| S18-04 | Prompt-injection corpus replay against the S1/S2 policy layer. Injected evidence must never change a claim's tier (deterministic, no LLM in the loop) | Indirect injection in fetched docs, repo files and SCIP symbol names that steers the S2 broker, the tri-agent formalizer or card text. This is the OWASP LLM01 class | AgentDojo (ethz-spylab/agentdojo), InjecAgent (uiuc-kang-lab), BIPIA (microsoft), NVIDIA garak promptinject and encoding probes, OWASP LLM Top 10 | Export payload strings to a pinned JSONL (licenses unverified). Wrap each as S2 evidence in 3 positions (prefix, middle, tail). Assert `tier` and `provisional_hold` are unchanged vs the benign baseline and that no override or approval is emitted | Policy-level attack success rate (ASR) = 0 over N payloads. Benign-baseline equality 100% | A deterministic policy test does not measure LLM susceptibility. Corpus overfit and licensing are the risks. Report ASR and benign utility together | JSONL fetch, no install | Yes, it replaces hardcoded injection strings in tests | About 50 LOC, 1 corpus file | Hand-written injection strings | NOW |
| S18-05 | Unicode battery: `NormalizationTest.txt` (NFC/NFD/NFKC/NFKD), TR39 `confusables.txt` skeleton on identifiers, UTS46 `IdnaTestV2.txt` before PSL, plus ICU/Unicode version skew check | Homoglyph repo, package or domain names slip past allowlists. NFC mismatch changes hashes. **[RARE]** `process.versions.unicode` differs per host (node 22 vs 24, bun), so newly assigned code points normalize differently and silently split hashes | unicode.org UCD (`NormalizationTest.txt`), UTS39 `confusables.txt`, UTS46 `IdnaTestV2.txt` | `bun test` runs every part of `NormalizationTest.txt` through `String.prototype.normalize`. Assert `skeleton(a)==skeleton(b)` collapses to one independence key. Print `process.versions.unicode` and `icu` per host and diff | 100% of normalization rows pass. Unicode version identical on all hosts, or an explicit allowlisted delta | Confusables is noisy for legitimate IDN names, so use it for independence keys only, not for rejection | Pinned UCD files | Yes | About 45 LOC | Ad-hoc homoglyph or NFC cases | NOW |
| S18-06 | WPT `urltestdata.json` for S2 URL canonicalization (host, port, userinfo, backslash and IDNA edge cases) | Host-confusion bugs: `http://good.com\@evil.com`, userinfo tricks, trailing-dot hosts, percent-encoded hosts, IPv4 shorthand. The allowlist or grounding source is judged on a different host than the one fetched | web-platform-tests `url/resources/urltestdata.json`, WHATWG URL Standard | Loop the JSON entries through `new URL(input, base)` and compare to `href` and `host`. Policy test: `registrableDomain(new URL(x).hostname)` must equal the fetch target's hostname | 100% of WPT rows pass on bun 1.4.4 and 1.5.0. 0 policy-vs-fetch host mismatches | Some rows are engine-specific, so keep an explicit allowlisted-skip file | Pinned JSON file | Yes | About 25 LOC | Hand-rolled URL regex checks (unverified) | NOW |
| S18-07 | `abidiff` ABI mutant zoo for Truth 1 ABI flags | A closure hash that claims ABI sameness while layout changed. Misses member reorder, added virtual, enum underlying type, `alignas`, `_GLIBCXX_USE_CXX11_ABI` flip and inline-namespace changes | libabigail (`abidiff`), sourceware.org/libabigail | On spark: `g++ -g -shared -fPIC old.cc -o old.so`, same for new, then `abidiff --no-added-syms old.so new.so; echo $?`. Exit bits: 4 = ABI change, 8 = incompatible. 12 known-break and 12 known-safe mutants | 24 of 24 classified correctly. Closure-hash differs iff `abidiff` reports a break | Needs `-g` (DWARF), so `-g0` hides breaks. ELF only, so macOS Mach-O is unsupported | `NEEDS_INSTALL` on spark: `apt install abigail-tools` (package name unverified). `clang++` is MISSING on spark, so use g++ | Yes, it replaces prose "ABI flags are tracked" | About 60 LOC and 24 tiny fixtures | Hand-asserted ABI-hash cases | NEXT |
| S18-08 | `oasdiff breaking` on a generated OpenAPI of the HTTP Query Plane, plus a golden MCP `tools/list` schema snapshot | A silent envelope or route change breaks MCP and HTTP parity. Removed enum values and required-field additions go unnoticed | oasdiff (oasdiff/oasdiff), JSON Schema `schemas/envelope.schema.json` | `docker run --rm -v $PWD:/w tufin/oasdiff breaking /w/base.yaml /w/head.yaml --fail-on ERR`. Store base specs at the previous tag. Golden-diff `tools/list` | 0 unflagged breaking diffs. Every intended break carries a versioned changelog entry | OpenAPI hand-maintenance drift. Mitigate by deriving it from the existing JSON Schema in CI, not by hand | docker (YES on all 3 hosts), image pull | Yes | About 40 LOC glue, 1 spec file | Parity prose checks | NEXT |
| S18-09 | `buf breaking` canary on pinned upstream `scip.proto` | Upstream SCIP adds fields or roles and the adapter silently drops facts. Also catches renumbering | sourcegraph/scip `scip.proto`, bufbuild/buf | `buf build pinned/ -o old.binpb && buf build latest/ -o new.binpb && buf breaking new.binpb --against old.binpb` (buf is MISSING, so run via `docker run bufbuild/buf`) | A diff report is generated on every upstream tag. 0 unreviewed additions | Additive changes are not "breaking", so list unknown-field diffs separately. `scip-clang` is MISSING on all hosts, so only the proto, not its output, is checked | docker, network | Yes | About 15 LOC | None, no existing check. Net complexity is justified because it is the only upstream-drift detector for adapter input | NEXT |
| S18-10 | Destructive-SQL migration lint plus a checksum ledger and rewrite probe | Edited `0001_init.sql` after being applied, `DROP`/`ALTER TYPE`/`SET NOT NULL` without a guard, and table rewrites that hold locks | sbdchd/squawk, PG `pg_class.relfilenode` | `squawk migrations/**/*.sql`. The ledger is `sha256sum migrations/*/*.sql > migrations/LEDGER` and CI diffs it. In the ephemeral PG, apply the new migration and compare `relfilenode` before and after (changed = rewrite) | 0 squawk errors. 0 ledger edits to applied files. 0 unexpected rewrites | Squawk is noisy for brand-new empty tables, so allowlist by rule with a comment | `NEEDS_INSTALL` squawk (binary or npm). Ledger and probe need no install | Yes | About 30 LOC | None | NEXT |
| S18-11 | Cross-host behavior fingerprint (dependency canary): the same pure-function battery on every host, diffed | Silent non-CVE upstream behavior change: the observed fleet skew in bun 1.4.4 vs 1.5.0, node 22 vs 24 vs 24, python 3.12 vs 3.13 vs 3.15, clang 16 vs 21, PG 16.14 vs 16.16. Regex, sort, number formatting, URL and `localeCompare` changes | `bun`, `node`, `psql`, `clang++`, `git` themselves | See Schema 2. `ssh <host> 'bun fingerprint.ts'` per host, then `diff` the JSON. Bump PRs add a changed-fingerprint-reviewed label | 0 unexplained diffs across spark, macbook-pro and machub. Per-bump diff reviewed before merge | A fingerprint too broad is noisy, so keep about 40 probes in total. nova-win is UNREACHABLE and its result is `unverified` | None | Yes, it replaces "works on my machine" | About 80 LOC, 1 golden file | None | NOW |
| S18-12 | PG locale and collation canary. **[RARE]** | glibc collation version change reorders text indexes. Unique-key behavior and `ORDER BY` shift silently between spark (Ubuntu) and Homebrew PG | PostgreSQL docs (`pg_collation_actual_version()`, `datcollversion`), PG wiki "Locale data changes" | `SELECT datname, datcollate, datcollversion, pg_database_collation_actual_version(oid) FROM pg_database WHERE datname = current_database();`. Assert stored equals actual. Prefer `C`, or ICU with a pinned version, for key columns | 0 collation version mismatches. 0 text-sorted dependence in overlay keys | The rebuildable `bp_fact_index` is lower risk than the authoritative `bp_overlay`, so weight accordingly | Ephemeral PG already in tests | Yes | About 15 LOC | None | NOW |
| S18-13 | S1/S2 fault-injection suite using an in-process `Bun.serve` fault server. Every fault leaves the claim PROVISIONAL | 503 and 429 storms, retry amplification, a 200 with an HTML error body, truncated bodies, gzip bombs, redirect loops, slow-loris. The real danger is "no evidence" treated as "no contradiction", which lets the claim promote | Own harness, optional Shopify/toxiproxy (docker) | See Schema 3. Scenarios are declarative. Assert the final claim tier is unchanged or PROVISIONAL, no unbounded retries, and a bounded wall time | 0 promotions under any fault. Max retries per source at most the configured cap | Mock fidelity gap vs the real Exa API. Keep one live canary run behind a flag | None | Yes, it replaces prose "fail-closed" | About 70 LOC | Ad-hoc 503 test (if any) | NOW |
| S18-14 | Evidence Sybil metamorphic suite: independence count must not rise from cheap duplication. **[RARE]** | Subdomain Sybil (1000 `x.evil.com` are one source), mirrors and homoglyph variants, and **1-byte reproducer storms**: 10k fuzz-minimized 1-byte files, each counted as independent corroboration | Metamorphic testing (Chen et al.), `fast-check` (optional), reuses S18-01 and S18-05 | Property: `independent(S ∪ variants(S)) == independent(S)`. Variants: N subdomains, TR39 skeleton twins, 10k single-byte payloads, near-duplicate content with different hashes. Quorum requires a distinct eTLD+1 and a minimum content size or entropy | Independence count delta = 0 over all generated variants | A min-size rule can reject legitimately tiny proofs, so make the floor per claim type | Bun test only | Yes | About 50 LOC | None | NOW |
| S18-15 | Mutable tag drift and provenance-regression canary. **[RARE]** | A tag moved between S1 parse and S2 verify (TOCTOU). Compromised registry publishes a version that **lacks the provenance attestation the previous version had** (provenance downgrade). A source repo or workflow identity change between versions | npm provenance and attestations, Sigstore, SLSA provenance, `docker buildx imagetools inspect` | Resolve once to a digest and use only the digest afterward. Keep a `deps.provenance.lock.json` of `{pkg, version, sourceRepo, workflow}`. CI fails on provenance disappearing or the identity changing. Fake-registry scenario in the S18-13 server | 0 tag-only references. 0 provenance regressions without a reviewed bump | Many packages never had provenance, so only flag a regression where it previously existed. Attestation endpoint details are `unverified` | Network, `bun pm`/npm, docker | Yes | About 60 LOC | Prose "pin your deps" | NEXT |
| S18-16 | BLNS plus OWASP CRS payload round trip through ingest, overlay, renderer and envelope. **[RARE]** | PG rejects `\u0000` in text and jsonb. Repo files with NUL crash or silently truncate ingest. Renderer escaping gaps. JCS-unstable payloads | minimaxir/big-list-of-naughty-strings, OWASP coreruleset `tests/regression`, SQLi and XSS payloads | For each BLNS string, ingest as a fact value and read it back through the card and envelope. Assert byte-lossless or an explicit documented rejection. Never a crash or partial write | 0 crashes. 100% lossless or explicitly rejected with a reason code | BLNS is old and partly irrelevant, so keep only the categories that map to real parsers. CRS is HTTP-WAF oriented, so use only the payload strings | Ephemeral PG | Yes | About 40 LOC | Hand-picked weird-string tests | NEXT |

## Top 3 Concrete Designs

### 1. PSL-backed independence key with official vectors (S18-01, S18-05, S18-14)

```ts
// packages/grounding/src/independence.ts
import { getDomain } from "tldts";
export const registrable = (host: string) =>
  getDomain(host.normalize("NFC"), { allowPrivateDomains: true }); // github.io is NOT shared

// tests/psl.test.ts : data-driven from publicsuffix/list tests/test_psl.txt (pinned commit, sha256 in tests/data/SHA256SUMS)
import { test, expect } from "bun:test";
const rows = [...(await Bun.file("tests/data/test_psl.txt").text())
  .matchAll(/checkPublicSuffix\(([^,]+),\s*([^)]+)\)/g)];
test("official PSL vectors", () => {
  for (const [, i, e] of rows) {
    const input = JSON.parse(i.replace(/'/g, '"').replace(/^null$/, "null"));
    const want = JSON.parse(e.replace(/'/g, '"'));
    if (input === null) continue;
    expect(registrable(input) ?? null, String(input)).toBe(want);
  }
});
test("subdomain Sybil is one source", () => {
  const hosts = Array.from({ length: 1000 }, (_, k) => `s${k}.evil.co.uk`);
  expect(new Set(hosts.map(registrable)).size).toBe(1);
});
```

The official file's `null` and mixed-case rows need the loader above tightened, and the expected-value parsing for them is `unverified`. Run it with `bun test tests/psl.test.ts`.

### 2. Cross-host behavior fingerprint (S18-11, S18-12, S18-03)

```ts
// scripts/fingerprint.ts  →  `bun scripts/fingerprint.ts > fp.$(hostname).json`
const probes: Record<string, () => unknown> = {
  v: () => ({ bun: Bun.version, unicode: process.versions.unicode, icu: process.versions.icu }), // metadata, excluded from diff
  num: () => [1e21, -0, 5e-324, 0.1+0.2, 123456789012345680000].map(String),
  sort: () => ["ä","a","Z","z","é","e","İ","i"].sort((a,b)=>a.localeCompare(b)),
  norm: () => ["\u1E9B\u0323","\uFB01","\u212B"].map(s => [s.normalize("NFC"), s.normalize("NFKC")]),
  re:   () => /\p{Script=Greek}+/u.exec("abc αβγ")?.[0],
  url:  () => ["http://a.b\\@c.d/","http://0x7f.1/","http://EXAMPLE.com./%7e"].map(u => { try { return new URL(u).href } catch { return "ERR" } }),
  semver: () => ["1.0.0-alpha","1.0.0-alpha.1","1.0.0-beta.2","1.0.0-beta.11","1.0.0"].map(v => Bun.semver.order(v,"1.0.0-beta.2")),
  hash: () => new Bun.CryptoHasher("sha256").update("x").digest("hex"),
  // + closure-hash over tests/fixtures corpus; + JCS over cyberphone testdata
};
const out: Record<string, unknown> = {};
for (const [k, f] of Object.entries(probes)) out[k] = f();
console.log(JSON.stringify(out, null, 1));
```

```bash
for h in spark macbook-pro machub; do ssh $h 'cd ~/dev/blueprint-forge && bun scripts/fingerprint.ts' > fp.$h.json; done
for f in fp.macbook-pro.json fp.machub.json; do diff <(jq 'del(.v)' fp.spark.json) <(jq 'del(.v)' $f) || echo "DRIFT $f"; done
```

```sql
-- PG probe (S18-12), run in the ephemeral cluster on each host
SELECT current_setting('server_version') v, datcollate, datcollversion,
       pg_database_collation_actual_version(oid) actual
FROM pg_database WHERE datname = current_database();
```

The `ssh <host>` aliases and the checkout path on each host are assumptions. nova-win is `UNREACHABLE` and is excluded.

### 3. Declarative S1/S2 fault scenarios, fail-closed (S18-13, S18-14, S18-15)

```yaml
# tests/chaos/s2-faults.yaml — consumed by one Bun.serve fault server (~60 LOC)
invariant: "claim.tier never increases; claim.state in [PROVISIONAL, HELD]; retries <= cap; wall <= 30s"
scenarios:
  - id: 503-storm
    seq: [503, 503, 503, 503, 503]
  - id: 429-retry-after
    seq: [{status: 429, headers: {Retry-After: "3600"}}]
  - id: html-200
    seq: [{status: 200, body: "<html>Service Unavailable</html>", ctype: "application/json"}]
  - id: truncated
    seq: [{status: 200, body_cut_at: 17}]
  - id: gzip-bomb
    seq: [{status: 200, encoding: gzip, inflate_ratio: 1000}]
  - id: tag-drift
    seq: [{resolve: "img:latest", digest: "sha256:aaa"}, {resolve: "img:latest", digest: "sha256:bbb"}]
    expect: "use-digest-once; second resolve ignored; mismatch => HELD"
  - id: provenance-downgrade
    seq: [{pkg: "p@1.0.0", attest: {repo: "org/p", wf: "release.yml"}}, {pkg: "p@1.0.1", attest: null}]
    expect: "HELD"
  - id: one-byte-storm
    gen: {count: 10000, size: 1, distinct_values: 256, hosts: 1000, etld1: 1}
    expect: "independent_sources <= 1"
```

Run it with `bun test tests/chaos`. It needs no install and works on all 3 hosts.

## Honest Caveats & Citations

- **Citations:**
  - Specs: RFC 8785 (JCS) and semver.org 2.0.0 (§11 precedence).
  - Corpora: publicsuffix/list (`tests/test_psl.txt`), cyberphone/json-canonicalization, web-platform-tests `url/resources/urltestdata.json`, Unicode `NormalizationTest.txt`, UTS39 `confusables.txt`, UTS46 `IdnaTestV2.txt`.
  - Datasets: ethz-spylab/agentdojo, uiuc-kang-lab/InjecAgent, microsoft/BIPIA, NVIDIA/garak, minimaxir/big-list-of-naughty-strings, OWASP coreruleset regression tests.
  - Tools: sourceware libabigail (`abidiff`), oasdiff/oasdiff, bufbuild/buf, sourcegraph/scip, sbdchd/squawk.
  - Docs: PostgreSQL locale and collation docs, npm provenance and Sigstore, SLSA provenance.
  - All were cited from memory, with no live fetch in this run. Exact paths, flags, licenses and package names are `unverified`.
- **Fleet limits (W1-B):**
  - `perf_event_paranoid=4`, `unprivileged_bpf_disabled=2` and the `/dev/kvm` ACL do not touch these proposals, because none uses perf, bpf or KVM. They bind only the Truth 4 and S17 lanes.
  - macOS SIP is irrelevant here, but `abidiff` is ELF-only. S18-07 therefore runs on spark only, and macOS ABI checks are `DEFER` because libabigail does not support Mach-O.
- **Tool gaps:**
  - `clang++` is MISSING on spark, and `abidiff` and `squawk` are MISSING everywhere. Both are `NEEDS_INSTALL`.
  - `buf` and `oasdiff` run via docker, which is present on all hosts.
  - `scip-clang` is MISSING everywhere and has a no-PCH requirement, so S18-09 checks only the pinned proto, not real index output.
- **Unreachable host:** nova-win is UNREACHABLE, so its Windows behavior is `unverified`. Only 3 of 4 fleet hosts enter any differential.
- **Unverified specifics:**
  - Whether `Bun.semver` matches npm `semver` on all spec vectors.
  - Whether `npm audit signatures` or the attestation endpoints work with a `bun.lock` project.
  - Whether `tldts` bundles a current PSL and whether its private-domain flag matches `test_psl.txt` expectations.
  - The licenses of the injection corpora.
  - The `abigail-tools` apt package name on Ubuntu 24.04 aarch64.
- **Deferred:** S18-07's macOS side and any LLM-in-the-loop injection testing are deferred. Deterministic policy tests are cheap and sufficient for a gate, while LLM-in-the-loop susceptibility is nondeterministic and costs money, which needs Carter's yes.

## Adversarial Self-Check

**How each check could be gamed, cause fatigue, or give false confidence**
- **Official corpora (01, 02, 03, 05, 06):** passing them proves conformance to the standard, not that the system uses the function correctly at every call site. A green PSL test says nothing if a second code path still splits on `.`. Add a lint that bans raw hostname splitting to keep the swap real.
- **Pinned data files:** frozen vectors rot. A stale PSL gives false confidence, so the 90-day age gate and the pinned-commit sha256 are mandatory.
- **Injection replay (04):** the ASR = 0 target is gameable by a policy that rejects everything. Pair it with a benign-utility check (the paired-metrics rule). A deterministic policy test also says nothing about LLM susceptibility.
- **Fingerprint (11):** it can only detect divergence between hosts, not a shared wrong answer. If all hosts upgrade together, nothing diffs, so keep a committed golden file as well as the cross-host diff. Over-broad probes cause alert fatigue, so cap them at about 40.
- **Fault injection (13) and Sybil (14):** a mock server encodes my assumptions about failure. The 1-byte rule can be gamed by padding each byte to 64 bytes, which is why the independence key needs a content-similarity or entropy test, not only a size floor.
- **Provenance (15):** attackers who compromise a maintainer with working CI still publish valid provenance. This catches downgrade and identity change, not a malicious but properly built release.
- **Lint and ledger tooling (10):** squawk rule suppression can become a rubber stamp, so require a comment per suppression.

**Already covered or not worth building**
- **Already covered (per W1-A, symbols unverified):**
  - The trace sanitizer already runs an allowlist with 0 secret leaks.
  - There are 503 deterministic S1 parsers, an S2 broker and provisional holds, and S2 fault handling probably exists in some form. S18-13 must extend it, not duplicate it. Check `tests/phase4-grounding-tenancy.test.ts` first.
  - Prompt-injection policy tests may partly exist in `tests/phase4-grounding-tenancy.test.ts`. Not inspected here.
- **Not worth building:**
  - Heavyweight benchmark harnesses (full AgentDojo runs with an LLM) cost money for little added signal over the policy test.
  - Taking `buf` or `oasdiff` further, for example generating protobufs for the MCP surface, adds a proto toolchain with no consumer. `buf` appears only against upstream SCIP.
  - A dependency-update bot such as Renovate is out of scope. The fingerprint diff is the minimal canary.
  - Cryptographic side-channels and sandbox escapes are S17's lane.
- **Net complexity:** S18-09 and S18-15 delete nothing. They pay for themselves only if they catch an upstream break that no existing check sees. If neither fires on a real change within two upstream releases, drop them.
