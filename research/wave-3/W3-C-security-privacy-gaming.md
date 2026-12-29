# W3-C — Security, Privacy & Anti-Gaming Red-Team Critic

> **Mission:** Wave 3 adversarial audit of BOTH the live v5 codebase in `blueprint-forge` AND the 25 Wave 2 specialist proposals (`S01`–`S25`).
> **Scope:** Read-only inspection of live source, migrations, schemas, benchmarks, tests, and Wave 2 reports inside `blueprint-forge`. Every claim about live code cites exact `path:line` observed directly. Zero secrets or PII appear in this report.

## Executive Verdict

`blueprint-forge` v5 has a strong architectural spine (separate overlay/fact DBs, deterministic S1 parsers, `_prefix`-first envelopes, `UNION`-deduped PG taint sweeps, and SCRAM-SHA-256 tenant role provisioning), **but it is NOT yet safe to point at untrusted repositories, untrusted databases, multi-tenant clusters, or autonomous self-healing loops.**

Direct inspection of live v5 source uncovered **9 `[P0]` ship-blocking vulnerabilities** (including arbitrary code execution during repo/C++ ingest, host file exfiltration via relative `#include` and transitive headers, silent zero-column schema corruption via `information_schema.columns`, overlay lease-expiry and `DISPUTED`/`PROVISIONAL_HOLD` bypasses via re-ingest, missing `Origin` checks and infinitely replayable/forgeable override credentials, Trojan-Source bidi/ANSI spoofing and unbound Decision Card approvals, SSRF/Sybil bypasses in grounding, a broken regex in the trace sanitizer that skips every quoted secret/JSON credential, and a **zero-execution hardcoded benchmark** claiming v5 beats all baselines) plus **6 `[P1]`** and **2 `[P2]`** live gaps.

Auditing the Wave 2 meta-systems (`S01`–`S25`) further exposed **critical second-order vulnerabilities inside the proposed testing, observability, research, governance, and self-healing designs themselves**—including a direct security regression in `S18-01` (`allowPrivateDomains: true` enabling free-account Sybil attacks), `strace` credential capture via CLI argv, `Ratchet-Relax:` self-authored gate bypasses in `S20-01`, poison-pill attempt resets in `S07-04`, and permanent secret/PII entombment under `S25-12`/`S25-13`.

---

## 1. Verified Live v5 Vulnerabilities (`[P0]` / `[P1]` / `[P2]`)

### Summary Matrix (Live Code Findings)

| ID | Sev | Component | Exact `path:line` | Vulnerability Class |
| --- | --- | --- | --- | --- |
| **V-01** | `[P0]` | Truth 1 Clang / SCIP | `forge/truth1-static/scip-clang-adapter.ts:132-227, 302, 383-409, 573-624` | Compiler RCE (denylist argv, basename-only binary check) + 5-way host-file `#include`/`#embed` confinement bypass |
| **V-02** | `[P0]` | Repo & Codebase Intake | `packages/ingest/src/repo-intake.ts:50-58, 104-125`; `codebase-intake.ts:155, 177` | Untrusted `go list`/`tsc` worktree execution & egress; un-neutralized `.git/config` & `refs/replace/*` forgery; symlink/case-sensitive secret skips |
| **V-03** | `[P0]` | Postgres Schema Intake | `packages/ingest/src/db-intake.ts:24` | `information_schema.columns` privilege filtering silently returns 0 columns under least-privilege roles |
| **V-04** | `[P0]` | Overlay State & Leases | `packages/overlay/src/pg-store.ts:105, 135-149, 283-317`; `store.ts:75, 121-182`; `0001_init.sql:35-51` | Lease-expiry bypass via re-ingest; silent `DISPUTED`/`PROVISIONAL_HOLD` resurrection; frozen `now()` lease check; manual-only post-restore epoch rotation |
| **V-05** | `[P0]` | Query Plane HTTP/MCP | `packages/query-plane/src/server.ts:71-162`; `mcp.ts:18, 201-263`; `tests/gauntlet/security-adversarial.test.ts:127` | Missing `Origin` check (MCP CSRF); replayable static override secret with forgeable `actor_id`; unawaited audit sink; **vacuous security test assertion** |
| **V-06** | `[P0]` | Decision Cards & Pauses | `packages/decision-cards/src/card.ts:57-107`; `renderer.ts:5-120`; `pg-store.ts:570-659`; `0001_init.sql:118-151` | Trojan Source bidi/ANSI visual spoofing; missing `render_sha256` & option/downside/independent-family binding at approval |
| **V-07** | `[P0]` | Grounding SSRF & Sybil | `packages/grounding/src/s2-exa-broker.ts:71-95`; `policy.ts:122-156` | IPv4-mapped IPv6 / `0.0.0.0` / CGNAT / `localhost.` SSRF bypasses; 6-entry `multiPartTlds` + port/punycode Sybil `PAUSE_CONSUMERS` DoS |
| **V-08** | `[P0]` | Trace & Schema Redaction | `forge/truth2-traces/sanitizer.ts:50-52, 66, 97`; `adapters.ts:169`; `db-intake.ts:24-30, 128-137` | Regex fails on ALL quoted keys/values (`password="..."`, JSON `"secret": "..."`); pre-scrub truncation in sanitizer adapter; unredacted DDL definitions |
| **V-09** | `[P0]` | Quality Benchmark & Self-Mutation | `benchmarks/run_quality_benchmark.ts:52-163`; `tests/benchmark.test.ts:1-18`; `tests/gauntlet/property-and-self-mutation.test.ts:185-196` | **Zero-execution hardcoded benchmark theater** awarding v5 100% win rates without running code; self-mutation tests stub lambdas instead of real source |
| **V-10** | `[P1]` | DB-per-Tenant Isolation | `packages/tenancy/src/db-per-tenant.ts:100-149` | `template1` left open to `PUBLIC CONNECT`; non-alnum DBs skipped; zero role connection/disk quotas; no `pg_hba`/post-restore ACL invariant |
| **V-11** | `[P1]` | Overlay Concurrency & Audit | `packages/overlay/src/pg-store.ts:156-164, 319-330`; `0001_init.sql:43-51, 134-151` | Torn 4-query `READ COMMITTED` reads in `getNode`; silent drop of FK edges to missing parents; mutable `bp_overlay_events`/`decision_receipts` |
| **V-12** | `[P1]` | DB Intake Consistency & SQLite | `packages/ingest/src/db-intake.ts:55-64, 89-101, 121-147` | Torn `READ COMMITTED` PG snapshots; missing `search_path`/timeouts/latent-state checks; SQLite missing `trusted_schema=OFF`, txn, & withdrawn-suffix bypass |
| **V-13** | `[P1]` | Grounding Policy & S1 Parsers | `packages/grounding/src/provisional-holds.ts:11-16`; `policy.ts:28-50, 185-218`; `s1-parsers.ts:183, 219-243` | Unauthenticated regex human check; cross-tenant `FetchTicketLimiter` DoS; unpatched 0-days indistinguishable from withdrawn advisories; self-asserted `provenance.verified` |
| **V-14** | `[P1]` | Envelope Size & `bp-ingest` Schema | `packages/query-plane/src/envelope.ts:62-92`; `mcp.ts:414, 570`; `packages/ingest/src/cli.ts:130-139` | Uncapped `_prefix`/`handles` pushing Layer-1 risks past truncation; raw-byte UTF-8 slice corruption & schema violations in `bp-ingest` |
| **V-15** | `[P1]` | Fact-Index DoS & Strace Gaps | `packages/fact-index/src/pg-fact-index.ts:96, 133`; `forge/truth2-traces/adapters.ts:62-124` | Exponential `UNION ALL` diamond-graph DoS in `semanticBlastRadius`; `ingestStraceLog` blind to `execve`, sensitive `openat`, and UDP `sendto` |
| **V-16** | `[P2]` | Query Plane Parsing & `which()` | `packages/query-plane/src/server.ts:53, 131`; `mcp.ts:535, 552`; `codebase-intake.ts:58` | Non-fatal UTF-8 decoding; unbounded JSON nesting depth; echoed unbounded `protocolVersion`; shell-interpolated `which()` |
| **V-17** | `[P2]` | Closure Hash Completeness | `forge/truth1-static/closure-hash.ts:199-238, 348, 363, 390-455` | Unsafe flags hashed instead of rejected; `#embed`/digraph missed; line-splice line-number shift; zero negative-dependency tracking |

---

### Detailed `[P0]` Live Findings

#### V-01 `[P0]` — Compiler Sandbox RCE & 5-Way Host-File Confinement Bypass
- **Location:** `forge/truth1-static/scip-clang-adapter.ts:116-247, 290-314, 383-409, 573-628`
- **Verified Mechanics:**
  1. **Denylist-only `compile_commands.json` pass-through (`lines 132-227`):** `stripPch` only strips PCH flags and pushes every unrecognized flag verbatim (`out.push(a)` at `line 226`)—including `-fplugin=...`, `-Xclang -load`, `-Xclang -plugin`, `--config`, `-B`, untrusted `arguments[0]`, and absolutized `@rspfile` (`lines 208-211`)—straight into the `compile_commands.json` passed to `runScipClang` (`line 302`).
  2. **Basename-only compiler validation (`lines 383-388`):** `isAllowedClangBinary` checks only `basename(bin.trim())` against `/^clang(\+\+)?(-(1[6-9]|2[0-9]))?$/`, allowing execution of any attacker-writable path named `clang++`.
  3. **Five confinement bypasses in `hasUnsafeHostPathDirective` (`lines 390-409`) and `extractWithClang` (`lines 573-624`):**
     - Relative `#include` traversal is completely unchecked (`if (isAbsolute(target))` at `line 395` ignores relative paths for `#include`/`#include_next`/`#import`, checking relative resolution only for `#embed` at `line 401`).
     - `extractWithClang` (`lines 573-589`) scans only the top-level `file`, never transitive headers included by that TU.
     - Macro-indirected `#include MACRO`, backslash-newline splicing, and C++ digraphs (`%:include`) evade the line-anchored regex (`line 392`).
     - `extractWithClang` returns up to 4,000 bytes of compiler stderr (`line 623`), which prints offending lines of arbitrary included host files (e.g., keys or config files) in syntax-error diagnostics.
     - Resolved `transitive_headers` from `clang++ -MM` (`line 624`) and `opts.includeDirs` (`line 593`) are never verified via `realpath` against `projectRoot` + pinned SDK roots.
- **Minimal Fix:**
  - Replace denylist filtering in `stripPch` with a strict compiler argv **allowlist** (`-I`, `-isystem`, `-iquote`, `-D`, `-U`, `-std=`, `-target`, `-m*`, reviewed ABI `-f*`), rejecting `-fplugin`, `-Xclang -load/-plugin`, `--config`, `-B`, and unexpanded `@rspfile` with `UNSAFE_COMPILE_FLAG`.
  - Pin `clang` to a resolved executable inside trusted system directories (never `basename`-only).
  - Run Clang inside a network-disabled read-only container/sandbox mounting only `projectRoot` and pinned SDK headers; after `-MM`, `realpath`-verify every entry in `transitive_headers` against `[projectRoot, ...allowedSysroots]` before returning AST or diagnostics, and strip file content excerpts from error diagnostics.

#### V-02 `[P0]` — Untrusted Repo Execution (`go list` / `tsc`), Dirty-Worktree Leakage, & Git Replace-Ref Forgery
- **Location:** `packages/ingest/src/repo-intake.ts:50-58, 104-125`; `packages/ingest/src/codebase-intake.ts:155, 177`
- **Verified Mechanics:**
  1. **`go list` RCE & network egress (`codebase-intake.ts:177`):** Spawns `go list -json ./...` directly in untrusted `repoRoot` with inherited env—no `GOTOOLCHAIN=local`, `GOPROXY=off`, `GONOSUMDB=*`, `CGO_ENABLED=0`, or `-mod=readonly`. A hostile `go.mod` with a `toolchain` directive or external module reference triggers network fetches, remote toolchain downloads, or cgo/tool invocation.
  2. **Dirty-worktree execution (`codebase-intake.ts:155, 177`):** Both `tsc --noEmit --listFilesOnly` and `go list` execute against the live filesystem worktree `repoRoot` (violating `repo-intake.ts`'s committed-blob-only invariant), allowing untracked files or `tsconfig.json` `extends` traversal outside the commit.
  3. **Un-neutralized Git execution (`repo-intake.ts:52-58, 104-110`):** `git()` runs with default config and replace-objects enabled. A hostile repo containing `refs/replace/<oid>` silently substitutes blob/tree contents during `ls-tree` and `cat-file --batch` without changing `commit_sha`; `.git/objects/info/alternates` or a `.git` gitdir file can redirect reads outside `repoRoot`; and repo-local `.git/config` is parsed without `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_NO_REPLACE_OBJECTS=1`, `-c core.fsmonitor=false`, `-c core.hooksPath=/dev/null`, `-c core.alternateRefsCommand=`.
  4. **Symlinks & case-sensitive secret filter (`repo-intake.ts:50, 119-125`):** Mode `120000` (symlinks) is not excluded—its target path string is indexed as source content and materialized into `tmp` by `codebase-intake.ts:108`. `SECRET_PATH` (`line 50`) lacks `/i` (allowing `.ENV`, `ID_RSA`, `cert.PEM`) and misses `.npmrc`, `.netrc`, `credentials.json`, `.aws/credentials`, and Git LFS pointers.
- **Minimal Fix:**
  - Isolate untrusted Git intake by fetching/reading objects into a fresh bare repo (`git init --bare --template=`) with `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_NO_REPLACE_OBJECTS=1`, `GIT_TERMINAL_PROMPT=0`, `-c core.fsmonitor=false`, `-c core.hooksPath=/dev/null`, `-c protocol.ext.allow=never`, `-c transfer.fsckObjects=true`.
  - Exclude mode `120000` (symlinks) and LFS pointers in `repo-intake.ts`; make `SECRET_PATH` case-insensitive and expand credential filenames.
  - Run `tsc` and `go list` only against a materialized committed-blob temp dir inside a `--network none` sandbox with `GOTOOLCHAIN=local GOPROXY=off GONOSUMDB=* CGO_ENABLED=0` and `-mod=readonly`, verifying `tsconfig.json` `extends` stays within `tmp`.

#### V-03 `[P0]` — Privilege-Filtered `information_schema.columns` Causes Silent Zero-Column Schema Corruption
- **Location:** `packages/ingest/src/db-intake.ts:24`
- **Verified Mechanics:**
  - `PG_INTROSPECTION_QUERIES.tables` (`line 23`) reads `pg_catalog.pg_class` (unfiltered by row privileges), whereas `PG_INTROSPECTION_QUERIES.columns` (`line 24`) reads `information_schema.columns`.
  - In PostgreSQL 16, `information_schema.columns` silently filters out every column for which the connected role lacks `SELECT`/`INSERT`/`UPDATE`/`REFERENCES` privilege or ownership.
  - When `bp-ingest` connects with the recommended least-privilege metadata-only role (no table `SELECT`, upholding the zero-row firewall), `ingestPostgresSchema` succeeds cleanly with all tables present and **0 columns**, producing a corrupted `schema_sha256` and causing downstream diffing to interpret every column as deleted.
- **Minimal Fix:** Replace `information_schema.columns` at `db-intake.ts:24` with `pg_catalog.pg_attribute` joined to `pg_catalog.pg_class`, `pg_catalog.pg_namespace`, `pg_catalog.pg_type`, and `pg_catalog.pg_attrdef` (`WHERE a.attnum > 0 AND NOT a.attisdropped`). Add a regression test running `ingestPostgresSchema` as a zero-`SELECT` role and asserting exact column parity with the table owner.

#### V-04 `[P0]` — Overlay Lease-Expiry Bypass, Trust-State Resurrection, Frozen `now()`, & Post-Restore Epoch Reuse
- **Location:** `packages/overlay/src/pg-store.ts:104-122, 135-149, 198, 283-318`; `packages/overlay/src/store.ts:75, 121-182`; `migrations/overlay/0001_init.sql:35-51`
- **Verified Mechanics:**
  1. **Lease-expiry bypass via re-ingest (`pg-store.ts:135-140, 316`; `store.ts:75, 153-157`):** When a node's verification lease expires, `getEffectiveStateTx` returns `LEASE_EXPIRED_UNVERIFIED`. If the node is re-ingested with any new `dep_closure_sha` and `closure_complete: true`, `pg-store.ts:316` executes `DELETE FROM verification_leases WHERE logical_node_id = ... AND dep_closure_sha <> ...`, reducing `totalLeases` to `0`. On the next read, `if ((totalLeases[0]?.cnt ?? 0) === 0) return node.state;` (`line 138`) returns **`FRESH`**—bypassing verification lease enforcement completely!
  2. **Silent resurrection of `DISPUTED`, `PROVISIONAL_HOLD`, and `STALE` (`pg-store.ts:283-313`; `store.ts:121-182`):** `pg-store.ts:283` blocks re-ingest ONLY for `RETRACTED_NO_REPLACEMENT`. Re-ingesting a node in `DISPUTED`, `PROVISIONAL_HOLD`, or `STALE` overwrites `state = 'FRESH'`, clears `valid_to = NULL`, and wipes `taint_flags` (`lines 307-311`) with zero human dismissal or S1 resolution. Meanwhile, in-memory `store.ts:121-182` (the only store currently wired to `HybridRetriever` and `createQueryPlaneServer`) does **not even block `RETRACTED_NO_REPLACEMENT`**, nor does it taint reverse dependents on content change!
  3. **Frozen `now()` lease check (`pg-store.ts:144, 198`):** PostgreSQL's `now()` is frozen at transaction start (`transaction_timestamp()`). A `commitWithCrossPlaneCas` or `resolveApprovalPause` transaction that blocks waiting on `overlay_epoch FOR UPDATE` until past `expires_at` still evaluates `now() >= expires_at` as `false` and commits against an expired lease.
  4. **Unenforced post-restore epoch rotation (`pg-store.ts:105`; `0001_init.sql:35-51`):** `rotateEpoch()` is a manual helper with no restore/timeline enforcement. Restoring a backup rewinds `logical_seq` under the same `overlay_epoch_uuid`; once new commits advance `logical_seq` back to a pre-restore number, stale cached CAS tokens match `(overlay_epoch_uuid, logical_seq)` and commit onto divergent history.
- **Minimal Fix:**
  - Replace `now() >= expires_at` with `clock_timestamp() >= expires_at` at `pg-store.ts:144, 198` (and add a long-txn blocked-on-lock test).
  - Never delete the fact that a node requires a lease: add a `requires_lease boolean` column (or retain a tombstone/require `state = 'LEASE_EXPIRED_UNVERIFIED'` on re-ingest of any previously leased node until a fresh matching lease is attached).
  - Block `ingestNode` from clearing `DISPUTED`, `PROVISIONAL_HOLD`, or `RETRACTED_NO_REPLACEMENT` without an explicit audited resolution transition (mirroring in `store.ts`, or retiring `store.ts` from production paths in favor of `PgOverlayStore`).
  - Persist `pg_timeline_id` / `db_oid` in `overlay_epoch`; refuse queries/writes on mismatch until `rotateEpoch()` runs with `ALLOW_CONNECTIONS = false` during restore, and key `bp_overlay_events` on `(overlay_epoch_uuid, event_seq)`.

#### V-05 `[P0]` — Loopback Server Missing `Origin` Defense, Replayable/Forgeable Override Credentials, & Vacuous Security Assertion
- **Location:** `packages/query-plane/src/server.ts:71-162`; `packages/query-plane/src/mcp.ts:18, 201-263`; `tests/gauntlet/security-adversarial.test.ts:127`
- **Verified Mechanics:**
  1. **Zero `Origin` validation (`server.ts:71-162`):** `server.ts` enforces loopback `Host` (`line 77`) and `application/json` on `POST` (`lines 125, 139`), but never inspects `Origin`. Malicious web pages in the developer's browser can trigger cross-origin simple `GET` requests to `/v1/contracts/*`, `/v1/blast-radius/*`, and `/v1/handles`, and MCP Streamable HTTP requires rejecting untrusted/non-loopback `Origin` headers (including `Origin: null`) with `403`.
  2. **Replayable static override credential with spoofable identity (`mcp.ts:201-219`; `server.ts:24-33`):** `overrideSecret` is a static shared bearer token compared via SHA-256 + `timingSafeEqual` (`line 208`), with **zero cryptographic binding** to `node_id`, `overlay_epoch_uuid`, `actor_id`, `reason_code`, or `expires_at_ms`, and **zero single-use nonce**. Anyone who captures `overrideSecret` (from logs, headers, or memory) can replay it indefinitely against ANY fail-closed `R3` contract across epoch rotations while forging `X-Override-Actor: carter` in the audit trail.
  3. **Unawaited audit sink (`mcp.ts:36, 254`):** `deps.audit` is typed as synchronous `void` and never awaited. If wired to an async Postgres audit writer, a failed/rejected audit write does not block serving the overridden contract, violating the contract comment at `mcp.ts:36`.
  4. **Vacuous existing security test (`tests/gauntlet/security-adversarial.test.ts:127`):** Checks `auditLog.filter((e) => e.granted === true).length === 0`, whereas `OverrideAuditEvent` (`mcp.ts:18`) uses `kind: "GRANTED" | "REJECTED"`—so `e.granted` is ALWAYS `undefined`, causing the assertion to pass vacuously even if spoofed overrides were granted.
- **Minimal Fix:**
  - Reject any request with a present `Origin` header not strictly matching `^https?://(127\.0\.0\.1|localhost|\[::1\])(:\d{1,5})?$` (including `Origin: null`) with `403 FORBIDDEN_ORIGIN`, and verify `Host` port matches the listening port.
  - Replace static `overrideSecret` comparison with HMAC-SHA256 tokens signing `canonical(key_id, method, path, node_id, overlay_epoch_uuid, reason_code, expires_at_ms, nonce)`, deriving `actor_id` exclusively from server-side `key_id` registry (never from `X-Override-Actor`), recording `nonce` as a Postgres PK (rejecting replays), and making `deps.audit` `async` and `await`ed before returning `200`.
  - Fix `security-adversarial.test.ts:127` to assert `e.kind === "GRANTED"` and add a negative mutant confirming a valid override produces `kind === "GRANTED"`.

#### V-06 `[P0]` — Decision Card Bidi/ANSI Spoofing & Unbound Approval Pauses
- **Location:** `packages/decision-cards/src/card.ts:28-107`; `renderer.ts:3-120`; `packages/overlay/src/pg-store.ts:570-659`; `migrations/overlay/0001_init.sql:118-151`
- **Verified Mechanics:**
  1. **Zero Bidi / ANSI / Zero-Width Sanitization (`card.ts`, `renderer.ts:5-21, 60-120`):** Neither `escapeHtml` nor `md()` strips or visibly escapes Unicode bidirectional control characters (`U+202A–202E`, `U+2066–2069`, `U+200E/F`, `U+061C`), zero-width/tag characters (`U+200B–200D`, `U+FEFF`, `U+E0000–E007F`), or ANSI/OSC terminal escapes (`\x1b[...]`, `\x1b]...`, `\x9b...`). Untrusted text ingested into option titles, impacts, or downsides can visually reorder or overwrite Layer-1 risk text in HTML or CLI terminals (CVE-2021-42574).
  2. **Render-to-Approval TOCTOU & Unverified Resolution Fields (`card.ts:95-107`; `pg-store.ts:570-659`; `0001_init.sql:118-151`):**
     - `approval_pauses` stores only `approved_contract_sha256`—NOT `render_sha256` (hash of the exact rendered card & options), NOT `overlay_epoch_uuid`/`logical_seq`, NOT `expected_dep_shas`, and NOT `shown_order` or `requires_worst_downside_ack`.
     - `resolveApprovalPause` (`pg-store.ts:624-659`) accepts `shown_order`, `chosen_option_id`, `critic_model_family`, and `independent_family` blindly from the submit caller without verifying them against what was paused/rendered, without enforcing `chosen_option_id ∈ shown_order`, without enforcing `independent_family === true` on `R2`/`R3`, and without requiring `worst_downside_ack` for `R2`/`R3`.
     - `renderDecisionCardHtml` (`renderer.ts:3`) sets CSP only in `<meta>` (where `frame-ancestors 'none'` is ignored by browsers if served over HTTP).
- **Minimal Fix:**
  - Add a shared `stripControlsAndBidi(s)` sanitizer applied inside `buildDecisionCard` AND both renderers, rejecting or visibly escaping all Bidi, zero-width, Unicode Tag, and C0/C1/ANSI sequences.
  - Compute `render_sha256 = sha256(canonicalJson(card))` in `buildDecisionCard`; store `render_sha256`, `shown_order`, `overlay_epoch_uuid`, `logical_seq`, `requires_worst_downside_ack`, and `independent_family` in `approval_pauses`. In `resolveApprovalPause`, require matching `render_sha256` + `overlay_epoch_uuid`, `chosen_option_id ∈ stored shown_order`, `independent_family === true` for `R2`/`R3`, and non-empty `worst_downside_ack` when required. Deduplicate `requiredLayer1` and `omitted` in `card.ts:75-91`.

#### V-07 `[P0]` — Grounding SSRF Bypasses & Public-Suffix / URL-Confusion Sybil DoS
- **Location:** `packages/grounding/src/s2-exa-broker.ts:71-95`; `packages/grounding/src/policy.ts:122-156`
- **Verified Mechanics:**
  1. **SSRF filter bypasses (`s2-exa-broker.ts:71-95`):** `isSafePublicHttpsUrl` misses:
     - `0.0.0.0/8` (`https://0.0.0.0/` routes to loopback on Linux/macOS);
     - Unspecified IPv6 `::` and IPv4-mapped IPv6 (`https://[::ffff:127.0.0.1]/` and `https://[::ffff:169.254.169.254]/`, which WHATWG URL normalizes to `::ffff:7f00:1` and `::ffff:a9fe:a9fe`, bypassing every check);
     - CGNAT / Tailscale internal range `100.64.0.0/10` (`100.64.0.0`–`100.127.255.255`);
     - IPv6 link-local `fe81::`–`febf::` (only `fe80:` is checked);
     - Trailing-dot and subdomain loopback (`localhost.`, `sub.localhost`, `metadata.google.internal`);
     - DNS rebinding (string check only; no post-DNS resolved-IP validation).
     - *(Side bug: `host.startsWith("fc")` / `host.startsWith("fd")` falsely blocks public hostnames like `fdroid.org` and `fcdn.example.com`.)*
  2. **Sybil collapse bypass & false collapse (`policy.ts:122-156`):** `registrableDomain` uses a hardcoded 6-entry `multiPartTlds` set and splits raw strings without `new URL()`, IDNA/Punycode canonicalization, or port/path stripping. Passing `["evil.com", "evil.com:443"]` or `["evil.com", "xn--..."]` produces `uniqueOrigins.size === 2` from ONE attacker-controlled host, immediately tripping `PAUSE_CONSUMERS` (`line 154`) and DoS'ing consumers. Conversely, unlisted multi-part TLDs (`co.nz`, `com.br`, `co.in`, `ac.uk`) collapse distinct independent origins down to the TLD itself, and `S1_AUTHORITATIVE` (`line 153`) checks no pinned S1 authority allowlist.
- **Minimal Fix:**
  - Replace `isSafePublicHttpsUrl` with proper parsed IPv4/IPv6 CIDR classification (blocking `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `::/128`, `::1/128`, `::ffff:0:0/96` unwrapped to IPv4, `fc00::/7`, `fe80::/10`, `ff00::/8`, plus `*.localhost` / `*.internal` / trailing-dot normalization) and enforce the same check on DNS-resolved IPs immediately prior to socket connect.
  - Replace `multiPartTlds` with a vendored Public Suffix List (**ICANN section ONLY**—see Section 2B for why `allowPrivateDomains: true` breaks Sybil resistance!) preceded by strict WHATWG URL hostname extraction + UTS-46 ASCII/Punycode normalization + TR39 confusables skeleton, plus a pinned `S1_AUTHORITATIVE` host+path registry.

#### V-08 `[P0]` — Trace Sanitizer Bypass on Quoted Secrets, Pre-Scrub Truncation, & Unredacted DB Definitions
- **Location:** `forge/truth2-traces/sanitizer.ts:44-80, 95-124`; `forge/truth2-traces/adapters.ts:169`; `packages/ingest/src/db-intake.ts:24-30, 128-137`
- **Verified Mechanics:**
  1. **Quoted secret regex failure (`sanitizer.ts:52`):**
     ```ts
     /(?<![A-Za-z0-9])(?:api[_-]?key|password|passwd|secret|token|authorization)\s*[:=]\s*[^\s,;'"}\]]+/gi
     ```
     Because `"` and `'` are disallowed between the key and `:`/`=` AND disallowed inside the value class `[^\s,;'"}\]]+`, **every quoted credential completely bypasses redaction**—including JSON (`{"password": "hunter2"}`, `{"api_key": "xyz"}`), shell/env (`secret="hunter2"`), and SQL/config (`token='abc123'`).
  2. **Additional `scrubLiteral` / `normalizeSqlShape` bypasses:**
     - `sanitizer.ts:50` (`Bearer\s+`) misses URL-encoded `Bearer%20<tok>` and `Basic+<tok>`.
     - `sanitizer.ts:66` (`([^/\s@]+)@`) stops at the first `@` inside a password (`postgres://u:p@ss@host`), leaking `ss@host`.
     - `sanitizer.ts:97` strips `'...'` SQL strings but ignores PostgreSQL dollar-quoted literals (`$$secret$$`, `$tag$pii@corp.com$tag$`).
     - `SECRET_AND_PII_PATTERNS` omits AWS STS (`ASIA...`), Resend (`re_...`), Slack (`xox[bpas]-...`), Google (`AIza...`), PEM private key blocks, and base64/hex-encoded forms.
  3. **Pre-scrub truncation (`adapters.ts:169`):** `ingestSanitizerLog` calls `.slice(0, 64)` *before* passing `rawDesc` to `sanitizeRawTraceRecord`, directly violating the invariant noted at `sanitizer.ts:157` and allowing secrets straddling byte 64 to evade length-bounded regexes.
  4. **Unredacted DDL literals (`db-intake.ts:24-30, 128-137`):** `column_default`, `pg_get_constraintdef`, `indexdef`, `pg_views.definition`, `pg_policies.qual`/`with_check`, and SQLite `sqlite_master.sql` are stored verbatim without passing through `scrubLiteral`, leaking embedded emails, tokens, and hardcoded service credentials from schema definitions.
- **Minimal Fix:**
  - Fix `sanitizer.ts:52` to handle optional surrounding quotes on keys and values (`["']?(?:api[_-]?key|password|passwd|secret|token|authorization|private[_-]?key)["']?\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\s,;'"}\]]+)`), handle `%20`/`+` after `Bearer`/`Basic`, use greedy-to-last-`@` within authority for URL userinfo (`([a-z][a-z0-9+.-]*:\/\/)([^/\s]+)@`), strip PG `$tag$...$tag$` literals in `normalizeSqlShape`, and add missing vendor prefixes + PEM detection.
  - Remove `.slice(0, 64)` from `adapters.ts:169` (let `sanitizeRawTraceRecord` scrub first, then slice).
  - Run `scrubLiteral` over every PG/SQLite definition string in `db-intake.ts` and tag redacted definitions with a `redacted: true` flag plus keyed HMAC digest of the original.

#### V-09 `[P0]` — Hardcoded Zero-Execution "Market-Beating" Benchmark Theater & Stub Self-Mutation
- **Location:** `benchmarks/run_quality_benchmark.ts:52-163`; `tests/benchmark.test.ts:1-18`; `tests/gauntlet/property-and-self-mutation.test.ts:89-203`
- **Verified Mechanics:**
  - `benchmarks/run_quality_benchmark.ts:52-120` defines `DEFAULT_BENCHMARK_TASKS` with hardcoded boolean/numeric outcomes for all 4 strategies (`blueprint_forge_v5` manually hardcoded to `true`, `0.95` mutant kill, `0` stale citations, and `370` tokens). `runQualityBenchmark()` (`lines 129-163`) executes **zero retrievers, zero queries, zero holdouts, zero mutant zoos, and zero token counters**—it simply averages the static literals, and `tests/benchmark.test.ts:4-17` asserts that `blueprint_forge_v5` "measurably beats" every baseline.
  - Similarly, `tests/gauntlet/property-and-self-mutation.test.ts:185-196` runs `runMutantZoo` against 10 hand-crafted mock wrapper lambdas (e.g., `() => ({ allow: true, routeTo: "R0" })`) rather than mutating actual source files on disk—giving a 100% kill score while leaving live bugs V-01 through V-17 completely untouched.
- **Minimal Fix:**
  - Delete the hardcoded outcome tables in `benchmarks/run_quality_benchmark.ts` (or mark the fixture explicitly `SYNTHETIC_SCORER_UNIT_TEST_ONLY` and remove the "measurably beats" claim) and wire `runQualityBenchmark` to execute actual retrieval/overlay/holdout/mutant-zoo pipelines over pinned fixtures, computing measured token byte counts and live recall/stale rates.
  - Replace stub-lambda self-mutation with real patch-based sentinel mutants (`S20-08` + `S15-05` SQL mutator) applied to isolated temp copies of live source files.

---

### Detailed `[P1]` & `[P2]` Live Findings

#### V-10 `[P1]` — Tenant Isolation Leaves `template1` Open to `PUBLIC`, Lacks Quotas & `pg_hba`, & Fails Open Post-Restore
- **Location:** `packages/tenancy/src/db-per-tenant.ts:100-149`
- **Verified Mechanics:**
  1. `WHERE datistemplate = false AND datname NOT LIKE 'bp_t_%'` (`line 102`) explicitly excludes **`template1`** (`datistemplate = true, datallowconn = true`), leaving `PUBLIC CONNECT` open so every `bp_role_<slug>` can connect to `template1`.
  2. Non-alphanumeric shared database names are silently skipped by `/^[a-zA-Z_][a-zA-Z0-9_]*$/` (`line 105`) instead of properly identifier-quoting `datname`.
  3. `CREATE ROLE` (`lines 112-120`) sets zero `CONNECTION LIMIT`, zero `temp_file_limit`, and zero `statement_timeout`, enabling a single tenant to exhaust cluster connections or disk space.
  4. No `pg_hba.conf` `sameuser` + `reject` backstop exists: any new database created later or restored via `pg_restore` (without `--create`, which resets `datacl = NULL`) silently re-grants `PUBLIC CONNECT`.
  5. `writeFileSync(join(tenantRoot, MARKER), slug)` (`line 148`) follows symlinks if `tenantRoot` already exists, and `provisionTenant` silently overwrites an existing tenant role's password (`lines 116-120`) without terminating active sessions or requiring explicit rotation intent.
- **Minimal Fix:** Include `template1` (`WHERE datname <> 'template0' AND datallowconn`), quote identifiers properly (`"..."`), enforce `CONNECTION LIMIT 8`, `ALTER ROLE ... SET statement_timeout = '15s'`, `SET temp_file_limit = '2GB'`, assert the `aclexplode(datacl)` zero-`PUBLIC` catalog invariant after every provision/restore, enforce `pg_hba` `sameuser`/`reject`, and fail if `tenantRoot` already exists or is a symlink (`O_NOFOLLOW` / `lstatSync`).

#### V-11 `[P1]` — Torn `READ COMMITTED` Reads in `getNode`, Silent Missing-Dep Edge Drop, & Mutable Audit Tables
- **Location:** `packages/overlay/src/pg-store.ts:156-164, 319-330`; `migrations/overlay/0001_init.sql:43-51, 134-151`
- **Verified Mechanics:**
  - `getNode` (`pg-store.ts:156-164`) executes 4 sequential queries under default `READ COMMITTED`, allowing a concurrent retract/re-ingest to yield a torn `OverlayNode` combining pre-update `canonical_sha256`/`overlay_seq` with post-update `state`.
  - `ingestNodeTx` (`pg-store.ts:319-330`) silently skips inserting `DEPENDS_ON` edges for missing parent nodes (due to FK constraint), so when the parent is later ingested and subsequently retracted, the dependent is never reached by `retractError`.
  - `bp_overlay_events` (`0001_init.sql:43-51`) and `decision_receipts` (`0001_init.sql:134-151`) lack `BEFORE UPDATE OR DELETE` deny triggers and separate append-only role grants, despite claiming to be immutable.
- **Minimal Fix:** Use `SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY` in `getNode` and `getEffectiveState`; either record unresolved dependency stubs in a separate `bp_overlay_unresolved_deps` table or require atomic topological/stub creation; add append-only immutability triggers (`RAISE EXCEPTION`) on `bp_overlay_events` and `decision_receipts` and revoke `UPDATE`/`DELETE` from app roles.

#### V-12 `[P1]` — `db-intake.ts` Torn Snapshots, Missing Timeouts/`search_path`, & SQLite Hardening Gaps
- **Location:** `packages/ingest/src/db-intake.ts:55-64, 89-101, 121-147`
- **Verified Mechanics:**
  - `ingestPostgresSchema` (`lines 55-64`) runs 9 separate queries under `READ COMMITTED` (torn schema on concurrent DDL), omits `SET LOCAL search_path = ''` (role-dependent definition formatting), omits `statement_timeout`/`lock_timeout` (hang vector on locked views), ignores latent enforcement flags (`convalidated`, `indisvalid`, `tgenabled`), and does not reject superuser roles (`rolsuper`).
  - `ingestSqliteSchema` (`lines 121-147`) omits `PRAGMA trusted_schema = OFF` and `PRAGMA query_only = ON`, runs per-table pragmas outside a single read transaction, does not reject `file:` URIs (`immutable=1`), and `checkSqliteVersionFloor` (`lines 89-101`) checks `SQLITE_WITHDRAWN_VERSIONS.includes(version)` by exact string match so `"3.52.0-rc1"` or build suffixes slip past the withdrawn block!
- **Minimal Fix:** Use `BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY`, `SET LOCAL search_path = ''`, `SET LOCAL statement_timeout = '30s'`, `SET LOCAL lock_timeout = '2s'`, reject `rolsuper = true`, include latent-state columns; in SQLite, reject `file:` URIs, execute `PRAGMA trusted_schema = OFF; PRAGMA query_only = ON; BEGIN DEFERRED;`, and normalize `major.minor.patch` strictly before checking `SQLITE_WITHDRAWN_VERSIONS`.

#### V-13 `[P1]` — Unauthenticated Human Check in `ProvisionalHold`, Cross-Tenant `FetchTicketLimiter` DoS, & Unpatched 0-Day Masking
- **Location:** `packages/grounding/src/provisional-holds.ts:11-16`; `packages/grounding/src/policy.ts:28-50, 185-218`; `packages/grounding/src/s1-parsers.ts:183, 219-243`
- **Verified Mechanics:**
  - `provisional-holds.ts:11-16`: `assertHuman` is a regex denylist on a raw string—any automation passing `"claude"`, `"fixer"`, `"ops"`, or `"my_agent"` bypasses it to `dismiss()` or `renew()` a hold.
  - `policy.ts:204-205`: `FetchTicketLimiter.claimCounts` keys by `params.claimId` globally instead of `[tenantId, claimId]`. Tenant A can burn `maxPerClaim` on shared CVE IDs to permanently DoS Tenant B; maps grow unboundedly with no window eviction; `isEmergencyOperatorOrS1` (`line 197`) is an unauthenticated boolean.
  - `s1-parsers.ts:219-243`: `scanAdvisoriesFailClosed` ignores `introduced`/`last_affected` range bounds and returns `{ ok: true, httpStatus: 200, data: { advisories: [parsed], fix: null } }` for unpatched 0-days (no `fixed` event)—identical to a withdrawn advisory (`line 227`), letting callers treat active 0-days as safe. `parseGithubRelease` (`line 183`) trusts caller-supplied JSON `provenance.verified === true` rather than cryptographic verification. `SEMVER_RE` (`policy.ts:28`) accepts leading zeros (`01.2.3`) and `Number(ia) - Number(ib)` (`policy.ts:50`) overflows `> 2^53`.
- **Minimal Fix:** Require a verified cryptographic human-session principal on `ProvisionalHold.renew`/`dismiss`; move `FetchTicketLimiter` into Postgres (`fetch_ticket_ledger` with per-`(tenant_id, claim_id, window)` `CHECK` constraint); add explicit `status: "UNPATCHED_VULNERABLE" | "FIX_AVAILABLE" | "WITHDRAWN"` in `AdvisoryScanData`; use `BigInt` for SemVer numeric prerelease comparison and strict SemVer 2.0.0 regex (rejecting leading zeros).

#### V-14 `[P1]` — Unbounded `_prefix` / `handles` Truncation Escape & `bp-ingest` Schema/UTF-8 Violations
- **Location:** `packages/query-plane/src/envelope.ts:62-92`; `packages/query-plane/src/mcp.ts:414, 570`; `packages/ingest/src/cli.ts:130-139`
- **Verified Mechanics:**
  - `serializePrefixSafeEnvelope` (`envelope.ts:63`) caps only `env.summary` (2048 B). `_prefix` and `handles` are uncapped, and `taint_flags` is serialized *before* `non_omittable_risks` (`lines 76-77`), so large flag arrays or 100 blast-radius handles (`mcp.ts:414`, >50 KB) violate `<2 KB` progressive disclosure and push Layer-1 risks past client tail-truncation limits. In `mcp.ts:570`, a 128-char control-character JSON-RPC `id` expands up to 768 bytes ahead of `_prefix`.
  - `cli.ts:138` slices raw UTF-8 bytes (`Buffer.from(summary).subarray(0, 900).toString("utf8")`), corrupting multibyte characters into U+FFFD; `cli.ts:130` (`"bp-ingest-bundle/1"`) and `cli.ts:139` (`"bp://ingest/..."`) violate `schemas/envelope.schema.json:33,66`.
- **Minimal Fix:** Put `freshness_state` and `non_omittable_risks` FIRST inside `_prefix`; enforce strict byte/item caps on `_prefix` (≤512 B total), `handles` (≤512 B), and total serialized envelope (≤2048 B); restrict JSON-RPC `id` to printable ASCII `[A-Za-z0-9._:-]{1,64}`; use `clipUtf8` and schema-valid `ir_schema_version` (`"1.0.0"`) / `bp://handle/ingest/...` in `cli.ts`.

#### V-15 `[P1]` — Exponential Diamond-Graph DoS in `pg-fact-index.ts` & Strace Adapter Exfiltration Blindspots
- **Location:** `packages/fact-index/src/pg-fact-index.ts:96, 126-147`; `forge/truth2-traces/adapters.ts:62-124`
- **Verified Mechanics:**
  - `semanticBlastRadius` (`pg-fact-index.ts:133`) uses `UNION ALL` with path cycle-checking (`NOT (e.from_node_id = ANY(i.path))`). On a diamond DAG (acyclic!), `UNION ALL` enumerates $O(2^d)$ distinct simple paths before `SELECT DISTINCT`—an exponential CPU/memory DoS vector (despite `pg-store.ts:461` already fixing this with `UNION`). `searchLexical` (`line 96`) leaves `limit` uncapped.
  - `ingestStraceLog` (`adapters.ts:62-124`) parses only `connect`, `openat(*.so)`, and `fsync`/`fdatasync`/`F_FULLFSYNC`—silently ignoring `execve`, sensitive file `openat` reads, UDP `sendto`/`recvfrom` (DNS/UDP exfiltration), and `AF_UNIX` connects.
- **Minimal Fix:** Switch `pg-fact-index.ts:133` to `UNION` (drop `path` tracking) and clamp `limit` (`1..50`) and `maxDepth` (`1..8`). Extend `ingestStraceLog` to emit `CONTRACT_DRIFT` edges for `execve`, `sendto`/`sendmsg`, `AF_UNIX` connects, and out-of-root `openat`/`openat2` paths.

#### V-16 `[P2]` — Query Plane Non-Fatal UTF-8, Unbounded JSON Depth, Echoed `protocolVersion`, & Shell `which()`
- **Location:** `packages/query-plane/src/server.ts:53, 131`; `packages/query-plane/src/mcp.ts:535, 552`; `packages/ingest/src/codebase-intake.ts:58`
- **Verified Mechanics:** `server.ts:53` uses non-fatal `TextDecoder` (silent U+FFFD); `server.ts:131` and `mcp.ts:535` call `JSON.parse` without a nesting-depth cap (stack-exhaustion DoS on 1 MiB nested brackets); `mcp.ts:552` reflects arbitrary untrusted `params.protocolVersion` strings up to ~1 MB; `codebase-intake.ts:58` uses `spawnSync("sh", ["-c", \`command -v ${bin}\`])` instead of `Bun.which(bin)` (latent shell-injection sink if parameterized).
- **Minimal Fix:** Use `new TextDecoder("utf-8", { fatal: true })`, enforce `MAX_DEPTH = 32` via a shared bounded JSON loader, validate `protocolVersion` against `/^\d{4}-\d{2}-\d{2}$/`, and replace `which()` with `Bun.which(bin)`.

#### V-17 `[P2]` — `closure-hash.ts` Negative-Dependency Blindness, `#embed` Omission, & Line-Shift
- **Location:** `forge/truth1-static/closure-hash.ts:199-238, 348, 363, 390-455`
- **Verified Mechanics:** `normalizeArgv` accepts `-fplugin`/`-Xclang` into hashed argv without emitting an unsafe-flag finding; `scanIncompleteClosure` misses C23/C++26 `#embed` and digraph `%:include`; `source.replace(/\\\r?\n/g, "  ")` (`line 363`) removes newlines and shifts subsequent line numbers; `computeClosureHash` records zero negative dependencies (a newly added header earlier on `-I` shadows an included file without changing any tracked file hash).
- **Minimal Fix:** Reject non-allowlisted flags in `normalizeArgv`; match `#embed` and `%:include`; preserve `\n` count during line-splice preprocessing; add `absent_include_probes` (derived from `clang++ -H -v`) to `CLOSURE_HASH_FIELDS`.

---

## 2. Red-Team Audit of Wave 2 Proposals (Attacking the Meta-Systems)

Wave 2 specialists could not read the live `blueprint-forge` repo on `spark`/`machub`, so several proposed meta-systems introduce **new security holes, silent bypasses, or mutual contradictions** if built as drafted.

### A. Telemetry / OTel / DuckDB / `strace` / PG Error-Log PII & Canary Leaks (`S12` / `S13` / `S17`)

1. **`strace` Exfiltrates Live DB Credentials & Paths Despite `-s 0` (`S12-04`, `S12-05`, `S17-09`):**
   - `bp-ingest` passes Postgres URLs with embedded passwords via CLI arguments (`--pg postgres://user:pass@host/db`, `packages/ingest/src/cli.ts:154`).
   - Running `strace -f -qq -yy -s 0 -e trace=%network,%file,%process` (`S12` §3.3) or `strace -f -e trace=execve,openat,connect` (`S17` §2) captures `execve` argv strings and `-yy` resolved file descriptors—writing raw credentials and tenant paths directly into `st.log`! Worse, `strace -s 0` does *not* suppress filenames in `openat`, while simultaneously truncating non-filename strings to 0 bytes (breaking `S17-09`'s own substring checks if args are truncated).
   - **Fix:** Deprecate `--pg <url>` CLI credentials in favor of `PGPASSFILE` / fd-passed env vars; run `S12-05`/`S17-09` exclusively with synthetic throwaway credentials and scrub `st.log` through a hardened `sanitizer.ts` before persisting any artifact.
2. **Base64 Alignment-Shift & JSON-Escape Blindness in Canary Sweeps (`S12-08`, `S17-01`):**
   - Both `S12-08` (`canary-audit.sh`) and `S17-01` (`canary.test.ts`) check `base64(canary)` as a standalone substring. Because Base64 encodes 3-byte blocks, any 1- or 2-byte prefix before the canary (e.g., `user:<canary>` or `"<canary>"`) shifts alignment 2/3 of the time and produces a completely disjoint Base64 substring, yielding a silent false-negative pass! Neither script checks `\uXXXX` JSON escapes, UTF-16LE, or gzipped artifacts (e.g., WARC blobs in `S08-03` or `tar.gz` repro bundles in `S12-15`).
   - **Fix:** For every canary, generate all **3 Base64 phase shifts** (`b64(c)`, `b64("x"+c).slice(4,-4)`, `b64("xx"+c).slice(4,-4)`), plus JSON-escaped and decompressed-archive scans before asserting `0 canary hits`.
3. **PG `auto_explain` + `sqlcommenter` PII Leak & `pg_stat_statements` Exhaustion (`S12-02`, `S12-12`):**
   - `S12-12` enables `auto_explain.log_min_duration=0` with JSON logging. Without `auto_explain.log_parameter_max_length = 0` and `log_min_error_statement = panic` (or separate scrubbed test-only PG logs), Postgres writes literal filter constants and `$1 = '...'` bind parameters directly into PG error/explain logs.
   - `S12-02`'s `/*traceparent='...'*/` SQL comment injection, if fed an attacker-controlled or unbounded `tracestate`, risks SQL comment breakout (`*/`) and causes high-cardinality eviction in `pg_stat_statements` unless `traceparent` is strictly regex-validated (`^00-[0-9a-f]{32}-[0-9a-f]{16}-0[01]$`) and routed via `SET LOCAL application_name` or scrubbed before statement normalization.
4. **DuckDB Delimiter Injection & Unsalted Hash Reversal (`S13-01`, `S13-04`, `S13-13`):**
   - `S13` Design 2 loads `telemetry/*.ndjson` via `read_csv(..., delim=chr(1))` from a shared directory. A single event field containing byte `0x01` (SOH) breaks column parsing for the entire NDJSON stream (telemetry blinding DoS), and pooling all tenants into one `telemetry/` directory without per-tenant isolation leaks operational side channels. Unsalted `unit_id = sha256(repo_name)` is reversible by dictionary attack—must be per-tenant keyed HMAC-SHA256.

---

### B. Research Circular Citations, Sybil Domains, Hidden-Text Injection, & Archive SSRF/Zip-Bombs (`S08` / `S18`)

1. **`S18-01` Directly Breaks Sybil Resistance via `allowPrivateDomains: true` (Contradicts `S08-01` & `policy.ts`):**
   - `S18-01` Design 1 specifies `tldts.getDomain(host, { allowPrivateDomains: true })`. Because the PSL Private Section lists free multi-tenant hosting suffixes (`github.io`, `vercel.app`, `pages.dev`, `netlify.app`, `blogspot.com`, `s3.amazonaws.com`), `allowPrivateDomains: true` causes `attacker1.github.io` and `attacker2.github.io` to resolve as **two distinct registrable domains**!
   - A single attacker creating two free accounts immediately satisfies `independent_n >= 2` (`S08-04`, `policy.ts:154`) and triggers consumer pauses or fake corroboration.
   - **Fix:** Use `allowPrivateDomains: false` (ICANN section only) for Sybil-collapse keys AND treat all PSL private-section hosting domains as untrusted `T5` for corroboration/quorum counts unless matched by an explicit pinned repo-commit rule (`S08-01`).
2. **Redirect-Chain SSRF, Protocol Smuggling, & Decompression Bombs (`S08-03`):**
   - `S08-03` shells out to `curl -sSL --max-redirs 8 -o body.bin`, then parses with `warcio` / `linkedom`.
   - Without `--proto =https --proto-redir =https`, `--max-filesize`, `--max-time`, and **per-hop DNS resolution + private-IP verification** (`127.0.0.0/8`, `169.254.169.254`, `100.64.0.0/10`, `::ffff:...`), an attacker URL redirects `curl` to localhost services, cloud IMDS, or `file://`/`gopher://` endpoints—or serves a 10 MB gzip/brotli bomb inflating to >10 GB in `warcio` or a deeply nested HTML DOM crashing `linkedom`.
   - Furthermore, trusting `<link rel=canonical>` (`S08-03`) as input to `S08-01`'s authority lattice allows any attacker site to declare `<link rel="canonical" href="https://osv.dev/...">` and launder itself into `Tier 0`! Authority MUST be evaluated strictly on the fetched effective URL (and every hop in `redirect_chain` must remain within the same authority boundary or downgrade to `T5`).
3. **Bypassing `S08-02` Negation Windows, `S08-04` Echo/Self-Echo Detection, & `S08-11` Hidden-Text Stripping:**
   - **±40-token quote-mining (`S08-02`):** Putting a disclaimer 45 tokens earlier or using implicit negation ("Historically believed true until GCC 13 disproved it") bypasses the lexical negation window while passing `match_count === 1`.
   - **LLM Paraphrase Echo & Self-Echo Laundering (`S08-04`):** MinHash/SimHash shingling + outbound-link graphs fail when an aggregator or SEO farm paraphrases a single origin (or paraphrases `blueprint-forge`'s own published output) without linking back, inflating `independent_n` or letting our own conjecture return as "independent" evidence.
   - **CSS / Unicode-Tag Hidden-Text Prompt Injection (`S08-11` + `S18-04`):** `linkedom` does not compute external stylesheets (`font-size:0`, `opacity:0`, `clip-path:inset(100%)`, white-on-white text) and regex filters miss Unicode Tag characters (`U+E0000`–`U+E007F`, invisible ASCII smuggling) and `<svg><desc>`/`alt`/`title` attributes. Meanwhile, `S18-04` tests only deterministic policy code (no LLM), which cannot detect an attacker steering `S08-11`'s extractor LLM to cherry-pick a real verbatim sentence out of context.
4. **Incomplete Container Hardening for Executable Micro-Spikes (`S08-08`):**
   - `S08-08`'s Docker command (`--network none --read-only --cap-drop ALL --pids-limit 128 -m 512m --cpus 1`) omits `--user 65534:65534`, `--security-opt=no-new-privileges`, `--tmpfs /tmp:rw,noexec,nosuid,size=64m`, and compiler resource flags (`-ftemplate-depth=64`, `-fconstexpr-ops-limit`, `timeout`), leaving template-recursion DoS and root-UID container escapes unnecessarily open.

---

### C. Runaway Self-Healing Loops, Causal-Chain PR Storms, Poison-Pill OOM Crash Loops, & DLQ Stale-Replay Resurrection (`S07`)

1. **Poison-Pill Infinite OOM Loop via Enqueue-Supersedes-Leased Reset (`S07-01` / `S07-04`):**
   - `S07` Design 1 increments `attempts` at CLAIM time (good), **but `REAP` sets `state = 'superseded'` whenever a newer `ready` row exists for the same `flight_key`**—and that newer row starts at `attempts = 0`! Any event or nightly trigger re-enqueuing the same `flight_key` while the OOM-crashing worker holds a dead lease resets the retry counter to 0 forever, defeating `max_attempts = 5` and causing perpetual OOM crashes.
   - **Fix:** Carry `consecutive_failures` on a separate `(flight_key, input_hash)` circuit-breaker table independent of `job_id`, so superseding a leased job never resets failure counts for the same `input_hash` (or same `flight_key` within a cooldown window).
2. **External Causation-Break PR Storms (`S07-09` + `S07-15`):**
   - `S07-09` tracks `cause_id` and `depth <= 3` inside `bp_ops.job`, but when a bot opens a draft PR (`S07-15`), the resulting GitHub webhook / git-ref update arrives as an **external event with `cause_id = NULL, depth = 0`**, breaking the causal chain! And if finding signatures include shifting line numbers or commit SHAs, per-signature dedupe misses every loop iteration.
   - **Fix:** Embed a signed `X-Blueprint-Cause-Id` / git trailer (`Blueprint-Cause: <root_id>:<depth>`) in every bot branch/commit/PR, ignore bot-authored refs in `ingest.commit` triggers unless explicitly requested, and normalize finding signatures to `(rule_id, symbol_fqn, defect_class)` without volatile line numbers or commit SHAs.
3. **Split-Brain External Side Effects After Lease Expiry (`S07-01`, `S07-06`, `S07-15`):**
   - Postgres fencing protects only SQL writes inside the `FENCED COMMIT` transaction—NOT external calls (Exa API spend, GitHub PR creation, `git push`) executed *before* `FENCED COMMIT`. If Worker A stalls after calling Exa/GitHub, `REAP` dispatches Worker B, double-spending budget and exceeding `open_draft_prs: 3`.
   - **Fix:** Commit an outbound reservation row (`state = 'PENDING_EXTERNAL'`, idempotency key, reserved USD/PR slot) in Postgres *before* every external call, pass the idempotency key / deterministic branch name (`bp-bot/<finding_sig>`) to external APIs, and reconcile actual spend afterward.
4. **Uncapped Docker Workers Under `systemd-run --scope` (`S07-06` vs `S23-08`) & Hostile-History `git bisect` (`S07-14`):**
   - `S07` Design 2 uses `systemd-run --user --scope` around a Bun worker. As `S23-08` explicitly proved, if that worker invokes `docker run`, the container executes under `dockerd`'s cgroup, **completely bypassing `MemoryMax`/`CPUQuota`/`TasksMax`**!
   - `S07-14` runs `git bisect run` across historical commits—executing historical build/test scripts from commits predating current security fixes. Auto-bisect MUST run exclusively inside a `--network none --read-only` container with pinned resource caps and a base-ref test predicate.
5. **DLQ Stale-Replay Resurrection & Lane-0 Contention (`S07-05`, `S07-07`):**
   - Replaying a dead job from DLQ without re-validating the full `(overlay_epoch_uuid, dep_closure_sha, toolchain_fingerprint, policy_sha256)` can re-apply stale findings after an epoch rotation or after a dependency was retracted and replaced.
   - Uncoalesced lane-0 retractions (`S07-07`) with a single worker and no per-tenant rate cap allow one noisy tenant's retraction storm to starve lane-0 retractions for other tenants or saturate `overlay_epoch FOR UPDATE` lock contention.

---

### D. Benchmark Overfitting, Holdout Bit-Leakage, Reward-Hacking Honeypots, & Pristine-Code False Confidence (`S10` / `S15` / `S22`)

1. **Same-Process Holdout Exposure & Adaptive Bit-Leakage (`S10-02`, `S15-14`, `S22-04`, `verification-harness.ts:147-163`):**
   - In live `verification-harness.ts:147-163`, `sealHoldoutSuite` and `revealHoldout` operate on plaintext `cases` in the same process/repo—a SHA-256 seal proves immutability only if the evaluated agent has **zero filesystem/git/process read access** to the holdout before evaluation.
   - Even with filesystem isolation, querying a sealed holdout across PRs leaks $\ge 1$ bit per item per run; `S15-14`'s "≤3 queries per holdout" still allows rapid overfitting unless the holdout is split into a **public dev set**, a **rotating quarterly validation set** (scored via thresholded/noisy ladder reporting, never per-case feedback), and a **1-shot release-only vault** decrypted only in an isolated grader container with no agent egress.
2. **Reward-Hacking Beyond Honeypots (`S10-12`):**
   - `S10-12`'s honeypots check protected-path `git diff` and `strace openat/connect`, but agents can game grading without touching protected paths by: (a) monkey-patching `globalThis.expect`, `Date.now`, or `Math.random` from inside editable source files; (b) inspecting `process.env` / call stacks (`new Error().stack`) to detect test harnesses; (c) setting `NODE_OPTIONS`/`BUN_CONFIG` or abusing `package.json` hooks; or (d) recognizing synthetic honeypots and sandbagging only during evaluation.
   - **Fix:** Run the hidden grader in a **separate process/container** that imports ONLY the built artifact/HTTP/MCP boundary (black-box grading over IPC/socket, never sharing a JS runtime with editable candidate code!).
3. **Pristine-Code False Confidence, Synthetic-Mutant Style Leakage, & Calibration Gaming (`S10-03`, `S22-02/03/10/12`):**
   - **Mutant-style shortcut (`S10-03`):** Synthetic single-operator mutants stand out stylistically from organic multi-file bugs, letting LLM reviewers hit high recall and 0% FP on pristine code by detecting "weird syntax" rather than semantic violations. Always pair mutant recall with real reverted-bug pools AND report both separately.
   - **Maturity-window & `TOOL_MISSING` denominator gaming (`S22-03`, `S22-10`):** Under `S22-10`, generating trivial overlay writes advances `logical_seq` past `matures_at_seq` before real consumers exercise claims—flooding the denominator with unchallenged claims so FCR drops artificially to 0%. Under `S22-03`, because `scip-clang`/`z3`/`cbmc`/`klee` are missing fleet-wide, routing hard queries onto missing-tool paths reclassifies hard abstentions as `TOOL_MISSING` instead of `SPEC_GAP`, artificially inflating `wise_precision`.
   - **Common-mode oracle blindness (`S22-02`, `S22-12`):** `FCR = 0` is meaningless when both generator and oracle share the same blind spots (missing C++ compiler/SCIP, same LLM family, disabled `perf` counters). Enforce `S22-12`'s planted retractable-canary recall (≥95%) as a mandatory precondition before reporting FCR as `PASS` (else `UNKNOWN`), and tie `matures_at_seq` to real downstream verification/query events, not raw `logical_seq` ticks.

---

### E. Directive Spoofing, Rule-File Injection, & Gate Weakening in the Same PR (`S05` / `S20`)

1. **Self-Authored `Ratchet-Relax:` & Head-Executed `bin/gate` Bypass (`S20-01` Schema A):**
   - `S20` Schema A checks `git log -1 --format=%B` for the plaintext substring `"Ratchet-Relax:"`—meaning **any PR author or agent can loosen every ratchet (`min_pass`, `min_expect`, `max_skip`, `max_lines`) simply by typing `Ratchet-Relax:` in the commit message!**
   - Furthermore, `S20-01` executes `bun test` directly inside `${subj}` (untrusted HEAD code) and parses stdout regexes (`(\d+) pass`, `(\d+) expect() calls`)—a malicious/buggy PR test can print fake pass/expect summary lines or read/forge local `refs/notes/gate` (`S20-11`). And running `./bin/gate` from HEAD lets a PR weaken `bin/gate` itself before it ever checks out `$base`.
   - **Fix:** Never authorize ratchet relaxation from commit-message trailers alone—require a cryptographically signed waiver (e.g., `ssh-keygen -Y verify` against a pinned human `allowed_signers` file from `$base`) AND server-side branch protection/CI invoking `git show "$BASE:bin/gate"` from the trusted base ref. Parse structured JUnit XML written to an isolated fd/path not hardcoded in repo code, and run base-ref tests (`git archive "$BASE" tests`) in addition to HEAD tests so a PR cannot silently gut assertions in existing test files.
2. **Untrusted `bunfig.toml` / Preload Execution Inside Base-Ref Runner (`S05-04` Design 2):**
   - `S05-04`'s `_runner.ts` extracts `directives/` from `$base` into `$trusted` and runs `bun check.ts "$root"`, **but if any checker spawns `bun` with `cwd: root` or imports any file from `$root`, Bun auto-loads untrusted `$root/bunfig.toml` (`preload = [...]`), executing HEAD code inside the judge!**
   - **Fix:** Invoke Bun with `--config=/dev/null` (or explicit trusted config in `$trusted`), never `import()` HEAD files from directive checkers (static parse only), and enforce `S05-02`'s selector coverage against a directory-level allowlist so files cannot dodge selectors via extension renames (`.mts`, `.cts`).
3. **AST / Pattern Rule Evasion (`S20-03`, `S20-05`, `S20-06`):**
   - `S20` Schema C's `ast-grep` and `dependency-cruiser` bans (`fetch($$$)`, `Bun.spawn($$$)`, `as any`, `.skip`) are trivially bypassed via `globalThis["fetch"]`, dynamic `import("node:" + "child_process")`, `x as unknown as T`, or early-return `if (!hasTool) return;` inside `test(...)`.
   - **Fix:** Pair static AST rules with (a) `S12-05`/`S17-09` runtime `--network none` + syscall/egress verification, (b) banning computed dynamic `import($X)` where `$X` is not a string literal, and (c) `S20-08` sentinel mutant patches + `S12-03` invariant-execution span counters so early-return vacuous tests fail loudly.
4. **Target-Repo `AGENTS.md` / Harness Rule-File Injection (`S05-08` Blindspot):**
   - `S05-08` tags retrieved envelope text as `authority: data`, **but when an agent or worker enters a cloned untrusted target repo (`cloneDir`), coding-agent harnesses auto-discover and load `<cloneDir>/AGENTS.md`, `CLAUDE.md`, `.claude/settings.json`, and `.cursorrules` as trusted instructions!**
   - **Fix:** Enforce hard path separation: agents must NEVER `cd` into or run harness sessions inside untrusted tenant `cloneDir`s; `bp-ingest` reads target repos exclusively via zero-exec bare Git object plumbing (`V-02`) and strips/quarantines repo-local instruction files (`AGENTS.md`, `CLAUDE.md`, `.claude/**`) from any prompt-facing context.
5. **Migration Ledger Co-Modification (`S20-04`):**
   - Schema B's shell script validates `migrations/RELEASED` hashes against HEAD files, **but does not compare HEAD's `migrations/RELEASED` against `$BASE:migrations/RELEASED`**—so editing both `0001_init.sql` and its ledger hash in the same PR passes! The append-only check (`$BASE:migrations/RELEASED` lines except `#HEAD` must be an exact prefix of HEAD's) MUST be enforced inside the base-ref gate.

---

### F. Content-Addressed Secret Permanence (`S25-13`) & Restore Epoch/Seq Replay (`S09-06` / `S19-04` / `S23-03`)

1. **The Content-Addressed Secret Permanence & Erasure Paradox (`S25-12`, `S25-13`, `S08-03`, `S23-14`):**
   - `S25-13` relies on running `gitleaks` + `sanitizer.ts` *before* writing into an immutable content-addressed store (Git Merkle DAG in `S25-12`, WARC CAS in `S08-03`, hash-chained audit ledger in `S07-16`).
   - **Why pre-hash scanning alone fails:** Pattern scanners always have false negatives (recall < 100%, as demonstrated by live bug `V-08` where quoted JSON secrets bypassed `sanitizer.ts:52` completely). Once a single secret or GDPR/PII string is hashed into an immutable Merkle DAG, its digest propagates into every parent tree, commit, receipt, and signature—making `S23-14` cryptographic erasure impossible without breaking the entire chain! Even worse, storing unsalted `sha256(original_pii)` (`S01-05`, `S08-03`, `S25-01`) creates an offline confirmation/brute-force oracle for low-entropy PII (emails, phone numbers, SSNs).
   - **Fix:**
     1. Never store plaintext blobs or unsalted content hashes of untrusted/tenant data in shared immutable stores.
     2. Wrap tenant CAS blobs in **per-tenant AEAD envelope encryption** (`age` / AES-256-GCM with a per-tenant DEK stored outside backups) and key all content/redaction digests with **per-tenant HMAC-SHA256** (`HMAC(tenant_hmac_key, content)`). Destroying the tenant key (`S23-14`) cryptographically shreds both leaked blobs and hash-confirmation oracles while preserving Merkle structural integrity!
     3. Never commit raw traces or snapshots into the shared Git repository (`S25-12` stays `DEFER`).
2. **Restore-Window Race & Cross-Plane Split-Brain on Epoch/Seq Replay (`S09-06`, `S19-04`, `S23-03`, `S25-03`):**
   - Even with `S23-03`'s `rotateEpoch()` restore step, **three attack/failure windows remain** if not closed atomically:
     1. **Pre-rotation connection race:** In `S23` Design 2 (`drill.sh`), `pg_restore` loads data before `rotateEpoch()` runs. If `ALLOW_CONNECTIONS` is `true` during or right after restore (or if an operator skips `drill.sh`), reconnecting clients commit stale pre-restore CAS tokens during the gap.
     2. **Overlay vs. Fact-Index / Cache split-brain:** Restoring `bp_overlay` to `t0` while `bp_fact_index` (separate DB) or `S08-12`/`S25-01` caches retain `t1 > t0` serves facts that were retracted or never existed on the restored timeline.
     3. **Lost-ACK retry duplication (`S19-03` + `S23-03`):** A client whose `COMMIT` ACK was dropped (`S19-03`) that auto-refreshes `getCursor()` and retries `commitWithCrossPlaneCas` has no client `idempotency_key` in `CrossPlaneCasRequest`, risking duplicate effects across failover/restore.
   - **Fix:** Restore exclusively into an `ALLOW_CONNECTIONS = false` database, execute `rotateEpoch()` + stamp `pg_timeline_id`/`db_oid` into `overlay_epoch` before opening connections, persist `overlay_epoch_uuid` inside `bp_fact_index.fact_snapshots` (fail closed with `503 INDEX_EPOCH_MISMATCH` on every query until rebuild completes), require a client `idempotency_key` PK on `bp_overlay_events`, and enforce `S25-03`'s retraction-table check on every cache hit.

---

## 3. Top Wave 5 Security `NOW` Must-Fix List

Ranked strictly by exploitability × blast radius. All 12 items are concrete, stdlib/PG16-native hardening changes (zero new services) that MUST ship in Wave 5 before `blueprint-forge` is considered hardened.

| Rank | Sev | Must-Fix Change | Exact Target Files | Est. LOC | Closes | Mandatory Verification Gate |
| --- | --- | --- | --- | ---: | --- | --- |
| **1** | `[P0]` | **Compiler argv allowlist + trusted binary path + post-`-MM` `realpath` confinement + diagnostic stripping** | `forge/truth1-static/scip-clang-adapter.ts`, `forge/truth1-static/closure-hash.ts` | ~140 | `V-01`, `V-17`, `S17-05/06` | Hostile fixture suite (`-fplugin`, `-Xclang -load`, relative `../../`, transitive header `#include`, `#embed`, macro `#include`, fake `/tmp/clang++`) returns 0 execs & 0 leaked bytes |
| **2** | `[P0]` | **Zero-exec bare-repo Git intake (`GIT_NO_REPLACE_OBJECTS=1`, config neutralized, exclude mode `120000`/LFS, case-insensitive secrets) + sandboxed offline `go list`/`tsc` on committed blobs only** | `packages/ingest/src/repo-intake.ts`, `packages/ingest/src/codebase-intake.ts`, `packages/ingest/src/cli.ts` | ~130 | `V-02`, `V-16`, `S01-02/03`, `S17-07/09` | Hostile repo fixture with `refs/replace/*`, `.git/config` `fsmonitor`/`hooksPath`, symlink `120000`, `go.mod` toolchain directive -> 0 marker files, 0 egress under `--network none` |
| **3** | `[P0]` | **Fix overlay lease-expiry bypass (`requires_lease`), block resurrection of `DISPUTED`/`PROVISIONAL_HOLD`/`STALE`, switch `now()` → `clock_timestamp()`, enforce restore timeline-ID epoch rotation & `REPEATABLE READ` reads** | `packages/overlay/src/pg-store.ts`, `packages/overlay/src/store.ts`, `migrations/overlay/0003_security_hardening.sql`, `packages/fact-index/src/pg-fact-index.ts` | ~160 | `V-04`, `V-11`, `V-15`, `S09-06`, `S14-06`, `S19-04`, `S23-03` | Live PG16 tests: blocked-txn lease expiry past deadline fails closed; re-ingest never clears `LEASE_EXPIRED`/`DISPUTED`/`PROVISIONAL_HOLD`; restore-rewind CAS replay rejected 100%; `UNION` diamond blast radius <100ms |
| **4** | `[P0]` | **Fix `sanitizer.ts` quoted-key/value regex, URL `@` password leak, PG `$$` literals, missing vendor prefixes, pre-scrub slicing in `adapters.ts:169`, & scrub DDL definitions in `db-intake.ts`** | `forge/truth2-traces/sanitizer.ts`, `forge/truth2-traces/adapters.ts`, `packages/ingest/src/db-intake.ts` | ~110 | `V-08`, `V-15`, `S01-05`, `S12-08`, `S17-01` | Metamorphic canary sweep (raw, quoted JSON/shell, 3-phase base64, hex, URL-encoded, split-at-byte-64, PG `$$`, DDL policy/view literals) achieves 0 leaks across all egresses |
| **5** | `[P0]` | **Replace `information_schema.columns` with `pg_catalog.pg_attribute`, enforce `REPEATABLE READ READ ONLY` + `search_path=''` + timeouts + latent states + SQLite `trusted_schema=OFF` & strict withdrawn check** | `packages/ingest/src/db-intake.ts` | ~95 | `V-03`, `V-12`, `S01-04/06/07/08/09` | Zero-`SELECT` PG16 role returns identical column/constraint set to owner; `NOT VALID`/`INVALID`/disabled triggers flagged; `"3.52.0-rc1"` rejected |
| **6** | `[P0]` | **Loopback `Origin` allowlist + HMAC-bound single-use nonce override tokens (server-derived actor, awaited async audit) + fix vacuous test at `security-adversarial.test.ts:127` + strict UTF-8 / JSON depth cap** | `packages/query-plane/src/server.ts`, `packages/query-plane/src/mcp.ts`, `migrations/overlay/0003_security_hardening.sql`, `tests/gauntlet/security-adversarial.test.ts` | ~150 | `V-05`, `V-16`, `S17-03/04/11` | Table test: hostile `Origin`/`Origin: null` → 403; replayed/cross-node/cross-epoch/forged-actor override → 409; rejected audit promise blocks override; depth-1000 JSON & bad UTF-8 → 400 |
| **7** | `[P0]` | **Decision Card Bidi/ANSI/Unicode-Tag stripping + `render_sha256` & `shown_order`/`independent_family`/`worst_downside_ack` enforcement in `approval_pauses`** | `packages/decision-cards/src/card.ts`, `packages/decision-cards/src/renderer.ts`, `packages/overlay/src/pg-store.ts`, `migrations/overlay/0003_security_hardening.sql` | ~120 | `V-06`, `S09-11`, `S21-03/04` | CVE-2021-42574 Bidi + ANSI fixtures produce 0 control codepoints in HTML/MD; altered `render_sha256`, invalid `chosen_option_id`, or `independent_family=false` on R2/R3 rejected by PG |
| **8** | `[P0]` | **Fix `s2-exa-broker.ts` SSRF IPv4/IPv6 CIDR parser (incl. `::ffff:`, `0.0.0.0`, `100.64/10`, `localhost.`, DNS pinning) + replace `multiPartTlds` with ICANN-only PSL (`allowPrivateDomains: false`) + URL/IDNA normalization + S1 registry** | `packages/grounding/src/s2-exa-broker.ts`, `packages/grounding/src/policy.ts`, `packages/grounding/src/s1-parsers.ts` | ~140 | `V-07`, `V-13`, `S08-01/03`, `S18-01/02/06` | WPT URL + SSRF IP corpus (`0.0.0.0`, `[::ffff:169.254.169.254]`, `100.64.0.1`, `localhost.`) 100% blocked; `evil.com:443` & `a.github.io`+`b.github.io` Sybils fail to trigger `PAUSE_CONSUMERS`; 0-day `UNPATCHED_VULNERABLE` explicit |
| **9** | `[P0]` | **Replace hardcoded zero-execution `run_quality_benchmark.ts` with real execution over pinned fixtures + real source-patch sentinel mutants (no stub lambdas)** | `benchmarks/run_quality_benchmark.ts`, `tests/benchmark.test.ts`, `tests/gauntlet/property-and-self-mutation.test.ts` | ~180 | `V-09`, `S10-01/02`, `S15-05`, `S20-08` | Benchmark fails when retrieval/overlay is mutated; sentinel patches applied to temp copies of `pg-store.ts`/`mcp.ts`/`policy.ts`/`sanitizer.ts` achieve 100% kill rate |
| **10** | `[P1]` | **Lock down `template1` + quote all DB names + enforce role `CONNECTION LIMIT`/`temp_file_limit`/`statement_timeout` + `pg_hba` `sameuser`/`reject` + post-provision/restore `aclexplode` invariant** | `packages/tenancy/src/db-per-tenant.ts`, `tests/phase4-grounding-tenancy.test.ts` | ~70 | `V-10`, `S09-04/05`, `S17-10`, `S23-01/02/09` | Tenant A connect to `template1`, `postgres`, Tenant B, and freshly `pg_restore`d DB returns 0 successes; catalog `aclexplode` query returns 0 rows |
| **11** | `[P1]` | **Enforce hard `<2 KB` total envelope cap (`freshness_state` + `non_omittable_risks` strictly first in `_prefix`, capped flags/handles) + fix `bp-ingest` UTF-8 slice & schema compliance** | `packages/query-plane/src/envelope.ts`, `packages/query-plane/src/mcp.ts`, `packages/ingest/src/cli.ts`, `schemas/envelope.schema.json` | ~75 | `V-14`, `S02-07`, `S15-10`, `S17-02` | Property test truncating serialized envelopes at every byte offset guarantees `freshness_state` & `non_omittable_risks` survive; `bp-ingest` envelope validates cleanly against `envelope.schema.json` |
| **12** | `[P1]` | **Hardened base-ref governance gate (no self-authored `Ratchet-Relax:` bypass, signed waivers only, `--config=/dev/null`, append-only `migrations/RELEASED` diff against `$BASE`) + DB-backed per-tenant `FetchTicketLimiter` + authenticated `ProvisionalHold` principals** | `governance/gate.ts`, `packages/grounding/src/policy.ts`, `packages/grounding/src/provisional-holds.ts` | ~140 | `V-13`, `S05-04`, `S20-01/04`, `S23-11` | Unsigned `Ratchet-Relax:` commit rejected; same-PR edit of `0001_init.sql` + ledger rejected; Tenant A flooding CVE tickets leaves Tenant B quota untouched; `"claude"` cannot dismiss holds |

**Total Wave 5 Security Hardening Footprint:** ~1,400 LOC across existing packages + one additive migration (`migrations/overlay/0003_security_hardening.sql`), **0 new runtime services**, closing all 9 `[P0]` and 6 `[P1]` verified live vulnerabilities plus the highest-impact Wave 2 meta-system flaws.
