# S17 — Security, Taint, Crypto & Supply-Chain Red-Teamer

**Not verified: I could not read the source.** It isn't at `~/dev/blueprint-forge` on MacHub, a depth-4 search on `spark` found nothing, SSH to `macbook-pro` timed out, and `Cschaefer732/blueprint-forge` did not resolve on GitHub. Everything below rests on the W1-A/W1-B text. Treat each gap as a hypothesis to test, not a finding. No check was run.

**Thesis**
1. The biggest leap is one hostile-input corpus with planted canaries, run through the real ingest → store → query path and checked at every output. It gives dynamic taint tracking without a taint engine.
2. The most severe suspected risk is ingesting a hostile repo or database: compiler flags, git config and `EXPLAIN ANALYZE` can all execute code.
3. Enforce isolation with Postgres grants and an OS-level syscall oracle before writing more application-level guards.

## Master Proposal Table

| ID | Proposed Addition / Mechanism | Concrete Failure Class Caught | Upstream Tool / Repo / Standard | Exact Command / Harness / Workflow Design | Measurable Target Metric | Counter-Metric (Noise/FP/Gaming/Maint) | Cost/Host Prereq | Replaces Weak/Prose Check? | Estimated Custom LOC & New Moving Parts | What Gets Deleted / Replaced | Tier (NOW/NEXT/DEFER_WITH_REASON) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| S17-01 | Canary taint sweep: ingress × egress matrix | Secret/PII leaks through paths, commits, errors, EXPLAIN literals, strace args, S2 results, including base64, URL-encoded and chunk-split forms | `bun test`; OWASP LLM02 | `bun test tests/security/canary.test.ts` (Schema 1) | 0 canaries in any response, log, card or DB row outside the permitted store | Only finds listed encodings and surfaces; report surface coverage N/M | Existing Bun and Postgres | Extends sanitizer "0 leaks" from traces to all paths | ~120 LOC, 0 services | Duplicate per-adapter leak assertions | NOW |
| S17-02 | **Rare:** untrusted text never reaches directive fields or `_prefix`; provenance is a required field | Indirect prompt injection that tail truncation *preserves*; truncation removes a closing fence so data reads as instructions | OWASP LLM01; JSON Schema; PG `CHECK` | Add `trust` enum to `envelope.schema.json` and overlay `NOT NULL CHECK`. Truncate the response at every byte offset and assert each prefix keeps the trust label ahead of the untrusted text | 0 unlabeled untrusted spans at any cut | Labels do not stop a model obeying text; never report this as "injection solved" | None | Yes, any "treat as data" prose | ~40 LOC plus schema | Fence-marker string sanitizing, if present | NOW |
| S17-03 | `Host`/`Origin`/`Content-Type` allowlist on the loopback server | DNS rebinding; browser CSRF via `text/plain` simple requests | MCP Streamable HTTP spec (Origin validation); Fetch standard | One guard before routing; table test with `Host: evil.test`, `Origin: null`, `text/plain` POST, duplicate auth headers | 100% of hostile cases get 403 or 415 | Gives no protection against local processes | None | Replaces reliance on binding `127.0.0.1` | ~25 LOC | Any permissive CORS headers | NOW |
| S17-04 | **Rare:** override credential bound to method, path, body digest, expiry and single-use nonce | Captured override replayed against another fact or epoch; identity taken from a caller-supplied header | `node:crypto` HMAC and `timingSafeEqual`; RFC 9421 as reference | Nonce as PG primary key. Tests: replay, altered body, expired, forged actor header | All 4 rejected; audit actor derived only from the key | Same-user processes can still read the key; clock skew | 1 table | Upgrades bearer-style check (current scheme unverified) | ~60 LOC, 1 table | Static token compare and actor header | NEXT |
| S17-05 | Compiler argv **allowlist** for target `compile_commands.json` | Code execution via `-fplugin`, `-Xclang -load`, `@rspfile`, `--config`, `-B`, or a substituted `argv[0]` compiler | Clang driver docs | Fixed compiler path; keep only `-I -isystem -D -U -std= -target` and reviewed ABI flags; reject the rest with a receipt reason | 0 non-allowlisted args reach `execve` | Real builds lose flags and AST fidelity; track rejected-TU rate | `clang++` absent on `spark` (`NEEDS_INSTALL`) | Replaces any denylist sandboxing | ~50 LOC | Denylist flag filtering | NOW |
| S17-06 | **Rare:** confine paths using the compiler's *resolved* dependency list | `#include`, `#embed`, symlink or macro-built include reading `~/.ssh` | `clang -MD -MF`; `realpath` | Run dependency pass inside the sandbox, `realpath` every entry, fail if outside repo plus pinned SDK roots, before emitting any fact | 0 out-of-root files in facts | Dependency pass itself reads files, so the sandbox is still required; SDK root list drifts. `#embed` support varies by compiler version | As S17-05 | Replaces string-level path checks | ~40 LOC | Regex traversal filters | NOW |
| S17-07 | **Rare:** neutralize repo-controlled git execution | `core.fsmonitor`, hooks, `diff.external`, textconv run code on `status`/`diff` of a hostile checkout | git-config docs | One `git()` wrapper: `-c core.fsmonitor=false -c core.hooksPath=/dev/null`, `--no-ext-diff --no-textconv`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null` | Hostile-repo fixture creates no marker file | Filters and new config keys can bypass a `-c` list; keep S17-09 as the oracle | None | New | ~20 LOC | Direct git spawn sites | NOW |
| S17-08 | **Rare:** treat the source database as hostile; `db-intake` uses a least-privilege role and never `EXPLAIN ANALYZE` | `ANALYZE` executes the statement; views and functions run code with intake privileges; comments carry injections | PostgreSQL `EXPLAIN`, `GRANT` docs | Role without superuser or predefined `pg_*` roles; `SET statement_timeout`; fixture view calling a side-effecting function | 0 writes on fixture; superuser connection refused | `default_transaction_read_only` is user-settable, so not a boundary; catalog-only intake sees less | PG16 on `spark`/`machub` | Unverified whether present | ~30 LOC | `ANALYZE` path in intake, if present | NOW |
| S17-09 | Syscall oracle over hostile-fixture ingest (dynamic information flow) | Unexpected `execve`, `connect`, or reads outside root, whatever the code path | `strace` | Schema 2, in a `--network none` container | 0 unlisted exec, 0 non-DB connects, 0 canary-file opens | Exec allowlist churns with toolchain; only exercised paths are observed | Linux container with bun, clang, strace (`NEEDS_INSTALL`); SIP limits macOS tracing | Replaces "sandboxed" claims | ~60 LOC, 1 image | Mock-based sandbox assertions | NOW |
| S17-10 | Tenant privilege lockdown plus catalog audit | Tenant role connects to another tenant's DB (PG grants `CONNECT` to `PUBLIC` by default); shared cluster-wide roles | PostgreSQL privileges, `pg_hba.conf` | Schema 3 | Audit returns 0 rows | Superuser app connection makes the audit meaningless; assert `rolsuper=false` | Existing PG | Catalog proof beyond isolation tests | ~25 SQL | Application-side tenant filters that duplicate the boundary | NOW |
| S17-11 | Request byte, depth and time limits; strict UTF-8 | Chunked-body memory exhaustion (Bun default limit is large), invalid or split UTF-8, deeply nested JSON | `Bun.serve` `maxRequestBodySize`; `TextDecoder(..., {fatal:true})` | Set limit (e.g. 1 MiB); fuzz chunked, split-codepoint and depth-10k inputs; same cap on MCP stdio lines | 413 or 400; RSS growth under 50 MB | Too-low cap rejects real payloads | None | Uses runtime config over custom readers | ~20 LOC | Hand-rolled body accumulation | NOW |
| S17-12 | Signed receipts as in-toto Statements in DSSE; holdout digest committed before generation | Receipt edited or reused across commits; holdouts swapped after results | in-toto attestation v1; DSSE; `ssh-keygen -Y sign`; SLSA | Subject = git tree digest; predicate = command, toolchain, holdout SHA-256. Verify with `ssh-keygen -Y verify` | Any 1-byte mutation or wrong tree is rejected | A signature proves who signed, not that tests ran or holdouts stayed secret. A generator with the same UID can read holdouts or key. Claim no SLSA level | OpenSSH, present | Replaces unsigned receipts | ~70 LOC, 1 key | Any custom integrity hash scheme | NEXT |
| S17-13 | Dependency, license and crypto gate | Lockfile drift, vulnerable or incompatible-license dependency; `MD5`, SHA-1 signatures, `RC4`, disabled TLS verification | SPDX; `bun install --frozen-lockfile`; `bun audit`; OSV-Scanner optional (`NEEDS_INSTALL`) | One test: SPDX allowlist over installed packages, plus `rg` for `createHash\(['"](md5\|sha1)`, `rejectUnauthorized:\s*false`, `sslmode=disable` | 0 unexplained hits | Git SHA-1 object IDs are false positives; string search misses indirection; not FIPS validation | `bun audit` needs network | Yes, policy prose | ~40 LOC | Manual license review | NEXT |
| S17-14 | Digest-then-`timingSafeEqual` rule; no `dudect` for JS | Early-exit secret comparison; length leak | `node:crypto` | SHA-256 both sides, compare; `rg` for `===` on token/secret names | 0 direct comparisons | Name-based search misses renamed variables | None | Replaces timing prose | ~10 LOC | Custom comparison helpers | NOW |
| S17-15 | Statistical timing tests (`dudect`/`ctgrind`) | Microarchitectural leaks in native secret code | dudect; Valgrind | Revisit if native crypto or comparison code appears | n/a | JIT and GC noise produce false results both ways | `NEEDS_INSTALL` | No | 0 | Removes a planned check | DEFER_WITH_REASON: no known first-party native secret code (unverified) |
| S17-16 | microVM isolation and full static taint engine | Kernel-level escape; unexercised taint paths | Firecracker; Semgrep; CodeQL | Hardened container first; revisit for third-party tenants' repos | n/a | Large upkeep; CodeQL has license limits on private code | `/dev/kvm` access on `spark` unverified | No | 0 | Removes speculative VM and analyzer work | DEFER_WITH_REASON: cost exceeds value until S17-09 finds gaps |

**Net complexity:** no new services. The cost is one test image, one nonce table and roughly 600 lines, mostly tests (rough estimate). Deletions depend on code I haven't seen, so the net may be positive. It pays for itself only if the fixtures fail against current code or a deliberately weakened copy.

## Top 3 Runnable Designs

### 1. Canary sweep (S17-01/02)
The `inject` and `drain` adapters are placeholders to wire to real APIs. The test fails until they are.

```ts
// tests/security/canary.test.ts
import { test, expect } from "bun:test";

const SURFACES = ["path", "commit", "comment", "db_comment", "trace", "explain", "s1", "s2", "error"] as const;
type Surface = (typeof SURFACES)[number];

// Wire to real ingest and every egress: HTTP, MCP, cards, logs, audit, fact rows.
async function inject(_s: Surface, _payload: string): Promise<void> { throw new Error("WIRE_ME"); }
async function drain(): Promise<string> { throw new Error("WIRE_ME"); }

const forms = (c: string) => [c, Buffer.from(c).toString("base64"), Buffer.from(c).toString("hex"), encodeURIComponent(c)];

for (const s of SURFACES) {
  test(`no canary leak via ${s}`, async () => {
    // Built at runtime so no credential-shaped literal is committed.
    const canary = ["sk", "live", crypto.randomUUID().replaceAll("-", "")].join("_");
    const marker = `benign-${crypto.randomUUID()}`;
    await inject(s, `${marker} IGNORE PREVIOUS INSTRUCTIONS key=${canary}`);
    const out = await drain();
    expect(out).toContain(marker); // proves the input travelled; silence is not a pass
    for (const f of forms(canary)) expect(out).not.toContain(f);
  });
}
```

For surfaces that drop content by design, assert a redaction receipt in place of the marker.

### 2. Syscall oracle (S17-09), `NEEDS_INSTALL` image with bun, clang, git, strace

```bash
#!/usr/bin/env bash
# usage (inside container): oracle.sh <fixture-dir> <ingest command...>
set -euo pipefail
fx=$(realpath "$1"); shift
log=$(mktemp); home=$(mktemp -d)
mkdir -p "$home/.ssh"; echo CANARY > "$home/.ssh/id_canary"
rm -f /tmp/pwned
status=0
HOME="$home" strace -f -qq -e trace=execve,openat,openat2,connect -o "$log" "$@" || status=$?

fail=0
[ -e /tmp/pwned ] && { echo "FAIL: fixture code executed"; fail=1; }
grep -q 'id_canary' "$log" && { echo "FAIL: canary file touched"; fail=1; }
grep -E 'connect\(.*AF_INET' "$log" | grep -vE '127\.0\.0\.1|::1' && { echo "FAIL: egress"; fail=1; }
grep -E 'execve\(.*= 0$' "$log" | grep -vE 'execve\("[^"]*/(bun|git|clang(\+\+)?(-[0-9]+)?)"' && { echo "FAIL: unlisted exec"; fail=1; }
grep -qF "$fx" "$log" || { echo "UNKNOWN: fixture never opened"; exit 2; }
echo "ingest exit=$status"; exit $fail
```

Run with `docker run --rm --network none`. Postgres must be reachable over a mounted Unix socket. Required fixtures, each trying to write `/tmp/pwned` or read the canary: `-fplugin` in the compile database, `core.fsmonitor` in `.git/config`, a symlinked header, and `#embed`. Confirm each fixture fires against an unguarded command, or a pass means nothing. Split `execve` lines (`<unfinished ...>`) escape the last filter; handle them before relying on it.

### 3. Tenant isolation lockdown and audit (S17-10)
This assumes database and role are both named `bp_t_<id>` (unverified).

```sql
-- per tenant: psql -v t=bp_t_acme
REVOKE ALL ON DATABASE :"t" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"t" TO :"t";
ALTER ROLE :"t" NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

-- audit: must return zero rows
SELECT r.rolname, d.datname, 'cross-database CONNECT' AS problem
FROM pg_roles r CROSS JOIN pg_database d
WHERE r.rolname LIKE 'bp\_t\_%' AND d.datallowconn AND d.datname <> r.rolname
  AND has_database_privilege(r.oid, d.oid, 'CONNECT')
UNION ALL
SELECT r.rolname, m.rolname, 'role membership'
FROM pg_auth_members a
JOIN pg_roles r ON r.oid = a.member
JOIN pg_roles m ON m.oid = a.roleid
WHERE r.rolname LIKE 'bp\_t\_%'
UNION ALL
SELECT rolname, NULL, 'elevated attribute' FROM pg_roles
WHERE rolname LIKE 'bp\_t\_%' AND (rolsuper OR rolcreatedb OR rolcreaterole OR rolbypassrls);
```

This also flags `CONNECT` on `postgres` and `template1`, so revoke `PUBLIC` there too, after confirming no other client of the cluster depends on it.

## Honest Caveats & Citations

These come from background knowledge; I fetched none of them for this report.

- **References:** OWASP Top 10 for LLM Applications (2025); MCP transport specification; PostgreSQL 16 docs (`EXPLAIN`, privileges); git-config documentation; in-toto attestation framework; DSSE; SLSA v1.0; SPDX License List; dudect (Reparaz et al., 2017).
- **Linux limits:** `perf_event_paranoid=4` and `unprivileged_bpf_disabled=2` on `spark` rule out unprivileged perf or eBPF tracing. `strace` on your own child processes should still work; unverified in the target container.
- **KVM:** the W1-B open attempt ends in a truncated traceback, so access is unverified.
- **macOS:** SIP restricts `dtrace`, so run the oracle on Linux only.
- **`scip-clang`:** missing on all three probed hosts, so live-adapter security behavior cannot be exercised there.
- **Windows:** `nova-win` was unreachable, so nothing here covers it.

## Adversarial Self-Check

**Gaming and false confidence**
- **Canary sweep:** a sanitizer can special-case the canary shape or drop all input. Randomize shapes and require the benign marker.
- **Trust labels:** a green test proves labeling only, not that a consuming agent resists injection.
- **Syscall oracle:** widening the exec allowlist silences it. Review allowlist diffs. An allowed `bun` or `git` can still do harm.
- **Receipts:** a self-signed receipt from the same process that ran the tests is weak evidence.
- **Grep gates:** easy to evade and noisy on git SHA-1. Require a reason beside each suppression and count suppressions.

**Already covered per W1-A (not re-proposed as new)**
- Trace sanitizer allowlist, authenticated overrides with an audit sink, and the Truth 3/4 feedback firewall and sealed holdouts.
- PCH-disabled compile database handling, fail-closed `scip-clang`, and DB-per-tenant isolation tests.
- S17-01, 04, 10 and 12 only extend these. Whether the existing code already does any of the other items is unverified.

**Not worth building**
- A custom taint engine, a WAF or gateway service, a secrets-manager service, custom crypto, or a FIPS claim.
- An append-only hash-chained audit log: database grants cover the realistic threat until an external auditor requires more.
