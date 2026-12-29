# S01 — Ingestion & Schema Architect (`bp-ingest`)

1. The biggest quality leap is a **completeness ledger**: every object in scope is `present`, `absent` or `unobserved`, and only `absent` may retract a fact.
2. Without it, a weaker DB role, a skipped file or a missing frontend looks the same as a deletion and can feed the `RETRACTS_ERROR` cascade.
3. I reproduced the core trap on PostgreSQL 16: a `SELECT`-only role saw **0 constraints** through `information_schema` and **4** through `pg_catalog`, with no error.

> **Evidence limit:** I did not read `blueprint-forge` source. It is not on `machub` or Spark, SSH to `macbook-pro` timed out, and `gh` returned 404 for `Cschaefer732/blueprint-forge`. Statements about existing coverage come from the W1-A census, so treat the proposals as "verify, then add or replace".

## Master Proposal Table

★ marks a rare or counter-intuitive failure mode. All targets are proposed, not measured.

| ID | Proposed Addition / Mechanism | Concrete Failure Class Caught | Upstream Tool / Repo / Standard | Exact Command / Harness / Workflow Design | Measurable Target Metric | Counter-Metric (Noise/FP/Gaming/Maint) | Cost/Host Prereq | Replaces Weak/Prose Check? | Tier (NOW/NEXT/DEFER_WITH_REASON) |
|---|---|---|---|---|---|---|---|---|---|
| S01-01 | ★ Completeness ledger. Tri-state per object, with a coverage scope (role, schemas, paths, frontends) on every run | Partial visibility read as deletion, causing mass false retraction | `bp_overlay` retraction semantics (W1-A) | Retract only if the object was in scope in both runs and the new scope is a superset. Otherwise mark `unobserved` and keep the fact as stale | 0 retractions in a test that downgrades the role or removes a frontend | Permanent `unobserved` can hide real deletions. Report its count and age | Schema change; none extra | Replaces "intake succeeded means complete" | NOW |
| S01-02 | ★ Read Git objects only. Never check out or run `status` on an untrusted repo | Repo config, hooks, `core.fsmonitor` or filters execute code. Replace refs silently substitute content. Dirty worktree is ingested as a commit | `git ls-tree`, `git cat-file --batch` | Design 3. Require a full 40 or 64 hex commit ID; record commit, tree and blob IDs | 0 child processes other than `git` in a hostile-repo fixture | A local repo's own `.git/config` is still parsed. Fetch into a fresh bare repo | `git` only | Replaces branch names and working-tree reads | NOW |
| S01-03 | Skip ledger for size, binary, LFS pointer, submodule (mode 160000), symlink (120000), non-UTF-8 path, case collision, bidi control characters | Silent holes; LFS pointer indexed as source; symlink escape; APFS case collision; Trojan Source | Git tree modes, Git LFS pointer spec, CVE-2021-42574 | Each skip emits `{path, blob, rule, bytes, resolution_hint}`. `.gitignore` applies only to worktree mode, since a commit tree holds tracked files only | listed = parsed + skipped, exactly | Raising the size cap or adding ignores games coverage. Report skipped bytes by rule | None | Replaces silent `continue` | NOW |
| S01-04 | ★ `pg_catalog` is the authority; `information_schema` is never used for existence | Privilege-filtered views drop constraints without an error | PostgreSQL 16 `table_constraints` docs | Design 2. One `REPEATABLE READ READ ONLY` transaction, `lock_timeout`, pinned role | Read-only and owner runs give the same constraint set on fixtures | Catalog layout changes by major version. Keep a per-major fixture matrix | PG16 present on Spark and machub | Replaces `information_schema` queries, if any exist | NOW |
| S01-05 | ★ Zero-row firewall. Never select `pg_stats` value columns or `pg_statistic`; tag literals inside definitions | "Schema-only" intake stores real emails from `most_common_vals` and `histogram_bounds`. Literals also sit in defaults, CHECKs, policies, partial indexes, enum labels, comments, function bodies | PostgreSQL `pg_stats` view | Column allowlist (`null_frac`, `n_distinct`, `avg_width`, `correlation`). Run the S12 secret sanitizer over every definition string. Canary rows in fixtures | 0 canary strings anywhere in outputs, logs and receipts | Sanitizing definitions can corrupt semantics. Keep a digest of the original and mark `redacted` | Ephemeral PG16 | Replaces the "zero customer rows" prose promise | NOW |
| S01-06 | Canonical, deterministic snapshot | False drift from `search_path`, collation, OID order, role, or statistics churn | `pg_dump` also pins `search_path` | `SET LOCAL search_path=''`; sort keys with `COLLATE "C"`; no OIDs or timestamps. Separate `shape_digest` from `observations_digest` | Two runs, different locale and `search_path`: identical `shape_digest` | Over-normalizing hides real changes such as role lists or index opclass | None | Replaces eyeballed diffs | NOW |
| S01-07 | Latent-state findings: `NOT VALID` constraint, invalid index, disabled or replica-only trigger, RLS without `FORCE`, view without `security_invoker`, `SECURITY DEFINER` without pinned `search_path` | Object exists, so it is believed enforced, but it is not | `pg_constraint.convalidated`, `pg_index.indisvalid`, `pg_trigger.tgenabled` | Emit state as a fact attribute, not only presence. One fixture per state | 6 of 6 states detected | Owner bypass of RLS is often intended. Severity comes from overlay policy, not the extractor | None | Replaces existence-only checks | NOW |
| S01-08 | ★ SQLite intake: `mode=ro`, never `immutable=1` on a live file, schema read in one transaction, no copying of rows | `immutable=1` skips locking and change detection and can ignore WAL contents, giving a stale or wrong schema. `PRAGMA foreign_keys` reports the intake connection, not the application | SQLite URI and WAL docs | `PRAGMA trusted_schema=OFF`; read `sqlite_schema`, `table_xinfo`, `index_xinfo`, `foreign_key_list`. If WAL cannot be opened read-only, block with a hint | Fixture with DDL only in the WAL is seen by intake | A read-only open may still need `-shm` access. Virtual tables with unknown modules become `unobserved` | None | Replaces "open the file and read" | NOW |
| S01-09 | SQLite version gate on the **linked library**, per writer process | WAL-reset corruption (3.7.0 to 3.51.2); withdrawn 3.52.0 | sqlite.org `wal.html` §11, `changes.html` | `SELECT sqlite_version(), sqlite_source_id()` inside each runtime. Allow >=3.51.3 except 3.52.0, plus fixed backports 3.50.7 and 3.44.6. Block for stores we write; warn for targets we only read | 100% of writer runtimes recorded | Distro backports keep old version strings and cause false blocks. Allow a signed, expiring source-ID exception | Measured below; `machub` Bun needs a newer SQLite | Replaces CLI `sqlite3 --version` | NOW |
| S01-10 | Migration ledger: per-namespace numbering, chained blob digests, merge-result check | Duplicate numbers from parallel branches; an applied migration edited, renamed or removed | Flyway-style checksums, `git ls-tree` | Namespace = directory. Check duplicates on the merged tree. Any prefix change against the last accepted manifest blocks | 100% detection on edit, delete, rename, duplicate fixtures | Legitimate squashes need an explicit re-baseline record. This repo has `0001` in two directories, so global numbering would false-positive | None | Replaces review-by-eye | NOW |
| S01-11 | ★ Incremental closure with **negative dependencies** | A new header earlier on the include path shadows the old one. No tracked blob changed, so the cache wrongly hits | Ninja depfile limits, ccache direct-mode caveats | Key = source blob + include blobs + failed include probe paths + argv + toolchain and sysroot digests. Invalidate if a probed path appears, including `__has_include` | Incremental output equals a clean rebuild across a mutation corpus | Probe lists grow large. System headers are keyed by sysroot digest | `clang++` on macbook-pro and machub; absent on Spark | Replaces changed-files-only scoping | NEXT: first measure what `closure-hash.ts` covers |
| S01-12 | Execution-safety manifest per frontend wrapper | "Indexing" runs code: cargo build scripts and proc macros, Go toolchain download and cgo, package-manager calls, compiler plugins in `compile_commands.json` | rust-analyzer config, `go/packages`, Clang flags | Disable build scripts and proc macros; `GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0`; reject `-fplugin`, `-Xclang -load`, response files; never pass `--query-driver`. No network, secrets or writable source | 0 unexpected `exec` or network events in canary repos | Disabling execution loses generated code. Report it as `unobserved`, never as absent | Sandbox host `NEEDS_INSTALL` or setup | Replaces "indexers are static" | NEXT |
| S01-13 | Contract intake (OpenAPI, Protobuf, GraphQL, JSON Schema) with local-only reference resolution | Remote `$ref` causes network fetch, SSRF or a mutable contract; cycles; dialect mix-up | OpenAPI 3.1, JSON Schema 2020-12, `buf`, `oasdiff` | Resolve `$ref` only to blobs in the same tree or digest-pinned vendored files; bound depth and size | 0 network calls; every ref resolved or blocked | External refs are common, so early block volume is high. Offer a vendor command in the hint | `buf`, `oasdiff` `NEEDS_INSTALL` | Extends beyond the current seam extractor (unverified) | NEXT |
| S01-14 | Typed block record with mandatory `resolution_hint` | Fail-closed with no next step leads to bypass | RFC 9457 problem details as a model | Design 1. Schema validation in tests; unknown block code fails CI | 100% of block paths carry a valid hint; each hint's verify command tested | Boilerplate hints satisfy the schema. Require `verify_argv` that fails before and passes after | None | Replaces free-text errors | NOW |
| S01-15 | Dogfood determinism gate on `blueprint-forge` | Non-idempotent re-ingest; coverage drop between commits | Existing self-dogfood test (W1-A) | Ingest `45a23d0` twice, then incrementally from `a34f69e` and compare with a clean run | 52 tracked files accounted for; second run writes 0 new facts | Golden files get blindly regenerated. Require a reviewed reason for digest changes | Repo host; PG16 | Strengthens an existing test | NOW |

## Top 3 Concrete Schemas / Runnable Designs

### 1. Run manifest and block record (proposed)

```yaml
$schema: https://json-schema.org/draft/2020-12/schema
type: object
additionalProperties: false
required: [run_id, source, scope, coverage, shape_digest, blocks]
properties:
  run_id: {type: string}
  source:
    type: object
    required: [kind, immutable_id]
    properties:
      kind: {enum: [git, postgres, sqlite, migrations, contract]}
      immutable_id: {type: string}     # commit+tree, or snapshot digest
  scope: {type: object}                # role, schemas, paths, frontend+version
  coverage:
    type: object
    required: [listed, parsed, skipped, unobserved]
    properties:
      listed: {type: integer}
      parsed: {type: integer}
      skipped: {type: integer}
      unobserved: {type: array, items: {type: string}}
  shape_digest: {type: string, pattern: "^sha256:[0-9a-f]{64}$"}
  observations_digest: {type: string}
  blocks:
    type: array
    items:
      type: object
      additionalProperties: false
      required: [code, subject, effect, resolution_hint]
      properties:
        code: {enum: [SCOPE_SHRUNK, FRONTEND_MISSING, VERSION_FLOOR, MIGRATION_PREFIX_CHANGED,
                      MIGRATION_DUPLICATE, REMOTE_REF, UNSAFE_COMPILE_FLAG, WAL_UNREADABLE]}
        subject: {type: string}
        effect: {enum: [run_blocked, object_unobserved]}
        resolution_hint:
          type: object
          additionalProperties: false
          required: [action, verify_argv, owner, safe_to_automate]
          properties:
            action: {type: string, minLength: 20}
            fix_argv: {type: array, items: {type: string}}
            verify_argv: {type: array, minItems: 1, items: {type: string}}
            owner: {enum: [agent, operator, repo_maintainer, dba]}
            safe_to_automate: {type: boolean}
```

`coverage.listed` must equal `parsed + skipped + len(unobserved)`. JSON Schema cannot express this, so assert it in code.

### 2. PostgreSQL catalog extraction (core ran on `postgres:16`)

```sql
BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL search_path = '';
SET LOCAL statement_timeout = '30s';
SET LOCAL lock_timeout = '2s';
WITH rel AS (
  SELECT c.oid, n.nspname, c.relname, c.relkind, c.relrowsecurity, c.relforcerowsecurity, c.reloptions
  FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema' AND c.relkind IN ('r','p','v','m','f')
), obj AS (
  SELECT 'relation' AS kind, pg_catalog.format('%I.%I',nspname,relname) AS key,
    pg_catalog.jsonb_build_object('relkind',relkind,'rls',relrowsecurity,'force_rls',relforcerowsecurity,
      'options',reloptions,'viewdef',CASE WHEN relkind IN ('v','m') THEN pg_catalog.pg_get_viewdef(oid) END) AS def
  FROM rel
  UNION ALL SELECT 'column', pg_catalog.format('%I.%I.%I',r.nspname,r.relname,a.attname),
    pg_catalog.jsonb_build_object('type',pg_catalog.format_type(a.atttypid,a.atttypmod),
      'notnull',a.attnotnull,'default',pg_catalog.pg_get_expr(d.adbin,d.adrelid))
    FROM rel r JOIN pg_catalog.pg_attribute a ON a.attrelid=r.oid AND a.attnum>0 AND NOT a.attisdropped
    LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
  UNION ALL SELECT 'constraint', pg_catalog.format('%I.%I.%I',r.nspname,r.relname,k.conname),
    pg_catalog.jsonb_build_object('type',k.contype,'validated',k.convalidated,
      'def',pg_catalog.pg_get_constraintdef(k.oid))
    FROM pg_catalog.pg_constraint k JOIN rel r ON r.oid=k.conrelid
  UNION ALL SELECT 'index', pg_catalog.format('%I.%I',r.nspname,ic.relname),
    pg_catalog.jsonb_build_object('valid',i.indisvalid,'ready',i.indisready,
      'def',pg_catalog.pg_get_indexdef(i.indexrelid))
    FROM pg_catalog.pg_index i JOIN rel r ON r.oid=i.indrelid
    JOIN pg_catalog.pg_class ic ON ic.oid=i.indexrelid
  UNION ALL SELECT 'policy', pg_catalog.format('%I.%I.%I',r.nspname,r.relname,p.polname),
    pg_catalog.jsonb_build_object('cmd',p.polcmd,'permissive',p.polpermissive,
      'roles',(SELECT pg_catalog.jsonb_agg(CASE WHEN x=0 THEN 'public'
                 ELSE pg_catalog.pg_get_userbyid(x)::text END ORDER BY 1)
               FROM pg_catalog.unnest(p.polroles) x),
      'using',pg_catalog.pg_get_expr(p.polqual,p.polrelid),
      'check',pg_catalog.pg_get_expr(p.polwithcheck,p.polrelid))
    FROM pg_catalog.pg_policy p JOIN rel r ON r.oid=p.polrelid
  UNION ALL SELECT 'trigger', pg_catalog.format('%I.%I.%I',r.nspname,r.relname,t.tgname),
    pg_catalog.jsonb_build_object('enabled',t.tgenabled,'def',pg_catalog.pg_get_triggerdef(t.oid))
    FROM pg_catalog.pg_trigger t JOIN rel r ON r.oid=t.tgrelid WHERE NOT t.tgisinternal
)
SELECT kind, key, def FROM obj ORDER BY kind, key COLLATE "C";
ROLLBACK;
```

**Observed** (Spark, throwaway container, no network, synthetic data, removal confirmed):

| Check | Result |
|---|---|
| Constraints via `information_schema`, `SELECT`-only role | 0 |
| Constraints via `pg_catalog`, same role | 4 |
| Extraction as that role | 2 relations, 5 columns, 4 constraints, 2 indexes, 1 policy; keys unique |
| `pg_stats` as owner | returned literal synthetic emails and enum-like values |
| `pg_stats` as that role, RLS table and unanalyzed table | 0 rows |

- The run used this query with a per-kind count and digest as the final `SELECT`.
- The trigger branch ran but the fixture had no triggers, so its output is untested.
- **Not yet covered:** extensions, functions, types and domains, sequences (omit `last_value`), event triggers, publications, grants, partitions and inheritance, bloat shape.

### 3. Zero-exec Git intake and dogfood harness (not executed)

```bash
#!/usr/bin/env bash
set -euo pipefail
URL=$1 SHA=$2                     # SHA: full commit id
[[ $SHA =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]]
D=$(mktemp -d)
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_NO_REPLACE_OBJECTS=1 GIT_TERMINAL_PROMPT=0
FMT=sha1; [[ ${#SHA} == 64 ]] && FMT=sha256
git init -q --bare --template= --object-format="$FMT" "$D"
git -C "$D" -c protocol.ext.allow=never -c transfer.fsckObjects=true \
  fetch -q --no-tags --depth=1 -- "$URL" "$SHA"
test "$(git -C "$D" rev-parse 'FETCH_HEAD^{commit}')" = "$SHA"
git -C "$D" ls-tree -r -z -l --full-tree "$SHA^{tree}" > "$D/tree.z"   # mode type oid size path
# Parser reads tree.z, applies S01-03, then streams allowed oids to: git cat-file --batch
echo "$D"
```

Dogfood sequence, using proposed flags that I have not checked against the current CLI:

```bash
bp-ingest repo --url "$REPO" --commit 45a23d0<full-sha> --out a.json
bp-ingest repo --url "$REPO" --commit 45a23d0<full-sha> --out b.json
cmp <(jq -S 'del(.run_id)' a.json) <(jq -S 'del(.run_id)' b.json)
bp-ingest repo --url "$REPO" --commit 45a23d0<full-sha> --since a34f69e<full-sha> --out inc.json
test "$(jq -r .shape_digest inc.json)" = "$(jq -r .shape_digest a.json)"
```

- Private remotes need a narrowly scoped credential passed explicitly, because global config is disabled.
- Migration history checks need more than `--depth=1`.

## Honest Caveats & Citations

**SQLite versions observed today**

| Host | Bun `bun:sqlite` | Python `sqlite3` |
|---|---|---|
| `machub` | 3.43.2 (below the floor) | 3.55.0 |
| `spark` | 3.54.1 | 3.45.1 (Ubuntu `-1ubuntu2.7`; backport of the fix unverified) |

- `macbook-pro` runtime libraries are unverified. Its CLI is 3.51.0 per W1-B.
- [SQLite WAL-reset bug](https://sqlite.org/wal.html) needs concurrent connections writing or checkpointing. SQLite calls it rare and not an emergency, so I recommend blocking only for stores you write.
- A flat ">=3.51.3" floor rejects the fixed 3.50.7 and 3.44.6 backports listed there and in your charter's scope. S01-09 allows them; drop that if you want the strict floor. See also [release history](https://sqlite.org/changes.html) and [URI parameters](https://sqlite.org/uri.html).
- [scip-clang](https://github.com/sourcegraph/scip-clang) is beta, does not support precompiled headers, and lists release binaries only for x86_64 Linux and arm64 macOS. Spark is aarch64 Linux, so use an arm64 Mac, a new x86_64 host (`NEEDS_NEW_HOST`) or an unverified source build.
- `scip-clang`, `scip-typescript`, `clang-tidy`, `buf` and `oasdiff` are `NEEDS_INSTALL`. `clangd` availability is unverified.
- `go` is missing on Spark. `tsc` is missing on `machub`. `machub`'s `rust-analyzer` answered with an "Unknown binary" error, so treat it as not installed despite the matrix's `YES`.
- PostgreSQL [catalog access does not fully follow transaction isolation](https://www.postgresql.org/docs/16/mvcc-caveats.html), and `pg_get_*def` functions are affected. Re-read and compare, or block, if DDL runs during intake.
- `pg_get_viewdef` takes a lock on the view, hence `lock_timeout`. Standby statistics differ from the primary (unverified here).
- [`table_constraints` is privilege-filtered](https://www.postgresql.org/docs/16/infoschema-table-constraints.html). [`pg_stats`](https://www.postgresql.org/docs/16/view-pg-stats.html) is safe for roles with no read access, but shows real values to roles that have it.
- [Row security](https://www.postgresql.org/docs/16/ddl-rowsecurity.html): superusers and `BYPASSRLS` bypass it; owners normally do unless `FORCE` is set.
- [`git cat-file`](https://git-scm.com/docs/git-cat-file) `--textconv` and `--filters` must stay off. Fetching by commit ID depends on server support.
- W1-B's `perf_event_paranoid=4`, `unprivileged_bpf_disabled=2`, `/dev/kvm` and SIP limits matter to runtime work (S12), not to this static intake.

## Adversarial Self-Check

### How these can be gamed or mislead

| Items | Risk | Guard |
|---|---|---|
| 01 | Narrowing scope makes every run "complete" | Alert when scope shrinks; pin scope in reviewed config |
| 02 | Zero-exec intake still parses hostile data with `git` and parsers | Patch `git`, cap resources; this is not a sandbox |
| 03 | Coverage ratio improves by ignoring hard files | Report bytes and symbols skipped, not only file counts |
| 04, 07 | A catalog match proves declared shape, not runtime enforcement | Label facts `declared`; leave behavior to S12 and S14 |
| 05 | Canary tests pass while an unanticipated literal leaks | Treat all definition strings as sensitive; restrict artifact access |
| 06, 15 | Identical digests can be identically wrong | Keep mutation fixtures where the digest **must** change |
| 07 | Alert fatigue from intentional no-`FORCE` RLS | Expiring, owner-signed waivers |
| 09 | A version string does not prove the patch is present | Record `sqlite_source_id()`; time-limit exceptions |
| 10 | Re-baselining becomes a routine bypass | Count re-baselines and require a reason |
| 11 | Cache equals clean build only on the tested corpus | Run a periodic full rebuild and diff |
| 12 | No observed `exec` in canaries does not prove none is possible | Enforce in the sandbox, not by flags alone |
| 14 | Hints exist but are useless | Test `verify_argv` both ways |

### Already covered per W1-A (not inspected)
- **Intake and CLI:** DB, repo and codebase intake and `bp-ingest` exist with a self-dogfood test. S01 should harden them, not add a second pipeline.
- **C++ frontend:** closure hashing, PCH-disabled compile commands, a Clang sandbox and a fail-closed `scip-clang` adapter are reported. S01-11 and S01-12 are only the possible gaps.
- **Retraction and concurrency:** CAS, `RETRACTS_ERROR` and taint exist. S01-01 supplies the input they need and does not replace them.
- **Trace sanitizer:** reuse it for S01-05 instead of writing another.

### Not worth building
- **A custom C++, TypeScript, Go or Rust parser:** it would drift from the real compiler.
- **Row sampling to infer semantics:** it breaks the zero-row rule.
- **Replaying migrations by default to detect drift:** it executes repo SQL. Make it an explicit mode in a network-less ephemeral container.
- **Exact bloat measurement:** `pgstattuple` reads table pages and needs extra privilege. Keep catalog estimates, labelled as estimates.

### Open before building
- Check `db-intake.ts` for `information_schema` use and `pg_stats` value columns. These are the two most likely live defects, and both are unverified.
- Confirm where the repo's remote is. If `macbook-pro` holds the only copy, back it up.
