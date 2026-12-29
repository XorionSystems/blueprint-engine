# S12 — Deep Tracing, Profiling & Observability Engineer

**Thesis:** The biggest quality leap with the fewest moving parts is one span contract with a JSON-lines exporter, checked by SQL in the ephemeral Postgres 16 the tests already boot. That check covers orphans, lost parents, abandoned spans and un-exercised `BP-XXX-NNN` invariants. There is no collector, no new service and no eBPF. Failures usually hide in the traces that never got written, such as SIGKILLed workers, MCP stdio calls with no headers, and tracers that leak the secrets they capture. A write-ahead start-record, a canary audit over every artifact (including the tracer's own output), and `docker --network none` plus `strace -s 0` for observed least-privilege cover those cases with stdlib and upstream tools.

*Scope note:* I did not read source. Repo facts come only from W1-A and W1-B. Anything about internal code that I could not confirm is marked `unverified`.

## 2. Master Proposal Table

| ID | Proposed Addition / Mechanism | Concrete Failure Class Caught | Upstream Tool / Repo / Standard | Exact Command / Harness / Workflow Design | Measurable Target Metric | Counter-Metric (Noise/FP/Gaming/Maint) | Cost/Host Prereq | Replaces Weak/Prose Check? | Estimated Custom LOC & New Moving Parts | What Gets Deleted / Replaced | Tier |
|---|---|---|---|---|---|---|---|---|---|---|---|
| S12-01 | **Span contract + SQL orphan detector.** An in-process OTLP/JSON-lines file exporter loads into a test-only `bp_trace.spans` table in the existing ephemeral PG16 (no collector). | Orphan spans, split traces, multi-root traces, child outside parent, "traced" requests with no spans | OTel API/SDK JS, OTLP/JSON, W3C Trace Context | `BP_TRACE_FILE=$T/spans.jsonl bun test`, then `psql -f trace-invariants.sql`. See §3.1. | 0 orphans, exactly 1 root per trace, 100% of HTTP/MCP handlers emit a span | The detector passes if tracing is silently off. Mitigation: floor of ≥N spans per test file. | None (bun and PG16 already in tests). | Replaces the prose "spans propagate" claim. | ~120 LOC TS exporter + 40 SQL, 0 services | Nothing today. Pays for itself because it is the base for S12-02/03/06/07/10. | NOW |
| S12-02 | **Boundary propagation matrix, incl. untrusted ingress.** HTTP uses `traceparent`. MCP stdio/HTTP uses `params._meta.traceparent` (stdio has no headers). PG uses a sqlcommenter-style `/*traceparent='…'*/` prefix. Subprocesses use `TRACEPARENT` env. Worker/lease rows use a `traceparent` column. Inbound headers from untrusted callers become a **span link**, never the parent. | Broken trace at async/subprocess boundaries. **Rare:** a client-supplied `traceparent` forges trace IDs or the sampled flag, poisons or reads another tenant's traces, or is truncated at the 8 KB header cap. | W3C Trace Context L1, OTel env-carrier spec, sqlcommenter, MCP `_meta` (trace-in-`_meta` is a proposal, `unverified`) | A `propagation.test.ts` drives each hop with a fixed trace id. SQL asserts the same `trace_id` on the HTTP, MCP, PG (`pg_stat_activity.query` / PG log), child process and worker spans. A hostile case sends a forged `00-…-01` and asserts a new root plus a link. | 5/5 hops share a trace id. Forged-ingress case yields 0 parent adoptions. | Per-query comments defeat `pg_stat_statements` grouping (unique text). Mitigation: put the comment in a `SET LOCAL application_name`-free tag. Decide per hop, `unverified`. | None | Replaces implicit propagation. | ~90 LOC + 1 migration column (`overlay/0003`) | Any ad-hoc request-id logging (`unverified` whether it exists). | NOW |
| S12-03 | **Trace-to-Contract-ID canary invariant spans.** Each invariant check emits a `bp.invariant` event with `bp.contract.id=BP-XXX-NNN` and `outcome=pass/fail`. A coverage query diffs declared IDs against IDs observed in traces. | **Vacuous green:** an invariant that never executed. Dead contract. Silent no-op checker. | OTel span events | `SELECT id FROM declared_contracts EXCEPT SELECT attrs->>'bp.contract.id' FROM spans WHERE name='bp.invariant'`. Declared IDs are extracted from `schemas/*.json` and `docs/` by a 15-line grep. | 100% declared IDs observed in the full suite; 0 `outcome=fail` | Gaming: emitting the event without evaluating. Mitigation: the event is emitted inside the assertion helper, not beside it. | None | Replaces "tests cover invariants" prose. | ~60 LOC | Nothing; this is a mutation-style check for tests. | NOW |
| S12-04 | **Static-vs-Dynamic drift: new dynamic edge feeds only** into the existing `drift-detector.ts` union (no new engine). Feeds are span-derived call edges and `strace`-derived file/network edges. | Static graph says "no network/file edge" but runtime has one; dynamic dispatch invisible to SCIP. | Existing `CONTRACT_DRIFT`; `strace` 6.8 on spark | Adapter: `strace -f -qq -yy -s 0 -e trace=%network,%file,%process -o $T/st.log -- <cmd>` is parsed into `(syscall, path/addr)` edges. The union is run against the static seam set. | Drift recall on seeded mutants (a planted `connect()`): 100%. Real-run drift count tracked, expect 0. | FP from loader noise (`/etc/ld.so.cache`, `/proc`). Mitigation: path allowlist file. | spark only; Yama `ptrace_scope` `unverified` (child tracing should work). | Replaces eyeballing syscalls. | ~70 LOC adapter into existing `adapters.ts` | Reuses drift-detector. Adds an input, not a new engine. | NOW |
| S12-05 | **Observed least-privilege vs declared.** The declared policy YAML (egress hosts, writable paths, syscall classes, PG grants) is checked against observed behaviour. Run under `docker run --network none` (zero egress by construction), plus the S12-04 strace log. PG: observed tables touched vs `has_table_privilege` per role. | Over-broad grants, undeclared egress, writes outside the tenant dir. **Rare:** a grant never exercised that persists forever (privilege creep). | Docker `--network none`, `--security-opt seccomp=`, PG `pg_stat_statements`/`auto_explain` | See §3.3. `docker run --rm --network none -v $T:/out …`, then the `policy-diff` script. | Observed ⊆ declared (0 violations). Unused grants reported. | Over-tight policy breaks legitimate runs. Policy is written from a recorded baseline and reviewed as a diff. | Docker on all hosts. User namespaces are not needed. | Replaces prose "least privilege". | ~80 LOC + 1 YAML | Nothing; the YAML supersedes README claims. | NOW |
| S12-06 | **Tail-based sampling in-process.** Buffer spans per trace (bounded) and decide at root end: keep 100% of error, slow (>p99 budget) and drift traces, plus 1% of the rest. Tests use `parentbased_always_on`. | **Rare:** the sampled flag inherited from upstream drops exactly the drift/error evidence. Head sampling is blind to failures. | OTel sampler spec; collector `tail_sampling` is the rejected alternative (extra service) | ~30 LOC `onEnd` hook with a cap of 256 traces and 10k spans, with eviction counted. | Error/slow/drift retention = 100% over fault-injection runs | Buffer overflow loses spans. Counter-metric: `bp.spans.evicted` must be 0 in CI. | None | N/A | ~40 LOC | Collector deployment (never built) | NEXT |
| S12-07 | **Cardinality guard.** An attribute allowlist per span name with a max distinct-value budget, enforced at the exporter and asserted in CI. Tenant, SHA and SQL text are banned as span *names*. | Metric/trace cardinality explosions. **Rare:** DB-per-tenant names embedded in span names leak tenancy and blow up the index. | OTel View/attribute limits | `SELECT key, count(DISTINCT v) FROM spans, jsonb_each_text(attrs) GROUP BY key HAVING count(DISTINCT v) > $budget` | 0 keys over budget; 0 span names with high-cardinality tokens | The budget set too high is gamed. Budgets are checked in as a reviewed file. | None | N/A | ~25 LOC SQL + 15 exporter | Nothing | NOW |
| S12-08 | **Canary secret/PII audit across ALL outputs, including the tracer.** Plant unique `BPCANARY_<rand>` values in env, DB rows, headers and trace inputs. Run the full pipeline. Scan every artifact: stdout/stderr, span files, PG logs, receipts, rendered decision cards, MCP responses, repro bundles, tmp files. Cover raw, base64, hex, URL-encoded and JSON-escaped forms. | **Rare:** strace/log capture embeds payloads (`strace` defaults to `-s 32`). PG `log_min_error_statement` logs literals. Exception messages include row values. Repro bundles carry secrets. | `grep`/`rg`, strace `-s 0` | See §3.2. `canary-audit.sh <artifact-dir>` exits 1 on any hit. | 0 canary hits across every artifact class and encoding | Detection gap: split or hashed canaries. Plant a chunked variant too. | None | Extends the allowlist sanitizer's "0 secret leaks" claim from traces to every output. | ~60 LOC shell + fixtures | Nothing | NOW |
| S12-09 | **Clock-skew-proof ordering.** Use `bp.logical_seq` and `overlay_epoch_uuid` as the causal coordinate. Wall-clock containment checks apply to same-host pairs only. Cross-host pairs use a tolerance recorded from a NTP offset probe. | **Rare:** spark/machub wall clocks order drift events backwards. Parent-after-child false orphans. | Lamport ordering; `chronyc tracking` (`unverified` on fleet) | SQL asserts monotone `logical_seq` per trace; the time check is gated on `host` equality. | 0 false causal inversions in a two-host run | A skew tolerance that is too wide hides real inversions. | Two hosts for the full test (NEEDS_NEW_HOST ready: spark+machub reachable) | N/A | ~15 LOC | Nothing | NEXT |
| S12-10 | **SIGKILL-safe write-ahead spans + abandoned-span sweeper.** Append a synchronous span-start record (O_APPEND, one write). End records follow. A sweeper marks start-without-end as `bp.span.abandoned` and force-keeps the trace. SIGTERM triggers a flush handler. | **Rare:** survivorship bias. Crashed or lease-expired workers vanish from traces, so only successful paths are visible. | OTel `ForceFlush`; POSIX `O_APPEND` atomicity (small writes) | The harness spawns a worker, `kill -9` mid-lease, then asserts the abandoned span exists and the trace is kept (see 01 SQL `abandoned` query). Separate case: SIGTERM and assert 0 abandoned. | 100% of killed workers produce an abandoned span; 0 abandoned on clean exit | Start-records double the write count. Measure overhead and keep it at ≤5% of test time. | None | N/A | ~50 LOC | Nothing | NOW |
| S12-11 | **Differential flamegraph via deterministic proxies.** Diff folded stacks between base and head. Gate on span self-time, syscall counts (`strace -c -f`) and bytes, not wall time. Critical path is a recursive CTE over the span tree. | Latency regressions masked by noisy shared hosts. Self-time shifts hidden inside a child span. | Brendan Gregg FlameGraph (`difffolded.pl`, `flamegraph.pl`), `strace -c` | `strace -c -f -o base.txt -- cmd`, and the same for head, then `diff`. Critical path: a recursive CTE over `spans` with `max(end_ns)` per chain. | A seeded 2× slowdown in one span is attributed to that span in 100% of runs | Syscall counts miss pure-CPU regressions. Pair with span self-time. | `perf --call-graph` **blocked** on spark (`perf_event_paranoid=4`, needs sudo). `hyperfine` MISSING, so use a loop. | Replaces "looks slower" judgement | ~50 LOC SQL + scripts; vendored 2 Perl scripts | Nothing | NEXT |
| S12-12 | **Postgres-native I/O and plan tracing: reuse, don't trace the kernel.** `pg_stat_io` (PG16, fsync counts/time with `track_io_timing`), `pg_stat_wal`, `auto_explain` JSON, fed to the existing EXPLAIN adapter. | Hidden `fsync` storms, seq-scans on the CTE closure, WAL amplification during re-ingest | PG16 docs, `auto_explain`, `pg_stat_statements` | Ephemeral PG started with `shared_preload_libraries=auto_explain,pg_stat_statements`, `auto_explain.log_min_duration=0`, `log_format=json`. The query reads `pg_stat_io` before and after. | fsync count and time per ingest tracked; seq-scan on large tables = 0 | `auto_explain` at 0 ms is noisy. Gate it to the perf test only. | None | Replaces an eBPF fsync tracer for the Postgres case. | ~30 LOC config + SQL | The need for S12-13 for Postgres I/O. | NOW |
| S12-13 | **Optional bpftrace pack (off-CPU, futex, `fsync`, `tcp:tcp_retransmit_skb`).** One script file per question, run via sudo with `CAP_BPF`+`CAP_PERFMON`. | Lock convoys and off-CPU stalls invisible to spans; TCP retransmits | bpftrace 0.20.2, kernel tracepoints | `sudo bpftrace -e 'tracepoint:sched:sched_switch /pid==$1/ {…}' -c "bun …"` | Findings are explanatory only; no gate | Not a gate, so it cannot gate flakily. Needs sudo. | spark; **`unprivileged_bpf_disabled=2`** means unprivileged use is impossible until reboot. Sudo availability `unverified`. | N/A | ~40 LOC | Nothing | DEFER_WITH_REASON: S12-04/12 cover the gateable cases. Revisit on a repeatable stall. |
| S12-14 | **Dynamic call graph for C++ seams.** `-finstrument-functions` (gcc on spark, clang on macOS) with a ~25-line hook that writes addresses, resolved with `llvm-symbolizer`/`addr2line`. `LD_DEBUG=libs,bindings` shows `dlopen` and symbol binding for free on glibc. | Virtual dispatch, `dlopen` plugins and reflection invisible to SCIP (and `scip-clang` is MISSING) | GCC/Clang instrumentation, glibc `LD_DEBUG` | `g++ -finstrument-functions seam.cpp` plus `LD_DEBUG=libs,bindings ./a.out 2> ld.log`. The edges feed S12-04. | Seeded virtual-call edge recovered 100% | Instrumentation distorts timing, so use it for edges only, not perf. | `llvm-xray` MISSING on all hosts and Apple clang XRay support is `unverified` (NEEDS_INSTALL of Linux clang on spark) | N/A | ~35 LOC | Nothing | NEXT |
| S12-15 | **Time-travel repro bundle.** Manifest: git SHA, `closure-hash`, env allowlist, tenant `pg_dump`, span file, seeds, command. `replay.sh` runs it twice under `--network none` and compares receipt hashes. The bundle passes S12-08 before it is written. | "Works on my host" failures. **Rare:** a nondeterministic bundle that looks reproducible. | `pg_dump`, `tar`, Docker; the 3× clean-clone receipt already exists | `bp-repro pack <run-id>`, then `bp-repro replay <bundle>`, which fails if the two receipt hashes differ. | 100% of bundles replay hash-identical; 0 canary hits | The bundle size can grow, so cap at a size limit. | **`rr` is not an option:** it needs perf counters (paranoid=4) and aarch64 support is `unverified`. | Replaces free-text repro steps | ~80 LOC | Nothing | NEXT |
| S12-16 | **macOS tracing: `xctrace` + `os_signpost` only.** Record with `xctrace record --template 'Time Profiler' --launch -- <own binary>`. Use `dtrace` only on non-protected, self-built binaries. | Truth 1 seam extractor and `clang++` timing on macOS | Instruments/`xctrace`, `os_signpost` | `xctrace record --template 'Time Profiler' --output t.trace --launch -- ./seam-extractor` | Informational | The `dtrace` flow is SIP-limited; behaviour on Bun binaries `unverified` | macbook-pro / machub; SIP **enabled**, do not disable. | N/A | ~0 LOC (manual) | Nothing | DEFER_WITH_REASON: no gate needs it, and Linux covers the contract checks. |

**Net-complexity note:** Almost nothing is deleted, so the only justification is measured quality. Rows 01–03, 08 and 10 are additive; they replace prose claims and add about 400 custom LOC with 0 new services. Rows 04, 12 and 14 reuse existing adapters or upstream binaries. The only schema change is S12-02's `traceparent` column.

## 3. Top 3 Concrete Designs

### 3.1 Span contract + SQL invariants (S12-01/02/10)

```yaml
# schemas/span-contract.yaml  (checked by trace-invariants.sql)
span_names: [http.request, mcp.tool, pg.query, worker.lease, subprocess.exec, bp.invariant]
required_attrs:
  "*":            [bp.host, bp.logical_seq]
  bp.invariant:   [bp.contract.id, bp.outcome]     # id ~ ^BP-[A-Z]+-[0-9]{3}$
forbidden_in_name: ['[0-9a-f]{40}', 'tenant_']     # cardinality / tenancy leak
attr_budget: { bp.tenant: 50, db.statement: 0 }    # distinct values; 0 = banned
```

```sql
-- 1 orphans: parent id set but parent missing
SELECT c.trace_id, c.span_id, c.name FROM spans c
LEFT JOIN spans p ON p.trace_id=c.trace_id AND p.span_id=c.parent_span_id
WHERE c.parent_span_id IS NOT NULL AND p.span_id IS NULL;
-- 2 split traces: must be exactly one root
SELECT trace_id, count(*) FROM spans WHERE parent_span_id IS NULL
GROUP BY 1 HAVING count(*) <> 1;
-- 3 abandoned (SIGKILL): start record without end
SELECT span_id, name FROM spans WHERE end_ns IS NULL;
-- 4 same-host containment only (cross-host uses logical_seq)
SELECT c.span_id FROM spans c JOIN spans p
  ON p.trace_id=c.trace_id AND p.span_id=c.parent_span_id AND p.attrs->>'bp.host'=c.attrs->>'bp.host'
WHERE c.start_ns < p.start_ns - 1000000 OR c.end_ns > p.end_ns + 1000000;
-- 5 dead contracts
SELECT id FROM declared_contracts
EXCEPT SELECT attrs->>'bp.contract.id' FROM spans WHERE name='bp.invariant';
```

All five queries must return 0 rows. Load with `psql -c "\copy raw FROM '$T/spans.jsonl'"` and `jsonb_populate_record`. This stays in the test schema, not a migration. `NEEDS_INSTALL`: nothing (psql is on spark and machub; it is MISSING on macbook-pro, so run on spark).

### 3.2 Canary audit over every artifact (S12-08)

```bash
#!/usr/bin/env bash
# canary-audit.sh <artifact-dir> <canary-file>  -> exit 1 on any hit
set -euo pipefail
dir=$1; canaries=$2
while read -r c; do
  for form in "$c" "$(printf %s "$c" | base64 -w0)" "$(printf %s "$c" | xxd -p -c999)" \
              "$(python3 -I -c 'import sys,urllib.parse as u;print(u.quote(sys.argv[1]))' "$c")" \
              "${c:0:8}" ; do      # prefix chunk catches truncation/splits
    rg -a -F -l -- "$form" "$dir" && { echo "LEAK: $form"; exit 1; }
  done
done < "$canaries"
```

The harness plants canaries (env, DB row values, request header, trace input), runs `bun test` plus an `strace -s 0` run and a deliberately failing SQL statement, then audits `$T` (spans, stdout/stderr, PG log, receipts, cards, MCP replies, bundles). The `${c:0:8}` prefix must be long enough to be unique (use ≥16 random chars in practice, to avoid FPs). The `-s 0` flag is what stops the tracer itself from leaking.

### 3.3 Observed least-privilege (S12-05/04)

```yaml
# policy/runtime-policy.yaml
egress:   { allow: [] }                       # --network none => any connect must fail
fs_write: [ "$OUT/**", "/tmp/bp-*/**" ]
syscall_classes: [ "%file", "%process", "%memory" ]   # %network absent => must be 0
pg_roles: { bp_query: { select: [overlay.*, fact_index.*], write: [] } }
```

```bash
docker run --rm --network none -v "$T:/out" -v "$PWD:/w:ro" -w /w oven/bun:1 \
  strace -f -qq -yy -s 0 -e trace=%network,%file,%process -o /out/st.log -- bun run bin/bp-ingest --help
```

- **Network:** `grep -E 'connect\(|sendto\(' $T/st.log | grep -v ENETUNREACH` must be empty.
- **Filesystem:** parse `openat(...O_WRONLY|O_CREAT...)` paths against `fs_write` globs.
- **Grants:** run `SELECT grantee, table_name, privilege_type FROM information_schema.role_table_grants` minus the tables seen in `auto_explain`, to list unused grants.

`NEEDS_INSTALL`: strace inside the image (`apt-get install strace`). The `oven/bun:1` image tag is `unverified`. Docker is present on all three hosts. ptrace inside Docker may need `--cap-add=SYS_PTRACE` (default seccomp restricts it), so `unverified`.

## 4. Honest Caveats & Citations

- **Linux kernel limits (spark, W1-B):** `perf_event_paranoid=4` blocks `perf record --call-graph` and `perf stat` without sudo. `unprivileged_bpf_disabled=2` means bpftrace needs root or `CAP_BPF`+`CAP_PERFMON`. `/dev/kvm` is `crw-rw----+` and the open **failed** for the probe user, so microVM sandboxes are not available without an ACL fix. Ubuntu 24.04 also restricts unprivileged user namespaces via AppArmor (`unverified` here), which is why S12-05 uses Docker instead of `unshare -rn`.
- **macOS (SIP enabled):** `dtrace` cannot trace protected processes and some probes are limited. Use `xctrace`/`os_signpost` on self-built binaries. Do not disable SIP. Behaviour on Bun-compiled binaries is `unverified`.
- **Missing tools (W1-B):** `llvm-xray`, `clang-tidy`, `scip-clang`, `hyperfine`, `valgrind` are MISSING on all hosts. Apple clang XRay support is `unverified`. `clang++` is MISSING on spark.
- **nova-win:** UNREACHABLE; nothing here is verified there.
- **Citations:** [W3C Trace Context](https://www.w3.org/TR/trace-context/) · [OpenTelemetry spec](https://opentelemetry.io/docs/specs/otel/) (context propagation, env carriers, sampling, span links) · [sqlcommenter](https://google.github.io/sqlcommenter/) · [MCP spec](https://modelcontextprotocol.io) (`_meta`; trace propagation in it is `unverified`) · [bpftrace](https://github.com/bpftrace/bpftrace) · [strace](https://strace.io) (`-s`, `%network` classes) · [FlameGraph](https://github.com/brendangregg/FlameGraph) (`difffolded.pl`) · [PostgreSQL 16 docs](https://www.postgresql.org/docs/16/) (`pg_stat_io`, `auto_explain`, `pg_stat_statements`) · [rr](https://rr-project.org) (rejected: needs HW perf counters) · glibc `ld.so(8)` (`LD_DEBUG`).
- **Bun/OTel compatibility:** `@opentelemetry/api` with `AsyncLocalStorage` context under Bun 1.5.0 is `unverified`. The first step of S12-01 is a 10-line smoke test of context across `await`.

## 5. Adversarial Self-Check

**How each item could be gamed, fatigue people, or give false confidence**

- **01/03:** Tracing silently disabled gives a green SQL run over an empty table. Mitigation: a floor of spans per test file. The contract-ID event can be emitted without evaluating anything. Mitigation: emit it inside the assertion helper.
- **02:** Adopting an upstream `traceparent` for convenience reopens the forged-ingress hole. The forged-ingress test must stay in CI.
- **04/14:** Loader and `/proc` noise breeds an ever-growing allowlist that hides real drift. Review the allowlist as a diff and expire entries.
- **05:** Writing the policy from a baseline run blesses existing over-privilege. Reviewing the first baseline by hand is mandatory.
- **06:** The 100%-error/slow/drift guarantee is only true until the buffer evicts. `bp.spans.evicted` is a CI counter-metric.
- **08:** Canaries only prove leaks of *planted* values. Real secrets with different shapes could still leak. Run in addition to the sanitizer allowlist, not instead of it.
- **09:** A wide skew tolerance hides inversions.
- **10:** Start-records can double write volume, and an abandoned-span count that is not zero on clean exit is a flaky signal. Separate the SIGTERM and SIGKILL cases.
- **11:** Syscall counts miss CPU-only regressions. Wall time is noisy on shared hosts, so the gate is deliberately conservative.
- **12:** `auto_explain` at 0 ms in CI creates log noise, so restrict it to the perf lane.
- **13/16:** Both are informational and deferred, so they cannot gate and cannot create alert fatigue.
- **15:** A replay that matches hash can still hide nondeterminism that only appears on another host. Replay twice on one host, then once on the other.

**Already covered or not worth building**

- **Not re-built:** the `CONTRACT_DRIFT` union engine, the allowlist trace sanitizer (0 leaks), the OTel/strace/EXPLAIN adapters, 3× clean-clone receipts, `overlay_epoch_uuid` and `logical_seq` all exist per W1-A. S12-04 only adds input feeds and S12-09 reuses the existing sequence numbers.
- **Not worth building:**
  - A tail-sampling collector, Jaeger/Tempo, a metrics stack, or a custom trace UI. They are extra services for a repo this size, and SQL over a file answers the same questions.
  - `rr` time-travel debugging: no HW counters on spark and aarch64 support is `unverified`.
  - eBPF as a gate: it needs root, and `strace` plus PG-native views cover the gateable cases.
  - DuckDB or statistical analysis of traces: that belongs to S13.
- **Not inspected:** I did not read the source files, so I cannot confirm what the existing exporters, request-id logging or `pg-store.ts` driver already do. Any duplication with them is `unverified`.
