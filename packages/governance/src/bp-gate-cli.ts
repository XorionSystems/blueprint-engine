/**
 * bp-gate CLI: executable Verification-to-Execution TOCTOU receipt gate (`verify-receipt`, W3E-08)
 * and Cross-Branch Semantic OCC merge gate (`check-merge`, W3E-12).
 * Uses env `BP_OVERLAY_URL` (or `--overlay-url`) to keep credentials out of process argv where possible.
 */
import { loadProjectProfile, TEST_RUNNER_ALLOWLIST } from "../../shared/src/profile.ts";
import { existsSync, lstatSync, readFileSync, realpathSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import { ingestExplainPlan, ingestOtelSpans, ingestSanitizerLog, ingestStraceLog, type OtelSpanInput } from "../../forge/truth2-traces/adapters.ts";
import { detectContractDrift, type DeclaredStaticEdge } from "../../forge/truth2-traces/drift-detector.ts";
import { sanitizeRawTraceRecord, VALID_EDGE_KINDS, type SanitizedTraceEdge, type TraceEdgeKind } from "../../forge/truth2-traces/sanitizer.ts";
import { filterOracleFeedback, validateFormalizedClauses, type FormalizedClause } from "../../forge/truth3-formal/tri-agent.ts";
import { evaluateHardwareBudget, evaluateTier1Invariants, parsePerfStat, type Tier1Limits, type Tier1Measured, type Tier2Input } from "../../forge/truth4-physics/physics-runner.ts";
import { canAutoPromoteR0DigestBump, resolveMaxOfMinFixes, type R0DigestBumpCheck } from "../../grounding/src/policy.ts";
import { scanAdvisoriesFailClosed, type S1Format } from "../../grounding/src/s1-parsers.ts";
import { ingestCodebase } from "../../ingest/src/codebase-intake.ts";
import { ingestGitRepo } from "../../ingest/src/repo-intake.ts";
import { planImpactedTests } from "../../ingest/src/test-impact.ts";
import { PgOverlayStore } from "../../overlay/src/pg-store.ts";
import { stripControlAndBidi } from "../../shared/src/canonical.ts";
import { spawnIsolatedGroup } from "../../shared/src/proc.ts";
import { PASSING_ROLLOUT_VERDICTS, rolloutFromSpecs } from "../../forge/truth1-static/boundary-compat.ts";
import { evaluateContractPacks, evaluatePrContractDiff, listContractPacks, selectSpeedGear, type PrFinding } from "./contract-packs.ts";
import { GovernanceLedger, type ActuationReceipt } from "./kernel.ts";

function readJsonArg(pathOrDash: string): unknown {
  const raw = pathOrDash === "-" ? readFileSync(0, "utf8") : readFileSync(pathOrDash, "utf8");
  if (Buffer.byteLength(raw, "utf8") > 1024 * 1024) throw new Error("INPUT_TOO_LARGE");
  return JSON.parse(raw);
}

/** Allowlisted polyglot test runners: strict argv arrays, never a shell. */
export function resolveTestRunner(tests: readonly string[], profileRunner?: { bin?: string; impacted_args?: readonly string[] }): { cmd: string; args: string[]; env?: Record<string, string>; needsFile?: string } | null {
  if (tests.length === 0 || tests.some((t) => !/^[\w./@+-]+$/.test(t) || t.startsWith("-"))) return null;
  // profile `test_runner` (allowlisted bin, argv only, never a shell): applies only when its language matches the tests; mandatory subcommand is always present
  const JS = /\.(ts|tsx|mts|cts|js|jsx|mjs|cjs)$/i, LANG: Record<string, RegExp> = { bun: JS, vitest: JS, jest: JS, pytest: /\.py$/i, go: /_test\.go$/i, cargo: /\.rs$/i, ctest: /\.(c|cc|cpp|cxx)$/i };
  const pb = profileRunner?.bin, sub = ({ bun: "test", go: "test", cargo: "test", vitest: "run" } as Record<string, string | undefined>)[pb ?? ""];
  if (pb && TEST_RUNNER_ALLOWLIST.includes(pb) && LANG[pb]!.test(tests[0]!) && tests.every((t) => LANG[pb]!.test(t))) {
    const extra = (profileRunner?.impacted_args ?? []).filter((a) => a !== sub);
    if (JS.test(tests[0]!)) return { cmd: pb, args: [...(sub ? [sub] : []), ...extra, "--", ...tests.map((t) => `./${t}`)] };
    const base = resolveTestRunner(tests);
    if (base && base.cmd === pb) { const n = pb === "go" || pb === "cargo" ? 1 : 0, ex = extra.filter((a) => !base.args.includes(a)); return { ...base, args: [...base.args.slice(0, n), ...ex, ...base.args.slice(n)] }; }
  }
  if (tests.every((t) => /\.(ts|tsx|mts|cts|js|jsx|mjs|cjs)$/i.test(t))) return { cmd: "bun", args: ["test", "--", ...tests.map((t) => `./${t}`)] };
  if (tests.every((t) => /\.py$/i.test(t))) return { cmd: "pytest", args: ["-q", "--", ...tests] };
  if (tests.every((t) => /_test\.go$/i.test(t))) return { cmd: "go", env: { GOPROXY: "off", GOFLAGS: "-mod=readonly" }, args: ["test", ...[...new Set(tests.map((t) => `./${t.includes("/") ? t.slice(0, t.lastIndexOf("/")) : "."}`))]] };
  if (tests.every((t) => /\.rs$/i.test(t))) return { cmd: "cargo", args: ["test", "--offline"] };
  if (tests.every((t) => /\.(c|cc|cpp|cxx)$/i.test(t))) return { cmd: "ctest", args: ["--no-tests=error", "--output-on-failure"], needsFile: "CTestTestfile.cmake" };
  return null;
}
const inRoot = (root: string, target: string) => { const r = relative(root, target); return Boolean(r) && !r.startsWith("..") && !isAbsolute(r); };
const cleanDetail = (s: string) => stripControlAndBidi(s).slice(0, 160);

function confinePaths(repoRoot: string, rawPaths: readonly string[], requireFile = false): { ok: true; paths: string[] } | { ok: false; detail: string } {
  const paths: string[] = [];
  for (const p of rawPaths) {
    if (!p || isAbsolute(p) || p.includes("\0") || p.includes("\\") || p.split("/").some((s) => !s || s === "." || s === "..")) return { ok: false, detail: cleanDetail(`unsafe path: ${p}`) };
    const abs = resolve(repoRoot, p);
    if (!inRoot(repoRoot, abs)) return { ok: false, detail: cleanDetail(`path escapes repo: ${p}`) };
    let cur = abs;
    while (cur !== repoRoot) {
      try {
        const st = lstatSync(cur);
        if (st.isSymbolicLink() || (requireFile && cur === abs && !st.isFile())) return { ok: false, detail: cleanDetail(`symlink or non-file rejected: ${p}`) };
        if (!inRoot(repoRoot, realpathSync(cur))) return { ok: false, detail: cleanDetail(`symlink escapes repo: ${p}`) };
        break;
      } catch (e) {
        if (requireFile || (e as NodeJS.ErrnoException)?.code !== "ENOENT") return { ok: false, detail: cleanDetail(`unreadable path: ${p}`) };
        cur = dirname(cur);
      }
    }
    paths.push(p);
  }
  return { ok: true, paths };
}

async function runTestImpact(argv: string[]): Promise<{ exitCode: number; output: string }> {
  let repoArg = "", tuCacheDir: string | undefined, runFlag = false;
  const rawChanged: string[] = [];
  for (let i = 1; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === "--repo") { const v = argv[++i]; if (!v || v.startsWith("-")) return { exitCode: 2, output: "FAIL observed: --repo requires a directory" }; repoArg = v; }
    else if (a === "--tu-cache-dir") { const v = argv[++i]?.trim(); if (!v || v.startsWith("-")) return { exitCode: 2, output: "FAIL observed: --tu-cache-dir requires a directory or 'off'" }; tuCacheDir = v; }
    else if (a === "--changed") {
      const v = argv[++i], parts = v && !v.startsWith("-") ? v.split(",") : [];
      if (parts.length === 0 || parts.some((s) => !s)) return { exitCode: 2, output: "FAIL observed: --changed requires non-empty comma-separated paths" };
      rawChanged.push(...parts);
    } else if (a === "--run") runFlag = true;
    else return { exitCode: 2, output: `FAIL observed: unknown flag: ${cleanDetail(a)}` };
  }
  if (!repoArg || rawChanged.length === 0) return { exitCode: 2, output: "FAIL observed: usage: bp-gate test-impact --repo DIR --changed f1,f2 [--tu-cache-dir DIR|off] [--run]" };
  let repoRoot: string;
  try { repoRoot = realpathSync(resolve(repoArg)); } catch { return { exitCode: 1, output: `FAIL observed: ${JSON.stringify({ ok: false, code: "INVALID_REPO_DIR", detail: cleanDetail(repoArg) })}` }; }
  const confined = confinePaths(repoRoot, rawChanged);
  if (!confined.ok) return { exitCode: 1, output: `FAIL observed: ${JSON.stringify({ ok: false, code: "PATH_CONFINEMENT_VIOLATION", detail: confined.detail })}` };
  let profileRunner: { bin?: string; impacted_args?: readonly string[] } | undefined;
  try { profileRunner = loadProjectProfile(repoRoot).profile.test_runner; } catch (e) { return { exitCode: 1, output: `FAIL observed: ${JSON.stringify({ ok: false, code: "PROFILE_INVALID", detail: cleanDetail((e as Error).message) })}` }; }
  try {
    const st = await spawnIsolatedGroup("git", ["-c", `safe.directory=${repoRoot}`, "-c", "core.fsmonitor=false", "status", "--porcelain=v1", "-z"], { cwd: repoRoot, timeoutMs: 10_000, maxOutputBytes: 1024 * 1024, env: { PATH: process.env.PATH ?? "/usr/bin:/bin", GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", GIT_TERMINAL_PROMPT: "0", LC_ALL: "C" } });
    const dirty = st.exitCode !== 0 || st.timedOut || Boolean(st.errorCode) || st.stdout.length > 0;
    const repo = await ingestGitRepo(repoRoot), codebase = await ingestCodebase(repoRoot, repo, tuCacheDir ? { tuCacheDir } : undefined);
    const plan = planImpactedTests(confined.paths, codebase.graph, { repo, blocks: dirty ? [...codebase.blocks, { code: "WORKTREE_DIRTY" }] : codebase.blocks });
    const base = { selected_tests: plan.selected_tests, uncovered_files: plan.uncovered_files, full_suite_required: plan.full_suite_required, fallback_reasons: plan.fallback_reasons, plan_sha256: plan.plan_sha256 };
    if (!runFlag) { const ok = !plan.full_suite_required; return { exitCode: ok ? 0 : 1, output: `${ok ? "PASS" : "FAIL"} observed: ${JSON.stringify({ ok, ...base, exit_code: ok ? 0 : 1 })}` }; }
    if (plan.full_suite_required || plan.selected_tests.length === 0) return { exitCode: 1, output: `FAIL observed: ${JSON.stringify({ ok: false, code: "FULL_SUITE_REQUIRED", ...base, exit_code: 1 })}` };
    const runner = resolveTestRunner(plan.selected_tests, profileRunner);
    if (!runner) return { exitCode: 1, output: `FAIL observed: ${JSON.stringify({ ok: false, code: "UNSUPPORTED_TEST_RUNNER", ...base, exit_code: 1 })}` };
    const confinedTests = confinePaths(repoRoot, plan.selected_tests, true);
    if (!confinedTests.ok) return { exitCode: 1, output: `FAIL observed: ${JSON.stringify({ ok: false, code: "PATH_CONFINEMENT_VIOLATION", detail: confinedTests.detail, ...base, exit_code: 1 })}` };
    const testEnv: Record<string, string> = {};
    for (const k of ["PATH", "HOME", "TMPDIR", "TERM", "CI", "NO_COLOR", "TZ", "LC_ALL"]) if (process.env[k]) testEnv[k] = process.env[k]!;
    if (runner.needsFile && !existsSync(join(repoRoot, runner.needsFile))) return { exitCode: 1, output: `FAIL observed: ${JSON.stringify({ ok: false, code: "TEST_BUILD_DIR_MISSING", detail: `${runner.needsFile} not found in repo root; ctest would run no tests`, ...base, exit_code: 1 })}` };
    const r = await spawnIsolatedGroup(runner.cmd, resolveTestRunner(confinedTests.paths, profileRunner)!.args, { cwd: repoRoot, timeoutMs: 120_000, maxOutputBytes: 4 * 1024 * 1024, env: { ...testEnv, ...(runner.env ?? {}) } });
    const exit_code = r.timedOut || r.errorCode ? 1 : (r.exitCode ?? 1), ok = exit_code === 0 && !r.timedOut && !r.errorCode;
    return { exitCode: ok ? 0 : 1, output: `${ok ? "PASS" : "FAIL"} observed: ${JSON.stringify({ ok, ...base, exit_code, timed_out: r.timedOut })}` };
  } catch (e) {
    return { exitCode: 1, output: `FAIL observed: ${JSON.stringify({ ok: false, code: "TEST_IMPACT_ERROR", detail: cleanDetail((e as Error).message) })}` };
  }
}

const isPlainObj = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === "object" && !Array.isArray(v);
const isNonEmptyStr = (v: unknown): v is string => typeof v === "string" && v.length > 0;
const isPosInt = (v: unknown): v is number => typeof v === "number" && Number.isInteger(v) && v >= 1;
const failTruth = (code: string, extra: Record<string, unknown> = {}) => ({ exitCode: 1, output: `FAIL observed: ${stripControlAndBidi(JSON.stringify({ ok: false, code, ...extra }))}` });

async function runCheckTruth(argv: string[]): Promise<{ exitCode: number; output: string }> {
  let kind = "", layer = "", inputArg = "";
  for (let i = 1; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === "--kind") kind = argv[++i] ?? "";
    else if (a === "--layer") layer = argv[++i] ?? "";
    else if (a === "--input") inputArg = argv[++i] ?? "";
    else return { exitCode: 2, output: `FAIL observed: unknown flag: ${cleanDetail(a)}` };
  }
  if (layer === "static") return { exitCode: 2, output: "FAIL observed: Static Check runs in bp ingest" };
  if (kind && layer) return { exitCode: 2, output: "FAIL observed: pass --kind or --layer, not both" };
  if (!kind) kind = layer === "runtime" ? "trace" : layer === "build" ? "physics" : "";
  if (!inputArg || (kind ? !["trace", "formal", "physics", "grounding"].includes(kind) : layer !== "review")) return { exitCode: 2, output: "FAIL observed: usage: bp-gate check-truth (--kind <trace|formal|physics|grounding> | --layer <runtime|review|build>) --input <FILE|->" };
  let doc: Record<string, unknown>;
  try {
    const parsed = readJsonArg(inputArg);
    if (!isPlainObj(parsed)) return failTruth("INVALID_TRUTH_INPUT", { detail: "input must be a JSON object" });
    doc = parsed;
  } catch (e) { return failTruth("INVALID_TRUTH_INPUT", { detail: cleanDetail((e as Error).message) }); }
  if (!kind && layer === "review") {
    const hasF = doc.clauses !== undefined || doc.spec_files !== undefined, hasG = doc.r0_check !== undefined || doc.semver_fix !== undefined || doc.advisory_scan !== undefined;
    if (hasF && hasG) return { exitCode: 2, output: "FAIL observed: ambiguous --layer review input (both formal and grounding keys present; pass --kind)" };
    if (!(kind = hasF ? "formal" : hasG ? "grounding" : "")) return failTruth("INVALID_TRUTH_INPUT", { detail: "could not infer formal or grounding from --layer review input" });
  }
  try {
    if (kind === "trace") {
      if (!Array.isArray(doc.declared_static)) return failTruth("INVALID_TRACE_INPUT");
      const hasRaw = doc.raw_records !== undefined, hasOtel = doc.otel_spans !== undefined, hasStrace = doc.strace_log !== undefined, hasExplain = doc.explain_plan !== undefined, hasSan = doc.sanitizer_log !== undefined;
      if (!hasRaw && !hasOtel && !hasStrace && !hasExplain && !hasSan) return failTruth("INVALID_TRACE_INPUT");
      if (doc.min_observations !== undefined && (!isPosInt(doc.min_observations) || doc.min_observations > 1000)) return failTruth("INVALID_TRACE_INPUT");
      if (doc.declared_static.some((d) => !isPlainObj(d) || !isNonEmptyStr(d.edge_kind) || !VALID_EDGE_KINDS.has(d.edge_kind as TraceEdgeKind) || !isNonEmptyStr(d.source_component) || !isNonEmptyStr(d.target_shape))) return failTruth("INVALID_TRACE_INPUT");
      if (hasRaw && (!Array.isArray(doc.raw_records) || doc.raw_records.some((r) => !isPlainObj(r) || !isNonEmptyStr(r.edge_kind) || !VALID_EDGE_KINDS.has(r.edge_kind as TraceEdgeKind) || (r.observation_count !== undefined && !isPosInt(r.observation_count))))) return failTruth("INVALID_TRACE_INPUT");
      if (hasOtel && (!Array.isArray(doc.otel_spans) || doc.otel_spans.some((s) => !isPlainObj(s) || !isNonEmptyStr(s.service) || !isNonEmptyStr(s.name) || (s.attributes !== undefined && !isPlainObj(s.attributes)) || (s.status !== undefined && s.status !== "OK" && s.status !== "ERROR") || (s.kind !== undefined && s.kind !== "CLIENT" && s.kind !== "SERVER" && s.kind !== "INTERNAL")))) return failTruth("INVALID_TRACE_INPUT");
      const MAX_ADAPTER_CHARS = 256 * 1024;
      if (hasStrace && (!isPlainObj(doc.strace_log) || !isNonEmptyStr(doc.strace_log.service) || typeof doc.strace_log.log !== "string" || doc.strace_log.log.length > MAX_ADAPTER_CHARS)) return failTruth("INVALID_TRACE_INPUT");
      if (hasExplain && (!isPlainObj(doc.explain_plan) || !isNonEmptyStr(doc.explain_plan.service) || typeof doc.explain_plan.sql !== "string" || typeof doc.explain_plan.plan !== "string" || doc.explain_plan.sql.length > MAX_ADAPTER_CHARS || doc.explain_plan.plan.length > MAX_ADAPTER_CHARS)) return failTruth("INVALID_TRACE_INPUT");
      if (hasSan && (!isPlainObj(doc.sanitizer_log) || !isNonEmptyStr(doc.sanitizer_log.service) || typeof doc.sanitizer_log.stderr !== "string" || doc.sanitizer_log.stderr.length > MAX_ADAPTER_CHARS)) return failTruth("INVALID_TRACE_INPUT");
      let scrubbed = 0, dropped = 0, truncated = 0;
      const edges: SanitizedTraceEdge[] = [];
      const addReport = (rep: { edges: SanitizedTraceEdge[]; dropped_fields_count: number; secret_patterns_scrubbed: number; truncated: number }) => { edges.push(...rep.edges); dropped += rep.dropped_fields_count; scrubbed += rep.secret_patterns_scrubbed; truncated += rep.truncated; };
      if (hasRaw) for (const r of doc.raw_records as Record<string, unknown>[]) { const s = sanitizeRawTraceRecord(r); scrubbed += s.scrubbed; dropped += s.droppedFields; truncated += s.truncated; edges.push(s.edge); }
      if (hasOtel) addReport(ingestOtelSpans(doc.otel_spans as OtelSpanInput[]));
      if (hasStrace) addReport(ingestStraceLog(doc.strace_log.service as string, doc.strace_log.log as string));
      if (hasExplain) addReport(ingestExplainPlan(doc.explain_plan.service as string, doc.explain_plan.sql as string, doc.explain_plan.plan as string));
      if (hasSan) addReport(ingestSanitizerLog(doc.sanitizer_log.service as string, doc.sanitizer_log.stderr as string));
      const drift = detectContractDrift(doc.declared_static as DeclaredStaticEdge[], edges, doc.min_observations !== undefined ? { minObservationsForDrift: doc.min_observations as number } : {});
      const ok = drift.drift_events.length === 0;
      return { exitCode: ok ? 0 : 1, output: `${ok ? "PASS" : "FAIL"} observed: ${stripControlAndBidi(JSON.stringify({ ok, kind, observed_edges: edges.length, scrubbed, dropped, truncated, drift_count: drift.drift_events.length, drift_events: drift.drift_events, cold_static_preserved_count: drift.cold_static_preserved_count }))}` };
    }
    if (kind === "formal") {
      if (!Array.isArray(doc.clauses) || !isPlainObj(doc.spec_files)) return failTruth("INVALID_FORMAL_INPUT");
      if (doc.oracle !== undefined && (!isPlainObj(doc.oracle) || !isPosInt(doc.oracle.iteration) || !isPosInt(doc.oracle.max_iterations))) return failTruth("INVALID_FORMAL_INPUT");
      const validated = validateFormalizedClauses(doc.clauses as FormalizedClause[], doc.spec_files as Record<string, string>);
      const oracle = isPlainObj(doc.oracle) ? filterOracleFeedback(doc.oracle.raw, { iteration: doc.oracle.iteration as number, maxIterations: doc.oracle.max_iterations as number }) : null;
      const downgraded = validated.filter((c) => c.downgraded || !c.normative_gate_eligible);
      const rawOracle = isPlainObj(doc.oracle) ? doc.oracle.raw : null;
      const oracleClean = !oracle || (oracle.state === "CONTINUE" && isPlainObj(rawOracle) && Array.isArray(rawOracle.violation_codes) && rawOracle.violation_codes.length === 0);
      const ok = validated.length > 0 && downgraded.length === 0 && oracleClean;
      return { exitCode: ok ? 0 : 1, output: `${ok ? "PASS" : "FAIL"} observed: ${stripControlAndBidi(JSON.stringify({ ok, kind, validated_count: validated.length, downgraded_count: downgraded.length, firewall: oracle }))}` };
    }
    if (kind === "physics") {
      if (doc.perf_stat !== undefined && typeof doc.perf_stat !== "string") return failTruth("INVALID_PHYSICS_INPUT");
      if (doc.tier1 !== undefined && (!isPlainObj(doc.tier1) || !isPlainObj(doc.tier1.measured) || !isPlainObj(doc.tier1.limits))) return failTruth("INVALID_PHYSICS_INPUT");
      if (doc.tier2 !== undefined && (!isPlainObj(doc.tier2) || typeof doc.tier2.targetArch !== "string" || !Array.isArray(doc.tier2.baseline) || !Array.isArray(doc.tier2.candidate) || typeof doc.tier2.budget !== "number")) return failTruth("INVALID_PHYSICS_INPUT");
      const perf = typeof doc.perf_stat === "string" ? parsePerfStat(doc.perf_stat) : null;
      const t1 = isPlainObj(doc.tier1) ? evaluateTier1Invariants(doc.tier1.measured as unknown as Tier1Measured, doc.tier1.limits as unknown as Tier1Limits) : null;
      const t2 = isPlainObj(doc.tier2) ? evaluateHardwareBudget(doc.tier2 as unknown as Tier2Input) : null;
      if (!perf && !t1 && !t2) return failTruth("INVALID_PHYSICS_INPUT");
      const perfOk = !perf || perf.ipc !== null || Object.values(perf.counters).some((v) => v !== null);
      const ok = perfOk && (!t1 || t1.status === "PASS") && (!t2 || (t2.status === "PASS" && t2.action === "ALLOW"));
      return { exitCode: ok ? 0 : 1, output: `${ok ? "PASS" : "FAIL"} observed: ${stripControlAndBidi(JSON.stringify({ ok, kind, perf, tier1: t1, tier2: t2 }))}` };
    }
    if (doc.r0_check !== undefined && (!isPlainObj(doc.r0_check) || !isNonEmptyStr(doc.r0_check.oldSourceSha) || !isNonEmptyStr(doc.r0_check.newSourceSha) || typeof doc.r0_check.toolchainDigestMatch !== "boolean" || typeof doc.r0_check.lockfileDigestMatch !== "boolean" || typeof doc.r0_check.baseImageDigestMatch !== "boolean" || typeof doc.r0_check.provenanceAttested !== "boolean")) return failTruth("INVALID_GROUNDING_INPUT");
    if (doc.semver_fix !== undefined && (!isPlainObj(doc.semver_fix) || !isNonEmptyStr(doc.semver_fix.current_version) || !Array.isArray(doc.semver_fix.fixed_versions) || doc.semver_fix.fixed_versions.some((v) => !isNonEmptyStr(v)))) return failTruth("INVALID_GROUNDING_INPUT");
    if (doc.advisory_scan !== undefined && (!isPlainObj(doc.advisory_scan) || typeof doc.advisory_scan.status !== "number" || typeof doc.advisory_scan.body !== "string" || (doc.advisory_scan.format !== "OSV" && doc.advisory_scan.format !== "GHSA") || !isNonEmptyStr(doc.advisory_scan.current_version) || (doc.advisory_scan.target_package !== undefined && (!isPlainObj(doc.advisory_scan.target_package) || !isNonEmptyStr(doc.advisory_scan.target_package.name) || (doc.advisory_scan.target_package.ecosystem !== undefined && !isNonEmptyStr(doc.advisory_scan.target_package.ecosystem)))))) return failTruth("INVALID_GROUNDING_INPUT");
    const r0 = isPlainObj(doc.r0_check) ? canAutoPromoteR0DigestBump(doc.r0_check as unknown as R0DigestBumpCheck) : null;
    const fix = isPlainObj(doc.semver_fix) ? resolveMaxOfMinFixes(doc.semver_fix.current_version as string, doc.semver_fix.fixed_versions as string[]) : null;
    const tp = isPlainObj(doc.advisory_scan) && isPlainObj(doc.advisory_scan.target_package) ? (doc.advisory_scan.target_package as { ecosystem?: string; name: string }) : undefined;
    const scan = isPlainObj(doc.advisory_scan) ? await scanAdvisoriesFailClosed({ fetchUpstream: async () => ({ status: doc.advisory_scan!.status as number, body: doc.advisory_scan!.body as string }), format: doc.advisory_scan.format as S1Format, currentVersion: doc.advisory_scan.current_version as string, targetPackage: tp }) : null;
    if (!r0 && !fix && !scan) return failTruth("INVALID_GROUNDING_INPUT");
    const pkgMatch = (p: { name: string; ecosystem: string }) => !tp || (p.name.toLowerCase() === tp.name.toLowerCase() && (!tp.ecosystem || p.ecosystem.toLowerCase() === tp.ecosystem.toLowerCase()));
    const unpatched = Boolean(scan?.ok && scan.data && scan.data.advisories.some((a) => !a.withdrawn?.trim() && (a.packages.length === 0 || a.packages.some((p) => pkgMatch(p) && p.fixed_versions.length === 0))));
    const ok = (!r0 || r0.allow) && (!fix || !fix.breakingUpgrade) && (!scan || (scan.ok && scan.httpStatus === 200 && !unpatched && !scan.data?.fix?.breakingUpgrade));
    return { exitCode: ok ? 0 : 1, output: `${ok ? "PASS" : "FAIL"} observed: ${stripControlAndBidi(JSON.stringify({ ok, kind, r0, fix, scan }))}` };
  } catch (e) { return failTruth("TRUTH_CHECK_ERROR", { kind, detail: cleanDetail((e as Error).message) }); }
}

const BP_GATE_USAGE = "usage: bp-gate <verify-receipt --receipt FILE|- | check-merge --plan FILE|- | test-impact --repo DIR --changed f1,f2 [--tu-cache-dir DIR|off] [--run] | check-rollout --input FILE|- | packs --list|--check FILE... | pr-diff --input FILE|- | check-truth --kind <trace|formal|physics|grounding> --input FILE|-> [--overlay-url URL] [--mode enforce|shadow] [--sarif]";

const fail = (code: string, e: unknown) => ({ exitCode: 1, output: `FAIL observed: ${JSON.stringify({ ok: false, code, detail: cleanDetail((e as Error)?.message ?? String(e)) })}` });

async function runBpGateCore(argv: string[]): Promise<{ exitCode: number; output: string }> {
  const cmd = argv[0];
  if (cmd === "--help" || cmd === "-h") return { exitCode: 0, output: BP_GATE_USAGE };
  if (cmd === "test-impact") return runTestImpact(argv);
  if (cmd === "check-truth") return runCheckTruth(argv);
  if (cmd === "check-rollout" || cmd === "pr-diff") {
    if (argv[1] !== "--input" || !argv[2]) return { exitCode: 2, output: `FAIL observed: ${cmd} requires --input FILE|-` };
    try {
      const j = readJsonArg(argv[2]);
      if (cmd === "pr-diff") {
        if (!Array.isArray(j)) throw new Error("pr-diff input must be a JSON array of findings");
        const d = evaluatePrContractDiff(j as PrFinding[]);
        if (d.shown) return { exitCode: d.blocking ? 1 : 0, output: `${d.blocking ? "FAIL" : "PASS"} observed: ${d.lines.join("\n")}` };
        return { exitCode: 0, output: d.suppressed ? `PASS observed: 0 reportable findings (${d.suppressed} suppressed: low-confidence, lexical-only or unknown status)` : "PASS observed: no contract findings" };
      }
      const r = rolloutFromSpecs(j), bad = !PASSING_ROLLOUT_VERDICTS.has(r.verdict);
      return { exitCode: bad ? 1 : 0, output: `${bad ? "FAIL" : "PASS"} observed: ${stripControlAndBidi(JSON.stringify(r))}` };
    } catch (e) { return fail("INVALID_INPUT_JSON", e); }
  }
  if (cmd === "packs") {
    if (argv[1] === "--list") return { exitCode: 0, output: JSON.stringify(listContractPacks()) };
    if (argv[1] !== "--check" || argv.length < 3) return { exitCode: 2, output: "FAIL observed: packs requires --list or --check FILE..." };
    try {
      const files = argv.slice(2).map((path) => ({ path, text: readFileSync(path, "utf8") })), f = evaluateContractPacks(files);
      return { exitCode: f.length ? 1 : 0, output: `${f.length ? "FAIL" : "PASS"} observed: gear=${selectSpeedGear(argv.slice(2))} findings=${cleanDetail(JSON.stringify(f.slice(0, 6)))}` };
    } catch (e) { return fail("PACKS_READ_ERROR", e); }
  }
  if (cmd !== "verify-receipt" && cmd !== "check-merge") return { exitCode: 2, output: `FAIL observed: ${BP_GATE_USAGE}` };
  let overlayUrl = process.env.BP_OVERLAY_URL ?? "", fileArg = "";
  const fileFlag = cmd === "verify-receipt" ? "--receipt" : "--plan";
  for (let i = 1; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === "--overlay-url") { const v = argv[++i]; if (!v || v.startsWith("-")) return { exitCode: 2, output: "FAIL observed: --overlay-url requires a URL" }; overlayUrl = v; }
    else if (a === fileFlag) { const v = argv[++i]; if (!v || (v !== "-" && v.startsWith("-"))) return { exitCode: 2, output: `FAIL observed: ${fileFlag} requires a file path or '-'` }; fileArg = v; }
    else return { exitCode: 2, output: `FAIL observed: unknown flag: ${cleanDetail(a)}` };
  }
  if (!overlayUrl || !fileArg) return { exitCode: 2, output: `FAIL observed: ${BP_GATE_USAGE}` };
  const errOut = (code: string, e: unknown) => ({ exitCode: 1, output: `FAIL observed: ${JSON.stringify({ ok: false, code, detail: cleanDetail((e as Error)?.message ?? String(e)) })}` });
  if (cmd === "verify-receipt") {
    let receipt: ActuationReceipt;
    try {
      receipt = readJsonArg(fileArg) as ActuationReceipt;
      const badItem = !Array.isArray(receipt?.read_set) || receipt.read_set.some((it) => !isPlainObj(it) || !isNonEmptyStr(it.logical_node_id) || !isNonEmptyStr(it.canonical_sha256) || !isNonEmptyStr(it.dep_closure_sha));
      if (!isPlainObj(receipt) || typeof receipt.overlay_epoch_uuid !== "string" || typeof receipt.read_seq !== "number" || badItem) return failTruth("INVALID_RECEIPT_JSON", { detail: "malformed actuation receipt" });
    } catch (e) { return errOut("INVALID_RECEIPT_JSON", e); }
    const ledger = new GovernanceLedger(overlayUrl);
    try { const res = await ledger.verifyActuationReceipt(receipt); return { exitCode: res.ok ? 0 : 1, output: `${res.ok ? "PASS" : "FAIL"} observed: ${JSON.stringify(res)}` }; }
    catch (e) { return errOut("GATE_BACKEND_ERROR", e); }
    finally { await ledger.close().catch(() => {}); }
  }
  let plan: Parameters<PgOverlayStore["checkBranchMergeOcc"]>[0];
  try {
    plan = readJsonArg(fileArg) as Parameters<PgOverlayStore["checkBranchMergeOcc"]>[0];
    if (!isPlainObj(plan) || !plan.base_cursor || !plan.branch_a || !plan.branch_b) return failTruth("INVALID_MERGE_PLAN_JSON", { detail: "malformed merge plan" });
  } catch (e) { return errOut("INVALID_MERGE_PLAN_JSON", e); }
  const overlay = new PgOverlayStore({ connectionUrl: overlayUrl });
  try { const res = await overlay.checkBranchMergeOcc(plan); return { exitCode: res.ok ? 0 : 1, output: `${res.ok ? "PASS" : "FAIL"} observed: ${JSON.stringify(res)}` }; }
  catch (e) { return errOut("GATE_BACKEND_ERROR", e); }
  finally { await overlay.close().catch(() => {}); }
}

export async function runBpGateCli(argv: string[]): Promise<{ exitCode: number; output: string }> {
  let mode = process.env.BP_GATE_MODE ?? "enforce", sarif = false;
  const sub: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === "--sarif") sarif = true; else if (a === "--mode") mode = argv[++i] ?? ""; else if (a.startsWith("--mode=")) mode = a.slice(7); else sub.push(a);
  }
  if (mode !== "enforce" && mode !== "shadow") return { exitCode: 2, output: `FAIL observed: invalid --mode ${cleanDetail(mode)} (expected enforce|shadow)` };
  const res = await runBpGateCore(sub), shadow = mode === "shadow", exitCode = shadow && res.exitCode === 1 ? 0 : res.exitCode;
  if (sarif && res.exitCode !== 2) return { exitCode, output: JSON.stringify({ $schema: "https://json.schemastore.org/sarif-2.1.0.json", version: "2.1.0", runs: [{ tool: { driver: { name: "bp-gate", version: "1.0.0" } }, results: res.exitCode === 0 ? [] : [{ ruleId: `BP-GATE-${String(sub[0] ?? "CHECK").toUpperCase()}`, level: shadow ? "note" : "error", message: { text: cleanDetail(res.output) }, properties: { mode, hypothetical_verdict: "WOULD_BLOCK" } }] }] }) };
  return { exitCode, output: shadow && res.exitCode === 1 ? `PASS [SHADOW_WOULD_BLOCK] ${res.output}` : res.output };
}

if (import.meta.main) {
  const r = await runBpGateCli(process.argv.slice(2));
  console.log(r.output);
  process.exit(r.exitCode);
}
