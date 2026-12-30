/**
 * Base-Ref Monotone Governance Gate (S20-01/02/04 + W3-D Complexity Budget).
 * Always reads `governance/ratchet.json` and `migrations/RELEASED` from `--base-dir` (BASE ref),
 * never from `--subject` (HEAD), so a PR cannot weaken its own caps or rewrite released migrations.
 * Parses authoritative Bun JUnit XML for pass/fail/skip counts (immune to stdout console.log forgery).
 * Zero external dependencies.
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";

export interface RatchetConfig {
  complexity_budget: {
    max_product_loc: number;
    max_runtime_dependencies: number;
    max_total_sql_tables: number;
    max_instruction_bytes: number;
  };
  profiles: Record<
    string,
    { min_pass: number; max_skip: number; max_todo: number; min_expect: number; requires_tools: string[] }
  >;
  migrations_head?: Record<string, string>;
}

function argVal(flag: string): string | undefined {
  const idx = process.argv.indexOf(flag);
  return idx >= 0 ? process.argv[idx + 1] : undefined;
}

function sha256File(absPath: string): string {
  return createHash("sha256").update(readFileSync(absPath)).digest("hex");
}

function parseReleasedLedger(ledgerPath: string): Map<string, string> {
  const map = new Map<string, string>();
  if (!existsSync(ledgerPath)) return map;
  for (const raw of readFileSync(ledgerPath, "utf8").split("\n")) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const m = /^([0-9a-f]{64})\s+(.+)$/.exec(line);
    if (m) map.set(m[2]!.trim(), m[1]!);
  }
  return map;
}

export function checkMigrationsIntegrity(
  subjectRoot: string,
  baseDir: string = subjectRoot,
  baseMigrationsHead?: Record<string, string>,
): string[] {
  const errs: string[] = [];
  const migRoot = join(subjectRoot, "migrations");
  if (!existsSync(migRoot)) return ["MISSING migrations/"];

  const baseLedger = parseReleasedLedger(join(baseDir, "migrations/RELEASED"));
  const subjLedgerPath = join(subjectRoot, "migrations/RELEASED");
  if (!existsSync(subjLedgerPath)) {
    errs.push("MISSING_MIGRATIONS_RELEASED_LEDGER: migrations/RELEASED");
  }
  const subjLedger = parseReleasedLedger(subjLedgerPath);

  // 1. Every migration released in BASE must remain byte-identical in SUBJECT & SUBJECT ledger
  for (const [relPath, expectedSha] of baseLedger.entries()) {
    const abs = join(subjectRoot, relPath);
    if (!existsSync(abs)) {
      errs.push(`DELETED_RELEASED_MIGRATION: ${relPath}`);
      continue;
    }
    const actualSha = sha256File(abs);
    if (actualSha !== expectedSha) {
      errs.push(`MUTATED_RELEASED_MIGRATION: ${relPath} expected=${expectedSha.slice(0, 12)} actual=${actualSha.slice(0, 12)}`);
    }
    if (subjLedger.get(relPath) !== expectedSha) {
      errs.push(`TAMPERED_RELEASED_LEDGER: ${relPath}`);
    }
  }

  // 2. Gapless sequential numbering + all SQL files registered in migrations/RELEASED + migrations_head non-regression
  for (const entry of readdirSync(migRoot, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
    if (!entry.isDirectory()) continue;
    const ns = entry.name;
    const dir = join(migRoot, ns);
    const files = readdirSync(dir)
      .filter((f) => f.endsWith(".sql"))
      .sort();
    let expected = 1;
    let maxSeen = 0;
    for (const f of files) {
      const m = /^(\d{4})_[a-z0-9_]+\.sql$/.exec(f);
      if (!m) {
        errs.push(`BAD_MIGRATION_NAME: migrations/${ns}/${f}`);
        continue;
      }
      const num = Number.parseInt(m[1]!, 10);
      if (num !== expected) errs.push(`GAP_OR_DUP_MIGRATION: migrations/${ns}/${f} expected ${String(expected).padStart(4, "0")}`);
      maxSeen = Math.max(maxSeen, num);
      expected++;

      const rel = `migrations/${ns}/${f}`;
      const sha = sha256File(join(dir, f));
      const recorded = subjLedger.get(rel);
      if (!recorded) errs.push(`UNREGISTERED_MIGRATION: ${rel} missing from migrations/RELEASED`);
      else if (recorded !== sha) errs.push(`MIGRATION_LEDGER_SHA_MISMATCH: ${rel}`);
    }
    if (baseMigrationsHead && baseMigrationsHead[ns]) {
      const minHead = Number.parseInt(baseMigrationsHead[ns]!, 10);
      if (maxSeen < minHead) {
        errs.push(`MIGRATIONS_HEAD_REGRESSED: migrations/${ns} max=${maxSeen} < base=${minHead}`);
      }
    }
  }
  return errs;
}

function stripSqlComments(sql: string): string {
  return sql.replace(/'(?:''|[^'])*'|\/\*[\s\S]*?\*\/|--[^\n]*/g, (m) => (m.startsWith("'") ? "''" : " "));
}

export function checkComplexityBudget(
  root: string,
  budget: RatchetConfig["complexity_budget"],
): { errs: string[]; productLoc: number; runtimeDeps: number; totalSqlTables: number; instructionBytes: number } {
  const errs: string[] = [];

  // Count dependencies + optionalDependencies + peerDependencies across root + nested package.json manifests
  let runtimeDeps = 0;
  const countPkgDeps = (pkgPath: string) => {
    if (!existsSync(pkgPath)) return;
    const pkg = JSON.parse(readFileSync(pkgPath, "utf8")) as {
      dependencies?: Record<string, string>;
      optionalDependencies?: Record<string, string>;
      peerDependencies?: Record<string, string>;
    };
    runtimeDeps += Object.keys(pkg.dependencies ?? {}).length;
    runtimeDeps += Object.keys(pkg.optionalDependencies ?? {}).length;
    runtimeDeps += Object.keys(pkg.peerDependencies ?? {}).length;
  };
  countPkgDeps(join(root, "package.json"));

  let productLoc = 0;
  let totalSqlTables = 0;
  const productDirs = ["packages", "forge", "migrations", "governance", "bin", "scripts", "src"];
  const walk = (d: string, inMigrations: boolean, inBin: boolean) => {
    if (!existsSync(d)) return;
    for (const entry of readdirSync(d, { withFileTypes: true })) {
      if (entry.name === "node_modules" || entry.name === ".git") continue;
      const full = join(d, entry.name);
      if (entry.isDirectory()) {
        walk(full, inMigrations, inBin);
      } else {
        if (entry.name === "package.json") {
          countPkgDeps(full);
          continue;
        }
        const isCode = /\.(ts|tsx|js|mjs|cjs|py|sh|sql)$/.test(entry.name) || (inBin && !entry.name.includes("."));
        if (!isCode) continue;
        const text = readFileSync(full, "utf8");
        productLoc += text.split("\n").length;
        if (inMigrations && entry.name.endsWith(".sql")) {
          const clean = stripSqlComments(text);
          const matches = clean.match(/\bCREATE\s+(?:(?:GLOBAL|LOCAL)\s+)?(?:(?:TEMP(?:ORARY)?|UNLOGGED|VIRTUAL|FOREIGN)\s+)?TABLE\b/gi);
          totalSqlTables += matches ? matches.length : 0;
        }
      }
    }
  };
  for (const dir of productDirs) {
    walk(join(root, dir), dir === "migrations", dir === "bin");
  }

  if (runtimeDeps > budget.max_runtime_dependencies) {
    errs.push(`RUNTIME_DEPS_EXCEEDED: ${runtimeDeps} > ${budget.max_runtime_dependencies}`);
  }
  if (productLoc > budget.max_product_loc) {
    errs.push(`PRODUCT_LOC_EXCEEDED: ${productLoc} > ${budget.max_product_loc}`);
  }
  if (totalSqlTables > budget.max_total_sql_tables) {
    errs.push(`SQL_TABLES_EXCEEDED: ${totalSqlTables} > ${budget.max_total_sql_tables}`);
  }

  let instructionBytes = 0;
  for (const instFile of ["AGENTS.md", "CLAUDE.md", ".cursorrules"]) {
    const p = join(root, instFile);
    if (existsSync(p)) instructionBytes += Buffer.byteLength(readFileSync(p, "utf8"), "utf8");
  }
  if (instructionBytes > budget.max_instruction_bytes) {
    errs.push(`INSTRUCTION_BUDGET_EXCEEDED: ${instructionBytes}B > ${budget.max_instruction_bytes}B`);
  }
  return { errs, productLoc, runtimeDeps, totalSqlTables, instructionBytes };
}

/** Parse authoritative Bun JUnit XML root attributes (immune to console.log forgery inside tests). */
export function parseJunitSummary(xml: string): { total: number; failures: number; errors: number; skipped: number; passed: number } | null {
  const m = /<testsuites\b([^>]*)>/.exec(xml);
  if (!m) return null;
  const attrs = m[1]!;
  const attr = (name: string) => {
    const am = new RegExp(`\\b${name}="(\\d+)"`).exec(attrs);
    return am ? Number.parseInt(am[1]!, 10) : 0;
  };
  const total = attr("tests");
  const failures = attr("failures");
  const errors = attr("errors");
  const skipped = attr("skipped");
  return { total, failures, errors, skipped, passed: Math.max(0, total - failures - errors - skipped) };
}

/** Parse the LAST `expect() calls` summary line from Bun stderr only (never stdout). */
export function parseExpectCallsFromStderr(stderr: string): number {
  const matches = [...stderr.matchAll(/^\s*(\d+)\s+expect\(\)\s+calls\s*$/gm)];
  if (matches.length === 0) return Number.NaN;
  return Number.parseInt(matches[matches.length - 1]![1]!, 10);
}

export type EpistemicTestVerdict = "CERTIFIED_PASS" | "CERTIFIED_FAIL" | "INCONCLUSIVE_UNKNOWN" | "CONTRADICTORY_FLAKY";
const UNKNOWN_RE = /^(?:MISSING_REQUIRED_TOOL|JUNIT_SUMMARY_MISSING|TEST_INCOMPLETE|SKIP_TODO_BAN|EXPECT_RATCHET|PASS_RATCHET)\b/;
/** Fail-closed: static violations > flaky > test failures > unknowns; PASS only when nothing fired AND tests ran. */
export function classifyVerdict(fails: readonly string[], skipTests: boolean): EpistemicTestVerdict {
  const top = Math.max(-1, ...fails.map((f) => (/^TEST_FLAKY\b/.test(f) ? 2 : /^TEST_FAIL\b/.test(f) ? 1 : UNKNOWN_RE.test(f) ? 0 : 3)));
  return top === 3 || top === 1 ? "CERTIFIED_FAIL" : top === 2 ? "CONTRADICTORY_FLAKY" : top === 0 || skipTests ? "INCONCLUSIVE_UNKNOWN" : "CERTIFIED_PASS";
}

/** Module-level `/g` or `/y` regexes are stateful: `.test`/`.exec` must follow a `NAME.lastIndex = 0` reset on that line or the 3 above. */
export function checkGlobalRegexStateLint(root: string): string[] {
  const errs: string[] = [];
  const walk = (d: string): void => {
    for (const e of existsSync(d) ? readdirSync(d, { withFileTypes: true }) : []) {
      const full = join(d, e.name);
      if (e.isDirectory() && e.name !== "node_modules") walk(full);
      if (!e.isFile() || !e.name.endsWith(".ts")) continue;
      const lines = readFileSync(full, "utf8").split("\n");
      const decl = /^(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*RegExp\s*)?=\s*(?:\/(?:\\.|\[(?:\\.|[^\]\\])*\]|[^/\\[])+\/([a-z]*)|new RegExp\(.*,\s*["'`]([a-z]*)["'`]\s*\))/;
      const names = lines.flatMap((l) => (([, n, a, b]) => (n && /[gy]/.test(a ?? b ?? "") ? [n] : []))(decl.exec(l) ?? []));
      for (const n of names) lines.forEach((l, i) => {
        const call = new RegExp(`(?<![\\w$.])${n.replace(/\$/g, "\\$")}\\.(test|exec)\\(`).exec(l);
        if (call && [...lines.slice(Math.max(0, i - 3), i), l.slice(0, call.index)].join("\n").match(new RegExp(`\\b${n.replace(/\$/g, "\\$")}\\.lastIndex\\s*=\\s*0\\b`)) === null) errs.push(`GLOBAL_REGEX_STATEFUL_CALL: ${relative(root, full)}:${i + 1} ${n}.${call[1]}(`);
      });
    }
  };
  for (const d of ["packages", "forge"]) walk(join(root, d));
  return errs;
}

const LAYER_RANK: Readonly<Record<string, number>> = {
  "packages/shared": 0, forge: 1, "packages/overlay": 2, "packages/fact-index": 2, "packages/tenancy": 2,
  "packages/memo-kernel": 2, "packages/decision-cards": 3, "packages/grounding": 3, "packages/query-plane": 3,
  "packages/governance": 4, "packages/ingest": 4,
};
const PURE_DOMAIN_FILES = new Set([
  "packages/shared/src/canonical.ts", "packages/shared/src/stats.ts", "packages/shared/src/provenance.ts",
  "packages/decision-cards/src/card.ts", "forge/truth2-traces/drift-detector.ts", "forge/truth3-formal/tri-agent.ts",
]);
const FORBIDDEN_DOMAIN_IO = new Set([
  "node:fs", "fs", "node:fs/promises", "fs/promises", "node:child_process", "child_process",
  "node:net", "net", "node:http", "http", "node:https", "https", "node:os", "os",
  "node:dns", "dns", "node:tls", "tls", "node:vm", "vm", "node:worker_threads", "worker_threads", "bun", "bun:sqlite",
]);

function layerOf(relPath: string): { key: string; rank: number } | null {
  const parts = relPath.split("/");
  const key = parts[0] === "forge" ? "forge" : parts[0] === "packages" && parts[1] ? `packages/${parts[1]}` : "";
  return key && Object.hasOwn(LAYER_RANK, key) ? { key, rank: LAYER_RANK[key]! } : null;
}

/** S20-05: Architecture layer DAG, cycle detection & pure-domain-no-I/O fitness gate via Bun.Transpiler.scanImports. */
export function checkArchitectureDag(root: string): string[] {
  const absRoot = resolve(root);
  const transpiler = new Bun.Transpiler({ loader: "ts" });
  const files: string[] = [];
  const walk = (d: string) => {
    if (!existsSync(d)) return;
    for (const e of readdirSync(d, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
      if (e.name === "node_modules" || e.name === ".git") continue;
      const full = join(d, e.name);
      if (e.isDirectory()) walk(full);
      else if (e.name.endsWith(".ts")) files.push(full);
    }
  };
  walk(join(absRoot, "packages"));
  walk(join(absRoot, "forge"));

  const errs: string[] = [];
  const graph = new Map<string, string[]>();
  for (const abs of files) {
    const srcRel = relative(absRoot, abs).replace(/\\/g, "/");
    const srcLayer = layerOf(srcRel);
    if (!srcLayer) errs.push(`ARCH_UNREGISTERED_PACKAGE: ${srcRel}`);
    const deps: string[] = [];
    for (const imp of transpiler.scanImports(readFileSync(abs, "utf8"))) {
      if (PURE_DOMAIN_FILES.has(srcRel) && FORBIDDEN_DOMAIN_IO.has(imp.path)) errs.push(`ARCH_DOMAIN_IO_FORBIDDEN: ${srcRel} imports ${imp.path}`);
      if (!imp.path.startsWith(".")) continue;
      const base = resolve(dirname(abs), imp.path);
      const target = [base, `${base}.ts`, join(base, "index.ts")].find((p) => p.endsWith(".ts") && existsSync(p));
      if (!target) continue;
      const dstRel = relative(absRoot, target).replace(/\\/g, "/");
      deps.push(dstRel);
      const dstLayer = layerOf(dstRel);
      if (srcLayer && dstLayer && srcLayer.rank < dstLayer.rank) errs.push(`ARCH_UPWARD_IMPORT: ${srcRel} (L${srcLayer.rank}:${srcLayer.key}) -> ${dstRel} (L${dstLayer.rank}:${dstLayer.key})`);
    }
    graph.set(srcRel, [...new Set(deps)].sort());
  }
  const color = new Map<string, 0 | 1 | 2>();
  const stack: string[] = [];
  const dfs = (u: string) => {
    color.set(u, 1);
    stack.push(u);
    for (const v of graph.get(u) ?? []) {
      const c = color.get(v) ?? 0;
      if (c === 1) errs.push(`ARCH_CYCLE: ${[...stack.slice(stack.indexOf(v)), v].join(" -> ")}`);
      else if (c === 0 && graph.has(v)) dfs(v);
    }
    stack.pop();
    color.set(u, 2);
  };
  for (const node of [...graph.keys()].sort()) if ((color.get(node) ?? 0) === 0) dfs(node);
  return errs;
}

/** One authoritative JUnit-backed suite run: fails + metrics (`expects: -1` when unparseable). */
function runSuite(root: string, profile: RatchetConfig["profiles"][string]): { fails: string[]; metrics: Record<string, number> } {
  const tmpDir = mkdtempSync(join(tmpdir(), "bp-gate-junit-"));
  const xmlPath = join(tmpDir, "junit.xml");
  try {
    const r = spawnSync("bun", ["test", "--reporter=junit", `--reporter-outfile=${xmlPath}`], { cwd: root, encoding: "utf8", timeout: 240_000 });
    if (r.status === null) return { fails: [`TEST_INCOMPLETE: signal=${r.signal}`], metrics: {} }; // timeout / kill: no verdict either way
    const stderr = r.stderr ?? "";
    const junit = existsSync(xmlPath) ? parseJunitSummary(readFileSync(xmlPath, "utf8")) : null;
    if (!junit) return { fails: [`JUNIT_SUMMARY_MISSING: exit=${r.status}`], metrics: {} };
    const fails: string[] = [];
    const expects = parseExpectCallsFromStderr(stderr);
    const todoMatches = [...stderr.matchAll(/^\s*(\d+)\s+todo\s*$/gm)];
    const todo = todoMatches.length > 0 ? Number.parseInt(todoMatches[todoMatches.length - 1]![1]!, 10) : 0;
    const failTotal = junit.failures + junit.errors;
    if (r.status !== 0 || failTotal !== 0) fails.push(`TEST_FAIL: exit=${r.status} fail=${failTotal}`);
    if (!(junit.passed >= profile.min_pass)) fails.push(`PASS_RATCHET: ${junit.passed} < ${profile.min_pass}`);
    if (!(expects >= profile.min_expect)) fails.push(`EXPECT_RATCHET: ${expects} < ${profile.min_expect}`);
    if (junit.skipped > profile.max_skip || todo > profile.max_todo) fails.push(`SKIP_TODO_BAN: skip=${junit.skipped} todo=${todo}`);
    return { fails, metrics: { pass: junit.passed, fail: failTotal, skip: junit.skipped, todo, expects: Number.isFinite(expects) ? expects : -1 } };
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

export function runGate(
  subjectRoot: string,
  profileName: string,
  skipTests = false,
  baseDir: string = resolve(import.meta.dir, ".."),
  verifyDeterminism = false,
): { ok: boolean; verdict: EpistemicTestVerdict; fails: string[]; observed: Record<string, unknown> } {
  const root = resolve(subjectRoot);
  const trustedBase = resolve(baseDir);
  const ratchetPath = join(trustedBase, "governance/ratchet.json");
  if (!existsSync(ratchetPath)) {
    return { ok: false, verdict: "CERTIFIED_FAIL", fails: [`MISSING_BASE_RATCHET: ${relative(trustedBase, ratchetPath)}`], observed: { verdict: "CERTIFIED_FAIL" } };
  }
  // CRITICAL: Always read ratchet limits from trusted BASE ref, NEVER from PR subject!
  const ratchet = JSON.parse(readFileSync(ratchetPath, "utf8")) as RatchetConfig;
  const fails: string[] = [];
  fails.push(...checkMigrationsIntegrity(root, trustedBase, ratchet.migrations_head));
  fails.push(...checkArchitectureDag(root));
  fails.push(...checkGlobalRegexStateLint(root));
  const comp = checkComplexityBudget(root, ratchet.complexity_budget);
  fails.push(...comp.errs);
  const { productLoc, runtimeDeps, totalSqlTables, instructionBytes } = comp;
  const profile = ratchet.profiles[profileName];
  let testMetrics: Record<string, number> = {};
  if (!profile) fails.push(`UNKNOWN_PROFILE: ${profileName}`);
  for (const tool of profile?.requires_tools ?? []) if (!Bun.which(tool)) fails.push(`MISSING_REQUIRED_TOOL: ${tool}`);
  if (profile && !skipTests) {
    const first = runSuite(root, profile);
    testMetrics = first.metrics;
    fails.push(...first.fails);
    const second = verifyDeterminism ? runSuite(root, profile) : first;
    const [m1, m2] = [JSON.stringify(first.metrics), JSON.stringify(second.metrics)];
    if (second !== first && m2 === "{}") fails.push(...second.fails); // run 2 produced no verdict: inconclusive, not flaky
    else if (m2 !== m1) fails.push(`TEST_FLAKY: run1 ${m1} run2 ${m2}`);
  }
  const verdict = classifyVerdict(fails, skipTests);
  const observed = { verdict, profile: profileName, baseDir: trustedBase, productLoc, runtimeDeps, totalSqlTables, instructionBytes, ...testMetrics };
  return { ok: fails.length === 0 && (verdict === "CERTIFIED_PASS" || skipTests), verdict, fails, observed };
}

if (import.meta.main) {
  const subj = argVal("--subject") ?? process.cwd();
  const baseDir = argVal("--base-dir") ?? resolve(import.meta.dir, "..");
  const prof = process.env.BP_HOST_PROFILE ?? "macbook";
  const skipTests = process.argv.includes("--no-tests");
  const start = Date.now();
  const res = runGate(subj, prof, skipTests, baseDir, process.argv.includes("--verify-determinism"));
  console.log(`${res.ok ? "PASS" : "FAIL"} observed: ${JSON.stringify(res.observed)}`);
  const receipt = argVal("--receipt");
  if (receipt) {
    const git = (...a: string[]) => spawnSync("git", ["-C", resolve(subj), ...a], { encoding: "utf8" }).stdout?.trim() ?? "";
    const o = res.observed as Record<string, number>;
    const [passed, failed, skipped, pending] = [o.pass ?? 0, o.fail ?? 0, o.skip ?? 0, o.todo ?? 0];
    const summary = { tests: passed + failed + skipped + pending, passed, failed, skipped, pending, other: 0, start, stop: Date.now() };
    const epistemic = { schema: "xorion.epistemic_test.v1", verdict: res.verdict, commit_sha: git("rev-parse", "HEAD") || null, git_dirty: git("rev-parse", "HEAD") ? git("status", "--porcelain") !== "" : null, bun_version: Bun.version, tz: process.env.TZ || Intl.DateTimeFormat().resolvedOptions().timeZone, profile: prof, skip_tests: skipTests, executed_assertions: o.expects ?? null, product_loc: o.productLoc, runtime_deps: o.runtimeDeps, total_sql_tables: o.totalSqlTables, instruction_bytes: o.instructionBytes, fails: res.fails };
    writeFileSync(receipt, `${JSON.stringify({ reportFormat: "CTRF", specVersion: "0.0.0", results: { tool: { name: "blueprint-engine-gate" }, summary, tests: [] }, extra: { epistemic } }, null, 2)}\n`);
  }
  if (!res.ok) {
    for (const f of res.fails) console.error(`- ${f}`);
    process.exit(1);
  }
}
