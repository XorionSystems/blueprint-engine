/**
 * Base-Ref Monotone Governance Gate (S20-01/02/04 + W3-D Complexity Budget).
 * Runs from the BASE ref via `bin/gate` so a PR cannot silently weaken its own gate.
 * Zero external dependencies.
 */
import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";

interface RatchetConfig {
  complexity_budget: { max_product_loc: number; max_runtime_dependencies: number; max_total_sql_tables: number; max_instruction_bytes: number };
  profiles: Record<string, { min_pass: number; max_skip: number; max_todo: number; min_expect: number; requires_tools: string[] }>;
}

function argVal(flag: string): string | undefined {
  const idx = process.argv.indexOf(flag);
  return idx >= 0 ? process.argv[idx + 1] : undefined;
}

export function checkMigrationsIntegrity(root: string): string[] {
  const errs: string[] = [];
  const migRoot = join(root, "migrations");
  if (!existsSync(migRoot)) return ["MISSING migrations/"];
  for (const ns of readdirSync(migRoot).sort()) {
    const dir = join(migRoot, ns);
    const files = readdirSync(dir).filter((f) => f.endsWith(".sql")).sort();
    let expected = 1;
    for (const f of files) {
      const m = /^(\d{4})_[a-z0-9_]+\.sql$/.exec(f);
      if (!m) {
        errs.push(`BAD_MIGRATION_NAME: migrations/${ns}/${f}`);
        continue;
      }
      const num = Number.parseInt(m[1]!, 10);
      if (num !== expected) errs.push(`GAP_OR_DUP_MIGRATION: migrations/${ns}/${f} expected ${String(expected).padStart(4, "0")}`);
      expected++;
    }
  }
  return errs;
}

export function checkComplexityBudget(root: string, budget: RatchetConfig["complexity_budget"]): { errs: string[]; productLoc: number; runtimeDeps: number; totalSqlTables: number } {
  const errs: string[] = [];
  const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as { dependencies?: Record<string, string> };
  const runtimeDeps = Object.keys(pkg.dependencies ?? {}).length;
  if (runtimeDeps > budget.max_runtime_dependencies) {
    errs.push(`RUNTIME_DEPS_EXCEEDED: ${runtimeDeps} > ${budget.max_runtime_dependencies}`);
  }
  let productLoc = 0;
  let totalSqlTables = 0;
  const walk = (d: string, countTables = false) => {
    if (!existsSync(d)) return;
    for (const entry of readdirSync(d, { withFileTypes: true })) {
      const full = join(d, entry.name);
      if (entry.isDirectory()) walk(full, countTables);
      else if (/\.(ts|sql)$/.test(entry.name)) {
        const text = readFileSync(full, "utf8");
        productLoc += text.split("\n").length;
        if (countTables && entry.name.endsWith(".sql")) {
          const matches = text.match(/\bCREATE\s+TABLE\b/gi);
          totalSqlTables += matches ? matches.length : 0;
        }
      }
    }
  };
  walk(join(root, "packages"));
  walk(join(root, "forge"));
  walk(join(root, "migrations"), true);
  if (productLoc > budget.max_product_loc) {
    errs.push(`PRODUCT_LOC_EXCEEDED: ${productLoc} > ${budget.max_product_loc}`);
  }
  if (totalSqlTables > budget.max_total_sql_tables) {
    errs.push(`SQL_TABLES_EXCEEDED: ${totalSqlTables} > ${budget.max_total_sql_tables}`);
  }
  const agentsBytes = existsSync(join(root, "AGENTS.md")) ? Buffer.byteLength(readFileSync(join(root, "AGENTS.md"), "utf8"), "utf8") : 0;
  if (agentsBytes > budget.max_instruction_bytes) {
    errs.push(`INSTRUCTION_BUDGET_EXCEEDED: AGENTS.md ${agentsBytes}B > ${budget.max_instruction_bytes}B`);
  }
  return { errs, productLoc, runtimeDeps, totalSqlTables };
}

export function runGate(subjectRoot: string, profileName: string, skipTests = false): { ok: boolean; fails: string[]; observed: Record<string, unknown> } {
  const root = resolve(subjectRoot);
  const ratchet = JSON.parse(readFileSync(join(root, "governance/ratchet.json"), "utf8")) as RatchetConfig;
  const fails: string[] = [];
  fails.push(...checkMigrationsIntegrity(root));
  const comp = checkComplexityBudget(root, ratchet.complexity_budget);
  fails.push(...comp.errs);

  const profile = ratchet.profiles[profileName];
  if (!profile) {
    fails.push(`UNKNOWN_PROFILE: ${profileName}`);
    return { ok: false, fails, observed: { productLoc: comp.productLoc, runtimeDeps: comp.runtimeDeps, totalSqlTables: comp.totalSqlTables } };
  }
  for (const tool of profile.requires_tools) {
    if (!Bun.which(tool)) fails.push(`MISSING_REQUIRED_TOOL: ${tool}`);
  }
  let testMetrics: Record<string, number> = {};
  if (!skipTests) {
    const r = spawnSync("bun", ["test"], { cwd: root, encoding: "utf8", timeout: 120_000 });
    const out = `${r.stdout ?? ""}\n${r.stderr ?? ""}`;
    const num = (re: RegExp, def = Number.NaN) => {
      const m = re.exec(out);
      return m ? Number(m[1]) : def;
    };
    const pass = num(/(\d+) pass/);
    const fail = num(/(\d+) fail/);
    const skip = num(/(\d+) skip/, 0);
    const todo = num(/(\d+) todo/, 0);
    const expects = num(/(\d+) expect\(\) calls/);
    testMetrics = { pass, fail, skip, todo, expects };
    if (r.status !== 0 || fail !== 0) fails.push(`TEST_FAIL: exit=${r.status} fail=${fail}`);
    if (!(pass >= profile.min_pass)) fails.push(`PASS_RATCHET: ${pass} < ${profile.min_pass}`);
    if (!(expects >= profile.min_expect)) fails.push(`EXPECT_RATCHET: ${expects} < ${profile.min_expect}`);
    if (skip > profile.max_skip || todo > profile.max_todo) fails.push(`SKIP_TODO_BAN: skip=${skip} todo=${todo}`);
  }
  return {
    ok: fails.length === 0,
    fails,
    observed: { profile: profileName, productLoc: comp.productLoc, runtimeDeps: comp.runtimeDeps, totalSqlTables: comp.totalSqlTables, ...testMetrics },
  };
}

if (import.meta.main) {
  const subj = argVal("--subject") ?? process.cwd();
  const prof = process.env.BP_HOST_PROFILE ?? "macbook";
  const skipTests = process.argv.includes("--no-tests");
  const res = runGate(subj, prof, skipTests);
  console.log(`${res.ok ? "PASS" : "FAIL"} observed: ${JSON.stringify(res.observed)}`);
  if (!res.ok) {
    for (const f of res.fails) console.error(`- ${f}`);
    process.exit(1);
  }
}
