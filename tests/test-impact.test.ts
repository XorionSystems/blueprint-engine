import { afterAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { PgFactIndex } from "../packages/fact-index/src/pg-fact-index.ts";
import { runBpGateCli } from "../packages/governance/src/bp-gate-cli.ts";
import { runBpIngest } from "../packages/ingest/src/cli.ts";
import { planImpactedTests } from "../packages/ingest/src/test-impact.ts";

const REPO_ROOT = resolve(import.meta.dir, "..");
const GATE_BIN = resolve(REPO_ROOT, "bin/bp-gate");
const OVERLAY_URL = process.env.BP_TEST_OVERLAY_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_overlay";
const FACT_URL = process.env.BP_TEST_FACT_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_fact_index";

const tmps: string[] = [];
const mkTmp = () => {
  const d = mkdtempSync(join(tmpdir(), "bp-test-impact-"));
  tmps.push(d);
  return d;
};
afterAll(() => tmps.forEach((d) => rmSync(d, { recursive: true, force: true })));

function initGitRepo(files: Record<string, string>): string {
  const dir = mkTmp();
  const sh = (...a: string[]) => {
    const r = spawnSync("git", a, { cwd: dir, encoding: "utf8" });
    expect(r.status).toBe(0);
  };
  sh("init", "-q");
  for (const [rel, body] of Object.entries(files)) {
    const full = join(dir, rel);
    mkdirSync(resolve(full, ".."), { recursive: true });
    writeFileSync(full, body);
  }
  sh("add", ".");
  sh("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "init");
  return dir;
}

describe("planImpactedTests: C++ COMPILER_EXACT + TS LEXICAL_CANDIDATE + PG16 quarantine", () => {
  test("C++ header edit selects dependent C++ test via COMPILER_EXACT and matches PG16 semantic blast radius", async () => {
    const dir = initGitRepo({
      "types.hpp": "struct alignas(64) RateCfg { int hz; };\n",
      "engine.cpp": '#include "types.hpp"\nint stepEngine(int x) { return x + 1; }\n',
      "tests/engine_test.cpp": '#include "types.hpp"\nint main() { return 0; }\n',
    });

    const bundle = await runBpIngest({ repoRoot: dir, overlayUrl: OVERLAY_URL, factUrl: FACT_URL });
    const plan = planImpactedTests(["types.hpp"], bundle.codebase.graph, { repo: bundle.repo });
    const plan2 = planImpactedTests(["types.hpp"], bundle.codebase.graph, { repo: bundle.repo });

    expect(plan.plan_sha256).toBe(plan2.plan_sha256);
    expect(plan.plan_sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(plan.impacted_files).toEqual(["engine.cpp", "tests/engine_test.cpp", "types.hpp"]);
    expect(plan.selected_tests).toEqual(["tests/engine_test.cpp"]);
    expect(plan.uncovered_files).toEqual([]);
    expect(plan.full_suite_required).toBe(false);
    expect(plan.fallback_reasons).toEqual([]);

    const hdrNode = bundle.codebase.graph.nodes.find((n) => n.kind === "cpp_header" && n.file_path === "types.hpp");
    const testMain = bundle.codebase.graph.nodes.find((n) => n.file_path === "tests/engine_test.cpp" && n.symbol_name === "main");
    expect(hdrNode?.precision_tier).toBe("COMPILER_EXACT");
    expect(testMain?.precision_tier).toBe("COMPILER_EXACT");

    const factIdx = new PgFactIndex(FACT_URL);
    try {
      const blast = await factIdx.semanticBlastRadiusDetailed(hdrNode!.logical_node_id, 3);
      expect(blast.dependents.map((d) => d.node_id)).toContain(testMain!.logical_node_id);
    } finally {
      await factIdx.close();
    }
  }, 60_000);

  test("TS module edit selects importing *.test.ts via reverse LEXICAL_CANDIDATE while semanticBlastRadius stays quarantined", async () => {
    const dir = initGitRepo({
      "src/math.ts": "export function add(a: number, b: number) { return a + b; }\n",
      "src/service.ts": 'import { add } from "./math";\nexport function compute(x: number) { return add(x, 1); }\n',
      "tests/math.test.ts": 'import { expect, test } from "bun:test";\nimport { add } from "../src/math";\ntest("add", () => { expect(add(1, 2)).toBe(3); });\n',
      "tests/service.test.ts": 'import { expect, test } from "bun:test";\nimport { compute } from "../src/service";\ntest("compute", () => { expect(compute(2)).toBe(3); });\n',
    });

    const bundle = await runBpIngest({ repoRoot: dir, overlayUrl: OVERLAY_URL, factUrl: FACT_URL });
    const plan = planImpactedTests(["src/math.ts"], bundle.codebase.graph, { repo: bundle.repo });

    expect(plan.impacted_files).toEqual(["src/math.ts", "src/service.ts", "tests/math.test.ts", "tests/service.test.ts"]);
    expect(plan.selected_tests).toEqual(["tests/math.test.ts", "tests/service.test.ts"]);
    expect(plan.uncovered_files).toEqual([]);
    expect(plan.full_suite_required).toBe(false);

    // Live PG16 semanticBlastRadius MUST still quarantine LEXICAL_CANDIDATE edges
    const mathFn = bundle.codebase.graph.nodes.find((n) => n.file_path === "src/math.ts" && n.symbol_name === "add");
    expect(mathFn?.precision_tier).toBe("LEXICAL_CANDIDATE");
    const factIdx = new PgFactIndex(FACT_URL);
    try {
      const blast = await factIdx.semanticBlastRadiusDetailed(mathFn!.logical_node_id, 3);
      expect(blast.dependents).toEqual([]);
      expect(blast.ignored_lexical_edges).toBeGreaterThanOrEqual(2);
    } finally {
      await factIdx.close();
    }
  }, 60_000);
});

describe("planImpactedTests: fail-closed escalations", () => {
  test("escalates on truncated graph, SEAM_COVERAGE_INCOMPLETE, core config/migrations, uncovered files, invalid/untracked paths", async () => {
    const dir = initGitRepo({
      "src/math.ts": "export function add(a: number, b: number) { return a + b; }\n",
      "src/orphan.ts": "export function alone() { return 42; }\n",
      "tests/math.test.ts": 'import { add } from "../src/math";\nexport const ok = add(1, 1);\n',
      "package.json": '{"name":"demo"}\n',
      "migrations/0001_init.sql": "CREATE TABLE t (id INT);\n",
    });
    const bundle = await runBpIngest({ repoRoot: dir });

    const trunc = planImpactedTests(["src/math.ts"], { ...bundle.codebase.graph, truncated: true }, { repo: bundle.repo });
    expect(trunc.full_suite_required).toBe(true);
    expect(trunc.fallback_reasons).toContain("GRAPH_TRUNCATED");

    const seam = planImpactedTests(["src/math.ts"], bundle.codebase.graph, {
      repo: bundle.repo,
      blocks: [{ code: "SEAM_COVERAGE_INCOMPLETE" }],
    });
    expect(seam.full_suite_required).toBe(true);
    expect(seam.fallback_reasons).toContain("SEAM_COVERAGE_INCOMPLETE");

    const pkg = planImpactedTests(["package.json"], bundle.codebase.graph, { repo: bundle.repo });
    expect(pkg.full_suite_required).toBe(true);
    expect(pkg.fallback_reasons).toContain("CORE_CONFIG_OR_SCHEMA_CHANGED");

    const mig = planImpactedTests(["migrations/0001_init.sql"], bundle.codebase.graph, { repo: bundle.repo });
    expect(mig.full_suite_required).toBe(true);
    expect(mig.fallback_reasons).toContain("CORE_CONFIG_OR_SCHEMA_CHANGED");

    const uncov = planImpactedTests(["src/orphan.ts"], bundle.codebase.graph, { repo: bundle.repo });
    expect(uncov.full_suite_required).toBe(true);
    expect(uncov.uncovered_files).toEqual(["src/orphan.ts"]);
    expect(uncov.fallback_reasons).toContain("UNCOVERED_IMPACTED_FILES");

    const invalid = planImpactedTests(["../outside.ts"], bundle.codebase.graph, { repo: bundle.repo });
    expect(invalid.full_suite_required).toBe(true);
    expect(invalid.fallback_reasons).toContain("INVALID_CHANGED_PATH");

    const untracked = planImpactedTests(["src/missing.ts"], bundle.codebase.graph, { repo: bundle.repo });
    expect(untracked.full_suite_required).toBe(true);
    expect(untracked.fallback_reasons).toContain("UNTRACKED_CHANGED_PATH");

    const empty = planImpactedTests([], bundle.codebase.graph, { repo: bundle.repo });
    expect(empty.full_suite_required).toBe(true);
    expect(empty.fallback_reasons).toContain("EMPTY_CHANGED_FILES");
  }, 60_000);
});

describe("bp-gate test-impact CLI & path confinement", () => {
  test("passes on green impacted test, fails on red impacted test, fails closed on uncovered file, and rejects path traversal/symlinks", async () => {
    const dir = initGitRepo({
      "src/math.ts": "export function double(n: number) { return n * 2; }\n",
      "src/orphan.ts": "export function alone() { return 1; }\n",
      "tests/math.test.ts": 'import { expect, test } from "bun:test";\nimport { double } from "../src/math";\ntest("double", () => { expect(double(3)).toBe(6); });\n',
    });

    // Green impacted test via bin/bp-gate --run
    const okRun = spawnSync(GATE_BIN, ["test-impact", "--repo", dir, "--changed", "src/math.ts", "--run"], { encoding: "utf8" });
    expect(okRun.status).toBe(0);
    expect(okRun.stdout.startsWith("PASS observed: ")).toBe(true);
    const okJson = JSON.parse(okRun.stdout.slice("PASS observed: ".length));
    expect(okJson.ok).toBe(true);
    expect(okJson.selected_tests).toEqual(["tests/math.test.ts"]);
    expect(okJson.uncovered_files).toEqual([]);
    expect(okJson.full_suite_required).toBe(false);
    expect(okJson.fallback_reasons).toEqual([]);
    expect(okJson.plan_sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(okJson.exit_code).toBe(0);

    // Uncovered source file fails closed (does not run partial & return PASS)
    const uncovRun = await runBpGateCli(["test-impact", "--repo", dir, "--changed", "src/orphan.ts", "--run"]);
    expect(uncovRun.exitCode).toBe(1);
    expect(uncovRun.output.startsWith("FAIL observed: ")).toBe(true);
    const uncovJson = JSON.parse(uncovRun.output.slice("FAIL observed: ".length));
    expect(uncovJson.full_suite_required).toBe(true);
    expect(uncovJson.uncovered_files).toEqual(["src/orphan.ts"]);

    // Path traversal, absolute path, NUL byte, and escaping/broken symlinks rejected
    const outsideFile = join(mkTmp(), "secret.ts");
    writeFileSync(outsideFile, "export const s = 1;\n");
    symlinkSync(outsideFile, join(dir, "escape.ts"));
    symlinkSync(join(dir, "..", "nonexistent-target.ts"), join(dir, "broken.ts"));

    for (const bad of ["../etc/passwd", "/etc/passwd", "src/math.ts\0bad", "escape.ts", "broken.ts"]) {
      const r = await runBpGateCli(["test-impact", "--repo", dir, "--changed", bad]);
      expect(r.exitCode).toBe(1);
      expect(r.output).toContain("PATH_CONFINEMENT_VIOLATION");
    }

    // Failing impacted test exits 1 with FAIL receipt
    const failDir = initGitRepo({
      "src/math.ts": "export function double(n: number) { return n * 3; }\n",
      "tests/math.test.ts": 'import { expect, test } from "bun:test";\nimport { double } from "../src/math";\ntest("double", () => { expect(double(3)).toBe(6); });\n',
    });
    const failRun = spawnSync(GATE_BIN, ["test-impact", "--repo", failDir, "--changed", "src/math.ts", "--run"], { encoding: "utf8" });
    expect(failRun.status).toBe(1);
    expect(failRun.stdout.startsWith("FAIL observed: ")).toBe(true);
    const failJson = JSON.parse(failRun.stdout.slice("FAIL observed: ".length));
    expect(failJson.ok).toBe(false);
    expect(failJson.selected_tests).toEqual(["tests/math.test.ts"]);
    expect(failJson.exit_code).toBe(1);
  }, 60_000);

  test("adversarial regressions: unknown flag, dirty worktree, env scrubbing, oversized excluded, depth truncation, generic stem, side-effect import, nested migration", async () => {
    // 1. Env scrubbing + side-effect import after external import
    const sideDir = initGitRepo({
      "src/side.ts": "export const loaded = true;\n",
      "tests/side.test.ts": 'import { expect, test } from "bun:test";\nimport "../src/side";\ntest("no secret env", () => { expect(process.env.BP_OVERLAY_URL).toBeUndefined(); });\n',
    });
    const sideRun = spawnSync(GATE_BIN, ["test-impact", "--repo", sideDir, "--changed", "src/side.ts", "--run"], {
      encoding: "utf8",
      env: { ...process.env, BP_OVERLAY_URL: "postgres://secret:leak@127.0.0.1/db" },
    });
    expect(sideRun.status).toBe(0);
    expect(JSON.parse(sideRun.stdout.slice("PASS observed: ".length)).selected_tests).toEqual(["tests/side.test.ts"]);

    // 2. Unknown flag typo (--rnu) and empty comma segment fail with exit 2
    const typo = await runBpGateCli(["test-impact", "--repo", sideDir, "--changed", "src/side.ts", "--rnu"]);
    expect(typo.exitCode).toBe(2);
    const emptySeg = await runBpGateCli(["test-impact", "--repo", sideDir, "--changed", "src/side.ts,"]);
    expect(emptySeg.exitCode).toBe(2);

    // 3. Dirty worktree fails closed with WORKTREE_DIRTY
    writeFileSync(join(sideDir, "src/side.ts"), "export const loaded = false;\n");
    const dirtyRun = await runBpGateCli(["test-impact", "--repo", sideDir, "--changed", "src/side.ts", "--run"]);
    expect(dirtyRun.exitCode).toBe(1);
    expect(JSON.parse(dirtyRun.output.slice("FAIL observed: ".length)).fallback_reasons).toContain("WORKTREE_DIRTY");

    // 4. Generic stem (index.ts across packages) + nested migration + maxDepth truncation + oversized excluded test
    const multiDir = initGitRepo({
      "packages/auth/src/index.ts": "export function auth() { return 1; }\n",
      "packages/billing/tests/index.test.ts": 'import { expect, test } from "bun:test";\ntest("billing", () => { expect(1).toBe(1); });\n',
      "packages/db/migrations/0001_init.sql": "CREATE TABLE t (id INT);\n",
      "src/a.ts": "export function a() { return 1; }\n",
      "src/b.ts": 'import { a } from "./a";\nexport function b() { return a(); }\n',
      "src/c.ts": 'import { b } from "./b";\nexport function c() { return b(); }\n',
      "tests/c.test.ts": 'import { c } from "../src/c";\nexport const v = c();\n',
      "tests/a.test.ts": 'import { a } from "../src/a";\nexport const v = a();\n',
    });
    const b = await runBpIngest({ repoRoot: multiDir });
    const stemPlan = planImpactedTests(["packages/auth/src/index.ts"], b.codebase.graph, { repo: b.repo });
    expect(stemPlan.full_suite_required).toBe(true);
    expect(stemPlan.uncovered_files).toEqual(["packages/auth/src/index.ts"]);

    const nestedMig = planImpactedTests(["packages/db/migrations/0001_init.sql"], b.codebase.graph, { repo: b.repo });
    expect(nestedMig.fallback_reasons).toContain("CORE_CONFIG_OR_SCHEMA_CHANGED");

    const truncDepth = planImpactedTests(["src/a.ts"], b.codebase.graph, { repo: b.repo, maxDepth: 1 });
    expect(truncDepth.full_suite_required).toBe(true);
    expect(truncDepth.fallback_reasons).toContain("MAX_DEPTH_EXCEEDED");

    const exclPlan = planImpactedTests(["src/a.ts"], b.codebase.graph, {
      repo: { ...b.repo, excluded: [{ path: "tests/big.test.ts", reason: "OVERSIZED", size: 2_000_000 }] },
    });
    expect(exclPlan.full_suite_required).toBe(true);
    expect(exclPlan.fallback_reasons).toContain("SEAM_COVERAGE_INCOMPLETE");
  }, 60_000);
});
