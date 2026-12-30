import { afterAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { checkComplexityBudget, checkGlobalRegexStateLint, classifyVerdict, runGate, type RatchetConfig } from "../governance/gate.ts";

const REPO = resolve(import.meta.dir, "..");
const scratch = mkdtempSync(join(tmpdir(), "bp-epistemic-"));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

/** Minimal subject + base tree: empty migration ledger, one test file, a permissive profile `p`. */
function fixture(name: string, testBody: string, profile: Partial<RatchetConfig["profiles"][string]> = {}): string {
  const root = join(scratch, name);
  mkdirSync(join(root, "migrations"), { recursive: true });
  mkdirSync(join(root, "governance"), { recursive: true });
  mkdirSync(join(root, "tests"), { recursive: true });
  writeFileSync(join(root, "migrations/RELEASED"), "# empty\n");
  const ratchet: RatchetConfig = {
    complexity_budget: { max_product_loc: 100_000, max_runtime_dependencies: 0, max_total_sql_tables: 15, max_instruction_bytes: 4000 },
    profiles: { p: { min_pass: 1, max_skip: 0, max_todo: 0, min_expect: 1, requires_tools: ["bun"], ...profile } },
  };
  writeFileSync(join(root, "governance/ratchet.json"), JSON.stringify(ratchet));
  writeFileSync(join(root, "tests/f.test.ts"), `import { expect, test } from "bun:test";\nimport { readFileSync, writeFileSync } from "node:fs";\n${testBody}\n`);
  return root;
}

describe("EpistemicTestVerdict classification (fail-closed)", () => {
  test.each<[string[], boolean, string]>([
    [[], false, "CERTIFIED_PASS"],
    [[], true, "INCONCLUSIVE_UNKNOWN"],
    [["MISSING_REQUIRED_TOOL: clang++"], false, "INCONCLUSIVE_UNKNOWN"],
    [["JUNIT_SUMMARY_MISSING: exit=1"], false, "INCONCLUSIVE_UNKNOWN"],
    [["TEST_INCOMPLETE: signal=SIGTERM"], false, "INCONCLUSIVE_UNKNOWN"],
    [["SKIP_TODO_BAN: skip=1 todo=0"], false, "INCONCLUSIVE_UNKNOWN"],
    [["EXPECT_RATCHET: NaN < 3050"], false, "INCONCLUSIVE_UNKNOWN"],
    [["PASS_RATCHET: 10 < 220"], false, "INCONCLUSIVE_UNKNOWN"],
    [["TEST_FAIL: exit=1 fail=2", "PASS_RATCHET: 10 < 220"], false, "CERTIFIED_FAIL"],
    [["MUTATED_RELEASED_MIGRATION: migrations/overlay/0001_x.sql"], true, "CERTIFIED_FAIL"],
    [["ARCH_UPWARD_IMPORT: a -> b"], false, "CERTIFIED_FAIL"],
    [["PRODUCT_LOC_EXCEEDED: 11601 > 11600"], false, "CERTIFIED_FAIL"],
    [["GLOBAL_REGEX_STATEFUL_CALL: packages/x.ts:2 R.test("], false, "CERTIFIED_FAIL"],
    [["SOME_FUTURE_CODE: x"], false, "CERTIFIED_FAIL"],
    [["TEST_FLAKY: run1 pass=1 fail=0 run2 pass=0 fail=1", "TEST_FAIL: exit=1 fail=1"], false, "CONTRADICTORY_FLAKY"],
    [["TEST_FLAKY: run1 pass=1 fail=0 run2 pass=0 fail=1", "ARCH_CYCLE: a -> a"], false, "CERTIFIED_FAIL"],
  ])("%j (skipTests=%p) -> %s", (fails, skipTests, want) => {
    expect(classifyVerdict(fails, skipTests)).toBe(want as ReturnType<typeof classifyVerdict>);
  });

  test("end to end: clean suite -> CERTIFIED_PASS, only verdict that is ok", () => {
    const root = fixture("pass", `test("a", () => expect(1).toBe(1));`);
    const r = runGate(root, "p", false, root);
    expect([r.verdict, r.ok, r.fails]).toEqual(["CERTIFIED_PASS", true, []]);
    expect(r.observed).toMatchObject({ verdict: "CERTIFIED_PASS", pass: 1, fail: 0, skip: 0, todo: 0, expects: 1 });
  });

  test("end to end: failing suite -> CERTIFIED_FAIL; skipped suite -> INCONCLUSIVE_UNKNOWN; missing tool -> INCONCLUSIVE_UNKNOWN", () => {
    const fail = fixture("fail", `test("a", () => expect(1).toBe(2));`);
    expect(runGate(fail, "p", false, fail)).toMatchObject({ verdict: "CERTIFIED_FAIL", ok: false });
    const skip = fixture("skip", `test("a", () => expect(1).toBe(1));\ntest.skip("b", () => {});`);
    expect(runGate(skip, "p", false, skip)).toMatchObject({ verdict: "INCONCLUSIVE_UNKNOWN", ok: false });
    const tool = fixture("tool", `test("a", () => expect(1).toBe(1));`, { requires_tools: ["bun", "definitely-not-a-real-tool-x9"] });
    const r = runGate(tool, "p", true, tool);
    expect([r.verdict, r.ok, r.fails]).toEqual(["INCONCLUSIVE_UNKNOWN", false, ["MISSING_REQUIRED_TOOL: definitely-not-a-real-tool-x9"]]);
  });

  test("end to end: --no-tests static-only run is ok but never CERTIFIED_PASS", () => {
    const root = fixture("static", `test("a", () => expect(1).toBe(2));`);
    expect(runGate(root, "p", true, root)).toMatchObject({ verdict: "INCONCLUSIVE_UNKNOWN", ok: true, fails: [] });
  });

  test("end to end: --verify-determinism catches a suite that flips on an identical tree", () => {
    const body = `test("flip", () => {\n  const f = import.meta.dir + "/n.txt";\n  let n = 0;\n  try { n = Number(readFileSync(f, "utf8")); } catch {}\n  writeFileSync(f, String(n + 1));\n  expect(n % 2).toBe(0);\n});`;
    const root = fixture("flaky", body);
    const r = runGate(root, "p", false, root, true);
    expect([r.verdict, r.ok]).toEqual(["CONTRADICTORY_FLAKY", false]);
    expect(r.fails).toContain('TEST_FLAKY: run1 {"exit":0,"pass":1,"fail":0,"skip":0,"todo":0,"expects":1} run2 {"exit":1,"pass":0,"fail":1,"skip":0,"todo":0,"expects":1}');
    const stable = fixture("stable", `test("a", () => expect(1).toBe(1));`);
    expect(runGate(stable, "p", false, stable, true).verdict).toBe("CERTIFIED_PASS");
  });
});

const lintTree = (name: string, src: string) => {
  const root = join(scratch, `lint-${name}`);
  mkdirSync(join(root, "packages/x/src"), { recursive: true });
  writeFileSync(join(root, "packages/x/src/m.ts"), src);
  return checkGlobalRegexStateLint(root);
};

describe("checkGlobalRegexStateLint", () => {

  test("positive control: module-level /g regex .test()/.exec() without reset fails", () => {
    expect(lintTree("bad", "const R = /a/g;\nexport const f = (x: string) => R.test(x);\n")).toEqual(["GLOBAL_REGEX_STATEFUL_CALL: packages/x/src/m.ts:2 R.test("]);
    expect(lintTree("bad-exec", `export const S = new RegExp("a+", "gi");\nexport function g(x: string) {\n  return S.exec(x);\n}\n`)).toEqual(["GLOBAL_REGEX_STATEFUL_CALL: packages/x/src/m.ts:3 S.exec("]);
    expect(lintTree("bad-sticky", "const Y = /a/y;\nexport const h = (x: string) => Y.test(x);\n")).toHaveLength(1);
    expect(lintTree("bad-var", "var V = /a/g;\nexport const h = (x: string) => V.test(x);\n")).toHaveLength(1);
    expect(lintTree("reset-other", "const R = /a/g;\nconst Q = /b/g;\nQ.lastIndex = 0;\nexport const f = (x: string) => R.test(x);\n")).toHaveLength(1);
  });

  test("clean controls: matchAll, non-/g regex, and immediate lastIndex reset pass", () => {
    expect(lintTree("matchall", "const R = /a/g;\nexport const f = (x: string) => [...x.matchAll(R)].length;\n")).toEqual([]);
    expect(lintTree("nonglobal", "const R = /a/i;\nexport const f = (x: string) => R.test(x);\n")).toEqual([]);
    expect(lintTree("reset", "const R = /a/g;\nexport function f(x: string) {\n  R.lastIndex = 0;\n  return R.test(x);\n}\n")).toEqual([]);
    expect(lintTree("reset-tight", "const R = /a/g;\nexport function f(x: string) {\n  R.lastIndex=0;\n  return R.test(x);\n}\n")).toEqual([]);
    expect(lintTree("other-name", "const R = /a/g;\nconst XR = /b/;\nexport const f = (x: string) => XR.test(x) || x.replace(R, \"\");\n")).toEqual([]);
  });

  test("the real core tree is clean", () => {
    expect(checkGlobalRegexStateLint(REPO)).toEqual([]);
  });
});

describe("--receipt CTRF + extra.epistemic", () => {
  test("binds verdict to the real commit, bun, tz and product LOC", () => {
    const out = join(scratch, "receipt.json");
    const r = spawnSync("bun", ["governance/gate.ts", "--base-dir", REPO, "--subject", REPO, "--no-tests", "--receipt", out], {
      cwd: REPO, encoding: "utf8", env: { ...process.env, TZ: "Pacific/Kiritimati" },
    });
    expect(r.stdout).toMatch(/^(PASS|FAIL) observed: \{"verdict":"INCONCLUSIVE_UNKNOWN",/);
    const rc = JSON.parse(readFileSync(out, "utf8"));
    expect(rc.reportFormat).toBe("CTRF");
    expect(rc.results.tool.name).toBe("blueprint-engine-gate");
    expect(Object.keys(rc.results.summary).sort()).toEqual(["failed", "other", "passed", "pending", "skipped", "start", "stop", "tests"]);
    expect(rc.results.summary.stop).toBeGreaterThanOrEqual(rc.results.summary.start);
    expect(Array.isArray(rc.results.tests)).toBe(true);
    const ep = rc.extra.epistemic;
    const head = spawnSync("git", ["-C", REPO, "rev-parse", "HEAD"], { encoding: "utf8" }).stdout.trim();
    const ratchet = JSON.parse(readFileSync(join(REPO, "governance/ratchet.json"), "utf8")) as RatchetConfig;
    expect(ep).toMatchObject({
      schema: "xorion.epistemic_test.v1", verdict: "INCONCLUSIVE_UNKNOWN", commit_sha: head, tz: "Pacific/Kiritimati",
      bun_version: Bun.version, skip_tests: true, executed_assertions: null, runtime_deps: 0, total_sql_tables: 15,
      product_loc: checkComplexityBudget(REPO, ratchet.complexity_budget).productLoc,
    });
    expect(head).toMatch(/^[0-9a-f]{40}$/);
    expect(typeof ep.git_dirty).toBe("boolean");
    expect(ep.fails).toEqual(r.status === 0 ? [] : expect.arrayContaining([expect.stringMatching(/^MISSING_REQUIRED_TOOL: /)]));
  });

  test("critic regressions: Run 2 exit=1 with matching JUnit is CONTRADICTORY_FLAKY, missing tool stays INCONCLUSIVE_UNKNOWN, lint & receipt edge cases", () => {
    // 1. Run 2 exits non-zero while JUnit counts match Run 1 -> must NOT produce CERTIFIED_PASS
    const f1 = fixture("flaky-exit1", `import { existsSync } from "node:fs"; const m = ${JSON.stringify(join(scratch, "f1.mark"))}; test("t", () => { expect(1).toBe(1); if (existsSync(m)) process.exitCode = 1; else writeFileSync(m, "1"); });`);
    const r1 = runGate(f1, "p", false, f1, true);
    expect([r1.ok, r1.verdict]).toEqual([false, "CONTRADICTORY_FLAKY"]);
    expect((r1.observed.fail as number)).toBeGreaterThanOrEqual(1);

    // 2. Missing required tool skips test execution and remains INCONCLUSIVE_UNKNOWN (never CERTIFIED_FAIL)
    const f2 = fixture("missing-tool-fail", `test("t", () => { expect(1).toBe(2); });`, { requires_tools: ["bun", "nonexistent-tool-xyz-999"] });
    const r2 = runGate(f2, "p", false, f2);
    expect([r2.ok, r2.verdict]).toEqual([false, "INCONCLUSIVE_UNKNOWN"]);

    // 3. Global regex lint: second call on same or next line, comment-fooled lookback, $R reset, and block comment before identifier
    expect(lintTree("second-call", "const R = /a/g;\nexport const f = (a: string, b: string) => { R.lastIndex = 0; return R.test(a) || R.test(b); };\n")).toHaveLength(1);
    expect(lintTree("next-line-call", "const R = /a/g;\nexport const f = (a: string, b: string) => {\n  R.lastIndex = 0;\n  const x = R.test(a);\n  return x || R.test(b);\n};\n")).toHaveLength(1);
    expect(lintTree("comment-reset", "const R = /a/g;\nexport const f = (a: string) => {\n  // R.lastIndex = 0\n  return R.test(a);\n};\n")).toHaveLength(1);
    expect(lintTree("dollar-reset", "const $R = /a/g;\nexport const f = (a: string) => { $R.lastIndex = 0; return $R.test(a); };\n")).toEqual([]);
    expect(lintTree("block-comment", "const x = /* note */globalThis as unknown as { exec: () => void };\nexport const f = () => x.exec();\n")).toEqual([]);

    // 4. --receipt rejects flag-as-value and creates missing parent directories
    const badFlag = spawnSync("bun", ["governance/gate.ts", "--base-dir", REPO, "--subject", REPO, "--receipt", "--no-tests"], { cwd: REPO, encoding: "utf8" });
    expect(badFlag.status).toBe(1);
    const nested = join(scratch, "deep/sub/receipt.json");
    const okNested = spawnSync("bun", ["governance/gate.ts", "--base-dir", REPO, "--subject", REPO, "--no-tests", "--receipt", nested], { cwd: REPO, encoding: "utf8" });
    expect([0, 1]).toContain(okNested.status);
    expect(JSON.parse(readFileSync(nested, "utf8")).reportFormat).toBe("CTRF");
  });
});
