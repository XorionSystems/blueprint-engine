import { afterAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { checkComplexityBudget, checkGlobalRegexStateLint, classifyVerdict, runGate, type RatchetConfig } from "../governance/gate.ts";

const REPO = resolve(import.meta.dir, ".."), scratch = mkdtempSync(join(tmpdir(), "bp-epistemic-"));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));
function fixture(name: string, testBody: string, profile: Partial<RatchetConfig["profiles"][string]> = {}): string {
  const root = join(scratch, name);
  for (const d of ["migrations", "governance", "tests"]) mkdirSync(join(root, d), { recursive: true });
  writeFileSync(join(root, "migrations/RELEASED"), "# empty\n");
  mkdirSync(join(root, "packages/fact-index/src"), { recursive: true }); // the live SQL catalog guard measures THIS root's embedded stores and fails closed without them
  writeFileSync(join(root, "packages/fact-index/src/sqlite-store.ts"), `import { Database } from "bun:sqlite";\nexport class SqliteFactIndex { db = new Database(":memory:"); constructor(p = ":memory:") { this.db = new Database(p); this.db.run("CREATE TABLE a (x INT)"); } }\nexport class SqliteOverlayStore { db = new Database(":memory:"); constructor(p = ":memory:") { this.db = new Database(p); this.db.run("CREATE TABLE b (x INT)"); } }\n`);
  writeFileSync(join(root, "governance/ratchet.json"), JSON.stringify({
    complexity_budget: { max_product_loc: 100_000, max_runtime_dependencies: 0, max_total_sql_tables: 15, max_instruction_bytes: 4000 },
    profiles: { p: { min_pass: 1, max_skip: 0, max_todo: 0, min_expect: 1, requires_tools: ["bun"], ...profile } },
  } satisfies RatchetConfig));
  writeFileSync(join(root, "tests/f.test.ts"), `import { expect, test } from "bun:test";\nimport { readFileSync, writeFileSync } from "node:fs";\n${testBody}\n`);
  return root;
}
const runP = (root: string, noTests = false, det = false) => runGate(root, "p", noTests, root, det);
const lintTree = (name: string, src: string) => {
  const root = join(scratch, `lint-${name}`);
  mkdirSync(join(root, "packages/x/src"), { recursive: true }); writeFileSync(join(root, "packages/x/src/m.ts"), src);
  return checkGlobalRegexStateLint(root);
};
const gateCli = (args: string[], tz?: string) => spawnSync("bun", ["governance/gate.ts", "--base-dir", REPO, "--subject", REPO, ...args], { cwd: REPO, encoding: "utf8", ...(tz ? { env: { ...process.env, TZ: tz } } : {}) });

describe("EpistemicTestVerdict classification (fail-closed)", () => {
  test.each<[string[], boolean, string]>([
    [[], false, "CERTIFIED_PASS"], [[], true, "INCONCLUSIVE_UNKNOWN"],
    [["MISSING_REQUIRED_TOOL: clang++"], false, "INCONCLUSIVE_UNKNOWN"], [["JUNIT_SUMMARY_MISSING: exit=1"], false, "INCONCLUSIVE_UNKNOWN"],
    [["TEST_INCOMPLETE: signal=SIGTERM"], false, "INCONCLUSIVE_UNKNOWN"], [["SKIP_TODO_BAN: skip=1 todo=0"], false, "INCONCLUSIVE_UNKNOWN"],
    [["EXPECT_RATCHET: NaN < 3050"], false, "INCONCLUSIVE_UNKNOWN"], [["PASS_RATCHET: 10 < 220"], false, "INCONCLUSIVE_UNKNOWN"],
    [["TEST_FAIL: exit=1 fail=2", "PASS_RATCHET: 10 < 220"], false, "CERTIFIED_FAIL"], [["MUTATED_RELEASED_MIGRATION: migrations/overlay/0001_x.sql"], true, "CERTIFIED_FAIL"],
    [["ARCH_UPWARD_IMPORT: a -> b"], false, "CERTIFIED_FAIL"], [["PRODUCT_LOC_EXCEEDED: 11601 > 11600"], false, "CERTIFIED_FAIL"],
    [["GLOBAL_REGEX_STATEFUL_CALL: packages/x.ts:2 R.test("], false, "CERTIFIED_FAIL"], [["SOME_FUTURE_CODE: x"], false, "CERTIFIED_FAIL"],
    [["TEST_FLAKY: run1 pass=1 fail=0 run2 pass=0 fail=1", "TEST_FAIL: exit=1 fail=1"], false, "CONTRADICTORY_FLAKY"],
    [["TEST_FLAKY: run1 pass=1 fail=0 run2 pass=0 fail=1", "ARCH_CYCLE: a -> a"], false, "CERTIFIED_FAIL"],
  ])("%j (skipTests=%p) -> %s", (fails, skipTests, want) => expect(classifyVerdict(fails, skipTests)).toBe(want as ReturnType<typeof classifyVerdict>));
  test("end to end: clean suite -> CERTIFIED_PASS, only verdict that is ok", () => {
    const r = runP(fixture("pass", `test("a", () => expect(1).toBe(1));`));
    expect([r.verdict, r.ok, r.fails]).toEqual(["CERTIFIED_PASS", true, []]);
    expect(r.observed).toMatchObject({ verdict: "CERTIFIED_PASS", pass: 1, fail: 0, skip: 0, todo: 0, expects: 1 });
  });
  test("end to end: failing suite -> CERTIFIED_FAIL; skipped suite -> INCONCLUSIVE_UNKNOWN; missing tool -> INCONCLUSIVE_UNKNOWN", () => {
    expect(runP(fixture("fail", `test("a", () => expect(1).toBe(2));`))).toMatchObject({ verdict: "CERTIFIED_FAIL", ok: false });
    expect(runP(fixture("skip", `test("a", () => expect(1).toBe(1));\ntest.skip("b", () => {});`))).toMatchObject({ verdict: "INCONCLUSIVE_UNKNOWN", ok: false });
    const r = runP(fixture("tool", `test("a", () => expect(1).toBe(1));`, { requires_tools: ["bun", "definitely-not-a-real-tool-x9"] }), true);
    expect([r.verdict, r.ok, r.fails]).toEqual(["INCONCLUSIVE_UNKNOWN", false, ["MISSING_REQUIRED_TOOL: definitely-not-a-real-tool-x9"]]);
  });
  test("end to end: --no-tests static-only run is ok but never CERTIFIED_PASS", () => {
    expect(runP(fixture("static", `test("a", () => expect(1).toBe(2));`), true)).toMatchObject({ verdict: "INCONCLUSIVE_UNKNOWN", ok: true, fails: [] });
  });
  test("end to end: --verify-determinism catches a suite that flips on an identical tree", () => {
    const r = runP(fixture("flaky", `test("flip", () => { const f = import.meta.dir + "/n.txt"; let n = 0; try { n = Number(readFileSync(f, "utf8")); } catch {} writeFileSync(f, String(n + 1)); expect(n % 2).toBe(0); });`), false, true);
    expect([r.verdict, r.ok]).toEqual(["CONTRADICTORY_FLAKY", false]);
    expect(r.fails).toContain('TEST_FLAKY: run1 {"exit":0,"pass":1,"fail":0,"skip":0,"todo":0,"expects":1} run2 {"exit":1,"pass":0,"fail":1,"skip":0,"todo":0,"expects":1}');
    expect(runP(fixture("stable", `test("a", () => expect(1).toBe(1));`), false, true).verdict).toBe("CERTIFIED_PASS");
  });
});

describe("checkGlobalRegexStateLint", () => {
  test("positive control: module-level /g regex .test()/.exec() without reset fails", () => {
    expect(lintTree("bad", "const R = /a/g;\nexport const f = (x: string) => R.test(x);\n")).toEqual(["GLOBAL_REGEX_STATEFUL_CALL: packages/x/src/m.ts:2 R.test("]);
    expect(lintTree("bad-exec", 'export const S = new RegExp("a+", "gi");\nexport function g(x: string) {\n  return S.exec(x);\n}\n')).toEqual(["GLOBAL_REGEX_STATEFUL_CALL: packages/x/src/m.ts:3 S.exec("]);
    for (const [n, src] of [
      ["bad-sticky", "const Y = /a/y;\nexport const h = (x: string) => Y.test(x);\n"], ["bad-var", "var V = /a/g;\nexport const h = (x: string) => V.test(x);\n"],
      ["reset-other", "const R = /a/g;\nconst Q = /b/g;\nQ.lastIndex = 0;\nexport const f = (x: string) => R.test(x);\n"],
    ]) expect(lintTree(n, src)).toHaveLength(1);
  });
  test("clean controls: matchAll, non-/g regex, and immediate lastIndex reset pass", () => {
    for (const [n, src] of [
      ["matchall", "const R = /a/g;\nexport const f = (x: string) => [...x.matchAll(R)].length;\n"], ["nonglobal", "const R = /a/i;\nexport const f = (x: string) => R.test(x);\n"],
      ["reset", "const R = /a/g;\nexport function f(x: string) {\n  R.lastIndex = 0;\n  return R.test(x);\n}\n"], ["reset-tight", "const R = /a/g;\nexport function f(x: string) {\n  R.lastIndex=0;\n  return R.test(x);\n}\n"],
      ["other-name", 'const R = /a/g;\nconst XR = /b/;\nexport const f = (x: string) => XR.test(x) || x.replace(R, "");\n'],
    ]) expect(lintTree(n, src)).toEqual([]);
  });
  test("the real core tree is clean", () => expect(checkGlobalRegexStateLint(REPO)).toEqual([]));
});

describe("--receipt CTRF + extra.epistemic", () => {
  test("binds verdict to the real commit, bun, tz and product LOC", () => {
    const out = join(scratch, "receipt.json"), r = gateCli(["--no-tests", "--receipt", out], "Pacific/Kiritimati");
    expect(r.stdout).toMatch(/^(PASS|FAIL) observed: \{"verdict":"INCONCLUSIVE_UNKNOWN",/);
    const rc = JSON.parse(readFileSync(out, "utf8")), ep = rc.extra.epistemic;
    expect(rc.reportFormat).toBe("CTRF"); expect(rc.results.tool.name).toBe("blueprint-engine-gate");
    expect(Object.keys(rc.results.summary).sort()).toEqual(["failed", "other", "passed", "pending", "skipped", "start", "stop", "tests"]);
    expect(rc.results.summary.stop).toBeGreaterThanOrEqual(rc.results.summary.start); expect(Array.isArray(rc.results.tests)).toBe(true);
    const head = spawnSync("git", ["-C", REPO, "rev-parse", "HEAD"], { encoding: "utf8" }).stdout.trim();
    const ratchet = JSON.parse(readFileSync(join(REPO, "governance/ratchet.json"), "utf8")) as RatchetConfig;
    expect(ep).toMatchObject({
      schema: "xorion.epistemic_test.v1", verdict: "INCONCLUSIVE_UNKNOWN", commit_sha: head, tz: "Pacific/Kiritimati",
      bun_version: Bun.version, skip_tests: true, executed_assertions: null, runtime_deps: 0, total_sql_tables: 15,
      product_loc: checkComplexityBudget(REPO, ratchet.complexity_budget).productLoc,
    });
    expect(head).toMatch(/^[0-9a-f]{40}$/); expect(typeof ep.git_dirty).toBe("boolean");
    expect(ep.fails).toEqual(r.status === 0 ? [] : expect.arrayContaining([expect.stringMatching(/^MISSING_REQUIRED_TOOL: /)]));
  });
  test("critic regressions: Run 2 exit=1 with matching JUnit is CONTRADICTORY_FLAKY, missing tool stays INCONCLUSIVE_UNKNOWN, lint & receipt edge cases", () => {
    const r1 = runP(fixture("flaky-exit1", `import { existsSync } from "node:fs"; const m = ${JSON.stringify(join(scratch, "f1.mark"))}; test("t", () => { expect(1).toBe(1); if (existsSync(m)) process.exitCode = 1; else writeFileSync(m, "1"); });`), false, true);
    expect([r1.ok, r1.verdict]).toEqual([false, "CONTRADICTORY_FLAKY"]); expect(r1.observed.fail as number).toBeGreaterThanOrEqual(1);
    const r2 = runP(fixture("missing-tool-fail", `test("t", () => { expect(1).toBe(2); });`, { requires_tools: ["bun", "nonexistent-tool-xyz-999"] }));
    expect([r2.ok, r2.verdict]).toEqual([false, "INCONCLUSIVE_UNKNOWN"]);
    for (const [n, src] of [
      ["second-call", "const R = /a/g;\nexport const f = (a: string, b: string) => { R.lastIndex = 0; return R.test(a) || R.test(b); };\n"],
      ["next-line-call", "const R = /a/g;\nexport const f = (a: string, b: string) => {\n  R.lastIndex = 0;\n  const x = R.test(a);\n  return x || R.test(b);\n};\n"],
      ["comment-reset", "const R = /a/g;\nexport const f = (a: string) => {\n  // R.lastIndex = 0\n  return R.test(a);\n};\n"],
    ]) expect(lintTree(n, src)).toHaveLength(1);
    for (const [n, src] of [
      ["dollar-reset", "const $R = /a/g;\nexport const f = (a: string) => { $R.lastIndex = 0; return $R.test(a); };\n"],
      ["block-comment", "const x = /* note */globalThis as unknown as { exec: () => void };\nexport const f = () => x.exec();\n"],
    ]) expect(lintTree(n, src)).toEqual([]);
    expect(gateCli(["--receipt", "--no-tests"]).status).toBe(1);
    const nested = join(scratch, "deep/sub/receipt.json");
    expect([0, 1]).toContain(gateCli(["--no-tests", "--receipt", nested]).status); expect(JSON.parse(readFileSync(nested, "utf8")).reportFormat).toBe("CTRF");
  });
});
