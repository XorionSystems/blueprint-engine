import { afterEach, describe, expect, test } from "bun:test";
import { cpSync, existsSync, linkSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { sha256Hex } from "../packages/shared/src/canonical.ts";
import { evaluateContractPacks, listContractPacks, type PackFile, type PackFinding } from "../packages/governance/src/contract-packs.ts";
import { runTwoSidedPolicyDiff, type PolicyEvaluate } from "../packages/governance/src/policy-diff.ts";
import { classifyVerificationTier, cleanupDisposableWorkspace, copyDisposableWorkspace, frozenLockfileInvocation, hashTree, parseJunit, receiptToSarif, validateDeclarativePluginV1, type TierInput } from "../packages/governance/src/cert-tiers.ts";
import { runBpGateCli } from "../packages/governance/src/bp-gate-cli.ts";

const SQ = "sqlite-wal-fk", RULE = `${SQ}@1.0.0:fk-pragma`, WAL = `${SQ}@1.0.0:wal`, SQ_IDS = [RULE, WAL];
const DB = 'const db = new Database("app.db");\n';
const clean: PackFile[] = [{ path: "a.ts", text: "export const a = 1;\n" }, { path: "b.ts", text: "export const b = 2;\n" }];
const defects = [{ file: { path: "db.ts", text: DB }, ruleId: RULE }, { file: { path: "db.ts", text: DB }, ruleId: WAL }];
const base: PolicyEvaluate = (f) => evaluateContractPacks(f, [SQ]);
const extra = (pred: (f: PackFile) => boolean, rule: string): PolicyEvaluate => (files) => [...base(files), ...files.filter(pred).map((f): PackFinding => ({ pack: "x@1", rule, path: f.path, witness: "w" }))];
const diff = (head: PolicyEvaluate, o: Partial<Parameters<typeof runTwoSidedPolicyDiff>[0]> = {}) => runTwoSidedPolicyDiff({ runnerSource: "base_ref", baseEvaluate: base, headEvaluate: head, baseRuleIds: SQ_IDS, headRuleIds: SQ_IDS, cleanFiles: clean, positiveDefects: defects, ...o });

const ROOT = join(import.meta.dir, ".."), CORPUS = JSON.parse(readFileSync(join(ROOT, "governance/policy-diff-corpus.json"), "utf8")) as { positive: { rule_id: string }[] };
const PACKS = "packages/forge/truth1-static/contract-packs.ts", WAL_RE = "lack(/new Database\\(/, /journal_mode", STRICT_WAL = "lack(/new Database\\(|bun:sqlite/, /journal_mode", WEAK_WAL = "lack(/never-matches-xyz/, /journal_mode";
const dirs: string[] = [];
const mk = () => { const d = mkdtempSync(join(tmpdir(), "a2-")); dirs.push(d); return d; };
afterEach(() => { for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });
const git = (cwd: string, ...a: string[]) => execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", "-C", cwd, ...a], { encoding: "utf8" }).trim();
const cli = async (cmd: string, j: unknown, ...flags: string[]) => { const f = join(mk(), "in.json"); writeFileSync(f, JSON.stringify(j)); return runBpGateCli([cmd, "--input", f, ...flags]); };
/** Temp git repo whose base commit carries the exact runner bytes, packs and pinned corpus (`seed: false` = plain repo). */
const mkRepo = (seed = true, corpus = true) => {
  const repo = mk();
  git(repo, "init", "-q", "-b", "main"); writeFileSync(join(repo, "README.md"), "x");
  if (seed) {
    for (const f of ["packages/governance/src", "packages/forge/truth1-static", "packages/shared/src"]) { mkdirSync(join(repo, f), { recursive: true }); cpSync(join(ROOT, f), join(repo, f), { recursive: true }); }
    if (corpus) { mkdirSync(join(repo, "governance")); cpSync(join(ROOT, "governance/policy-diff-corpus.json"), join(repo, "governance/policy-diff-corpus.json")); }
    mkdirSync(join(repo, "plugins")); writeFileSync(join(repo, "plugins/t.json"), JSON.stringify({ schema_version: 1, argv: ["bun", "test", "tests/a.test.ts"] }));
  }
  git(repo, "add", "-A"); git(repo, "commit", "-qm", "seed");
  return repo;
};
const commit = (repo: string, files: Record<string, string>, msg = "c") => { for (const [p, t] of Object.entries(files)) { mkdirSync(join(repo, p, ".."), { recursive: true }); writeFileSync(join(repo, p), t); } git(repo, "add", "-A"); git(repo, "commit", "-qm", msg, "--allow-empty"); };
const patchPacks = (repo: string, from: string, to: string, msg: string) => { const p = join(repo, PACKS), s = readFileSync(p, "utf8"); expect(s).toContain(from); commit(repo, { [PACKS]: s.replace(from, to) }, msg); };
const out = (r: { output: string }) => r.output;

describe("Idea #1 two-sided policy diff", () => {
  test("over-broad head rule refuses clean files -> FAIL", () => {
    const r = diff(extra(() => true, "overbroad"));
    expect(r.verdict).toBe("FAIL");
    expect(r.newlyRefused.map((n) => n.path)).toEqual(["a.ts", "b.ts"]);
    expect(r.newlyRefused[0]!.ruleId).toBe("x@1:overbroad");
  });
  test("new false-positive rule on a file that already had a base finding is still caught (full finding-set diff)", () => {
    const r = diff(extra(() => true, "Y"), { cleanFiles: [{ path: "n.ts", text: DB }] });
    expect(r.verdict).toBe("FAIL");
    expect(r.newlyRefused).toEqual([{ path: "n.ts", ruleId: "x@1:Y" }]);
  });
  test("silent rule narrowing loses recall -> FAIL", () => {
    const r = diff((f) => evaluateContractPacks(f, ["react-next-boundary"]));
    expect(r.verdict).toBe("FAIL");
    expect(r.lostRecalls).toEqual([{ path: "db.ts", ruleId: RULE }, { path: "db.ts", ruleId: WAL }]);
  });
  test("R3-1 `--base HEAD` with a weakened regex -> UNSETTLED:BASE_EQUALS_HEAD (never compares head to itself)", async () => {
    const repo = mkRepo(); patchPacks(repo, WAL_RE, WEAK_WAL, "weaken");
    const r = await runBpGateCli(["diff-refusals", "--base", "HEAD", "--repo", repo]);
    expect(r.exitCode).toBe(1); expect(r.output).toContain("UNSETTLED:BASE_EQUALS_HEAD");
    expect((await runBpGateCli(["cert-tier", "--base", "HEAD", "--repo", repo])).output).toContain("UNSETTLED:BASE_EQUALS_HEAD");
  });
  test("R3-2 head packs load from --repo's HEAD worktree, not the CLI's own checkout; benign head PASSes; worktrees cleaned up", async () => {
    const repo = mkRepo(); patchPacks(repo, WAL_RE, WEAK_WAL, "weaken");
    const r = await runBpGateCli(["diff-refusals", "--base", "HEAD~1", "--repo", repo]);
    expect(r.exitCode).toBe(1); expect(r.output).toContain('"lostRecalls":[{"path":"db.ts","ruleId":"sqlite-wal-fk@1.0.0:wal"}]');
    expect(git(repo, "worktree", "list").split("\n").length).toBe(1);
    const good = mkRepo(); commit(good, { "docs/x.md": "hi" });
    const g = await cli("diff-refusals", { clean_files: [{ path: "x.ts", text: "export {}" }], positive_defects: [{ path: "db.ts", text: DB, rule_id: RULE }] }, "--base", "HEAD~1", "--repo", good);
    expect(g.exitCode).toBe(0); expect(g.output).toMatch(/^PASS observed:.*"evaluatedRules":10/);
  });
  test("R3-3 base-pinned corpus catches a narrowed wal even when the caller --input omits the lost `bun:sqlite` shape", async () => {
    const repo = mkRepo(); patchPacks(repo, WAL_RE, STRICT_WAL, "stricter base"); patchPacks(repo, STRICT_WAL, WAL_RE, "head narrows wal");
    for (const flags of [[], ["--input", join(mk(), "none.json")]]) {
      if (flags[1]) writeFileSync(flags[1], JSON.stringify({ clean_files: [], positive_defects: [] }));
      const r = await runBpGateCli(["diff-refusals", "--base", "HEAD~1", "--repo", repo, ...flags]);
      expect(r.exitCode).toBe(1); expect(r.output).toContain('"lostRecalls":[{"path":"w.ts","ruleId":"sqlite-wal-fk@1.0.0:wal"}]');
    }
  });
  test("R3 provenance: base corpus missing / base not ancestor / --head mismatch / runner not base / caller runner_source all fail closed", async () => {
    const nocorpus = mkRepo(true, false); commit(nocorpus, { "docs/x.md": "1" });
    expect(out(await runBpGateCli(["diff-refusals", "--base", "HEAD~1", "--repo", nocorpus]))).toContain("UNSETTLED:BASE_CORPUS_MISSING");
    const repo = mkRepo(); commit(repo, { "docs/x.md": "1" }); git(repo, "branch", "side", "HEAD~1"); git(repo, "checkout", "-q", "side"); commit(repo, { "docs/y.md": "2" }); git(repo, "checkout", "-q", "main");
    expect(out(await runBpGateCli(["diff-refusals", "--base", "side", "--repo", repo]))).toContain("UNSETTLED:BASE_NOT_ANCESTOR");
    expect(out(await runBpGateCli(["diff-refusals", "--base", "HEAD~1", "--head", "HEAD~1", "--repo", repo]))).toContain("HEAD_MISMATCH");
    expect((await runBpGateCli(["diff-refusals", "--base", "no-such-ref-xyz", "--repo", repo])).output).toContain("GIT_ERROR");
    const forged = await cli("diff-refusals", { runner_source: "base_ref", clean_files: [], positive_defects: [] }, "--base", "HEAD~1", "--repo", repo);
    expect(forged.exitCode).toBe(1); expect(forged.output).toContain("PROVENANCE_OVERRIDE_FORBIDDEN");
    const other = mkRepo(); commit(other, { "packages/governance/src/policy-diff.ts": `${readFileSync(join(ROOT, "packages/governance/src/policy-diff.ts"), "utf8")}// drift\n` }); commit(other, { "docs/x.md": "1" });
    expect(out(await runBpGateCli(["diff-refusals", "--base", "HEAD~1", "--repo", other]))).toContain("RUNNER_SOURCE_NOT_BASE_REF");
    for (const bad of ["NaN", "Infinity", "0"]) expect(out(await runBpGateCli(["diff-refusals", "--base", "HEAD~1", "--repo", repo, "--max-ms-per-file", bad]))).toContain("INVALID_TIME_BUDGET");
    expect((await runBpGateCli(["diff-refusals", "--base", "HEAD~1", "--repo", repo, "--max-ms-per-file", "150"])).exitCode).toBe(0);
  });
  test("[2] head drops a rule with no corpus entry -> RULE_REMOVED", () => {
    const r = diff(base, { baseRuleIds: [...SQ_IDS, "gone@1:rule"] });
    expect(r.verdict).toBe("FAIL");
    expect(r.reason).toContain("RULE_REMOVED");
  });
  test("positive corpus must cover every base rule, else RECALL_COVERAGE_GAP", () => {
    const r = diff(base, { positiveDefects: [defects[0]!] });
    expect(r.verdict).toBe("UNSETTLED_CONCLUSION");
    expect(r.reason).toContain("RECALL_COVERAGE_GAP");
  });
  test("unsettled: empty corpora, head_ref runner, throw (incl. non-Error), timeouts, missing inventory", () => {
    expect(diff(base, { cleanFiles: [] }).verdict).toBe("UNSETTLED_CONCLUSION");
    expect(diff(base, { positiveDefects: [] }).verdict).toBe("UNSETTLED_CONCLUSION");
    expect(diff(base, { runnerSource: "head_ref" }).reason).toBe("RUNNER_SOURCE_NOT_BASE_REF");
    expect(diff(() => { throw new Error("boom"); }).verdict).toBe("UNSETTLED_CONCLUSION");
    for (const v of ["x", null, undefined, { toString() { throw new Error("no"); } }]) expect(diff(() => { throw v; }).verdict).toBe("UNSETTLED_CONCLUSION");
    expect(diff((f) => { const t = performance.now(); while (performance.now() - t < 5); return base(f); }, { maxMsPerFile: 1 }).reason).toContain("PER_FILE_TIMEOUT");
    expect(diff((f) => { const t = performance.now(); while (performance.now() - t < 3); return base(f); }, { maxTotalMs: 2 }).reason).toContain("TOTAL_TIMEOUT");
    expect(diff(base, { baseEvaluate: () => [] }).reason).toContain("RECALL_COVERAGE_GAP");
    expect(diff(base, { baseRuleIds: [] }).reason).toBe("MISSING_RULE_INVENTORY");
  });
  test("[9] non-finite or non-positive time budgets are UNSETTLED_CONCLUSION", () => {
    for (const n of [NaN, Infinity, 0, -1]) {
      expect(diff(base, { maxMsPerFile: n })).toMatchObject({ verdict: "UNSETTLED_CONCLUSION", reason: "INVALID_TIME_BUDGET" });
      expect(diff(base, { maxTotalMs: n }).verdict).toBe("UNSETTLED_CONCLUSION");
    }
  });
  test("clean upgrade catching a new defect passes in <50ms", () => {
    const head = extra((f) => f.text.includes("eval("), "no-eval");
    const t0 = performance.now();
    const r = diff(head, { headRuleIds: [...SQ_IDS, "x@1:no-eval"], positiveDefects: [...defects, { file: { path: "e.ts", text: "eval(x)" }, ruleId: "x@1:no-eval" }] });
    expect(performance.now() - t0).toBeLessThan(50);
    expect(r).toMatchObject({ verdict: "PASS", newlyRefused: [], lostRecalls: [] });
  });
  test("CLI diff-refusals: flag values validated, bad caller fields rejected, partial pinned corpus is RECALL_COVERAGE_GAP", async () => {
    const repo = mkRepo(); commit(repo, { "docs/x.md": "1" });
    expect((await cli("diff-refusals", {}, "--base", "--evil")).exitCode).toBe(2);
    expect((await cli("diff-refusals", {}, "--unknown", "x")).exitCode).toBe(2);
    for (const bad of [{ clean_files: [{ path: "a.ts" }] }, { positive_defects: [{ path: "x", text: "y" }] }]) expect((await cli("diff-refusals", bad, "--base", "HEAD~1", "--repo", repo)).exitCode).toBe(1);
    const gap = mkRepo(); const c = JSON.parse(readFileSync(join(gap, "governance/policy-diff-corpus.json"), "utf8")); c.positive = c.positive.slice(0, 2);
    commit(gap, { "governance/policy-diff-corpus.json": JSON.stringify(c) }); commit(gap, { "docs/x.md": "1" });
    expect(out(await runBpGateCli(["diff-refusals", "--base", "HEAD~1", "--repo", gap]))).toContain("RECALL_COVERAGE_GAP");
  });
  test("registry inventory has every rule covered by the pinned corpus", () => {
    expect(listContractPacks().flatMap((p) => p.rules.map((r) => `${p.id}:${r}`)).sort()).toEqual([...new Set(CORPUS.positive.map((d) => d.rule_id))].sort());
  });
});

const H = "a".repeat(64);
const tier = (o: Partial<TierInput>) => classifyVerificationTier({ runnerSource: "base_ref", baseRefPaths: ["src/auth.ts"], requiredToolchains: ["bun"], presentToolchains: ["bun"], executionSuccessful: true, sourcePreSha256: H, sourcePostSha256: H, ...o });

describe("Idea #7 scope-honest cert tiers", () => {
  test("missing toolchain blocks, never FULL_VERIFIED", () => {
    expect(tier({ requiredToolchains: ["clang++"], junit: { tests: 5, skipped: 0, failed: 0 } }).capability_tier).toBe("BLOCKED:TOOLCHAIN_MISSING");
  });
  test("all-skipped JUnit on code diff fails closed", () => {
    const r = tier({ junit: { tests: 50, skipped: 50, failed: 0 } });
    expect(r.capability_tier).not.toBe("FULL_VERIFIED");
    expect(r.reason).toBe("VACUOUS_ZERO_TESTS_EXECUTED");
    expect(r.tests_executed).toBe(0);
    expect(tier({ junit: { tests: 50, skipped: 10, deselected: 5, failed: 0 } })).toMatchObject({ capability_tier: "FULL_VERIFIED", tests_executed: 35, tests_skipped: 10 });
    expect(tier({ junit: { tests: 5, skipped: 0, failed: 1 } }).capability_tier).toBe("UNSUPPORTED_CHECK");
  });
  test("[3] malformed JUnit counts are never FULL_VERIFIED (INVALID_JUNIT)", () => {
    const bad: unknown[] = [{ tests: 50, skipped: 50, deselected: -1, failed: 0 }, { tests: true, skipped: 0, failed: 0 }, { tests: 5, skipped: 0, failed: null }, { tests: 5, skipped: 4, deselected: 2, failed: 0 },
      { tests: NaN, skipped: 0, failed: 0 }, { tests: 5.5, skipped: 0, failed: 0 }, { tests: "5", skipped: 0, failed: 0 }, { tests: 5, skipped: 0 }, null, true, 7];
    for (const junit of bad) expect(tier({ junit: junit as never })).toMatchObject({ capability_tier: "UNSUPPORTED_CHECK", reason: "INVALID_JUNIT" });
    expect(tier({ baseRefPaths: ["README.md"], junit: { tests: 1, skipped: 0, failed: -1 } as never }).capability_tier).toBe("UNSUPPORTED_CHECK");
  });
  test("NO_APPLICABLE_TESTS only for base-ref doc-only diffs", () => {
    expect(tier({ baseRefPaths: ["README.md", "docs/guide.md"] }).capability_tier).toBe("NO_APPLICABLE_TESTS");
    const r = tier({ baseRefPaths: ["src/auth.ts"], claimedTier: "NO_APPLICABLE_TESTS" });
    expect(r).toMatchObject({ capability_tier: "UNSUPPORTED_CHECK", reason: "NO_APPLICABLE_TESTS_REJECTED_PROD_CHANGED" });
    expect(tier({ baseRefPaths: [], claimedTier: "NO_APPLICABLE_TESTS" }).capability_tier).toBe("UNSUPPORTED_CHECK");
    expect(tier({ runnerSource: "head_ref", baseRefPaths: ["README.md"] }).capability_tier).toBe("UNSUPPORTED_CHECK");
    expect(tier({ baseRefPaths: ["README.md"], executionSuccessful: "false" as never }).capability_tier).toBe("UNSUPPORTED_CHECK"); // M5
    expect(tier({ baseRefPaths: ["README.md"], executionSuccessful: false }).capability_tier).toBe("UNSUPPORTED_CHECK");
  });
  test("[4] traversal, prefix lookalikes, config, CI and test paths are never NO_APPLICABLE_TESTS", () => {
    for (const p of ["docs/../src/a.ts", "src/license.ts", "src/licenseValidator.ts", "src/notice.ts", "README_install.sh", "package.json", ".github/workflows/ci.yml", "governance/ratchet.json", "Cargo.toml", "bunfig.toml", "tsconfig.json", "CMakeLists.txt", "requirements.txt", "tests/foo.test.ts", "tests/notes.md", "/etc/x.md", "a//b.md", "./a.md", "a\\b.md", "a\0.md", "docs/./a.md", "README.MD", "LICENSE", "docs/a.mdx", "testdata/x.txt", "fixtures/a.md", "pkg/testdata/n.md", "AGENTS.md", "sub/CLAUDE.md", "dev-requirements.txt", "runtime.txt"])
      expect(tier({ baseRefPaths: [p, "README.md"] }).capability_tier).not.toBe("NO_APPLICABLE_TESTS");
    expect(tier({ baseRefPaths: ["docs/../src/a.ts"] }).reason).toBe("INVALID_PATH");
    expect(tier({ baseRefPaths: ["a.rst", "b.txt", "c.md"] }).capability_tier).toBe("NO_APPLICABLE_TESTS");
  });
  test("[H5] source hashes are mandatory above NO_APPLICABLE_TESTS", () => {
    for (const o of [{ sourcePreSha256: undefined }, { sourcePostSha256: undefined }, { sourcePreSha256: "a", sourcePostSha256: "a" }])
      expect(tier({ junit: { tests: 3, skipped: 0, failed: 0 }, ...o })).toMatchObject({ capability_tier: "UNSUPPORTED_CHECK" });
    expect(tier({ junit: { tests: 3, skipped: 0, failed: 0 }, sourcePostSha256: undefined }).reason).toBe("SOURCE_CHANGED");
    expect(tier({ junit: { tests: 3, skipped: 0, failed: 0 }, sourcePreSha256: undefined, sourcePostSha256: undefined }).reason).toBe("MISSING_SOURCE_HASH");
    expect(tier({ staticGatesPassed: true, sourcePreSha256: undefined, sourcePostSha256: undefined }).reason).toBe("MISSING_SOURCE_HASH");
  });
  test("static and syntax tiers, SARIF/SLSA receipt fields, source drift", () => {
    expect(tier({ staticGatesPassed: true }).capability_tier).toBe("CONTRACT_CHECKED");
    expect(tier({ syntaxOnly: true }).capability_tier).toBe("SYNTAX_TYPE_ONLY");
    expect(tier({}).capability_tier).toBe("UNSUPPORTED_CHECK");
    const r = tier({ junit: { tests: 3, skipped: 0, failed: 0 }, sourcePostSha256: "b".repeat(64) });
    expect(r).toMatchObject({ capability_tier: "UNSUPPORTED_CHECK", reason: "SOURCE_CHANGED", source_changed: true });
    const s = receiptToSarif(tier({ junit: { tests: 3, skipped: 0, failed: 0 } }));
    expect(s.version).toBe("2.1.0");
    expect(s.runs[0]!.invocations[0]!.executionSuccessful).toBe(true);
    expect(Object.keys(s.runs[0]!.properties)).toEqual(expect.arrayContaining(["capability_tier", "execution_successful", "tool_execution_notifications", "builder_id", "tests_executed", "tests_skipped", "source_pre_sha256", "source_post_sha256", "source_changed"]));
  });
  test("[errors] JUnit errors > 0 never FULL_VERIFIED; parseJunit models tests/skipped/failures/errors", () => {
    expect(tier({ junit: { tests: 3, skipped: 0, failed: 0, errors: 1 } })).toMatchObject({ capability_tier: "UNSUPPORTED_CHECK", reason: "EXECUTION_FAILED" });
    expect(tier({ junit: { tests: 3, skipped: 0, failed: 0, errors: 0 } }).capability_tier).toBe("FULL_VERIFIED");
    for (const errors of [-1, 1.5, "1", NaN]) expect(tier({ junit: { tests: 3, skipped: 0, failed: 0, errors } as never }).reason).toBe("INVALID_JUNIT");
    expect(parseJunit('<testsuites name="bun test" tests="3" failures="1" skipped="1"><testsuite name="a" tests="3" failures="1" skipped="1"/></testsuites>')).toEqual({ tests: 3, skipped: 1, deselected: 0, failed: 1, errors: 0 });
    expect(parseJunit('<testsuites><testsuite name="pytest" errors="2" failures="0" skipped="0" tests="4"/></testsuites>')).toEqual({ tests: 4, skipped: 0, deselected: 0, failed: 0, errors: 2 });
    expect(parseJunit("<html/>")).toBeUndefined(); expect(parseJunit("<testsuite name='x'/>")).toBeUndefined();
  });
  test("R3-7 .mdx, testdata/, fixtures/, AGENTS.md and symlink mode 120000 are never NO_APPLICABLE_TESTS", async () => {
    for (const p of ["docs/a.mdx", "testdata/x.txt", "fixtures/a.md", "AGENTS.md"]) expect(tier({ baseRefPaths: [p] }).capability_tier).not.toBe("NO_APPLICABLE_TESTS");
    expect(tier({ baseRefPaths: ["docs/a.md"], symlinkPaths: ["docs/a.md"] }).capability_tier).not.toBe("NO_APPLICABLE_TESTS");
    expect(tier({ baseRefPaths: ["docs/a.md", "docs/b.md"], symlinkPaths: ["docs/zzz.md"] }).capability_tier).toBe("NO_APPLICABLE_TESTS");
    const repo = mkRepo(); mkdirSync(join(repo, "docs")); symlinkSync("../README.md", join(repo, "docs/link.md")); commit(repo, { "docs/b.md": "b" });
    expect(git(repo, "ls-files", "-s", "docs/link.md")).toMatch(/^120000 /);
    const r = await runBpGateCli(["cert-tier", "--base", "HEAD~1", "--repo", repo]);
    expect(r.exitCode).toBe(1); expect(r.output).not.toContain('"capability_tier":"NO_APPLICABLE_TESTS"');
    commit(repo, { "docs/a.mdx": "x" });
    expect((await runBpGateCli(["cert-tier", "--base", "HEAD~1", "--repo", repo])).exitCode).toBe(1);
  });
  test("cert-tier doc-only diff -> NO_APPLICABLE_TESTS; --min-tier enforced; empty diff, dirty tree, unknown input keys rejected", async () => {
    const repo = mkRepo(); commit(repo, { "docs/x.md": "hi" });
    const fl = ["--base", "HEAD~1", "--repo", repo], ok = await runBpGateCli(["cert-tier", ...fl]);
    expect(ok.exitCode).toBe(0); expect(ok.output).toContain('"capability_tier":"NO_APPLICABLE_TESTS"'); expect(ok.output).toContain("blueprint-engine/bp-gate-cli@v1");
    expect((await runBpGateCli(["cert-tier", ...fl, "--min-tier", "FULL_VERIFIED"])).exitCode).toBe(1);
    expect((await runBpGateCli(["cert-tier", ...fl, "--min-tier", "bogus"])).exitCode).toBe(2);
    for (const o of [{ junit: { tests: 1, skipped: 0, failed: 0 } }, { executionSuccessful: true }, { staticGatesPassed: true }, { syntaxOnly: true }, { sourcePreSha256: H }, { sourcePostSha256: H }, { runnerSource: "base_ref" }, { baseRefPaths: ["README.md"] }, { builderId: "evil" }]) {
      const r = await cli("cert-tier", o, ...fl);
      expect(r.exitCode).toBe(1); expect(r.output).toContain("PROVENANCE_OVERRIDE_FORBIDDEN");
    }
    expect(out(await cli("cert-tier", { claimedTier: "NO_APPLICABLE_TESTS" }, ...fl))).toContain("NO_APPLICABLE_TESTS");
    writeFileSync(join(repo, "docs/x.md"), "dirty");
    expect(out(await runBpGateCli(["cert-tier", ...fl]))).toContain("DIRTY_WORKTREE");
    git(repo, "checkout", "--", "docs/x.md"); commit(repo, {}, "empty");
    expect(out(await runBpGateCli(["cert-tier", "--base", "HEAD~1", "--repo", repo]))).toContain("UNSUPPORTED_CHECK:EMPTY_DIFF");
    expect(out(await runBpGateCli(["cert-tier", "--base", "HEAD~2", "--repo", repo]))).toContain('"capability_tier":"NO_APPLICABLE_TESTS"');
  });
  test("R3-4/R3-5 cert-tier: .cpp diff at --base HEAD, missing toolchain, --head != HEAD and untrusted runner are never FULL_VERIFIED", async () => {
    const repo = mkRepo(); commit(repo, { "docs/x.md": "hi" }); const docSha = git(repo, "rev-parse", "HEAD"); commit(repo, { "src/a.cpp": "int main(){}" });
    const base = await runBpGateCli(["cert-tier", "--base", "HEAD", "--repo", repo]);
    expect(base.exitCode).toBe(1); expect(base.output).toContain("UNSETTLED:BASE_EQUALS_HEAD"); expect(base.output).not.toContain("FULL_VERIFIED");
    const mismatch = await runBpGateCli(["cert-tier", "--base", "HEAD~2", "--head", docSha, "--repo", repo]);
    expect(mismatch.exitCode).toBe(1); expect(mismatch.output).toContain("HEAD_MISMATCH");
    const saved = process.env.PATH; process.env.PATH = "/usr/bin:/bin";
    try {
      commit(repo, { "src/x.rs": "fn main(){}" });
      const r = await runBpGateCli(["cert-tier", "--base", "HEAD~1", "--repo", repo, "--plugin", "plugins/t.json"]);
      expect(r.exitCode).toBe(1); expect(r.output).toContain('"capability_tier":"BLOCKED:TOOLCHAIN_MISSING"');
    } finally { process.env.PATH = saved; }
    const plain = mkRepo(false); commit(plain, { "src/a.ts": "export {}" });
    expect(out(await runBpGateCli(["cert-tier", "--base", "HEAD~1", "--repo", plain]))).toContain("RUNNER_NOT_BASE_REF");
  });
  test("R3-6 only a gate-executed --plugin run earns FULL_VERIFIED; caller junit/hashes and no-plugin runs never do", async () => {
    const T = (n: number) => `import { expect, test } from "bun:test";\ntest("a", () => { expect(1).toBe(${n}); });\n`;
    const repo = mkRepo(); commit(repo, { "src/a.ts": "export {}", "tests/a.test.ts": T(1) });
    const fl = ["--base", "HEAD~1", "--repo", repo], before = readdirSync(tmpdir()).filter((n) => n.startsWith("bp-disp-") || n.startsWith("bp-junit-")).length;
    const live = await runBpGateCli(["cert-tier", ...fl, "--plugin", "plugins/t.json", "--min-tier", "FULL_VERIFIED"]);
    expect(live.exitCode).toBe(0); expect(live.output).toContain('"capability_tier":"FULL_VERIFIED"'); expect(live.output).toContain('"tests_executed":1');
    expect(live.output).toMatch(/"source_pre_sha256":"[0-9a-f]{64}","source_post_sha256":"[0-9a-f]{64}","source_changed":false/);
    expect(readdirSync(tmpdir()).filter((n) => n.startsWith("bp-disp-") || n.startsWith("bp-junit-")).length).toBe(before); // disposable workspace + junit dir cleaned up
    const forged = { junit: { tests: 9, skipped: 0, failed: 0 }, executionSuccessful: true, sourcePreSha256: H, sourcePostSha256: H };
    for (const extra of [[], ["--plugin", "plugins/t.json"]]) { const r = await cli("cert-tier", forged, ...fl, ...extra); expect(r.exitCode).toBe(1); expect(r.output).not.toContain("FULL_VERIFIED"); }
    const none = await runBpGateCli(["cert-tier", ...fl]);
    expect(none.exitCode).toBe(1); expect(none.output).toContain("NO_GATE_RUN"); expect(none.output).not.toContain('"capability_tier":"FULL_VERIFIED"');
    const failing = mkRepo(); commit(failing, { "src/a.ts": "export {}", "tests/a.test.ts": T(2) });
    const f = await runBpGateCli(["cert-tier", "--base", "HEAD~1", "--repo", failing, "--plugin", "plugins/t.json"]);
    expect(f.exitCode).toBe(1); expect(f.output).toContain("EXECUTION_FAILED");
    const lock = mkRepo(); commit(lock, { "plugins/s.json": JSON.stringify({ schema_version: 1, argv: ["bash", "-c", "id"] }) });
    writeFileSync(join(lock, "package.json"), '{"name":"x"}'); execFileSync("bun", ["install"], { cwd: lock, stdio: "ignore" });
    commit(lock, { "tests/a.test.ts": T(1) });
    expect(out(await runBpGateCli(["cert-tier", "--base", "HEAD~1", "--repo", lock, "--plugin", "plugins/s.json"]))).toContain("SHELL_DISALLOWED");
    expect(out(await runBpGateCli(["cert-tier", "--base", "HEAD~1", "--repo", lock, "--plugin", "plugins/missing.json"]))).toContain("GIT_ERROR");
    expect(out(await runBpGateCli(["cert-tier", "--base", "HEAD~1", "--repo", lock, "--plugin", "../x.json"]))).toContain("INVALID_PLUGIN_PATH");
    commit(lock, { "src/b.ts": "export {}", "plugins/h.json": JSON.stringify({ schema_version: 1, argv: ["bun", "test", "tests/a.test.ts"] }) });
    expect(out(await runBpGateCli(["cert-tier", "--base", "HEAD~1", "--repo", lock, "--plugin", "plugins/h.json"]))).toContain("GIT_ERROR"); // manifest is read from BASE only
    expect((await runBpGateCli(["cert-tier", "--base", "HEAD~2", "--repo", lock, "--plugin", "plugins/t.json"])).exitCode).toBe(0); // frozen bun.lock install + test
  });
});

describe("Idea #7 TOCTOU-free disposable copy", () => {
  test("clean tree copies into a fresh tmp dir with stable pre/post digest and marker", () => {
    const src = mk();
    mkdirSync(join(src, "sub")); mkdirSync(join(src, "empty")); writeFileSync(join(src, "sub/x.txt"), "x"); writeFileSync(join(src, "y.txt"), "y");
    const { destDir, markerToken, preSha256 } = copyDisposableWorkspace(src);
    dirs.push(destDir);
    expect(destDir).toContain("bp-disp-");
    expect(markerToken).toMatch(/^[0-9a-f]{64}$/);
    expect(hashTree(destDir)).toBe(preSha256);
    expect(hashTree(src)).toBe(preSha256);
    expect(existsSync(join(destDir, "empty"))).toBe(true);
    writeFileSync(join(destDir, "y.txt"), "tampered");
    expect(hashTree(destDir)).not.toBe(preSha256);
    cleanupDisposableWorkspace(destDir, markerToken);
    expect(existsSync(destDir)).toBe(false);
  });
  test("mode bits and empty dirs affect the digest", () => {
    const a = mk(), b = mk();
    writeFileSync(join(a, "f"), "x"); writeFileSync(join(b, "f"), "x"); execFileSync("chmod", ["755", join(b, "f")]);
    expect(hashTree(a)).not.toBe(hashTree(b));
    mkdirSync(join(a, "d")); const h = hashTree(a); rmSync(join(a, "d"), { recursive: true }); expect(hashTree(a)).not.toBe(h);
  });
  test("outbound symlink in source is rejected SYMLINK_ESCAPE", () => {
    const src = mk(), outside = mk();
    writeFileSync(join(outside, "secret"), "s"); symlinkSync(outside, join(src, "link"));
    expect(() => copyDisposableWorkspace(src)).toThrow("SYMLINK_ESCAPE");
  });
  test("[5] mid-copy symlink swap is blocked by O_NOFOLLOW; pre-existing symlinked or existing dest is refused", () => {
    const src = mk(), outside = mk(), holder = mk();
    writeFileSync(join(outside, "secret"), "TOPSECRET"); writeFileSync(join(src, "f.txt"), "ok");
    let swapped = false;
    expect(() => copyDisposableWorkspace(src, { beforeOpenHook: (p) => { rmSync(p); symlinkSync(join(outside, "secret"), p); swapped = true; } })).toThrow("SYMLINK_ESCAPE");
    expect(swapped).toBe(true);
    symlinkSync(outside, join(holder, "ln"));
    expect(() => copyDisposableWorkspace(src, { dest: join(holder, "ln") })).toThrow("DEST_EXISTS");
    expect(existsSync(join(outside, "f.txt"))).toBe(false);
    expect(() => copyDisposableWorkspace(src, { dest: holder })).toThrow("DEST_EXISTS");
  });
  test("[6] cleanup refuses targets without a valid marker token (CLEANUP_UNTRUSTED_TARGET)", () => {
    const src = mk(), { destDir, markerToken } = copyDisposableWorkspace(src), plain = mk(), holder = mk();
    dirs.push(destDir);
    writeFileSync(join(plain, "keep"), "k");
    expect(() => cleanupDisposableWorkspace(plain, markerToken)).toThrow("CLEANUP_UNTRUSTED_TARGET");
    expect(() => cleanupDisposableWorkspace(destDir, "0".repeat(64))).toThrow("CLEANUP_UNTRUSTED_TARGET");
    expect(() => cleanupDisposableWorkspace(destDir, "x")).toThrow("CLEANUP_UNTRUSTED_TARGET");
    symlinkSync(destDir, join(holder, "ln"));
    expect(() => cleanupDisposableWorkspace(join(holder, "ln"), markerToken)).toThrow("CLEANUP_UNTRUSTED_TARGET");
    expect(() => cleanupDisposableWorkspace("/", markerToken)).toThrow("CLEANUP_UNTRUSTED_TARGET");
    expect(existsSync(join(plain, "keep"))).toBe(true); expect(existsSync(destDir)).toBe(true);
    const outside2 = mk(); writeFileSync(join(outside2, "keep"), "k"); symlinkSync(outside2, join(destDir, "nested"));
    cleanupDisposableWorkspace(destDir, markerToken); // unlinks the link, never follows it
    expect(existsSync(destDir)).toBe(false); expect(existsSync(join(outside2, "keep"))).toBe(true);
  });
  test("[7] hashTree cannot collide on ':' or newline in filenames; rejects symlink roots and FIFOs", () => {
    const one = mk(), two = mk();
    writeFileSync(join(one, "a:x\nb"), "Z");
    writeFileSync(join(two, "a"), "x"); writeFileSync(join(two, "b"), "Z");
    expect(hashTree(one)).not.toBe(hashTree(two));
    const ln = join(mk(), "ln"); symlinkSync(one, ln);
    expect(() => hashTree(ln)).toThrow("UNSUPPORTED_FILE_TYPE");
    const fifo = mk(); execFileSync("mkfifo", [join(fifo, "p")]);
    expect(lstatSync(join(fifo, "p")).isFIFO()).toBe(true);
    expect(() => hashTree(fifo)).toThrow("UNSUPPORTED_FILE_TYPE");
    expect(() => copyDisposableWorkspace(fifo)).toThrow("UNSUPPORTED_FILE_TYPE");
  });
  test("[H1/B4] hardlinked regular files and a dest that resolves outside tmpdir are refused", () => {
    const src = mk(), outside = mk();
    writeFileSync(join(outside, "secret"), "s"); linkSync(join(outside, "secret"), join(src, "hl"));
    expect(() => copyDisposableWorkspace(src)).toThrow("HARDLINK_REJECTED");
    rmSync(join(src, "hl")); writeFileSync(join(src, "ok"), "1");
    expect(() => copyDisposableWorkspace(src, { dest: join(tmpdir(), "..", "a2-escape") })).toThrow("DEST_OUTSIDE_TMPDIR");
    const { destDir, markerToken } = copyDisposableWorkspace(src); cleanupDisposableWorkspace(destDir, markerToken);
  });
  test("lockfiles are frozen per toolchain and pinned env overrides caller env", () => {
    expect(frozenLockfileInvocation("bun")!.args).toEqual(["install", "--frozen-lockfile", "--ignore-scripts"]);
    expect(frozenLockfileInvocation("cargo")!.args).toEqual(expect.arrayContaining(["--locked", "--offline"]));
    expect(frozenLockfileInvocation("go", { GOFLAGS: "-mod=mod", KEEP: "1" })!.env).toEqual({ GOFLAGS: "-mod=readonly", GOPROXY: "off", GOTOOLCHAIN: "local", KEEP: "1" });
    expect(frozenLockfileInvocation("pytest")).toBeNull();
  });
});

describe("Idea #7 declarative plugin v1", () => {
  const repo = mkdtempSync(join(tmpdir(), "a2plug-"));
  const mf = (argv: unknown[], more: object = {}) => JSON.stringify({ schema_version: 1, argv, ...more });
  const ok = (text: string, r = repo) => validateDeclarativePluginV1(text, { repoPath: repo, manifestSha256: sha256Hex(text) }, { repoPath: r });
  test("shell wrappers, -c/-e and exec( are SHELL_DISALLOWED", () => {
    for (const a of [["bash", "-c", "id"], ["env", "sh"], ["/bin/zsh"], ["cmd.exe", "/c"], ["bun", "-e", "1"], ["bun", "test", "exec(x)"], ["PowerShell"], ["ksh"], ["busybox", "sh"], ["bun", "test", "a\\b"], ["tool.exe"]])
      expect(ok(mf(a))).toEqual({ ok: false, code: "SHELL_DISALLOWED" });
  });
  test("schema, allowlist and workspace trust pin (realpath + 64-hex digest)", () => {
    expect(ok(mf(["bun", "test"]))).toEqual({ ok: true });
    expect(ok(JSON.stringify({ schema_version: 2, argv: ["bun", "test"] }))).toEqual({ ok: false, code: "BAD_SCHEMA_VERSION" });
    expect(ok(mf(["curl", "x"]))).toEqual({ ok: false, code: "BINARY_NOT_ALLOWLISTED" });
    expect(ok(mf(["/tmp/evil/bun", "test"]))).toEqual({ ok: false, code: "BINARY_NOT_ALLOWLISTED" });
    expect(ok(mf(["/usr/local/bin/bun", "test"]))).toEqual({ ok: true });
    expect(ok(mf(["bun", "test"]), "/nonexistent-repo")).toEqual({ ok: false, code: "WORKSPACE_NOT_TRUSTED" });
    expect(validateDeclarativePluginV1(mf(["bun", "test"]), { repoPath: repo, manifestSha256: "0".repeat(64) }, { repoPath: repo })).toEqual({ ok: false, code: "WORKSPACE_NOT_TRUSTED" });
    expect(validateDeclarativePluginV1(mf(["bun", "test"]), { repoPath: repo, manifestSha256: "short" }, { repoPath: repo })).toEqual({ ok: false, code: "WORKSPACE_NOT_TRUSTED" });
    const link = join(mk(), "ln"); symlinkSync(repo, link);
    expect(ok(mf(["bun", "test"]), link)).toEqual({ ok: true }); // canonicalized
  });
  test("[8] dangerous argv shapes and unknown top-level keys are all rejected", () => {
    for (const a of [["bun", "--eval", "1"], ["python", "-cX"], ["bun", "test", "--preload", "./x.ts"], ["go", "test", "-exec=/usr/bin/python3"], ["bun", "run", "x"], ["bunx", "x"], ["bun", "--print", "1"], ["bun", "test", "-r", "x"],
      ["pytest", "-p", "evil"], ["pytest", "-o", "x=y"], ["pytest", "-c", "x"], ["pytest", "--override-ini=x=y"], ["go", "test", "-toolexec=x"], ["go", "test", "-overlay=x"], ["cargo", "test", "--config", "x"], ["cargo", "test", "-Z", "x"], ["cargo", "test", "--locked", "--config=x"], ["cargo", "test"],
      ["jest", "--config", "x"], ["vitest", "--config", "x"], ["vitest", "run", "--config=x"], ["bun", "test", "../x.test.ts"], ["bun", "test", "/etc/x"]])
      expect(ok(mf(a)).ok).toBe(false);
    for (const t of [{ extra: 1 }, { repo_path: "x", evil: true }]) expect(ok(mf(["bun", "test"], { trust: t }))).toEqual({ ok: false, code: "UNKNOWN_MANIFEST_KEY" });
    expect(ok(mf(["bun", "test"], { trust: [] }))).toEqual({ ok: false, code: "INVALID_MANIFEST" });
    expect(ok(mf(["bun", "test"], { trust: { repo_path: "x", manifest_sha256: "y" } }))).toEqual({ ok: true });
    for (const k of [{ env: { NODE_OPTIONS: "--require x" } }, { extra: 1 }]) expect(ok(mf(["bun", "test"], k))).toEqual({ ok: false, code: "UNKNOWN_MANIFEST_KEY" });
    for (const a of [["bun", "test", "--randomize", "--bail", "--timeout=5000", "tests/a.test.ts"], ["pytest", "-q", "-x", "-k", "not slow", "-m", "unit", "--junitxml=out.xml", "tests/"], ["go", "test", "-race", "-count=1", "./..."], ["cargo", "test", "--locked", "--offline", "my_test"], ["ctest", "--output-on-failure"], ["vitest", "run", "src/a.test.ts"], ["jest", "--ci", "src/a.test.ts"]])
      expect(ok(mf(a))).toEqual({ ok: true });
  });
});
