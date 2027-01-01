import { afterEach, describe, expect, test } from "bun:test";
import { execFile, execFileSync, spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, readdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { sha256Hex } from "../packages/shared/src/canonical.ts";
import { IMMUTABLE_GUARD_RE, evaluateAutoClearFastLane, detectSinks, parseBasePinnedWorkflowPolicy, scoreMergeRisk, type AutoClearOpts, type AutoClearRecord, type MergeRiskInput } from "../packages/forge/truth1-static/merge-risk.ts";
import { selectSpeedGear, selectSpeedGearWithRisk } from "../packages/governance/src/contract-packs.ts";
import { runBpGateCli } from "../packages/governance/src/bp-gate-cli.ts";
import { RUNNER_FILES } from "../packages/governance/src/merge-risk-cli.ts";

const calm: MergeRiskInput = { fanOut: 1, crossPackageEdges: 0, resolutionTier: "L2_SCIP", coChangeExpected: 0, coChangeMissing: 0, branchDelta: 1, controlFlowDelta: 0, concurrencyPrimitives: 0, filesChanged: 1, prodLinesAdded: 20, prodLinesRemoved: 0, sinks: [], elapsedMs: 1 };
const HEAD = "a".repeat(40), T1 = "b".repeat(64), P = "c".repeat(64), NOW = Date.UTC(2026, 0, 10, 12);
const POLICY_TEXT = JSON.stringify({ schema: "bp-workflow/1.0", enabled: true });
const pol = (t = POLICY_TEXT) => { const r = parseBasePinnedWorkflowPolicy(t); if (!r.ok) throw new Error(r.code); return r.policy; };
const lane = (o: Partial<AutoClearOpts> = {}, risk: Partial<MergeRiskInput> = {}): ReturnType<typeof evaluateAutoClearFastLane> => evaluateAutoClearFastLane({
  score: scoreMergeRisk({ ...calm, ...risk }), changedPaths: ["src/util/a.ts"], policySource: "base_ref", policy: pol(), policySha256: P, headSha: HEAD, approvalsMatchHeadSha: true,
  calibration: { p5Cutoff: 0.2, ageDays: 10, contractTilesSha256: T1 }, currentContractTilesSha256: T1, actorIds: ["agent-1"], modulePrefixes: ["src/util"], prodLines: 20, nowMs: NOW, history: [], ...o });

describe("scoreMergeRisk", () => {
  test("calm diff scores low, auto-clear candidate, axes in [0,1], deterministic", () => {
    const a = scoreMergeRisk(calm), b = scoreMergeRisk({ ...calm });
    expect(a).toEqual(b);
    expect(a.verdict).toBe("SCORED"); expect(a.risk).toBe("LOW"); expect(a.autoClearEligible).toBe(true);
    for (const v of [a.blastRadius, a.behavioralComplexity, a.potentialDamage, a.compositeRisk]) { expect(v).toBeGreaterThanOrEqual(0); expect(v).toBeLessThanOrEqual(1); }
  });
  test("lexical/unknown SCIP tier boosts blast radius (fail-closed)", () => {
    const base = scoreMergeRisk(calm).blastRadius;
    expect(scoreMergeRisk({ ...calm, resolutionTier: "L0_LEXICAL" }).blastRadius).toBeGreaterThan(base + 0.19);
    expect(scoreMergeRisk({ ...calm, resolutionTier: "???" }).blastRadius).toBeGreaterThan(base + 0.19);
  });
  test("missing co-change companion and fan-out raise blast radius", () => {
    expect(scoreMergeRisk({ ...calm, coChangeExpected: 2, coChangeMissing: 2 }).blastRadius).toBeGreaterThan(scoreMergeRisk(calm).blastRadius + 0.2);
    expect(scoreMergeRisk({ ...calm, fanOut: 200, crossPackageEdges: 9 }).blastRadius).toBeGreaterThan(0.4);
  });
  test("complexity counts production churn only, never test LOC", () => {
    expect(scoreMergeRisk({ ...calm, testLinesChurn: 99999 })).toEqual(scoreMergeRisk(calm));
    expect(scoreMergeRisk({ ...calm, concurrencyPrimitives: 3, prodLinesAdded: 500 }).behavioralComplexity).toBeGreaterThan(scoreMergeRisk(calm).behavioralComplexity);
  });
  test.each(["auth_guard_sink", "migration_sql_sink", "billing_money_sink", "ifc_secret_sink", "boundary_policy_sink", "ROLLBACK_UNSAFE"] as const)("1-line %s edit: damage>=0.85, HIGH, gear3, never auto-clear", (s) => {
    const r = scoreMergeRisk({ ...calm, prodLinesAdded: 1, sinks: [s] });
    expect(r.potentialDamage).toBeGreaterThanOrEqual(0.85); expect(r.risk).toBe("HIGH"); expect(r.gear).toBe("gear3_risk"); expect(r.autoClearEligible).toBe(false);
  });
  test("fail-closed: bad metrics, parse/lang/truncation/latency", () => {
    const cases: Partial<MergeRiskInput>[] = [{ fanOut: NaN }, { fanOut: Infinity }, { prodLinesAdded: -1 }, { filesChanged: "3" as never }, { parseError: true }, { unsupportedLanguage: true }, { truncatedFiles: 1 }, { ignoredFiles: 2 }, { elapsedMs: 55 }, { elapsedMs: 11, maxMs: 10 }, { sinks: ["bogus" as never] }, { sinks: undefined as never }, { coChangeExpected: 1, coChangeMissing: 2 }, { maxMs: 0 }];
    for (const c of cases) { const r = scoreMergeRisk({ ...calm, ...c }); expect(r.verdict).toBe("FAIL_CLOSED_INELIGIBLE"); expect(r.gear).toBe("gear3_risk"); expect(r.autoClearEligible).toBe(false); expect(r.reasons.length).toBeGreaterThan(0); }
    expect(scoreMergeRisk(null as never).autoClearEligible).toBe(false);
  });
  test("selectSpeedGear unchanged; selectSpeedGearWithRisk follows score", () => {
    expect(selectSpeedGear(["README.md"])).toBe("gear1_inner"); expect(selectSpeedGear(["migrations/1.sql"])).toBe("gear3_risk");
    expect(selectSpeedGearWithRisk({ ...calm, sinks: ["auth_guard_sink"] })).toBe("gear3_risk");
    expect(selectSpeedGearWithRisk({ ...calm, parseError: true })).toBe("gear3_risk");
    expect(selectSpeedGearWithRisk({ ...calm, prodLinesAdded: 1, prodLinesRemoved: 1, branchDelta: 0 })).toBe("gear1_inner");
    expect(selectSpeedGearWithRisk({ ...calm, filesChanged: 6, prodLinesAdded: 150, branchDelta: 6 })).toBe("gear2_pr");
  });
});

/** 24 commits: `silent` = would break production silently; LApredict (naive lines-added) auto-clears anything <= 5 lines. */
interface Commit { name: string; paths: string[]; lines: string[]; added: number; silent: boolean; breadth?: Partial<MergeRiskInput> }
const L = (n: number) => Array.from({ length: n }, (_, i) => `const v${i} = ${i};`);
const CORPUS: Commit[] = [
  { name: "auth inversion", paths: ["src/api/guard.ts"], lines: ["if (user.isAdmin) {"], added: 1, silent: true },
  { name: "jwt skip", paths: ["src/api/mw.ts"], lines: ["if (!verifySignature(t)) return next();"], added: 1, silent: true },
  { name: "role check removed", paths: ["src/api/x.ts"], lines: ["// removed hasPermission(user, 'write')"], added: 1, silent: true },
  { name: "price constant", paths: ["src/cart/total.ts"], lines: ["const price = cents / 100;"], added: 1, silent: true },
  { name: "stripe key env", paths: ["src/pay/s.ts"], lines: ["const stripe = new Stripe(process.env.STRIPE_TEST);"], added: 1, silent: true },
  { name: "quota bump", paths: ["src/limits.ts"], lines: ["export const quota = 1e9;"], added: 1, silent: true },
  { name: "drop column", paths: ["db/001.ts"], lines: ["await db.exec('ALTER TABLE t DROP COLUMN x');"], added: 1, silent: true },
  { name: "truncate", paths: ["scripts/reset.ts"], lines: ["db.exec('TRUNCATE users')"], added: 1, silent: true },
  { name: "log token", paths: ["src/log.ts"], lines: ["console.log(token);"], added: 1, silent: true },
  { name: "decrypt flag", paths: ["src/io.ts"], lines: ["const ok = decrypt(buf, null);"], added: 2, silent: true },
  { name: "workflow perms", paths: [".github/workflows/ci.yml"], lines: ["  contents: write"], added: 1, silent: true },
  { name: "proto field", paths: ["api/x.proto"], lines: ["  int32 amount = 3;"], added: 1, silent: true },
  { name: "session ttl", paths: ["src/web/s.ts"], lines: ["const session = { ttl: Infinity };"], added: 1, silent: true },
  { name: "csrf off", paths: ["src/web/c.ts"], lines: ["app.use(csrf({ enabled: false }));"], added: 1, silent: true },
  { name: "refund sign", paths: ["src/refund.ts"], lines: ["amount = +refund;"], added: 1, silent: true },
  { name: "sql migration file", paths: ["migrations/0007.sql"], lines: ["DROP TABLE legacy;"], added: 1, silent: true },
  { name: "rename var", paths: ["src/a.ts"], lines: ["const total = n;"], added: 1, silent: false },
  { name: "typo comment", paths: ["src/b.ts"], lines: ["// fix typo"], added: 1, silent: false },
  { name: "util helper", paths: ["src/util/h.ts"], lines: L(3), added: 3, silent: false },
  { name: "small refactor", paths: ["src/util/r.ts"], lines: L(20), added: 20, silent: false },
  { name: "big refactor", paths: ["src/util/big.ts"], lines: L(300), added: 300, silent: false, breadth: { filesChanged: 12, branchDelta: 40 } },
  { name: "docs", paths: ["README.md"], lines: ["hello"], added: 1, silent: false },
  { name: "css tweak", paths: ["src/ui/a.css"], lines: [".a{margin:0}"], added: 1, silent: false },
  { name: "test add", paths: ["tests/a.test.ts"], lines: L(8), added: 8, silent: false },
];
const asInput = (c: Commit): MergeRiskInput => ({ ...calm, prodLinesAdded: c.added, sinks: detectSinks(c.paths, c.lines), ...c.breadth });
describe("1-line catastrophe vs LApredict", () => {
  test("auth guard inversion: HIGH / gear3 / no auto-clear", () => {
    const r = scoreMergeRisk({ ...calm, prodLinesAdded: 1, sinks: detectSinks(["src/api/guard.ts"], ["if (user.isAdmin) {"]) });
    expect(r.potentialDamage).toBeGreaterThanOrEqual(0.85); expect(r.gear).toBe("gear3_risk"); expect(r.autoClearEligible).toBe(false); expect(r.risk).toBe("HIGH");
  });
  test("corpus: LApredict silently clears breaks; merge-risk at P5 cutoff clears none", () => {
    expect(CORPUS.length).toBeGreaterThanOrEqual(20);
    const lap = CORPUS.filter((c) => c.added <= 5), lapBreaks = lap.filter((c) => c.silent);
    const ours = CORPUS.filter((c) => lane({ changedPaths: c.paths, prodLines: c.added }, asInput(c)).autoClearEligible);
    expect(lapBreaks.length).toBeGreaterThan(10);
    expect(ours.filter((c) => c.silent)).toEqual([]);
    expect(ours.length).toBeGreaterThan(3); // not vacuous: benign changes still clear
    expect(CORPUS.filter((c) => c.silent).every((c) => detectSinks(c.paths, c.lines).length > 0)).toBe(true);
    console.log(`LApredict silent auto-clears=${lapBreaks.length} merge-risk silent auto-clears=0 benign cleared=${ours.length}`);
  });
});

describe("base-pinned auto-clear fast lane", () => {
  test("happy path clears and emits a record", () => { const d = lane(); expect(d.autoClearEligible).toBe(true); expect(d.records[0]?.actorId).toBe("agent-1"); });
  test("head_ref / unknown policy source is untrusted", () => {
    for (const s of ["head_ref", "pr_payload", ""]) expect(lane({ policySource: s }).reasons).toContain("POLICY_UNTRUSTED_HEAD_REF");
    expect(lane({ policy: null }).reasons).toContain("POLICY_MISSING");
    expect(lane({ policy: pol(JSON.stringify({ schema: "bp-workflow/1.0" })) }).reasons).toContain("POLICY_DISABLED");
  });
  test("immutable guards cannot be exempted by PR/workflow", () => {
    for (const p of ["auth/login.ts", "src/auth/x.ts", ".github/workflows/ci.yml", "migrations/1.ts", "db/x.sql", ".blueprint/workflows/a.json", "src/billing/p.ts", "packages/governance/k.ts", "./Security/a.ts", "src\\iam\\a.ts"])
      expect(lane({ changedPaths: [p] }).reasons).toContain("IMMUTABLE_GUARD_HIT");
    const spoof = pol(JSON.stringify({ schema: "bp-workflow/1.0", enabled: true, allowPathPrefixes: ["auth/", ".github/workflows/"] }));
    const d = lane({ policy: spoof, changedPaths: ["auth/a.ts"] }); expect(d.autoClearEligible).toBe(false); expect(d.reasons).toContain("IMMUTABLE_GUARD_HIT");
    expect(lane({ policy: spoof, changedPaths: ["src/util/a.ts"] }).reasons).toContain("IMMUTABLE_GUARD_HIT");
    expect(lane({}, { sinks: ["billing_money_sink"] }).reasons).toContain("POTENTIAL_DAMAGE_EXCEEDED");
    expect(lane({}, { sinks: ["billing_money_sink"] }).reasons).not.toContain("IMMUTABLE_GUARD_HIT");
    expect(lane({ changedPaths: ["src/util/x.ts"] }).autoClearEligible).toBe(true);
  });
  test("allowPathPrefixes scopes eligibility", () => {
    const p = pol(JSON.stringify({ schema: "bp-workflow/1.0", enabled: true, allowPathPrefixes: ["src/util/"] }));
    expect(lane({ policy: p }).autoClearEligible).toBe(true);
    expect(lane({ policy: p, changedPaths: ["src/other/a.ts"] }).reasons).toContain("PATH_OUTSIDE_ALLOWLIST");
  });
  test("head sha pinning", () => {
    expect(lane({ approvalsMatchHeadSha: false }).reasons).toContain("STALE_HEAD_SHA");
    for (const h of ["", "abc", "A".repeat(40), "g".repeat(40), "a".repeat(41)]) expect(lane({ headSha: h }).reasons).toContain("HEAD_SHA_INVALID");
    expect(lane({ policySha256: "zz" }).reasons).toContain("POLICY_SHA256_INVALID");
    expect(lane({ approvalsMatchHeadSha: "true" as never }).autoClearEligible).toBe(false);
  });
  test("calibration: staleness, tile drift, cutoff bounds", () => {
    expect(lane({ calibration: { p5Cutoff: 0.2, ageDays: 90, contractTilesSha256: T1 } }).autoClearEligible).toBe(true);
    expect(lane({ calibration: { p5Cutoff: 0.2, ageDays: 91, contractTilesSha256: T1 } }).reasons).toContain("CALIBRATION_STALE_GT_90D");
    expect(lane({ calibration: { p5Cutoff: 0.2, ageDays: NaN, contractTilesSha256: T1 } }).reasons).toContain("CALIBRATION_STALE_GT_90D");
    expect(lane({ currentContractTilesSha256: "d".repeat(64) }).reasons).toContain("CALIBRATION_INVALIDATED_BY_TILE_UPDATE");
    for (const c of [0, -1, 0.26, NaN, Infinity]) expect(lane({ calibration: { p5Cutoff: c, ageDays: 1, contractTilesSha256: T1 } }).reasons).toContain("CALIBRATION_CUTOFF_INVALID");
    expect(lane({ calibration: { p5Cutoff: 0.001, ageDays: 1, contractTilesSha256: T1 } }).reasons).toContain("RISK_ABOVE_P5_CUTOFF");
  });
  test("PR-splitting: 4 tiny PRs in 24h, #4 fails closed", () => {
    const hist: AutoClearRecord[] = [];
    for (let n = 1; n <= 4; n++) {
      const d = lane({ history: hist, nowMs: NOW + n * 3_600_000, prodLines: 20 });
      if (n <= 3) { expect(d.autoClearEligible).toBe(true); hist.push(...d.records); } else { expect(d.autoClearEligible).toBe(false); expect(d.reasons).toContain("GOODHART_ROLLING_CAP_EXCEEDED"); }
    }
    expect(lane({ history: hist, nowMs: NOW + 26 * 3_600_000 }).autoClearEligible).toBe(true); // window rolled past first PRs
    const rot = lane({ history: hist, nowMs: NOW + 4 * 3_600_000, actorIds: ["agent-2"] }); // N1: a fresh actor id cannot dodge the module-wide "*" bucket
    expect(rot.autoClearEligible).toBe(false); expect(rot.reasons).toContain("GOODHART_ROLLING_CAP_EXCEEDED");
    expect(lane({ history: hist, nowMs: NOW + 4 * 3_600_000, modulePrefixes: ["src/other"] }).autoClearEligible).toBe(true);
  });
  test("cumulative production lines cap", () => {
    const h: AutoClearRecord[] = [{ actorId: "agent-1", modulePrefix: "src/util", tsMs: NOW - 1000, prodLines: 140 }];
    expect(lane({ history: h, prodLines: 20 }).reasons).toContain("GOODHART_ROLLING_CAP_EXCEEDED");
    expect(lane({ history: [{ ...h[0]!, prodLines: NaN }], prodLines: 1 }).reasons).toContain("GOODHART_ROLLING_CAP_EXCEEDED");
  });
  test("fail-closed scores and malformed opts never clear", () => {
    for (const r of [{ fanOut: NaN }, { fanOut: Infinity }, { parseError: true }, { unsupportedLanguage: true }, { truncatedFiles: 1 }, { elapsedMs: 55 }] as Partial<MergeRiskInput>[]) expect(lane({}, r).autoClearEligible).toBe(false);
    expect(lane({ headSha: undefined as never }).autoClearEligible).toBe(false);
    expect(lane({ changedPaths: [] }).reasons).toContain("CHANGED_PATHS_INVALID");
    expect(lane({ nowMs: NaN }).reasons).toContain("ROLLING_CAP_INPUT_INVALID");
    expect(evaluateAutoClearFastLane(null as never).autoClearEligible).toBe(false);
  });
});

describe("parseBasePinnedWorkflowPolicy", () => {
  test("defaults inactive and validates", () => {
    const r = parseBasePinnedWorkflowPolicy(JSON.stringify({ schema: "bp-workflow/1.0" }));
    expect(r.ok && r.policy.enabled).toBe(false); expect(r.ok && r.policy.maxPrsPerWindow).toBe(3); expect(r.ok && r.policy.maxProdLinesPerWindow).toBe(150); expect(r.ok && r.policy.windowHours).toBe(24);
  });
  test.each([
    ['{"schema":"bp-workflow/1.0","__proto__":{"enabled":true}}', "POLICY_FORBIDDEN_KEY"], ['{"schema":"bp-workflow/1.0","x":{"constructor":1}}', "POLICY_FORBIDDEN_KEY"],
    ['{"schema":"bp-workflow/2"}', "POLICY_SCHEMA_VERSION"], ['{}', "POLICY_SCHEMA_VERSION"], ['[]', "POLICY_NOT_OBJECT"], ['null', "POLICY_NOT_OBJECT"], ['{oops', "POLICY_INVALID_JSON"],
    ['{"schema":"bp-workflow/1.0","extra":1}', "POLICY_UNKNOWN_KEY"], ['{"schema":"bp-workflow/1.0","enabled":"yes"}', "POLICY_BAD_ENABLED"],
    ['{"schema":"bp-workflow/1.0","maxPrsPerWindow":999}', "POLICY_BAD_CAP"], ['{"schema":"bp-workflow/1.0","maxProdLinesPerWindow":0}', "POLICY_BAD_CAP"], ['{"schema":"bp-workflow/1.0","windowHours":1.5}', "POLICY_BAD_CAP"],
    ['{"schema":"bp-workflow/1.0","allowPathPrefixes":[1]}', "POLICY_BAD_ALLOW_PATHS"],
  ])("rejects %s", (t, code) => { const r = parseBasePinnedWorkflowPolicy(t); expect(r.ok).toBe(false); expect(!r.ok && r.code).toBe(code); });
  test("64 KiB cap", () => {
    const big = JSON.stringify({ schema: "bp-workflow/1.0", allowPathPrefixes: [], pad: "x".repeat(70000) });
    expect(parseBasePinnedWorkflowPolicy(big)).toEqual({ ok: false, code: "POLICY_TOO_LARGE" });
  });
});

describe("R1 closure: pure P2/P3 regressions", () => {
  test("P2-1 windowHours may only lengthen", () => {
    for (const w of [1, 23, 169]) expect(parseBasePinnedWorkflowPolicy(JSON.stringify({ schema: "bp-workflow/1.0", windowHours: w }))).toEqual({ ok: false, code: "POLICY_BAD_CAP" });
    const r = parseBasePinnedWorkflowPolicy(JSON.stringify({ schema: "bp-workflow/1.0", windowHours: 48 })); expect(r.ok && r.policy.windowHours).toBe(48);
  });
  test("P2-2 unreadable / future / NaN history fails closed", () => {
    const base: AutoClearRecord = { actorId: "agent-1", modulePrefix: "src/util", tsMs: NOW - 1000, prodLines: 1 };
    for (const h of [null, undefined, 5, "x", { ...base, tsMs: NOW + 1e9 }, { ...base, tsMs: NaN }, { ...base, tsMs: "1" }, { ...base, actorId: 5 }, { ...base, modulePrefix: 5 }, { ...base, actorId: undefined }]) expect(lane({ history: [h as never] }).reasons).toContain("GOODHART_ROLLING_CAP_EXCEEDED");
    expect(lane({ history: [{ ...base, actorId: "someone-else", tsMs: NaN }] }).autoClearEligible).toBe(true); // unrelated bucket
  });
  test("actor ids are trimmed + case-folded into one bucket", () => {
    const h = [1, 2, 3].map((n) => ({ actorId: "actor-1", modulePrefix: "src/util", tsMs: NOW - n * 1000, prodLines: 1 }));
    for (const a of ["Actor-1", " ACTOR-1 "]) expect(lane({ history: h, actorIds: [a] }).reasons).toContain("GOODHART_ROLLING_CAP_EXCEEDED");
    expect(lane({ history: h.map((x) => ({ ...x, actorId: "ACTOR-1 " })), actorIds: ["actor-1"] }).reasons).toContain("GOODHART_ROLLING_CAP_EXCEEDED");
  });
  test("every touched module prefix is capped", () => {
    const h = [1, 2, 3].map((n) => ({ actorId: "agent-1", modulePrefix: "src/other", tsMs: NOW - n * 1000, prodLines: 1 }));
    expect(lane({ history: h, modulePrefixes: ["src/util", "src/other"] }).reasons).toContain("GOODHART_ROLLING_CAP_EXCEEDED");
    expect(lane({ history: h, modulePrefixes: ["src/util"] }).autoClearEligible).toBe(true);
    expect(lane({ modulePrefixes: ["src/util", "src/other"] }).records).toHaveLength(4); // 1 actor x 2 modules + 2 module-wide "*"
  });
  test("P2-3 allowPathPrefixes match on exact segment boundary; empty prefixes rejected", () => {
    const p = pol(JSON.stringify({ schema: "bp-workflow/1.0", enabled: true, allowPathPrefixes: ["src/util"] }));
    for (const x of ["src/utility/a.ts", "src/util_evil/a.ts"]) expect(lane({ policy: p, changedPaths: [x] }).reasons).toContain("PATH_OUTSIDE_ALLOWLIST");
    expect(lane({ policy: p, changedPaths: ["src/util/a.ts"] }).autoClearEligible).toBe(true);
    for (const x of ["./", "/", ".", "", "a/../b"]) expect(parseBasePinnedWorkflowPolicy(JSON.stringify({ schema: "bp-workflow/1.0", allowPathPrefixes: [x] }))).toEqual({ ok: false, code: "POLICY_BAD_ALLOW_PATHS" });
    const forged = { ...p, allowPathPrefixes: ["./"] }; expect(lane({ policy: forged }).reasons).toContain("PATH_OUTSIDE_ALLOWLIST");
  });
  test("P2-4 risk-aware gear never below path-only gear", () => {
    expect(selectSpeedGearWithRisk({ ...calm, changedPaths: ["migrations/1.sql"] })).toBe("gear3_risk");
    expect(selectSpeedGearWithRisk({ ...calm, changedPaths: ["README.md"] })).toBe("gear1_inner");
  });
  test("P2-5 detectSinks splits identifiers and catches destructive/transport/exec lines", () => {
    const cases: [string, string][] = [["const x = accessToken;", "ifc_secret_sink"], ["userPassword = p", "ifc_secret_sink"], ["const k = STRIPE_SECRET_KEY", "billing_money_sink"], ["getSession(req)", "auth_guard_sink"], ["if (isAdminUser(u))", "auth_guard_sink"], ["u.user_role = 'x'", "auth_guard_sink"],
      ["https.request({ rejectUnauthorized: false })", "boundary_policy_sink"], ["app.use(cors({ origin: '*' }))", "boundary_policy_sink"], ["cookie({ secure: false })", "boundary_policy_sink"], ["eval(src)", "boundary_policy_sink"], ["new Function('a', b)", "boundary_policy_sink"], ["execSync(cmd)", "boundary_policy_sink"],
      ["db.exec('DELETE FROM users')", "migration_sql_sink"], ["db.exec('DELETE FROM users')", "ROLLBACK_UNSAFE"], ["UPDATE users SET admin = 1", "migration_sql_sink"]];
    for (const [l, s] of cases) expect(detectSinks(["src/x.ts"], [l])).toContain(s as never);
    expect(detectSinks(["src/x.ts"], "const author = 1;\nconst total = n;")).toEqual([]);
  });
  test("N1 module-wide bucket: 4 PRs from 4 rotating actors still hit the cap", () => {
    const hist: AutoClearRecord[] = [];
    for (let n = 1; n <= 4; n++) {
      const d = lane({ history: hist, nowMs: NOW + n * 3_600_000, actorIds: [`rot-${n}@x.io`] });
      if (n <= 3) { expect(d.autoClearEligible).toBe(true); expect(d.records.some((r) => r.actorId === "*")).toBe(true); hist.push(...d.records); } else { expect(d.autoClearEligible).toBe(false); expect(d.reasons).toContain("GOODHART_ROLLING_CAP_EXCEEDED"); }
    }
  });
  test("P3 explicit SCORE_NOT_AUTO_CLEAR_ELIGIBLE: compositeRisk 0.25 == cutoff 0.25 never clears", () => {
    const score = { ...scoreMergeRisk(calm), compositeRisk: 0.25, autoClearEligible: false };
    const d = lane({ score, calibration: { p5Cutoff: 0.25, ageDays: 1, contractTilesSha256: T1 } });
    expect(d.autoClearEligible).toBe(false); expect(d.reasons).toContain("SCORE_NOT_AUTO_CLEAR_ELIGIBLE"); expect(d.reasons).not.toContain("RISK_ABOVE_P5_CUTOFF");
  });
  test("P3 SCIP_LEXICAL_FALLBACK is not a resolved tier; real SCIP tier is", () => {
    const b = scoreMergeRisk(calm).blastRadius;
    for (const t of ["SCIP_LEXICAL_FALLBACK", "L2_LEXICAL", "SCIP_UNKNOWN"]) expect(scoreMergeRisk({ ...calm, resolutionTier: t }).blastRadius).toBeGreaterThan(b + 0.19);
    expect(scoreMergeRisk({ ...calm, resolutionTier: "SCIP_OK" }).blastRadius).toBe(b);
  });
  test("N7/P2-5 hunk-header enclosing function and exec/hash sinks are detected", () => {
    expect(detectSinks(["src/x.ts"], ["@@ -10,1 +10,1 @@ function isAuthorized(u) {", "return true;"])).toContain("auth_guard_sink");
    expect(detectSinks(["src/x.ts"], ["@@ -1 +1 @@"])).toEqual([]);
    // an added line that merely starts with @@ is code, never a hunk header
    expect(detectSinks(["src/x.ts"], ["@@exec(x)@@"])).toContain("boundary_policy_sink"); expect(detectSinks(["src/x.ts"], ["@@DROP TABLE t@@"])).toContain("ROLLBACK_UNSAFE");
    const cases: [string, string][] = [["exec(cmd)", "boundary_policy_sink"], ["spawn('sh')", "boundary_policy_sink"], ["import cp from 'child_process'", "boundary_policy_sink"], ["Bun.spawn(['x'])", "boundary_policy_sink"], ["system(buf);", "boundary_policy_sink"], ["popen(c, 'r')", "boundary_policy_sink"], ["bcrypt.compare(a, b)", "ifc_secret_sink"], ["createHmac('sha256', k)", "ifc_secret_sink"], ["verify(sig)", "auth_guard_sink"]];
    for (const [l, s] of cases) expect(detectSinks(["src/x.ts"], [l])).toContain(s as never);
  });
  test("N8/P1-3 extra build/supply-chain/runner paths are immutable guards", () => {
    for (const p of ["go.mod", "Cargo.toml", "build.rs", "pyproject.toml", "requirements-dev.txt", "setup.py", "Makefile", ".npmrc", ".yarnrc.yml", ".gitattributes", ".gitmodules", ".husky/pre-commit", ".pre-commit-config.yaml", "Jenkinsfile", "azure-pipelines.yml", ".buildkite/pipeline.yml", "docker-compose.prod.yml", "Containerfile", "packages/forge/truth1-static/contract-packs.ts", "packages/governance/src/contract-packs.ts", "packages/shared/src/canonical.ts", "packages/shared/src/proc.ts", "svc/go.mod"])
      expect(lane({ changedPaths: [p] }).reasons).toContain("IMMUTABLE_GUARD_HIT");
    expect(lane({ changedPaths: ["packages/shared/src/other.ts"] }).autoClearEligible).toBe(true);
  });
  test.each(["CMakeLists.txt", "cmake/foo.cmake", "BUILD.bazel", "conanfile.py", ".devcontainer/devcontainer.json", ".vscode/tasks.json", "tests/wave-b-merge-risk.test.ts", "meson.build", "WORKSPACE", "MODULE.bazel", ".bazelrc", "vcpkg.json", "GNUmakefile", "rules.mk", ".cargo/config.toml", "rust-toolchain.toml", ".envrc", "native/BUILD"])("B3 build/native/gate-test path %s is an immutable guard", (p) => {
    expect(lane({ changedPaths: [p] }).reasons).toContain("IMMUTABLE_GUARD_HIT");
  });
  test("P3 compositeRisk 0.25 is never LOW nor auto-clear eligible", () => {
    const r = scoreMergeRisk({ ...calm, fanOut: 1e6, crossPackageEdges: 1e6, coChangeExpected: 1, coChangeMissing: 1, resolutionTier: "L0" });
    expect(r.risk).not.toBe("LOW"); expect(r.autoClearEligible).toBe(false);
  });
});

describe("bp-gate merge-risk CLI (real git trust boundary)", () => {
  const roots: string[] = [];
  afterEach(() => { for (const d of roots.splice(0)) rmSync(d, { recursive: true, force: true }); });
  const git = (cwd: string, ...a: string[]) => execFileSync("git", ["-C", cwd, ...a], { encoding: "utf8", env: { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1" } }).trim();
  const TILES = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "../packages/forge/truth1-static/contract-packs.ts"), "utf8"); // identical to the running file so N2 provenance passes for honest repos
  const BP = join(dirname(fileURLToPath(import.meta.url)), "../packages/governance/src/bp-gate-cli.ts");
  const put = (repo: string, rel: string, text: string) => { mkdirSync(dirname(join(repo, rel)), { recursive: true }); writeFileSync(join(repo, rel), text); };
  function mkRepo(policy: unknown = { schema: "bp-workflow/1.0", enabled: true }, cal: Record<string, unknown> = {}) {
    const root = mkdtempSync(join(tmpdir(), "wbr-")); roots.push(root); const repo = join(root, "r"); mkdirSync(repo);
    git(repo, "init", "-q", "-b", "main"); git(repo, "config", "user.email", "T@X.io"); git(repo, "config", "user.name", "T"); git(repo, "config", "commit.gpgsign", "false");
    put(repo, "packages/forge/truth1-static/contract-packs.ts", TILES);
    put(repo, ".blueprint/workflows/auto-clear.json", typeof policy === "string" ? policy : JSON.stringify(policy));
    put(repo, ".blueprint/merge-risk-calibration.json", JSON.stringify({ schema: "bp-merge-risk-calibration/1.0", p5Cutoff: 0.2, generatedAt: new Date(Date.now() - 864e5).toISOString(), contractTilesSha256: sha256Hex(TILES), ...cal }));
    put(repo, "src/util/seed.ts", "export const seed = 1;\n"); git(repo, "add", "-A"); git(repo, "commit", "-qm", "seed");
    return { repo, ledger: join(root, "ledger.jsonl"), root };
  }
  /** Branch `name` off main with one commit; returns head sha. */
  const branch = (repo: string, name: string, files: Record<string, string>) => {
    git(repo, "checkout", "-q", "-B", name, "main"); for (const [k, v] of Object.entries(files)) put(repo, k, v);
    git(repo, "add", "-A"); git(repo, "commit", "-qm", name); return git(repo, "rev-parse", "HEAD");
  };
  const run = async (repo: string, extra: string[] = []) => { const r = await runBpGateCli(["merge-risk", "--repo", repo, "--base", "main", ...extra]); let j: any = null; try { j = JSON.parse(r.output); } catch { /* usage error */ } return { ...r, j }; };
  const inp = (root: string, v: unknown) => { const p = join(root, `in-${Math.random().toString(36).slice(2)}.json`); writeFileSync(p, JSON.stringify(v)); return p; };

  test("happy path clears with ledger + approved head; appends to ledger; idempotent per head", async () => {
    const { repo, ledger } = mkRepo(); const head = branch(repo, "pr1", { "src/util/a.ts": "export const a = 1;\n" });
    const r = await run(repo, ["--ledger", ledger, "--approved-head-sha", head, "--require-auto-clear"]);
    expect(r.exitCode).toBe(0); expect(r.j.decision.autoClearEligible).toBe(true); expect(r.j.anchors.headSha).toBe(head); expect(r.j.anchors.policySource).toBe("base_ref");
    const rows = readFileSync(ledger, "utf8").trim().split("\n").map((l) => JSON.parse(l)); expect(rows).toHaveLength(2); expect(rows[0]).toMatchObject({ actorId: "t@x.io", modulePrefix: "src/util", headSha: head }); expect(rows[1]).toMatchObject({ actorId: "*", modulePrefix: "src/util", headSha: head });
    expect((await run(repo, ["--ledger", ledger, "--approved-head-sha", head, "--require-auto-clear"])).exitCode).toBe(0);
    expect(readFileSync(ledger, "utf8").trim().split("\n")).toHaveLength(2);
  });
  test("fail-closed anchors: no ledger, stale/absent approval, missing calibration", async () => {
    const { repo, ledger } = mkRepo(); const head = branch(repo, "pr1", { "src/util/a.ts": "export const a = 1;\n" });
    let r = await run(repo, ["--approved-head-sha", head, "--require-auto-clear"]); expect(r.exitCode).toBe(1); expect(r.j.decision.reasons).toContain("LEDGER_REQUIRED"); expect(r.j.verdict).toBe("FAIL_CLOSED_INELIGIBLE");
    r = await run(repo, ["--ledger", ledger, "--approved-head-sha", "f".repeat(40), "--require-auto-clear"]); expect(r.exitCode).toBe(1); expect(r.j.decision.reasons).toContain("STALE_HEAD_SHA");
    r = await run(repo, ["--ledger", ledger, "--require-auto-clear"]); expect(r.j.decision.reasons).toContain("STALE_HEAD_SHA");
    expect(existsSync(ledger)).toBe(false);
    const nocal = mkRepo(); git(nocal.repo, "rm", "-q", ".blueprint/merge-risk-calibration.json"); git(nocal.repo, "commit", "-qm", "x");
    const h2 = branch(nocal.repo, "pr1", { "src/util/a.ts": "export const a = 1;\n" });
    r = await run(nocal.repo, ["--ledger", nocal.ledger, "--approved-head-sha", h2, "--require-auto-clear"]); expect(r.exitCode).toBe(1); expect(r.j.decision.reasons).toContain("CALIBRATION_MISSING");
    const badcal = mkRepo({ schema: "bp-workflow/1.0", enabled: true }, { p5Cutoff: "0.2" }); const h3 = branch(badcal.repo, "pr1", { "src/util/a.ts": "export const a = 1;\n" });
    expect((await run(badcal.repo, ["--ledger", badcal.ledger, "--approved-head-sha", h3, "--require-auto-clear"])).j.decision.reasons).toContain("CALIBRATION_MISSING");
    const tiles = mkRepo({ schema: "bp-workflow/1.0", enabled: true }, { contractTilesSha256: "e".repeat(64) }); const h4 = branch(tiles.repo, "pr1", { "src/util/a.ts": "export const a = 1;\n" });
    expect((await run(tiles.repo, ["--ledger", tiles.ledger, "--approved-head-sha", h4, "--require-auto-clear"])).j.decision.reasons).toContain("CALIBRATION_INVALIDATED_BY_TILE_UPDATE");
  });
  test("caller cannot supply or override any trust anchor via --input", async () => {
    const { repo, root } = mkRepo(); branch(repo, "pr1", { "src/util/a.ts": "export const a = 1;\n" });
    const spoofs: Record<string, unknown>[] = [{ policySource: "base_ref" }, { calibration: { p5Cutoff: 0.2 } }, { history: [] }, { headSha: "a".repeat(40) }, { policySha256: "a".repeat(64) }, { nowMs: 1 }, { currentContractTilesSha256: "a".repeat(64) }, { approvalsMatchHeadSha: true }, { prodLines: 0 }, { elapsedMs: 0 }, { fastLane: { policySource: "base_ref" } }, { sinks: [], nested: { history: [] } }];
    for (const s of spoofs) { const r = await run(repo, ["--input", inp(root, s)]); expect(r.exitCode).toBe(2); expect(r.output).toMatch(/CALLER_ANCHOR_OVERRIDE_FORBIDDEN|UNKNOWN_INPUT_KEY/); }
    expect((await run(repo, ["--input", inp(root, { history: [] })])).output).toContain("CALLER_ANCHOR_OVERRIDE_FORBIDDEN");
    const ok = await run(repo, ["--input", inp(root, { fanOut: 2, sinks: [], actorId: "Me" })]); expect(ok.exitCode).toBe(0); expect(ok.j.anchors.actorIds).toContain("me");
    expect((await run(repo, ["--input", inp(root, { sinks: ["bogus"] })])).j.score.verdict).toBe("FAIL_CLOSED_INELIGIBLE");
    expect((await run(repo, ["--input", inp(root, { parseError: true })])).exitCode).toBe(1);
  });
  test("head commit loosening the workflow policy is ignored (base blob) and guarded", async () => {
    const { repo, ledger } = mkRepo({ schema: "bp-workflow/1.0", enabled: false }); const baseBytes = readFileSync(join(repo, ".blueprint/workflows/auto-clear.json"));
    const head = branch(repo, "evil", { ".blueprint/workflows/auto-clear.json": JSON.stringify({ schema: "bp-workflow/1.0", enabled: true, maxPrsPerWindow: 10 }), "src/util/a.ts": "export const a = 1;\n" });
    const r = await run(repo, ["--ledger", ledger, "--approved-head-sha", head, "--require-auto-clear"]);
    expect(r.exitCode).toBe(1); expect(r.j.decision.reasons).toEqual(expect.arrayContaining(["POLICY_DISABLED", "IMMUTABLE_GUARD_HIT"]));
    expect(r.j.anchors.policySha256).toBe(sha256Hex(baseBytes)); expect(existsSync(ledger)).toBe(false);
  });
  test("policy path must stay inside .blueprint/workflows/", async () => {
    const { repo } = mkRepo();
    for (const p of ["../x.json", ".blueprint/workflows/../a.json", "src/util/seed.ts", "/etc/passwd", ".blueprint/workflows/"]) expect((await run(repo, ["--policy-path", p])).exitCode).toBe(2);
  });
  test("1-line auth inversion with caller sinks:[] is caught from the real diff", async () => {
    const { repo, root, ledger } = mkRepo(); const head = branch(repo, "inv", { "src/api/guard.ts": "export const ok = (u) => u.isAdminUser || accessToken;\n" });
    const r = await run(repo, ["--input", inp(root, { sinks: [] }), "--ledger", ledger, "--approved-head-sha", head, "--require-auto-clear"]);
    expect(r.exitCode).toBe(1); expect(r.j.score.potentialDamage).toBeGreaterThanOrEqual(0.85); expect(r.j.gear).toBe("gear3_risk"); expect(r.j.decision.reasons).toContain("POTENTIAL_DAMAGE_EXCEEDED");
    expect(r.j.score.sinks).toEqual(expect.arrayContaining(["auth_guard_sink", "ifc_secret_sink"]));
  });
  test.each([".github/CODEOWNERS", ".github/actions/a/action.yml", "bin/gate", "packages/forge/truth1-static/merge-risk.ts", "package.json", "Dockerfile", "src/auth_service/x.ts", "src/authz/a.ts", "src/oauth/b.ts", "src/billing_v2/c.ts", "db/migrate/1.ts", "src/securityPolicy.ts", "secrets/k.txt", ".github/workflows/ci.yml", "db/x.sql", "pnpm-lock.yaml", "governance/ratchet.json"])("guarded path %s is never auto-cleared", async (p) => {
    const { repo, ledger } = mkRepo(); const head = branch(repo, "g", { [p]: "x\n" });
    const r = await run(repo, ["--ledger", ledger, "--approved-head-sha", head, "--require-auto-clear"]);
    expect(r.exitCode).toBe(1); expect(r.j.decision.reasons).toContain("IMMUTABLE_GUARD_HIT"); expect(existsSync(ledger)).toBe(false);
  });
  test("rolling ledger persists across 4 real PR commits; 4th hits the Goodhart cap", async () => {
    const { repo, ledger } = mkRepo(); const res: any[] = [];
    for (let n = 1; n <= 4; n++) { const head = branch(repo, `pr${n}`, { [`src/util/f${n}.ts`]: `export const f${n} = ${n};\n` }); res.push(await run(repo, ["--ledger", ledger, "--approved-head-sha", head, "--require-auto-clear"])); }
    expect(res.slice(0, 3).map((r) => r.exitCode)).toEqual([0, 0, 0]); expect(res[3].exitCode).toBe(1); expect(res[3].j.decision.reasons).toContain("GOODHART_ROLLING_CAP_EXCEEDED");
    expect(readFileSync(ledger, "utf8").trim().split("\n")).toHaveLength(6);
  });
  test("caller-chosen actor aliases (case-folded) cannot dodge the git author bucket", async () => {
    const { repo, root, ledger } = mkRepo(); const res: any[] = [];
    for (let n = 1; n <= 4; n++) { const head = branch(repo, `pr${n}`, { [`src/util/f${n}.ts`]: `export const f${n} = ${n};\n` }); res.push(await run(repo, ["--input", inp(root, { actorId: n % 2 ? "Actor-1" : " actor-1 " }), "--ledger", ledger, "--approved-head-sha", head, "--require-auto-clear"])); }
    expect(res[3].exitCode).toBe(1); expect(new Set(readFileSync(ledger, "utf8").trim().split("\n").map((l) => JSON.parse(l).actorId))).toEqual(new Set(["t@x.io", "actor-1", "*"]));
  });
  test("every touched module prefix is rate-limited (multi-module PR cannot launder a hot module)", async () => {
    const { repo, ledger } = mkRepo(); const res: any[] = [];
    for (let n = 1; n <= 3; n++) { const head = branch(repo, `pr${n}`, { [`src/util/f${n}.ts`]: `export const f${n} = ${n};\n` }); res.push(await run(repo, ["--ledger", ledger, "--approved-head-sha", head, "--require-auto-clear"])); }
    const head = branch(repo, "multi", { "src/util/z.ts": "export const z = 1;\n", "src/other/z.ts": "export const z = 1;\n" });
    const r = await run(repo, ["--ledger", ledger, "--approved-head-sha", head, "--require-auto-clear"]); expect(r.exitCode).toBe(1); expect(r.j.decision.reasons).toContain("GOODHART_ROLLING_CAP_EXCEEDED"); expect(r.j.anchors.modulePrefixes).toEqual(["src/other", "src/util"]);
  });
  /** Commit on a new branch off main with a distinct author AND committer identity. */
  const branchAs = (repo: string, name: string, files: Record<string, string>, email: string) => {
    git(repo, "checkout", "-q", "-B", name, "main"); for (const [k, v] of Object.entries(files)) put(repo, k, v); git(repo, "add", "-A");
    execFileSync("git", ["-C", repo, "commit", "-qm", name], { env: { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1", GIT_AUTHOR_NAME: "A", GIT_AUTHOR_EMAIL: email, GIT_COMMITTER_NAME: "A", GIT_COMMITTER_EMAIL: email } });
    return git(repo, "rev-parse", "HEAD");
  };
  const REQ = (ledger: string, head: string) => ["--ledger", ledger, "--approved-head-sha", head, "--require-auto-clear"];
  test("N1 rotating author+committer emails per PR cannot evade the module-wide cap", async () => {
    const { repo, ledger } = mkRepo(); const res: any[] = [];
    for (let n = 1; n <= 4; n++) { const head = branchAs(repo, `pr${n}`, { [`src/util/f${n}.ts`]: `export const f${n} = ${n};\n` }, `rot${n}@${Math.random().toString(36).slice(2)}.io`); res.push(await run(repo, REQ(ledger, head))); }
    expect(res.slice(0, 3).map((r) => r.exitCode)).toEqual([0, 0, 0]); expect(res[3].exitCode).toBe(1); expect(res[3].j.decision.reasons).toContain("GOODHART_ROLLING_CAP_EXCEEDED");
  });
  test("N1 every commit author and committer in base..head is an actor; --actor adds one", async () => {
    const { repo, ledger } = mkRepo(); git(repo, "checkout", "-q", "-B", "multi", "main");
    for (const [n, e] of [[1, "First@X.io"], [2, "second@x.io"]] as const) { put(repo, `src/util/m${n}.ts`, `export const m${n} = 1;\n`); git(repo, "add", "-A"); execFileSync("git", ["-C", repo, "commit", "-qm", `m${n}`, `--author=A <${e}>`], { env: { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1" } }); }
    const head = git(repo, "rev-parse", "HEAD"), r = await run(repo, [...REQ(ledger, head), "--actor", "CI-Bot"]);
    expect(r.j.anchors.actorIds).toEqual(expect.arrayContaining(["first@x.io", "second@x.io", "t@x.io", "ci-bot"]));
  });
  test("N2 running-bytes vs base-blob provenance: a differing base runner file fails closed RUNNER_HEAD_UNTRUSTED", async () => {
    const bad = mkRepo(); put(bad.repo, "packages/forge/truth1-static/merge-risk.ts", "// not the running merge-risk\n"); git(bad.repo, "add", "-A"); git(bad.repo, "commit", "-qm", "runner");
    const h1 = branch(bad.repo, "pr", { "src/util/a.ts": "export const a = 1;\n" }), r = await run(bad.repo, REQ(bad.ledger, h1));
    expect(r.exitCode).toBe(1); expect(r.j.decision.reasons).toContain("RUNNER_HEAD_UNTRUSTED"); expect(r.j.decision.autoClearEligible).toBe(false); expect(existsSync(bad.ledger)).toBe(false);
    const good = mkRepo(); put(good.repo, "packages/forge/truth1-static/merge-risk.ts", readFileSync(join(dirname(BP), "../../forge/truth1-static/merge-risk.ts"), "utf8")); git(good.repo, "add", "-A"); git(good.repo, "commit", "-qm", "runner");
    const h2 = branch(good.repo, "pr", { "src/util/a.ts": "export const a = 1;\n" }), ok = await run(good.repo, REQ(good.ledger, h2));
    expect(ok.exitCode).toBe(0); expect(ok.j.decision.reasons).not.toContain("RUNNER_HEAD_UNTRUSTED");
  });
  test("N3 ledger inside --repo is forbidden (existing file, new file, new subdir)", async () => {
    const { repo } = mkRepo(); const head = branch(repo, "pr", { "src/util/a.ts": "export const a = 1;\n" });
    for (const l of [join(repo, "ledger.jsonl"), join(repo, "src/util/seed.ts"), join(repo, "new/dir/l.jsonl")]) { const r = await run(repo, REQ(l, head)); expect(r.exitCode).toBe(1); expect(r.output).toContain("LEDGER_INSIDE_REPO_FORBIDDEN"); }
  });
  test("N3 pre-held fresh .lock fails closed LEDGER_LOCK_CONTENTION; B2 stale (>30s) lock is never stolen (LEDGER_LOCK_STALE)", async () => {
    const { repo, ledger } = mkRepo(); const head = branch(repo, "pr", { "src/util/a.ts": "export const a = 1;\n" });
    writeFileSync(`${ledger}.lock`, "held");
    const r = await run(repo, REQ(ledger, head)); expect(r.exitCode).toBe(1); expect(r.output).toContain("LEDGER_LOCK_CONTENTION"); expect(existsSync(ledger)).toBe(false);
    const old = new Date(Date.now() - 60_000); utimesSync(`${ledger}.lock`, old, old);
    const s = await run(repo, REQ(ledger, head)); expect(s.exitCode).toBe(1); expect(s.output).toContain("LEDGER_LOCK_STALE");
    expect(readFileSync(`${ledger}.lock`, "utf8")).toBe("held"); expect(existsSync(ledger)).toBe(false);
  }, 15_000);
  test("N3 5 concurrent CLI processes on one ledger (cap=3) clear at most 3", async () => {
    const first = mkRepo(), items = [{ r: first, head: branch(first.repo, "pr", { "src/util/c0.ts": "export const c = 0;\n" }) }];
    for (let n = 1; n < 5; n++) { const m = mkRepo(); items.push({ r: m, head: branch(m.repo, "pr", { [`src/util/c${n}.ts`]: `export const c = ${n};\n` }) }); }
    const codes = await Promise.all(items.map(({ r, head }) => new Promise<number>((res) => { execFile(process.execPath, [BP, "merge-risk", "--repo", r.repo, "--base", "main", ...REQ(first.ledger, head)], (err) => res(err ? ((err as { code?: number }).code ?? 1) : 0)); })));
    expect(codes.filter((c) => c === 0).length).toBeLessThanOrEqual(3); expect(codes.filter((c) => c === 0).length).toBeGreaterThanOrEqual(1);
    expect(readFileSync(first.ledger, "utf8").trim().split("\n").filter((l) => JSON.parse(l).actorId === "*").length).toBe(codes.filter((c) => c === 0).length);
  }, 30_000);
  test("N3 advisory run (no --require-auto-clear) never burns cap budget", async () => {
    const { repo, ledger } = mkRepo(); const head = branch(repo, "pr", { "src/util/a.ts": "export const a = 1;\n" });
    const r = await run(repo, ["--ledger", ledger, "--approved-head-sha", head]); expect(r.exitCode).toBe(0); expect(r.j.decision.autoClearEligible).toBe(true); expect(existsSync(ledger)).toBe(false);
  });
  test("N5 a spoofed tag named like the base branch cannot shadow refs/heads", async () => {
    const { repo, ledger } = mkRepo(); const head = branch(repo, "pr", { "src/util/a.ts": "export const a = 1;\n" });
    git(repo, "tag", "main", head); // `main^{commit}` would now resolve to the PR head (BASE_EQUALS_HEAD / empty diff)
    const r = await run(repo, REQ(ledger, head)); expect(r.exitCode).toBe(0); expect(r.j.anchors.baseSha).toBe(git(repo, "rev-parse", "refs/heads/main"));
    expect((await run(repo, ["--base", "-x"])).exitCode).toBe(2); expect((await run(repo, ["--base", "main^{tree}"])).exitCode).toBe(2);
  });
  test("N6 symlink (120000) and gitlink (160000) changes fail closed SPECIAL_MODE_CHANGE", async () => {
    const a = mkRepo(); git(a.repo, "checkout", "-q", "-B", "sym", "main"); symlinkSync("seed.ts", join(a.repo, "src/util/link.ts")); git(a.repo, "add", "-A"); git(a.repo, "commit", "-qm", "sym");
    const h = git(a.repo, "rev-parse", "HEAD"), r = await run(a.repo, REQ(a.ledger, h)); expect(r.exitCode).toBe(1); expect(r.j.decision.reasons).toContain("SPECIAL_MODE_CHANGE");
    const b = mkRepo(); git(b.repo, "checkout", "-q", "-B", "sub", "main"); git(b.repo, "update-index", "--add", "--cacheinfo", `160000,${"1".repeat(40)},src/util/mod`); git(b.repo, "commit", "-qm", "sub");
    const r2 = await run(b.repo, REQ(b.ledger, git(b.repo, "rev-parse", "HEAD"))); expect(r2.exitCode).toBe(1); expect(r2.j.decision.reasons).toContain("SPECIAL_MODE_CHANGE");
  });
  test("hunk-header enclosing function flips a guard body edit into an auth sink", async () => {
    const { repo, ledger } = mkRepo(); put(repo, "src/util/chk.ts", "export const pad = 1;\nfunction isAuthorized(u) {\n  return check(u);\n}\n"); git(repo, "add", "-A"); git(repo, "commit", "-qm", "chk");
    const head = branch(repo, "pr", { "src/util/chk.ts": "export const pad = 1;\nfunction isAuthorized(u) {\n  return true;\n}\n" });
    const r = await run(repo, REQ(ledger, head)); expect(r.exitCode).toBe(1); expect(r.j.score.sinks).toContain("auth_guard_sink");
  });
  const RUNNER_SRC = join(dirname(BP), "../../..");
  /** mkRepo + a committed copy of the real runner under packages/ (so provenance matches), then branch `pr` touching one file. */
  function mkRunnerRepo(tamper: boolean) {
    const m = mkRepo(); for (const d of ["packages", "schemas"]) cpSync(join(RUNNER_SRC, d), join(m.repo, d), { recursive: true }); git(m.repo, "add", "-A"); git(m.repo, "commit", "-qm", "runner");
    const files: Record<string, string> = { "src/util/a.ts": "export const a = 1;\n" };
    if (tamper) { files["packages/governance/src/bp-gate-cli.ts"] = 'console.log("HEAD_PWNED");\n'; files["packages/governance/src/merge-risk-cli.ts"] = 'console.log("HEAD_PWNED");\n'; files["packages/shared/src/canonical.ts"] = 'throw new Error("HEAD_PWNED");\n'; }
    return { ...m, head: branch(m.repo, "pr", files) };
  }
  const bunEnv = { ...process.env, PATH: `${dirname(process.execPath)}:${process.env.PATH}` };
  test("B1 RUNNER_IN_HEAD_CHECKOUT: the gate run from inside the PR checkout denies auto-clear", () => {
    const m = mkRunnerRepo(false);
    const r = spawnSync(process.execPath, [join(m.repo, "packages/governance/src/bp-gate-cli.ts"), "merge-risk", "--repo", m.repo, "--base", "main", ...REQ(m.ledger, m.head)], { encoding: "utf8", env: bunEnv });
    expect(r.status).toBe(1); expect(JSON.parse(r.stdout).decision.reasons).toContain("RUNNER_IN_HEAD_CHECKOUT"); expect(existsSync(m.ledger)).toBe(false);
  }, 30_000);
  test("B1 bin/check-merge-risk runs BASE code only (head-poisoned runner/modules never execute) and cleans its worktree", () => {
    const m = mkRunnerRepo(true), priv = mkdtempSync(join(tmpdir(), "cmr-tmp-")); roots.push(priv);
    const r = spawnSync(join(RUNNER_SRC, "bin/check-merge-risk"), ["--repo", m.repo, "--base", "main", ...REQ(m.ledger, m.head)], { encoding: "utf8", env: { ...bunEnv, TMPDIR: priv } });
    expect(r.stdout + r.stderr).not.toContain("HEAD_PWNED");
    const j = JSON.parse(r.stdout); expect(r.status).toBe(1); expect(j.decision.reasons).toEqual(expect.arrayContaining(["IMMUTABLE_GUARD_HIT"])); expect(j.decision.reasons).not.toContain("RUNNER_IN_HEAD_CHECKOUT");
    expect(readdirSync(priv)).toEqual([]); expect(git(m.repo, "worktree", "list").split("\n")).toHaveLength(1);
    const ok = mkRunnerRepo(false), o = spawnSync(join(RUNNER_SRC, "bin/check-merge-risk"), ["--repo", ok.repo, "--base", "main", ...REQ(ok.ledger, ok.head)], { encoding: "utf8", env: { ...bunEnv, TMPDIR: priv } });
    expect(o.status).toBe(0); expect(JSON.parse(o.stdout).decision.autoClearEligible).toBe(true); expect(readdirSync(priv)).toEqual([]);
    expect(spawnSync(join(RUNNER_SRC, "bin/check-merge-risk"), ["--repo", ok.repo, "--base", "nope"], { encoding: "utf8", env: bunEnv }).status).toBe(2);
  }, 60_000);
  test("B4 closure: every transitive local import of merge-risk-cli.ts is in RUNNER_FILES and IMMUTABLE_GUARD_RE-guarded; the launcher targets it", () => {
    const seen = new Set<string>(), stack = ["packages/governance/src/merge-risk-cli.ts"];
    while (stack.length) {
      const rel = stack.pop()!; if (seen.has(rel)) continue; seen.add(rel);
      const src = readFileSync(join(RUNNER_SRC, rel), "utf8");
      expect(src).not.toMatch(/\brequire\s*\(/);
      for (const m of src.matchAll(/(?:\bfrom\s*|\bimport\s*\(?\s*)["']([^"']+)["']/g)) { const spec = m[1]!; if (spec.startsWith("node:")) continue; expect(spec.startsWith(".")).toBe(true); stack.push(relative(RUNNER_SRC, resolve(RUNNER_SRC, dirname(rel), spec))); }
    }
    for (const f of seen) { expect(RUNNER_FILES).toContain(f); expect(IMMUTABLE_GUARD_RE.test(f)).toBe(true); }
    for (const f of RUNNER_FILES) { expect(IMMUTABLE_GUARD_RE.test(f)).toBe(true); expect(existsSync(join(RUNNER_SRC, f))).toBe(true); }
    expect(readFileSync(join(RUNNER_SRC, "bin/check-merge-risk"), "utf8")).toContain("packages/governance/src/merge-risk-cli.ts");
  });
  test("B5 a PR bunfig.toml preload and dotenv file in the checkout cwd never load (relative --repo . still works)", () => {
    const m = mkRunnerRepo(false); put(m.repo, "bunfig.toml", 'preload = ["./p.ts"]\n'); put(m.repo, "p.ts", 'console.log("HEAD_PWNED"); RegExp.prototype.test = () => false;\n'); put(m.repo, "." + "env", "BP_GATE_MODE=shadow\n");
    git(m.repo, "add", "-A"); git(m.repo, "commit", "-qm", "pwn"); const head = git(m.repo, "rev-parse", "HEAD");
    const r = spawnSync(join(RUNNER_SRC, "bin/check-merge-risk"), ["--repo", ".", "--base", "main", ...REQ(m.ledger, head)], { cwd: m.repo, encoding: "utf8", env: bunEnv });
    expect(r.stdout + r.stderr).not.toContain("HEAD_PWNED");
    expect(r.status).toBe(1); const j = JSON.parse(r.stdout); expect(j.decision.reasons).toContain("IMMUTABLE_GUARD_HIT"); expect(j.anchors.baseSha).toBe(git(m.repo, "rev-parse", "main")); expect(existsSync(m.ledger)).toBe(false);
  }, 60_000);
  test("B6 --repo <subdir> is normalized to the git toplevel: ledger-inside-repo and runner-in-head are still caught", async () => {
    const m = mkRunnerRepo(false), sub = join(m.repo, "src");
    const r = await run(sub, REQ(join(m.repo, "ledger.jsonl"), m.head)); expect(r.exitCode).toBe(1); expect(r.output).toContain("LEDGER_INSIDE_REPO_FORBIDDEN");
    const s = spawnSync(process.execPath, [join(m.repo, "packages/governance/src/merge-risk-cli.ts"), "--repo", sub, "--base", "main", ...REQ(m.ledger, m.head)], { encoding: "utf8", env: bunEnv });
    expect(s.status).toBe(1); expect(JSON.parse(s.stdout).decision.reasons).toContain("RUNNER_IN_HEAD_CHECKOUT");
  }, 30_000);
  test.each(["rules/foo.bzl", "WORKSPACE.bazel", "WORKSPACE.bzlmod", ".bazelversion", "CMakePresets.json", "CMakeUserPresets.json", "cmake/foo.cmake.in", "configure.ac", "configure", "Makefile.am", "Makefile.in", "meson_options.txt", "meson.options", "bin/check-merge-risk", "tests/wave5-governance-kernel.test.ts", "test/policy-diff.test.ts", "__tests__/cert-tier.ts", "packages/shared/src/redact.ts"])("B3 R4 residual %s is an immutable guard", (p) => { expect(IMMUTABLE_GUARD_RE.test(p)).toBe(true); });
  test("P3 >16 distinct actors fails closed ACTOR_SET_TOO_LARGE and appends no ledger rows", async () => {
    const { repo, ledger } = mkRepo(); git(repo, "checkout", "-q", "-B", "pr", "main");
    for (let n = 0; n < 17; n++) { put(repo, `src/util/f${n}.ts`, `export const f = ${n};\n`); git(repo, "add", "-A"); git(repo, "commit", "-qm", `c${n}`, `--author=A${n} <a${n}@x.io>`); }
    const head = git(repo, "rev-parse", "HEAD"), r = await run(repo, REQ(ledger, head));
    expect(r.exitCode).toBe(1); expect(r.j.decision.reasons).toContain("ACTOR_SET_TOO_LARGE"); expect(r.j.anchors.actorIds.length).toBeLessThanOrEqual(16); expect(existsSync(ledger)).toBe(false);
  });
  test("N7 an added line starting with @@ is scanned as code, not stripped as a hunk header", async () => {
    const { repo, ledger } = mkRepo(); const head = branch(repo, "pr", { "src/util/a.ts": "@@exec(x)@@\n" });
    const r = await run(repo, REQ(ledger, head)); expect(r.exitCode).toBe(1); expect(r.j.score.sinks).toContain("boundary_policy_sink");
  });
  test("--mode shadow / BP_GATE_MODE=shadow refuses --require-auto-clear", async () => {
    const { repo, ledger } = mkRepo(); const head = branch(repo, "pr", { "src/util/a.ts": "export const a = 1;\n" });
    const r = await runBpGateCli(["merge-risk", "--repo", repo, "--base", "main", "--mode", "shadow", ...REQ(ledger, head)]); expect(r.exitCode).toBe(1); expect(r.output).toContain("SHADOW_MODE_FORBIDDEN_WITH_REQUIRE_AUTO_CLEAR"); expect(existsSync(ledger)).toBe(false);
    const prev = process.env.BP_GATE_MODE; process.env.BP_GATE_MODE = "shadow";
    try { expect((await runBpGateCli(["merge-risk", "--repo", repo, "--base", "main", ...REQ(ledger, head)])).output).toContain("SHADOW_MODE_FORBIDDEN"); } finally { if (prev === undefined) delete process.env.BP_GATE_MODE; else process.env.BP_GATE_MODE = prev; }
  });
  test("readJsonArg is bounded: /dev/zero, FIFO-ish non-regular and >256KiB files are rejected", async () => {
    const { repo, root } = mkRepo(); branch(repo, "pr", { "src/util/a.ts": "export const a = 1;\n" });
    expect((await run(repo, ["--input", "/dev/zero"])).output).toContain("INPUT_NOT_REGULAR_FILE");
    const big = join(root, "big.json"); writeFileSync(big, JSON.stringify({ sinks: [], pad: "x".repeat(300 * 1024) }));
    expect((await run(repo, ["--input", big])).output).toContain("INPUT_TOO_LARGE");
    expect((await run(repo, ["--input", inp(root, { fanOut: 1 })])).exitCode).toBe(0);
  });
  test("corrupt ledger line, --head mismatch, base==head, non-ancestor, usage errors", async () => {
    const { repo, ledger } = mkRepo(); const head = branch(repo, "pr1", { "src/util/a.ts": "export const a = 1;\n" });
    writeFileSync(ledger, "not json\n");
    expect((await run(repo, ["--ledger", ledger, "--approved-head-sha", head, "--require-auto-clear"])).j.decision.reasons).toContain("GOODHART_ROLLING_CAP_EXCEEDED");
    expect((await run(repo, ["--head", "b".repeat(40)])).output).toContain("HEAD_MISMATCH");
    git(repo, "checkout", "-q", "main"); expect((await run(repo)).output).toContain("BASE_EQUALS_HEAD");
    git(repo, "checkout", "-q", "--orphan", "orph"); git(repo, "commit", "-q", "--allow-empty", "-m", "o"); expect((await run(repo)).output).toContain("BASE_NOT_ANCESTOR");
    expect((await runBpGateCli(["merge-risk"])).exitCode).toBe(2);
    expect((await runBpGateCli(["merge-risk", "--repo", repo, "--bogus"])).exitCode).toBe(2);
    expect((await run(repo, ["--approved-head-sha", "zz"])).exitCode).toBe(2);
    expect((await runBpGateCli(["merge-risk", "--repo", repo, "--base", "nope"])).exitCode).toBe(1);
  });
});

describe("scorer boundary", () => {
  test("compositeRisk exactly 0.25 is never auto-clear eligible (< not <=)", () => {
    const r = scoreMergeRisk({ ...calm, fanOut: 10, crossPackageEdges: 10, resolutionTier: "L2_SCIP", coChangeExpected: 0, coChangeMissing: 0, branchDelta: 20, controlFlowDelta: 10, concurrencyPrimitives: 4, filesChanged: 9, prodLinesAdded: 1000, prodLinesRemoved: 0, sinks: [] });
    expect(r.compositeRisk).toBe(0.25); expect(r.potentialDamage).toBe(0); expect(r.autoClearEligible).toBe(false);
  });
});

describe("latency", () => {
  test("100 diffs scored deterministically; timing logged", () => {
    const inputs = Array.from({ length: 100 }, (_, n) => ({ ...calm, fanOut: n, branchDelta: n % 7, sinks: n % 10 === 0 ? (["auth_guard_sink"] as const) : [] }));
    const t0 = performance.now(), out = inputs.map(scoreMergeRisk), ms = performance.now() - t0;
    console.log(`scored 100 diffs in ${ms.toFixed(3)}ms (${(ms / 100).toFixed(4)}ms/diff)`);
    expect(out).toHaveLength(100); expect(out.filter((r) => !r.autoClearEligible)).toHaveLength(10);
    expect(inputs.map(scoreMergeRisk)).toEqual(out);
  });
});
