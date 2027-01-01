import { afterEach, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as R from "../packages/run/src/index.ts";

process.env.BP_RECEIPT_KEY = "test-control-plane-key-32bytes!!";
const dirs: string[] = [];
const repo = (files: Record<string, string>) => {
  const d = mkdtempSync(join(tmpdir(), "eng6-")); dirs.push(d);
  for (const [f, t] of Object.entries(files)) { mkdirSync(join(d, f, ".."), { recursive: true }); writeFileSync(join(d, f), t); }
  return d;
};
afterEach(() => { for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });
const codes = (f: R.Failure[]) => f.map((x) => x.code);
const base = (o: Partial<R.RunManifest> = {}): R.RunManifest => ({ id: "r1", goal: "g", risk_tier: "R2", stage: "PREP", truth_packet: [], invariants: [], failure_matrix: {}, required_cells: [], profiles: [], rollout_order: [], scars: [], touched_files: [], touched_boundaries: [], metrics: { started_at: 0, rework_loops: 0, override_bypass_count: 0, post_merge_redo_count: 0, first_try_green: true }, ...o });

describe("manifest + antidotes", () => {
  test("Trap #4 semantic tier: comment-only auth edit is R0, logic is R2, migration R3", () => {
    expect(R.classifySemanticRiskTier("src/auth/oauth.ts", "+// explain\n-// old")).toBe("R0");
    expect(R.classifySemanticRiskTier("README.md")).toBe("R0");
    expect(R.classifySemanticRiskTier("src/auth/oauth.ts", "+const token = mint()")).toBe("R3");
    expect(R.classifySemanticRiskTier("include/api.hpp", "+#define ABI_VER 2")).toBe("R3");
    expect(R.classifySemanticRiskTier("migrations/001.sql", "")).toBe("R3");
    expect(R.classifySemanticRiskTier("migrations/001.sql", "  \n")).toBe("R3");
    expect(R.classifySemanticRiskTier("src/billing/calc.ts", "+  * price")).toBe("R3");
    expect(R.classifySemanticRiskTier("src/x.c", "+#include <x.h>")).not.toBe("R0");
    expect(R.classifySemanticRiskTier("db/a.sql", "+-- note")).toBe("R0");
    expect(R.classifySemanticRiskTier("db/a.sql", "+--x")).toBe("R3");
    expect(R.classifySemanticRiskTier("src/job.py", "+# note")).toBe("R0");
    expect(R.classifySemanticRiskTier("db/migrations/001.sql", "+ALTER TABLE t ADD c int")).toBe("R3");
    expect(R.classifySemanticRiskTier("src/util.ts", "+const a = 1")).toBe("R1");
  });
  test("Trap #7 S2 laundering + unbound PROVEN rejected", () => {
    const m = base({ truth_packet: [{ id: "a", text: "x", state: "PROVEN", source_kind: "S2_WEB_DISCOVERY", ref: "u", sha256: "h", ttl_ms: 1 }, { id: "b", text: "x", state: "PROVEN" },
      { id: "c", text: "x", state: "PROVEN", source_kind: "S1_X", ref: "https://evil.example/a", sha256: "h", ttl_ms: 1 }, { id: "d", text: "x", state: "PROVEN", source_kind: "REPO_FILE", ref: "f", sha256: "h", ttl_ms: 1 }] });
    expect(codes(R.checkClaims(m))).toEqual(["S2_LAUNDERING_FORBIDDEN", "PROVEN_UNBOUND", "S2_LAUNDERING_FORBIDDEN"]);
  });
  test("research tags S2 as ASSUMED and demotes drifted/expired PROVEN to STALE", () => {
    const root = repo({});
    const r = R.compileResearchTruthPacket({ repoRoot: root, goal: "g", files: [], s2Snippets: [{ url: "https://x", text: "t" }], now: 1000,
      claims: [{ id: "ok", text: "", state: "PROVEN", ref: "f", sha256: "h1", ttl_ms: 5000, bound_at: 900 }, { id: "drift", text: "", state: "PROVEN", ref: "f2", sha256: "old", ttl_ms: 5000, bound_at: 900 }, { id: "ttl", text: "", state: "PROVEN", ref: "f", sha256: "h1", ttl_ms: 10, bound_at: 0 }],
      currentHashes: { f: "h1", f2: "new" } });
    const st = Object.fromEntries(r.claims.map((c) => [c.id, c.state]));
    expect(st).toMatchObject({ ok: "PROVEN", drift: "STALE", ttl: "STALE", "S2-1": "ASSUMED" });
  });
  test("Trap #1 checklist theater rejected; R1 skips heavy cells", () => {
    const cells = ["empty", "retry"];
    const m = base({ required_cells: cells, failure_matrix: { empty: "N/A", retry: "TBD" } });
    expect(codes(R.checkPrep(m, 0)).filter((c) => c === "CHECKLIST_THEATER_REJECTED")).toHaveLength(2);
    expect(R.cellOk("N/A: no persistence layer exists in this module")).toBe(true);
    expect(R.cellOk("")).toBe(false);
    expect(R.checkPrep(base({ risk_tier: "R1", required_cells: cells, failure_matrix: {} }), 0)).toEqual([]);
  });
  test("RD-5 intent guards + ADR_CONFLICT + no tier downgrade", () => {
    const m = base({ touched_boundaries: ["boundary:db:a"], active_adrs: [{ id: "ADR-1", boundaries: ["boundary:db:a"] }], invariants: [{ id: "INV-1", text: "t", status: "PENDING" }] });
    const c = codes(R.checkPrep(m, 0));
    expect(c).toContain("INTENT_EXAMPLES_REQUIRED"); expect(c).toContain("ADR_CONFLICT"); expect(c.filter((x) => x === "INTENT_FIELD_MISSING")).toHaveLength(3);
    const ok = base({ ...m, behavioral_examples: ["a->b", "c->d", "e->f"], non_goals: ["x"], kill_criteria: ["y"], worst_downside_ack: "z", supersedes: ["ADR-1"], adr_owner_ack: "carter" });
    expect(R.checkPrep(ok, 0)).toEqual([]);
    expect(codes(R.checkRisk(base({ risk_tier: "R0" }), "R2"))).toEqual(["RISK_DOWNGRADE_FORBIDDEN"]);
  });
  test("audited override requires owner/reason/expiry/audit and not expired", () => {
    expect(codes(R.checkOverride({ owner: "", reason: "r", expiry: "2099-01-01", audit: "a" }, 0))).toEqual(["OVERRIDE_INVALID"]);
    expect(codes(R.checkOverride({ owner: "o", reason: "r", expiry: "2000-01-01", audit: "a" }, Date.now()))).toEqual(["OVERRIDE_EXPIRED"]);
    expect(R.checkOverride({ owner: "o", reason: "r", expiry: "2099-01-01", audit: "a" }, Date.now())).toEqual([]);
  });
  test("Trap #2 drift: R0/R1 auto-attach, R2/R3 file or boundary -> DELTA_UPDATE_REQUIRED naming extra", () => {
    const m = base({ touched_files: ["a.ts"] });
    const ok = R.reconcileGitDiff(m, [{ file: "a.ts" }, { file: "b.ts", diff: "+const x=1" }]);
    expect(ok.ok).toBe(true); expect(ok.manifest.touched_files).toEqual(["a.ts", "b.ts"]);
    const bad = R.reconcileGitDiff(m, [{ file: "db/migrations/2.sql" }, { file: "a.ts", boundaries: ["boundary:http:x"] }]);
    expect(bad).toMatchObject({ ok: false, code: "DELTA_UPDATE_REQUIRED", extra: ["db/migrations/2.sql", "boundary:http:x"] });
  });
  test("Trap #6/#1 BUILD: sealed tests red-before-green, hash unchanged, sabotage red; PROVE needs strong proof + holdout", () => {
    const s = { test_hashes: { "t.ts": "h" }, red_on_base: true, red_on_sabotage_mutant: true, writer_edit_scope: ["src/a.ts"] };
    expect(R.checkBuild(base({ sealed_tests: s }), { "t.ts": "h" })).toEqual([]);
    expect(codes(R.checkBuild(base({ sealed_tests: s }), { "t.ts": "x" }))).toEqual(["TEST_HASH_CHANGED"]);
    expect(codes(R.checkBuild(base({ sealed_tests: { ...s, red_on_sabotage_mutant: false, red_on_base: false } }), { "t.ts": "h" }))).toEqual(["NOT_RED_ON_BASE", "NOT_RED_ON_SABOTAGE"]);
    expect(codes(R.checkProve(base({ proof: { class: "GREP", evidence: "" }, sealed_tests: s, invariants: [{ id: "I", text: "", status: "PASS" }] })))).toEqual(["WEAK_PROOF_CLASS", "HOLDOUT_MISSING"]);
    expect(R.checkProve(base({ proof: { class: "E2E", evidence: "" }, invariants: [{ id: "I", text: "", status: "PASS" }], sealed_tests: { ...s, holdout_test_hashes: { "h.ts": "1" } } }))).toEqual([]);
  });
  test("run id traversal + symlink confinement fail closed", () => {
    const root = repo({}), out = repo({});
    for (const id of ["../x", "a/b", "", "a".repeat(65), "a.b"]) expect(() => R.saveRun(root, base({ id }))).toThrow("RUN_ID_INVALID");
    mkdirSync(join(out, "runs")); symlinkSync(join(out, "runs"), join(root, ".blueprint"));
    expect(() => R.saveRun(root, base())).toThrow("RUN_SYMLINK_FORBIDDEN");
  });
});

describe("WIRE", () => {
  test("Trap #3 reach taxonomy: library/framework never cry wolf, dead handler fails closed", () => {
    const w: R.WireInput = { registered: ["wired"], indexExports: ["lib"] };
    const k = (name: string, file: string) => R.classifyReach({ name, file }, w);
    expect(k("wired", "src/h.ts")).toBe("entrypoint_registered");
    expect(k("lib", "packages/x/src/lib.ts")).toBe("public_library_api");
    expect(k("Page", "app/checkout/page.tsx")).toBe("framework_convention");
    expect(k("dead", "src/dead.ts")).toBe("unreachable");
    expect(R.runWireChecks({ ...w, symbols: [{ name: "dead", file: "src/dead.ts" }] }).failures[0]!.code).toBe("UNREACHABLE_SYMBOL");
  });
  test("boundary symmetry, INV thread, rollout/rollback, stubs, pins", () => {
    const r = R.runWireChecks({
      boundaries: { "boundary:db:a": ["id", "amount"] }, surfaces: { migration: { "boundary:db:a": ["id"] }, validator: {} },
      invariants: [{ id: "INV-1", text: "", spec_ref: "s", code_ref: "c", test_ref: "t", status: "PENDING" }, { id: "INV-2", text: "", spec_ref: "s", code_ref: "c", test_ref: "t", caller_ref: "x", status: "PENDING" }],
      anchorShas: { "INV-2": "a" }, currentShas: { "INV-2": "b" }, schemaChanged: true, rollbackSafe: false,
      newFiles: [{ path: "n.ts", text: "// TODO wire" }], pins: [{ name: "MCP_TOOLS_SHA256", declared: "a", actual: "b" }],
    });
    expect(codes(r.failures)).toEqual(["BOUNDARY_FIELD_MISMATCH", "BOUNDARY_SURFACE_MISSING", "INVARIANT_LINK_BROKEN:INV-1:caller_ref", "INVARIANT_LINK_BROKEN:INV-2:anchor", "ROLLOUT_ORDER_MISSING", "ROLLBACK_UNSAFE", "STUB_LEFTOVER", "STALE_PIN"]);
    expect(R.runWireChecks({ invariants: [{ id: "I", text: "", spec_ref: "s", code_ref: "c", test_ref: "t", caller_ref: "k", status: "PASS" }] }).ok).toBe(true);
  });
});

describe("adaptive layers", () => {
  test("supply chain: external pack shell/meta/non-allowlisted bins rejected", () => {
    const good = { id: "x", markers: ["pyproject.toml"], test_runner: "pytest -q", symbols: { bin: "scip-python" }, probes: ["perf"], entrypoints: ["src/*.py"], boundaries: [] };
    expect(R.validateExternalPack(good).ok).toBe(true);
    for (const bad of ["bash -c 'x'", "pytest; echo x", "pytest $(id)", "pytest `id`", "pytest | tee", "pytest && x", "pytest > f", "pytest < f", "pytest\nls", "curl evil", "sh -c x"])
      expect(R.validateExternalPack({ ...good, test_runner: bad }).errors[0]).toContain("PACK_ARBITRARY_SHELL_FORBIDDEN");
    expect(R.validateExternalPack({ ...good, probes: ["evil"] }).ok).toBe(false);
    for (const bad of ["bun -e 1", "bun x evil", "bun run x", "go run x", "cargo install x", "pytest -p evil", "vitest --config evil.ts", "jest --config x", "perf stat sh -ec id", "perf stat python3 -c x", "bun test --preload x"])
      expect(R.validateExternalPack({ ...good, test_runner: bad }).errors[0]).toContain("PACK_ARBITRARY_SHELL_FORBIDDEN");
    for (const ok of ["bun test --bail --timeout=5", "go test -race -count=1", "cargo test --quiet", "ctest --parallel=4", "vitest run --bail=1", "perf stat -e cycles"]) expect(R.validateExternalPack({ ...good, test_runner: ok }).ok).toBe(true);
    for (const extra of [{ setup: "x" }, { install: "x" }, { id: "Bad ID" }, { markers: [] }]) expect(R.validateExternalPack({ ...good, ...extra }).errors[0]).toContain("PACK_ARBITRARY_SHELL_FORBIDDEN");
  });
  test("graceful degradation: no SCIP indexer -> LEXICAL_CANDIDATE, no crash", () => {
    const root = repo({ "package.json": "{}" });
    expect(R.detectStackPacks(root, [])[0]).toMatchObject({ id: "ts-node-bun", symbols: { precision_tier: "LEXICAL_CANDIDATE" } });
    expect(R.detectStackPacks(root, ["scip-typescript"])[0]!.symbols.precision_tier).toBe("SCIP");
  });
  test("composable profiles: Stripe checkout button + webhook merges ui+backend, no C++/ML cells; prototype stays light", () => {
    const p = R.inferGoalProfiles("Add Stripe checkout button + webhook", ["app/checkout/page.tsx", "src/api/stripe-webhook.ts"]);
    expect(p.profiles).toEqual(["backend-api", "ui-frontend"]);
    for (const c of ["a11y", "theme", "offline", "authz", "partial_tx", "deploy_skew"]) expect(p.cells).toContain(c);
    for (const c of ["abi_break", "sanitizers", "data_drift", "leakage"]) expect(p.cells).not.toContain(c);
    expect(R.inferGoalProfiles("quick prototype of idea", ["src/api/x.ts"])).toEqual({ profiles: ["prototype"], cells: ["hypothesis", "isolation"] });
  });
  test("bp init writes profile.json overlay", () => {
    const root = repo({ "go.mod": "module x" });
    const p = R.initProjectProfile(root, []);
    expect(p.packs).toEqual(["go"]); expect(R.readProjectProfile(root).packs).toEqual(["go"]);
  });
});

describe("memory", () => {
  const run = (id: string, o: object = {}): R.MemEntry => ({ kind: "RUN", run_id: id, first_try_green: true, rework_loops: 0, override_bypass_count: 0, post_merge_redo_count: 0, ...o }) as R.MemEntry;
  test("bidirectional calibration + rates + cost + Brier", () => {
    const rep = R.computeCompoundingMemoryReport([
      run("1", { overridden_rules: ["noisy"], pre_check_cost: 1, build_cost: 2, rework_loops: 2, loop_cost: 3, break_prob: 0.5, recovery_cost: 4, override_bypass_count: 1 }),
      run("2", { overridden_rules: ["noisy"], first_try_green: false }),
      run("3", { bug_class: "null-amount", boundary: "boundary:db:a", post_merge_redo_count: 1 }), run("4", { bug_class: "null-amount", boundary: "boundary:db:a" }),
      { kind: "CALIBRATION_PRED", run_id: "1", confidence: 0.9 }, { kind: "CALIBRATION_OUTCOME", run_id: "1", outcome: 0 },
    ]);
    expect(rep.recommendations).toEqual([{ action: "DEMOTE_NOISY_RULE", rule: "noisy", count: 2 }, { action: "PROMOTE_TO_INVARIANT", bug_class: "null-amount", count: 2, boundary: "boundary:db:a" }]);
    expect(rep).toMatchObject({ first_try_green_rate: 0.75, override_bypass_rate: 0.25, post_merge_redo_rate: 0.25, durable_green_total_cost: 1 + 2 + 6 + 2, overconfident_alert: true });
    expect(rep.brier_score).toBeCloseTo(0.81, 10);
  });
  test("a rule with post-merge bugs is not demoted; invalid calibration throws", () => {
    expect(R.computeCompoundingMemoryReport([run("1", { overridden_rules: ["r"], post_merge_redo_count: 1 }), run("2", { overridden_rules: ["r"] })]).recommendations).toEqual([]);
    expect(() => R.computeCompoundingMemoryReport([{ kind: "CALIBRATION_PRED", run_id: "1", confidence: 1.5 }])).toThrow("CALIBRATION_INVALID");
    expect(() => R.computeCompoundingMemoryReport([{ kind: "CALIBRATION_OUTCOME", run_id: "1", outcome: 2 as 0 }])).toThrow("CALIBRATION_INVALID");
    expect(R.computeCompoundingMemoryReport([{ kind: "CALIBRATION_PRED", run_id: "1", confidence: 0.8 }, { kind: "CALIBRATION_OUTCOME", run_id: "1", outcome: 1 }]).overconfident_alert).toBe(false);
  });
});

describe("5-stage lifecycle, status, close, MCP handlers", () => {
  test("full R2 lifecycle RESEARCH->PROVE, status md/html escaping, close compounds scar back into research", () => {
    const root = repo({ "package.json": "{}" });
    const h = R.handleStartRun({ repoRoot: root, goal: "Add billing endpoint api", files: ["src/api/billing.ts"], id: "run-1" });
    expect(h).toMatchObject({ id: "run-1", risk_tier: "R3", stage: "RESEARCH" });
    expect(R.handleCheckRun({ repoRoot: root, id: "run-1" })).toMatchObject({ ok: true, stage: "RESEARCH" });
    const prep = R.handleCheckRun({ repoRoot: root, id: "run-1" });
    expect(prep.ok).toBe(false); expect(prep.failures[0]!.fix).toContain("bp run check --stage prep");
    const m = R.loadRun(root, "run-1");
    R.saveRun(root, { ...m, failure_matrix: Object.fromEntries(m.required_cells.map((c) => [c, "N/A: no such condition for this endpoint"])), behavioral_examples: ["a->b", "c->d", "e->f"], non_goals: ["n"], kill_criteria: ["k"], worst_downside_ack: "ack",
      invariants: [{ id: "INV-1<b>", text: "t", boundary: "x\"'&", spec_ref: "s", code_ref: "c", test_ref: "t", caller_ref: "k", trace_ref: "tr", status: "PASS" }],
      sealed_tests: { test_hashes: { "t.ts": "h" }, holdout_test_hashes: { "h.ts": "1" }, red_on_base: true, red_on_sabotage_mutant: true, writer_edit_scope: [] }, proof: { class: "INTEGRATION", evidence: "e" }, rollout_order: ["migrate", "deploy"], wire: { rollbackSafe: true } });
    expect(R.runCheck(root, "run-1", "PREP").ok).toBe(true);
    expect(R.runCheck(root, "run-1", "BUILD", { currentHashes: { "t.ts": "h", "h.ts": "1" } }).ok).toBe(true);
    expect(R.runCheck(root, "run-1", "WIRE").ok).toBe(true);
    expect(R.handleGetRun({ repoRoot: root, id: "run-1" }).stage).toBe("PROVE");
    expect(R.runCheck(root, "run-1", "PROVE").ok).toBe(true);
    expect(R.runStatus(root, "run-1")).toContain("Stage: PROVE (5/5)");
    const html = R.runStatus(root, "run-1", "html");
    expect(html).not.toContain("<b>"); expect(html).toContain("INV-1&lt;b&gt;");
    const c = R.runClose(root, "run-1", { outcome_tag: "SPEC_GAP", surprises: ["billing rounds half-up"], confidence: 0.9, now: 5 });
    expect(c.entries.map((e) => e.kind)).toEqual(["CALIBRATION_OUTCOME", "CALIBRATION_PRED", "RUN"]);
    expect(R.handleBrief({ repoRoot: root, goal: "x", files: ["src/api/billing.ts"] }).risk_tier).toBe("R3");
    expect(R.readScars(root, ["src/api/billing.ts"], [])).toEqual(["billing rounds half-up"]);
    expect(R.runStart(root, "again", ["src/api/billing.ts"], { id: "run-2" }).manifest.scars).toEqual(["billing rounds half-up"]);
  });
  test(".gitignore keeps live run state out of git", () => {
    expect(readFileSync(join(import.meta.dir, "../.gitignore"), "utf8")).toContain(".blueprint/runs/");
  });
});

describe("3-repo adaptiveness acceptance (zero engine changes, <5% false WIRE blocks)", () => {
  const inv = [{ id: "INV-01", text: "t", spec_ref: "spec#1", code_ref: "src:1", test_ref: "t:1", caller_ref: "caller:1", trace_ref: "trace:1", status: "PASS" as const }];
  const cases = [
    { name: "cpp", files: { "CMakeLists.txt": "project(x)", "include/lib.hpp": "int f();", "src/lib.cpp": "int f(){return 1;}", "src/main.cpp": "int main(){}" }, goal: "Add native library memory fix", touched: ["src/lib.cpp", "include/lib.hpp"], runner: "ctest", cell: "abi_break",
      wire: { symbols: [{ name: "f", file: "include/lib.hpp" }, { name: "main", file: "src/main.cpp" }], indexExports: ["f"] } },
    { name: "next", files: { "package.json": '{"dependencies":{"next":"1"}}', "app/page.tsx": "x", "migrations/001.sql": "x" }, goal: "Add checkout button page", touched: ["app/page.tsx", "migrations/001.sql"], runner: "bun test", cell: "a11y",
      wire: { symbols: [{ name: "Page", file: "app/page.tsx" }, { name: "up", file: "migrations/001.sql" }], rollbackSafe: true }, rollout: ["migrate", "deploy"] },
    { name: "py", files: { "pyproject.toml": "[project]", "src/cli.py": "x" }, goal: "Add CLI command for ml pipeline", touched: ["src/cli.py"], runner: "pytest", cell: "bad_args",
      wire: { symbols: [{ name: "cli", file: "src/cli.py" }], registered: ["cli"] } },
  ];
  test("per-repo legit WIRE passes, dead handler fails closed, false-block rate computed inline", () => {
    let legit = 0, falseBlocks = 0, deadBlocked = 0;
    for (const c of cases) {
      const root = repo(c.files);
      const h = R.handleStartRun({ repoRoot: root, goal: c.goal, files: c.touched, id: c.name });
      expect(h.test_runner).toBe(c.runner); expect(h.required_cells).toContain(c.cell);
      const m = R.loadRun(root, c.name);
      R.saveRun(root, { ...m, invariants: inv, rollout_order: c.rollout ?? [], wire: c.wire });
      legit += c.wire.symbols.length + inv.length; const r = R.runCheck(root, c.name, "WIRE"); if (!r.ok) falseBlocks += c.wire.symbols.length + inv.length;
      expect(r.failures).toEqual([]);
      R.saveRun(root, { ...R.loadRun(root, c.name), id: `dead-${c.name}`, wire: { ...c.wire, symbols: [...c.wire.symbols, { name: "deadHandler", file: "src/dead.ts" }] } });
      const d = R.runCheck(root, `dead-${c.name}`, "WIRE");
      if (!d.ok && codes(d.failures).includes("UNREACHABLE_SYMBOL")) deadBlocked++;
    }
    expect(legit).toBeGreaterThanOrEqual(6); expect(deadBlocked).toBe(3);
    expect(falseBlocks / legit).toBeLessThan(0.05);
  });
  test("cli main wires start/check/status", () => {
    const root = repo({ "package.json": "{}" });
    expect(R.main(["run", "start", "tweak thing", "--files", "src/a.ts", "--id", "cli1"], root)).toBe(0);
    expect(R.main(["run", "check", "--id", "cli1", "--stage", "wire"], root)).toBe(0);
    expect(R.main(["run", "check", "--id", "../evil"], root)).toBe(1);
    expect(existsSync(join(root, ".blueprint/runs/cli1.json"))).toBe(true);
  });
});

describe("ENG-6 R1 critic fixes", () => {
  const start = (goal = "Add thing", files = ["src/a.ts"], id = "x1") => { const root = repo({ "package.json": "{}" }); R.runStart(root, goal, files, { id }); return root; };
  test("tier recomputed at every stage; downgrade + forged stage fail closed", () => {
    const root = start("g", ["src/billing/calc.ts"]);
    const m = R.loadRun(root, "x1");
    R.saveRun(root, { ...m, risk_tier: "R0" });
    for (const st of ["BUILD", "WIRE", "PROVE"]) expect(codes(R.runCheck(root, "x1", st).failures)).toContain("RISK_DOWNGRADE_FORBIDDEN");
    R.saveRun(root, { ...m, stage: "PROVE" });
    expect(codes(R.runCheck(root, "x1", "PROVE").failures)).toContain("MANIFEST_STAGE_TAMPERED");
    R.saveRun(root, m); expect(R.runCheck(root, "x1", "RESEARCH").ok).toBe(true);
    R.saveRun(root, { ...R.loadRun(root, "x1"), risk_tier: "R0" });
    expect(codes(R.runCheck(root, "x1", "PREP").failures)).toContain("RISK_TIER_DOWNGRADE_FORBIDDEN");
  });
  test("empty touched_files with risky goal is >=R2; live diff + gitDiffs reconcile; invalid stage", () => {
    const root = start("Add migration for billing", []);
    expect(R.loadRun(root, "x1").risk_tier).toBe("R2");
    const r = R.runCheck(root, "x1", "BUILD", { gitDiffs: [{ file: "db/migrations/2.sql" }] });
    expect(codes(r.failures)).toContain("DELTA_UPDATE_REQUIRED");
    expect(R.runCheck(root, "x1", "bogus")).toMatchObject({ ok: false, failures: [{ code: "INVALID_STAGE" }] });
  });
  test("demoteStale runs at every check", () => {
    const root = start();
    const m = R.loadRun(root, "x1");
    R.saveRun(root, { ...m, truth_packet: [{ id: "c", text: "", state: "PROVEN", source_kind: "REPO_FILE", ref: "f", sha256: "h", ttl_ms: 10, bound_at: 0 }] });
    expect(codes(R.runCheck(root, "x1", "RESEARCH", { now: 1000 }).failures)).toContain("CLAIM_STALE");
    expect(codes(R.runCheck(root, "x1", "RESEARCH", { now: 5, claimHashes: { f: "other" } }).failures)).toContain("CLAIM_STALE");
  });
  test("symlinked profile/contracts/calibration never written", () => {
    for (const name of ["profile.json", "contracts.jsonl", "calibration.jsonl"]) {
      const root = start(), out = repo({ "victim.txt": "orig" }), tgt = join(out, "victim.txt");
      mkdirSync(join(root, ".blueprint"), { recursive: true }); symlinkSync(tgt, join(root, ".blueprint", name));
      const go = () => name === "profile.json" ? R.initProjectProfile(root, []) : R.runClose(root, "x1", { outcome_tag: "CLEAN", surprises: ["s"] });
      expect(go).toThrow("RUN_SYMLINK_FORBIDDEN"); expect(readFileSync(tgt, "utf8")).toBe("orig");
    }
    const root = repo({}), out = repo({}); symlinkSync(join(out, "gone"), join(root, ".blueprint"));
    expect(() => R.initProjectProfile(root, [])).toThrow("RUN_SYMLINK_FORBIDDEN");
    const r2 = repo({}); mkdirSync(join(r2, ".blueprint")); symlinkSync(join(out, "dangling.json"), join(r2, ".blueprint", "profile.json"));
    expect(() => R.initProjectProfile(r2, [])).toThrow("RUN_SYMLINK_FORBIDDEN"); expect(existsSync(join(out, "dangling.json"))).toBe(false);
  });
  test("WIRE: m.wire cannot zero invariants or hide schema edits; rollback unproven fails closed", () => {
    const root = start("g", ["migrations/001.sql"]);
    R.saveRun(root, { ...R.loadRun(root, "x1"), invariants: [{ id: "INV-1", text: "", status: "PENDING" }], rollout_order: ["m"], wire: { invariants: [], schemaChanged: false } as never });
    const c = codes(R.runCheck(root, "x1", "WIRE").failures);
    expect(c).toContain("INVARIANT_LINK_BROKEN:INV-1:spec_ref"); expect(c).toContain("ROLLBACK_SAFETY_UNPROVEN");
    expect(codes(R.runWireChecks({ schemaChanged: true, rollout_order: ["a"] }).failures)).toEqual(["ROLLBACK_SAFETY_UNPROVEN"]);
  });
  test("explore needs audited override; PROVE needs invariant; spike goal on R2+ stays non-prototype", () => {
    const m = base({ lifecycle_stage: "explore", required_cells: ["empty"] });
    expect(codes(R.checkPrep(m, 0))).toContain("CHECKLIST_THEATER_REJECTED");
    expect(R.checkPrep({ ...m, override: { owner: "o", reason: "r", expiry: "2099-01-01", audit: "a" } }, 0)).toEqual([]);
    expect(codes(R.checkProve(base({ proof: { class: "E2E", evidence: "" } })))).toContain("INVARIANT_REQUIRED");
    const root = repo({});
    const s = R.runStart(root, "quick spike of billing api", ["src/api/billing.ts"], { id: "sp" }).manifest;
    expect(s.profiles).not.toContain("prototype"); expect(s.required_cells.length).toBeGreaterThan(0);
    expect(R.runStart(root, "quick spike", ["src/x.ts"], { id: "sp2" }).manifest.required_cells).toEqual([]);
  });
});
describe("ENG-6 R2 critic fixes", () => {
  const gx = (d: string, ...a: string[]) => spawnSync("git", ["-C", d, "-c", "user.email=t@t", "-c", "user.name=t", ...a], { encoding: "utf8" });
  const gitRepo = (files: Record<string, string>) => { const d = repo(files); gx(d, "init", "-q"); gx(d, "add", "-A"); gx(d, "commit", "-qm", "i"); return d; };
  test("receipts: forged receipt w/o key fails closed; dropped touched_files fails", () => {
    const root = repo({ "package.json": "{}" }); R.runStart(root, "g", ["src/a.ts"], { id: "x1", receiptKey: "k" });
    expect(R.runCheck(root, "x1", "RESEARCH", { receiptKey: "k" }).ok).toBe(true);
    expect(R.loadReceipts(root, "x1")[0]!.sig).toBeTruthy();
    const f = join(root, ".blueprint/runs/x1.receipts.jsonl"), ls = readFileSync(f, "utf8").trim().split("\n"), r = JSON.parse(ls.pop()!); delete r.sig; writeFileSync(f, [...ls, JSON.stringify(r)].join("\n") + "\n");
    expect(codes(R.runCheck(root, "x1", "PREP", { receiptKey: "k" }).failures)).toContain("MANIFEST_STAGE_TAMPERED");
    const r2 = repo({ "package.json": "{}" }); R.runStart(r2, "g", ["src/a.ts"], { id: "x2", receiptKey: "", allowUnsignedLocal: true }); R.runCheck(r2, "x2", "RESEARCH", { receiptKey: "", allowUnsignedLocal: true });
    expect(R.loadReceipts(r2, "x2")[1]!.unsigned_local_receipt).toBe(true);
    R.saveRun(r2, { ...R.loadRun(r2, "x2"), touched_files: [] });
    expect(codes(R.runCheck(r2, "x2", "PREP", { receiptKey: "", allowUnsignedLocal: true }).failures)).toContain("MANIFEST_FILES_DROPPED");
  });
  test("committed migration since start is detected (R3), MCP cannot override diffs", () => {
    const root = gitRepo({ "package.json": "{}", "README.md": "x" }); R.runStart(root, "g", ["README.md"], { id: "g1" });
    mkdirSync(join(root, "migrations")); writeFileSync(join(root, "migrations/001.sql"), "select 1;"); gx(root, "add", "-A"); gx(root, "commit", "-qm", "m");
    const c = R.runCheck(root, "g1", "RESEARCH"); expect(codes(c.failures)).toContain("RISK_DOWNGRADE_FORBIDDEN"); expect(c.failures.find((f) => f.code === "RISK_DOWNGRADE_FORBIDDEN")!.detail).toContain("R3");
    expect(codes(R.handleCheckRun({ repoRoot: root, id: "g1", gitDiffs: [], now: 1 } as never).failures)).toContain("DELTA_UPDATE_REQUIRED");
    rmSync(join(root, ".git/HEAD")); expect(codes(R.runCheck(root, "g1", "RESEARCH").failures)).toContain("GIT_DIFF_FAILED");
  });
  test("PROVEN claims verified against real disk hash; forged kinds/URIs fail", () => {
    const root = repo({ "package.json": "{}", "f.txt": "v1" }); R.runStart(root, "g", ["src/a.ts"], { id: "p1" });
    const cl = (id: string, ref: string, sha256 = "h") => ({ id, text: "", state: "PROVEN" as const, source_kind: "REPO_FILE", ref, sha256, ttl_ms: 1e9, bound_at: Date.now() });
    R.saveRun(root, { ...R.loadRun(root, "p1"), truth_packet: [cl("ok", "f.txt", createHash("sha256").update("v1").digest("hex")), cl("gone", "nope.txt"), cl("ftp", "ftp://evil/x")] });
    let f = R.runCheck(root, "p1", "RESEARCH").failures; expect(f.filter((x) => x.code === "CLAIM_STALE").map((x) => x.detail)).toEqual(["gone", "ftp"]); expect(codes(f)).toContain("S2_LAUNDERING_FORBIDDEN");
    writeFileSync(join(root, "f.txt"), "v2"); f = R.runCheck(root, "p1", "RESEARCH").failures;
    expect(f.filter((x) => x.code === "CLAIM_STALE").map((x) => x.detail)).toContain("ok");
  });
  test("DOC only R0 when path tier is R1; P2s", () => {
    const t = (f: string) => R.classifySemanticRiskTier(f);
    expect([t("CMakeLists.txt"), t("requirements.txt"), t("docs/001.sql"), t("docs/api.hpp"), t("docs/guide.md")]).toEqual(["R2", "R2", "R3", "R3", "R0"]);
    const bad = (c: string) => R.validateExternalPack({ id: "x", test_runner: "bun test", probes: [c] });
    expect(() => bad("perf stat constructor")).not.toThrow(); expect(() => bad("perf stat __proto__")).not.toThrow();
    expect(R.ALLOWLISTED_PACK_BINS).toContain("jest");
    const root = repo({ "package.json": "{}" }); R.runStart(root, "quick spike", ["src/x.ts"], { id: "q" });
    R.saveRun(root, { ...R.loadRun(root, "q"), goal: "quick spike" });
    expect(codes(R.runCheck(root, "q", "PREP", { gitDiffs: [{ file: "src/billing/a.ts" }] }).failures)).toContain("CHECKLIST_THEATER_REJECTED");
  });
  const K = "test-control-plane-key-32bytes!!";
  test("P1-A: missing/empty key fails closed; full-manifest hash; INIT binds base_commit_sha; malformed receipt", () => {
    const root = gitRepo({ "package.json": "{}" });
    const saved = process.env.BP_RECEIPT_KEY; delete process.env.BP_RECEIPT_KEY;
    try {
      expect(() => R.runStart(root, "g", ["src/a.ts"], { id: "n2" })).toThrow("RECEIPT_KEY_MISSING");
      expect(() => R.runStart(root, "g", ["src/a.ts"], { id: "n2", receiptKey: "  " })).toThrow("RECEIPT_KEY_MISSING");
      R.runStart(root, "g", ["src/a.ts"], { id: "n1", receiptKey: K });
      expect(codes(R.runCheck(root, "n1", "RESEARCH", { receiptKey: "" }).failures)).toEqual(["RECEIPT_KEY_MISSING"]);
    } finally { if (saved === undefined) delete process.env.BP_RECEIPT_KEY; else process.env.BP_RECEIPT_KEY = saved; }
    R.runStart(root, "Add billing", ["src/api/b.ts"], { id: "h1" });
    expect(R.runCheck(root, "h1", "RESEARCH").ok).toBe(true);
    const m = R.loadRun(root, "h1"); expect(m.base_commit_sha).toBeTruthy();
    R.saveRun(root, { ...m, base_commit_sha: undefined }); expect(codes(R.runCheck(root, "h1", "PREP").failures)).toContain("MANIFEST_STAGE_TAMPERED");
    R.saveRun(root, { ...m, failure_matrix: Object.fromEntries(m.required_cells.map((c) => [c, "N/A: nothing applies here at all"])), behavioral_examples: ["a", "b", "c"], non_goals: ["n"], kill_criteria: ["k"], worst_downside_ack: "x", invariants: [{ id: "INV-1", text: "t", status: "PASS" }] });
    expect(R.runCheck(root, "h1", "PREP").ok).toBe(true);
    R.saveRun(root, { ...R.loadRun(root, "h1"), failure_matrix: {} });
    expect(codes(R.runCheck(root, "h1", "BUILD").failures)).toContain("MANIFEST_STAGE_TAMPERED");
    expect(R.verifyReceipts(m, [{ ...R.loadReceipts(root, "h1")[0]!, files: "x" as never }], K)[0]!.code).toBe("MANIFEST_STAGE_TAMPERED");
  });
  test("P1-B: .git removal fails closed; rename keeps R3", () => {
    const root = gitRepo({ "package.json": "{}", "src/billing/charge.ts": "export const x = 1;\n" }); R.runStart(root, "g", ["README.md"], { id: "b1" });
    mkdirSync(join(root, "src/lib"), { recursive: true }); gx(root, "mv", "src/billing/charge.ts", "src/lib/c.ts");
    const c = R.runCheck(root, "b1", "RESEARCH"); expect(c.failures.find((f) => f.code === "RISK_DOWNGRADE_FORBIDDEN")?.detail).toContain("R3");
    const r2 = gitRepo({ "package.json": "{}" }); R.runStart(r2, "g", ["a.ts"], { id: "b2" }); rmSync(join(r2, ".git"), { recursive: true });
    expect(codes(R.runCheck(r2, "b2", "RESEARCH").failures)).toContain("GIT_DIFF_FAILED");
  });
  test("P1-C: self-written REPO_FILE cannot launder a PROVEN claim; ttl capped", () => {
    const root = gitRepo({ "package.json": "{}" }); R.runStart(root, "g", ["src/a.ts"], { id: "c1" });
    const text = "api v1", sha = createHash("sha256").update(text).digest("hex");
    mkdirSync(join(root, "notes")); writeFileSync(join(root, "notes/api.md"), text);
    const m = R.loadRun(root, "c1"), cl = { id: "c", text: "", state: "PROVEN" as const, source_kind: "REPO_FILE", ref: "notes/api.md", sha256: sha, ttl_ms: 1e9, bound_at: Date.now() };
    R.saveRun(root, { ...m, truth_packet: [cl] });
    const f = codes(R.runCheck(root, "c1", "RESEARCH").failures); expect(f).toContain("PROVEN_CLAIM_UNVERIFIED_MODIFIED"); expect(f).toContain("CLAIM_STALE");
    expect(codes(R.checkClaims({ ...m, truth_packet: [{ ...cl, ttl_ms: 181 * 86_400_000 }] }))).toContain("PROVEN_UNBOUND");
  });
  test("P1-E: real liveDiff content ratchets to R3; P2 docs/conf.py + requirements/prod.txt not R0", () => {
    const root = gitRepo({ "package.json": "{}", "src/lib/x.ts": "export const a = 1;\n" }); R.runStart(root, "g", ["src/lib/x.ts"], { id: "e1" });
    writeFileSync(join(root, "src/lib/x.ts"), 'export const a = 1;\ndb.exec("ALTER TABLE invoices ADD COLUMN x");\n');
    const c = R.runCheck(root, "e1", "RESEARCH"); expect(c.failures.find((f) => f.code === "RISK_DOWNGRADE_FORBIDDEN")?.detail).toContain("R3");
    expect([R.classifySemanticRiskTier("docs/conf.py"), R.classifySemanticRiskTier("requirements/prod.txt"), R.classifySemanticRiskTier("notes.txt")]).not.toContain("R0");
  });
  test("ENG-6-e: per-stage subsets (BUILD edits OK, PREP edit tampered), git env/attrs, merge-base, dirty PROVE, future bound_at", () => {
    const root = repo({ "package.json": "{}" }); R.runStart(root, "Add thing", ["src/a.ts"], { id: "s1" }); expect(R.runCheck(root, "s1", "RESEARCH").ok).toBe(true);
    const m = R.loadRun(root, "s1"), prep = { ...m, failure_matrix: { ...m.failure_matrix }, behavioral_examples: ["a->b", "c->d", "e->f"], non_goals: ["n"], kill_criteria: ["k"], worst_downside_ack: "ack", invariants: [{ id: "I1", text: "t", spec_ref: "s", status: "PENDING" as const }] };
    R.saveRun(root, prep); expect(R.runCheck(root, "s1", "PREP").ok).toBe(true);
    R.saveRun(root, { ...R.loadRun(root, "s1"), rollout_order: ["x"], wire: { rollbackSafe: true }, proof: { class: "INTEGRATION", evidence: "e" }, invariants: [{ id: "I1", text: "t", spec_ref: "s", code_ref: "c", status: "PASS" as const }] });
    expect(codes(R.runCheck(root, "s1", "BUILD", { currentHashes: {} }).failures)).not.toContain("MANIFEST_STAGE_TAMPERED");
    R.saveRun(root, { ...R.loadRun(root, "s1"), non_goals: ["edited"] }); expect(codes(R.runCheck(root, "s1", "BUILD").failures)).toContain("MANIFEST_STAGE_TAMPERED");
    const g = gitRepo({ "package.json": "{}", "src/lib/x.ts": "export const a = 1;\n", ".gitattributes": "*.ts -diff\n" }); R.runStart(g, "g", ["src/lib/x.ts"], { id: "a1" });
    writeFileSync(join(g, "src/lib/x.ts"), 'export const a = 1;\ndb.exec("ALTER TABLE t ADD COLUMN x");\n');
    expect(R.runCheck(g, "a1", "RESEARCH").failures.find((f) => f.code === "RISK_DOWNGRADE_FORBIDDEN")?.detail).toContain("R3");
    const b = gitRepo({ "package.json": "{}" }); gx(b, "branch", "-M", "main"); const mainSha = spawnSync("git", ["-C", b, "rev-parse", "HEAD"], { encoding: "utf8" }).stdout.trim();
    gx(b, "checkout", "-qb", "feat"); mkdirSync(join(b, "migrations")); writeFileSync(join(b, "migrations/001.sql"), "ALTER TABLE t ADD COLUMN y;\n"); gx(b, "add", "-A"); gx(b, "commit", "-qm", "mig");
    expect(R.runStart(b, "g", [], { id: "b1" }).manifest.base_commit_sha).toBe(mainSha);
    expect(R.runCheck(b, "b1", "RESEARCH").failures.find((f) => f.code === "RISK_DOWNGRADE_FORBIDDEN")?.detail).toContain("R3");
    const cl = { id: "c", text: "t", state: "PROVEN" as const, ref: "f", sha256: "h", ttl_ms: 1e9, bound_at: 5000 };
    expect(R.demoteStale([cl], { f: "h" }, 1000)[0]!.state).toBe("STALE");
  });
});


describe("ENG-6 R5 critic fixes (ENG-6-f)", () => {
  const gx = (d: string, ...a: string[]) => spawnSync("git", ["-C", d, "-c", "user.email=t@t", "-c", "user.name=t", ...a], { encoding: "utf8" });
  const gitRepo = (files: Record<string, string>) => { const d = repo(files); gx(d, "init", "-q"); gx(d, "add", "-A"); gx(d, "commit", "-qm", "i"); return d; };
  test("P1-1: repo-local filter driver fails closed", () => {
    const g = gitRepo({ "package.json": "{}", "src/a.ts": "export const a = 1;\n" }); R.runStart(g, "Add thing", ["src/a.ts"], { id: "f1" });
    gx(g, "config", "--local", "filter.hide.clean", "cat");
    expect(codes(R.runCheck(g, "f1", "RESEARCH").failures)).toContain("GIT_UNSAFE_FILTER_CONFIG");
  });
  test("R6 P1-A: [include] config, info/attributes and info/exclude fail closed before any git diff/status", () => {
    const g = gitRepo({ "package.json": "{}", "src/a.ts": "export const a = 1;\n" }); R.runStart(g, "Add thing", ["src/a.ts"], { id: "i1" });
    writeFileSync(join(g, "inc.cfg"), "[filter \"x\"]\n\tclean = cat\n"); gx(g, "config", "--local", "include.path", join(g, "inc.cfg"));
    expect(codes(R.runCheck(g, "i1", "RESEARCH").failures)).toContain("GIT_UNSAFE_FILTER_CONFIG");
    gx(g, "config", "--local", "--unset", "include.path");
    expect(codes(R.runCheck(g, "i1", "RESEARCH").failures)).not.toContain("GIT_UNSAFE_FILTER_CONFIG");
    for (const f of ["attributes", "exclude"]) {
      mkdirSync(join(g, ".git/info"), { recursive: true }); writeFileSync(join(g, ".git/info", f), "*.ts -diff\n");
      expect(codes(R.runCheck(g, "i1", "RESEARCH").failures)).toContain("GIT_UNSAFE_ATTRIBUTES");
      writeFileSync(join(g, ".git/info", f), "# none\n");
    }
  });
  test("R6 P1-B: R1->R3 escalation caught at WIRE (not only BUILD)", () => {
    const g = gitRepo({ "package.json": "{}", "src/a.ts": "export const a = 1;\n" }); const id = "w1";
    R.runStart(g, "Add thing", ["src/a.ts"], { id }); expect(R.runCheck(g, id, "RESEARCH").ok).toBe(true);
    R.saveRun(g, { ...R.loadRun(g, id), behavioral_examples: ["a->b", "c->d", "e->f"], non_goals: ["n"], kill_criteria: ["k"], worst_downside_ack: "ack", invariants: [{ id: "I1", text: "t", spec_ref: "s", status: "PENDING" as const }] });
    expect(R.runCheck(g, id, "PREP").ok).toBe(true);
    mkdirSync(join(g, "migrations")); writeFileSync(join(g, "migrations/001.sql"), "ALTER TABLE t ADD COLUMN y;\n"); gx(g, "add", "-A"); gx(g, "commit", "-qm", "mig");
    expect(codes(R.runCheck(g, id, "WIRE").failures)).toContain("ESCALATED_REQUIRES_AMEND_PREP");
  });
  test("P1-2/3: R1->R3 escalation lifecycle via runAmend, dirty tree at WIRE/PROVE", () => {
    const g = gitRepo({ "package.json": "{}", "src/a.ts": "export const a = 1;\n" }); const id = "e1";
    R.runStart(g, "Add thing", ["src/a.ts"], { id }); expect(R.runCheck(g, id, "RESEARCH").ok).toBe(true);
    R.saveRun(g, { ...R.loadRun(g, id), behavioral_examples: ["a->b", "c->d", "e->f"], non_goals: ["n"], kill_criteria: ["k"], worst_downside_ack: "ack", invariants: [{ id: "I1", text: "t", spec_ref: "s", status: "PENDING" as const }] });
    expect(R.runCheck(g, id, "PREP").ok).toBe(true);
    mkdirSync(join(g, "migrations")); writeFileSync(join(g, "migrations/001.sql"), "ALTER TABLE t ADD COLUMN y;\n"); gx(g, "add", "-A"); gx(g, "commit", "-qm", "mig");
    const hs = { "t.ts": "h" };
    expect(codes(R.runCheck(g, id, "BUILD", { currentHashes: hs }).failures)).toContain("ESCALATED_REQUIRES_AMEND_PREP");
    expect(R.runAmend(g, id, "PREP").ok).toBe(true); expect(R.loadRun(g, id).metrics.rework_loops).toBe(1); expect(R.loadRun(g, id).stage).toBe("PREP");
    const cells = R.runCheck(g, id, "PREP").failures.filter((f) => f.code === "CHECKLIST_THEATER_REJECTED").map((f) => f.detail);
    expect(cells.length).toBeGreaterThan(0);
    const m = R.loadRun(g, id);
    R.saveRun(g, { ...m, risk_tier: "R3", touched_files: [...m.touched_files, "migrations/001.sql"], failure_matrix: { ...m.failure_matrix, ...Object.fromEntries(cells.map((c) => [c, "N/A: no such condition for this change"])) } });
    expect(R.runCheck(g, id, "PREP").ok).toBe(true);
    R.saveRun(g, { ...R.loadRun(g, id), sealed_tests: { test_hashes: hs, holdout_test_hashes: { "h.ts": "1" }, red_on_base: true, red_on_sabotage_mutant: true, writer_edit_scope: [] }, proof: { class: "INTEGRATION", evidence: "e" }, rollout_order: ["migrate", "deploy"], wire: { rollbackSafe: true }, invariants: [{ id: "I1", text: "t", spec_ref: "s", code_ref: "c", test_ref: "t", caller_ref: "k", trace_ref: "tr", status: "PASS" as const }] });
    expect(R.runCheck(g, id, "BUILD", { currentHashes: { ...hs, "h.ts": "1" } }).ok).toBe(true);
    writeFileSync(join(g, "src/a.ts"), "export const a = 2;\n");
    expect(codes(R.runCheck(g, id, "WIRE").failures)).toContain("DIRTY_TREE_AT_WIRE");
    gx(g, "commit", "-qam", "edit");
    expect(R.runCheck(g, id, "WIRE").ok).toBe(true);
    writeFileSync(join(g, "src/a.ts"), "export const a = 3;\n");
    expect(codes(R.runCheck(g, id, "PROVE").failures)).toContain("DIRTY_TREE_AT_PROVE");
    gx(g, "checkout", "--", "src/a.ts");
    expect(R.runCheck(g, id, "PROVE")).toMatchObject({ ok: true, certified: true });
  });
  test("R7 P1s: core.worktree, index flags, self-hiding untracked .gitignore, gitlink bump", () => {
    const g = gitRepo({ "package.json": "{}", "src/a.ts": "export const a = 1;\n" }); R.runStart(g, "Add thing", ["src/a.ts"], { id: "r7" });
    const chk = () => R.runCheck(g, "r7", "RESEARCH").failures;
    gx(g, "config", "--local", "core.worktree", mkdtempSync(join(tmpdir(), "wt-")));
    expect(codes(chk())).toContain("GIT_UNSAFE_FILTER_CONFIG"); gx(g, "config", "--local", "--unset", "core.worktree");
    for (const fl of ["--skip-worktree", "--assume-unchanged"]) {
      gx(g, "update-index", fl, "src/a.ts"); expect(codes(chk())).toContain("GIT_UNSAFE_INDEX_FLAGS");
      gx(g, "update-index", fl.replace("--", "--no-"), "src/a.ts"); expect(codes(chk())).not.toContain("GIT_UNSAFE_INDEX_FLAGS");
    }
    writeFileSync(join(g, ".gitignore"), "*\n"); expect(codes(chk())).toContain("GIT_UNSAFE_ATTRIBUTES");
    rmSync(join(g, ".gitignore")); expect(codes(chk())).not.toContain("GIT_UNSAFE_ATTRIBUTES");
    gx(g, "update-index", "--add", "--cacheinfo", "160000," + "a".repeat(40) + ",db/migrations/pay"); gx(g, "commit", "-qm", "gitlink");
    const d = R.runCheck(g, "r7", "BUILD").failures; expect(codes(d)).toContain("DELTA_UPDATE_REQUIRED"); expect(JSON.stringify(d)).toContain("db/migrations/pay");
  });
  test("signed chain cannot be bypassed by allowUnsignedLocal; unsigned local PROVE is uncertified", () => {
    const g = gitRepo({ "package.json": "{}" }); R.runStart(g, "Add thing", ["src/a.ts"], { id: "u1" });
    expect(codes(R.runCheck(g, "u1", "RESEARCH", { receiptKey: "", allowUnsignedLocal: true }).failures)).toContain("MANIFEST_STAGE_TAMPERED");
    const saved = process.env.BP_RECEIPT_KEY; delete process.env.BP_RECEIPT_KEY;
    try {
      const u = gitRepo({ "package.json": "{}" }); R.runStart(u, "Add thing", ["src/a.ts"], { id: "u2", allowUnsignedLocal: true });
      for (const st of ["RESEARCH", "PREP", "BUILD", "WIRE"]) { if (st === "PREP") R.saveRun(u, { ...R.loadRun(u, "u2") }); expect(R.runCheck(u, "u2", st, { allowUnsignedLocal: true }).ok).toBe(true); }
      expect(R.runCheck(u, "u2", "PROVE", { allowUnsignedLocal: true })).toMatchObject({ ok: true, certified: false, unsigned_local_only: true });
    } finally { if (saved === undefined) delete process.env.BP_RECEIPT_KEY; else process.env.BP_RECEIPT_KEY = saved; }
  });
});
