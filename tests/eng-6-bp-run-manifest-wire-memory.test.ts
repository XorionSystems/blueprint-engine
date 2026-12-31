import { afterEach, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as R from "../packages/run/src/index.ts";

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
    expect(R.classifySemanticRiskTier("src/auth/oauth.ts", "+const token = mint()")).toBe("R2");
    expect(R.classifySemanticRiskTier("db/migrations/001.sql", "+ALTER TABLE t ADD c int")).toBe("R3");
    expect(R.classifySemanticRiskTier("src/util.ts", "+const a = 1")).toBe("R1");
  });
  test("Trap #7 S2 laundering + unbound PROVEN rejected", () => {
    const m = base({ truth_packet: [{ id: "a", text: "x", state: "PROVEN", source_kind: "S2_WEB_DISCOVERY", ref: "u", sha256: "h", ttl_ms: 1 }, { id: "b", text: "x", state: "PROVEN" }] });
    expect(codes(R.checkClaims(m))).toEqual(["S2_LAUNDERING_FORBIDDEN", "PROVEN_UNBOUND"]);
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
    expect(codes(R.checkProve(base({ proof: { class: "GREP", evidence: "" }, sealed_tests: s })))).toEqual(["WEAK_PROOF_CLASS", "HOLDOUT_MISSING"]);
    expect(R.checkProve(base({ proof: { class: "E2E", evidence: "" }, sealed_tests: { ...s, holdout_test_hashes: { "h.ts": "1" } } }))).toEqual([]);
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
    const good = { id: "x", test_runner: "pytest -q", symbols: { bin: "scip-python" }, probes: ["perf"], entrypoints: ["src/*.py"], boundaries: [] };
    expect(R.validateExternalPack(good).ok).toBe(true);
    for (const bad of ["bash -c 'x'", "pytest; echo x", "pytest $(id)", "pytest `id`", "pytest | tee", "pytest && x", "pytest > f", "pytest < f", "pytest\nls", "curl evil", "sh -c x"])
      expect(R.validateExternalPack({ ...good, test_runner: bad }).errors[0]).toContain("PACK_ARBITRARY_SHELL_FORBIDDEN");
    expect(R.validateExternalPack({ ...good, probes: ["evil"] }).ok).toBe(false);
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
    expect(h).toMatchObject({ id: "run-1", risk_tier: "R2", stage: "RESEARCH" });
    expect(R.handleCheckRun({ repoRoot: root, id: "run-1" })).toMatchObject({ ok: true, stage: "RESEARCH" });
    const prep = R.handleCheckRun({ repoRoot: root, id: "run-1" });
    expect(prep.ok).toBe(false); expect(prep.failures[0]!.fix).toContain("bp run check --stage prep");
    const m = R.loadRun(root, "run-1");
    R.saveRun(root, { ...m, failure_matrix: Object.fromEntries(m.required_cells.map((c) => [c, "N/A: no such condition for this endpoint"])), behavioral_examples: ["a->b", "c->d", "e->f"], non_goals: ["n"], kill_criteria: ["k"], worst_downside_ack: "ack",
      invariants: [{ id: "INV-1<b>", text: "t", boundary: "x\"'&", spec_ref: "s", code_ref: "c", test_ref: "t", caller_ref: "k", trace_ref: "tr", status: "PASS" }],
      sealed_tests: { test_hashes: { "t.ts": "h" }, holdout_test_hashes: { "h.ts": "1" }, red_on_base: true, red_on_sabotage_mutant: true, writer_edit_scope: [] }, proof: { class: "INTEGRATION", evidence: "e" } });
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
    expect(R.handleBrief({ repoRoot: root, goal: "x", files: ["src/api/billing.ts"] }).risk_tier).toBe("R2");
    expect(R.readScars(root, ["src/api/billing.ts"], [])).toEqual(["billing rounds half-up"]);
    expect(R.runStart(root, "again", ["src/api/billing.ts"], { id: "run-2" }).manifest.scars).toEqual(["billing rounds half-up"]);
  });
  test(".gitignore keeps live run state out of git", () => {
    expect(readFileSync(join(import.meta.dir, "../.gitignore"), "utf8")).toContain(".blueprint/runs/");
  });
});

describe("3-repo adaptiveness acceptance (zero engine changes, <5% false WIRE blocks)", () => {
  const cases = [
    { name: "cpp", files: { "CMakeLists.txt": "project(x)", "src/lib.cpp": "int f(){return 1;}" }, goal: "Add native library memory fix", touched: ["src/lib.cpp"], runner: "ctest", cell: "abi_break" },
    { name: "next", files: { "package.json": '{"dependencies":{"next":"1"}}', "app/page.tsx": "x", "migrations/1.sql": "x" }, goal: "Add checkout button page", touched: ["app/page.tsx"], runner: "bun test", cell: "a11y" },
    { name: "py", files: { "pyproject.toml": "[project]", "src/cli.py": "x" }, goal: "Add CLI command for ml pipeline", touched: ["src/cli.py"], runner: "pytest", cell: "bad_args" },
  ];
  let falseBlocks = 0;
  for (const c of cases) test(c.name, () => {
    const root = repo(c.files);
    const h = R.handleStartRun({ repoRoot: root, goal: c.goal, files: c.touched, id: c.name });
    expect(h.test_runner).toBe(c.runner); expect(h.required_cells).toContain(c.cell);
    const r = R.runCheck(root, c.name, "WIRE"); if (!r.ok) falseBlocks++;
    expect(r.ok).toBe(true);
  });
  test("false-block rate < 5%", () => expect(falseBlocks / cases.length).toBeLessThan(0.05));
  test("cli main wires start/check/status", () => {
    const root = repo({ "package.json": "{}" });
    expect(R.main(["run", "start", "tweak thing", "--files", "src/a.ts", "--id", "cli1"], root)).toBe(0);
    expect(R.main(["run", "check", "--id", "cli1", "--stage", "wire"], root)).toBe(0);
    expect(R.main(["run", "check", "--id", "../evil"], root)).toBe(1);
    expect(existsSync(join(root, ".blueprint/runs/cli1.json"))).toBe(true);
  });
});
