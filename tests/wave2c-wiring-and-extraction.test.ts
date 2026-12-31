import { afterAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { chmodSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { ingestExplainPlan } from "../packages/forge/truth2-traces/adapters.ts";
import { normalizeTargetShape } from "../packages/forge/truth2-traces/sanitizer.ts";
import { sha256Hex } from "../packages/forge/truth3-formal/tri-agent.ts";
import { PgFactIndex } from "../packages/fact-index/src/pg-fact-index.ts";
import { evaluateMilestoneGate, type ProofClass } from "../packages/governance/src/kernel.ts";
import { runBpIngest } from "../packages/ingest/src/cli.ts";
import { FACT_URL, OVERLAY_URL, REPO_ROOT, gitCommitRepo, mkTmpTracker } from "./_pg-helpers.ts";

const GATE_BIN = resolve(REPO_ROOT, "bin/bp-gate");
const { mkTmp, cleanup } = mkTmpTracker("bp-w2c-");
afterAll(cleanup);

const initGitRepo = (files: Record<string, string>) => { const d = mkTmp(); gitCommitRepo(d, files); return d; };
function runGateCheckTruth(kind: string, payload: unknown) {
  const f = join(mkTmp(), `${kind}.json`); writeFileSync(f, JSON.stringify(payload));
  const r = spawnSync(GATE_BIN, ["check-truth", "--kind", kind, "--input", f], { cwd: REPO_ROOT, encoding: "utf8" });
  return { exitCode: r.status ?? -1, stdout: r.stdout.trim(), stderr: r.stderr.trim() };
}

describe("Wave 2C: Methods/Calls extraction, scip-clang wiring, check-truth CLI & Core P1 hardening", () => {
  test("1. runBpIngest extracts C++ CXXMethodDecl+CallExpr, TS class methods+typed arrows+.tsx, and Go receiver methods+CALLS into graph & PgFactIndex", async () => {
    const dir = initGitRepo({
      "engine.cpp": "void helper(int x) {}\nstruct Other { void step(int x) {} };\nstruct alignas(64) Widget {\n  int v;\n  void step(int x) { helper(x); }\n  void run();\n  void callOther(Other o) { o.step(2); }\n};\nvoid Widget::run() { step(1); }\nint main() { Widget w; w.run(); return 0; }\n",
      "src/util.ts": "export const formatTag = (n: number): string => `v${n}`;\n",
      "src/worker.ts": 'import { formatTag } from "./util";\nexport function unusedLead(): number { return 0; }\nexport class Worker {\n  private build(x: number): string { return formatTag(x); }\n  public execute(x: number): string { return this.build(x); }\n}\n',
      "src/view.tsx": 'import { formatTag } from "./util";\nexport const Badge = (n: number): string => {\n  const tag = formatTag(n);\n  return `<div>${tag}</div>`;\n};\n',
      "svc/server.go": "package svc\ntype Server struct{}\nfunc normalize(s string) string { return s }\nfunc (s *Server) Handle(in string) string { return normalize(in) }\n",
    });

    const bundle = await runBpIngest({ repoRoot: dir, overlayUrl: OVERLAY_URL, factUrl: FACT_URL });
    const { nodes, edges } = bundle.codebase.graph;
    const findNode = (kind: string, sym: string) => nodes.find((n) => n.kind === kind && n.symbol_name === sym);
    const cppStep = findNode("cpp_function", "Widget::step"), cppOtherStep = findNode("cpp_function", "Other::step"), cppCallOther = findNode("cpp_function", "Widget::callOther");
    const cppRun = findNode("cpp_function", "Widget::run"), cppHelper = findNode("cpp_function", "helper"), cppMain = findNode("cpp_function", "main");
    expect(cppStep?.precision_tier).toBe("COMPILER_EXACT"); expect(cppRun?.precision_tier).toBe("COMPILER_EXACT");
    for (const [from, to] of [[cppStep, cppHelper], [cppRun, cppStep], [cppMain, cppRun], [cppCallOther, cppOtherStep]] as const) {
      expect(edges).toContainEqual({ from_node_id: from!.logical_node_id, to_node_id: to!.logical_node_id, edge_kind: "CALLS", precision_tier: "COMPILER_EXACT" });
    }
    expect(edges.some((e) => e.from_node_id === cppCallOther!.logical_node_id && e.to_node_id === cppStep!.logical_node_id)).toBe(false);
    expect(bundle.codebase.blocks.some((b) => b.code === "ABI_CACHE_LINE_RISK" && b.scope.includes("Widget:M4"))).toBe(true);

    const tsFormat = findNode("ts_function", "formatTag"), tsUnused = findNode("ts_function", "unusedLead"), tsBuild = findNode("ts_function", "Worker.build"), tsExec = findNode("ts_function", "Worker.execute"), tsxBadge = findNode("ts_function", "Badge");
    for (const n of [tsFormat, tsBuild, tsExec, tsxBadge]) expect(n).toBeDefined();
    for (const [from, to] of [[tsBuild, tsFormat], [tsExec, tsBuild], [tsxBadge, tsFormat]] as const) {
      expect(edges).toContainEqual({ from_node_id: from!.logical_node_id, to_node_id: to!.logical_node_id, edge_kind: "CALLS", precision_tier: "LEXICAL_CANDIDATE" });
    }
    expect(edges.some((e) => e.from_node_id === tsUnused!.logical_node_id && e.edge_kind === "CALLS")).toBe(false);

    const goHandle = findNode("go_function", "Server.Handle"), goNorm = findNode("go_function", "normalize");
    expect(goHandle).toBeDefined(); expect(goNorm).toBeDefined();
    expect(edges).toContainEqual({ from_node_id: goHandle!.logical_node_id, to_node_id: goNorm!.logical_node_id, edge_kind: "CALLS", precision_tier: "LEXICAL_CANDIDATE" });

    const factIdx = new PgFactIndex(FACT_URL);
    try {
      const depIds = (await factIdx.semanticBlastRadiusDetailed(cppHelper!.logical_node_id, 3)).dependents.map((d) => d.node_id);
      expect(depIds).toContain(cppStep!.logical_node_id); expect(depIds).toContain(cppRun!.logical_node_id);
    } finally { await factIdx.close(); }

    const truncBundle = await runBpIngest({ repoRoot: dir, codebaseOpts: { maxGraphNodes: 2 } });
    expect(truncBundle.codebase.graph.truncated).toBe(true);
    expect(truncBundle.codebase.blocks.some((b) => b.code === "GRAPH_TRUNCATED")).toBe(true);
  }, 60_000);

  test("2. runBpIngest wires stripPch + runScipClang when scip-clang is on PATH and compile_commands.json exists (OK and FAILED)", async () => {
    const dir = initGitRepo({
      "main.cpp": "int main() { return 0; }\n",
      "compile_commands.json": JSON.stringify([{ directory: ".", file: "main.cpp", arguments: ["clang++", "-include-pch", "pre.pch", "-c", "main.cpp"] }]),
    });
    const binOk = mkTmp(), capturePath = join(binOk, "captured-compdb.json"), stubOk = join(binOk, "scip-clang");
    writeFileSync(stubOk, `#!/bin/sh\nfor a in "$@"; do case "$a" in --compdb-path=*) cp "\${a#--compdb-path=}" "${capturePath}" ;; --index-output-path=*) printf 'scip-stub' > "\${a#--index-output-path=}" ;; esac; done\nexit 0\n`);
    chmodSync(stubOk, 0o755);

    const origPath = process.env.PATH ?? "";
    try {
      process.env.PATH = `${binOk}:${origPath}`;
      const okBundle = await runBpIngest({ repoRoot: dir });
      const cppFe = okBundle.codebase.frontends.find((f) => f.language === "cpp")!;
      expect(cppFe.facts.scip_clang).toBe("SCIP_CLANG_AVAILABLE"); expect(cppFe.facts.scip_run_status).toBe("SCIP_CLANG_OK");
      expect(okBundle.codebase.blocks.some((b) => b.code === "SCIP_CLANG_FAILED")).toBe(false);
      expect(readFileSync(capturePath, "utf8")).not.toContain("-include-pch");
      expect(spawnSync("git", ["status", "--porcelain"], { cwd: dir, encoding: "utf8" }).stdout.trim()).toBe("");

      const unsafeDir = initGitRepo({ "main.cpp": "int main() { return 0; }\n", "compile_commands.json": JSON.stringify([{ directory: ".", file: "main.cpp", arguments: ["clang++", "-fplugin=/tmp/evil.so", "-c", "main.cpp"] }]) });
      const unsafeBundle = await runBpIngest({ repoRoot: unsafeDir });
      expect(unsafeBundle.codebase.frontends.find((f) => f.language === "cpp")!.facts.scip_run_status).toBe("SCIP_CLANG_FAILED");
      expect(unsafeBundle.codebase.blocks.some((b) => b.code === "SCIP_CLANG_FAILED")).toBe(true);

      const binFail = mkTmp(), stubFail = join(binFail, "scip-clang");
      writeFileSync(stubFail, "#!/bin/sh\necho 'simulated scip error' >&2\nexit 2\n"); chmodSync(stubFail, 0o755);
      process.env.PATH = `${binFail}:${origPath}`;
      const failBundle = await runBpIngest({ repoRoot: dir });
      expect(failBundle.codebase.frontends.find((f) => f.language === "cpp")!.facts.scip_run_status).toBe("SCIP_CLANG_FAILED");
      expect(failBundle.codebase.blocks.some((b) => b.code === "SCIP_CLANG_FAILED")).toBe(true);
    } finally { process.env.PATH = origPath; }
  }, 60_000);

  test("3. bin/bp-gate check-truth CLI executes real Truth 2/3/4 and Grounding callers with fail-closed exit codes", () => {
    const tPass = runGateCheckTruth("trace", { declared_static: [{ edge_kind: "HTTP_CALL", source_component: "api", target_shape: "https://svc.internal/v1/items/:id" }], raw_records: [{ edge_kind: "HTTP_CALL", source_component: "api", target: "https://svc.internal/v1/items/42?token=secret", operation: "GET" }] });
    expect(tPass.exitCode).toBe(0); expect(tPass.stdout.startsWith("PASS observed:")).toBe(true);
    const tFail = runGateCheckTruth("trace", { declared_static: [], raw_records: [{ edge_kind: "DLOPEN_LOAD", source_component: "worker", target: "libevil.so", operation: "dlopen" }] });
    expect(tFail.exitCode).toBe(1); expect(tFail.stdout.startsWith("FAIL observed:")).toBe(true);

    const specText = "line1\nMUST preserve balance >= 0\nline3", sliceSha = sha256Hex("MUST preserve balance >= 0");
    const clause = (sha: string) => [{ id: "C1", text: "balance >= 0", trust: "SPEC_DERIVED", anchor: { spec_file: "spec.md", start_line: 2, end_line: 2, expected_slice_sha256: sha } }];
    const fPass = runGateCheckTruth("formal", { spec_files: { "spec.md": specText }, clauses: clause(sliceSha), oracle: { raw: { violation_codes: [], secret_stack: "hidden" }, iteration: 2, max_iterations: 3 } });
    expect(fPass.exitCode).toBe(0); expect(fPass.stdout.startsWith("PASS observed:")).toBe(true); expect(fPass.stdout).not.toContain("secret_stack");
    const fOrFail = runGateCheckTruth("formal", { spec_files: { "spec.md": specText }, clauses: clause(sliceSha), oracle: { raw: { violation_codes: ["INVARIANT_BROKEN"], secret_stack: "hidden" }, iteration: 2, max_iterations: 3 } });
    expect(fOrFail.exitCode).toBe(1); expect(fOrFail.stdout).not.toContain("secret_stack");
    const fFail = runGateCheckTruth("formal", { spec_files: { "spec.md": specText }, clauses: clause("0".repeat(64)) });
    expect(fFail.exitCode).toBe(1); expect(fFail.stdout.startsWith("FAIL observed:")).toBe(true);

    const pPass = runGateCheckTruth("physics", { perf_stat: "1000000,,cycles\n2000000,,instructions\n", tier1: { measured: { alloc_count: 1, syscall_count: 2, static_bytes: 512 }, limits: { max_alloc_count: 5, max_syscall_count: 10, static_ceiling_bytes: 1024 } }, tier2: { runnerArch: "arm64", targetArch: "arm64", isolation: "TARGET_VM_ISOLATED", baseline: [10, 10.1, 9.9, 10, 10.2, 9.8, 10, 10.1], candidate: [10, 10.0, 9.9, 10.1, 10.1, 9.9, 10, 10.0], budget: 1.05, seed: 42 } });
    expect(pPass.exitCode).toBe(0); expect(pPass.stdout.startsWith("PASS observed:")).toBe(true);
    const pFail = runGateCheckTruth("physics", { tier1: { measured: { alloc_count: 99, syscall_count: 0, static_bytes: 0 }, limits: { max_alloc_count: 5, max_syscall_count: 10, static_ceiling_bytes: 1024 } } });
    expect(pFail.exitCode).toBe(1); expect(pFail.stdout.startsWith("FAIL observed:")).toBe(true);

    const osvBody = JSON.stringify({ id: "OSV-2026-0001", affected: [{ package: { ecosystem: "npm", name: "demo" }, ranges: [{ type: "SEMVER", events: [{ fixed: "1.2.4" }] }] }] });
    const gPass = runGateCheckTruth("grounding", { r0_check: { oldSourceSha: "abc", newSourceSha: "abc", toolchainDigestMatch: true, lockfileDigestMatch: true, baseImageDigestMatch: true, provenanceAttested: true }, semver_fix: { current_version: "1.2.0", fixed_versions: ["1.2.3", "1.2.4"] }, advisory_scan: { status: 200, body: osvBody, format: "OSV", current_version: "1.2.0", target_package: { ecosystem: "npm", name: "demo" } } });
    expect(gPass.exitCode).toBe(0); expect(gPass.stdout.startsWith("PASS observed:")).toBe(true);
    const gFail = runGateCheckTruth("grounding", { advisory_scan: { status: 500, body: "upstream down", format: "OSV", current_version: "1.2.0" } });
    expect(gFail.exitCode).toBe(1); expect(gFail.stdout.startsWith("FAIL observed:")).toBe(true);
    expect(runGateCheckTruth("grounding", { r0_check: { toolchainDigestMatch: "false", lockfileDigestMatch: "no", baseImageDigestMatch: 1, provenanceAttested: "0" } }).exitCode).toBe(1);
    expect(runGateCheckTruth("physics", { perf_stat: "1000,,cycles\n", tier1: { measured: "bad" } }).exitCode).toBe(1);
  });

  test("4. Core P1 bug fixes: ?-userinfo scrub, SQLite USING (COVERING) INDEX non-seq-scan, and evaluateMilestoneGate hardening", () => {
    const norm = normalizeTargetShape("https://alice:p?ssword@db.example.com/v1/users/99?api_key=xyz");
    expect(norm.scrubbed).toBeGreaterThanOrEqual(1); expect(norm.shape).toBe("https://[REDACTED_SECRET]@db.example.com/v1/users/:id");
    expect(norm.shape).not.toContain("alice"); expect(norm.shape).not.toContain("p?ssword");

    for (const [sql, plan, exp] of [
      ["SELECT id FROM users", "SCAN users USING COVERING INDEX idx_users_id", false],
      ["SELECT id FROM users", "SCAN users USING INDEX idx_users_id", false],
      ["SELECT id FROM users", "SCAN users AS u USING COVERING INDEX idx_u", false],
      ["SELECT * FROM users", "SCAN TABLE users", true],
      ["SELECT * FROM users", "Seq Scan on users (actual time=0.1..1.2 rows=50 loops=1)", true],
    ] as const) expect(ingestExplainPlan("svc", sql, plan).edges[0]!.metadata_shape["plan_has_seq_scan"]).toBe(exp);

    expect(evaluateMilestoneGate([{ proof_class: "INTEGRATION", verdict: "PASS", negation_red: true, observed: "ok", counter_metric_ok: true }, { proof_class: "E2E_OUTCOME", verdict: "FAIL", negation_red: true, observed: "failed", counter_metric_ok: true }])).toEqual({ status: "FAIL", reason: "STRONG_RECEIPT_FAILED" });
    expect(evaluateMilestoneGate([{ proof_class: "INTEGRATION", verdict: "PASS", negation_red: true, observed: "ok", counter_metric_ok: true }, { proof_class: "LIVE_TELEMETRY", verdict: "UNKNOWN", negation_red: false, observed: "lag", counter_metric_ok: false }])).toEqual({ status: "FAIL", reason: "COUNTER_METRIC_BREACHED" });
    expect(evaluateMilestoneGate([{ proof_class: "UNKNOWN_CUSTOM" as ProofClass, verdict: "PASS", negation_red: true, observed: "ok", counter_metric_ok: true }])).toEqual({ status: "FAIL", reason: "BANNED_SOLE_PROOF_CLASS" });
    expect(evaluateMilestoneGate([{ proof_class: "INTEGRATION", verdict: "PASS", negation_red: true, observed: "   ", counter_metric_ok: true }, { proof_class: "E2E_OUTCOME", verdict: "PASS", negation_red: false, observed: "observed output", counter_metric_ok: true }])).toEqual({ status: "FAIL", reason: "MISSING_OBSERVED_EVIDENCE" });
    expect(evaluateMilestoneGate([{ proof_class: "INTEGRATION", verdict: "PASS", negation_red: true, observed: "verified end-to-end", counter_metric_ok: true }])).toEqual({ status: "PASS", reason: "VERIFIED_STRONG_PROOF" });
  });
});
