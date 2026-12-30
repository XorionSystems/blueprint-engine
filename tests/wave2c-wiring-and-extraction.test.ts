import { afterAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { ingestExplainPlan } from "../forge/truth2-traces/adapters.ts";
import { normalizeTargetShape } from "../forge/truth2-traces/sanitizer.ts";
import { sha256Hex } from "../forge/truth3-formal/tri-agent.ts";
import { PgFactIndex } from "../packages/fact-index/src/pg-fact-index.ts";
import { evaluateMilestoneGate, type ProofClass } from "../packages/governance/src/kernel.ts";
import { runBpIngest } from "../packages/ingest/src/cli.ts";

const REPO_ROOT = resolve(import.meta.dir, "..");
const GATE_BIN = resolve(REPO_ROOT, "bin/bp-gate");
const OVERLAY_URL = process.env.BP_TEST_OVERLAY_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_overlay";
const FACT_URL = process.env.BP_TEST_FACT_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_fact_index";

const tmps: string[] = [];
const mkTmp = () => {
  const d = mkdtempSync(join(tmpdir(), "bp-w2c-"));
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

function runGateCheckTruth(kind: string, payload: unknown) {
  const f = join(mkTmp(), `${kind}.json`);
  writeFileSync(f, JSON.stringify(payload));
  const r = spawnSync(GATE_BIN, ["check-truth", "--kind", kind, "--input", f], { cwd: REPO_ROOT, encoding: "utf8" });
  return { exitCode: r.status ?? -1, stdout: r.stdout.trim(), stderr: r.stderr.trim() };
}

describe("Wave 2C: Methods/Calls extraction, scip-clang wiring, check-truth CLI & Core P1 hardening", () => {
  test("1. runBpIngest extracts C++ CXXMethodDecl+CallExpr, TS class methods+typed arrows+.tsx, and Go receiver methods+CALLS into graph & PgFactIndex", async () => {
    const dir = initGitRepo({
      "engine.cpp": [
        "void helper(int x) {}",
        "struct Other { void step(int x) {} };",
        "struct alignas(64) Widget {",
        "  int v;",
        "  void step(int x) { helper(x); }",
        "  void run();",
        "  void callOther(Other o) { o.step(2); }",
        "};",
        "void Widget::run() { step(1); }",
        "int main() { Widget w; w.run(); return 0; }",
        "",
      ].join("\n"),
      "src/util.ts": "export const formatTag = (n: number): string => `v${n}`;\n",
      "src/worker.ts": [
        'import { formatTag } from "./util";',
        "export function unusedLead(): number { return 0; }",
        "export class Worker {",
        "  private build(x: number): string { return formatTag(x); }",
        "  public execute(x: number): string { return this.build(x); }",
        "}",
        "",
      ].join("\n"),
      "src/view.tsx": [
        'import { formatTag } from "./util";',
        "export const Badge = (n: number): string => {",
        "  const tag = formatTag(n);",
        "  return `<div>${tag}</div>`;",
        "};",
        "",
      ].join("\n"),
      "svc/server.go": [
        "package svc",
        "type Server struct{}",
        "func normalize(s string) string { return s }",
        "func (s *Server) Handle(in string) string { return normalize(in) }",
        "",
      ].join("\n"),
    });

    const bundle = await runBpIngest({ repoRoot: dir, overlayUrl: OVERLAY_URL, factUrl: FACT_URL });
    const { nodes, edges } = bundle.codebase.graph;

    // C++ methods + COMPILER_EXACT CALLS edges + ABI_CACHE_LINE_RISK block
    const cppStep = nodes.find((n) => n.kind === "cpp_function" && n.symbol_name === "Widget::step");
    const cppOtherStep = nodes.find((n) => n.kind === "cpp_function" && n.symbol_name === "Other::step");
    const cppCallOther = nodes.find((n) => n.kind === "cpp_function" && n.symbol_name === "Widget::callOther");
    const cppRun = nodes.find((n) => n.kind === "cpp_function" && n.symbol_name === "Widget::run");
    const cppHelper = nodes.find((n) => n.kind === "cpp_function" && n.symbol_name === "helper");
    const cppMain = nodes.find((n) => n.kind === "cpp_function" && n.symbol_name === "main");
    expect(cppStep?.precision_tier).toBe("COMPILER_EXACT");
    expect(cppRun?.precision_tier).toBe("COMPILER_EXACT");
    expect(edges).toContainEqual({ from_node_id: cppStep!.logical_node_id, to_node_id: cppHelper!.logical_node_id, edge_kind: "CALLS", precision_tier: "COMPILER_EXACT" });
    expect(edges).toContainEqual({ from_node_id: cppRun!.logical_node_id, to_node_id: cppStep!.logical_node_id, edge_kind: "CALLS", precision_tier: "COMPILER_EXACT" });
    expect(edges).toContainEqual({ from_node_id: cppMain!.logical_node_id, to_node_id: cppRun!.logical_node_id, edge_kind: "CALLS", precision_tier: "COMPILER_EXACT" });
    // Exact AST ID resolution: Widget::callOther calls Other::step, NOT Widget::step!
    expect(edges).toContainEqual({ from_node_id: cppCallOther!.logical_node_id, to_node_id: cppOtherStep!.logical_node_id, edge_kind: "CALLS", precision_tier: "COMPILER_EXACT" });
    expect(edges.some((e) => e.from_node_id === cppCallOther!.logical_node_id && e.to_node_id === cppStep!.logical_node_id)).toBe(false);
    expect(bundle.codebase.blocks.some((b) => b.code === "ABI_CACHE_LINE_RISK" && b.scope.includes("Widget:M4"))).toBe(true);

    // TS class methods, return-type arrow, .tsx, and enclosing-method CALLS attribution (not unusedLead!)
    const tsFormat = nodes.find((n) => n.kind === "ts_function" && n.symbol_name === "formatTag");
    const tsUnused = nodes.find((n) => n.kind === "ts_function" && n.symbol_name === "unusedLead");
    const tsBuild = nodes.find((n) => n.kind === "ts_function" && n.symbol_name === "Worker.build");
    const tsExec = nodes.find((n) => n.kind === "ts_function" && n.symbol_name === "Worker.execute");
    const tsxBadge = nodes.find((n) => n.kind === "ts_function" && n.symbol_name === "Badge");
    expect(tsFormat).toBeDefined();
    expect(tsBuild).toBeDefined();
    expect(tsExec).toBeDefined();
    expect(tsxBadge).toBeDefined();
    expect(edges).toContainEqual({ from_node_id: tsBuild!.logical_node_id, to_node_id: tsFormat!.logical_node_id, edge_kind: "CALLS", precision_tier: "LEXICAL_CANDIDATE" });
    expect(edges).toContainEqual({ from_node_id: tsExec!.logical_node_id, to_node_id: tsBuild!.logical_node_id, edge_kind: "CALLS", precision_tier: "LEXICAL_CANDIDATE" });
    expect(edges).toContainEqual({ from_node_id: tsxBadge!.logical_node_id, to_node_id: tsFormat!.logical_node_id, edge_kind: "CALLS", precision_tier: "LEXICAL_CANDIDATE" });
    expect(edges.some((e) => e.from_node_id === tsUnused!.logical_node_id && e.edge_kind === "CALLS")).toBe(false);

    // Go receiver method qualification + CALLS edge
    const goHandle = nodes.find((n) => n.kind === "go_function" && n.symbol_name === "Server.Handle");
    const goNorm = nodes.find((n) => n.kind === "go_function" && n.symbol_name === "normalize");
    expect(goHandle).toBeDefined();
    expect(goNorm).toBeDefined();
    expect(edges).toContainEqual({ from_node_id: goHandle!.logical_node_id, to_node_id: goNorm!.logical_node_id, edge_kind: "CALLS", precision_tier: "LEXICAL_CANDIDATE" });

    // Verify PgFactIndex persisted C++ COMPILER_EXACT CALLS edge (semanticBlastRadius finds callers of helper)
    const factIdx = new PgFactIndex(FACT_URL);
    try {
      const blast = await factIdx.semanticBlastRadiusDetailed(cppHelper!.logical_node_id, 3);
      const depIds = blast.dependents.map((d) => d.node_id);
      expect(depIds).toContain(cppStep!.logical_node_id);
      expect(depIds).toContain(cppRun!.logical_node_id);
    } finally {
      await factIdx.close();
    }

    // GRAPH_TRUNCATED block emitted when maxGraphNodes truncates graph
    const truncBundle = await runBpIngest({ repoRoot: dir, codebaseOpts: { maxGraphNodes: 2 } });
    expect(truncBundle.codebase.graph.truncated).toBe(true);
    expect(truncBundle.codebase.blocks.some((b) => b.code === "GRAPH_TRUNCATED")).toBe(true);
  }, 60_000);

  test("2. runBpIngest wires stripPch + runScipClang when scip-clang is on PATH and compile_commands.json exists (OK and FAILED)", async () => {
    const dir = initGitRepo({
      "main.cpp": "int main() { return 0; }\n",
      "compile_commands.json": JSON.stringify([
        { directory: ".", file: "main.cpp", arguments: ["clang++", "-include-pch", "pre.pch", "-c", "main.cpp"] },
      ]),
    });

    const binOk = mkTmp();
    const capturePath = join(binOk, "captured-compdb.json");
    const stubOk = join(binOk, "scip-clang");
    writeFileSync(
      stubOk,
      `#!/bin/sh\nfor a in "$@"; do case "$a" in --compdb-path=*) cp "\${a#--compdb-path=}" "${capturePath}" ;; --index-output-path=*) printf 'scip-stub' > "\${a#--index-output-path=}" ;; esac; done\nexit 0\n`,
    );
    chmodSync(stubOk, 0o755);

    const origPath = process.env.PATH ?? "";
    try {
      process.env.PATH = `${binOk}:${origPath}`;
      const okBundle = await runBpIngest({ repoRoot: dir });
      const cppFe = okBundle.codebase.frontends.find((f) => f.language === "cpp")!;
      expect(cppFe.facts.scip_clang).toBe("SCIP_CLANG_AVAILABLE");
      expect(cppFe.facts.scip_run_status).toBe("SCIP_CLANG_OK");
      expect(okBundle.codebase.blocks.some((b) => b.code === "SCIP_CLANG_FAILED")).toBe(false);
      // Verify PCH flag was actually stripped by writePchDisabledCompileCommands before scip-clang ran, and no index.scip left in repoRoot
      const strippedJson = readFileSync(capturePath, "utf8");
      expect(strippedJson).not.toContain("-include-pch");
      expect(spawnSync("git", ["status", "--porcelain"], { cwd: dir, encoding: "utf8" }).stdout.trim()).toBe("");

      // Verify unsafe -fplugin flag in compile_commands.json fails closed BEFORE invoking scip-clang
      const unsafeDir = initGitRepo({
        "main.cpp": "int main() { return 0; }\n",
        "compile_commands.json": JSON.stringify([
          { directory: ".", file: "main.cpp", arguments: ["clang++", "-fplugin=/tmp/evil.so", "-c", "main.cpp"] },
        ]),
      });
      const unsafeBundle = await runBpIngest({ repoRoot: unsafeDir });
      expect(unsafeBundle.codebase.frontends.find((f) => f.language === "cpp")!.facts.scip_run_status).toBe("SCIP_CLANG_FAILED");
      expect(unsafeBundle.codebase.blocks.some((b) => b.code === "SCIP_CLANG_FAILED")).toBe(true);

      const binFail = mkTmp();
      const stubFail = join(binFail, "scip-clang");
      writeFileSync(stubFail, "#!/bin/sh\necho 'simulated scip error' >&2\nexit 2\n");
      chmodSync(stubFail, 0o755);
      process.env.PATH = `${binFail}:${origPath}`;

      const failBundle = await runBpIngest({ repoRoot: dir });
      const cppFeFail = failBundle.codebase.frontends.find((f) => f.language === "cpp")!;
      expect(cppFeFail.facts.scip_run_status).toBe("SCIP_CLANG_FAILED");
      expect(failBundle.codebase.blocks.some((b) => b.code === "SCIP_CLANG_FAILED")).toBe(true);
    } finally {
      process.env.PATH = origPath;
    }
  }, 60_000);

  test("3. bin/bp-gate check-truth CLI executes real Truth 2/3/4 and Grounding callers with fail-closed exit codes", () => {
    // Truth 2: trace
    const tracePass = runGateCheckTruth("trace", {
      declared_static: [{ edge_kind: "HTTP_CALL", source_component: "api", target_shape: "https://svc.internal/v1/items/:id" }],
      raw_records: [{ edge_kind: "HTTP_CALL", source_component: "api", target: "https://svc.internal/v1/items/42?token=secret", operation: "GET" }],
    });
    expect(tracePass.exitCode).toBe(0);
    expect(tracePass.stdout.startsWith("PASS observed:")).toBe(true);

    const traceFail = runGateCheckTruth("trace", {
      declared_static: [],
      raw_records: [{ edge_kind: "DLOPEN_LOAD", source_component: "worker", target: "libevil.so", operation: "dlopen" }],
    });
    expect(traceFail.exitCode).toBe(1);
    expect(traceFail.stdout.startsWith("FAIL observed:")).toBe(true);

    // Truth 3: formal
    const specText = "line1\nMUST preserve balance >= 0\nline3";
    const sliceSha = sha256Hex("MUST preserve balance >= 0");
    const formalPass = runGateCheckTruth("formal", {
      spec_files: { "spec.md": specText },
      clauses: [{ id: "C1", text: "balance >= 0", trust: "SPEC_DERIVED", anchor: { spec_file: "spec.md", start_line: 2, end_line: 2, expected_slice_sha256: sliceSha } }],
      oracle: { raw: { violation_codes: [], secret_stack: "hidden" }, iteration: 2, max_iterations: 3 },
    });
    expect(formalPass.exitCode).toBe(0);
    expect(formalPass.stdout.startsWith("PASS observed:")).toBe(true);
    expect(formalPass.stdout).not.toContain("secret_stack");

    const formalOracleFail = runGateCheckTruth("formal", {
      spec_files: { "spec.md": specText },
      clauses: [{ id: "C1", text: "balance >= 0", trust: "SPEC_DERIVED", anchor: { spec_file: "spec.md", start_line: 2, end_line: 2, expected_slice_sha256: sliceSha } }],
      oracle: { raw: { violation_codes: ["INVARIANT_BROKEN"], secret_stack: "hidden" }, iteration: 2, max_iterations: 3 },
    });
    expect(formalOracleFail.exitCode).toBe(1);
    expect(formalOracleFail.stdout).not.toContain("secret_stack");

    const formalFail = runGateCheckTruth("formal", {
      spec_files: { "spec.md": specText },
      clauses: [{ id: "C1", text: "balance >= 0", trust: "SPEC_DERIVED", anchor: { spec_file: "spec.md", start_line: 2, end_line: 2, expected_slice_sha256: "0".repeat(64) } }],
    });
    expect(formalFail.exitCode).toBe(1);
    expect(formalFail.stdout.startsWith("FAIL observed:")).toBe(true);

    // Truth 4: physics
    const physicsPass = runGateCheckTruth("physics", {
      perf_stat: "1000000,,cycles\n2000000,,instructions\n",
      tier1: { measured: { alloc_count: 1, syscall_count: 2, static_bytes: 512 }, limits: { max_alloc_count: 5, max_syscall_count: 10, static_ceiling_bytes: 1024 } },
      tier2: { runnerArch: "arm64", targetArch: "arm64", isolation: "TARGET_VM_ISOLATED", baseline: [10, 10.1, 9.9, 10, 10.2, 9.8, 10, 10.1], candidate: [10, 10.0, 9.9, 10.1, 10.1, 9.9, 10, 10.0], budget: 1.05, seed: 42 },
    });
    expect(physicsPass.exitCode).toBe(0);
    expect(physicsPass.stdout.startsWith("PASS observed:")).toBe(true);

    const physicsFail = runGateCheckTruth("physics", {
      tier1: { measured: { alloc_count: 99, syscall_count: 0, static_bytes: 0 }, limits: { max_alloc_count: 5, max_syscall_count: 10, static_ceiling_bytes: 1024 } },
    });
    expect(physicsFail.exitCode).toBe(1);
    expect(physicsFail.stdout.startsWith("FAIL observed:")).toBe(true);

    // Grounding
    const osvBody = JSON.stringify({
      id: "OSV-2026-0001",
      affected: [{ package: { ecosystem: "npm", name: "demo" }, ranges: [{ type: "SEMVER", events: [{ fixed: "1.2.4" }] }] }],
    });
    const groundingPass = runGateCheckTruth("grounding", {
      r0_check: { oldSourceSha: "abc", newSourceSha: "abc", toolchainDigestMatch: true, lockfileDigestMatch: true, baseImageDigestMatch: true, provenanceAttested: true },
      semver_fix: { current_version: "1.2.0", fixed_versions: ["1.2.3", "1.2.4"] },
      advisory_scan: { status: 200, body: osvBody, format: "OSV", current_version: "1.2.0", target_package: { ecosystem: "npm", name: "demo" } },
    });
    expect(groundingPass.exitCode).toBe(0);
    expect(groundingPass.stdout.startsWith("PASS observed:")).toBe(true);

    const groundingFail = runGateCheckTruth("grounding", {
      advisory_scan: { status: 500, body: "upstream down", format: "OSV", current_version: "1.2.0" },
    });
    expect(groundingFail.exitCode).toBe(1);
    expect(groundingFail.stdout.startsWith("FAIL observed:")).toBe(true);

    // Fail-closed validation regressions (truthy r0_check bypass + malformed sibling section)
    const r0TruthyBypass = runGateCheckTruth("grounding", {
      r0_check: { toolchainDigestMatch: "false", lockfileDigestMatch: "no", baseImageDigestMatch: 1, provenanceAttested: "0" },
    });
    expect(r0TruthyBypass.exitCode).toBe(1);

    const malformedSibling = runGateCheckTruth("physics", {
      perf_stat: "1000,,cycles\n",
      tier1: { measured: "bad" },
    });
    expect(malformedSibling.exitCode).toBe(1);
  });

  test("4. Core P1 bug fixes: ?-userinfo scrub, SQLite USING (COVERING) INDEX non-seq-scan, and evaluateMilestoneGate hardening", () => {
    // Truth 2 sanitizer: scrubLiteral BEFORE stripping ?/#
    const norm = normalizeTargetShape("https://alice:p?ssword@db.example.com/v1/users/99?api_key=xyz");
    expect(norm.scrubbed).toBeGreaterThanOrEqual(1);
    expect(norm.shape).toBe("https://[REDACTED]@db.example.com/v1/users/:id");
    expect(norm.shape).not.toContain("alice");
    expect(norm.shape).not.toContain("p?ssword");

    // Truth 2 SQLite EXPLAIN QUERY PLAN: USING INDEX / USING COVERING INDEX must NOT false-positive
    const covIdx = ingestExplainPlan("svc", "SELECT id FROM users", "SCAN users USING COVERING INDEX idx_users_id");
    expect(covIdx.edges[0]!.metadata_shape["plan_has_seq_scan"]).toBe(false);
    const stdIdx = ingestExplainPlan("svc", "SELECT id FROM users", "SCAN users USING INDEX idx_users_id");
    expect(stdIdx.edges[0]!.metadata_shape["plan_has_seq_scan"]).toBe(false);
    const aliasIdx = ingestExplainPlan("svc", "SELECT id FROM users", "SCAN users AS u USING COVERING INDEX idx_u");
    expect(aliasIdx.edges[0]!.metadata_shape["plan_has_seq_scan"]).toBe(false);
    const realScan = ingestExplainPlan("svc", "SELECT * FROM users", "SCAN TABLE users");
    expect(realScan.edges[0]!.metadata_shape["plan_has_seq_scan"]).toBe(true);
    const pgScan = ingestExplainPlan("svc", "SELECT * FROM users", "Seq Scan on users (actual time=0.1..1.2 rows=50 loops=1)");
    expect(pgScan.edges[0]!.metadata_shape["plan_has_seq_scan"]).toBe(true);

    // Governance evaluateMilestoneGate P1 fixes
    expect(
      evaluateMilestoneGate([
        { proof_class: "INTEGRATION", verdict: "PASS", negation_red: true, observed: "ok", counter_metric_ok: true },
        { proof_class: "E2E_OUTCOME", verdict: "FAIL", negation_red: true, observed: "failed", counter_metric_ok: true },
      ]),
    ).toEqual({ status: "FAIL", reason: "STRONG_RECEIPT_FAILED" });

    expect(
      evaluateMilestoneGate([
        { proof_class: "INTEGRATION", verdict: "PASS", negation_red: true, observed: "ok", counter_metric_ok: true },
        { proof_class: "LIVE_TELEMETRY", verdict: "UNKNOWN", negation_red: false, observed: "lag", counter_metric_ok: false },
      ]),
    ).toEqual({ status: "FAIL", reason: "COUNTER_METRIC_BREACHED" });

    expect(
      evaluateMilestoneGate([
        { proof_class: "UNKNOWN_CUSTOM" as ProofClass, verdict: "PASS", negation_red: true, observed: "ok", counter_metric_ok: true },
      ]),
    ).toEqual({ status: "FAIL", reason: "BANNED_SOLE_PROOF_CLASS" });

    expect(
      evaluateMilestoneGate([
        { proof_class: "INTEGRATION", verdict: "PASS", negation_red: true, observed: "   ", counter_metric_ok: true },
        { proof_class: "E2E_OUTCOME", verdict: "PASS", negation_red: false, observed: "observed output", counter_metric_ok: true },
      ]),
    ).toEqual({ status: "FAIL", reason: "MISSING_OBSERVED_EVIDENCE" });

    expect(
      evaluateMilestoneGate([
        { proof_class: "INTEGRATION", verdict: "PASS", negation_red: true, observed: "verified end-to-end", counter_metric_ok: true },
      ]),
    ).toEqual({ status: "PASS", reason: "VERIFIED_STRONG_PROOF" });
  });
});
