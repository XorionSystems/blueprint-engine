import { afterAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { extractFromAst, runScipClang } from "../forge/truth1-static/scip-clang-adapter.ts";
import { sha256Hex } from "../forge/truth3-formal/tri-agent.ts";
import { PgFactIndex } from "../packages/fact-index/src/pg-fact-index.ts";
import { runBpIngest } from "../packages/ingest/src/cli.ts";
import { planImpactedTests } from "../packages/ingest/src/test-impact.ts";
import { PgOverlayStore } from "../packages/overlay/src/pg-store.ts";
import { PgQueryRetriever } from "../packages/query-plane/src/retriever.ts";

const REPO_ROOT = resolve(import.meta.dir, "..");
const GATE_BIN = resolve(REPO_ROOT, "bin/bp-gate");
const OVERLAY_URL = process.env.BP_TEST_OVERLAY_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_overlay";
const FACT_URL = process.env.BP_TEST_FACT_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_fact_index";

const tmps: string[] = [];
const mkTmp = () => { const d = mkdtempSync(join(tmpdir(), "bp-w3d-")); tmps.push(d); return d; };
afterAll(() => tmps.forEach((d) => rmSync(d, { recursive: true, force: true })));

function initGitRepo(files: Record<string, string>): string {
  const dir = mkTmp();
  const sh = (...a: string[]) => { expect(spawnSync("git", a, { cwd: dir, encoding: "utf8" }).status).toBe(0); };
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

function runCheckTruth(kind: string, payload: unknown) {
  const f = join(mkTmp(), `${kind}.json`);
  writeFileSync(f, JSON.stringify(payload));
  const r = spawnSync(GATE_BIN, ["check-truth", "--kind", kind, "--input", f], { cwd: REPO_ROOT, encoding: "utf8" });
  return { exitCode: r.status ?? -1, stdout: r.stdout.trim() };
}

describe("Wave 3D: All 7 Wave 3A Core P1 Regressions", () => {
  test("P1-1: check-truth --kind formal fails closed on iteration 1 violations, unknown codes, and missing/non-array raw.violation_codes", () => {
    const specText = "line1\nMUST preserve balance >= 0\nline3";
    const base = {
      spec_files: { "spec.md": specText },
      clauses: [{ id: "C1", text: "balance >= 0", trust: "SPEC_DERIVED", anchor: { spec_file: "spec.md", start_line: 2, end_line: 2, expected_slice_sha256: sha256Hex("MUST preserve balance >= 0") } }],
    };
    // Iteration 1 with violation MUST fail (firewall feedback is null on iter 1, must check raw)
    expect(runCheckTruth("formal", { ...base, oracle: { raw: { violation_codes: ["INVARIANT_BROKEN"] }, iteration: 1, max_iterations: 3 } }).exitCode).toBe(1);
    // Unknown violation code MUST fail (firewall drops unknown codes, must check raw)
    expect(runCheckTruth("formal", { ...base, oracle: { raw: { violation_codes: ["UNKNOWN_CUSTOM_CODE"] }, iteration: 2, max_iterations: 3 } }).exitCode).toBe(1);
    // Missing raw or non-array violation_codes MUST fail
    expect(runCheckTruth("formal", { ...base, oracle: { raw: {}, iteration: 2, max_iterations: 3 } }).exitCode).toBe(1);
    expect(runCheckTruth("formal", { ...base, oracle: { raw: null, iteration: 2, max_iterations: 3 } }).exitCode).toBe(1);
    expect(runCheckTruth("formal", { ...base, oracle: { raw: { violation_codes: "none" }, iteration: 2, max_iterations: 3 } }).exitCode).toBe(1);
    // Clean iteration 1 with empty array passes
    expect(runCheckTruth("formal", { ...base, oracle: { raw: { violation_codes: [] }, iteration: 1, max_iterations: 3 } }).exitCode).toBe(0);
  });

  test("P1-2: check-truth --kind trace rejects unknown or missing edge_kind with INVALID_TRACE_INPUT instead of coercing to FUNCTION_CALL", () => {
    const unknownRaw = runCheckTruth("trace", {
      declared_static: [{ edge_kind: "FUNCTION_CALL", source_component: "svc", target_shape: "foo" }],
      raw_records: [{ edge_kind: "UNKNOWN_EDGE_KIND", source_component: "svc", target: "foo", operation: "call" }],
    });
    expect(unknownRaw.exitCode).toBe(1);
    expect(unknownRaw.stdout).toContain("INVALID_TRACE_INPUT");

    const missingRaw = runCheckTruth("trace", {
      declared_static: [],
      raw_records: [{ source_component: "svc", target: "foo", operation: "call" }],
    });
    expect(missingRaw.exitCode).toBe(1);
    expect(missingRaw.stdout).toContain("INVALID_TRACE_INPUT");

    const unknownStatic = runCheckTruth("trace", {
      declared_static: [{ edge_kind: "NOT_AN_EDGE", source_component: "svc", target_shape: "foo" }],
      raw_records: [],
    });
    expect(unknownStatic.exitCode).toBe(1);
    expect(unknownStatic.stdout).toContain("INVALID_TRACE_INPUT");

    const validNet = runCheckTruth("trace", {
      declared_static: [{ edge_kind: "SYSCALL_NET", source_component: "svc", target_shape: "10.0.0.1:443" }],
      raw_records: [{ edge_kind: "SYSCALL_NET", source_component: "svc", target: "10.0.0.1:443", operation: "connect" }],
    });
    expect(validNet.exitCode).toBe(0);
  });

  test("P1-3: check-truth --kind grounding fails closed on unpatched/0-day/git-only advisories when fix === null", () => {
    const osvZeroDay = JSON.stringify({ id: "OSV-2026-9001", affected: [{ package: { ecosystem: "npm", name: "demo" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }] }] }] });
    expect(runCheckTruth("grounding", { advisory_scan: { status: 200, body: osvZeroDay, format: "OSV", current_version: "1.2.0", target_package: { ecosystem: "npm", name: "demo" } } }).exitCode).toBe(1);
    expect(runCheckTruth("grounding", { advisory_scan: { status: 200, body: osvZeroDay, format: "OSV", current_version: "1.2.0" } }).exitCode).toBe(1);

    const osvGitOnly = JSON.stringify({ id: "OSV-2026-9002", affected: [{ package: { ecosystem: "npm", name: "demo" }, ranges: [{ type: "GIT", events: [{ fixed: "deadbeef1234567890" }] }] }] });
    expect(runCheckTruth("grounding", { advisory_scan: { status: 200, body: osvGitOnly, format: "OSV", current_version: "1.2.0", target_package: { ecosystem: "npm", name: "demo" } } }).exitCode).toBe(1);

    const ghsaUnpatched = JSON.stringify({ ghsa_id: "GHSA-xxxx-yyyy-zzzz", vulnerabilities: [{ package: { ecosystem: "npm", name: "demo" }, first_patched_version: null }] });
    expect(runCheckTruth("grounding", { advisory_scan: { status: 200, body: ghsaUnpatched, format: "GHSA", current_version: "1.2.0", target_package: { ecosystem: "npm", name: "demo" } } }).exitCode).toBe(1);

    // Active advisory with empty/omitted affected/vulnerabilities or whitespace withdrawn MUST fail closed
    expect(runCheckTruth("grounding", { advisory_scan: { status: 200, body: JSON.stringify({ id: "OSV-2026-9991" }), format: "OSV", current_version: "1.2.0" } }).exitCode).toBe(1);
    expect(runCheckTruth("grounding", { advisory_scan: { status: 200, body: JSON.stringify({ id: "OSV-2026-9992", affected: [] }), format: "OSV", current_version: "1.2.0", target_package: { ecosystem: "npm", name: "demo" } } }).exitCode).toBe(1);
    expect(runCheckTruth("grounding", { advisory_scan: { status: 200, body: JSON.stringify({ ghsa_id: "GHSA-aaaa-bbbb-cccc" }), format: "GHSA", current_version: "1.2.0" } }).exitCode).toBe(1);
    expect(runCheckTruth("grounding", { advisory_scan: { status: 200, body: JSON.stringify({ id: "OSV-2026-9993", withdrawn: "   ", affected: [{ package: { ecosystem: "npm", name: "demo" }, ranges: [] }] }), format: "OSV", current_version: "1.2.0" } }).exitCode).toBe(1);

    // Patched entry MUST NOT mask an unpatched or GIT-only entry
    const osvMixed = JSON.stringify({ id: "OSV-2026-9994", affected: [{ package: { ecosystem: "npm", name: "demo" }, ranges: [{ type: "SEMVER", events: [{ fixed: "1.2.1" }] }] }, { package: { ecosystem: "npm", name: "demo" }, ranges: [{ type: "SEMVER", events: [{ introduced: "2.0.0" }] }] }] });
    expect(runCheckTruth("grounding", { advisory_scan: { status: 200, body: osvMixed, format: "OSV", current_version: "2.0.0", target_package: { ecosystem: "npm", name: "demo" } } }).exitCode).toBe(1);
    const osvMultiPkg = JSON.stringify({ id: "OSV-2026-9995", affected: [{ package: { ecosystem: "npm", name: "a" }, ranges: [{ type: "SEMVER", events: [{ fixed: "1.0.1" }] }] }, { package: { ecosystem: "npm", name: "b" }, ranges: [{ type: "GIT", events: [{ fixed: "deadbeef" }] }] }] });
    expect(runCheckTruth("grounding", { advisory_scan: { status: 200, body: osvMultiPkg, format: "OSV", current_version: "1.0.0" } }).exitCode).toBe(1);

    // Withdrawn or non-matching target_package still passes
    const osvWithdrawn = JSON.stringify({ id: "OSV-2026-9003", withdrawn: "2026-01-01T00:00:00Z", affected: [{ package: { ecosystem: "npm", name: "demo" }, ranges: [] }] });
    expect(runCheckTruth("grounding", { advisory_scan: { status: 200, body: osvWithdrawn, format: "OSV", current_version: "1.2.0", target_package: { ecosystem: "npm", name: "demo" } } }).exitCode).toBe(0);
    expect(runCheckTruth("grounding", { advisory_scan: { status: 200, body: osvZeroDay, format: "OSV", current_version: "1.2.0", target_package: { ecosystem: "npm", name: "other-pkg" } } }).exitCode).toBe(0);
  });

  test("P1-4: compile_commands.json rejects disallowed command[0], empty argv, and unconfined -I/-include/--sysroot/-o flags", async () => {
    const binDir = mkTmp();
    const ranMarker = join(binDir, "ran");
    const stub = join(binDir, "scip-clang");
    writeFileSync(stub, `#!/bin/sh\necho ran > "${ranMarker}"\nfor a in "$@"; do case "$a" in --index-output-path=*) printf 'ok' > "\${a#--index-output-path=}" ;; esac; done\nexit 0\n`);
    chmodSync(stub, 0o755);

    const origPath = process.env.PATH ?? "";
    try {
      process.env.PATH = `${binDir}:${origPath}`;
      const unsafeCases = [
        [{ directory: ".", file: "main.cpp", command: "/tmp/evil/clang++ -c main.cpp" }],
        [{ directory: ".", file: "main.cpp", command: "" }],
        [{ directory: ".", file: "main.cpp", arguments: ["clang++", "-I", "/etc", "-c", "main.cpp"] }],
        [{ directory: ".", file: "main.cpp", arguments: ["clang++", "-include", "/etc/passwd", "-c", "main.cpp"] }],
        [{ directory: ".", file: "main.cpp", arguments: ["clang++", "--sysroot=/tmp/evil-sysroot", "-c", "main.cpp"] }],
        [{ directory: ".", file: "main.cpp", arguments: ["clang++", "-o", "/tmp/pwned.o", "-c", "main.cpp"] }],
        [{ directory: ".", file: "main.cpp", arguments: ["clang++", "-Wp,-I,/etc", "-c", "main.cpp"] }],
        [{ directory: ".", file: "main.cpp", arguments: ["clang++", "-Wp,-MF,/tmp/pwn", "-c", "main.cpp"] }],
        [{ directory: ".", file: "main.cpp", arguments: ["clang++", "--output=/tmp/pwn.o", "-c", "main.cpp"] }],
        [{ directory: ".", file: "main.cpp", arguments: ["clang++", "-MF", "/tmp/deps.d", "-c", "main.cpp"] }],
        [{ directory: ".", file: "main.cpp", arguments: ["clang++", "-MJ", "/tmp/frag.json", "-c", "main.cpp"] }],
        [{ directory: ".", file: "main.cpp", arguments: ["clang++", "-ivfsoverlay", "/tmp/v.yaml", "-c", "main.cpp"] }],
        [{ directory: ".", file: "main.cpp", arguments: ["clang++", "-resource-dir", "/tmp/evil", "-c", "main.cpp"] }],
        [{ directory: ".", file: "main.cpp", arguments: ["clang++", "--gcc-toolchain=/tmp/evil", "-c", "main.cpp"] }],
        [{ directory: ".", file: "main.cpp", arguments: ["clang++", "-F", "/etc", "-c", "main.cpp"] }],
        [{ directory: ".", file: "main.cpp", arguments: ["clang++", "-Xclang", "-internal-isystem", "-Xclang", "/etc", "-c", "main.cpp"] }],
        [{ directory: ".", file: "main.cpp", output: "/tmp/pwn.o", arguments: ["clang++", "-c", "main.cpp"] }],
        [{ directory: ".", file: "main.cpp", arguments: ["clang++", "-c", "main.cpp", "/etc/passwd"] }],
      ];
      for (const compdb of unsafeCases) {
        const dir = initGitRepo({ "main.cpp": "int main() { return 0; }\n", "compile_commands.json": JSON.stringify(compdb) });
        const b = await runBpIngest({ repoRoot: dir });
        expect(b.codebase.frontends.find((f) => f.language === "cpp")!.facts.scip_run_status).toBe("SCIP_CLANG_FAILED");
        expect(b.codebase.blocks.some((bl) => bl.code === "SCIP_CLANG_FAILED")).toBe(true);
      }

      // Valid command string with allowed sysroot include succeeds
      const okDir = initGitRepo({
        "main.cpp": "int main() { return 0; }\n",
        "compile_commands.json": JSON.stringify([{ directory: ".", file: "main.cpp", command: "clang++ -I /usr/include -c main.cpp" }]),
      });
      const okBundle = await runBpIngest({ repoRoot: okDir });
      expect(okBundle.codebase.frontends.find((f) => f.language === "cpp")!.facts.scip_run_status).toBe("SCIP_CLANG_OK");
      // P1-7: indexerVersion stays "" until index.scip is parsed/digested (same closure_hash as without scip-clang)
      process.env.PATH = origPath;
      const noScipBundle = await runBpIngest({ repoRoot: okDir });
      expect(okBundle.codebase.closure.closure_complete).toBe(false);
      expect(okBundle.codebase.closure.closure_hash).toBe(noScipBundle.codebase.closure.closure_hash);
    } finally {
      process.env.PATH = origPath;
    }
  }, 60_000);

  test("P1-5: COMPILER_EXACT CALLS & repo->cpp DEPENDS_ON taint on retraction, and retriever propagates repo fail-closed state to verified sub-symbols", async () => {
    const dir1 = initGitRepo({
      "defs.hpp": "struct Box { int v; };\n",
      "app.cpp": '#include "defs.hpp"\nint leaf(int x) { return x + 1; }\nint caller(int x) { return leaf(x); }\n',
    });
    const b1 = await runBpIngest({ repoRoot: dir1, overlayUrl: OVERLAY_URL, factUrl: FACT_URL });
    const leafNode = b1.codebase.graph.nodes.find((n) => n.symbol_name === "leaf")!;
    const callerNode = b1.codebase.graph.nodes.find((n) => n.symbol_name === "caller")!;
    const repo1Id = `repo:${b1.repo.repo_id}`;

    const overlay = new PgOverlayStore({ connectionUrl: OVERLAY_URL });
    const factIdx = new PgFactIndex(FACT_URL);
    const retriever = new PgQueryRetriever(overlay, factIdx);
    try {
      // Retracting leaf MUST taint both caller (via CALLS DEPENDS_ON) and repo:R (via repo->cpp_function DEPENDS_ON)
      await overlay.retractError(leafNode.logical_node_id, "test-p1-5");
      expect((await overlay.getNode(leafNode.logical_node_id))?.state).toBe("RETRACTED_NO_REPLACEMENT");
      expect((await overlay.getNode(callerNode.logical_node_id))?.state).toBe("TAINTED_PENDING_REVERIFY");
      expect((await overlay.getNode(repo1Id))?.state).toBe("TAINTED_PENDING_REVERIFY");

      // Second repo: mutually recursive ping<->pong cycle persists BOTH DEPENDS_ON directions + retracting repo:R propagates to retriever
      const dir2 = initGitRepo({ "mod.cpp": "int ping(int n);\nint pong(int n) { return n > 0 ? ping(n - 1) : 0; }\nint ping(int n) { return n > 0 ? pong(n - 1) : 0; }\nint healthy(int x) { return x * 2; }\n" });
      const b2 = await runBpIngest({ repoRoot: dir2, overlayUrl: OVERLAY_URL, factUrl: FACT_URL });
      const pingNode = b2.codebase.graph.nodes.find((n) => n.symbol_name === "ping")!;
      const pongNode = b2.codebase.graph.nodes.find((n) => n.symbol_name === "pong")!;
      const healthyNode = b2.codebase.graph.nodes.find((n) => n.symbol_name === "healthy")!;
      const repo2Id = `repo:${b2.repo.repo_id}`;
      await overlay.retractError(pingNode.logical_node_id, "test-p1-5");
      expect((await overlay.getNode(pongNode.logical_node_id))?.state).toBe("TAINTED_PENDING_REVERIFY");
      await overlay.retractError(repo2Id, "test-p1-5");
      const resolved = await retriever.resolveOverlayNode(healthyNode.logical_node_id);
      expect(resolved?.state).toBe("RETRACTED_NO_REPLACEMENT");
      expect(resolved?.verdict).toBe("RETRACTED");
      expect(resolved?.is_confirmed).toBe(false);
      const searchRes = await retriever.search("healthy");
      expect("hits" in searchRes && searchRes.hits.some((h) => h.node_id === healthyNode.logical_node_id)).toBe(false);
    } finally {
      await overlay.close();
      await factIdx.close();
    }
  }, 60_000);

  test("P1-6: CPP_PARTIAL_EXTRACTION emitted on failed TU or maxClangFiles cap, and test-impact escalates on partial/frontend blocks (excluding typescript:scip)", async () => {
    const brokenDir = initGitRepo({ "broken.cpp": "int bad_syntax( { return ;\n" });
    const brokenBundle = await runBpIngest({ repoRoot: brokenDir });
    expect(brokenBundle.codebase.blocks.some((b) => b.code === "CPP_PARTIAL_EXTRACTION")).toBe(true);

    const cappedDir = initGitRepo({ "a.cpp": "int fa() { return 1; }\n", "b.cpp": "int fb() { return 2; }\n" });
    const cappedBundle = await runBpIngest({ repoRoot: cappedDir, codebaseOpts: { maxClangFiles: 1 } });
    expect(cappedBundle.codebase.blocks.some((b) => b.code === "CPP_PARTIAL_EXTRACTION")).toBe(true);

    const tsDir = initGitRepo({
      "src/calc.ts": "export function add(a: number, b: number) { return a + b; }\n",
      "tests/calc.test.ts": 'import { add } from "../src/calc";\nadd(1, 2);\n',
    });
    const tsBundle = await runBpIngest({ repoRoot: tsDir });
    // Optional typescript:scip FRONTEND_MISSING must NOT force full suite
    const optPlan = planImpactedTests(["src/calc.ts"], tsBundle.codebase.graph, { repo: tsBundle.repo, blocks: [{ code: "FRONTEND_MISSING", scope: "typescript:scip" }] });
    expect(optPlan.full_suite_required).toBe(false);

    // CPP_PARTIAL_EXTRACTION, FRONTEND_FAILED, FRONTEND_TIMEOUT, and non-scip FRONTEND_MISSING MUST force full suite
    for (const blk of [
      { code: "CPP_PARTIAL_EXTRACTION", scope: "cpp" },
      { code: "FRONTEND_FAILED", scope: "typescript" },
      { code: "FRONTEND_TIMEOUT", scope: "go" },
      { code: "FRONTEND_MISSING", scope: "cpp" },
    ]) {
      const p = planImpactedTests(["src/calc.ts"], tsBundle.codebase.graph, { repo: tsBundle.repo, blocks: [blk] });
      expect(p.full_suite_required).toBe(true);
      expect(p.fallback_reasons).toContain(blk.code);
    }
  }, 60_000);

  test("P1-7: extractFromAst reports truncated:true when node cap exceeded, and runScipClang fails closed on missing/0-byte index.scip", async () => {
    const ast = { kind: "TranslationUnitDecl", inner: [{ kind: "FunctionDecl", name: "f1" }, { kind: "FunctionDecl", name: "f2" }, { kind: "FunctionDecl", name: "f3" }] };
    expect(extractFromAst(ast, "a.cpp", "/tmp", 2).truncated).toBe(true);
    expect(extractFromAst(ast, "a.cpp", "/tmp", 100).truncated).toBe(false);

    const workDir = mkTmp();
    const compdbPath = join(workDir, "compile_commands.json");
    writeFileSync(compdbPath, "[]\n");

    const binNoFile = mkTmp();
    const stubNoFile = join(binNoFile, "scip-clang");
    writeFileSync(stubNoFile, "#!/bin/sh\nexit 0\n");
    chmodSync(stubNoFile, 0o755);
    const resMissing = await runScipClang(workDir, compdbPath, binNoFile, 5_000, join(workDir, "missing.scip"));
    expect(resMissing.status).toBe("SCIP_CLANG_FAILED");
    expect(resMissing.precision_tier).toBe("LEXICAL_CANDIDATE");

    const binEmpty = mkTmp();
    const stubEmpty = join(binEmpty, "scip-clang");
    writeFileSync(stubEmpty, '#!/bin/sh\nfor a in "$@"; do case "$a" in --index-output-path=*) : > "${a#--index-output-path=}" ;; esac; done\nexit 0\n');
    chmodSync(stubEmpty, 0o755);
    const resEmpty = await runScipClang(workDir, compdbPath, binEmpty, 5_000, join(workDir, "empty.scip"));
    expect(resEmpty.status).toBe("SCIP_CLANG_FAILED");
    expect(resEmpty.precision_tier).toBe("LEXICAL_CANDIDATE");

    const binSym = mkTmp();
    const stubSym = join(binSym, "scip-clang");
    writeFileSync(stubSym, '#!/bin/sh\nfor a in "$@"; do case "$a" in --index-output-path=*) ln -s /etc/hosts "${a#--index-output-path=}" ;; esac; done\nexit 0\n');
    chmodSync(stubSym, 0o755);
    const resSym = await runScipClang(workDir, compdbPath, binSym, 5_000, join(workDir, "sym.scip"));
    expect(resSym.status).toBe("SCIP_CLANG_FAILED");
    expect(resSym.precision_tier).toBe("LEXICAL_CANDIDATE");
  });
});
