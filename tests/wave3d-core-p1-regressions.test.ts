import { afterAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { chmodSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { extractFromAst, runScipClang } from "../packages/forge/truth1-static/scip-clang-adapter.ts";
import { sha256Hex } from "../packages/forge/truth3-formal/tri-agent.ts";
import { PgFactIndex } from "../packages/fact-index/src/pg-fact-index.ts";
import { runBpIngest } from "../packages/ingest/src/cli.ts";
import { planImpactedTests } from "../packages/ingest/src/test-impact.ts";
import { PgOverlayStore } from "../packages/overlay/src/pg-store.ts";
import { PgQueryRetriever } from "../packages/query-plane/src/retriever.ts";
import { FACT_URL, OVERLAY_URL, REPO_ROOT, gitCommitRepo, mkTmpTracker } from "./_pg-helpers.ts";

const GATE_BIN = resolve(REPO_ROOT, "bin/bp-gate");
const { mkTmp, cleanup } = mkTmpTracker("bp-w3d-");
afterAll(cleanup);
const initGitRepo = (files: Record<string, string>) => { const d = mkTmp(); gitCommitRepo(d, files); return d; };
const runCheckTruth = (kind: string, payload: unknown) => {
  const f = join(mkTmp(), `${kind}.json`); writeFileSync(f, JSON.stringify(payload));
  const r = spawnSync(GATE_BIN, ["check-truth", "--kind", kind, "--input", f], { cwd: REPO_ROOT, encoding: "utf8" });
  return { exitCode: r.status ?? -1, stdout: r.stdout.trim() };
};

describe("Wave 3D: All 7 Wave 3A Core P1 Regressions", () => {
  test("P1-1: check-truth --kind formal fails closed on iteration 1 violations, unknown codes, and missing/non-array raw.violation_codes", () => {
    const base = { spec_files: { "spec.md": "line1\nMUST preserve balance >= 0\nline3" }, clauses: [{ id: "C1", text: "balance >= 0", trust: "SPEC_DERIVED", anchor: { spec_file: "spec.md", start_line: 2, end_line: 2, expected_slice_sha256: sha256Hex("MUST preserve balance >= 0") } }] };
    for (const [oracle, code] of [
      [{ raw: { violation_codes: ["INVARIANT_BROKEN"] }, iteration: 1, max_iterations: 3 }, 1],
      [{ raw: { violation_codes: ["UNKNOWN_CUSTOM_CODE"] }, iteration: 2, max_iterations: 3 }, 1],
      [{ raw: {}, iteration: 2, max_iterations: 3 }, 1],
      [{ raw: null, iteration: 2, max_iterations: 3 }, 1],
      [{ raw: { violation_codes: "none" }, iteration: 2, max_iterations: 3 }, 1],
      [{ raw: { violation_codes: [] }, iteration: 1, max_iterations: 3 }, 0],
    ] as const) expect(runCheckTruth("formal", { ...base, oracle }).exitCode).toBe(code);
  });

  test("P1-2: check-truth --kind trace rejects unknown or missing edge_kind with INVALID_TRACE_INPUT instead of coercing to FUNCTION_CALL", () => {
    for (const payload of [
      { declared_static: [{ edge_kind: "FUNCTION_CALL", source_component: "svc", target_shape: "foo" }], raw_records: [{ edge_kind: "UNKNOWN_EDGE_KIND", source_component: "svc", target: "foo", operation: "call" }] },
      { declared_static: [], raw_records: [{ source_component: "svc", target: "foo", operation: "call" }] },
      { declared_static: [{ edge_kind: "NOT_AN_EDGE", source_component: "svc", target_shape: "foo" }], raw_records: [] },
    ]) { const r = runCheckTruth("trace", payload); expect(r.exitCode).toBe(1); expect(r.stdout).toContain("INVALID_TRACE_INPUT"); }
    expect(runCheckTruth("trace", { declared_static: [{ edge_kind: "SYSCALL_NET", source_component: "svc", target_shape: "10.0.0.1:443" }], raw_records: [{ edge_kind: "SYSCALL_NET", source_component: "svc", target: "10.0.0.1:443", operation: "connect" }] }).exitCode).toBe(0);
  });

  test("P1-3: check-truth --kind grounding fails closed on unpatched/0-day/git-only advisories when fix === null", () => {
    const osvZeroDay = JSON.stringify({ id: "OSV-2026-9001", affected: [{ package: { ecosystem: "npm", name: "demo" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }] }] }] });
    const osvGitOnly = JSON.stringify({ id: "OSV-2026-9002", affected: [{ package: { ecosystem: "npm", name: "demo" }, ranges: [{ type: "GIT", events: [{ fixed: "deadbeef1234567890" }] }] }] });
    const ghsaUnpatched = JSON.stringify({ ghsa_id: "GHSA-xxxx-yyyy-zzzz", vulnerabilities: [{ package: { ecosystem: "npm", name: "demo" }, first_patched_version: null }] });
    const osvMixed = JSON.stringify({ id: "OSV-2026-9994", affected: [{ package: { ecosystem: "npm", name: "demo" }, ranges: [{ type: "SEMVER", events: [{ fixed: "1.2.1" }] }] }, { package: { ecosystem: "npm", name: "demo" }, ranges: [{ type: "SEMVER", events: [{ introduced: "2.0.0" }] }] }] });
    const osvMultiPkg = JSON.stringify({ id: "OSV-2026-9995", affected: [{ package: { ecosystem: "npm", name: "a" }, ranges: [{ type: "SEMVER", events: [{ fixed: "1.0.1" }] }] }, { package: { ecosystem: "npm", name: "b" }, ranges: [{ type: "GIT", events: [{ fixed: "deadbeef" }] }] }] });
    const osvWithdrawn = JSON.stringify({ id: "OSV-2026-9003", withdrawn: "2026-01-01T00:00:00Z", affected: [{ package: { ecosystem: "npm", name: "demo" }, ranges: [] }] });
    const tp = { ecosystem: "npm", name: "demo" };
    for (const [scan, exp] of [
      [{ status: 200, body: osvZeroDay, format: "OSV", current_version: "1.2.0", target_package: tp }, 1],
      [{ status: 200, body: osvZeroDay, format: "OSV", current_version: "1.2.0" }, 1],
      [{ status: 200, body: osvGitOnly, format: "OSV", current_version: "1.2.0", target_package: tp }, 1],
      [{ status: 200, body: ghsaUnpatched, format: "GHSA", current_version: "1.2.0", target_package: tp }, 1],
      [{ status: 200, body: JSON.stringify({ id: "OSV-2026-9991" }), format: "OSV", current_version: "1.2.0" }, 1],
      [{ status: 200, body: JSON.stringify({ id: "OSV-2026-9992", affected: [] }), format: "OSV", current_version: "1.2.0", target_package: tp }, 1],
      [{ status: 200, body: JSON.stringify({ ghsa_id: "GHSA-aaaa-bbbb-cccc" }), format: "GHSA", current_version: "1.2.0" }, 1],
      [{ status: 200, body: JSON.stringify({ id: "OSV-2026-9993", withdrawn: "   ", affected: [{ package: tp, ranges: [] }] }), format: "OSV", current_version: "1.2.0" }, 1],
      [{ status: 200, body: osvMixed, format: "OSV", current_version: "2.0.0", target_package: tp }, 1],
      [{ status: 200, body: osvMultiPkg, format: "OSV", current_version: "1.0.0" }, 1],
      [{ status: 200, body: osvWithdrawn, format: "OSV", current_version: "1.2.0", target_package: tp }, 0],
      [{ status: 200, body: osvZeroDay, format: "OSV", current_version: "1.2.0", target_package: { ecosystem: "npm", name: "other-pkg" } }, 0],
    ] as const) expect(runCheckTruth("grounding", { advisory_scan: scan }).exitCode).toBe(exp);
  });

  test("P1-4: compile_commands.json rejects disallowed command[0], empty argv, and unconfined -I/-include/--sysroot/-o flags", async () => {
    const binDir = mkTmp(), ranMarker = join(binDir, "ran"), stub = join(binDir, "scip-clang");
    writeFileSync(stub, `#!/bin/sh\necho ran > "${ranMarker}"\nfor a in "$@"; do case "$a" in --index-output-path=*) printf 'ok' > "\${a#--index-output-path=}" ;; esac; done\nexit 0\n`);
    chmodSync(stub, 0o755);
    const origPath = process.env.PATH ?? "";
    try {
      process.env.PATH = `${binDir}:${origPath}`;
      const mkEntry = (a: string[]) => [{ directory: ".", file: "main.cpp", arguments: ["clang++", ...a] }];
      const unsafeCases = [
        [{ directory: ".", file: "main.cpp", command: "/tmp/evil/clang++ -c main.cpp" }],
        [{ directory: ".", file: "main.cpp", command: "" }],
        mkEntry(["-I", "/etc", "-c", "main.cpp"]), mkEntry(["-include", "/etc/passwd", "-c", "main.cpp"]),
        mkEntry(["--sysroot=/tmp/evil-sysroot", "-c", "main.cpp"]), mkEntry(["-o", "/tmp/pwned.o", "-c", "main.cpp"]),
        mkEntry(["-Wp,-I,/etc", "-c", "main.cpp"]), mkEntry(["-Wp,-MF,/tmp/pwn", "-c", "main.cpp"]),
        mkEntry(["--output=/tmp/pwn.o", "-c", "main.cpp"]), mkEntry(["-MF", "/tmp/deps.d", "-c", "main.cpp"]),
        mkEntry(["-MJ", "/tmp/frag.json", "-c", "main.cpp"]), mkEntry(["-ivfsoverlay", "/tmp/v.yaml", "-c", "main.cpp"]),
        mkEntry(["-resource-dir", "/tmp/evil", "-c", "main.cpp"]), mkEntry(["--gcc-toolchain=/tmp/evil", "-c", "main.cpp"]),
        mkEntry(["-F", "/etc", "-c", "main.cpp"]), mkEntry(["-Xclang", "-internal-isystem", "-Xclang", "/etc", "-c", "main.cpp"]),
        [{ directory: ".", file: "main.cpp", output: "/tmp/pwn.o", arguments: ["clang++", "-c", "main.cpp"] }],
        mkEntry(["-c", "main.cpp", "/etc/passwd"]),
      ];
      for (const compdb of unsafeCases) {
        const b = await runBpIngest({ repoRoot: initGitRepo({ "main.cpp": "int main() { return 0; }\n", "compile_commands.json": JSON.stringify(compdb) }) });
        expect(b.codebase.frontends.find((f) => f.language === "cpp")!.facts.scip_run_status).toBe("SCIP_CLANG_FAILED");
        expect(b.codebase.blocks.some((bl) => bl.code === "SCIP_CLANG_FAILED")).toBe(true);
      }
      const okDir = initGitRepo({ "main.cpp": "int main() { return 0; }\n", "compile_commands.json": JSON.stringify([{ directory: ".", file: "main.cpp", command: "clang++ -I /usr/include -c main.cpp" }]) });
      const okBundle = await runBpIngest({ repoRoot: okDir });
      expect(okBundle.codebase.frontends.find((f) => f.language === "cpp")!.facts.scip_run_status).toBe("SCIP_CLANG_OK");
      process.env.PATH = origPath;
      const noScip = await runBpIngest({ repoRoot: okDir });
      expect(okBundle.codebase.closure.closure_complete).toBe(false); expect(okBundle.codebase.closure.closure_hash).toBe(noScip.codebase.closure.closure_hash);
    } finally { process.env.PATH = origPath; }
  }, 60_000);

  test("P1-5: COMPILER_EXACT CALLS & repo->cpp DEPENDS_ON taint on retraction, and retriever propagates repo fail-closed state to verified sub-symbols", async () => {
    const b1 = await runBpIngest({ repoRoot: initGitRepo({ "defs.hpp": "struct Box { int v; };\n", "app.cpp": '#include "defs.hpp"\nint leaf(int x) { return x + 1; }\nint caller(int x) { return leaf(x); }\n' }), overlayUrl: OVERLAY_URL, factUrl: FACT_URL });
    const leafNode = b1.codebase.graph.nodes.find((n) => n.symbol_name === "leaf")!, callerNode = b1.codebase.graph.nodes.find((n) => n.symbol_name === "caller")!;
    const overlay = new PgOverlayStore({ connectionUrl: OVERLAY_URL }), factIdx = new PgFactIndex(FACT_URL), retriever = new PgQueryRetriever(overlay, factIdx);
    try {
      await overlay.retractError(leafNode.logical_node_id, "test-p1-5");
      expect((await overlay.getNode(leafNode.logical_node_id))?.state).toBe("RETRACTED_NO_REPLACEMENT");
      expect((await overlay.getNode(callerNode.logical_node_id))?.state).toBe("TAINTED_PENDING_REVERIFY");
      expect((await overlay.getNode(`repo:${b1.repo.repo_id}`))?.state).toBe("TAINTED_PENDING_REVERIFY");

      const b2 = await runBpIngest({ repoRoot: initGitRepo({ "mod.cpp": "int ping(int n);\nint pong(int n) { return n > 0 ? ping(n - 1) : 0; }\nint ping(int n) { return n > 0 ? pong(n - 1) : 0; }\nint healthy(int x) { return x * 2; }\n" }), overlayUrl: OVERLAY_URL, factUrl: FACT_URL });
      const ping = b2.codebase.graph.nodes.find((n) => n.symbol_name === "ping")!, pong = b2.codebase.graph.nodes.find((n) => n.symbol_name === "pong")!, healthy = b2.codebase.graph.nodes.find((n) => n.symbol_name === "healthy")!;
      await overlay.retractError(ping.logical_node_id, "test-p1-5");
      expect((await overlay.getNode(pong.logical_node_id))?.state).toBe("TAINTED_PENDING_REVERIFY");
      await overlay.retractError(`repo:${b2.repo.repo_id}`, "test-p1-5");
      const resolved = await retriever.resolveOverlayNode(healthy.logical_node_id);
      expect(resolved?.state).toBe("RETRACTED_NO_REPLACEMENT"); expect(resolved?.verdict).toBe("RETRACTED"); expect(resolved?.is_confirmed).toBe(false);
      const sr = await retriever.search("healthy");
      expect("hits" in sr && sr.hits.some((h) => h.node_id === healthy.logical_node_id)).toBe(false);
    } finally { await overlay.close(); await factIdx.close(); }
  }, 60_000);

  test("P1-6: CPP_PARTIAL_EXTRACTION emitted on failed TU or maxClangFiles cap, and test-impact escalates on partial/frontend blocks (excluding typescript:scip)", async () => {
    expect((await runBpIngest({ repoRoot: initGitRepo({ "broken.cpp": "int bad_syntax( { return ;\n" }) })).codebase.blocks.some((b) => b.code === "CPP_PARTIAL_EXTRACTION")).toBe(true);
    expect((await runBpIngest({ repoRoot: initGitRepo({ "a.cpp": "int fa() { return 1; }\n", "b.cpp": "int fb() { return 2; }\n" }), codebaseOpts: { maxClangFiles: 1 } })).codebase.blocks.some((b) => b.code === "CPP_PARTIAL_EXTRACTION")).toBe(true);
    const tsBundle = await runBpIngest({ repoRoot: initGitRepo({ "src/calc.ts": "export function add(a: number, b: number) { return a + b; }\n", "tests/calc.test.ts": 'import { add } from "../src/calc";\nadd(1, 2);\n' }) });
    expect(planImpactedTests(["src/calc.ts"], tsBundle.codebase.graph, { repo: tsBundle.repo, blocks: [{ code: "FRONTEND_MISSING", scope: "typescript:scip" }] }).full_suite_required).toBe(false);
    for (const blk of [{ code: "CPP_PARTIAL_EXTRACTION", scope: "cpp" }, { code: "FRONTEND_FAILED", scope: "typescript" }, { code: "FRONTEND_TIMEOUT", scope: "go" }, { code: "FRONTEND_MISSING", scope: "cpp" }]) {
      const p = planImpactedTests([blk.code.startsWith("FRONTEND_") ? ({ typescript: "src/calc.ts", go: "src/calc.go", cpp: "src/calc.cpp" } as Record<string, string>)[blk.scope]! : "src/calc.ts"], tsBundle.codebase.graph, { repo: tsBundle.repo, blocks: [blk] });
      expect(p.full_suite_required).toBe(true); expect(p.fallback_reasons).toContain(blk.code);
    }
  }, 60_000);

  test("P1-7: extractFromAst reports truncated:true when node cap exceeded, and runScipClang fails closed on missing/0-byte index.scip", async () => {
    const ast = { kind: "TranslationUnitDecl", inner: [{ kind: "FunctionDecl", name: "f1" }, { kind: "FunctionDecl", name: "f2" }, { kind: "FunctionDecl", name: "f3" }] };
    expect(extractFromAst(ast, "a.cpp", "/tmp", 2).truncated).toBe(true); expect(extractFromAst(ast, "a.cpp", "/tmp", 100).truncated).toBe(false);
    const workDir = mkTmp(), compdbPath = join(workDir, "compile_commands.json"); writeFileSync(compdbPath, "[]\n");
    for (const [script, outName] of [
      ["#!/bin/sh\nexit 0\n", "missing.scip"],
      ['#!/bin/sh\nfor a in "$@"; do case "$a" in --index-output-path=*) : > "${a#--index-output-path=}" ;; esac; done\nexit 0\n', "empty.scip"],
      ['#!/bin/sh\nfor a in "$@"; do case "$a" in --index-output-path=*) ln -s /etc/hosts "${a#--index-output-path=}" ;; esac; done\nexit 0\n', "sym.scip"],
    ] as const) {
      const bin = mkTmp(), s = join(bin, "scip-clang"); writeFileSync(s, script); chmodSync(s, 0o755);
      const r = await runScipClang(workDir, compdbPath, bin, 5_000, join(workDir, outName));
      expect(r.status).toBe("SCIP_CLANG_FAILED"); expect(r.precision_tier).toBe("LEXICAL_CANDIDATE");
    }
  });
});
