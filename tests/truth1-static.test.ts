import { afterAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { evaluateNonPassReceipt } from "../packages/shared/src/receipt-policy.ts";
import {
  CLOSURE_HASH_FIELDS,
  classifyStaleness,
  computeClosureHash,
  normalizeArgv,
  type ClosureInput,
} from "../forge/truth1-static/closure-hash.ts";
import {
  CACHE_LINE_TARGETS,
  detectScipClang,
  extractWithClang,
  headerOrderSignature,
  quarantineLexicalEdges,
  runScipClang,
  stripPch,
  writePchDisabledCompileCommands,
  type CompileCommand,
} from "../forge/truth1-static/scip-clang-adapter.ts";
import { ALL_SEAM_KINDS, extractSeams } from "../forge/truth1-static/seam-extractor.ts";

const tmp = mkdtempSync(join(tmpdir(), "bp-truth1-"));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

function base(): ClosureInput {
  return {
    argv: ["-std=c++23", "-DFOO=1", "-I", "inc", "-isystem", "/sys/inc", "-fno-exceptions", "-include", "pre.h", "@flags.rsp", "-c", "a.cpp", "-o", "a.o"],
    responseFiles: { "flags.rsp": "-DBAR=2 -fPIC" },
    transitiveFiles: { "a.cpp": '#include "a.h"\nint main(){}\n', "a.h": "#pragma once\nint x;\n", "pre.h": "// pre\n" },
    compilerDigest: "cc-1",
    sysrootDigest: "sr-1",
    targetTriple: "arm64-apple-darwin",
    indexerVersion: "idx-1",
    linkerDigest: "ld-1",
    scopedDepClosureDigest: "dep-1",
    scopedCodegenDigest: "gen-1",
    scopedEnvHash: "env-1",
  };
}

describe("closure hash", () => {
  const ref = computeClosureHash(base());

  test("covers every required field and is deterministic", () => {
    expect(Object.keys(ref.fields).sort()).toEqual([...CLOSURE_HASH_FIELDS].sort());
    expect(ref.closure_complete).toBe(true);
    expect(computeClosureHash(base()).closure_hash).toBe(ref.closure_hash);
    expect(ref.fields.forced_includes).toEqual(["pre.h"]);
    expect(ref.fields.normalized_argv).toEqual([
      "-std=c++23", "-DFOO=1", "-Iinc", "-isystem/sys/inc", "-fno-exceptions", "-includepre.h", "-DBAR=2", "-fPIC",
    ]);
  });

  const mutations: Array<[string, (i: ClosureInput) => ClosureInput]> = [
    ["compiler_digest", (i) => ({ ...i, compilerDigest: "cc-2" })],
    ["sysroot_digest", (i) => ({ ...i, sysrootDigest: "sr-2" })],
    ["target_triple", (i) => ({ ...i, targetTriple: "aarch64-linux-gnu" })],
    ["indexer_version", (i) => ({ ...i, indexerVersion: "idx-2" })],
    ["linker_digest", (i) => ({ ...i, linkerDigest: "ld-2" })],
    ["scoped_dep_closure_digest", (i) => ({ ...i, scopedDepClosureDigest: "dep-2" })],
    ["scoped_codegen_digest", (i) => ({ ...i, scopedCodegenDigest: "gen-2" })],
    ["scoped_env_hash", (i) => ({ ...i, scopedEnvHash: "env-2" })],
    ["-D flag", (i) => ({ ...i, argv: i.argv.map((a) => (a === "-DFOO=1" ? "-DFOO=2" : a)) })],
    ["-I flag", (i) => ({ ...i, argv: i.argv.map((a) => (a === "inc" ? "inc2" : a)) })],
    ["-isystem flag", (i) => ({ ...i, argv: i.argv.map((a) => (a === "/sys/inc" ? "/sys/inc2" : a)) })],
    ["-std= flag", (i) => ({ ...i, argv: i.argv.map((a) => (a === "-std=c++23" ? "-std=c++20" : a)) })],
    ["-f* flag", (i) => ({ ...i, argv: [...i.argv, "-fno-rtti"] })],
    ["@file content", (i) => ({ ...i, responseFiles: { "flags.rsp": "-DBAR=3 -fPIC" } })],
    ["-include forced include", (i) => ({ ...i, argv: i.argv.map((a) => (a === "pre.h" ? "pre2.h" : a)) })],
    ["transitive header content", (i) => ({ ...i, transitiveFiles: { ...i.transitiveFiles, "a.h": "#pragma once\nint y;\n" } })],
    ["transitive file added", (i) => ({ ...i, transitiveFiles: { ...i.transitiveFiles, "b.h": "int z;\n" } })],
  ];
  for (const [name, mut] of mutations) {
    test(`changes on single-field change: ${name}`, () => {
      expect(computeClosureHash(mut(base())).closure_hash).not.toBe(ref.closure_hash);
    });
  }

  test("stable on irrelevant argv (-o/-c/-W/-g) and unrelated repo files; changes on -O* and -Wl,*", () => {
    const i = base();
    const same = computeClosureHash({ ...i, argv: [...i.argv, "-Wall", "-Wextra", "-g"] });
    expect(same.closure_hash).toBe(ref.closure_hash);
    // -O* defines __OPTIMIZE__ / activates _FORTIFY_SOURCE and -Wl,* affects symbol visibility (W3E-02)
    expect(computeClosureHash({ ...i, argv: [...i.argv, "-O2"] }).closure_hash).not.toBe(ref.closure_hash);
    expect(computeClosureHash({ ...i, argv: [...i.argv, "-Wl,-Bsymbolic"] }).closure_hash).not.toBe(ref.closure_hash);
    // unrelated file is not part of transitiveFiles -> hash unchanged, tier REPO_MOVED_CLOSURE_CLEAN
    const tier = classifyStaleness(
      { closure_hash: ref.closure_hash, git_commit_sha: "c1" },
      { closure_hash: same.closure_hash, git_commit_sha: "c2", closure_complete: same.closure_complete, symbol_present: true },
    );
    expect(tier).toBe("REPO_MOVED_CLOSURE_CLEAN");
  });

  test("split and joined flag forms normalize identically", () => {
    expect(normalizeArgv(["-D", "X=1", "-I", "d"]).normalized_argv).toEqual(normalizeArgv(["-DX=1", "-Id"]).normalized_argv);
  });

  test("macro #include fails closed", () => {
    const i = base();
    const r = computeClosureHash({ ...i, transitiveFiles: { ...i.transitiveFiles, "a.cpp": "#define H \"x.h\"\n#include H\n" } });
    expect(r.closure_complete).toBe(false);
    expect(r.trust_state).toBe("CLOSURE_INCOMPLETE_UNVERIFIED");
    expect(r.incomplete.some((f) => f.reason === "MACRO_INCLUDE")).toBe(true);
    const tier = classifyStaleness(
      { closure_hash: r.closure_hash, git_commit_sha: "c1" },
      { closure_hash: r.closure_hash, git_commit_sha: "c2", closure_complete: r.closure_complete, symbol_present: true },
    );
    expect(tier).toBe("CLOSURE_INCOMPLETE_UNVERIFIED");
  });

  for (const [name, code, reason] of [
    ["dlopen", 'void f(){ void* h = dlopen("libx.so", RTLD_NOW); }', "DLOPEN"],
    ["dlsym", "void f(void* h){ dlsym(h, name); }", "DLSYM"],
    ["LoadLibrary", 'void f(){ LoadLibraryA("x.dll"); }', "LOADLIBRARY"],
  ] as const) {
    test(`${name} fails closed`, () => {
      const i = base();
      const r = computeClosureHash({ ...i, transitiveFiles: { ...i.transitiveFiles, "a.cpp": code } });
      expect(r.incomplete.map((f) => f.reason)).toContain(reason);
      expect(r.trust_state).toBe("CLOSURE_INCOMPLETE_UNVERIFIED");
      expect(evaluateNonPassReceipt(r.trust_state!).action).toBe("BLOCK");
    });
  }

  test("commented-out / string dlopen and normal includes do not trip the oracle", () => {
    const i = base();
    const r = computeClosureHash({
      ...i,
      transitiveFiles: { ...i.transitiveFiles, "a.cpp": '// dlopen("x")\nconst char* s = "dlopen(";\n#include <vector>\n#include "a.h"\n' },
    });
    expect(r.closure_complete).toBe(true);
  });

  test("missing response file fails closed", () => {
    const r = computeClosureHash({ ...base(), responseFiles: {} });
    expect(r.trust_state).toBe("CLOSURE_INCOMPLETE_UNVERIFIED");
  });

  test("staleness tiers", () => {
    const s = { closure_hash: "h1", git_commit_sha: "c1" };
    const cur = { closure_hash: "h1", git_commit_sha: "c1", closure_complete: true, symbol_present: true };
    expect(classifyStaleness(s, cur)).toBe("EXACT_MATCH");
    expect(classifyStaleness(s, { ...cur, git_commit_sha: "c2" })).toBe("REPO_MOVED_CLOSURE_CLEAN");
    expect(classifyStaleness(s, { ...cur, closure_hash: "h2" })).toBe("CLOSURE_CHANGED_STALE");
    expect(classifyStaleness(s, { ...cur, symbol_present: false })).toBe("SYMBOL_MISSING");
    expect(classifyStaleness(s, { ...cur, closure_complete: false })).toBe("CLOSURE_INCOMPLETE_UNVERIFIED");
    expect(classifyStaleness({ ...s, closure_complete: false }, { ...cur, git_commit_sha: "c2" })).toBe("CLOSURE_INCOMPLETE_UNVERIFIED");
    expect(classifyStaleness(s, { ...cur, closure_hash: null })).toBe("CLOSURE_INCOMPLETE_UNVERIFIED");
  });
});

describe("PCH-disabled compile_commands preset", () => {
  const root = "/proj";
  const entry: CompileCommand = {
    directory: "/proj/build",
    file: "../src/a.cpp",
    arguments: [
      "clang++", "-std=c++23", "-I", "../inc", "-include-pch", "build/all.pch", "-Winvalid-pch",
      "-isystem", "/sys", "-x", "c++-header", "-include", "../inc/pre.h", "-c", "../src/a.cpp",
    ],
  };

  test("strips PCH flags, keeps header order, moves directory to project root", () => {
    const { entries, report } = stripPch([entry], { projectRoot: root });
    const args = entries[0]!.arguments!;
    expect(args).not.toContain("-include-pch");
    expect(args).not.toContain("build/all.pch");
    expect(args).not.toContain("-Winvalid-pch");
    expect(args.join(" ")).not.toContain("c++-header");
    expect(entries[0]!.directory).toBe(root);
    expect(entries[0]!.file).toBe("/proj/src/a.cpp");
    expect(report.header_order_preserved).toBe(true);
    expect(report.directory_is_project_root).toBe(true);
    expect(report.removed_flags).toEqual(["-Winvalid-pch", "-include-pch", "-x c++-header"]);
    expect(headerOrderSignature(args)).toEqual(["-I /proj/inc", "-isystem /sys", "-include /proj/inc/pre.h"]);
  });

  test("replaces PCH with its source header in the same position", () => {
    const { entries, report } = stripPch([entry], { projectRoot: root, pchSourceHeaders: { "build/all.pch": "inc/all.h" } });
    expect(headerOrderSignature(entries[0]!.arguments!)).toEqual([
      "-I /proj/inc", "-include /proj/build/inc/all.h", "-isystem /sys", "-include /proj/inc/pre.h",
    ]);
    expect(report.replaced_pch_with_header).toEqual(["build/all.pch"]);
    expect(report.header_order_preserved).toBe(true);
  });

  test("handles `command` string entries and writes the preset file", () => {
    const cmd: CompileCommand = { directory: "/proj", file: "a.cpp", command: "clang++ -include-pch x.pch -I inc -c a.cpp" };
    const { path, report } = writePchDisabledCompileCommands([cmd], { projectRoot: root, outDir: tmp });
    const written = JSON.parse(readFileSync(path, "utf8")) as CompileCommand[];
    expect(written[0]!.arguments).toEqual(["clang++", "-I", "/proj/inc", "-c", "/proj/a.cpp"]);
    expect(written[0]!.command).toBeUndefined();
    expect(written[0]!.directory).toBe(root);
    expect(report.removed_flags).toEqual(["-include-pch"]);
  });
});

describe("scip-clang adapter fail-closed", () => {
  test("absent binary => SCIP_CLANG_NOT_INSTALLED, never COMPILER_EXACT", async () => {
    const empty = mkdtempSync(join(tmp, "path-"));
    const det = detectScipClang(empty);
    expect(det.status).toBe("SCIP_CLANG_NOT_INSTALLED");
    expect(det.precision_tier).toBe("LEXICAL_CANDIDATE");
    const run = await runScipClang(tmp, join(tmp, "compile_commands.json"), empty);
    expect(run.status).toBe("SCIP_CLANG_NOT_INSTALLED");
    expect(run.precision_tier).toBe("LEXICAL_CANDIDATE");
  });

  test("present binary is detected", () => {
    const dir = mkdtempSync(join(tmp, "path-"));
    writeFileSync(join(dir, "scip-clang"), "#!/bin/sh\nexit 0\n", { mode: 0o755 });
    expect(detectScipClang(dir).status).toBe("SCIP_CLANG_AVAILABLE");
  });

  test("lexical edges are quarantined to LEXICAL_CANDIDATE", () => {
    const out = quarantineLexicalEdges([
      { from: "a", to: "b", precision_tier: "COMPILER_EXACT" },
      { from: "c", to: "d" },
    ]);
    expect(out.every((e) => e.precision_tier === "LEXICAL_CANDIDATE")).toBe(true);
  });
});

describe("real clang++ ABI extractor", () => {
  const src = join(tmp, "abi.cpp");
  writeFileSync(
    join(tmp, "abi.h"),
    "#pragma once\nstruct Hdr { int v; };\n",
  );
  writeFileSync(
    src,
    [
      '#include "abi.h"',
      "#include <cstdint>",
      "struct alignas(64) Q64 { uint64_t head; };",
      "struct alignas(128) Q128 { uint64_t head; };",
      "struct Plain { int a; };",
      "struct Fielded { alignas(64) uint64_t a; alignas(64) uint64_t b; };",
      "int add(int a, int b) { return a + b; }",
      "",
    ].join("\n"),
  );

  test("extracts headers, records, functions and cache-line warnings from live clang", async () => {
    const r = await extractWithClang({ file: src, cwd: tmp, std: "c++23" });
    expect(r.diagnostics).toBe("");
    expect(r.ok).toBe(true);
    expect(r.precision_tier).toBe("COMPILER_EXACT");
    expect(r.clang_version.toLowerCase()).toContain("clang");
    expect(r.transitive_headers.some((h) => h.endsWith("abi.h"))).toBe(true);

    const byName = Object.fromEntries(r.records.map((x) => [x.name, x]));
    expect(byName.Q64!.alignas).toBe(64);
    expect(byName.Q128!.alignas).toBe(128);
    expect(byName.Plain!.effective_alignas).toBeNull();
    expect(byName.Fielded!.effective_alignas).toBe(64);
    expect(byName.Hdr).toBeUndefined(); // header-declared records are not attributed to the TU
    expect(r.functions.map((f) => f.name)).toContain("add");

    const flags = r.cache_line_warnings.map((w) => `${w.record}:${w.target}:${w.flag}`);
    expect(flags).toContain("Q64:M4:CACHE_LINE_UNDERALIGNED_64_LT_128");
    expect(flags).toContain("Fielded:M4:CACHE_LINE_UNDERALIGNED_64_LT_128");
    expect(flags.some((f) => f.startsWith("Q64:GB10"))).toBe(false); // 64 B satisfies GB10
    expect(flags.some((f) => f.startsWith("Q128:"))).toBe(false); // 128 satisfies both
    expect(r.cache_line_warnings.every((w) => w.risk === "abi_break")).toBe(true);
    expect(CACHE_LINE_TARGETS).toEqual({ M4: 128, GB10: 64 });
  });

  test("broken TU is not reported as COMPILER_EXACT", async () => {
    const bad = join(tmp, "bad.cpp");
    writeFileSync(bad, "struct S { int a;\n");
    const r = await extractWithClang({ file: bad, cwd: tmp });
    expect(r.ok).toBe(false);
    expect(r.precision_tier).toBe("LEXICAL_CANDIDATE");
  });
});

describe("seam extractor", () => {
  const files = [
    { path: "api/openapi.yaml", content: "openapi: 3.1.0\ninfo:\n  title: x\n" },
    { path: "proto/svc.proto", content: 'syntax = "proto3";\nservice Wal {\n  rpc Append (Req) returns (Res);\n}\n' },
    { path: "schema.graphql", content: "type Query {\n  me: User\n}\n" },
    { path: "db/001.sql", content: "CREATE TABLE IF NOT EXISTS public.orders (id int);\n" },
    { path: "ffi/wal.cpp", content: 'extern "C" int wal_open(const char*);\nPYBIND11_MODULE(wal, m) {}\nnapi_value Init(napi_env e){ napi_create_function(e,0,0,0,0,0); }\n' },
    { path: "schemas/a.schema.json", content: '{ "$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object" }' },
    { path: "srv/app.ts", content: "app.get('/health', h);\nres.setHeader('Content-Type', 'text/event-stream');\n" },
    { path: "srv/db.ts", content: "const u = base + '/rest/v1/orders?select=*';\n" },
    { path: "srv/aws.ts", content: "import { PutEventsCommand } from '@aws-sdk/client-eventbridge';\nconst c = new DynamoDBClient({});\n" },
    { path: "srv/cfg.ts", content: "const k = process.env.API_KEY;\nconst h = std::getenv(\"HOME\");\n" },
  ];

  test("finds all 10 seam types, with no dynamic findings on clean input", () => {
    const r = extractSeams(files);
    expect([...r.kinds_found].sort()).toEqual([...ALL_SEAM_KINDS].sort());
    expect(r.dynamic).toEqual([]);
    expect(r.receipt_state).toBeNull();
    expect(r.seams.find((s) => s.kind === "ENV_VAR" && s.name === "API_KEY")).toBeDefined();
    expect(r.seams.find((s) => s.kind === "HTTP_SSE" && s.name === "/health")).toBeDefined();
    expect(r.seams.find((s) => s.kind === "OPENAPI")!.precision_tier).toBe("SCHEMA_VERIFIED");
  });

  const dyn: Array<[string, string, string]> = [
    ["dynamic process.env[key]", "const v = process.env[key];\n", "DYNAMIC_ENV_KEY"],
    ["computed route app[method](", "app[method]('/x', h);\n", "COMPUTED_ROUTE"],
    ["dynamic template URL route", "app.get(`/u/${id}`, h);\n", "DYNAMIC_TEMPLATE_URL"],
    ["dynamic template fetch", "await fetch(`${base}/v1/x`);\n", "DYNAMIC_TEMPLATE_URL"],
    ["dlopen", 'void* h = dlopen("libx.so", 0);\n', "DLOPEN"],
    ["UFUNCTION", "UFUNCTION(BlueprintCallable) void Fire();\n", "REFLECTION_MACRO"],
    ["UPROPERTY", "UPROPERTY(EditAnywhere) int X;\n", "REFLECTION_MACRO"],
    ["UCLASS", "UCLASS() class AFoo {};\n", "REFLECTION_MACRO"],
    ["macro-constructed binding", "#define BIND(n) m.def(#n, &n##_impl)\n", "MACRO_CONSTRUCTED_BINDING"],
    ["dynamic getenv", "const char* v = getenv(name);\n", "DYNAMIC_ENV_KEY"],
  ];
  for (const [name, code, reason] of dyn) {
    test(`flags SEAM_COVERAGE_INCOMPLETE: ${name}`, () => {
      const r = extractSeams([...files, { path: "x/dyn.ts", content: code }]);
      expect(r.receipt_state).toBe("SEAM_COVERAGE_INCOMPLETE");
      expect(r.dynamic.map((d) => d.reason)).toContain(reason as never);
      expect(evaluateNonPassReceipt(r.receipt_state!).action).toBe("BLOCK");
    });
  }

  test("static literal keys and commented-out dynamic code do not trip the oracle", () => {
    const r = extractSeams([
      { path: "ok.ts", content: "// process.env[key]\nconst a = process.env['LITERAL'];\n/* app[method]( */\n" },
    ]);
    expect(r.receipt_state).toBeNull();
    expect(r.seams.some((s) => s.kind === "ENV_VAR" && s.name === "LITERAL")).toBe(true);
  });

  test("critic regressions: lexer handles C++ digit separators, raw strings, JS template literals, multiline dlopen, extern C macros, Bun.env, .cu/.py", async () => {
    const digitSep = computeClosureHash({
      argv: ["-std=c++23"],
      transitiveFiles: { "a.cpp": "int n = 1'000; void* h = dlopen(\"x.so\", 0);\n" },
      compilerDigest: "c",
      sysrootDigest: "s",
      targetTriple: "t",
      indexerVersion: "v",
      linkerDigest: "l",
      scopedDepClosureDigest: "d",
      scopedCodegenDigest: "g",
      scopedEnvHash: "e",
    });
    expect(digitSep.closure_complete).toBe(false);
    expect(digitSep.incomplete.map((x) => x.reason)).toContain("DLOPEN");

    const rawStr = computeClosureHash({
      argv: ["-std=c++23"],
      transitiveFiles: { "a.cpp": 'const char* s = R"(\n/*\n)";\n#include MACRO_H\nvoid* h = dlmopen(0, "x.so", 0);\n' },
      compilerDigest: "c",
      sysrootDigest: "s",
      targetTriple: "t",
      indexerVersion: "v",
      linkerDigest: "l",
      scopedDepClosureDigest: "d",
      scopedCodegenDigest: "g",
      scopedEnvHash: "e",
    });
    expect(rawStr.closure_complete).toBe(false);
    expect(rawStr.incomplete.map((x) => x.reason)).toContain("MACRO_INCLUDE");
    expect(rawStr.incomplete.map((x) => x.reason)).toContain("DLOPEN");

    const multiline = computeClosureHash({
      argv: ["-std=c++23"],
      transitiveFiles: { "a.cpp": 'void* h = dlopen\n("x.so", 0);\n' },
      compilerDigest: "c",
      sysrootDigest: "s",
      targetTriple: "t",
      indexerVersion: "v",
      linkerDigest: "l",
      scopedDepClosureDigest: "d",
      scopedCodegenDigest: "g",
      scopedEnvHash: "e",
    });
    expect(multiline.closure_complete).toBe(false);

    // ABI flags change closure hash; -include-pch fails closed; @toString doesn't crash!
    const abiA = computeClosureHash({
      argv: ["-stdlib=libc++", "-mcpu=apple-m4"],
      transitiveFiles: { "a.cpp": "int f() { return 1; }\n" },
      compilerDigest: "c",
      sysrootDigest: "s",
      targetTriple: "t",
      indexerVersion: "v",
      linkerDigest: "l",
      scopedDepClosureDigest: "d",
      scopedCodegenDigest: "g",
      scopedEnvHash: "e",
    });
    const abiB = computeClosureHash({
      argv: ["-stdlib=libstdc++", "-mcpu=neoverse-v2"],
      transitiveFiles: { "a.cpp": "int f() { return 1; }\n" },
      compilerDigest: "c",
      sysrootDigest: "s",
      targetTriple: "t",
      indexerVersion: "v",
      linkerDigest: "l",
      scopedDepClosureDigest: "d",
      scopedCodegenDigest: "g",
      scopedEnvHash: "e",
    });
    expect(abiA.closure_hash).not.toBe(abiB.closure_hash);

    const pchBad = computeClosureHash({
      argv: ["-include-pch", "all.pch", "@toString"],
      responseFiles: {},
      transitiveFiles: { "a.cpp": "int f() { return 1; }\n" },
      compilerDigest: "c",
      sysrootDigest: "s",
      targetTriple: "t",
      indexerVersion: "v",
      linkerDigest: "l",
      scopedDepClosureDigest: "d",
      scopedCodegenDigest: "g",
      scopedEnvHash: "e",
    });
    expect(pchBad.closure_complete).toBe(false);
    expect(pchBad.incomplete.map((x) => x.reason)).toContain("PCH_FLAG_UNSUPPORTED");
    expect(pchBad.incomplete.map((x) => x.reason)).toContain("MISSING_RESPONSE_FILE");

    // Seam extractor: template literal with /*, extern "C" macro, Bun.env[k], casted getenv, .cu file
    const dynChecks = extractSeams([
      { path: "a.ts", content: "const m = `/*\n`;\napp[method]('/admin', h);\nconst b = Bun.env[dyn];\n" },
      { path: "b.cpp", content: '#define WRAP_API(fn) extern "C" int api_##fn()\nconst char* p = getenv((const char*)k);\n' },
      { path: "k.cu", content: 'void* h = dlopen("libcuda.so", 0);\n' },
    ]);
    expect(dynChecks.receipt_state).toBe("SEAM_COVERAGE_INCOMPLETE");
    expect(dynChecks.dynamic.map((d) => d.reason)).toContain("COMPUTED_ROUTE");
    expect(dynChecks.dynamic.map((d) => d.reason)).toContain("DYNAMIC_ENV_KEY");
    expect(dynChecks.dynamic.map((d) => d.reason)).toContain("MACRO_CONSTRUCTED_BINDING");
    expect(dynChecks.dynamic.map((d) => d.reason)).toContain("DLOPEN");

    // stripPch rebases relative paths and recursively expands/validates in-repo @rsp files inline (zero raw @ pass-through!)
    const rspProj = mkdtempSync(join(tmpdir(), "bp-rsp-proj-"));
    try {
      mkdirSync(join(rspProj, "build"), { recursive: true });
      writeFileSync(join(rspProj, "build/includes.rsp"), "-I ../extra_inc -DEXTRA=1\n");
      const rebased = stripPch(
        [
          {
            directory: join(rspProj, "build"),
            file: "../src/a.cpp",
            arguments: ["clang++", "-include-pch", "all.pch", "-include../inc/pre.h", "@includes.rsp", "--sysroot=../sdk", "-c", "../src/a.cpp"],
          },
        ],
        { projectRoot: rspProj, pchSourceHeaders: { "all.pch": "../inc/pch.h" } },
      );
      expect(rebased.report.header_order_preserved).toBe(true);
      expect(rebased.report.problems).toEqual([]);
      const outArgs = rebased.entries[0]!.arguments!;
      expect(outArgs).toContain(join(rspProj, "inc/pre.h"));
      expect(outArgs).toContain(join(rspProj, "extra_inc"));
      expect(outArgs).toContain("-DEXTRA=1");
      expect(outArgs.some((a) => a.startsWith("@"))).toBe(false);
      expect(outArgs).toContain(`--sysroot=${join(rspProj, "sdk")}`);
      expect(outArgs).toContain(join(rspProj, "src/a.cpp"));
    } finally {
      rmSync(rspProj, { recursive: true, force: true });
    }

    // extractWithClang blocks disallowed binaries & unsafe host path #include
    const badBin = await extractWithClang({ file: "a.cpp", clang: "/bin/sh" });
    expect(badBin.ok).toBe(false);
    expect(badBin.isolation_tier).toBe("HOST_CONFINED");
    expect(badBin.diagnostics).toContain("DISALLOWED_COMPILER_BINARY");
  });

  test("critic regression: live clang++ preserves macro-defined structs and takes max() across multiple alignas", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bp-clang-crit-"));
    try {
      const f = join(dir, "macro_align.cpp");
      writeFileSync(
        f,
        '#include <cstdint>\n#define DEF_S(N) struct alignas(64) N { uint64_t x; };\nDEF_S(FromMacro)\nstruct alignas(128) alignas(64) Multi { uint64_t a; };\n',
      );
      const res = await extractWithClang({ file: f, cwd: dir, projectRoot: dir });
      expect(res.ok).toBe(true);
      expect(res.isolation_tier).toBe("HOST_CONFINED");
      const fromMacro = res.records.find((r) => r.name === "FromMacro");
      const multi = res.records.find((r) => r.name === "Multi");
      expect(fromMacro?.effective_alignas).toBe(64);
      expect(multi?.effective_alignas).toBe(128);
      expect(res.cache_line_warnings.some((w) => w.record === "FromMacro")).toBe(true);
      expect(res.cache_line_warnings.some((w) => w.record === "Multi")).toBe(false);

      // Unsafe #include "/etc/passwd" fails closed before invoking clang!
      const badFile = join(dir, "escape.cpp");
      writeFileSync(badFile, '#include "/etc/passwd"\n');
      const blocked = await extractWithClang({ file: badFile, cwd: dir, projectRoot: dir });
      expect(blocked.ok).toBe(false);
      expect(blocked.diagnostics).toContain("UNSAFE_INCLUDE_OR_EMBED");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
