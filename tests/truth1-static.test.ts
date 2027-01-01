import { afterAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { evaluateNonPassReceipt } from "../packages/shared/src/receipt-policy.ts";
import { CLOSURE_HASH_FIELDS, classifyStaleness, computeClosureHash, normalizeArgv, type ClosureInput } from "../packages/forge/truth1-static/closure-hash.ts";
import {
  CACHE_LINE_TARGETS, detectScipClang, extractWithClang, headerOrderSignature,
  quarantineLexicalEdges, runScipClang, stripPch, writePchDisabledCompileCommands, type CompileCommand,
} from "../packages/forge/truth1-static/scip-clang-adapter.ts";
import { ALL_SEAM_KINDS, extractSeams } from "../packages/forge/truth1-static/seam-extractor.ts";

const tmp = mkdtempSync(join(tmpdir(), "bp-truth1-"));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));
const expectProps = (o: object, want: Record<string, unknown>) => {
  for (const [k, v] of Object.entries(want)) expect((o as Record<string, unknown>)[k], k).toEqual(v);
};
const base = (): ClosureInput => ({
  argv: ["-std=c++23", "-DFOO=1", "-I", "inc", "-isystem", "/sys/inc", "-fno-exceptions", "-include", "pre.h", "@flags.rsp", "-c", "a.cpp", "-o", "a.o"],
  responseFiles: { "flags.rsp": "-DBAR=2 -fPIC" },
  transitiveFiles: { "a.cpp": '#include "a.h"\nint main(){}\n', "a.h": "#pragma once\nint x;\n", "pre.h": "// pre\n" },
  compilerDigest: "cc-1", sysrootDigest: "sr-1", targetTriple: "arm64-apple-darwin", indexerVersion: "idx-1",
  linkerDigest: "ld-1", scopedDepClosureDigest: "dep-1", scopedCodegenDigest: "gen-1", scopedEnvHash: "env-1",
});
const cHash = (argv: string[], transitiveFiles: Record<string, string>, responseFiles?: Record<string, string>) => computeClosureHash({
  argv, transitiveFiles, ...(responseFiles ? { responseFiles } : {}),
  compilerDigest: "c", sysrootDigest: "s", targetTriple: "t", indexerVersion: "v",
  linkerDigest: "l", scopedDepClosureDigest: "d", scopedCodegenDigest: "g", scopedEnvHash: "e",
});

describe("closure hash", () => {
  const ref = computeClosureHash(base());
  test("covers every required field and is deterministic", () => {
    expect(Object.keys(ref.fields).sort()).toEqual([...CLOSURE_HASH_FIELDS].sort());
    expect(ref.closure_complete).toBe(true);
    expect(computeClosureHash(base()).closure_hash).toBe(ref.closure_hash);
    expectProps(ref.fields, { forced_includes: ["pre.h"], normalized_argv: ["-std=c++23", "-DFOO=1", "-Iinc", "-isystem/sys/inc", "-fno-exceptions", "-includepre.h", "-DBAR=2", "-fPIC"] });
  });
  const swapArg = (from: string, to: string) => (i: ClosureInput) => ({ ...i, argv: i.argv.map((a) => (a === from ? to : a)) });
  const muts: Array<[string, Partial<ClosureInput> | ((i: ClosureInput) => ClosureInput)]> = [
    ["compiler_digest", { compilerDigest: "cc-2" }], ["sysroot_digest", { sysrootDigest: "sr-2" }], ["target_triple", { targetTriple: "aarch64-linux-gnu" }],
    ["indexer_version", { indexerVersion: "idx-2" }], ["linker_digest", { linkerDigest: "ld-2" }], ["scoped_dep_closure_digest", { scopedDepClosureDigest: "dep-2" }],
    ["scoped_codegen_digest", { scopedCodegenDigest: "gen-2" }], ["scoped_env_hash", { scopedEnvHash: "env-2" }], ["@file content", { responseFiles: { "flags.rsp": "-DBAR=3 -fPIC" } }],
    ["-D flag", swapArg("-DFOO=1", "-DFOO=2")], ["-I flag", swapArg("inc", "inc2")], ["-isystem flag", swapArg("/sys/inc", "/sys/inc2")],
    ["-std= flag", swapArg("-std=c++23", "-std=c++20")], ["-include forced include", swapArg("pre.h", "pre2.h")], ["-f* flag", (i) => ({ ...i, argv: [...i.argv, "-fno-rtti"] })],
    ["transitive header content", (i) => ({ ...i, transitiveFiles: { ...i.transitiveFiles, "a.h": "#pragma once\nint y;\n" } })],
    ["transitive file added", (i) => ({ ...i, transitiveFiles: { ...i.transitiveFiles, "b.h": "int z;\n" } })],
  ];
  for (const [name, m] of muts) test(`changes on single-field change: ${name}`, () => expect(computeClosureHash(typeof m === "function" ? m(base()) : { ...base(), ...m }).closure_hash).not.toBe(ref.closure_hash));
  test("stable on irrelevant argv (-o/-c/-W/-g) and unrelated repo files; changes on -O* and -Wl,*", () => {
    const i = base(), same = computeClosureHash({ ...i, argv: [...i.argv, "-Wall", "-Wextra", "-g"] });
    expect(same.closure_hash).toBe(ref.closure_hash);
    for (const fl of ["-O2", "-Wl,-Bsymbolic"]) expect(computeClosureHash({ ...i, argv: [...i.argv, fl] }).closure_hash).not.toBe(ref.closure_hash);
    expect(classifyStaleness({ closure_hash: ref.closure_hash, git_commit_sha: "c1" }, { closure_hash: same.closure_hash, git_commit_sha: "c2", closure_complete: same.closure_complete, symbol_present: true })).toBe("REPO_MOVED_CLOSURE_CLEAN");
  });
  test("split and joined flag forms normalize identically", () => expect(normalizeArgv(["-D", "X=1", "-I", "d"]).normalized_argv).toEqual(normalizeArgv(["-DX=1", "-Id"]).normalized_argv));
  test("macro #include fails closed", () => {
    const i = base(), r = computeClosureHash({ ...i, transitiveFiles: { ...i.transitiveFiles, "a.cpp": '#define H "x.h"\n#include H\n' } });
    expectProps(r, { closure_complete: false, trust_state: "CLOSURE_INCOMPLETE_UNVERIFIED" });
    expect(r.incomplete.some((f) => f.reason === "MACRO_INCLUDE")).toBe(true);
    expect(classifyStaleness({ closure_hash: r.closure_hash, git_commit_sha: "c1" }, { closure_hash: r.closure_hash, git_commit_sha: "c2", closure_complete: r.closure_complete, symbol_present: true })).toBe("CLOSURE_INCOMPLETE_UNVERIFIED");
  });
  for (const [name, code, reason] of [
    ["dlopen", 'void f(){ void* h = dlopen("libx.so", RTLD_NOW); }', "DLOPEN"],
    ["dlsym", "void f(void* h){ dlsym(h, name); }", "DLSYM"], ["LoadLibrary", 'void f(){ LoadLibraryA("x.dll"); }', "LOADLIBRARY"],
  ] as const) {
    test(`${name} fails closed`, () => {
      const i = base(), r = computeClosureHash({ ...i, transitiveFiles: { ...i.transitiveFiles, "a.cpp": code } });
      expect(r.incomplete.map((f) => f.reason)).toContain(reason); expect(r.trust_state).toBe("CLOSURE_INCOMPLETE_UNVERIFIED"); expect(evaluateNonPassReceipt(r.trust_state!).action).toBe("BLOCK");
    });
  }
  test("commented-out / string dlopen and normal includes do not trip the oracle", () => {
    const i = base();
    expect(computeClosureHash({ ...i, transitiveFiles: { ...i.transitiveFiles, "a.cpp": '// dlopen("x")\nconst char* s = "dlopen(";\n#include <vector>\n#include "a.h"\n' } }).closure_complete).toBe(true);
  });
  test("missing response file fails closed", () => expect(computeClosureHash({ ...base(), responseFiles: {} }).trust_state).toBe("CLOSURE_INCOMPLETE_UNVERIFIED"));
  test("staleness tiers", () => {
    const s = { closure_hash: "h1", git_commit_sha: "c1" }, cur = { closure_hash: "h1", git_commit_sha: "c1", closure_complete: true, symbol_present: true };
    for (const [stored, next, want] of [
      [s, cur, "EXACT_MATCH"], [s, { ...cur, git_commit_sha: "c2" }, "REPO_MOVED_CLOSURE_CLEAN"], [s, { ...cur, closure_hash: "h2" }, "CLOSURE_CHANGED_STALE"],
      [s, { ...cur, symbol_present: false }, "SYMBOL_MISSING"], [s, { ...cur, closure_complete: false }, "CLOSURE_INCOMPLETE_UNVERIFIED"],
      [{ ...s, closure_complete: false }, { ...cur, git_commit_sha: "c2" }, "CLOSURE_INCOMPLETE_UNVERIFIED"], [s, { ...cur, closure_hash: null }, "CLOSURE_INCOMPLETE_UNVERIFIED"],
    ] as const) expect(classifyStaleness(stored, next)).toBe(want);
  });
});

describe("PCH-disabled compile_commands preset", () => {
  const root = "/proj", entry: CompileCommand = {
    directory: "/proj/build", file: "../src/a.cpp",
    arguments: ["clang++", "-std=c++23", "-I", "../inc", "-include-pch", "build/all.pch", "-Winvalid-pch", "-isystem", "/sys", "-x", "c++-header", "-include", "../inc/pre.h", "-c", "../src/a.cpp"],
  };
  test("strips PCH flags, keeps header order, moves directory to project root", () => {
    const { entries, report } = stripPch([entry], { projectRoot: root }), args = entries[0]!.arguments!;
    for (const gone of ["-include-pch", "build/all.pch", "-Winvalid-pch"]) expect(args).not.toContain(gone);
    expect(args.join(" ")).not.toContain("c++-header");
    expectProps(entries[0]!, { directory: root, file: "/proj/src/a.cpp" });
    expectProps(report, { header_order_preserved: true, directory_is_project_root: true, removed_flags: ["-Winvalid-pch", "-include-pch", "-x c++-header"] });
    expect(headerOrderSignature(args)).toEqual(["-I /proj/inc", "-isystem /sys", "-include /proj/inc/pre.h"]);
  });
  test("replaces PCH with its source header in the same position", () => {
    const { entries, report } = stripPch([entry], { projectRoot: root, pchSourceHeaders: { "build/all.pch": "inc/all.h" } });
    expect(headerOrderSignature(entries[0]!.arguments!)).toEqual(["-I /proj/inc", "-include /proj/build/inc/all.h", "-isystem /sys", "-include /proj/inc/pre.h"]);
    expectProps(report, { replaced_pch_with_header: ["build/all.pch"], header_order_preserved: true });
  });
  test("handles `command` string entries and writes the preset file", () => {
    const { path, report } = writePchDisabledCompileCommands([{ directory: "/proj", file: "a.cpp", command: "clang++ -include-pch x.pch -I inc -c a.cpp" }], { projectRoot: root, outDir: tmp });
    const written = JSON.parse(readFileSync(path, "utf8")) as CompileCommand[];
    expectProps(written[0]!, { arguments: ["clang++", "-I", "/proj/inc", "-c", "/proj/a.cpp"], command: undefined, directory: root });
    expect(report.removed_flags).toEqual(["-include-pch"]);
  });
});

describe("scip-clang adapter fail-closed", () => {
  test("absent binary => SCIP_CLANG_NOT_INSTALLED, never COMPILER_EXACT", async () => {
    const empty = mkdtempSync(join(tmp, "path-"));
    expectProps(detectScipClang(empty), { status: "SCIP_CLANG_NOT_INSTALLED", precision_tier: "LEXICAL_CANDIDATE" });
    expectProps(await runScipClang(tmp, join(tmp, "compile_commands.json"), empty), { status: "SCIP_CLANG_NOT_INSTALLED", precision_tier: "LEXICAL_CANDIDATE" });
  });
  test("present binary is detected", () => {
    const dir = mkdtempSync(join(tmp, "path-"));
    writeFileSync(join(dir, "scip-clang"), "#!/bin/sh\nexit 0\n", { mode: 0o755 });
    expect(detectScipClang(dir).status).toBe("SCIP_CLANG_AVAILABLE");
  });
  test("lexical edges are quarantined to LEXICAL_CANDIDATE", () => expect(quarantineLexicalEdges([{ from: "a", to: "b", precision_tier: "COMPILER_EXACT" }, { from: "c", to: "d" }]).every((e) => e.precision_tier === "LEXICAL_CANDIDATE")).toBe(true));
});

describe("real clang++ ABI extractor", () => {
  const src = join(tmp, "abi.cpp");
  writeFileSync(join(tmp, "abi.h"), "#pragma once\nstruct Hdr { int v; };\n");
  writeFileSync(src, '#include "abi.h"\n#include <cstdint>\nstruct alignas(64) Q64 { uint64_t head; };\nstruct alignas(128) Q128 { uint64_t head; };\nstruct Plain { int a; };\nstruct Fielded { alignas(64) uint64_t a; alignas(64) uint64_t b; };\nint add(int a, int b) { return a + b; }\n');
  test("extracts headers, records, functions and cache-line warnings from live clang", async () => {
    const r = await extractWithClang({ file: src, cwd: tmp, std: "c++23" }), byName = Object.fromEntries(r.records.map((x) => [x.name, x]));
    expectProps(r, { diagnostics: "", ok: true, precision_tier: "COMPILER_EXACT" });
    expect(r.clang_version.toLowerCase()).toContain("clang");
    expect(r.transitive_headers.some((h) => h.endsWith("abi.h"))).toBe(true);
    expectProps(byName.Q64!, { alignas: 64 }); expectProps(byName.Q128!, { alignas: 128 });
    expectProps(byName.Plain!, { effective_alignas: null }); expectProps(byName.Fielded!, { effective_alignas: 64 });
    expect(byName.Hdr).toBeUndefined(); expect(r.functions.map((f) => f.name)).toContain("add");
    const flags = r.cache_line_warnings.map((w) => `${w.record}:${w.target}:${w.flag}`);
    for (const f of ["Q64:M4:CACHE_LINE_UNDERALIGNED_64_LT_128", "Fielded:M4:CACHE_LINE_UNDERALIGNED_64_LT_128"]) expect(flags).toContain(f);
    for (const pfx of ["Q64:GB10", "Q128:"]) expect(flags.some((f) => f.startsWith(pfx))).toBe(false);
    expect(r.cache_line_warnings.every((w) => w.risk === "abi_break")).toBe(true);
    expect(CACHE_LINE_TARGETS).toEqual({ M4: 128, GB10: 64 });
  });
  test("broken TU is not reported as COMPILER_EXACT", async () => {
    const bad = join(tmp, "bad.cpp"); writeFileSync(bad, "struct S { int a;\n");
    expectProps(await extractWithClang({ file: bad, cwd: tmp }), { ok: false, precision_tier: "LEXICAL_CANDIDATE" });
  });
});

describe("seam extractor", () => {
  const files = [
    ["api/openapi.yaml", "openapi: 3.1.0\ninfo:\n  title: x\n"], ["proto/svc.proto", 'syntax = "proto3";\nservice Wal {\n  rpc Append (Req) returns (Res);\n}\n'],
    ["schema.graphql", "type Query {\n  me: User\n}\n"], ["db/001.sql", "CREATE TABLE IF NOT EXISTS public.orders (id int);\n"],
    ["ffi/wal.cpp", 'extern "C" int wal_open(const char*);\nPYBIND11_MODULE(wal, m) {}\nnapi_value Init(napi_env e){ napi_create_function(e,0,0,0,0,0); }\n'],
    ["schemas/a.schema.json", '{ "$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object" }'],
    ["srv/app.ts", "app.get('/health', h);\nres.setHeader('Content-Type', 'text/event-stream');\n"], ["srv/db.ts", "const u = base + '/rest/v1/orders?select=*';\n"],
    ["srv/aws.ts", "import { PutEventsCommand } from '@aws-sdk/client-eventbridge';\nconst c = new DynamoDBClient({});\n"], ["srv/cfg.ts", 'const k = process.env.API_KEY;\nconst h = std::getenv("HOME");\n'],
  ].map(([path, content]) => ({ path: path!, content: content! }));
  test("finds all 10 seam types, with no dynamic findings on clean input", () => {
    const r = extractSeams(files);
    expect([...r.kinds_found].sort()).toEqual([...ALL_SEAM_KINDS].sort());
    expectProps(r, { dynamic: [], receipt_state: null });
    expect(r.seams.find((s) => s.kind === "ENV_VAR" && s.name === "API_KEY")).toBeDefined();
    expect(r.seams.find((s) => s.kind === "HTTP_SSE" && s.name === "/health")).toBeDefined();
    expect(r.seams.find((s) => s.kind === "OPENAPI")!.precision_tier).toBe("SCHEMA_VERIFIED");
  });
  for (const [name, code, reason] of [
    ["dynamic process.env[key]", "const v = process.env[key];\n", "DYNAMIC_ENV_KEY"], ["computed route app[method](", "app[method]('/x', h);\n", "COMPUTED_ROUTE"],
    ["dynamic template URL route", "app.get(`/u/${id}`, h);\n", "DYNAMIC_TEMPLATE_URL"], ["dynamic template fetch", "await fetch(`${base}/v1/x`);\n", "DYNAMIC_TEMPLATE_URL"],
    ["dlopen", 'void* h = dlopen("libx.so", 0);\n', "DLOPEN"], ["UFUNCTION", "UFUNCTION(BlueprintCallable) void Fire();\n", "REFLECTION_MACRO"],
    ["UPROPERTY", "UPROPERTY(EditAnywhere) int X;\n", "REFLECTION_MACRO"], ["UCLASS", "UCLASS() class AFoo {};\n", "REFLECTION_MACRO"],
    ["macro-constructed binding", "#define BIND(n) m.def(#n, &n##_impl)\n", "MACRO_CONSTRUCTED_BINDING"], ["dynamic getenv", "const char* v = getenv(name);\n", "DYNAMIC_ENV_KEY"],
  ] as const) {
    test(`flags SEAM_COVERAGE_INCOMPLETE: ${name}`, () => {
      const r = extractSeams([...files, { path: "x/dyn.ts", content: code }]);
      expect(r.receipt_state).toBe("SEAM_COVERAGE_INCOMPLETE"); expect(r.dynamic.map((d) => d.reason)).toContain(reason as never); expect(evaluateNonPassReceipt(r.receipt_state!).action).toBe("BLOCK");
    });
  }
  test("static literal keys and commented-out dynamic code do not trip the oracle", () => {
    const r = extractSeams([{ path: "ok.ts", content: "// process.env[key]\nconst a = process.env['LITERAL'];\n/* app[method]( */\n" }]);
    expect(r.receipt_state).toBeNull(); expect(r.seams.some((s) => s.kind === "ENV_VAR" && s.name === "LITERAL")).toBe(true);
  });
  test("critic regressions: lexer handles C++ digit separators, raw strings, JS template literals, multiline dlopen, extern C macros, Bun.env, .cu/.py", async () => {
    const digitSep = cHash(["-std=c++23"], { "a.cpp": 'int n = 1\'000; void* h = dlopen("x.so", 0);\n' });
    const rawStr = cHash(["-std=c++23"], { "a.cpp": 'const char* s = R"(\n/*\n)";\n#include MACRO_H\nvoid* h = dlmopen(0, "x.so", 0);\n' });
    const pchBad = cHash(["-include-pch", "all.pch", "@toString"], { "a.cpp": "int f() { return 1; }\n" }, {});
    expect(digitSep.closure_complete).toBe(false); expect(digitSep.incomplete.map((x) => x.reason)).toContain("DLOPEN");
    expect(rawStr.closure_complete).toBe(false); for (const w of ["MACRO_INCLUDE", "DLOPEN"] as const) expect(rawStr.incomplete.map((x) => x.reason)).toContain(w);
    expect(cHash(["-std=c++23"], { "a.cpp": 'void* h = dlopen\n("x.so", 0);\n' }).closure_complete).toBe(false);
    expect(cHash(["-stdlib=libc++", "-mcpu=apple-m4"], { "a.cpp": "int f() { return 1; }\n" }).closure_hash).not.toBe(cHash(["-stdlib=libstdc++", "-mcpu=neoverse-v2"], { "a.cpp": "int f() { return 1; }\n" }).closure_hash);
    expect(pchBad.closure_complete).toBe(false); for (const w of ["PCH_FLAG_UNSUPPORTED", "MISSING_RESPONSE_FILE"] as const) expect(pchBad.incomplete.map((x) => x.reason)).toContain(w);
    const dynChecks = extractSeams([
      { path: "a.ts", content: "const m = `/*\n`;\napp[method]('/admin', h);\nconst b = Bun.env[dyn];\n" },
      { path: "b.cpp", content: '#define WRAP_API(fn) extern "C" int api_##fn()\nconst char* p = getenv((const char*)k);\n' },
      { path: "k.cu", content: 'void* h = dlopen("libcuda.so", 0);\n' },
    ]);
    expect(dynChecks.receipt_state).toBe("SEAM_COVERAGE_INCOMPLETE");
    for (const w of ["COMPUTED_ROUTE", "DYNAMIC_ENV_KEY", "MACRO_CONSTRUCTED_BINDING", "DLOPEN"] as const) expect(dynChecks.dynamic.map((d) => d.reason)).toContain(w);
    const rspProj = mkdtempSync(join(tmpdir(), "bp-rsp-proj-"));
    try {
      mkdirSync(join(rspProj, "build"), { recursive: true }); writeFileSync(join(rspProj, "build/includes.rsp"), "-I ../extra_inc -DEXTRA=1\n");
      const rebased = stripPch([{ directory: join(rspProj, "build"), file: "../src/a.cpp", arguments: ["clang++", "-include-pch", "all.pch", "-include../inc/pre.h", "@includes.rsp", "--sysroot=../sdk", "-c", "../src/a.cpp"] }], { projectRoot: rspProj, pchSourceHeaders: { "all.pch": "../inc/pch.h" } });
      expectProps(rebased.report, { header_order_preserved: true, problems: [] });
      const outArgs = rebased.entries[0]!.arguments!;
      for (const w of [join(rspProj, "inc/pre.h"), join(rspProj, "extra_inc"), "-DEXTRA=1", `--sysroot=${join(rspProj, "sdk")}`, join(rspProj, "src/a.cpp")]) expect(outArgs).toContain(w);
      expect(outArgs.some((a) => a.startsWith("@"))).toBe(false);
    } finally { rmSync(rspProj, { recursive: true, force: true }); }
    const badBin = await extractWithClang({ file: "a.cpp", clang: "/bin/sh" });
    expectProps(badBin, { ok: false, isolation_tier: "HOST_CONFINED" }); expect(badBin.diagnostics).toContain("DISALLOWED_COMPILER_BINARY");
  });
  test("critic regression: live clang++ preserves macro-defined structs and takes max() across multiple alignas", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bp-clang-crit-"));
    try {
      const f = join(dir, "macro_align.cpp"), badFile = join(dir, "escape.cpp");
      writeFileSync(f, '#include <cstdint>\n#define DEF_S(N) struct alignas(64) N { uint64_t x; };\nDEF_S(FromMacro)\nstruct alignas(128) alignas(64) Multi { uint64_t a; };\n');
      const res = await extractWithClang({ file: f, cwd: dir, projectRoot: dir });
      expectProps(res, { ok: true, isolation_tier: "HOST_CONFINED" });
      expect(res.records.find((r) => r.name === "FromMacro")?.effective_alignas).toBe(64); expect(res.records.find((r) => r.name === "Multi")?.effective_alignas).toBe(128);
      expect(res.cache_line_warnings.some((w) => w.record === "FromMacro")).toBe(true); expect(res.cache_line_warnings.some((w) => w.record === "Multi")).toBe(false);
      writeFileSync(badFile, '#include "/etc/passwd"\n');
      const blocked = await extractWithClang({ file: badFile, cwd: dir, projectRoot: dir });
      expect(blocked.ok).toBe(false); expect(blocked.diagnostics).toContain("UNSAFE_INCLUDE_OR_EMBED");
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});
