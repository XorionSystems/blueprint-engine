import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { computeClosureHash, scanIncompleteClosure } from "../../packages/forge/truth1-static/closure-hash.ts";
import { extractWithClang, stripPch } from "../../packages/forge/truth1-static/scip-clang-adapter.ts";
import { extractSeams } from "../../packages/forge/truth1-static/seam-extractor.ts";

describe("Phase 5 Gauntlet — Differential C++ & JS/TS Lexer / Compiler Fuzzing", () => {
  test("pathological C++ lexer corpus has 0 fail-open misses across digit separators, raw strings, line continuations, and multiline dlopen", () => {
    const cases: ReadonlyArray<readonly [string, string]> = [
      ['long x = 1\'000\'000; void* p = dlopen("a.so", 0);\n', "DLOPEN"], ['unsigned x = 0xDE\'AD\'BE\'EF; void* p = dlsym(0, "fn");\n', "DLSYM"],
      ['const char* r = R"xyz(/*\nstill inside raw\n)xyz";\n#include DYN_HDR\n', "MACRO_INCLUDE"], ['const char* r = R"(")";\nvoid* p = dlmopen(0, "x.so", 0);\n', "DLOPEN"],
      ['auto s = u8R"d(/*)d";\nauto h = LoadLibraryW(L"a.dll");\n', "LOADLIBRARY"], ["#\\\ninclude MY_HEADER\n", "MACRO_INCLUDE"],
      ['void* h = dlopen\n  (\n  "x.so", 0);\n', "DLOPEN"], ['void* h = dlvsym\n(0, "f", "v1");\n', "DLSYM"],
    ];
    for (const [src, reason] of cases) {
      expect(scanIncompleteClosure("fuzz.cpp", src).map((f) => f.reason)).toContain(reason as never);
      const ch = computeClosureHash({
        argv: ["-std=c++23"], transitiveFiles: { "fuzz.cpp": src }, compilerDigest: "c", sysrootDigest: "s",
        targetTriple: "arm64-apple-darwin", indexerVersion: "1", linkerDigest: "l", scopedDepClosureDigest: "d", scopedCodegenDigest: "g", scopedEnvHash: "e",
      });
      expect(ch.closure_complete).toBe(false);
      expect(ch.trust_state).toBe("CLOSURE_INCOMPLETE_UNVERIFIED");
    }
  });
  test("differential check against live clang++: nested/macro/template alignas and PCH-disabled compilation", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bp-gauntlet-clang-"));
    try {
      const srcPath = join(dir, "torture.cpp"), embedEscape = join(dir, "embed_bad.cpp");
      writeFileSync(srcPath, [
        "#include <cstdint>", "#include <cstddef>", "#define MAKE_REC(NAME, A) struct alignas(A) NAME { uint64_t val; };",
        "MAKE_REC(MacroAligned64, 64)", "MAKE_REC(MacroAligned128, 128)",
        "struct alignas(32) alignas(128) alignas(64) NestedMax { uint64_t k; };",
        "struct FieldDriven { alignas(64) uint64_t a; alignas(128) uint64_t b; };",
        "template<typename T> struct DiamondBase { T v; }; template<typename T> struct Left : virtual DiamondBase<T> {}; template<typename T> struct Right : virtual DiamondBase<T> {};",
        "struct DiamondLeaf : Left<int>, Right<int> { alignas(64) int leaf; };",
        "static_assert(alignof(MacroAligned64) == 64); static_assert(alignof(MacroAligned128) == 128); static_assert(alignof(NestedMax) == 128); static_assert(alignof(FieldDriven) == 128); static_assert(alignof(DiamondLeaf) == 64);",
      ].join("\n"));
      const res = await extractWithClang({ file: srcPath, cwd: dir, projectRoot: dir });
      expect(res.ok).toBe(true);
      expect(res.precision_tier).toBe("COMPILER_EXACT");
      const byName = new Map(res.records.map((r) => [r.name, r]));
      for (const [name, align] of [["MacroAligned64", 64], ["MacroAligned128", 128], ["NestedMax", 128], ["FieldDriven", 128], ["DiamondLeaf", 64]] as const) expect(byName.get(name)?.effective_alignas).toBe(align);
      const warned = res.cache_line_warnings.filter((w) => w.target === "M4").map((w) => w.record);
      for (const name of ["MacroAligned64", "DiamondLeaf"]) expect(warned).toContain(name);
      for (const name of ["MacroAligned128", "NestedMax", "FieldDriven"]) expect(warned).not.toContain(name);
      writeFileSync(embedEscape, 'const unsigned char k[] = {\n#embed "../../../../../etc/passwd"\n};\n');
      const blocked = await extractWithClang({ file: embedEscape, cwd: dir, projectRoot: dir });
      expect(blocked.ok).toBe(false);
      expect(blocked.diagnostics).toContain("UNSAFE_INCLUDE_OR_EMBED");
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
  test("pathological JS/TS template literals, prototype keys, and PCH edge flags never fail open", () => {
    for (const [path, content, reason] of [
      ["a.ts", "const x = `/* fake comment`; app[verb]('/x', h);\n", "COMPUTED_ROUTE"], ["b.ts", "const x = `don't break`; const v = process.env[k];\n", "DYNAMIC_ENV_KEY"],
      ["c.ts", "const s = `hi ${process.env[dyn]}`;\n", "DYNAMIC_ENV_KEY"], ["d.ts", "const s = import.meta.env[key];\n", "DYNAMIC_ENV_KEY"],
      ["e.py", "import os; v = os.environ[user_key]\n", "DYNAMIC_ENV_KEY"], ["f.py", "import ctypes; lib = ctypes.CDLL(path)\n", "DLOPEN"],
    ] as const) {
      const r = extractSeams([{ path, content }]);
      expect(r.receipt_state).toBe("SEAM_COVERAGE_INCOMPLETE");
      expect(r.dynamic.map((d) => d.reason)).toContain(reason as never);
    }
    const pch = stripPch([{ directory: "/p/b", file: "a.cpp", arguments: ["clang++", "-include-pch", "toString", "-c", "a.cpp"] }], { projectRoot: "/p", pchSourceHeaders: {} });
    expect(pch.report.header_order_preserved).toBe(true);
    expect(pch.entries[0]!.arguments).not.toContain("toString");
  });
});
