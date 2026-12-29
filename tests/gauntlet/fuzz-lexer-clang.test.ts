import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { computeClosureHash, scanIncompleteClosure } from "../../forge/truth1-static/closure-hash.ts";
import { extractWithClang, stripPch } from "../../forge/truth1-static/scip-clang-adapter.ts";
import { extractSeams } from "../../forge/truth1-static/seam-extractor.ts";

describe("Phase 5 Gauntlet — Differential C++ & JS/TS Lexer / Compiler Fuzzing", () => {
  test("pathological C++ lexer corpus has 0 fail-open misses across digit separators, raw strings, line continuations, and multiline dlopen", () => {
    const pathologicalCpp: Array<{ name: string; src: string; expectedReason: string }> = [
      { name: "decimal digit separator before dlopen", src: 'long x = 1\'000\'000; void* p = dlopen("a.so", 0);\n', expectedReason: "DLOPEN" },
      { name: "hex digit separator before dlsym", src: 'unsigned x = 0xDE\'AD\'BE\'EF; void* p = dlsym(0, "fn");\n', expectedReason: "DLSYM" },
      { name: "raw string with fake block comment", src: 'const char* r = R"xyz(/*\nstill inside raw\n)xyz";\n#include DYN_HDR\n', expectedReason: "MACRO_INCLUDE" },
      { name: "raw string with unmatched quote before dlopen", src: 'const char* r = R"(")";\nvoid* p = dlmopen(0, "x.so", 0);\n', expectedReason: "DLOPEN" },
      { name: "u8 raw string before LoadLibraryW", src: 'auto s = u8R"d(/*)d";\nauto h = LoadLibraryW(L"a.dll");\n', expectedReason: "LOADLIBRARY" },
      { name: "backslash-newline spliced #include MACRO", src: "#\\\ninclude MY_HEADER\n", expectedReason: "MACRO_INCLUDE" },
      { name: "multiline dlopen call", src: 'void* h = dlopen\n  (\n  "x.so", 0);\n', expectedReason: "DLOPEN" },
      { name: "multiline dlvsym call", src: 'void* h = dlvsym\n(0, "f", "v1");\n', expectedReason: "DLSYM" },
    ];

    for (const c of pathologicalCpp) {
      const findings = scanIncompleteClosure("fuzz.cpp", c.src);
      expect(findings.map((f) => f.reason)).toContain(c.expectedReason as never);
      const ch = computeClosureHash({
        argv: ["-std=c++23"],
        transitiveFiles: { "fuzz.cpp": c.src },
        compilerDigest: "c",
        sysrootDigest: "s",
        targetTriple: "arm64-apple-darwin",
        indexerVersion: "1",
        linkerDigest: "l",
        scopedDepClosureDigest: "d",
        scopedCodegenDigest: "g",
        scopedEnvHash: "e",
      });
      expect(ch.closure_complete).toBe(false);
      expect(ch.trust_state).toBe("CLOSURE_INCOMPLETE_UNVERIFIED");
    }
  });

  test("differential check against live clang++: nested/macro/template alignas and PCH-disabled compilation", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bp-gauntlet-clang-"));
    try {
      const srcPath = join(dir, "torture.cpp");
      const cpp = [
        "#include <cstdint>",
        "#include <cstddef>",
        "#define MAKE_REC(NAME, A) struct alignas(A) NAME { uint64_t val; };",
        "MAKE_REC(MacroAligned64, 64)",
        "MAKE_REC(MacroAligned128, 128)",
        "struct alignas(32) alignas(128) alignas(64) NestedMax { uint64_t k; };",
        "struct FieldDriven { alignas(64) uint64_t a; alignas(128) uint64_t b; };",
        "template<typename T> struct DiamondBase { T v; };",
        "template<typename T> struct Left : virtual DiamondBase<T> {};",
        "template<typename T> struct Right : virtual DiamondBase<T> {};",
        "struct DiamondLeaf : Left<int>, Right<int> { alignas(64) int leaf; };",
        "static_assert(alignof(MacroAligned64) == 64);",
        "static_assert(alignof(MacroAligned128) == 128);",
        "static_assert(alignof(NestedMax) == 128);",
        "static_assert(alignof(FieldDriven) == 128);",
        "static_assert(alignof(DiamondLeaf) == 64);",
      ].join("\n");
      writeFileSync(srcPath, cpp);

      const res = await extractWithClang({ file: srcPath, cwd: dir, projectRoot: dir });
      expect(res.ok).toBe(true);
      expect(res.precision_tier).toBe("COMPILER_EXACT");

      const byName = new Map(res.records.map((r) => [r.name, r]));
      expect(byName.get("MacroAligned64")?.effective_alignas).toBe(64);
      expect(byName.get("MacroAligned128")?.effective_alignas).toBe(128);
      expect(byName.get("NestedMax")?.effective_alignas).toBe(128);
      expect(byName.get("FieldDriven")?.effective_alignas).toBe(128);
      expect(byName.get("DiamondLeaf")?.effective_alignas).toBe(64);

      // M4 128B cache-line warning fires ONLY on 64B records, never on 128B records!
      const warned = res.cache_line_warnings.filter((w) => w.target === "M4").map((w) => w.record);
      expect(warned).toContain("MacroAligned64");
      expect(warned).toContain("DiamondLeaf");
      expect(warned).not.toContain("MacroAligned128");
      expect(warned).not.toContain("NestedMax");
      expect(warned).not.toContain("FieldDriven");

      // #embed path traversal fails closed before invoking clang++
      const embedEscape = join(dir, "embed_bad.cpp");
      writeFileSync(embedEscape, 'const unsigned char k[] = {\n#embed "../../../../../etc/passwd"\n};\n');
      const blocked = await extractWithClang({ file: embedEscape, cwd: dir, projectRoot: dir });
      expect(blocked.ok).toBe(false);
      expect(blocked.diagnostics).toContain("UNSAFE_INCLUDE_OR_EMBED");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("pathological JS/TS template literals, prototype keys, and PCH edge flags never fail open", () => {
    const jsCases = [
      { path: "a.ts", content: "const x = `/* fake comment`; app[verb]('/x', h);\n", reason: "COMPUTED_ROUTE" },
      { path: "b.ts", content: "const x = `don't break`; const v = process.env[k];\n", reason: "DYNAMIC_ENV_KEY" },
      { path: "c.ts", content: "const s = `hi ${process.env[dyn]}`;\n", reason: "DYNAMIC_ENV_KEY" },
      { path: "d.ts", content: "const s = import.meta.env[key];\n", reason: "DYNAMIC_ENV_KEY" },
      { path: "e.py", content: "import os; v = os.environ[user_key]\n", reason: "DYNAMIC_ENV_KEY" },
      { path: "f.py", content: "import ctypes; lib = ctypes.CDLL(path)\n", reason: "DLOPEN" },
    ];
    for (const c of jsCases) {
      const r = extractSeams([{ path: c.path, content: c.content }]);
      expect(r.receipt_state).toBe("SEAM_COVERAGE_INCOMPLETE");
      expect(r.dynamic.map((d) => d.reason)).toContain(c.reason as never);
    }

    // Prototype keys in pchSourceHeaders & responseFiles never crash
    const pch = stripPch(
      [{ directory: "/p/b", file: "a.cpp", arguments: ["clang++", "-include-pch", "toString", "-c", "a.cpp"] }],
      { projectRoot: "/p", pchSourceHeaders: {} },
    );
    expect(pch.report.header_order_preserved).toBe(true);
    expect(pch.entries[0]!.arguments).not.toContain("toString");
  });
});
