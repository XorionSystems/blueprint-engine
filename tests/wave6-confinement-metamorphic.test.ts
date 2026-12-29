import { afterAll, describe, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  computeClosureHash,
  scanIncompleteClosure,
  stripCommentsAndStrings,
  type ClosureInput,
} from "../forge/truth1-static/closure-hash.ts";
import {
  confineResolvedPaths,
  extractWithClang,
  parseMakeDeps,
  probeHostCacheLineAbi,
  scrubClangStderr,
  stripPch,
} from "../forge/truth1-static/scip-clang-adapter.ts";
import { extractSeams } from "../forge/truth1-static/seam-extractor.ts";
import { auditSqliteSafety } from "../packages/ingest/src/db-intake.ts";

const REPO_ROOT = resolve(import.meta.dir, "..");
const tmps: string[] = [];
const mkTmp = (prefix = "bp-w6-lane2-") => {
  const d = mkdtempSync(join(tmpdir(), prefix));
  tmps.push(d);
  return d;
};
afterAll(() => {
  for (const d of tmps) rmSync(d, { recursive: true, force: true });
});

function compileNormalizedIr(file: string, cwd: string, extraFlags: string[] = []): string {
  const r = spawnSync("clang++", ["-std=c++23", "-S", "-emit-llvm", ...extraFlags, "-o", "-", file], {
    cwd,
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
  });
  expect(r.status).toBe(0);
  return r.stdout
    .split("\n")
    .filter((l) => !l.startsWith("; ModuleID") && !l.startsWith("source_filename =") && !l.trimStart().startsWith(";"))
    .join("\n")
    .trim();
}

function makeClosure(
  argv: string[],
  transitiveFiles: Record<string, string>,
  negativeDepProbes: string[] = [],
): ClosureInput {
  return {
    argv,
    transitiveFiles,
    negativeDepProbes,
    compilerDigest: "clang-21",
    sysrootDigest: "macos-sdk",
    targetTriple: "arm64-apple-darwin",
    indexerVersion: "idx-1",
    linkerDigest: "ld64",
    scopedDepClosureDigest: "dep-1",
    scopedCodegenDigest: "gen-1",
    scopedEnvHash: "env-1",
  };
}

// ---------------------------------------------------------------------------
// 1. Post-clang realpath confinement + stderr scrubbing (SUB-15, S17-05)
// ---------------------------------------------------------------------------

describe("SUB-15 & S17-05: post-clang realpath confinement and stderr scrubbing", () => {
  test("SUB-15: legacy regex hasUnsafeHostPathDirective is completely deleted from scip-clang-adapter.ts", () => {
    const adapterSrc = readFileSync(resolve(REPO_ROOT, "forge/truth1-static/scip-clang-adapter.ts"), "utf8");
    expect(adapterSrc).not.toContain("hasUnsafeHostPathDirective");
  });

  test("direct #include \"/etc/passwd\" fails closed with UNSAFE_INCLUDE_OR_EMBED and zero /etc/passwd exfiltration", async () => {
    const dir = mkTmp("bp-conf-direct-");
    const src = join(dir, "direct.cpp");
    writeFileSync(src, '#include "/etc/passwd"\nint main() { return 0; }\n');

    const res = await extractWithClang({ file: src, cwd: dir, projectRoot: dir });
    expect(res.ok).toBe(false);
    expect(res.precision_tier).toBe("LEXICAL_CANDIDATE");
    expect(res.records).toEqual([]);
    expect(res.functions).toEqual([]);
    expect(res.transitive_headers).toEqual([]);
    expect(res.diagnostics).toContain("UNSAFE_INCLUDE_OR_EMBED");
    expect(res.diagnostics).not.toContain("root:");
    expect(res.diagnostics).not.toContain("Nobody");
    expect(res.diagnostics).not.toContain("User Database");
  });

  test("in-repo symlink evil.h -> /etc/passwd fails closed with UNSAFE_INCLUDE_OR_EMBED and zero leak", async () => {
    const dir = mkTmp("bp-conf-sym-");
    symlinkSync("/etc/passwd", join(dir, "evil.h"));
    const src = join(dir, "main.cpp");
    writeFileSync(src, '#include "evil.h"\nint main() { return 0; }\n');

    const res = await extractWithClang({ file: src, cwd: dir, projectRoot: dir });
    expect(res.ok).toBe(false);
    expect(res.precision_tier).toBe("LEXICAL_CANDIDATE");
    expect(res.records).toEqual([]);
    expect(res.functions).toEqual([]);
    expect(res.transitive_headers).toEqual([]);
    expect(res.diagnostics).toContain("UNSAFE_INCLUDE_OR_EMBED");
    expect(res.diagnostics).not.toContain("root:");
    expect(res.diagnostics).not.toContain("User Database");
  });

  test("transitive header symlink main.cpp -> a.h -> symlink_outside.h fails closed with UNSAFE_INCLUDE_OR_EMBED", async () => {
    const proj = mkTmp("bp-conf-trans-proj-");
    const outside = mkTmp("bp-conf-trans-ext-");
    const outsideHdr = join(outside, "outside.h");
    writeFileSync(outsideHdr, "#pragma once\nstruct SecretOutside { int secret_val = 7; };\n");
    symlinkSync(outsideHdr, join(proj, "symlink_outside.h"));
    writeFileSync(join(proj, "a.h"), '#pragma once\n#include "symlink_outside.h"\n');
    const src = join(proj, "main.cpp");
    writeFileSync(src, '#include "a.h"\nint f() { SecretOutside s; return s.secret_val; }\n');

    const res = await extractWithClang({ file: src, cwd: proj, projectRoot: proj });
    expect(res.ok).toBe(false);
    expect(res.precision_tier).toBe("LEXICAL_CANDIDATE");
    expect(res.records).toEqual([]);
    expect(res.functions).toEqual([]);
    expect(res.transitive_headers).toEqual([]);
    expect(res.diagnostics).toContain("UNSAFE_INCLUDE_OR_EMBED");
    expect(res.diagnostics).not.toContain("SecretOutside");
  });

  test("#embed path traversal (missing 5-up and real 8-up /etc/passwd) fails closed with zero leak", async () => {
    const dir = mkTmp("bp-conf-embed-");
    const embed5 = join(dir, "embed5.cpp");
    writeFileSync(embed5, 'const unsigned char a[] = {\n#embed "../../../../../etc/passwd"\n};\n');
    const r5 = await extractWithClang({ file: embed5, cwd: dir, projectRoot: dir });
    expect(r5.ok).toBe(false);
    expect(r5.precision_tier).toBe("LEXICAL_CANDIDATE");
    expect(r5.records).toEqual([]);
    expect(r5.diagnostics).toContain("UNSAFE_INCLUDE_OR_EMBED");
    expect(r5.diagnostics).not.toContain("root:");

    const embedReal = join(dir, "embed_real.cpp");
    writeFileSync(embedReal, 'const unsigned char b[] = {\n#embed "../../../../../../../../../../etc/passwd"\n};\n');
    const rReal = await extractWithClang({ file: embedReal, cwd: dir, projectRoot: dir });
    expect(rReal.ok).toBe(false);
    expect(rReal.precision_tier).toBe("LEXICAL_CANDIDATE");
    expect(rReal.records).toEqual([]);
    expect(rReal.diagnostics).toContain("UNSAFE_INCLUDE_OR_EMBED");
    expect(rReal.diagnostics).not.toContain("root:");
  });

  test("valid local headers + <cstdint> pass confinement with COMPILER_EXACT", async () => {
    const dir = mkTmp("bp-conf-valid-");
    writeFileSync(join(dir, "local.h"), "#pragma once\ninline constexpr int kLocal = 9;\n");
    const src = join(dir, "ok.cpp");
    writeFileSync(src, '#include <cstdint>\n#include "local.h"\nstruct alignas(128) Good { uint64_t x; };\nint val() { return kLocal; }\n');

    const res = await extractWithClang({ file: src, cwd: dir, projectRoot: dir });
    expect(res.ok).toBe(true);
    expect(res.precision_tier).toBe("COMPILER_EXACT");
    expect(res.diagnostics).toBe("");
    expect(res.transitive_headers.some((h) => h.endsWith("local.h"))).toBe(true);
    expect(res.records.map((r) => r.name)).toContain("Good");
    expect(res.functions.map((f) => f.name)).toContain("val");
  });

  test("confineResolvedPaths rejects prefix collisions & dangling symlinks; scrubClangStderr removes excerpts & redacts host paths", () => {
    const base = mkTmp("bp-conf-unit-");
    const proj = join(base, "proj");
    const sib = join(base, "proj-evil");
    mkdirSync(proj, { recursive: true });
    mkdirSync(sib, { recursive: true });
    writeFileSync(join(proj, "ok.h"), "");
    writeFileSync(join(sib, "leak.h"), "");
    symlinkSync("/etc/nonexistent_secret_file", join(proj, "dangling.h"));

    const chk = confineResolvedPaths(
      [join(proj, "ok.h"), join(sib, "leak.h"), join(proj, "dangling.h")],
      proj,
      [],
    );
    expect(chk.ok).toBe(false);
    expect(chk.escaped.length).toBe(2);

    const rawStderr = [
      `In file included from ${join(proj, "a.cpp")}:1:`,
      "/etc/passwd:10:1: error: unknown type name 'root'",
      "   10 | root:*:0:0:System Administrator:/var/root:/bin/sh",
      "      | ^~~~",
      `${join(proj, "a.cpp")}:3:5: error: expected ';'`,
      "    3 | int bad",
      "      |     ^",
      "      ^~~~",
    ].join("\n");
    const scrubbed = scrubClangStderr(rawStderr, proj);
    expect(scrubbed).not.toContain("/etc/passwd");
    expect(scrubbed).not.toContain("root:*:0:0");
    expect(scrubbed).not.toContain("unknown type name 'root'");
    expect(scrubbed).not.toContain("    3 | int bad");
    expect(scrubbed).not.toContain("^~~~");
    expect(scrubbed).toContain("[REDACTED_HOST_PATH]");
    expect(scrubbed).toContain("expected ';'");

    // Critic B P2 & Round 3/4: paths with spaces (quoted, unquoted incl. multi-word, In file included from) and colon-prefixed paths are scrubbed cleanly
    const spaceScrub = scrubClangStderr(
      "/Users/victim/My Project/secret.h:1:1: error: boom\nfoo:/etc/shadow\nfatal error: '/Users/John Doe/secret proj/x.h' file not found\ncannot open /Users/John Doe/secret proj/y.h\nIn file included from /Users/John Doe/secret proj/z.h:3:\nfatal: cannot open /Users/John Q Smith/work/x.h now",
      proj,
    );
    expect(spaceScrub).not.toContain("Project/secret.h");
    expect(spaceScrub).not.toContain("/etc/shadow");
    expect(spaceScrub).not.toContain("Doe/secret");
    expect(spaceScrub).not.toContain("proj/x.h");
    expect(spaceScrub).not.toContain("proj/y.h");
    expect(spaceScrub).not.toContain("proj/z.h");
    expect(spaceScrub).not.toContain("Q Smith");
    expect(spaceScrub).toContain("foo:[REDACTED_HOST_PATH]");
    expect(spaceScrub).toContain("fatal: cannot open [REDACTED_HOST_PATH] now");
  });

  test("Critic B P1 #3/#4/#5: POSIX symlink-before-.. confinement, Make dep unescaping (#embed x#/x$), and -Xclang -include-pch fail closed", async () => {
    // P1 #3: macOS /var -> private/var so /var/../Users resolves to /private/Users (outside /Users)
    if (process.platform === "darwin") {
      const darwinChk = confineResolvedPaths(["/var/../Users"], "/Users", []);
      expect(darwinChk.ok).toBe(false);
    }
    const base = mkTmp("bp-conf-dotdot-");
    const proj = join(base, "proj");
    const ext = join(base, "ext");
    const extSub = join(ext, "sub");
    mkdirSync(proj, { recursive: true });
    mkdirSync(extSub, { recursive: true });
    writeFileSync(join(ext, "secret.h"), "#pragma once\ninline constexpr int kSec = 99;\n");
    symlinkSync(extSub, join(proj, "link"));
    expect(confineResolvedPaths(["link/../secret.h"], proj, [], proj).ok).toBe(false);
    expect(confineResolvedPaths([`${proj}/link/../secret.h`], proj, []).ok).toBe(false);

    const tuDot = join(proj, "dot.cpp");
    writeFileSync(tuDot, '#include "link/../secret.h"\nint f() { return kSec; }\n');
    const dotRes = await extractWithClang({ file: tuDot, cwd: proj, projectRoot: proj });
    expect(dotRes.ok).toBe(false);
    expect(dotRes.diagnostics).toContain("UNSAFE_INCLUDE_OR_EMBED");

    // P1 #4: parseMakeDeps unescapes \#, $$, \ , and doubled backslashes; symlinks x# and x$ fail closed on #embed
    expect(parseMakeDeps("a.o: a.cpp x\\# y$$ z\\ w a\\\\#")).toEqual(["x#", "y$", "z w", "a\\#"]);
    symlinkSync("/etc/passwd", join(proj, "x#"));
    symlinkSync("/etc/passwd", join(proj, "x$"));
    for (const symName of ["x#", "x$"]) {
      const embTu = join(proj, `emb_${symName === "x#" ? "hash" : "dollar"}.cpp`);
      writeFileSync(embTu, `const unsigned char b[] = {\n#embed "${symName}"\n};\n`);
      const embRes = await extractWithClang({ file: embTu, cwd: proj, projectRoot: proj });
      expect(embRes.ok).toBe(false);
      expect(embRes.diagnostics).toContain("UNSAFE_INCLUDE_OR_EMBED");
      expect(embRes.diagnostics).not.toContain("root:");
    }

    // P1 #5 & Round 2/4: -Xclang/-Xpreprocessor/-Wp,/-Wl, plugin loads, --include=*.pch, case-insensitive .PCH, and split -Xclang -imacros/-isystem
    const xprep = stripPch(
      [{
        directory: join(proj, "sub"),
        file: "a.cpp",
        arguments: [
          "clang++", "-Xpreprocessor", "-load", "-Xpreprocessor", "evil.so",
          "-Wp,-DFOO,-load,/x.so", "-Wp,-DFOO,-add-plugin,p", "-Wp,-DFOO,-plugin,p", "-Wp,-DFOO,-Xclang,-load",
          "-Wl,-O1,--plugin,/y.so",
          "--config-user-dir=/tmp/evilcfg", "--config-system-dir=/tmp/evilcfg", "--no-default-config",
          "--include=pre.PCH", "-Xclang", "-include", "-Xclang", "other.pch",
          "-Xclang", "-imacros", "-Xclang", "m.h", "-Xclang", "-isystem", "-Xclang", "rel",
          "a.cpp",
        ],
      }],
      { projectRoot: proj },
    );
    expect(xprep.report.problems.filter((p) => p.includes("UNSAFE_COMPILER_FLAG")).length).toBe(9);
    expect(xprep.report.header_order_preserved).toBe(true);
    const xArgs = xprep.entries[0]!.arguments!;
    expect(xArgs).not.toContain("-load");
    expect(xArgs).not.toContain("evil.so");
    expect(xArgs.some((a) => a.includes("/x.so") || a.includes("/y.so") || a.includes("-add-plugin") || a.includes("-plugin") || a.includes("--config") || a.includes("--no-default-config"))).toBe(false);
    expect(xArgs).not.toContain("--include=pre.PCH");
    expect(xArgs).not.toContain("other.pch");
    expect(xArgs).toContain(join(proj, "sub", "m.h"));
    expect(xArgs).toContain(join(proj, "sub", "rel"));
    expect(xArgs).not.toContain(join(proj, "sub", "-Xclang"));

    for (const argv of [
      ["-Xclang", "-include-pch", "-Xclang", "pre.pch", "a.cpp"],
      ["-Xclang", "-include-pch", "pre.pch", "a.cpp"],
      ["-Xclang", "-include-pch=pre.pch", "a.cpp"],
      ["-Xclang", "-include", "-Xclang", "pre.pch", "a.cpp"],
      ["-Wp,-DFOO,-include-pch,pre.pch", "a.cpp"],
      ["--include=pre.pch", "a.cpp"],
      ["-include", "pre.PCH", "a.cpp"],
    ]) {
      const ch = computeClosureHash(makeClosure(argv, { "a.cpp": "int x = 1;\n" }));
      expect(ch.closure_complete).toBe(false);
      expect(ch.trust_state).toBe("CLOSURE_INCOMPLETE_UNVERIFIED");
      expect(ch.incomplete.some((f) => f.reason === "PCH_FLAG_UNSUPPORTED")).toBe(true);
    }
    const doubleDashHdr = computeClosureHash(makeClosure(["--include=missing.h", "a.cpp"], { "a.cpp": "int x = 1;\n" }));
    expect(doubleDashHdr.incomplete.some((f) => f.reason === "MISSING_FORCED_INCLUDE")).toBe(true);
    const splitImac = computeClosureHash(makeClosure(["-Xclang", "-imacros", "-Xclang", "missing_m.h", "a.cpp"], { "a.cpp": "int x = 1;\n" }));
    expect(splitImac.incomplete.some((f) => f.reason === "MISSING_FORCED_INCLUDE")).toBe(true);
    // Critic B Round 3/5: split -Xpreprocessor -D, -Wp,-isystem, case'a' char literal, C++ lone backtick, and post-splice line numbers
    const xp1 = computeClosureHash(makeClosure(["-Xpreprocessor", "-D", "-Xpreprocessor", "FOO=1", "a.cpp"], { "a.cpp": "int x = 1;\n" }));
    const xp2 = computeClosureHash(makeClosure(["-Xpreprocessor", "-D", "-Xpreprocessor", "FOO=2", "a.cpp"], { "a.cpp": "int x = 1;\n" }));
    expect(xp1.closure_hash).not.toBe(xp2.closure_hash);
    const wpIso = computeClosureHash(makeClosure(["-Wp,-isystem,/inc1", "a.cpp"], { "a.cpp": "int x = 1;\n" }));
    const wpIso2 = computeClosureHash(makeClosure(["-Wp,-isystem,/inc2", "a.cpp"], { "a.cpp": "int x = 1;\n" }));
    expect(wpIso.closure_hash).not.toBe(wpIso2.closure_hash);
    expect(scanIncompleteClosure("d.cpp", "%:include DYNAMIC_HDR\n").some((f) => f.reason === "MACRO_INCLUDE")).toBe(true);
    expect(scanIncompleteClosure("t.cpp", "??=include DYNAMIC_HDR\n").some((f) => f.reason === "MACRO_INCLUDE")).toBe(true);
    // Critic B Round 6 P1 #2 + P2: multi-line block comment in #include, post-comment line number, and splice-at-token line number
    expect(scanIncompleteClosure("mc1.cpp", "#include /*\n*/ FOO\n").find((f) => f.reason === "MACRO_INCLUDE")?.line).toBe(1);
    expect(scanIncompleteClosure("mc2.cpp", "# /*\n*/ include /*\n*/ FOO\n").find((f) => f.reason === "MACRO_INCLUDE")?.line).toBe(1);
    expect(scanIncompleteClosure("mc3.cpp", "/*\n*/\n#include FOO\n").find((f) => f.reason === "MACRO_INCLUDE")?.line).toBe(3);
    expect(scanIncompleteClosure("mc3b.cpp", "/* x\n y */ #include FOO\n").find((f) => f.reason === "MACRO_INCLUDE")?.line).toBe(2);
    expect(scanIncompleteClosure("mc4.cpp", '#include /*\n*/ "ok.h"\n').some((f) => f.reason === "MACRO_INCLUDE")).toBe(false);
    expect(scanIncompleteClosure("sp2.cpp", 'x = \\\ndlopen("a");').find((f) => f.reason === "DLOPEN")?.line).toBe(2);
    // Critic B Round 7 & 8: lone-CR (\r), backslash+whitespace splice, trigraph ??/ splice, and R"( not raw in .c
    expect(scanIncompleteClosure("cr1.cpp", "int x;\r#include FOO\r").find((f) => f.reason === "MACRO_INCLUDE")?.line).toBe(2);
    expect(scanIncompleteClosure("cr2.cpp", '// c\rdlopen("a",1);\n').find((f) => f.reason === "DLOPEN")?.line).toBe(2);
    expect(scanIncompleteClosure("ws.cpp", 'dl\\ \nopen("x",0);\n').some((f) => f.reason === "DLOPEN")).toBe(true);
    expect(scanIncompleteClosure("tg.cpp", 'dl??/\nopen("x",0);\n').some((f) => f.reason === "DLOPEN")).toBe(true);
    expect(scanIncompleteClosure("raw.c", '#define R\nconst char* s = R"(x"; dlopen("a",0); const char* t = ")";\n').some((f) => f.reason === "DLOPEN")).toBe(true);
    expect(scanIncompleteClosure("raw.h", '#define R\nconst char* s = R"(x"; dlopen("a",0); const char* t = ")";\n').some((f) => f.reason === "DLOPEN")).toBe(true);
    // Critic B Round 10 & 11: uppercase .CPP/.HPP/.CC, .c++/.h++, .h dual C/C++ raw-string union, .m non-raw, ASCII/UTF-8 raw prefix, JS regex literal, and indirect dlopen
    expect(scanIncompleteClosure("cpp.h", 'const char* s = R"x(")x"; void f(){dlopen(p,0);}\n').some((f) => f.reason === "DLOPEN")).toBe(true);
    expect(scanIncompleteClosure("up.CPP", 'dlo\\\npen("x",0);\n').some((f) => f.reason === "DLOPEN")).toBe(true);
    expect(scanIncompleteClosure("up2.CPP", 'const char*a=R"x(" )x"; void f(){dlopen("l",0);} const char*b=R"y(" )y";\n').some((f) => f.reason === "DLOPEN")).toBe(true);
    expect(scanIncompleteClosure("objc.m", 'char*s=R"(a"; dlopen(p,0); //)"\n').some((f) => f.reason === "DLOPEN")).toBe(true);
    expect(scanIncompleteClosure("xlr.cpp", '#define XLR\nconst char* s = XLR"x("; dlopen(p,0); /* )x" */\n').some((f) => f.reason === "DLOPEN")).toBe(true);
    expect(scanIncompleteClosure("utf.cpp", '#define éR\nconst char* s = éR"x("; dlopen(p,0); /* )x" */\n').some((f) => f.reason === "DLOPEN")).toBe(true);
    // Critic B Round 12 & 13: non-BMP surrogate prefix, full Phase-1 trigraph decode (??/' and ??/"), JS regex-vs-div after ) and }, and nested template ${...} strings/braces
    expect(scanIncompleteClosure("bmp.cpp", 'int \u{1D431}R"(" ; dlopen(h,1); //)";\n').some((f) => f.reason === "DLOPEN")).toBe(true);
    expect(scanIncompleteClosure("tri_off.cpp", "// c ??/\ndlopen(h,1);\n").some((f) => f.reason === "DLOPEN")).toBe(true);
    expect(scanIncompleteClosure("tri_q1.cpp", "char c='??/'' ; dlopen(h,0);\n").some((f) => f.reason === "DLOPEN")).toBe(true);
    expect(scanIncompleteClosure("tri_q2.cpp", 'const char*s="??/"" ; dlopen(h,0); "";\n').some((f) => f.reason === "DLOPEN")).toBe(true);
    expect(scanIncompleteClosure("gnu_raw.c", 'const char*s=R"(")" ; dlopen(h,0); "\n').some((f) => f.reason === "DLOPEN")).toBe(true);
    expect(scanIncompleteClosure("re.ts", "const re=/'/; dlopen(x);\n").some((f) => f.reason === "DLOPEN")).toBe(true);
    expect(scanIncompleteClosure("re_if.js", 'if (x) /"/.test(y); process.dlopen(m,1);\n').some((f) => f.reason === "DLOPEN")).toBe(true);
    expect(scanIncompleteClosure("re_obj.js", 'let r = {a:1}/1; process.dlopen(m,"x") // /\n').some((f) => f.reason === "DLOPEN")).toBe(true);
    expect(scanIncompleteClosure("re_both.js", 'if (x) /"/.test(y); let r = {a:1}/1; process.dlopen(m,"x") // /\n').some((f) => f.reason === "DLOPEN")).toBe(true);
    expect(scanIncompleteClosure("tpl_nest.js", "var x = `${'}'+'`'}`; process.dlopen(m);\n").some((f) => f.reason === "DLOPEN")).toBe(true);
    // Critic B Round 14 P1 #1-#4 + P2: JS U+2028/U+2029, fn decl regex, member/$-keyword div, JSX/TSX text, Python // floor div, Rust 'a lifetime, bracket ["dlopen"]
    expect(scanIncompleteClosure("u2028.js", "// x\u2028process.dlopen(m)").some((f) => f.reason === "DLOPEN")).toBe(true);
    expect(scanIncompleteClosure("fndecl.js", 'x=1; function f(){} /"/.test(y); process.dlopen(m)').some((f) => f.reason === "DLOPEN")).toBe(true);
    expect(scanIncompleteClosure("memkw.js", "x = o.of / 2; process.dlopen(m); y = 4 / 1").some((f) => f.reason === "DLOPEN")).toBe(true);
    expect(scanIncompleteClosure("dkw.js", "x = $in / 2; process.dlopen(m); y = 4 / 1").some((f) => f.reason === "DLOPEN")).toBe(true);
    expect(scanIncompleteClosure("jsx1.tsx", "const a = <p>don't</p>; process.dlopen(m)").some((f) => f.reason === "DLOPEN")).toBe(true);
    expect(scanIncompleteClosure("jsx2.tsx", "const a = <a>http://x</a>; process.dlopen(m)").some((f) => f.reason === "DLOPEN")).toBe(true);
    expect(scanIncompleteClosure("py.py", "x = 1 // 1; ctypes.CDLL(p)").some((f) => f.reason === "DLOPEN")).toBe(true);
    expect(scanIncompleteClosure("rs.rs", "fn f<'a>(p:&str){ libc::dlopen(p.as_ptr(),2); }").some((f) => f.reason === "DLOPEN")).toBe(true);
    expect(scanIncompleteClosure("brk.js", 'process["dlopen"](m,p)').some((f) => f.reason === "DLOPEN")).toBe(true);
    expect(scanIncompleteClosure("ind.cpp", 'void*(*f)(const char*,int) = dlopen; (dlopen)("x",0);\n').some((f) => f.reason === "DLOPEN")).toBe(true);
    // Critic B Round 9-14: seam-extractor catches all raw-string, trigraph, JS/JSX/Python/Rust lexer, and splice bypasses
    for (const [path, content, want] of [
      ["a.c", '#define R const char *p =\nR"(" ; const char*q = getenv(k); const char *s = ")";\n', "DYNAMIC_ENV_KEY"],
      ["a.h", '#define R const char *p =\nR"(" ; const char*q = getenv(k); const char *s = ")";\n', "DYNAMIC_ENV_KEY"],
      ["a.inc", 'R"(" )"; dlopen(h,1); //"\n', "DLOPEN"],
      ["cpp.h", 'const char* s = R"x(")x"; void f(){dlopen(p,0);}\n', "DLOPEN"],
      ["bmp.cpp", 'int \u{1D431}R"(" ; dlopen(h,1); //)";\n', "DLOPEN"],
      ["tri_off.cpp", "// c ??/\ndlopen(h,1);\n", "DLOPEN"],
      ["tri_on.cpp", 'dl??/\nopen(h,1);\n', "DLOPEN"],
      ["tri_q1.cpp", "char c='??/'' ; dlopen(h,0);\n", "DLOPEN"],
      ["tri_q2.cpp", 'const char*s="??/"" ; dlopen(h,0); "";\n', "DLOPEN"],
      ["re_if.js", 'if (x) /"/.test(y); process.dlopen(m,1);\n', "DLOPEN"],
      ["re_obj.js", 'let r = {a:1}/1; process.dlopen(m,"x") // /\n', "DLOPEN"],
      ["re_both.js", 'if (x) /"/.test(y); let r = {a:1}/1; process.dlopen(m,"x") // /\n', "DLOPEN"],
      ["tpl_nest.js", "var x = `${'}'+'`'}`; process.dlopen(m);\n", "DLOPEN"],
      ["u2028.js", "// x\u2028process.dlopen(m)", "DLOPEN"],
      ["fndecl.js", 'x=1; function f(){} /"/.test(y); process.dlopen(m)', "DLOPEN"],
      ["memkw.js", "x = o.of / 2; process.dlopen(m); y = 4 / 1", "DLOPEN"],
      ["jsx1.tsx", "const a = <p>don't</p>; process.dlopen(m)", "DLOPEN"],
      ["jsx2.tsx", "const a = <a>http://x</a>; process.dlopen(m)", "DLOPEN"],
      ["py.py", "x = 1 // 1; ctypes.CDLL(p)", "DLOPEN"],
      ["rs.rs", "fn f<'a>(p:&str){ libc::dlopen(p.as_ptr(),2); }", "DLOPEN"],
      ["brk.js", 'process["dlopen"](m,p)', "DLOPEN"],
      ["up.CPP", 'const char*a=R"x(" )x"; void f(){dlopen("l",0);} const char*b=R"y(" )y";\n', "DLOPEN"],
      ["alt.c++", 'void f(){ dlopen("x",0); }\n', "DLOPEN"],
      ["objc.m", 'char*s=R"(a"; dlopen(p,0); //)"\n', "DLOPEN"],
      ["xlr.cpp", '#define XLR\nconst char* s = XLR"x("; dlopen(p,0); /* )x" */\n', "DLOPEN"],
      ["re1.ts", "const re=/'/; dlopen(x);\n", "DLOPEN"],
      ["re2.ts", "/[/*]/; process.env[k]; /* */\n", "DYNAMIC_ENV_KEY"],
      ["ts_comment.ts", "// x \\\nprocess.env[k];\n", "DYNAMIC_ENV_KEY"],
      ["b.cpp", "char*q=getenv(\nk);\n", "DYNAMIC_ENV_KEY"],
      ["c.cpp", "char*q=get\\\nenv(k);\n", "DYNAMIC_ENV_KEY"],
      ["d.ts", "const v = process.env\n[k];\n", "DYNAMIC_ENV_KEY"],
      ["e.cpp", 'void* h = dl\\\nopen("x.so", 0);\n', "DLOPEN"],
    ] as const) {
      const se = extractSeams([{ path, content }]);
      expect(se.receipt_state).toBe("SEAM_COVERAGE_INCOMPLETE");
      expect(se.dynamic.some((d) => d.reason === want)).toBe(true);
    }
    expect(scanIncompleteClosure("sw.cpp", "void f(int x){switch(x){case'a': dlopen(\"x\",0);}}").some((f) => f.reason === "DLOPEN")).toBe(true);
    expect(scanIncompleteClosure("bt.cpp", "#if 0\n`\n#endif\nvoid g(){dlopen(\"x\",0);}").some((f) => f.reason === "DLOPEN")).toBe(true);
    const spLines = scanIncompleteClosure("ln.cpp", "int a = 1 + \\\n2;\n#include DYN\ndlopen(\"x\",0);\n");
    expect(spLines.find((f) => f.reason === "MACRO_INCLUDE")?.line).toBe(3);
    expect(spLines.find((f) => f.reason === "DLOPEN")?.line).toBe(4);
  });
});

// ---------------------------------------------------------------------------
// 2. Metamorphic Closure-Hash Soundness & Raw-Token Lexer Differential (S15-03)
// ---------------------------------------------------------------------------

describe("S15-03: metamorphic LLVM IR closure soundness and clang raw-token lexer differential", () => {
  test("comment/whitespace-only edits keep LLVM IR identical while all 6 semantic mutations change LLVM IR and closure hash (0 false-fresh)", async () => {
    const dir = mkTmp("bp-meta-ir-");
    const incOverride = join(dir, "inc_override");
    const incBase = join(dir, "inc_base");
    mkdirSync(incOverride, { recursive: true });
    mkdirSync(incBase, { recursive: true });
    const baseCfg = join(incBase, "cfg.hpp");
    writeFileSync(baseCfg, "#pragma once\ninline constexpr int kCfg = 10;\n");

    const buildSrc = (o: { memOrder?: string; num?: number; swapFields?: boolean; comments?: boolean }) => [
      o.comments ? "/* extra block comment\n   spanning lines */\n// line comment" : "",
      "#include <cstdint>",
      '#include "cfg.hpp"',
      "#ifndef FOO",
      "#define FOO 1",
      "#endif",
      "enum memory_order { memory_order_relaxed = __ATOMIC_RELAXED, memory_order_seq_cst = __ATOMIC_SEQ_CST };",
      o.swapFields
        ? "struct Payload { uint32_t b; uint64_t a; };"
        : "struct Payload { uint64_t a; uint32_t b; };",
      "uint64_t run_op(uint64_t* v, Payload p) {",
      o.comments ? "  // whitespace + comment only mutation" : "",
      `  return __atomic_load_n(v, ${o.memOrder ?? "memory_order_seq_cst"}) + ${o.num ?? 42} + FOO + kCfg + p.a + p.b;`,
      "}",
      "",
    ].join("\n");

    const mainPath = join(dir, "tu.cpp");
    const baseSrc = buildSrc({});
    writeFileSync(mainPath, baseSrc);
    const baseFlags = ["-O0", "-DFOO=1", `-I${incOverride}`, `-I${incBase}`];
    const baseIr = compileNormalizedIr(mainPath, dir, baseFlags);
    expect(baseIr).toContain("seq_cst");
    const baseEx = await extractWithClang({ file: mainPath, cwd: dir, projectRoot: dir, includeDirs: [incOverride, incBase], defines: ["FOO=1"] });
    expect(baseEx.ok).toBe(true);
    expect(baseEx.negative_dep_probes).toContain("inc_override/cfg.hpp");
    const baseHash = computeClosureHash(
      makeClosure(["-std=c++23", "-O0", "-DFOO=1", "-Iinc_override", "-Iinc_base"], { "tu.cpp": baseSrc, "inc_base/cfg.hpp": readFileSync(baseCfg, "utf8") }, baseEx.negative_dep_probes),
    ).closure_hash;

    // 1. Comment & whitespace-only mutation => normalized LLVM IR is IDENTICAL!
    writeFileSync(mainPath, buildSrc({ comments: true }));
    const commentIr = compileNormalizedIr(mainPath, dir, baseFlags);
    expect(commentIr).toBe(baseIr);

    // 2. Semantic mutations: EVERY single one MUST change BOTH LLVM IR and closure_hash!
    const sourceMutations: Array<{ name: string; src: string; flags?: string[]; normArgv?: string[] }> = [
      { name: "memory_order_seq_cst -> memory_order_relaxed", src: buildSrc({ memOrder: "memory_order_relaxed" }) },
      { name: "constant 42 -> 43", src: buildSrc({ num: 43 }) },
      { name: "struct field reorder", src: buildSrc({ swapFields: true }) },
      { name: "-O0 -> -O2", src: baseSrc, flags: ["-O2", "-DFOO=1", `-I${incOverride}`, `-I${incBase}`], normArgv: ["-std=c++23", "-O2", "-DFOO=1", "-Iinc_override", "-Iinc_base"] },
      { name: "-DFOO=1 -> -DFOO=2", src: baseSrc, flags: ["-O0", "-DFOO=2", `-I${incOverride}`, `-I${incBase}`], normArgv: ["-std=c++23", "-O0", "-DFOO=2", "-Iinc_override", "-Iinc_base"] },
    ];
    for (const m of sourceMutations) {
      writeFileSync(mainPath, m.src);
      const ir = compileNormalizedIr(mainPath, dir, m.flags ?? baseFlags);
      expect(ir).not.toBe(baseIr);
      const ch = computeClosureHash(
        makeClosure(m.normArgv ?? ["-std=c++23", "-O0", "-DFOO=1", "-Iinc_override", "-Iinc_base"], { "tu.cpp": m.src, "inc_base/cfg.hpp": readFileSync(baseCfg, "utf8") }, baseEx.negative_dep_probes),
      );
      expect(ch.closure_complete).toBe(true);
      expect(ch.closure_hash).not.toBe(baseHash);
    }

    // Also verify real std::atomic<uint64_t> std::memory_order_seq_cst -> std::memory_order_relaxed flips LLVM IR + closure_hash
    const stdAtomicPath = join(dir, "std_atomic.cpp");
    const stdSeq = "#include <atomic>\nuint64_t f(std::atomic<uint64_t>& a) { return a.load(std::memory_order_seq_cst); }\n";
    const stdRel = "#include <atomic>\nuint64_t f(std::atomic<uint64_t>& a) { return a.load(std::memory_order_relaxed); }\n";
    writeFileSync(stdAtomicPath, stdSeq);
    const stdSeqIr = compileNormalizedIr(stdAtomicPath, dir, ["-O0"]);
    writeFileSync(stdAtomicPath, stdRel);
    const stdRelIr = compileNormalizedIr(stdAtomicPath, dir, ["-O0"]);
    expect(stdRelIr).not.toBe(stdSeqIr);
    expect(computeClosureHash(makeClosure(["-std=c++23", "-O0"], { "std_atomic.cpp": stdRel })).closure_hash).not.toBe(
      computeClosureHash(makeClosure(["-std=c++23", "-O0"], { "std_atomic.cpp": stdSeq })).closure_hash,
    );

    // 3. Earlier -I shadowing header mutation => LLVM IR AND closure_hash (via negativeDepProbes + resolved header) both change!
    writeFileSync(mainPath, baseSrc);
    const shadowCfg = join(incOverride, "cfg.hpp");
    writeFileSync(shadowCfg, "#pragma once\ninline constexpr int kCfg = 999;\n");
    const shadowIr = compileNormalizedIr(mainPath, dir, baseFlags);
    expect(shadowIr).not.toBe(baseIr);
    const shadowEx = await extractWithClang({ file: mainPath, cwd: dir, projectRoot: dir, includeDirs: [incOverride, incBase], defines: ["FOO=1"] });
    expect(shadowEx.ok).toBe(true);
    expect(shadowEx.negative_dep_probes).not.toContain("inc_override/cfg.hpp");
    const shadowHash = computeClosureHash(
      makeClosure(["-std=c++23", "-O0", "-DFOO=1", "-Iinc_override", "-Iinc_base"], { "tu.cpp": baseSrc, "inc_override/cfg.hpp": readFileSync(shadowCfg, "utf8") }, shadowEx.negative_dep_probes),
    ).closure_hash;
    expect(shadowHash).not.toBe(baseHash);
  }, 30_000);

  test("clang++ -Xclang -dump-raw-tokens differential agrees with stripCommentsAndStrings & scanIncompleteClosure", () => {
    const dir = mkTmp("bp-meta-tok-");
    writeFileSync(join(dir, "local.h"), "#pragma once\nextern \"C\" void* dlopen(const char*, int);\n");
    writeFileSync(join(dir, "tail.h"), "#pragma once\ninline constexpr int kTail = 1;\n");
    const corpus = [
      '#include "local.h"',
      "long big_num = 1'000'000;",
      '// fake comment dlopen("comment.so", 0)',
      'const char* raw = R"d(/* fake */ dlopen("x"))d";',
      'const char* str = "dlopen(\\"fake\\")";',
      "void* load_real() {",
      '  return dlopen\n("real.so", 0);',
      "}",
      '#\\\ninclude "tail.h"',
      "",
    ].join("\n");
    const srcPath = join(dir, "corpus.cpp");
    writeFileSync(srcPath, corpus);

    const dump = spawnSync("clang++", ["-std=c++23", "-fsyntax-only", "-Xclang", "-dump-raw-tokens", srcPath], {
      cwd: dir,
      encoding: "utf8",
      maxBuffer: 4 * 1024 * 1024,
    });
    expect(dump.status).toBe(0);
    // Count real raw_identifier 'dlopen' tokens emitted by Clang's lexer (excludes comments, raw strings, quoted strings)
    const clangDlopenTokens = [...dump.stderr.matchAll(/^raw_identifier\s+'dlopen'.*Loc=<[^:>]+:(\d+):\d+>/gm)].map((m) => Number(m[1]));
    expect(clangDlopenTokens).toEqual([7]);
    // Clang also lexes `1'000'000` as a single numeric_constant (not a char literal)
    expect(dump.stderr).toContain("numeric_constant '1'000'000'");

    // Our lexer must agree: digit separator preserved, fake dlopen in comments/raw/quoted strings stripped, real multiline dlopen caught!
    const stripped = stripCommentsAndStrings(corpus, false);
    expect(stripped).toContain("1'000'000");
    expect(stripped).not.toContain("comment.so");
    expect(stripped).not.toContain("/* fake */");
    expect(stripped).not.toContain("fake");

    const findings = scanIncompleteClosure("corpus.cpp", corpus);
    const dlopenFindings = findings.filter((f) => f.reason === "DLOPEN");
    expect(dlopenFindings.length).toBe(clangDlopenTokens.length);
    expect(dlopenFindings[0]!.line).toBe(7);
    expect(dlopenFindings[0]!.evidence).toContain("dlopen");
    expect(findings.some((f) => f.reason === "MACRO_INCLUDE")).toBe(false);

    // Backslash-newline spliced macro #include MUST still be caught as MACRO_INCLUDE
    const macroSplice = scanIncompleteClosure("splice.cpp", "#\\\ninclude MY_DYN_HDR\n");
    expect(macroSplice.map((f) => f.reason)).toContain("MACRO_INCLUDE");
  });
});

// ---------------------------------------------------------------------------
// 3. Cross-Host C++ ABI / 128B-vs-64B Probe TU (S03-01)
// ---------------------------------------------------------------------------

describe("S03-01: cross-host C++ ABI / 128B-vs-64B probe TU", () => {
  test("probeHostCacheLineAbi verifies 64-bit ABI, flags Probe64 on M4 (128B) only, and keeps Probe128 clean", async () => {
    const probe = await probeHostCacheLineAbi();
    expect(probe.ok).toBe(true);
    expect(probe.target_triple.length).toBeGreaterThan(0);
    expect(probe.pointer_bytes).toBe(8);
    expect(probe.long_bytes).toBe(8);
    expect(probe.cplusplus.length).toBeGreaterThan(0);
    expect(probe.byte_order.length).toBeGreaterThan(0);
    expect(probe.alignas128_clean).toBe(true);

    const byName = new Map(probe.records.map((r) => [r.name, r]));
    expect(byName.get("Probe64")?.effective_alignas).toBe(64);
    expect(byName.get("Probe128")?.effective_alignas).toBe(128);

    const m4Probe64 = probe.cache_line_warnings.filter((w) => w.record === "Probe64" && w.target === "M4");
    expect(m4Probe64.length).toBe(1);
    expect(m4Probe64[0]!.flag).toBe("CACHE_LINE_UNDERALIGNED_64_LT_128");
    expect(m4Probe64[0]!.risk).toBe("abi_break");
    expect(probe.cache_line_warnings.some((w) => w.record === "Probe64" && w.target === "GB10")).toBe(false);
    expect(probe.cache_line_warnings.some((w) => w.record === "Probe128")).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// 4. SQLite W3E-06 Safety Audit
// ---------------------------------------------------------------------------

describe("W3E-06: SQLite readonly safety audit (bounded FK orphans, WAL starvation, unsafe WAL FS)", () => {
  test("bounded PRAGMA foreign_key_check caps at maxFkOrphans and reports truncation", () => {
    const p = join(mkTmp("bp-sq-fk-"), "fk.db");
    const db = new Database(p);
    db.run("PRAGMA foreign_keys = OFF");
    db.run("CREATE TABLE parent(id INTEGER PRIMARY KEY)");
    db.run("CREATE TABLE child(id INTEGER PRIMARY KEY, pid INTEGER REFERENCES parent(id))");
    for (let i = 1; i <= 5; i++) db.run("INSERT INTO child VALUES (?, ?)", [i, 999]);
    db.close();

    const audit = auditSqliteSafety(p, { maxFkOrphans: 3, filesystemType: "apfs" });
    expect(audit.ok).toBe(false);
    expect(audit.fk_orphans_found).toBe(3);
    expect(audit.fk_orphans_truncated).toBe(true);
    expect(audit.fk_orphan_sample.length).toBe(3);
    expect(audit.flags).toContain("SQLITE_FK_ORPHANS_FOUND");
  });

  test("uncheckpointed WAL held open by concurrent reader flags WAL_CHECKPOINT_STARVATION", () => {
    const p = join(mkTmp("bp-sq-wal-"), "wal.db");
    const writer = new Database(p);
    const reader = new Database(p, { readonly: true });
    try {
      writer.run("PRAGMA journal_mode = WAL");
      writer.run("CREATE TABLE items(id INTEGER PRIMARY KEY, body TEXT NOT NULL)");
      writer.run("INSERT INTO items VALUES (1, 'seed')");
      // Hold an active read snapshot so WAL cannot be checkpointed back into the main DB
      reader.run("BEGIN");
      reader.query("SELECT count(*) FROM items").get();
      for (let i = 2; i <= 40; i++) writer.run("INSERT INTO items VALUES (?, ?)", [i, "x".repeat(256)]);

      const audit = auditSqliteSafety(p, { maxWalBytes: 1024, filesystemType: "apfs" });
      expect(audit.ok).toBe(false);
      expect(audit.journal_mode.toLowerCase()).toBe("wal");
      expect(audit.wal_bytes).toBeGreaterThan(1024);
      expect(audit.flags).toContain("WAL_CHECKPOINT_STARVATION");
      expect(audit.flags).not.toContain("UNSAFE_SQLITE_WAL_FILESYSTEM");
    } finally {
      try { reader.run("ROLLBACK"); } catch { /* ignore */ }
      reader.close();
      writer.close();
    }
  });

  test("WAL on virtiofs/nfs flags UNSAFE_SQLITE_WAL_FILESYSTEM; clean apfs/ext4 & live local FS pass", () => {
    const p = join(mkTmp("bp-sq-fs-"), "fs.db");
    const db = new Database(p);
    db.run("PRAGMA journal_mode = WAL");
    db.run("CREATE TABLE parent(id INTEGER PRIMARY KEY)");
    db.run("CREATE TABLE child(id INTEGER PRIMARY KEY, pid INTEGER REFERENCES parent(id))");
    db.run("INSERT INTO parent VALUES (1)");
    db.run("INSERT INTO child VALUES (1, 1)");
    db.close();

    for (const badFs of ["virtiofs", "nfs", "fuseblk", "fusefs", "macfuse", "glusterfs", "unknown"]) {
      const bad = auditSqliteSafety(p, { filesystemType: badFs });
      expect(bad.ok).toBe(false);
      expect(bad.filesystem_type).toBe(badFs);
      expect(bad.flags).toContain("UNSAFE_SQLITE_WAL_FILESYSTEM");
    }

    for (const goodFs of ["apfs", "ext4"]) {
      const good = auditSqliteSafety(p, { filesystemType: goodFs });
      expect(good.ok).toBe(true);
      expect(good.flags).toEqual([]);
      expect(good.fk_orphans_found).toBe(0);
      expect(good.fk_orphans_truncated).toBe(false);
    }

    // Live OS probe on macOS/Linux (no filesystemType override) detects real local FS and passes cleanly
    const live = auditSqliteSafety(p);
    expect(live.ok).toBe(true);
    expect(live.flags).toEqual([]);
    expect(live.filesystem_type).not.toBe("unknown");
  });
});
