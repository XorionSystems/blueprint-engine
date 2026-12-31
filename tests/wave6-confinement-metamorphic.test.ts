import { afterAll, describe, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { computeClosureHash, scanIncompleteClosure, stripCommentsAndStrings, type ClosureInput } from "../packages/forge/truth1-static/closure-hash.ts";
import { confineResolvedPaths, extractWithClang, parseMakeDeps, probeHostCacheLineAbi, scrubClangStderr, stripPch } from "../packages/forge/truth1-static/scip-clang-adapter.ts";
import { extractSeams } from "../packages/forge/truth1-static/seam-extractor.ts";
import { auditSqliteSafety } from "../packages/ingest/src/db-intake.ts";

const REPO_ROOT = resolve(import.meta.dir, "..");
const tmps: string[] = [];
const mkTmp = (prefix = "bp-w6-lane2-") => { const d = mkdtempSync(join(tmpdir(), prefix)); tmps.push(d); return d; };
afterAll(() => { for (const d of tmps) rmSync(d, { recursive: true, force: true }); });
const put = (dir: string, files: Record<string, string>) => {
  for (const [p, body] of Object.entries(files)) { mkdirSync(dirname(join(dir, p)), { recursive: true }); writeFileSync(join(dir, p), body); }
};
const expectProps = (o: object, want: Record<string, unknown>) => {
  for (const [k, v] of Object.entries(want)) expect((o as Record<string, unknown>)[k], k).toEqual(v);
};
function compileNormalizedIr(file: string, cwd: string, extraFlags: string[] = []): string {
  const r = spawnSync("clang++", ["-std=c++23", "-S", "-emit-llvm", ...extraFlags, "-o", "-", file], { cwd, encoding: "utf8", maxBuffer: 16 * 1024 * 1024 });
  expect(r.status).toBe(0);
  return r.stdout.split("\n").filter((l) => !l.startsWith("; ModuleID") && !l.startsWith("source_filename =") && !l.trimStart().startsWith(";")).join("\n").trim();
}
const makeClosure = (argv: string[], transitiveFiles: Record<string, string>, negativeDepProbes: string[] = []): ClosureInput => ({
  argv, transitiveFiles, negativeDepProbes, compilerDigest: "clang-21", sysrootDigest: "macos-sdk", targetTriple: "arm64-apple-darwin",
  indexerVersion: "idx-1", linkerDigest: "ld64", scopedDepClosureDigest: "dep-1", scopedCodegenDigest: "gen-1", scopedEnvHash: "env-1",
});
const assertUnsafe = (res: Awaited<ReturnType<typeof extractWithClang>>, ...noLeaks: string[]) => {
  expectProps(res, { ok: false, precision_tier: "LEXICAL_CANDIDATE", records: [], functions: [], transitive_headers: [] });
  expect(res.diagnostics).toContain("UNSAFE_INCLUDE_OR_EMBED");
  for (const s of noLeaks) expect(res.diagnostics).not.toContain(s);
};
const mkDb = (prefix: string, sql: string) => { const p = join(mkTmp(prefix), "t.db"), db = new Database(p); db.run(sql); return { p, db }; };

describe("SUB-15 & S17-05: post-clang realpath confinement and stderr scrubbing", () => {
  test("SUB-15: legacy regex hasUnsafeHostPathDirective is completely deleted from scip-clang-adapter.ts", () => {
    expect(readFileSync(resolve(REPO_ROOT, "packages/forge/truth1-static/scip-clang-adapter.ts"), "utf8")).not.toContain("hasUnsafeHostPathDirective");
  });
  test.each<[string, (dir: string) => string[], string[]]>([
    ['direct #include "/etc/passwd" fails closed with UNSAFE_INCLUDE_OR_EMBED and zero /etc/passwd exfiltration',
      (d) => (put(d, { "direct.cpp": '#include "/etc/passwd"\nint main() { return 0; }\n' }), ["direct.cpp"]), ["root:", "Nobody", "User Database"]],
    ["in-repo symlink evil.h -> /etc/passwd fails closed with UNSAFE_INCLUDE_OR_EMBED and zero leak",
      (d) => (symlinkSync("/etc/passwd", join(d, "evil.h")), put(d, { "main.cpp": '#include "evil.h"\nint main() { return 0; }\n' }), ["main.cpp"]), ["root:", "User Database"]],
    ["transitive header symlink main.cpp -> a.h -> symlink_outside.h fails closed with UNSAFE_INCLUDE_OR_EMBED",
      (d) => {
        const ext = mkTmp("bp-conf-trans-ext-");
        put(ext, { "outside.h": "#pragma once\nstruct SecretOutside { int secret_val = 7; };\n" }); symlinkSync(join(ext, "outside.h"), join(d, "symlink_outside.h"));
        put(d, { "a.h": '#pragma once\n#include "symlink_outside.h"\n', "main.cpp": '#include "a.h"\nint f() { SecretOutside s; return s.secret_val; }\n' }); return ["main.cpp"];
      }, ["SecretOutside"]],
    ["#embed path traversal (missing 5-up and real 8-up /etc/passwd) fails closed with zero leak",
      (d) => (put(d, { "embed5.cpp": 'const unsigned char a[] = {\n#embed "../../../../../etc/passwd"\n};\n', "embed_real.cpp": 'const unsigned char b[] = {\n#embed "../../../../../../../../../../etc/passwd"\n};\n' }), ["embed5.cpp", "embed_real.cpp"]), ["root:"]],
  ])("%s", async (_name, setup, noLeaks) => {
    const dir = mkTmp("bp-conf-");
    for (const f of setup(dir)) assertUnsafe(await extractWithClang({ file: join(dir, f), cwd: dir, projectRoot: dir }), ...noLeaks);
  });
  test("valid local headers + <cstdint> pass confinement with COMPILER_EXACT", async () => {
    const dir = mkTmp("bp-conf-valid-");
    put(dir, { "local.h": "#pragma once\ninline constexpr int kLocal = 9;\n", "ok.cpp": '#include <cstdint>\n#include "local.h"\nstruct alignas(128) Good { uint64_t x; };\nint val() { return kLocal; }\n' });
    const res = await extractWithClang({ file: join(dir, "ok.cpp"), cwd: dir, projectRoot: dir });
    expectProps(res, { ok: true, precision_tier: "COMPILER_EXACT", diagnostics: "" });
    expect(res.transitive_headers.some((h) => h.endsWith("local.h"))).toBe(true);
    expect(res.records.map((r) => r.name)).toContain("Good");
    expect(res.functions.map((f) => f.name)).toContain("val");
  });
  test("confineResolvedPaths rejects prefix collisions & dangling symlinks; scrubClangStderr removes excerpts & redacts host paths", () => {
    const base = mkTmp("bp-conf-unit-"), proj = join(base, "proj"), sib = join(base, "proj-evil");
    put(base, { "proj/ok.h": "", "proj-evil/leak.h": "" });
    symlinkSync("/etc/nonexistent_secret_file", join(proj, "dangling.h"));
    const chk = confineResolvedPaths([join(proj, "ok.h"), join(sib, "leak.h"), join(proj, "dangling.h")], proj, []);
    expectProps(chk, { ok: false });
    expect(chk.escaped.length).toBe(2);
    const scrubbed = scrubClangStderr([
      `In file included from ${join(proj, "a.cpp")}:1:`, "/etc/passwd:10:1: error: unknown type name 'root'",
      "   10 | root:*:0:0:System Administrator:/var/root:/bin/sh", "      | ^~~~",
      `${join(proj, "a.cpp")}:3:5: error: expected ';'`, "    3 | int bad", "      |     ^", "      ^~~~",
    ].join("\n"), proj);
    for (const bad of ["/etc/passwd", "root:*:0:0", "unknown type name 'root'", "    3 | int bad", "^~~~"]) expect(scrubbed).not.toContain(bad);
    for (const ok of ["[REDACTED_HOST_PATH]", "expected ';'"]) expect(scrubbed).toContain(ok);
    const spaceScrub = scrubClangStderr(
      "/Users/victim/My Project/secret.h:1:1: error: boom\nfoo:/etc/shadow\nfatal error: '/Users/John Doe/secret proj/x.h' file not found\ncannot open /Users/John Doe/secret proj/y.h\nIn file included from /Users/John Doe/secret proj/z.h:3:\nfatal: cannot open /Users/John Q Smith/work/x.h now",
      proj,
    );
    for (const bad of ["Project/secret.h", "/etc/shadow", "Doe/secret", "proj/x.h", "proj/y.h", "proj/z.h", "Q Smith"]) expect(spaceScrub).not.toContain(bad);
    for (const ok of ["foo:[REDACTED_HOST_PATH]", "fatal: cannot open [REDACTED_HOST_PATH] now"]) expect(spaceScrub).toContain(ok);
  });
  test("Critic B P1 #3/#4/#5: POSIX symlink-before-.. confinement, Make dep unescaping (#embed x#/x$), and -Xclang -include-pch fail closed", async () => {
    if (process.platform === "darwin") expect(confineResolvedPaths(["/var/../Users"], "/Users", []).ok).toBe(false);
    const base = mkTmp("bp-conf-dotdot-"), proj = join(base, "proj"), extSub = join(base, "ext/sub");
    put(base, { "ext/secret.h": "#pragma once\ninline constexpr int kSec = 99;\n", "proj/dot.cpp": '#include "link/../secret.h"\nint f() { return kSec; }\n' });
    mkdirSync(extSub, { recursive: true });
    symlinkSync(extSub, join(proj, "link"));
    expect(confineResolvedPaths(["link/../secret.h"], proj, [], proj).ok).toBe(false);
    expect(confineResolvedPaths([`${proj}/link/../secret.h`], proj, []).ok).toBe(false);
    const dotRes = await extractWithClang({ file: join(proj, "dot.cpp"), cwd: proj, projectRoot: proj });
    expect(dotRes.ok).toBe(false); expect(dotRes.diagnostics).toContain("UNSAFE_INCLUDE_OR_EMBED");
    expect(parseMakeDeps("a.o: a.cpp x\\# y$$ z\\ w a\\\\#")).toEqual(["x#", "y$", "z w", "a\\#"]);
    for (const [sym, tag] of [["x#", "hash"], ["x$", "dollar"]] as const) {
      symlinkSync("/etc/passwd", join(proj, sym)); put(proj, { [`emb_${tag}.cpp`]: `const unsigned char b[] = {\n#embed "${sym}"\n};\n` });
      const embRes = await extractWithClang({ file: join(proj, `emb_${tag}.cpp`), cwd: proj, projectRoot: proj });
      expect(embRes.ok).toBe(false); expect(embRes.diagnostics).toContain("UNSAFE_INCLUDE_OR_EMBED"); expect(embRes.diagnostics).not.toContain("root:");
    }
    const xprep = stripPch([{
      directory: join(proj, "sub"), file: "a.cpp", arguments: [
        "clang++", "-Xpreprocessor", "-load", "-Xpreprocessor", "evil.so",
        "-Wp,-DFOO,-load,/x.so", "-Wp,-DFOO,-add-plugin,p", "-Wp,-DFOO,-plugin,p", "-Wp,-DFOO,-Xclang,-load",
        "-Wl,-O1,--plugin,/y.so", "--config-user-dir=/tmp/evilcfg", "--config-system-dir=/tmp/evilcfg", "--no-default-config",
        "--include=pre.PCH", "-Xclang", "-include", "-Xclang", "other.pch", "-Xclang", "-imacros", "-Xclang", "m.h", "-Xclang", "-isystem", "-Xclang", "rel", "a.cpp",
      ],
    }], { projectRoot: proj });
    expect(xprep.report.problems.filter((p) => p.includes("UNSAFE_COMPILER_FLAG")).length).toBe(9);
    expect(xprep.report.header_order_preserved).toBe(true);
    const xArgs = xprep.entries[0]!.arguments!;
    for (const gone of ["-load", "evil.so", "--include=pre.PCH", "other.pch", join(proj, "sub", "-Xclang")]) expect(xArgs).not.toContain(gone);
    expect(xArgs.some((a) => /\/[xy]\.so|-add-plugin|-plugin|--config|--no-default-config/.test(a))).toBe(false);
    for (const kept of [join(proj, "sub", "m.h"), join(proj, "sub", "rel")]) expect(xArgs).toContain(kept);
    const chOf = (argv: string[]) => computeClosureHash(makeClosure(argv, { "a.cpp": "int x = 1;\n" }));
    for (const argv of [
      ["-Xclang", "-include-pch", "-Xclang", "pre.pch", "a.cpp"], ["-Xclang", "-include-pch", "pre.pch", "a.cpp"], ["-Xclang", "-include-pch=pre.pch", "a.cpp"],
      ["-Xclang", "-include", "-Xclang", "pre.pch", "a.cpp"], ["-Wp,-DFOO,-include-pch,pre.pch", "a.cpp"], ["--include=pre.pch", "a.cpp"], ["-include", "pre.PCH", "a.cpp"],
    ]) {
      const ch = chOf(argv);
      expectProps(ch, { closure_complete: false, trust_state: "CLOSURE_INCOMPLETE_UNVERIFIED" });
      expect(ch.incomplete.some((f) => f.reason === "PCH_FLAG_UNSUPPORTED")).toBe(true);
    }
    for (const argv of [["--include=missing.h", "a.cpp"], ["-Xclang", "-imacros", "-Xclang", "missing_m.h", "a.cpp"]]) expect(chOf(argv).incomplete.some((f) => f.reason === "MISSING_FORCED_INCLUDE")).toBe(true);
    expect(chOf(["-Xpreprocessor", "-D", "-Xpreprocessor", "FOO=1", "a.cpp"]).closure_hash).not.toBe(chOf(["-Xpreprocessor", "-D", "-Xpreprocessor", "FOO=2", "a.cpp"]).closure_hash);
    expect(chOf(["-Wp,-isystem,/inc1", "a.cpp"]).closure_hash).not.toBe(chOf(["-Wp,-isystem,/inc2", "a.cpp"]).closure_hash);
    expect(scanIncompleteClosure("mc4.cpp", '#include /*\n*/ "ok.h"\n').some((f) => f.reason === "MACRO_INCLUDE")).toBe(false);
    const lnSrc = 'int a = 1 + \\\n2;\n#include DYN\ndlopen("x",0);\n';
    for (const [f, src, reason, line] of [
      ["mc1.cpp", "#include /*\n*/ FOO\n", "MACRO_INCLUDE", 1], ["mc2.cpp", "# /*\n*/ include /*\n*/ FOO\n", "MACRO_INCLUDE", 1],
      ["mc3.cpp", "/*\n*/\n#include FOO\n", "MACRO_INCLUDE", 3], ["mc3b.cpp", "/* x\n y */ #include FOO\n", "MACRO_INCLUDE", 2],
      ["sp2.cpp", 'x = \\\ndlopen("a");', "DLOPEN", 2], ["cr1.cpp", "int x;\r#include FOO\r", "MACRO_INCLUDE", 2],
      ["cr2.cpp", '// c\rdlopen("a",1);\n', "DLOPEN", 2], ["ln.cpp", lnSrc, "MACRO_INCLUDE", 3], ["ln.cpp", lnSrc, "DLOPEN", 4],
    ] as const) expect(scanIncompleteClosure(f, src).find((x) => x.reason === reason)?.line).toBe(line);
    const sharedDlopen: ReadonlyArray<readonly [string, string]> = [
      ["cpp.h", 'const char* s = R"x(")x"; void f(){dlopen(p,0);}\n'], ["objc.m", 'char*s=R"(a"; dlopen(p,0); //)"\n'],
      ["up.CPP", 'const char*a=R"x(" )x"; void f(){dlopen("l",0);} const char*b=R"y(" )y";\n'], ["re1.ts", "const re=/'/; dlopen(x);\n"],
      ["xlr.cpp", '#define XLR\nconst char* s = XLR"x("; dlopen(p,0); /* )x" */\n'], ["bmp.cpp", 'int \u{1D431}R"(" ; dlopen(h,1); //)";\n'],
      ["tri_off.cpp", "// c ??/\ndlopen(h,1);\n"], ["tri_q1.cpp", "char c='??/'' ; dlopen(h,0);\n"], ["tri_q2.cpp", 'const char*s="??/"" ; dlopen(h,0); "";\n'],
      ["re_if.js", 'if (x) /"/.test(y); process.dlopen(m,1);\n'], ["re_obj.js", 'let r = {a:1}/1; process.dlopen(m,"x") // /\n'],
      ["re_both.js", 'if (x) /"/.test(y); let r = {a:1}/1; process.dlopen(m,"x") // /\n'], ["tpl_nest.js", "var x = `${'}'+'`'}`; process.dlopen(m);\n"],
      ["u2028.js", "// x\u2028process.dlopen(m)"], ["fndecl.js", 'x=1; function f(){} /"/.test(y); process.dlopen(m)'],
      ["memkw.js", "x = o.of / 2; process.dlopen(m); y = 4 / 1"], ["jsx1.tsx", "const a = <p>don't</p>; process.dlopen(m)"],
      ["jsx2.tsx", "const a = <a>http://x</a>; process.dlopen(m)"], ["py.py", "x = 1 // 1; ctypes.CDLL(p)"],
      ["rs.rs", "fn f<'a>(p:&str){ libc::dlopen(p.as_ptr(),2); }"], ["brk.js", 'process["dlopen"](m,p)'],
    ];
    const scanOnly: ReadonlyArray<readonly [string, string, string]> = [
      ["d.cpp", "%:include DYNAMIC_HDR\n", "MACRO_INCLUDE"], ["t.cpp", "??=include DYNAMIC_HDR\n", "MACRO_INCLUDE"],
      ...([
        ["ws.cpp", 'dl\\ \nopen("x",0);\n'], ["tg.cpp", 'dl??/\nopen("x",0);\n'], ["up_sp.CPP", 'dlo\\\npen("x",0);\n'],
        ["raw.c", '#define R\nconst char* s = R"(x"; dlopen("a",0); const char* t = ")";\n'], ["raw.h", '#define R\nconst char* s = R"(x"; dlopen("a",0); const char* t = ")";\n'],
        ["utf.cpp", '#define éR\nconst char* s = éR"x("; dlopen(p,0); /* )x" */\n'], ["gnu_raw.c", 'const char*s=R"(")" ; dlopen(h,0); "\n'],
        ["dkw.js", "x = $in / 2; process.dlopen(m); y = 4 / 1"], ["ind.cpp", 'void*(*f)(const char*,int) = dlopen; (dlopen)("x",0);\n'],
        ["sw.cpp", 'void f(int x){switch(x){case\'a\': dlopen("x",0);}}'], ["bt.cpp", '#if 0\n`\n#endif\nvoid g(){dlopen("x",0);}'],
      ] as const).map(([p, c]) => [p, c, "DLOPEN"] as const),
    ];
    const seamOnly: ReadonlyArray<readonly [string, string, string]> = [
      ...([
        ["a.c", '#define R const char *p =\nR"(" ; const char*q = getenv(k); const char *s = ")";\n'],
        ["a.h", '#define R const char *p =\nR"(" ; const char*q = getenv(k); const char *s = ")";\n'],
        ["re2.ts", "/[/*]/; process.env[k]; /* */\n"], ["ts_comment.ts", "// x \\\nprocess.env[k];\n"],
        ["b.cpp", "char*q=getenv(\nk);\n"], ["c.cpp", "char*q=get\\\nenv(k);\n"], ["d.ts", "const v = process.env\n[k];\n"],
      ] as const).map(([p, c]) => [p, c, "DYNAMIC_ENV_KEY"] as const),
      ...([["a.inc", 'R"(" )"; dlopen(h,1); //"\n'], ["tri_on.cpp", 'dl??/\nopen(h,1);\n'], ["alt.c++", 'void f(){ dlopen("x",0); }\n'], ["e.cpp", 'void* h = dl\\\nopen("x.so", 0);\n']] as const).map(([p, c]) => [p, c, "DLOPEN"] as const),
    ];
    for (const [p, c, w] of [...sharedDlopen.map(([p, c]) => [p, c, "DLOPEN"] as const), ...scanOnly]) expect(scanIncompleteClosure(p, c).some((f) => f.reason === w)).toBe(true);
    for (const [path, content, want] of [...sharedDlopen.map(([p, c]) => [p, c, "DLOPEN"] as const), ...seamOnly]) {
      const se = extractSeams([{ path, content }]);
      expect(se.receipt_state).toBe("SEAM_COVERAGE_INCOMPLETE");
      expect(se.dynamic.some((d) => d.reason === want)).toBe(true);
    }
  });
});

describe("S15-03: metamorphic LLVM IR closure soundness and clang raw-token lexer differential", () => {
  test("comment/whitespace-only edits keep LLVM IR identical while all 6 semantic mutations change LLVM IR and closure hash (0 false-fresh)", async () => {
    const dir = mkTmp("bp-meta-ir-"), incOverride = join(dir, "inc_override"), incBase = join(dir, "inc_base"), mainPath = join(dir, "tu.cpp");
    mkdirSync(incOverride, { recursive: true });
    put(dir, { "inc_base/cfg.hpp": "#pragma once\ninline constexpr int kCfg = 10;\n" });
    const buildSrc = (o: { memOrder?: string; num?: number; swapFields?: boolean; comments?: boolean }) =>
      `${o.comments ? "/* extra block comment\n   spanning lines */\n// line comment\n" : ""}#include <cstdint>\n#include "cfg.hpp"\n#ifndef FOO\n#define FOO 1\n#endif\nenum memory_order { memory_order_relaxed = __ATOMIC_RELAXED, memory_order_seq_cst = __ATOMIC_SEQ_CST };\n${o.swapFields ? "struct Payload { uint32_t b; uint64_t a; };" : "struct Payload { uint64_t a; uint32_t b; };"}\nuint64_t run_op(uint64_t* v, Payload p) {\n${o.comments ? "  // whitespace + comment only mutation\n" : ""}  return __atomic_load_n(v, ${o.memOrder ?? "memory_order_seq_cst"}) + ${o.num ?? 42} + FOO + kCfg + p.a + p.b;\n}\n`;
    const baseSrc = buildSrc({}), flagsOf = (o: string, d: string) => [o, d, `-I${incOverride}`, `-I${incBase}`];
    const normOf = (o: string, d: string) => ["-std=c++23", o, d, "-Iinc_override", "-Iinc_base"], baseFlags = flagsOf("-O0", "-DFOO=1"), baseNorm = normOf("-O0", "-DFOO=1");
    const runEx = () => extractWithClang({ file: mainPath, cwd: dir, projectRoot: dir, includeDirs: [incOverride, incBase], defines: ["FOO=1"] });
    writeFileSync(mainPath, baseSrc);
    const baseIr = compileNormalizedIr(mainPath, dir, baseFlags), baseEx = await runEx();
    expect(baseIr).toContain("seq_cst");
    expect(baseEx.ok).toBe(true);
    expect(baseEx.negative_dep_probes).toContain("inc_override/cfg.hpp");
    const cfgBody = readFileSync(join(incBase, "cfg.hpp"), "utf8");
    const baseHash = computeClosureHash(makeClosure(baseNorm, { "tu.cpp": baseSrc, "inc_base/cfg.hpp": cfgBody }, baseEx.negative_dep_probes)).closure_hash;
    writeFileSync(mainPath, buildSrc({ comments: true }));
    expect(compileNormalizedIr(mainPath, dir, baseFlags)).toBe(baseIr);
    for (const [src, fl, na] of [
      [buildSrc({ memOrder: "memory_order_relaxed" }), baseFlags, baseNorm], [buildSrc({ num: 43 }), baseFlags, baseNorm],
      [buildSrc({ swapFields: true }), baseFlags, baseNorm], [baseSrc, flagsOf("-O2", "-DFOO=1"), normOf("-O2", "-DFOO=1")],
      [baseSrc, flagsOf("-O0", "-DFOO=2"), normOf("-O0", "-DFOO=2")],
    ] as const) {
      writeFileSync(mainPath, src);
      expect(compileNormalizedIr(mainPath, dir, [...fl])).not.toBe(baseIr);
      const ch = computeClosureHash(makeClosure([...na], { "tu.cpp": src, "inc_base/cfg.hpp": cfgBody }, baseEx.negative_dep_probes));
      expect(ch.closure_complete).toBe(true);
      expect(ch.closure_hash).not.toBe(baseHash);
    }
    const stdPath = join(dir, "std_atomic.cpp"), stdSeq = "#include <atomic>\nuint64_t f(std::atomic<uint64_t>& a) { return a.load(std::memory_order_seq_cst); }\n", stdRel = stdSeq.replace("seq_cst", "relaxed");
    writeFileSync(stdPath, stdSeq); const stdSeqIr = compileNormalizedIr(stdPath, dir, ["-O0"]);
    writeFileSync(stdPath, stdRel); expect(compileNormalizedIr(stdPath, dir, ["-O0"])).not.toBe(stdSeqIr);
    expect(computeClosureHash(makeClosure(["-std=c++23", "-O0"], { "std_atomic.cpp": stdRel })).closure_hash).not.toBe(computeClosureHash(makeClosure(["-std=c++23", "-O0"], { "std_atomic.cpp": stdSeq })).closure_hash);
    put(dir, { "tu.cpp": baseSrc, "inc_override/cfg.hpp": "#pragma once\ninline constexpr int kCfg = 999;\n" });
    expect(compileNormalizedIr(mainPath, dir, baseFlags)).not.toBe(baseIr);
    const shadowEx = await runEx();
    expect(shadowEx.ok).toBe(true);
    expect(shadowEx.negative_dep_probes).not.toContain("inc_override/cfg.hpp");
    expect(computeClosureHash(makeClosure(baseNorm, { "tu.cpp": baseSrc, "inc_override/cfg.hpp": readFileSync(join(incOverride, "cfg.hpp"), "utf8") }, shadowEx.negative_dep_probes)).closure_hash).not.toBe(baseHash);
  }, 30_000);
  test("clang++ -Xclang -dump-raw-tokens differential agrees with stripCommentsAndStrings & scanIncompleteClosure", () => {
    const dir = mkTmp("bp-meta-tok-"), corpus = '#include "local.h"\nlong big_num = 1\'000\'000;\n// fake comment dlopen("comment.so", 0)\nconst char* raw = R"d(/* fake */ dlopen("x"))d";\nconst char* str = "dlopen(\\"fake\\")";\nvoid* load_real() {\n  return dlopen\n("real.so", 0);\n}\n#\\\ninclude "tail.h"\n';
    put(dir, { "local.h": '#pragma once\nextern "C" void* dlopen(const char*, int);\n', "tail.h": "#pragma once\ninline constexpr int kTail = 1;\n", "corpus.cpp": corpus });
    const dump = spawnSync("clang++", ["-std=c++23", "-fsyntax-only", "-Xclang", "-dump-raw-tokens", join(dir, "corpus.cpp")], { cwd: dir, encoding: "utf8", maxBuffer: 4 * 1024 * 1024 });
    expect(dump.status).toBe(0);
    const clangDlopen = [...dump.stderr.matchAll(/^raw_identifier\s+'dlopen'.*Loc=<[^:>]+:(\d+):\d+>/gm)].map((m) => Number(m[1]));
    expect(clangDlopen).toEqual([7]);
    expect(dump.stderr).toContain("numeric_constant '1'000'000'");
    const stripped = stripCommentsAndStrings(corpus, false);
    expect(stripped).toContain("1'000'000");
    for (const s of ["comment.so", "/* fake */", "fake"]) expect(stripped).not.toContain(s);
    const findings = scanIncompleteClosure("corpus.cpp", corpus), dlopenFindings = findings.filter((f) => f.reason === "DLOPEN");
    expect(dlopenFindings.length).toBe(clangDlopen.length); expect(dlopenFindings[0]!.line).toBe(7); expect(dlopenFindings[0]!.evidence).toContain("dlopen");
    expect(findings.some((f) => f.reason === "MACRO_INCLUDE")).toBe(false);
    expect(scanIncompleteClosure("splice.cpp", "#\\\ninclude MY_DYN_HDR\n").map((f) => f.reason)).toContain("MACRO_INCLUDE");
  });
});

describe("S03-01: cross-host C++ ABI / 128B-vs-64B probe TU", () => {
  test("probeHostCacheLineAbi verifies 64-bit ABI, flags Probe64 on M4 (128B) only, and keeps Probe128 clean", async () => {
    const probe = await probeHostCacheLineAbi(), byName = new Map(probe.records.map((r) => [r.name, r])), m4Probe64 = probe.cache_line_warnings.filter((w) => w.record === "Probe64" && w.target === "M4");
    expectProps(probe, { ok: true, pointer_bytes: 8, long_bytes: 8, alignas128_clean: true });
    for (const s of [probe.target_triple, probe.cplusplus, probe.byte_order]) expect(s.length).toBeGreaterThan(0);
    expect(byName.get("Probe64")?.effective_alignas).toBe(64); expect(byName.get("Probe128")?.effective_alignas).toBe(128);
    expect(m4Probe64.length).toBe(1); expectProps(m4Probe64[0]!, { flag: "CACHE_LINE_UNDERALIGNED_64_LT_128", risk: "abi_break" });
    expect(probe.cache_line_warnings.some((w) => w.record === "Probe64" && w.target === "GB10")).toBe(false);
    expect(probe.cache_line_warnings.some((w) => w.record === "Probe128")).toBe(false);
  });
});

describe("W3E-06: SQLite readonly safety audit (bounded FK orphans, WAL starvation, unsafe WAL FS)", () => {
  test("bounded PRAGMA foreign_key_check caps at maxFkOrphans and reports truncation", () => {
    const { p, db } = mkDb("bp-sq-fk-", "PRAGMA foreign_keys = OFF; CREATE TABLE parent(id INTEGER PRIMARY KEY); CREATE TABLE child(id INTEGER PRIMARY KEY, pid INTEGER REFERENCES parent(id));");
    for (let i = 1; i <= 5; i++) db.run("INSERT INTO child VALUES (?, ?)", [i, 999]);
    db.close();
    const audit = auditSqliteSafety(p, { maxFkOrphans: 3, filesystemType: "apfs" });
    expectProps(audit, { ok: false, fk_orphans_found: 3, fk_orphans_truncated: true });
    expect(audit.fk_orphan_sample.length).toBe(3); expect(audit.flags).toContain("SQLITE_FK_ORPHANS_FOUND");
  });
  test("uncheckpointed WAL held open by concurrent reader flags WAL_CHECKPOINT_STARVATION", () => {
    const { p, db: writer } = mkDb("bp-sq-wal-", "PRAGMA journal_mode = WAL; CREATE TABLE items(id INTEGER PRIMARY KEY, body TEXT NOT NULL); INSERT INTO items VALUES (1, 'seed');");
    const reader = new Database(p, { readonly: true });
    try {
      reader.run("BEGIN"); reader.query("SELECT count(*) FROM items").get();
      for (let i = 2; i <= 40; i++) writer.run("INSERT INTO items VALUES (?, ?)", [i, "x".repeat(256)]);
      const audit = auditSqliteSafety(p, { maxWalBytes: 1024, filesystemType: "apfs" });
      expect(audit.ok).toBe(false); expect(audit.journal_mode.toLowerCase()).toBe("wal"); expect(audit.wal_bytes).toBeGreaterThan(1024);
      expect(audit.flags).toContain("WAL_CHECKPOINT_STARVATION"); expect(audit.flags).not.toContain("UNSAFE_SQLITE_WAL_FILESYSTEM");
    } finally { try { reader.run("ROLLBACK"); } catch {} reader.close(); writer.close(); }
  });
  test("WAL on virtiofs/nfs flags UNSAFE_SQLITE_WAL_FILESYSTEM; clean apfs/ext4 & live local FS pass", () => {
    const { p, db } = mkDb("bp-sq-fs-", "PRAGMA journal_mode = WAL; CREATE TABLE parent(id INTEGER PRIMARY KEY); CREATE TABLE child(id INTEGER PRIMARY KEY, pid INTEGER REFERENCES parent(id)); INSERT INTO parent VALUES (1); INSERT INTO child VALUES (1, 1);");
    db.close();
    for (const badFs of ["virtiofs", "nfs", "fuseblk", "fusefs", "macfuse", "glusterfs", "unknown"]) {
      const bad = auditSqliteSafety(p, { filesystemType: badFs });
      expectProps(bad, { ok: false, filesystem_type: badFs }); expect(bad.flags).toContain("UNSAFE_SQLITE_WAL_FILESYSTEM");
    }
    for (const goodFs of ["apfs", "ext4"]) expectProps(auditSqliteSafety(p, { filesystemType: goodFs }), { ok: true, flags: [], fk_orphans_found: 0, fk_orphans_truncated: false });
    const live = auditSqliteSafety(p); expectProps(live, { ok: true, flags: [] }); expect(live.filesystem_type).not.toBe("unknown");
  });
});
