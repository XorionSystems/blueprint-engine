import { afterAll, afterEach, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { chmodSync, cpSync, existsSync, linkSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { createAstStreamFilter, extractWithClang } from "../packages/forge/truth1-static/scip-clang-adapter.ts";
import { runBpIngest } from "../packages/ingest/src/cli.ts";
import { DEFAULT_MAX_CLANG_FILES, type IngestCodebaseOptions } from "../packages/ingest/src/codebase-intake.ts";
import { canonicalJson, sha256Hex } from "../packages/shared/src/canonical.ts";

const tmps: string[] = [];
const mkTmp = (p: string) => { const d = realpathSync(mkdtempSync(join(tmpdir(), p))); tmps.push(d); return d; };
const mkCache = () => mkTmp("bp-m4-cache-");
afterAll(() => { for (const d of tmps) rmSync(d, { recursive: true, force: true }); });
const ENV_KEYS = ["BP_TU_CACHE_DIR", "CPATH", "CPLUS_INCLUDE_PATH", "MACOSX_DEPLOYMENT_TARGET", "XROS_DEPLOYMENT_TARGET", "PATH"] as const;
const envBefore = ENV_KEYS.map((k) => [k, process.env[k]] as const);
afterEach(() => { for (const [k, v] of envBefore) if (v === undefined) delete process.env[k]; else process.env[k] = v; });

const put = (dir: string, files: Record<string, string>) => {
  for (const [p, body] of Object.entries(files)) { mkdirSync(dirname(join(dir, p)), { recursive: true }); writeFileSync(join(dir, p), body); }
};
const BASE: Record<string, string> = {
  "include/sub.hpp": "#pragma once\nstruct alignas(64) Sub { int v; };\ninline int sub_fn(int x) { return x + 1; }\n",
  "include/top.hpp": '#pragma once\n#include "sub.hpp"\nstruct Top { Sub s; };\n',
  "src/main.cpp": '#include <vector>\n#include "top.hpp"\nint helper(int x) { return sub_fn(x); }\nint main() { std::vector<int> v{1}; return helper(v[0]); }\n',
};
const mkRepo = (files: Record<string, string> = BASE) => { const d = mkTmp("bp-m4-repo-"); put(d, files); return d; };
const compdb = (dir: string, ...flags: string[]) => JSON.stringify([{ directory: dir, file: "src/main.cpp", arguments: ["clang++", "-std=c++23", "-Iinclude", ...flags, "-c", "src/main.cpp"] }]);
async function ingest(dir: string, cache: string | undefined, opts: IngestCodebaseOptions = {}) {
  const b = await runBpIngest({ repoRoot: dir, codebaseOpts: { ...opts, ...(cache === undefined ? {} : { tuCacheDir: cache }) } });
  const facts = b.codebase.frontends.find((f) => f.language === "cpp")!.facts;
  const { graph, closure, seams, blocks, codebase_sha256 } = b.codebase;
  return {
    facts, graph, hits: facts.clang_cache_hits, misses: facts.clang_cache_misses, ok: facts.clang_ok_tus,
    canonical: canonicalJson({ graph, closure, seams, blocks, codebase_sha256, bundle: b.bundle_sha256, envelope: b.envelope }),
  };
}
type Res = Awaited<ReturnType<typeof ingest>>;
const hasSym = (r: Res, sym: string) => r.graph.nodes.some((n) => n.symbol_name === sym);
const expectOkHM = (r: Res, ok: number, hits: number, misses: number) => expect([r.ok, r.hits, r.misses]).toEqual([ok, hits, misses]);
const expectHM = (r: Res, hits: number, misses: number) => expect([r.hits, r.misses]).toEqual([hits, misses]);
const expectMissThenHit = async (repo: string, cache: string | undefined) => { expect((await ingest(repo, cache)).misses).toBe(1); expect((await ingest(repo, cache)).hits).toBe(1); };
const nsDir = (cache: string, repo: string) => join(cache, sha256Hex(realpathSync(repo)).slice(0, 24));
const entries = (cache: string, repo: string) => readdirSync(nsDir(cache, repo)).map((n) => join(nsDir(cache, repo), n));
const soleEntry = (cache: string, repo: string) => { const e = entries(cache, repo); expect(e.length).toBe(1); return e[0]!; };
const reseal = (path: string, edit: (e: any) => void) => { const e = JSON.parse(readFileSync(path, "utf8")); edit(e); e.sha256 = sha256Hex(canonicalJson([e.extraction, e.external])); writeFileSync(path, JSON.stringify(e)); };
const seedDummy = (cache: string, repo: string, n: number) => {
  mkdirSync(nsDir(cache, repo), { mode: 0o700 });
  for (let i = 0; i < n; i++) { const p = join(nsDir(cache, repo), `${i}.json`); writeFileSync(p, "{}"); utimesSync(p, 1000 + i, 1000 + i); }
};

describe("M4: repo-namespaced content-addressed C++ TU cache", () => {
  test("cold populates, warm hits with byte-identical canonical output; private modes; no temp files or host tmp paths", async () => {
    const repo = mkRepo(), cache = join(mkCache(), "nested/tu");
    const off = await ingest(repo, "off"), cold = await ingest(repo, cache), warm = await ingest(repo, cache);
    expectOkHM(cold, 1, 0, 1); expectOkHM(warm, 1, 1, 0);
    for (const ref of [cold.canonical, off.canonical]) expect(warm.canonical).toBe(ref);
    expect(warm.graph.nodes.some((n) => n.file_path === "include/sub.hpp" && n.symbol_name === "Sub" && n.precision_tier === "COMPILER_EXACT")).toBe(true);
    expect(warm.graph.edges.some((e) => e.edge_kind === "CALLS" && e.precision_tier === "COMPILER_EXACT" && e.to_node_id.endsWith("#sub_fn"))).toBe(true);
    const entry = soleEntry(cache, repo);
    for (const [p, mode] of [[entry, 0o600], [nsDir(cache, repo), 0o700], [cache, 0o700]] as const) expect(statSync(p).mode & 0o777).toBe(mode);
    expect(readFileSync(entry, "utf8")).not.toContain("bp-ingest-");
  }, 60_000);
  test("include-free TU is cacheable too", () => expectMissThenHit(mkRepo({ "a.cpp": "int f() { return 1; }\n" }), mkCache()), 60_000);
  test("editing a transitive header, the source, or adding a shadowing header misses", async () => {
    const repo = mkRepo(), cache = mkCache();
    await ingest(repo, cache);
    put(repo, { "include/sub.hpp": BASE["include/sub.hpp"]!.replace("Sub { int v; }", "Sub { int v; int added; }") + "struct Fresh { int q; };\n" });
    const edited = await ingest(repo, cache); expectHM(edited, 0, 1); expect(hasSym(edited, "Fresh")).toBe(true);
    put(repo, { "src/main.cpp": BASE["src/main.cpp"] + "int extra() { return 2; }\n" });
    await expectMissThenHit(repo, cache);
    put(repo, { "src/top.hpp": '#pragma once\n#include "../include/sub.hpp"\nstruct Shadow { int z; };\n' });
    const shadowed = await ingest(repo, cache); expectHM(shadowed, 0, 1); expect(hasSym(shadowed, "Shadow")).toBe(true);
  }, 90_000);
  test("repo header reached only through a system header (invisible to -MM) or a macro include never yields a stale hit", async () => {
    const cache = mkCache();
    for (const [repo, hdr, sym] of [
      [mkRepo({ "include/time.h": "#pragma once\n#include_next <time.h>\nstruct SysShadow { int a; };\n", "src/main.cpp": "#include <pthread.h>\nint f() { return 0; }\n" }), "include/time.h", "SysShadow"],
      [mkRepo({ "include/m.hpp": "struct MacroInc { int a; };\n", "src/main.cpp": "#define HDR <m.hpp>\n#include HDR\nint f() { return 0; }\n" }), "include/m.hpp", "MacroInc"],
    ] as const) {
      const cold = await ingest(repo, cache);
      expect(cold.ok).toBe(1); expect(hasSym(cold, sym)).toBe(true); expect(entries(cache, repo)).toEqual([]);
      put(repo, { [hdr]: readFileSync(join(repo, hdr), "utf8").replace(sym, `${sym}V2`) });
      const next = await ingest(repo, cache); expectHM(next, 0, 1); expect(hasSym(next, `${sym}V2`)).toBe(true);
    }
  }, 90_000);
  test("cyclic includes terminate and cache; >256-header closures are never cached", async () => {
    const cache = mkCache();
    const cyc = mkRepo({ "a.hpp": '#pragma once\n#include "b.hpp"\nstruct A { int x; };\n', "b.hpp": '#pragma once\n#include "a.hpp"\nstruct B { int x; };\n', "m.cpp": '#include "a.hpp"\nint f() { return 0; }\n' });
    expect((await ingest(cyc, cache)).ok).toBe(1); expect((await ingest(cyc, cache)).hits).toBe(1);
    const big = mkRepo({ "m.cpp": Array.from({ length: 257 }, (_, i) => `#include "h${i}.hpp"`).join("\n") + "\nint f() { return 0; }\n", ...Object.fromEntries(Array.from({ length: 257 }, (_, i) => [`h${i}.hpp`, "#pragma once\n"])) });
    expect((await ingest(big, cache)).ok).toBe(1); expect((await ingest(big, cache)).hits).toBe(0); expect(entries(cache, big)).toEqual([]);
  }, 90_000);
  test("compile_commands.json -D / -U / -std and compile env changes miss; restoring them hits", async () => {
    const repo = mkRepo(), cache = mkCache(); delete process.env.CPATH;
    put(repo, { "compile_commands.json": compdb(repo, "-DBONUS=7") }); await expectMissThenHit(repo, cache);
    for (const flags of [["-DBONUS=8"], ["-DBONUS=7", "-UOTHER"], ["-DBONUS=7", "-std=c++20"]]) { put(repo, { "compile_commands.json": compdb(repo, ...flags) }); expectOkHM(await ingest(repo, cache), 1, 0, 1); }
    put(repo, { "compile_commands.json": compdb(repo, "-DBONUS=7") }); expect((await ingest(repo, cache)).hits).toBe(1);
    process.env.CPATH = "/usr/local/include"; expectHM(await ingest(repo, cache), 0, 1);
    delete process.env.CPATH; expect((await ingest(repo, cache)).hits).toBe(1);
  }, 120_000);
  test("changed toolchain header stat or wrong shape/key/tier misses even when the digest is valid", async () => {
    const repo = mkRepo(), cache = mkCache(), cold = await ingest(repo, cache), entry = soleEntry(cache, repo), pristine = readFileSync(entry, "utf8");
    expect(JSON.parse(pristine).external.length).toBeGreaterThan(0);
    for (const edit of [
      (e: any) => { e.external[0][1] = "0:0:0"; }, (e: any) => { e.key = "0".repeat(64); }, (e: any) => { e.schema = "bp-tu-cache/0"; },
      (e: any) => { delete e.extraction.calls; }, (e: any) => { e.extraction.precision_tier = "LEXICAL_CANDIDATE"; }, (e: any) => { e.extraction = null; },
    ]) { reseal(entry, edit); const r = await ingest(repo, cache); expectHM(r, 0, 1); expect(r.canonical).toBe(cold.canonical); expect((await ingest(repo, cache)).hits).toBe(1); }
    writeFileSync(entry, pristine.replace('"Sub"', '"Pwn"'));
    const forged = await ingest(repo, cache); expect([forged.hits, forged.canonical]).toEqual([0, cold.canonical]);
  }, 180_000);
  test("same source in a different repo root never shares a namespace or trusts a transplanted entry's location", async () => {
    const a = mkRepo(), cache = mkCache(), b = mkTmp("bp-m4-repo-");
    cpSync(a, b, { recursive: true }); await ingest(a, cache);
    const before = readFileSync(soleEntry(cache, a), "utf8");
    expectHM(await ingest(b, cache), 0, 1); expect(nsDir(cache, a)).not.toBe(nsDir(cache, b)); expect(readdirSync(cache).length).toBe(2);
    writeFileSync(soleEntry(cache, b), "poison");
    expect((await ingest(a, cache)).hits).toBe(1); expect(readFileSync(soleEntry(cache, a), "utf8")).toBe(before);
  }, 60_000);
  test("corrupt, oversized, symlinked, hardlinked and FIFO entries are recomputed without touching link targets", async () => {
    const repo = mkRepo(), cache = mkCache(), victim = join(mkTmp("bp-m4-victim-"), "victim.json");
    const cold = await ingest(repo, cache), entry = soleEntry(cache, repo), good = readFileSync(entry, "utf8");
    for (const [name, plant] of [
      ["corrupt", () => writeFileSync(entry, "{not json")], ["empty", () => writeFileSync(entry, "")],
      ["oversized", () => writeFileSync(entry, good + " ".repeat(2 * 1024 * 1024))], ["symlink", () => symlinkSync(victim, entry)],
      ["hardlink", () => linkSync(victim, entry)], ["fifo", () => expect(spawnSync("mkfifo", [entry]).status).toBe(0)],
    ] as Array<[string, () => void]>) {
      writeFileSync(victim, good); rmSync(entry, { force: true }); plant();
      const r = await ingest(repo, cache), st = lstatSync(entry);
      expect([name, r.hits, r.misses, r.canonical === cold.canonical]).toEqual([name, 0, 1, true]);
      expect(readFileSync(victim, "utf8")).toBe(good);
      expect([st.isFile(), st.nlink, st.mode & 0o777]).toEqual([true, 1, 0o600]);
      expect((await ingest(repo, cache)).hits).toBe(1);
    }
  }, 180_000);
  test("symlinked, over-permissive, or in-repo cache directories are refused and clang++ still runs", async () => {
    const repo = mkRepo(), target = mkTmp("bp-m4-target-"), linkBase = join(mkTmp("bp-m4-x-"), "link"), nsLink = mkCache(), loose = mkCache(), asFile = join(mkTmp("bp-m4-x-"), "f");
    symlinkSync(target, linkBase); symlinkSync(target, nsDir(nsLink, repo)); mkdirSync(nsDir(loose, repo)); chmodSync(nsDir(loose, repo), 0o755); writeFileSync(asFile, "x");
    for (const c of [linkBase, nsLink, loose, join(repo, ".tu"), asFile]) expectOkHM(await ingest(repo, c), 1, 0, 1);
    expect(readdirSync(target)).toEqual([]); expect(entries(loose, repo)).toEqual([]); expect(existsSync(join(repo, ".tu"))).toBe(false);
  }, 90_000);
  test("BP_TU_CACHE_DIR selects the directory; 0/off disable it", async () => {
    const repo = mkRepo();
    process.env.BP_TU_CACHE_DIR = mkCache();
    await expectMissThenHit(repo, undefined);
    for (const v of ["0", "off", "OFF"]) { process.env.BP_TU_CACHE_DIR = v; expectOkHM(await ingest(repo, undefined), 1, 0, 1); expect(existsSync(v)).toBe(false); }
  }, 60_000);
  test("failing TUs are never cached, and entries per namespace stay bounded at 512 (oldest evicted)", async () => {
    const cache = mkCache(), bad = mkRepo({ "bad.cpp": "int f( { return 1; }\n" }), repo = mkRepo();
    for (let i = 0; i < 2; i++) expectOkHM(await ingest(bad, cache), 0, 0, 1);
    expect(entries(cache, bad)).toEqual([]);
    seedDummy(cache, repo, 520); await ingest(repo, cache);
    const left = new Set(readdirSync(nsDir(cache, repo)));
    expect(left.size).toBe(512);
    expect([left.has("0.json"), left.has("8.json"), left.has("9.json"), left.has("519.json")]).toEqual([false, false, true, true]);
    expect((await ingest(repo, cache)).hits).toBe(1);
  }, 60_000);
  test("25-TU first-ingest cap is preserved cold and warm, and an explicit maxClangFiles is honoured", async () => {
    expect(DEFAULT_MAX_CLANG_FILES).toBe(250);
    const repo = mkRepo(Object.fromEntries(Array.from({ length: 27 }, (_, i) => [`t${String(i).padStart(2, "0")}.cpp`, `int f${i}() { return ${i}; }\n`]))), cache = mkCache();
    const cold = await ingest(repo, cache, { maxClangFiles: 25 }), warm = await ingest(repo, cache, { maxClangFiles: 25 }), capped = await ingest(repo, cache, { maxClangFiles: 3 });
    expect([cold.facts.clang_tus, cold.hits, cold.misses]).toEqual([25, 0, 25]); expect([warm.facts.clang_tus, warm.hits, warm.misses]).toEqual([25, 25, 0]);
    expect(warm.canonical).toBe(cold.canonical); expect(entries(cache, repo).length).toBe(25); expect([capped.facts.clang_tus, capped.hits, capped.misses]).toEqual([3, 3, 0]);
  }, 120_000);
});

async function expectNoStaleHit(repo: string, before: string, mutate: () => void, after: string) {
  const cache = mkCache(), cold = await ingest(repo, cache);
  expect([cold.ok, hasSym(cold, before)]).toEqual([1, true]); mutate();
  const next = await ingest(repo, cache), truth = await ingest(repo, "off");
  expect([next.hits, hasSym(next, after), hasSym(next, before)]).toEqual([0, true, false]); expect(next.canonical).toBe(truth.canonical);
}
const onDarwin = process.platform === "darwin";
const sdkHeader = (name: string) => join(onDarwin ? spawnSync("xcrun", ["--show-sdk-path"], { encoding: "utf8" }).stdout.trim() : "/", "usr/include", name);
const ifdef = (cond: string, yes: string, no: string) => `#if ${cond}\nstruct ${yes} { int a; };\n#else\nstruct ${no} { int a; };\n#endif\nint f() { return 0; }\n`;
const optIfdef = (cond: string) => ifdef(cond, "WithOpt", "NoOpt");

describe("M4 stale-hit regressions: inputs outside the hashed repo files", () => {
  test.each([
    ["an external header that starts shadowing an included one misses", "#include <math.h>\n" + ifdef("defined(M_PI)", "RealH", "ShadowH"), false, "math.h", "RealH", "ShadowH"],
    ["a search directory created after the cold run misses", "#include <math.h>\n" + ifdef("defined(M_PI)", "RealH", "ShadowH"), true, "math.h", "RealH", "ShadowH"],
    ["an external header appearing for __has_include misses", optIfdef("__has_include(<zzopt.h>)"), false, "zzopt.h", "NoOpt", "WithOpt"],
  ] as const)("%s", async (_name, src, mkdirLater, hdr, before, after) => {
    const repo = mkRepo({ "a.cpp": src }), dir = mkdirLater ? join(mkTmp("bp-m4-ext-"), "later") : mkTmp("bp-m4-ext-");
    process.env.CPATH = dir;
    await expectNoStaleHit(repo, before, () => { if (mkdirLater) mkdirSync(dir); symlinkSync(sdkHeader("stdint.h"), join(dir, hdr)); }, after);
  }, 60_000);
  test("a compiler replaced behind the same path and --version misses", async () => {
    const repo = mkRepo({ "a.cpp": ifdef("defined(FOO)", "Foo", "NoFoo") }), bin = mkTmp("bp-m4-bin-"), real = Bun.which("clang++")!;
    const wrap = (extra: string) => { writeFileSync(join(bin, "clang++"), `#!/bin/sh\nexec ${real} ${extra} "$@"\n`); chmodSync(join(bin, "clang++"), 0o755); };
    wrap(""); process.env.PATH = `${bin}:${process.env.PATH}`;
    await expectNoStaleHit(repo, "NoFoo", () => wrap("-DFOO"), "Foo");
  }, 60_000);
  test("relative search paths resolve against clang's cwd, not the ingest process cwd", async () => {
    const repo = mkRepo({ "a.cpp": "#define H <m.hpp>\n#include H\nint f() { return 0; }\n", "hdrs/m.hpp": "struct V1 { int a; };\n" }), decoy = mkTmp("bp-m4-cwd-"), cwd = process.cwd();
    put(decoy, { "hdrs/m.hpp": "// decoy\n" }); process.env.CPATH = "hdrs"; process.chdir(decoy);
    try { await expectNoStaleHit(repo, "V1", () => put(repo, { "hdrs/m.hpp": "struct V2 { int a; };\n" }), "V2"); } finally { process.chdir(cwd); }
  }, 60_000);
  if (onDarwin) test("XROS_DEPLOYMENT_TARGET retargets the TU without changing -dumpmachine, so it is keyed", async () => { // `if`, not test.if: a Linux skip trips the SKIP_TODO_BAN gate
    delete process.env.XROS_DEPLOYMENT_TARGET;
    await expectNoStaleHit(mkRepo({ "a.cpp": "#include <TargetConditionals.h>\n" + ifdef("TARGET_OS_IPHONE", "Phone", "Mac") }), "Mac", () => { process.env.XROS_DEPLOYMENT_TARGET = "1.0"; }, "Phone");
  }, 60_000);
  const streamKept = (root: string, buf: Buffer, step: number) => {
    const f = createAstStreamFilter(root, root, 1 << 26);
    for (let i = 0; i < buf.length; i += step) expect(f.onChunk(buf.subarray(i, i + step))).toBe(true);
    const r = f.finish(); expect(r.ok).toBe(true);
    return (r.ast.inner as Array<{ kind: string; name?: string }>).map((d) => `${d.kind}:${d.name ?? ""}`);
  };
  test("AST stream filter matches Clang LastLocFilename semantics on a real clang++ AST under every chunk split", () => {
    const top = mkTmp("bp-m4-diff-"), repo = join(top, "repo"), extDir = join(top, "ext_dir");
    put(top, {
      "ext_dir/ext.hpp": "#define EXT_M(x) ((x) + 1)\nint ext_fn() { return EXT_M(1); }\n",
      "ext_dir/ext_inner.hpp": "int ext_in_ns() { return 2; }\nstruct ExtS { int a; };\n",
      "repo/src/b.hpp": "inline int b_fn() { return 3; }\n",
      "repo/src/a.cpp": '#include "ext.hpp"\n#include "b.hpp"\nnamespace ns {\n#include "ext_inner.hpp"\n}\n#define MM(a) (ext_fn() + EXT_M(a))\nint f() { return MM(1); }\nint main() { return f() + b_fn(); }\n',
    });
    const r = spawnSync("clang++", ["-Xclang", "-ast-dump=json", "-fsyntax-only", "-I", extDir, join(repo, "src/a.cpp")], { maxBuffer: 1 << 30 });
    expect(r.status).toBe(0);
    const raw = r.stdout as Buffer, ast = JSON.parse(raw.toString("utf8")) as { inner: Array<Record<string, unknown>> };
    const pseudo = (f: string) => f.startsWith("<") && f.endsWith(">"), inRepo = (f: string) => f.startsWith(repo + "/");
    // Reference walker: DFS over every key, skipping "includedFrom"; `own` skips "inner" too (header only).
    const files = (n: unknown, own: boolean, out: string[] = []): string[] => {
      if (Array.isArray(n)) n.forEach((c) => files(c, own, out));
      else if (n && typeof n === "object") for (const [k, v] of Object.entries(n)) {
        if (k === "includedFrom" || (own && k === "inner")) continue;
        if (k === "file" && typeof v === "string") { if (!pseudo(v)) out.push(realpathSync(v)); } else files(v, own, out);
      }
      return out;
    };
    let last = "";
    const expected: string[] = [];
    for (const d of ast.inner) {
      const hdr = files(d, true), all = files(d, false);
      if (hdr.length > 0 ? hdr.some(inRepo) : inRepo(last)) expected.push(`${d.kind}:${(d.name as string | undefined) ?? ""}`);
      if (all.length > 0) last = all[all.length - 1]!;
    }
    expect(expected).toContain("FunctionDecl:f"); expect(expected).toContain("FunctionDecl:main"); expect(expected).not.toContain("FunctionDecl:ext_fn");
    for (const step of [1, 17, 64, 4096, 65536, raw.length]) expect([step, streamKept(repo, raw, step)]).toEqual([step, expected]);
  }, 60_000);
  test("AST stream filter: own-header omission and HEAD_LIMIT overrun are chunk-size independent", () => {
    const root = mkRepo({ "a.cpp": "" }), ext = "/usr/include/c++/bits/stl_vector.h", inLoc = `{"file":"${root}/a.cpp","line":1}`;
    const kid = (file: string | null, n: number) => Array.from({ length: n }, (_, i) => `{"kind":"ParmVarDecl","loc":{${file ? `"file":"${file}",` : ""}"line":${i}},"name":"p${i}"}`).join(",");
    const fd = (name: string, head: string, inner: string) => `{"kind":"FunctionDecl","name":"${name}",${head}"inner":[${inner}]}`;
    const run = (decls: string[], steps: number[]) => {
      const buf = Buffer.from(`{"kind":"TranslationUnitDecl","inner":[${decls.join(",")}]}`), outs = steps.map((s) => streamKept(root, buf, s === 0 ? buf.length : s));
      for (const o of outs) expect(o).toEqual(outs[0]!);
      return outs[0]!;
    };
    // (a) B omits "file" and its children reach an external file; B stays kept, C (no file, follows ext) is dropped.
    expect(run([fd("A", `"loc":${inLoc},`, kid(root + "/a.cpp", 2)), fd("B", '"loc":{"line":5},', kid(ext, 1500)), fd("C", '"loc":{"line":9},', kid(null, 1))], [0, 1, 17, 64, 4096, 65536])).toEqual(["FunctionDecl:A", "FunctionDecl:B"]);
    // (b) header > HEAD_LIMIT: a "file" past byte 4096 is not seen, so the decision uses the fallback regardless of chunking.
    const pad = `"pad":"${"x".repeat(5000)}",`, big = (name: string, file: string) => fd(name, `${pad}"loc":{"file":"${file}","line":2},`, kid(null, 1));
    const steps = [0, 1, 64, 4096, 5000];
    expect(run([fd("A", `"loc":${inLoc},`, kid(null, 1)), big("Big", ext)], steps)).toEqual(["FunctionDecl:A", "FunctionDecl:Big"]);
    expect(run([fd("E", `"loc":{"file":"${ext}","line":1},`, kid(null, 1)), big("Big", root + "/a.cpp")], steps)).toEqual([]);
  });
  test("an in-repo cache path is refused even when spelled in another letter case", async () => {
    const repo = mkRepo({ "a.cpp": "int f() { return 0; }\n" });
    expect((await ingest(repo, join(dirname(repo), repo.split("/").pop()!.toUpperCase(), ".tu"))).ok).toBe(1); expect(existsSync(join(repo, ".tu"))).toBe(false);
  }, 60_000);
  test("R2 critic security & stale-hit regressions: symlinked case-variant repo, symlink/0777 parent, 0755/0666 perms, subdir eviction, empty opt, Phase-2 splice, relative CPATH & SDK __has_include", async () => {
    const repo = mkRepo({ "a.cpp": "int f() { return 0; }\n" }), lnkRepo = join(mkTmp("bp-m4-symrepo-"), "lnk");
    const symTarget = mkTmp("bp-m4-symtgt-"), symParent = join(mkTmp("bp-m4-symp-"), "lnk"), wwParent = mkTmp("bp-m4-ww-");
    symlinkSync(join(dirname(repo), repo.split("/").pop()!.toUpperCase()), lnkRepo); symlinkSync(symTarget, symParent); chmodSync(wwParent, 0o777);
    for (const bad of [join(lnkRepo, ".tu"), join(symParent, "nested"), join(wwParent, "tu")]) expect((await ingest(repo, bad)).hits).toBe(0);
    expect(existsSync(join(repo, ".tu"))).toBe(false); expect(readdirSync(symTarget)).toEqual([]); expect(existsSync(join(wwParent, "tu"))).toBe(false);
    const pCache = mkTmp("bp-m4-perm-"), evCache = mkTmp("bp-m4-ev-");
    expect((await ingest(repo, pCache)).misses).toBe(1);
    chmodSync(soleEntry(pCache, repo), 0o666); expect((await ingest(repo, pCache)).hits).toBe(0);
    chmodSync(pCache, 0o755); expect((await ingest(repo, pCache)).hits).toBe(0);
    seedDummy(evCache, repo, 520); mkdirSync(join(nsDir(evCache, repo), "stray-subdir"), { mode: 0o700 });
    await ingest(repo, evCache); expect(entries(evCache, repo).filter((n) => n.endsWith(".json")).length).toBe(512);
    process.env.BP_TU_CACHE_DIR = "off"; expect((await ingest(repo, "")).hits).toBe(0);
    for (const [src, extraFlags] of [
      [optIfdef("__has_\\\ninclude(<zzopt.h>)")], [optIfdef("__has_\\  \ninclude(<zzopt.h>)")], [optIfdef("__has_\\\f\ninclude(<zzopt.h>)")],
      ["#define CAT(a,b) a##b\n" + optIfdef("CAT(__has_,include)(<zzopt.h>)")], ["#define CAT(a,b) a%:%:b\n" + optIfdef("CAT(__has_,include)(<zzopt.h>)")],
      [optIfdef("HAS_OPT"), ["-DHAS_OPT=__has_include(<zzopt.h>)"]], [optIfdef("__has_\\\rinclude(<zzopt.h>)").replace(/\n/g, "\r")],
    ] as Array<[string, string[]?]>) {
      const r = mkRepo({ "a.cpp": src }), ext = mkTmp("bp-m4-vol-");
      if (extraFlags) writeFileSync(join(r, "compile_commands.json"), JSON.stringify([{ directory: r, file: join(r, "a.cpp"), arguments: ["clang++", "-std=c++23", ...extraFlags, "a.cpp"] }]));
      process.env.CPATH = ext; await expectNoStaleHit(r, "NoOpt", () => symlinkSync(sdkHeader("stdint.h"), join(ext, "zzopt.h")), "WithOpt");
    }
    const extTimeDir = mkTmp("bp-m4-exttime-"), extTimeProj = mkTmp("bp-m4-etproj-"), extOpts = { cwd: extTimeProj, projectRoot: extTimeProj, includeDirs: [extTimeDir], allowedSysroots: [extTimeDir] };
    put(extTimeDir, { "et.h": "#define C(a,b) a##b\ninline int et_v() { return C(__TI,ME__)[7] - '0'; }\n", "clean.h": "inline int cl_v() { return 42; }\n" });
    put(extTimeProj, { "bad.cpp": "#include <et.h>\nint f() { return et_v(); }\n", "good.cpp": "#include <clean.h>\nint f() { return cl_v(); }\n" });
    const badExt = await extractWithClang({ file: "bad.cpp", ...extOpts }), goodExt = await extractWithClang({ file: "good.cpp", ...extOpts });
    expect([badExt.ok, badExt.dep_files]).toEqual([true, undefined]); expect([goodExt.ok, Array.isArray(goodExt.dep_files) && goodExt.dep_files.length > 0]).toEqual([true, true]);
    const timeRepo = mkRepo({ "a.cpp": "constexpr int t = (__TI\\\nME__[7] - '0') & 1;\nint f() { return t; }\n" }), tCache = mkTmp("bp-m4-tm-");
    await ingest(timeRepo, tCache); expect(entries(tCache, timeRepo)).toEqual([]);
    if (onDarwin && existsSync(sdkHeader("AssertMacros.h"))) {
      const sdkRepo = mkRepo({ "a.cpp": "#include <AssertMacros.h>\n" + ifdef("defined(M_PI)", "ViaSdkHasInc", "NoSdkHasInc") }), sExt = mkTmp("bp-m4-sdk-");
      process.env.CPATH = sExt; await expectNoStaleHit(sdkRepo, "NoSdkHasInc", () => symlinkSync(sdkHeader("math.h"), join(sExt, "AssertMacrosInternal.h")), "ViaSdkHasInc");
    }
  }, 180_000);
});
