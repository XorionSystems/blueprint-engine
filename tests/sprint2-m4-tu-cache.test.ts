import { afterAll, afterEach, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { chmodSync, cpSync, existsSync, linkSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { extractWithClang } from "../forge/truth1-static/scip-clang-adapter.ts";
import { runBpIngest } from "../packages/ingest/src/cli.ts";
import { DEFAULT_MAX_CLANG_FILES, type IngestCodebaseOptions } from "../packages/ingest/src/codebase-intake.ts";
import { canonicalJson, sha256Hex } from "../packages/shared/src/canonical.ts";

// Real clang++ throughout: every miss below is an actual compile, never a stub.
const tmps: string[] = [];
const mkTmp = (prefix: string) => {
  const d = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  tmps.push(d);
  return d;
};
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
const compdb = (dir: string, ...flags: string[]) =>
  JSON.stringify([{ directory: dir, file: "src/main.cpp", arguments: ["clang++", "-std=c++23", "-Iinclude", ...flags, "-c", "src/main.cpp"] }]);

async function ingest(dir: string, cache: string | undefined, opts: IngestCodebaseOptions = {}) {
  const b = await runBpIngest({ repoRoot: dir, codebaseOpts: { ...opts, ...(cache === undefined ? {} : { tuCacheDir: cache }) } });
  const facts = b.codebase.frontends.find((f) => f.language === "cpp")!.facts;
  const { graph, closure, seams, blocks, codebase_sha256 } = b.codebase;
  return {
    facts, graph, hits: facts.clang_cache_hits, misses: facts.clang_cache_misses, ok: facts.clang_ok_tus,
    canonical: canonicalJson({ graph, closure, seams, blocks, codebase_sha256, bundle: b.bundle_sha256, envelope: b.envelope }),
  };
}
const nsDir = (cache: string, repo: string) => join(cache, sha256Hex(realpathSync(repo)).slice(0, 24));
const entries = (cache: string, repo: string) => readdirSync(nsDir(cache, repo)).map((n) => join(nsDir(cache, repo), n));
const soleEntry = (cache: string, repo: string) => { const e = entries(cache, repo); expect(e.length).toBe(1); return e[0]!; };
/** Rewrites an entry with a valid digest, so only the check under test can reject it. */
const reseal = (path: string, edit: (e: any) => void) => {
  const e = JSON.parse(readFileSync(path, "utf8"));
  edit(e);
  e.sha256 = sha256Hex(canonicalJson([e.extraction, e.external]));
  writeFileSync(path, JSON.stringify(e));
};

describe("M4: repo-namespaced content-addressed C++ TU cache", () => {
  test("cold populates, warm hits with byte-identical canonical output; private modes; no temp files or host tmp paths", async () => {
    const repo = mkRepo(), cache = join(mkTmp("bp-m4-cache-"), "nested/tu");
    const off = await ingest(repo, "off");
    const cold = await ingest(repo, cache);
    expect([cold.ok, cold.hits, cold.misses]).toEqual([1, 0, 1]);
    const warm = await ingest(repo, cache);
    expect([warm.ok, warm.hits, warm.misses]).toEqual([1, 1, 0]);
    expect(warm.canonical).toBe(cold.canonical);
    expect(warm.canonical).toBe(off.canonical);
    expect(warm.graph.nodes.some((n) => n.file_path === "include/sub.hpp" && n.symbol_name === "Sub" && n.precision_tier === "COMPILER_EXACT")).toBe(true);
    expect(warm.graph.edges.some((e) => e.edge_kind === "CALLS" && e.precision_tier === "COMPILER_EXACT" && e.to_node_id.endsWith("#sub_fn"))).toBe(true);
    const entry = soleEntry(cache, repo);
    expect(statSync(entry).mode & 0o777).toBe(0o600);
    expect(statSync(nsDir(cache, repo)).mode & 0o777).toBe(0o700);
    expect(statSync(cache).mode & 0o777).toBe(0o700);
    expect(readFileSync(entry, "utf8")).not.toContain("bp-ingest-");
  }, 60_000);

  test("include-free TU is cacheable too", async () => {
    const repo = mkRepo({ "a.cpp": "int f() { return 1; }\n" }), cache = mkTmp("bp-m4-cache-");
    expect((await ingest(repo, cache)).misses).toBe(1);
    expect((await ingest(repo, cache)).hits).toBe(1);
  }, 60_000);

  test("editing a transitive header, the source, or adding a shadowing header misses", async () => {
    const repo = mkRepo(), cache = mkTmp("bp-m4-cache-");
    await ingest(repo, cache);
    put(repo, { "include/sub.hpp": BASE["include/sub.hpp"]!.replace("Sub { int v; }", "Sub { int v; int added; }") + "struct Fresh { int q; };\n" });
    const edited = await ingest(repo, cache);
    expect([edited.hits, edited.misses]).toEqual([0, 1]);
    expect(edited.graph.nodes.some((n) => n.symbol_name === "Fresh")).toBe(true);
    put(repo, { "src/main.cpp": BASE["src/main.cpp"] + "int extra() { return 2; }\n" });
    expect((await ingest(repo, cache)).misses).toBe(1);
    expect((await ingest(repo, cache)).hits).toBe(1);
    put(repo, { "src/top.hpp": "#pragma once\n#include \"../include/sub.hpp\"\nstruct Shadow { int z; };\n" }); // found before include/top.hpp
    const shadowed = await ingest(repo, cache);
    expect([shadowed.hits, shadowed.misses]).toEqual([0, 1]);
    expect(shadowed.graph.nodes.some((n) => n.symbol_name === "Shadow")).toBe(true);
  }, 90_000);

  test("repo header reached only through a system header (invisible to -MM) or a macro include never yields a stale hit", async () => {
    const cache = mkTmp("bp-m4-cache-");
    const viaSystem = mkRepo({ "include/time.h": "#pragma once\n#include_next <time.h>\nstruct SysShadow { int a; };\n", "src/main.cpp": "#include <pthread.h>\nint f() { return 0; }\n" });
    const viaMacro = mkRepo({ "include/m.hpp": "struct MacroInc { int a; };\n", "src/main.cpp": "#define HDR <m.hpp>\n#include HDR\nint f() { return 0; }\n" });
    for (const [repo, hdr, sym] of [[viaSystem, "include/time.h", "SysShadow"], [viaMacro, "include/m.hpp", "MacroInc"]] as const) {
      const cold = await ingest(repo, cache);
      expect(cold.ok).toBe(1);
      expect(cold.graph.nodes.some((n) => n.symbol_name === sym)).toBe(true);
      expect(entries(cache, repo)).toEqual([]); // unproven closure is not stored
      put(repo, { [hdr]: readFileSync(join(repo, hdr), "utf8").replace(sym, `${sym}V2`) });
      const next = await ingest(repo, cache);
      expect([next.hits, next.misses]).toEqual([0, 1]);
      expect(next.graph.nodes.some((n) => n.symbol_name === `${sym}V2`)).toBe(true);
    }
  }, 90_000);

  test("cyclic includes terminate and cache; >256-header closures are never cached", async () => {
    const cache = mkTmp("bp-m4-cache-");
    const cyc = mkRepo({ "a.hpp": '#pragma once\n#include "b.hpp"\nstruct A { int x; };\n', "b.hpp": '#pragma once\n#include "a.hpp"\nstruct B { int x; };\n', "m.cpp": '#include "a.hpp"\nint f() { return 0; }\n' });
    expect((await ingest(cyc, cache)).ok).toBe(1);
    expect((await ingest(cyc, cache)).hits).toBe(1);
    const many: Record<string, string> = { "m.cpp": Array.from({ length: 257 }, (_, i) => `#include "h${i}.hpp"`).join("\n") + "\nint f() { return 0; }\n" };
    for (let i = 0; i < 257; i++) many[`h${i}.hpp`] = "#pragma once\n";
    const big = mkRepo(many);
    expect((await ingest(big, cache)).ok).toBe(1);
    expect((await ingest(big, cache)).hits).toBe(0);
    expect(entries(cache, big)).toEqual([]);
  }, 90_000);

  test("compile_commands.json -D / -U / -std and compile env changes miss; restoring them hits", async () => {
    const repo = mkRepo(), cache = mkTmp("bp-m4-cache-");
    delete process.env.CPATH;
    put(repo, { "compile_commands.json": compdb(repo, "-DBONUS=7") });
    expect((await ingest(repo, cache)).misses).toBe(1);
    expect((await ingest(repo, cache)).hits).toBe(1);
    for (const flags of [["-DBONUS=8"], ["-DBONUS=7", "-UOTHER"], ["-DBONUS=7", "-std=c++20"]]) {
      put(repo, { "compile_commands.json": compdb(repo, ...flags) });
      const r = await ingest(repo, cache);
      expect([r.ok, r.hits, r.misses]).toEqual([1, 0, 1]);
    }
    put(repo, { "compile_commands.json": compdb(repo, "-DBONUS=7") });
    expect((await ingest(repo, cache)).hits).toBe(1);
    process.env.CPATH = "/usr/local/include";
    const env = await ingest(repo, cache);
    expect([env.hits, env.misses]).toEqual([0, 1]);
    delete process.env.CPATH;
    expect((await ingest(repo, cache)).hits).toBe(1);
  }, 120_000);

  test("changed toolchain header stat or wrong shape/key/tier misses even when the digest is valid", async () => {
    const repo = mkRepo(), cache = mkTmp("bp-m4-cache-");
    const cold = await ingest(repo, cache), entry = soleEntry(cache, repo);
    const pristine = readFileSync(entry, "utf8");
    expect(JSON.parse(pristine).external.length).toBeGreaterThan(0);
    const edits: Array<(e: any) => void> = [
      (e) => { e.external[0][1] = "0:0:0"; }, (e) => { e.key = "0".repeat(64); }, (e) => { e.schema = "bp-tu-cache/0"; },
      (e) => { delete e.extraction.calls; }, (e) => { e.extraction.precision_tier = "LEXICAL_CANDIDATE"; }, (e) => { e.extraction = null; },
    ];
    for (const edit of edits) {
      reseal(entry, edit);
      const r = await ingest(repo, cache);
      expect([r.hits, r.misses]).toEqual([0, 1]);
      expect(r.canonical).toBe(cold.canonical);
      expect((await ingest(repo, cache)).hits).toBe(1); // recompute repaired it
    }
    writeFileSync(entry, pristine.replace('"Sub"', '"Pwn"')); // parses fine, digest does not match
    const forged = await ingest(repo, cache);
    expect([forged.hits, forged.canonical]).toEqual([0, cold.canonical]);
  }, 180_000);

  test("same source in a different repo root never shares a namespace or trusts a transplanted entry's location", async () => {
    const a = mkRepo(), cache = mkTmp("bp-m4-cache-"), b = mkTmp("bp-m4-repo-");
    cpSync(a, b, { recursive: true });
    await ingest(a, cache);
    const before = readFileSync(soleEntry(cache, a), "utf8");
    const other = await ingest(b, cache);
    expect([other.hits, other.misses]).toEqual([0, 1]);
    expect(nsDir(cache, a)).not.toBe(nsDir(cache, b));
    expect(readdirSync(cache).length).toBe(2);
    writeFileSync(soleEntry(cache, b), "poison");
    const again = await ingest(a, cache);
    expect(again.hits).toBe(1);
    expect(readFileSync(soleEntry(cache, a), "utf8")).toBe(before);
  }, 60_000);

  test("corrupt, oversized, symlinked, hardlinked and FIFO entries are recomputed without touching link targets", async () => {
    const repo = mkRepo(), cache = mkTmp("bp-m4-cache-"), victim = join(mkTmp("bp-m4-victim-"), "victim.json");
    const cold = await ingest(repo, cache), entry = soleEntry(cache, repo), good = readFileSync(entry, "utf8");
    const plants: Array<[string, () => void]> = [
      ["corrupt", () => writeFileSync(entry, "{not json")],
      ["empty", () => writeFileSync(entry, "")],
      ["oversized", () => writeFileSync(entry, good + " ".repeat(2 * 1024 * 1024))],
      ["symlink", () => symlinkSync(victim, entry)],
      ["hardlink", () => linkSync(victim, entry)],
      ["fifo", () => expect(spawnSync("mkfifo", [entry]).status).toBe(0)],
    ];
    for (const [name, plant] of plants) {
      writeFileSync(victim, good); // a valid payload: only the link/type check can reject it
      rmSync(entry, { force: true });
      plant();
      const r = await ingest(repo, cache);
      expect([name, r.hits, r.misses, r.canonical === cold.canonical]).toEqual([name, 0, 1, true]);
      expect(readFileSync(victim, "utf8")).toBe(good);
      const st = lstatSync(entry);
      expect([st.isFile(), st.nlink, st.mode & 0o777]).toEqual([true, 1, 0o600]);
      expect((await ingest(repo, cache)).hits).toBe(1);
    }
  }, 180_000);

  test("symlinked, over-permissive, or in-repo cache directories are refused and clang++ still runs", async () => {
    const repo = mkRepo(), target = mkTmp("bp-m4-target-");
    const refuse = async (cache: string) => { const r = await ingest(repo, cache); expect([r.ok, r.hits, r.misses]).toEqual([1, 0, 1]); };
    const linkBase = join(mkTmp("bp-m4-x-"), "link");
    symlinkSync(target, linkBase);
    await refuse(linkBase);
    const nsLink = mkTmp("bp-m4-cache-");
    symlinkSync(target, nsDir(nsLink, repo));
    await refuse(nsLink);
    expect(readdirSync(target)).toEqual([]);
    const loose = mkTmp("bp-m4-cache-");
    mkdirSync(nsDir(loose, repo));
    chmodSync(nsDir(loose, repo), 0o755);
    await refuse(loose);
    expect(entries(loose, repo)).toEqual([]);
    await refuse(join(repo, ".tu"));
    expect(existsSync(join(repo, ".tu"))).toBe(false);
    const asFile = join(mkTmp("bp-m4-x-"), "f");
    writeFileSync(asFile, "x");
    await refuse(asFile);
  }, 90_000);

  test("BP_TU_CACHE_DIR selects the directory; 0/off disable it", async () => {
    const repo = mkRepo(), cache = mkTmp("bp-m4-cache-");
    process.env.BP_TU_CACHE_DIR = cache;
    expect((await ingest(repo, undefined)).misses).toBe(1);
    expect((await ingest(repo, undefined)).hits).toBe(1);
    for (const v of ["0", "off", "OFF"]) {
      process.env.BP_TU_CACHE_DIR = v;
      const r = await ingest(repo, undefined);
      expect([r.ok, r.hits, r.misses]).toEqual([1, 0, 1]);
      expect(existsSync(v)).toBe(false);
    }
  }, 60_000);

  test("failing TUs are never cached, and entries per namespace stay bounded at 512 (oldest evicted)", async () => {
    const cache = mkTmp("bp-m4-cache-"), bad = mkRepo({ "bad.cpp": "int f( { return 1; }\n" });
    for (let i = 0; i < 2; i++) { const r = await ingest(bad, cache); expect([r.ok, r.hits, r.misses]).toEqual([0, 0, 1]); }
    expect(entries(cache, bad)).toEqual([]);
    const repo = mkRepo();
    mkdirSync(nsDir(cache, repo), { mode: 0o700 });
    for (let i = 0; i < 520; i++) { const p = join(nsDir(cache, repo), `${i}.json`); writeFileSync(p, "{}"); utimesSync(p, 1000 + i, 1000 + i); }
    await ingest(repo, cache);
    const left = new Set(readdirSync(nsDir(cache, repo)));
    expect(left.size).toBe(512);
    expect([left.has("0.json"), left.has("8.json"), left.has("9.json"), left.has("519.json")]).toEqual([false, false, true, true]);
    expect((await ingest(repo, cache)).hits).toBe(1);
  }, 60_000);

  test("25-TU first-ingest cap is preserved cold and warm, and an explicit maxClangFiles is honoured", async () => {
    expect(DEFAULT_MAX_CLANG_FILES).toBe(25);
    const files: Record<string, string> = {};
    for (let i = 0; i < 27; i++) files[`t${String(i).padStart(2, "0")}.cpp`] = `int f${i}() { return ${i}; }\n`;
    const repo = mkRepo(files), cache = mkTmp("bp-m4-cache-");
    const cold = await ingest(repo, cache), warm = await ingest(repo, cache);
    expect([cold.facts.clang_tus, cold.hits, cold.misses]).toEqual([25, 0, 25]);
    expect([warm.facts.clang_tus, warm.hits, warm.misses]).toEqual([25, 25, 0]);
    expect(warm.canonical).toBe(cold.canonical);
    expect(entries(cache, repo).length).toBe(25);
    const capped = await ingest(repo, cache, { maxClangFiles: 3 });
    expect([capped.facts.clang_tus, capped.hits, capped.misses]).toEqual([3, 3, 0]);
  }, 120_000);
});

/** Cold ingest, prove warm state, mutate, then the cached run must agree with a cache-off run and show the new fact. */
async function expectNoStaleHit(repo: string, before: string, mutate: () => void, after: string) {
  const cache = mkTmp("bp-m4-cache-"), has = (r: Awaited<ReturnType<typeof ingest>>, sym: string) => r.graph.nodes.some((n) => n.symbol_name === sym);
  const cold = await ingest(repo, cache);
  expect([cold.ok, has(cold, before)]).toEqual([1, true]);
  mutate();
  const next = await ingest(repo, cache), truth = await ingest(repo, "off");
  expect([next.hits, has(next, after), has(next, before)]).toEqual([0, true, false]);
  expect(next.canonical).toBe(truth.canonical);
}
const onDarwin = process.platform === "darwin";
const sdkHeader = (name: string) => join(onDarwin ? spawnSync("xcrun", ["--show-sdk-path"], { encoding: "utf8" }).stdout.trim() : "/", "usr/include", name);
const ifdef = (cond: string, yes: string, no: string) => `#if ${cond}\nstruct ${yes} { int a; };\n#else\nstruct ${no} { int a; };\n#endif\nint f() { return 0; }\n`;

describe("M4 stale-hit regressions: inputs outside the hashed repo files", () => {
  test("an external header that starts shadowing an included one misses", async () => {
    const repo = mkRepo({ "a.cpp": "#include <math.h>\n" + ifdef("defined(M_PI)", "RealH", "ShadowH") }), dir = mkTmp("bp-m4-ext-");
    process.env.CPATH = dir;
    await expectNoStaleHit(repo, "RealH", () => symlinkSync(sdkHeader("stdint.h"), join(dir, "math.h")), "ShadowH");
  }, 60_000);

  test("a search directory created after the cold run misses", async () => {
    const repo = mkRepo({ "a.cpp": "#include <math.h>\n" + ifdef("defined(M_PI)", "RealH", "ShadowH") }), dir = join(mkTmp("bp-m4-ext-"), "later");
    process.env.CPATH = dir;
    await expectNoStaleHit(repo, "RealH", () => { mkdirSync(dir); symlinkSync(sdkHeader("stdint.h"), join(dir, "math.h")); }, "ShadowH");
  }, 60_000);

  test("an external header appearing for __has_include misses", async () => {
    const repo = mkRepo({ "a.cpp": ifdef("__has_include(<zzopt.h>)", "WithOpt", "NoOpt") }), dir = mkTmp("bp-m4-ext-");
    process.env.CPATH = dir;
    await expectNoStaleHit(repo, "NoOpt", () => symlinkSync(sdkHeader("stdint.h"), join(dir, "zzopt.h")), "WithOpt");
  }, 60_000);

  test("a compiler replaced behind the same path and --version misses", async () => {
    const repo = mkRepo({ "a.cpp": ifdef("defined(FOO)", "Foo", "NoFoo") }), bin = mkTmp("bp-m4-bin-"), real = Bun.which("clang++")!;
    const wrap = (extra: string) => { writeFileSync(join(bin, "clang++"), `#!/bin/sh\nexec ${real} ${extra} "$@"\n`); chmodSync(join(bin, "clang++"), 0o755); };
    wrap("");
    process.env.PATH = `${bin}:${process.env.PATH}`;
    await expectNoStaleHit(repo, "NoFoo", () => wrap("-DFOO"), "Foo");
  }, 60_000);

  test("relative search paths resolve against clang's cwd, not the ingest process cwd", async () => {
    const repo = mkRepo({ "a.cpp": "#define H <m.hpp>\n#include H\nint f() { return 0; }\n", "hdrs/m.hpp": "struct V1 { int a; };\n" }), decoy = mkTmp("bp-m4-cwd-"), cwd = process.cwd();
    put(decoy, { "hdrs/m.hpp": "// decoy\n" });
    process.env.CPATH = "hdrs";
    process.chdir(decoy);
    try { await expectNoStaleHit(repo, "V1", () => put(repo, { "hdrs/m.hpp": "struct V2 { int a; };\n" }), "V2"); } finally { process.chdir(cwd); }
  }, 60_000);

  test.if(onDarwin)("XROS_DEPLOYMENT_TARGET retargets the TU without changing -dumpmachine, so it is keyed", async () => {
    const repo = mkRepo({ "a.cpp": "#include <TargetConditionals.h>\n" + ifdef("TARGET_OS_IPHONE", "Phone", "Mac") });
    delete process.env.XROS_DEPLOYMENT_TARGET;
    await expectNoStaleHit(repo, "Mac", () => { process.env.XROS_DEPLOYMENT_TARGET = "1.0"; }, "Phone");
  }, 60_000);

  test("an in-repo cache path is refused even when spelled in another letter case", async () => {
    const repo = mkRepo({ "a.cpp": "int f() { return 0; }\n" });
    expect((await ingest(repo, join(dirname(repo), repo.split("/").pop()!.toUpperCase(), ".tu"))).ok).toBe(1);
    expect(existsSync(join(repo, ".tu"))).toBe(false);
  }, 60_000);

  test("R2 critic security & stale-hit regressions: symlinked case-variant repo, symlink/0777 parent, 0755/0666 perms, subdir eviction, empty opt, Phase-2 splice, relative CPATH & SDK __has_include", async () => {
    const repo = mkRepo({ "a.cpp": "int f() { return 0; }\n" });
    // 1. Symlink targeting uppercase spelling of repoRoot (APFS bypass)
    const lnkRepo = join(mkTmp("bp-m4-symrepo-"), "lnk");
    symlinkSync(join(dirname(repo), repo.split("/").pop()!.toUpperCase()), lnkRepo);
    expect((await ingest(repo, join(lnkRepo, ".tu"))).hits).toBe(0);
    expect(existsSync(join(repo, ".tu"))).toBe(false);

    // 2. Symlinked ancestor and non-sticky 0777 parent refused before mkdirSync
    const symTarget = mkTmp("bp-m4-symtgt-"), symParent = join(mkTmp("bp-m4-symp-"), "lnk");
    symlinkSync(symTarget, symParent);
    expect((await ingest(repo, join(symParent, "nested"))).hits).toBe(0);
    expect(readdirSync(symTarget)).toEqual([]);
    const wwParent = mkTmp("bp-m4-ww-");
    chmodSync(wwParent, 0o777);
    expect((await ingest(repo, join(wwParent, "tu"))).hits).toBe(0);
    expect(existsSync(join(wwParent, "tu"))).toBe(false);

    // 3. 0755 base dir and 0666 entry file rejected
    const pCache = mkTmp("bp-m4-perm-");
    expect((await ingest(repo, pCache)).misses).toBe(1);
    const eFile = soleEntry(pCache, repo);
    chmodSync(eFile, 0o666);
    expect((await ingest(repo, pCache)).hits).toBe(0);
    chmodSync(pCache, 0o755);
    expect((await ingest(repo, pCache)).hits).toBe(0);

    // 4. Subdirectory inside namespace dir does not abort 512-entry eviction
    const evCache = mkTmp("bp-m4-ev-");
    mkdirSync(nsDir(evCache, repo), { mode: 0o700 });
    mkdirSync(join(nsDir(evCache, repo), "stray-subdir"), { mode: 0o700 });
    for (let i = 0; i < 520; i++) { const p = join(nsDir(evCache, repo), `${i}.json`); writeFileSync(p, "{}"); utimesSync(p, 1000 + i, 1000 + i); }
    await ingest(repo, evCache);
    expect(entries(evCache, repo).filter((n) => n.endsWith(".json")).length).toBe(512);

    // 5. Empty tuCacheDir: "" honors BP_TU_CACHE_DIR="off"
    process.env.BP_TU_CACHE_DIR = "off";
    expect((await ingest(repo, "")).hits).toBe(0);

    // 6. Phase-2 line-spliced (incl. backslash-space-newline) & ## token-pasted __has_include / __TIME__ are detected as volatile (never stale-cached)
    const spliceRepo = mkRepo({ "a.cpp": ifdef("__has_\\\ninclude(<zzopt.h>)", "WithOpt", "NoOpt") }), extDir = mkTmp("bp-m4-sp-");
    process.env.CPATH = extDir;
    await expectNoStaleHit(spliceRepo, "NoOpt", () => symlinkSync(sdkHeader("stdint.h"), join(extDir, "zzopt.h")), "WithOpt");
    const wsSpliceRepo = mkRepo({ "a.cpp": ifdef("__has_\\  \ninclude(<zzopt.h>)", "WithOpt", "NoOpt") }), wsExt = mkTmp("bp-m4-wsp-");
    process.env.CPATH = wsExt;
    await expectNoStaleHit(wsSpliceRepo, "NoOpt", () => symlinkSync(sdkHeader("stdint.h"), join(wsExt, "zzopt.h")), "WithOpt");
    const pasteRepo = mkRepo({ "a.cpp": "#define CAT(a,b) a##b\n" + ifdef("CAT(__has_,include)(<zzopt.h>)", "WithOpt", "NoOpt") }), pExt = mkTmp("bp-m4-pst-");
    process.env.CPATH = pExt;
    await expectNoStaleHit(pasteRepo, "NoOpt", () => symlinkSync(sdkHeader("stdint.h"), join(pExt, "zzopt.h")), "WithOpt");
    // Digraph %:%: paste, form-feed splice, compdb -D volatile macro, and -Wdate-time compiler guard on external pasted __TIME__
    const dgRepo = mkRepo({ "a.cpp": "#define CAT(a,b) a%:%:b\n" + ifdef("CAT(__has_,include)(<zzopt.h>)", "WithOpt", "NoOpt") }), dgExt = mkTmp("bp-m4-dg-");
    process.env.CPATH = dgExt;
    await expectNoStaleHit(dgRepo, "NoOpt", () => symlinkSync(sdkHeader("stdint.h"), join(dgExt, "zzopt.h")), "WithOpt");
    const ffRepo = mkRepo({ "a.cpp": ifdef("__has_\\\f\ninclude(<zzopt.h>)", "WithOpt", "NoOpt") }), ffExt = mkTmp("bp-m4-ff-");
    process.env.CPATH = ffExt;
    await expectNoStaleHit(ffRepo, "NoOpt", () => symlinkSync(sdkHeader("stdint.h"), join(ffExt, "zzopt.h")), "WithOpt");
    const defRepo = mkRepo({ "a.cpp": ifdef("HAS_OPT", "WithOpt", "NoOpt") }), defExt = mkTmp("bp-m4-def-");
    writeFileSync(join(defRepo, "compile_commands.json"), JSON.stringify([{ directory: defRepo, file: join(defRepo, "a.cpp"), arguments: ["clang++", "-std=c++23", "-DHAS_OPT=__has_include(<zzopt.h>)", "a.cpp"] }]));
    process.env.CPATH = defExt;
    await expectNoStaleHit(defRepo, "NoOpt", () => symlinkSync(sdkHeader("stdint.h"), join(defExt, "zzopt.h")), "WithOpt");
    // Lone CR (\r) and space+CR (\ \r) splices are also caught as volatile
    const crRepo = mkRepo({ "a.cpp": ifdef("__has_\\\rinclude(<zzopt.h>)", "WithOpt", "NoOpt").replace(/\n/g, "\r") }), crExt = mkTmp("bp-m4-cr-");
    process.env.CPATH = crExt;
    await expectNoStaleHit(crRepo, "NoOpt", () => symlinkSync(sdkHeader("stdint.h"), join(crExt, "zzopt.h")), "WithOpt");
    // Non-vacuous positive + clean control for -fsyntax-only -Wno-everything -Wdate-time -Wsystem-headers on external pasted __TIME__
    const extTimeDir = mkTmp("bp-m4-exttime-"), extTimeProj = mkTmp("bp-m4-etproj-");
    writeFileSync(join(extTimeDir, "et.h"), "#define C(a,b) a##b\ninline int et_v() { return C(__TI,ME__)[7] - '0'; }\n");
    writeFileSync(join(extTimeDir, "clean.h"), "inline int cl_v() { return 42; }\n");
    writeFileSync(join(extTimeProj, "bad.cpp"), "#include <et.h>\nint f() { return et_v(); }\n");
    writeFileSync(join(extTimeProj, "good.cpp"), "#include <clean.h>\nint f() { return cl_v(); }\n");
    const badExt = await extractWithClang({ file: "bad.cpp", cwd: extTimeProj, projectRoot: extTimeProj, includeDirs: [extTimeDir], allowedSysroots: [extTimeDir] });
    const goodExt = await extractWithClang({ file: "good.cpp", cwd: extTimeProj, projectRoot: extTimeProj, includeDirs: [extTimeDir], allowedSysroots: [extTimeDir] });
    expect([badExt.ok, badExt.dep_files]).toEqual([true, undefined]);
    expect([goodExt.ok, Array.isArray(goodExt.dep_files) && goodExt.dep_files.length > 0]).toEqual([true, true]);
    const timeRepo = mkRepo({ "a.cpp": "constexpr int t = (__TI\\\nME__[7] - '0') & 1;\nint f() { return t; }\n" }), tCache = mkTmp("bp-m4-tm-");
    await ingest(timeRepo, tCache);
    expect(entries(tCache, timeRepo)).toEqual([]);

    // 7. SDK header using __has_include (AssertMacros.h) invalidates cleanly when CPATH dir gains AssertMacrosInternal.h
    if (onDarwin && existsSync(sdkHeader("AssertMacros.h"))) {
      const sdkRepo = mkRepo({ "a.cpp": "#include <AssertMacros.h>\n" + ifdef("defined(M_PI)", "ViaSdkHasInc", "NoSdkHasInc") }), sExt = mkTmp("bp-m4-sdk-");
      process.env.CPATH = sExt;
      await expectNoStaleHit(sdkRepo, "NoSdkHasInc", () => symlinkSync(sdkHeader("math.h"), join(sExt, "AssertMacrosInternal.h")), "ViaSdkHasInc");
    }
  }, 180_000);
});
