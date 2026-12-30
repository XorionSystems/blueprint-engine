/**
 * Track 1 — codebase intake. Thin wrappers over real frontends via `spawnIsolatedGroup` (W3E-09)
 * and `Bun.which()` (SUB-10). Output is wall-clock independent.
 */
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import { computeClosureHash } from "../../../forge/truth1-static/closure-hash.ts";
import { confineResolvedPaths, DEFAULT_ALLOWED_SYSROOTS, detectScipClang, extractWithClang, isAllowedClangBinary, runScipClang, stripPch, type ClangExtraction, type CompileCommand } from "../../../forge/truth1-static/scip-clang-adapter.ts";
import { extractSeams, type SourceFile } from "../../../forge/truth1-static/seam-extractor.ts";
import { canonicalJson, cmpCodeUnit, sha256Hex, stripControlAndBidi } from "../../shared/src/canonical.ts";
import { spawnIsolatedGroup } from "../../shared/src/proc.ts";
import { getRepoFileContent, type IngestedRepo } from "./repo-intake.ts";
import { buildCodeGraph, type CodeGraphExtraction } from "./symbol-graph.ts";

export const FRONTEND_TIMEOUT_MS = 15_000;
export const DEFAULT_MAX_CLANG_FILES = 25;

export interface IngestCodebaseOptions {
  maxClangFiles?: number; frontendTimeoutMs?: number; maxGraphNodes?: number; maxGraphEdges?: number;
}
export interface IngestBlock { code: string; scope: string; message: string; resolution_hint: string; }
export function mkBlock(code: string, scope: string, message: string, resolution_hint: string): IngestBlock {
  if (!resolution_hint.trim()) throw new Error(`block ${code} requires a resolution_hint`);
  return { code, scope, message, resolution_hint };
}
export interface FrontendReport { language: "cpp" | "typescript" | "go" | "rust"; tool: string; status: "OK" | "NOT_APPLICABLE" | "MISSING" | "TIMEOUT" | "FAILED"; facts: Record<string, string | number | boolean | null>; }
export interface CodebaseIntake {
  frontends: FrontendReport[];
  seams: { count: number; dynamic_count: number; kinds: string[]; receipt_state: string | null; seams_sha256: string };
  closure: { evaluated: boolean; closure_hash: string | null; closure_complete: boolean | null; incomplete_reasons: string[] };
  graph: CodeGraphExtraction; blocks: IngestBlock[]; codebase_sha256: string;
}

export const CPP_RE = /\.(c|cc|cpp|cxx|c\+\+|cp|h|hh|hpp|hxx|h\+\+|hp|ipp|tpp|tcc|txx|inl|inc|def|m|mm|cu|cuh|hip|metal|cl|cppm|ccm|cxxm|mpp|ixx|ii|S)$/i;
const CPP_SRC_RE = /\.(c|cc|cpp|cxx|c\+\+|cp|mm|cu|hip|cppm|ccm|cxxm|mpp|ixx)$/i;
export const SEAM_CODE_RE = /\.(c|cc|cpp|cxx|c\+\+|cp|h|hh|hpp|hxx|h\+\+|hp|ipp|tpp|tcc|txx|inl|inc|def|m|mm|cu|cuh|hip|metal|cl|cppm|ccm|cxxm|mpp|ixx|ii|S|js|jsx|mjs|cjs|ts|tsx|mts|cts|py|java|go|rs|cs|sh|rb|php|kt|swift|sql|ddl|proto|graphql|gql|graphqls|json|ya?ml|toml)$/i;

const COMPDB_RO_FLAGS = new Set(["-I", "-isystem", "-iquote", "-idirafter", "-include", "-imacros", "-isysroot", "--sysroot", "-F", "-iframework"]);
const COMPDB_SAFE_FLAG_RE = /^-(?:c|v|w|E|S|ansi|pipe|pthread|pedantic(?:-errors)?|nostdinc(?:\+\+)?|O[0-3sgzfast]*|g[0-3]?|ggdb[0-3]?|std=[A-Za-z0-9+._-]+|-std=[A-Za-z0-9+._-]+|stdlib=[A-Za-z0-9+._-]+|D[A-Za-z_][A-Za-z0-9_]*(?:=[^\0]*)?|U[A-Za-z_][A-Za-z0-9_]*|W(?!p,|l,|a,)[A-Za-z0-9_=+-]+|m[A-Za-z0-9_=.,+-]+|-?target=[A-Za-z0-9_.-]+|f(?:syntax-only|pic|PIC|pie|PIE|no-[A-Za-z0-9_-]+|exceptions|rtti|strict-aliasing|omit-frame-pointer|color-diagnostics|visibility=[a-z]+|diagnostics-[A-Za-z0-9_=-]+|sanitize=[A-Za-z0-9_,+-]+))$/;
function compdbEntryUnsafe(orig: CompileCommand, stripped: CompileCommand, repoRoot: string, scipTmp: string): boolean {
  const entryDir = resolve(repoRoot, orig.directory);
  if (!confineResolvedPaths([entryDir, orig.file], repoRoot, [], entryDir).ok) return true;
  if ((orig.output && !confineResolvedPaths([orig.output], scipTmp, [], entryDir).ok) || (stripped.output && !confineResolvedPaths([stripped.output], scipTmp, [], stripped.directory).ok)) return true;
  const args = stripped.arguments ?? [];
  if (!args[0] || !isAllowedClangBinary(args[0])) return true;
  for (let i = 1; i < args.length; i++) {
    const a = args[i]!;
    if (a === "-o" || a === "--output" || a.startsWith("--output=") || (a.startsWith("-o") && a.length > 2)) {
      const v = a === "-o" || a === "--output" ? args[++i] : a.startsWith("--output=") ? a.slice(9) : a.slice(2);
      if (!v || !confineResolvedPaths([v], scipTmp, [], stripped.directory).ok) return true;
    } else if (COMPDB_RO_FLAGS.has(a)) {
      const v = args[++i];
      if (!v || !confineResolvedPaths([v], repoRoot, DEFAULT_ALLOWED_SYSROOTS, stripped.directory).ok) return true;
    } else if (a.startsWith("--sysroot=") || (a.startsWith("-isysroot") && a.length > 9) || (a.startsWith("-iframework") && a.length > 11) || (a.startsWith("-F") && a.length > 2)) {
      const v = a.startsWith("--sysroot=") ? a.slice(10) : a.startsWith("-isysroot") ? a.slice(9) : a.startsWith("-iframework") ? a.slice(11) : a.slice(2);
      if (!v || !confineResolvedPaths([v], repoRoot, DEFAULT_ALLOWED_SYSROOTS, stripped.directory).ok) return true;
    } else if (a === "-x") {
      const v = args[++i];
      if (!v || !/^(?:c|c\+\+)$/.test(v)) return true;
    } else if (a === "-D" || a === "-U" || a === "-target" || a === "--target" || a === "-arch") {
      const v = args[++i];
      if (!v || v.includes("\0") || (a !== "-D" && !/^[A-Za-z0-9_.-]+$/.test(v))) return true;
    } else if (a.startsWith("-")) {
      if (!COMPDB_SAFE_FLAG_RE.test(a)) return true;
    } else if (!confineResolvedPaths([a], repoRoot, [], stripped.directory).ok) {
      return true;
    }
  }
  return false;
}

async function run(cmd: string, args: string[], cwd: string, timeoutMs = FRONTEND_TIMEOUT_MS, extraEnv?: Record<string, string>) {
  const r = await spawnIsolatedGroup(cmd, args, { cwd, timeoutMs, maxOutputBytes: 64 * 1024 * 1024, ...(extraEnv ? { env: { ...process.env, ...extraEnv } } : {}) });
  return { ok: r.exitCode === 0 && !r.errorCode && !r.timedOut, timedOut: r.timedOut, stdout: r.stdout, stderr: r.stderr };
}

const hasFile = (repo: IngestedRepo, name: string) => repo.files.some((f) => f.path === name);
function safeTmpDest(rootDir: string, relPath: string): string | null {
  if (!relPath || isAbsolute(relPath) || relPath.includes("\0") || relPath.includes("\\")) return null;
  if (relPath.split("/").some((s) => s === "" || s === "." || s === "..")) return null;
  const dest = resolve(rootDir, relPath);
  const rel = relative(rootDir, dest);
  return rel && !rel.startsWith("..") && !isAbsolute(rel) ? dest : null;
}

export async function ingestCodebase(repoRoot: string, repo: IngestedRepo, opts: IngestCodebaseOptions = {}): Promise<CodebaseIntake> {
  const maxClangFiles = opts.maxClangFiles !== undefined && Number.isFinite(opts.maxClangFiles) && opts.maxClangFiles >= 0 ? Math.floor(opts.maxClangFiles) : DEFAULT_MAX_CLANG_FILES;
  const frontendTimeoutMs = opts.frontendTimeoutMs !== undefined && Number.isFinite(opts.frontendTimeoutMs) && opts.frontendTimeoutMs > 0 ? Math.floor(opts.frontendTimeoutMs) : FRONTEND_TIMEOUT_MS;
  const frontends: FrontendReport[] = [];
  const blocks: IngestBlock[] = [];

  // ---- C/C++ ---------------------------------------------------------------
  const cppFiles = repo.files.filter((f) => CPP_RE.test(f.path));
  const clangByFile: Array<{ file: string; extraction: ClangExtraction }> = [];
  let closure: CodebaseIntake["closure"] = { evaluated: false, closure_hash: null, closure_complete: null, incomplete_reasons: [] };
  if (cppFiles.length === 0) {
    frontends.push({ language: "cpp", tool: "clang+scip-clang", status: "NOT_APPLICABLE", facts: { cpp_files: 0 } });
  } else {
    const scip = detectScipClang();
    const clang = Bun.which("clang++");
    const facts: FrontendReport["facts"] = { cpp_files: cppFiles.length, scip_clang: scip.status, clang_present: clang !== null };
    let scipRunStatus = "";
    if (scip.status === "SCIP_CLANG_NOT_INSTALLED") {
      blocks.push(mkBlock("SCIP_CLANG_NOT_INSTALLED", "cpp", "scip-clang is not on PATH; C/C++ edges stay LEXICAL_CANDIDATE.", "Install scip-clang from https://github.com/sourcegraph/scip-clang/releases and add it to PATH, then re-run `bp-ingest`."));
    } else if (hasFile(repo, "compile_commands.json")) {
      const compdbRaw = getRepoFileContent(repoRoot, repo, "compile_commands.json");
      if (compdbRaw !== undefined) {
        const scipTmp = mkdtempSync(join(tmpdir(), "bp-scip-"));
        try {
          const parsed = JSON.parse(compdbRaw) as CompileCommand[];
          if (!Array.isArray(parsed) || parsed.some((e) => !e || typeof e !== "object" || typeof e.directory !== "string" || typeof e.file !== "string")) {
            throw new Error("INVALID_COMPDB");
          }
          const { entries: stripped, report } = stripPch(parsed, { projectRoot: repoRoot });
          const badEntry = !report.header_order_preserved || report.problems.length > 0 || parsed.some((e, idx) => compdbEntryUnsafe(e, stripped[idx]!, repoRoot, scipTmp));
          if (badEntry) {
            scipRunStatus = "SCIP_CLANG_FAILED";
            facts.scip_run_status = scipRunStatus;
            blocks.push(mkBlock("SCIP_CLANG_FAILED", "cpp", "scip-clang rejected unsafe compile_commands.json entries.", "Remove unsafe compiler flags, disallowed binaries, or out-of-root paths from compile_commands.json and re-run `bp-ingest`."));
          } else {
            const compdbPath = join(scipTmp, "compile_commands.json");
            writeFileSync(compdbPath, JSON.stringify(stripped, null, 2) + "\n");
            const scipRes = await runScipClang(repoRoot, compdbPath, process.env.PATH, frontendTimeoutMs, join(scipTmp, "index.scip"));
            scipRunStatus = scipRes.status;
            facts.scip_run_status = scipRunStatus;
            if (scipRes.status === "SCIP_CLANG_FAILED") {
              blocks.push(mkBlock("SCIP_CLANG_FAILED", "cpp", `scip-clang failed: ${stripControlAndBidi(scipRes.detail ?? "non-zero exit").slice(0, 160)}`, "Verify compile_commands.json builds cleanly without PCH flags and re-run `bp-ingest`."));
            }
          }
        } catch {
          scipRunStatus = "SCIP_CLANG_FAILED";
          facts.scip_run_status = scipRunStatus;
          blocks.push(mkBlock("SCIP_CLANG_FAILED", "cpp", "scip-clang setup failed: invalid or malformed compile_commands.json.", "Fix compile_commands.json JSON syntax or PCH flags and re-run `bp-ingest`."));
        } finally { rmSync(scipTmp, { recursive: true, force: true }); }
      }
    }
    const transitiveFiles: Record<string, string> = {};
    for (const f of cppFiles) transitiveFiles[f.path] = getRepoFileContent(repoRoot, repo, f.path) ?? "";
    let compilerDigest = "";
    let targetTriple = "";
    const negProbes = new Set<string>();
    if (clang) {
      const [v, t] = await Promise.all([run(clang, ["--version"], repoRoot, frontendTimeoutMs), run(clang, ["-dumpmachine"], repoRoot, frontendTimeoutMs)]);
      compilerDigest = v.ok ? sha256Hex(v.stdout) : "";
      targetTriple = t.ok ? t.stdout.trim() : "";
      const tmp = mkdtempSync(join(tmpdir(), "bp-ingest-"));
      try {
        let ok = 0;
        const safeCppFiles: typeof cppFiles = [];
        for (const f of cppFiles) {
          const dest = safeTmpDest(tmp, f.path);
          if (!dest) {
            blocks.push(mkBlock("UNSAFE_REPO_PATH", `cpp:${f.path}`, `Rejected path-escaping repo entry "${f.path}".`, "Remove path traversal or absolute segments from repository tree entries before running `bp-ingest`."));
            continue;
          }
          mkdirSync(dirname(dest), { recursive: true });
          writeFileSync(dest, transitiveFiles[f.path]!);
          safeCppFiles.push(f);
        }
        const allSrcs = safeCppFiles.filter((f) => CPP_SRC_RE.test(f.path));
        const srcs = allSrcs.slice(0, maxClangFiles);
        for (const f of srcs) {
          const ex = await extractWithClang({ file: f.path, cwd: tmp, projectRoot: tmp, includeDirs: [tmp], timeoutMs: frontendTimeoutMs });
          clangByFile.push({ file: f.path, extraction: ex });
          if (ex.ok) {
            ok++;
            for (const w of ex.cache_line_warnings) {
              blocks.push(mkBlock("ABI_CACHE_LINE_RISK", `cpp:${f.path}#${w.record}:${w.target}`, `${w.record} alignas(${w.alignas}) < ${w.target} cache line (${w.cache_line_bytes}B): ${w.flag}`, `Raise alignas on ${w.record} to at least ${w.cache_line_bytes} bytes for ${w.target} ABI safety.`));
            }
          }
          for (const p of ex.negative_dep_probes) negProbes.add(p);
        }
        facts.clang_ok_tus = ok;
        facts.clang_tus = srcs.length;
        if (ok < srcs.length || allSrcs.length > maxClangFiles) {
          blocks.push(mkBlock("CPP_PARTIAL_EXTRACTION", "cpp", `Only ${ok}/${allSrcs.length} C/C++ translation unit(s) extracted cleanly (cap=${maxClangFiles}).`, "Fix failing C/C++ translation units or raise --max-clang-files so all TUs extract cleanly."));
        }
      } finally { rmSync(tmp, { recursive: true, force: true }); }
    }
    const res = computeClosureHash({
      argv: ["-c"], transitiveFiles, negativeDepProbes: [...negProbes], compilerDigest, sysrootDigest: "", targetTriple,
      indexerVersion: "", linkerDigest: "",
      scopedDepClosureDigest: repo.lockfile_manifest_sha256, scopedCodegenDigest: "", scopedEnvHash: "",
    });
    const reasons = [...new Set(res.incomplete.map((i) => i.reason))].sort();
    closure = { evaluated: true, closure_hash: res.closure_hash, closure_complete: res.closure_complete, incomplete_reasons: reasons };
    if (!res.closure_complete) {
      blocks.push(mkBlock("CLOSURE_INCOMPLETE_UNVERIFIED", "cpp", `C/C++ closure cannot be proven (${reasons.join(",")}).`, "Generate compile_commands.json (e.g. `cmake -DCMAKE_EXPORT_COMPILE_COMMANDS=ON`) with pinned sysroot/linker and run scip-clang so every closure field is populated."));
    }
    frontends.push({ language: "cpp", tool: "clang+scip-clang", status: clang ? "OK" : "MISSING", facts });
    if (!clang) {
      blocks.push(mkBlock("FRONTEND_MISSING", "cpp", "clang++ not found; no compiler-exact C/C++ extraction.", "Install LLVM (`brew install llvm` or `apt install clang`) and put clang++ on PATH."));
    }
  }

  // ---- TypeScript ----------------------------------------------------------
  if (!hasFile(repo, "tsconfig.json")) {
    frontends.push({ language: "typescript", tool: "tsc", status: "NOT_APPLICABLE", facts: {} });
  } else {
    const tsc = Bun.which("tsc");
    if (!tsc) {
      frontends.push({ language: "typescript", tool: "tsc", status: "MISSING", facts: {} });
      blocks.push(mkBlock("FRONTEND_MISSING", "typescript", "tsc not found though tsconfig.json is present.", "Run `bun add -d typescript` (or `npm i -g typescript`) so `tsc` is on PATH."));
    } else {
      const r = await run(tsc, ["--noEmit", "--listFilesOnly"], repoRoot, frontendTimeoutMs);
      const listed = r.stdout.split("\n").map((l: string) => l.trim()).filter(Boolean);
      const prefix = repoRoot.replace(/\/+$/, "") + "/";
      const rel = listed.filter((l: string) => l.startsWith(prefix) && !l.includes("/node_modules/")).map((l: string) => l.slice(prefix.length)).sort(cmpCodeUnit);
      const status: FrontendReport["status"] = r.timedOut ? "TIMEOUT" : rel.length > 0 ? "OK" : "FAILED";
      frontends.push({ language: "typescript", tool: "tsc", status, facts: { project_files: rel.length, project_files_sha256: sha256Hex(canonicalJson(rel)) } });
      if (status !== "OK") {
        blocks.push(mkBlock(r.timedOut ? "FRONTEND_TIMEOUT" : "FRONTEND_FAILED", "typescript", `tsc --listFilesOnly ${r.timedOut ? "exceeded 15s" : "listed no project files"}.`, "Run `tsc --noEmit --listFilesOnly` in the repo root, fix tsconfig.json include/exclude, and re-run `bp-ingest`."));
      }
    }
    if (!Bun.which("scip-typescript")) {
      blocks.push(mkBlock("FRONTEND_MISSING", "typescript:scip", "scip-typescript not found; TS references are not compiler-exact.", "Run `bun add -g @sourcegraph/scip-typescript` (or `npm i -g @sourcegraph/scip-typescript`) and re-run `bp-ingest`."));
    }
  }

  // ---- Go ------------------------------------------------------------------
  if (!hasFile(repo, "go.mod")) {
    frontends.push({ language: "go", tool: "go", status: "NOT_APPLICABLE", facts: {} });
  } else if (!Bun.which("go")) {
    frontends.push({ language: "go", tool: "go", status: "MISSING", facts: {} });
    blocks.push(mkBlock("FRONTEND_MISSING", "go", "go toolchain not found though go.mod is present.", "Install Go (`brew install go`) and ensure `go` is on PATH."));
  } else {
    const r = await run("go", ["list", "-mod=readonly", "-json", "./..."], repoRoot, frontendTimeoutMs, { GOPROXY: "off", GOTOOLCHAIN: "local", CGO_ENABLED: "0" });
    const pkgs = [...r.stdout.matchAll(/"ImportPath":\s*"([^"]+)"/g)].map((m) => m[1]!).sort();
    const status: FrontendReport["status"] = r.timedOut ? "TIMEOUT" : r.ok ? "OK" : "FAILED";
    frontends.push({ language: "go", tool: "go", status, facts: { packages: pkgs.length, packages_sha256: sha256Hex(canonicalJson(pkgs)) } });
    if (status !== "OK") {
      blocks.push(mkBlock(r.timedOut ? "FRONTEND_TIMEOUT" : "FRONTEND_FAILED", "go", "`go list -json ./...` did not complete.", "Run `go mod download && go list ./...` in the repo root, fix the reported module errors, then re-run `bp-ingest`."));
    }
  }

  // ---- Rust ----------------------------------------------------------------
  if (!hasFile(repo, "Cargo.toml")) {
    frontends.push({ language: "rust", tool: "rust-analyzer", status: "NOT_APPLICABLE", facts: {} });
  } else if (!Bun.which("rust-analyzer")) {
    frontends.push({ language: "rust", tool: "rust-analyzer", status: "MISSING", facts: {} });
    blocks.push(mkBlock("FRONTEND_MISSING", "rust", "rust-analyzer not found though Cargo.toml is present.", "Run `rustup component add rust-analyzer` and ensure it is on PATH."));
  } else {
    frontends.push({ language: "rust", tool: "rust-analyzer", status: "OK", facts: {} });
  }

  // ---- Cross-boundary seams ------------------------------------------------
  const srcFiles: SourceFile[] = [];
  for (const f of repo.files) {
    if (!SEAM_CODE_RE.test(f.path)) continue;
    const content = getRepoFileContent(repoRoot, repo, f.path);
    if (content !== undefined) srcFiles.push({ path: f.path, content });
  }
  const ex = extractSeams(srcFiles);
  const seams = { count: ex.seams.length, dynamic_count: ex.dynamic.length, kinds: [...ex.kinds_found].sort(), receipt_state: ex.receipt_state, seams_sha256: sha256Hex(canonicalJson({ seams: ex.seams, dynamic: ex.dynamic })) };
  if (ex.receipt_state === "SEAM_COVERAGE_INCOMPLETE") {
    blocks.push(mkBlock("SEAM_COVERAGE_INCOMPLETE", "seams", `${ex.dynamic.length} dynamic/unextractable seam(s) (computed routes, dlopen, env keys or macro-built bindings).`, "Replace each dynamic seam listed by extractSeams (dynamic[].file:line) with a static literal route/env key/symbol, or declare it in an explicit seam manifest."));
  }

  const graph = buildCodeGraph(repoRoot, repo, clangByFile, ex.seams, { maxGraphNodes: opts.maxGraphNodes, maxGraphEdges: opts.maxGraphEdges });
  if (graph.truncated) {
    blocks.push(mkBlock("GRAPH_TRUNCATED", "graph", `Code graph truncated to ${graph.nodes.length} node(s) / ${graph.edges.length} edge(s).`, "Raise --max-graph-nodes / --max-graph-edges or narrow repository scope so no dependency edges are dropped."));
  }

  blocks.sort((a, b) => cmpCodeUnit(a.code + "\0" + a.scope, b.code + "\0" + b.scope));
  const codebase_sha256 = sha256Hex(canonicalJson({ v: "bp-ingest-codebase/1", frontends, seams, closure, graph_sha256: graph.graph_sha256, blocks }));
  return { frontends, seams, closure, graph, blocks, codebase_sha256 };
}
