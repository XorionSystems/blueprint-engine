/**
 * Track 1 — codebase intake. Thin wrappers over real frontends via `spawnIsolatedGroup` (W3E-09)
 * and `Bun.which()` (SUB-10). Output is wall-clock independent.
 */
import { closeSync, constants as FS, existsSync, fchmodSync, fstatSync, lstatSync, mkdirSync, mkdtempSync, openSync, readdirSync, readFileSync, readSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";
import { computeClosureHash } from "../../forge/truth1-static/closure-hash.ts";
import { confineResolvedPaths, DEFAULT_ALLOWED_SYSROOTS, detectScipClang, extractWithClang, isAllowedClangBinary, runScipClang, safeRealpath, stripPch, type ClangExtraction, type CompileCommand } from "../../forge/truth1-static/scip-clang-adapter.ts";
import { extractSeams, type SourceFile } from "../../forge/truth1-static/seam-extractor.ts";
import { canonicalJson, cmpCodeUnit, sha256Hex, stripControlAndBidi } from "../../shared/src/canonical.ts";
import { spawnIsolatedGroup } from "../../shared/src/proc.ts";
import { getRepoFileContent, type IngestedRepo } from "./repo-intake.ts";
import { parseScipIndex } from "./scip-parser.ts";
import { DEFAULT_MAX_GRAPH_EDGES, DEFAULT_MAX_GRAPH_NODES, buildCodeGraph, type CodeGraphExtraction, type ExtractedGraphEdge, type ExtractedSymbolNode } from "./symbol-graph.ts";

export const FRONTEND_TIMEOUT_MS = 15_000;
export const DEFAULT_MAX_CLANG_FILES = 250;

export interface IngestCodebaseOptions {
  boundaryMap?: import("../../shared/src/boundary-id.ts").RepoBoundaryMap | null;
  maxClangFiles?: number; frontendTimeoutMs?: number; maxGraphNodes?: number; maxGraphEdges?: number; /** Else `BP_TU_CACHE_DIR`, else `~/.cache/blueprint-engine/tu`; `0`/`off` disables. */ tuCacheDir?: string;
  /** Extra SCIP indexes (any language) decoded into COMPILER_EXACT nodes/edges. */ scipPaths?: string[];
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
  graph: CodeGraphExtraction; blocks: IngestBlock[]; codebase_sha256: string; cap_hit: string[];
}

export const CPP_RE = /\.(c|cc|cpp|cxx|c\+\+|cp|h|hh|hpp|hxx|h\+\+|hp|ipp|tpp|tcc|txx|inl|inc|def|m|mm|cu|cuh|hip|metal|cl|cppm|ccm|cxxm|mpp|ixx|ii|S)$/i;
const CPP_SRC_RE = /\.(c|cc|cpp|cxx|c\+\+|cp|mm|cu|hip|cppm|ccm|cxxm|mpp|ixx)$/i;
export const SEAM_CODE_RE = /\.(c|cc|cpp|cxx|c\+\+|cp|h|hh|hpp|hxx|h\+\+|hp|ipp|tpp|tcc|txx|inl|inc|def|m|mm|cu|cuh|hip|metal|cl|cppm|ccm|cxxm|mpp|ixx|ii|S|js|jsx|mjs|cjs|ts|tsx|mts|cts|py|pyi|java|go|rs|cs|sh|bash|zsh|rb|php|kt|kts|scala|swift|sql|ddl|proto|graphql|gql|graphqls|json|ya?ml|toml|tf|hcl|zig|dart|lua|ex|exs|vue|svelte|astro)$/i;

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

function extractCompdbTuOpts(entry: CompileCommand, repoRoot: string, tmpDir: string): { std?: string; includeDirs: string[]; defines: string[] } {
  const realRoot = existsSync(repoRoot) ? realpathSync(repoRoot) : resolve(repoRoot);
  const args = entry.arguments ?? [], includeDirs: string[] = [], defines: string[] = [];
  let std: string | undefined;
  const addInc = (raw: string) => {
    const abs = resolve(entry.directory, raw), rel = relative(realRoot, existsSync(abs) ? realpathSync(abs) : abs).replace(/\\/g, "/");
    if (rel === "" || rel === ".") includeDirs.push(tmpDir);
    else if (!rel.startsWith("..") && !isAbsolute(rel)) { const mapped = safeTmpDest(tmpDir, rel); if (mapped) includeDirs.push(mapped); }
    else if (confineResolvedPaths([abs], repoRoot, DEFAULT_ALLOWED_SYSROOTS, entry.directory).ok) includeDirs.push(abs);
  };
  for (let i = 1; i < args.length; i++) {
    const a = args[i]!;
    if (a === "-I" || a === "-iquote" || a === "-isystem") { if (args[i + 1]) addInc(args[++i]!); }
    else if (a === "-D") { if (args[i + 1]) defines.push(args[++i]!); }
    else if (a.startsWith("-D") && a.length > 2) defines.push(a.slice(2));
    else if (a.startsWith("-std=") || a.startsWith("--std=")) std = a.slice(a.indexOf("=") + 1);
  }
  return { std, includeDirs, defines };
}

function discoverInRepoIncludeDirs(tmpDir: string, tuRelPath: string): string[] {
  const dirs = new Set<string>([tmpDir]);
  for (let cur = dirname(safeTmpDest(tmpDir, tuRelPath) ?? tmpDir); cur.startsWith(tmpDir); cur = dirname(cur)) {
    dirs.add(cur);
    if (existsSync(join(cur, "include"))) dirs.add(join(cur, "include"));
    if (cur === tmpDir) break;
  }
  return [...dirs];
}

// ---- M4: repo-namespaced, content-addressed C++ TU cache (every failure falls open to a clang++ recompute) ----
const TU_SCHEMA = "bp-tu-cache/1", TU_MAX_BYTES = 2 * 1024 * 1024, TU_MAX_ENTRIES = 512, TU_MAX_HEADERS = 256;
const TU_ARRAYS = ["transitive_headers", "negative_dep_probes", "records", "header_records", "functions", "header_functions", "calls", "cache_line_warnings"] as const, TU_ENV = ["CPATH", "CPLUS_INCLUDE_PATH", "C_INCLUDE_PATH", "OBJCPLUS_INCLUDE_PATH", "SDKROOT", "DEVELOPER_DIR", "TOOLCHAINS", "CCC_OVERRIDE_OPTIONS", "COMPILER_PATH", "GCC_EXEC_PREFIX"];
const TU_SPLICE_RE = /(?:\\|\?\?\/)[ \t\f\v]*(?:\r\n?|\n)/g, TU_VOLATILE_RE = /__has_(?:include|embed)|__(?:DATE|TIME|TIMESTAMP)__|##|%:%:|\?\?=/, TU_TIME_RE = /__(?:DATE|TIME|TIMESTAMP)__/, TU_INC_RE = /(?:include(?:_next)?|import|embed)[ \t]{0,8}\(?[ \t]{0,8}["<]([^">\n]{1,512})[">]/g;
const foldPath = (p: string) => p.normalize("NFC").toLowerCase(), statSig = (p: string) => { const st = statSync(p, { throwIfNoEntry: false }); return st ? `${st.dev}:${st.ino}:${st.size}:${st.mtimeMs}:${st.ctimeMs}` : "absent"; };
function openTuCache(repoRoot: string, opt?: string): string | null {
  try {
    const picked = opt !== undefined && opt.trim() !== "" ? opt : process.env.BP_TU_CACHE_DIR;
    const raw = picked?.trim() || join(homedir(), ".cache", "blueprint-engine", "tu"), root = realpathSync(repoRoot), rootSt = statSync(root), rawBase = resolve(raw);
    const resolvedBase = safeRealpath(rawBase), foldBase = foldPath(resolvedBase), foldRoot = foldPath(root);
    if (/^(?:0|off)$/i.test(raw) || resolvedBase.startsWith("\0") || foldBase === foldRoot || foldBase.startsWith(`${foldRoot}/`) || confineResolvedPaths([rawBase], root, []).ok) return null;
    const normBase = process.platform === "darwin" ? rawBase.replace(/^\/(?:var|tmp)(?=\/|$)/, (m) => `/private${m}`) : rawBase, dir = join(normBase, sha256Hex(root).slice(0, 24));
    let cur = "/";
    for (const seg of dir.split("/").filter(Boolean)) {
      cur = cur === "/" ? `/${seg}` : `${cur}/${seg}`;
      const isLeaf = cur === normBase || cur === dir, st = lstatSync(cur, { throwIfNoEntry: false });
      if (st) { if (st.isSymbolicLink() || !st.isDirectory() || (st.dev === rootSt.dev && st.ino === rootSt.ino) || (!isLeaf && (st.mode & 0o022) !== 0 && (st.mode & 0o1000) === 0)) return null; }
      else mkdirSync(cur, { mode: 0o700 });
    }
    return [normBase, dir].every((d) => { const st = lstatSync(d); return st.isDirectory() && !st.isSymbolicLink() && !(st.dev === rootSt.dev && st.ino === rootSt.ino) && st.uid === process.getuid?.() && (st.mode & 0o077) === 0; }) ? dir : null;
  } catch { return null; }
}
/** Over-approximates the include closure by basename after C++ Phase-2 line splicing (incl. trailing spaces); null = uncacheable. */
function tuClosure(file: string, files: Readonly<Record<string, string>>, byBase: ReadonlyMap<string, string[]>): string[] | null {
  const seen = new Set([file]);
  for (const f of seen) {
    const src = files[f]!.replace(TU_SPLICE_RE, "");
    if (TU_VOLATILE_RE.test(src)) return null;
    for (const m of src.matchAll(TU_INC_RE)) for (const c of byBase.get(foldPath(basename(m[1]!))) ?? []) if (seen.add(c).size > TU_MAX_HEADERS + 1) return null;
  }
  return [...seen].sort(cmpCodeUnit);
}
function readTuCache(dir: string, key: string): ClangExtraction | null {
  let fd = -1;
  try {
    fd = openSync(join(dir, `${key}.json`), FS.O_RDONLY | FS.O_NOFOLLOW | FS.O_NONBLOCK);
    const st = fstatSync(fd); if (!st.isFile() || st.nlink !== 1 || st.uid !== process.getuid?.() || (st.mode & 0o077) !== 0 || st.size > TU_MAX_BYTES) return null;
    const buf = Buffer.alloc(st.size), n = readSync(fd, buf, 0, st.size, 0), e = JSON.parse(buf.toString("utf8", 0, n)), ex = e.extraction;
    return e.schema === TU_SCHEMA && e.key === key && e.sha256 === sha256Hex(canonicalJson([ex, e.external])) && ex.ok === true && ex.precision_tier === "COMPILER_EXACT" && TU_ARRAYS.every((k) => Array.isArray(ex[k])) && e.external.every(([p, sig]: [string, string]) => statSig(p) === sig) ? ex : null;
  } catch { return null; } finally { if (fd >= 0) closeSync(fd); }
}
/** Stores only if clang's `-M` list proves every repo file is in the hashed closure; external deps & absent probes are pinned by stat. */
function writeTuCache(dir: string, key: string, ex: ClangExtraction, deps: readonly string[], closure: readonly string[], realTmp: string): void {
  const tmpFile = join(dir, `.${key}.${crypto.randomUUID()}.tmp`), hashed = new Set(closure.map((p) => foldPath(`${realTmp}/${p}`)));
  try {
    const extPaths = deps.map((d) => resolve(realTmp, d)).filter((d) => !hashed.has(foldPath(realpathSync(d))));
    if (extPaths.some((p) => TU_TIME_RE.test(readFileSync(p, "utf8").replace(TU_SPLICE_RE, "")))) return;
    const external = [...extPaths, ...ex.negative_dep_probes.filter((p) => isAbsolute(p))].map((d) => [d, statSig(d)] as const);
    const body = JSON.stringify({ schema: TU_SCHEMA, key, sha256: sha256Hex(canonicalJson([ex, external])), external, extraction: ex });
    if (external.some(([d, sig]) => sig !== "absent" && realpathSync(d).startsWith(realTmp + "/")) || Buffer.byteLength(body) > TU_MAX_BYTES) return;
    const fd = openSync(tmpFile, FS.O_WRONLY | FS.O_CREAT | FS.O_EXCL | FS.O_NOFOLLOW, 0o600); try { fchmodSync(fd, 0o600); writeFileSync(fd, body); } finally { closeSync(fd); }
    renameSync(tmpFile, join(dir, `${key}.json`));
    const entries = readdirSync(dir).filter((n) => n.endsWith(".json")).flatMap((n) => { try { const p = join(dir, n), st = lstatSync(p); return st.isFile() ? [{ p, t: st.mtimeMs }] : []; } catch { return []; } });
    for (const e of entries.sort((x, y) => y.t - x.t).slice(TU_MAX_ENTRIES)) { try { rmSync(e.p, { force: true }); } catch { /* concurrent eviction */ } }
  } catch { try { rmSync(tmpFile, { force: true }); } catch { /* best-effort cleanup */ } }
}

export async function ingestCodebase(repoRoot: string, repo: IngestedRepo, opts: IngestCodebaseOptions = {}): Promise<CodebaseIntake> {
  const extraNodes: ExtractedSymbolNode[] = [], extraEdges: ExtractedGraphEdge[] = []; let scipTruncated = false, clangFilesCapHit = false;
  const mergeScip = (buf: Uint8Array, scope: string, blocksOut: IngestBlock[]) => {
    try { const g = parseScipIndex(buf, repo.repo_id, { maxNodes: opts.maxGraphNodes ?? DEFAULT_MAX_GRAPH_NODES, maxEdges: opts.maxGraphEdges ?? DEFAULT_MAX_GRAPH_EDGES }); const known = new Set(repo.files.map((f) => f.path)); const bad = g.nodes.find((n) => !known.has(n.file_path)); if (bad) throw new Error(`SCIP_DECODE_ERROR: relative_path not in ingested repo files: ${bad.file_path}`); extraNodes.push(...g.nodes); extraEdges.push(...g.edges); scipTruncated ||= g.truncated; }
    catch (e) { blocksOut.push(mkBlock("SCIP_DECODE_FAILED", scope, stripControlAndBidi((e as Error).message).slice(0, 160), "Regenerate the SCIP index with the language indexer and re-run `bp-ingest`.")); }
  };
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
    const clang = Bun.which("clang++", { PATH: process.env.PATH ?? "" }); // live PATH, exactly as spawn resolves it
    const facts: FrontendReport["facts"] = { cpp_files: cppFiles.length, scip_clang: scip.status, clang_present: clang !== null };
    let scipRunStatus = "";
    const validatedCompdb = new Map<string, CompileCommand>();
    if (scip.status === "SCIP_CLANG_NOT_INSTALLED") {
      blocks.push(mkBlock("SCIP_CLANG_NOT_INSTALLED", "cpp", "scip-clang is not on PATH; C/C++ edges stay LEXICAL_CANDIDATE.", "Install scip-clang from https://github.com/sourcegraph/scip-clang/releases and add it to PATH, then re-run `bp-ingest`."));
    }
    if (hasFile(repo, "compile_commands.json")) {
      const compdbRaw = getRepoFileContent(repoRoot, repo, "compile_commands.json");
      if (compdbRaw !== undefined) {
        const scipTmp = mkdtempSync(join(tmpdir(), "bp-scip-"));
        try {
          const parsed = JSON.parse(compdbRaw) as CompileCommand[];
          if (!Array.isArray(parsed) || parsed.some((e) => !e || typeof e !== "object" || typeof e.directory !== "string" || typeof e.file !== "string")) throw new Error("INVALID_COMPDB");
          const { entries: stripped, report } = stripPch(parsed, { projectRoot: repoRoot });
          const badEntry = !report.header_order_preserved || report.problems.length > 0 || parsed.some((e, idx) => compdbEntryUnsafe(e, stripped[idx]!, repoRoot, scipTmp));
          if (badEntry) {
            if (scip.status !== "SCIP_CLANG_NOT_INSTALLED") { scipRunStatus = "SCIP_CLANG_FAILED"; facts.scip_run_status = scipRunStatus; }
            blocks.push(mkBlock(scip.status !== "SCIP_CLANG_NOT_INSTALLED" ? "SCIP_CLANG_FAILED" : "COMPDB_UNSAFE_REJECTED", "cpp", "Rejected unsafe compile_commands.json entries.", "Remove unsafe compiler flags, disallowed binaries, or out-of-root paths from compile_commands.json and re-run `bp-ingest`."));
          } else {
            const realRoot = existsSync(repoRoot) ? realpathSync(repoRoot) : resolve(repoRoot);
            for (const se of stripped) {
              const rel = relative(realRoot, existsSync(se.file) ? realpathSync(se.file) : se.file).replace(/\\/g, "/");
              if (rel && !rel.startsWith("..") && !isAbsolute(rel)) validatedCompdb.set(rel, se);
            }
            if (scip.status !== "SCIP_CLANG_NOT_INSTALLED") {
              const compdbPath = join(scipTmp, "compile_commands.json");
              writeFileSync(compdbPath, JSON.stringify(stripped, null, 2) + "\n");
              const scipRes = await runScipClang(repoRoot, compdbPath, process.env.PATH, frontendTimeoutMs, join(scipTmp, "index.scip"));
              scipRunStatus = scipRes.status; facts.scip_run_status = scipRunStatus;
              if (scipRes.status !== "SCIP_CLANG_FAILED" && existsSync(join(scipTmp, "index.scip"))) mergeScip(readFileSync(join(scipTmp, "index.scip")), "cpp", blocks);
              if (scipRes.status === "SCIP_CLANG_FAILED") blocks.push(mkBlock("SCIP_CLANG_FAILED", "cpp", `scip-clang failed: ${stripControlAndBidi(scipRes.detail ?? "non-zero exit").slice(0, 160)}`, "Verify compile_commands.json builds cleanly without PCH flags and re-run `bp-ingest`."));
            }
          }
        } catch {
          if (scip.status !== "SCIP_CLANG_NOT_INSTALLED") { scipRunStatus = "SCIP_CLANG_FAILED"; facts.scip_run_status = scipRunStatus; }
          blocks.push(mkBlock(scip.status !== "SCIP_CLANG_NOT_INSTALLED" ? "SCIP_CLANG_FAILED" : "COMPDB_UNSAFE_REJECTED", "cpp", "Invalid or malformed compile_commands.json.", "Fix compile_commands.json JSON syntax or PCH flags and re-run `bp-ingest`."));
        } finally { rmSync(scipTmp, { recursive: true, force: true }); }
      }
    }
    const transitiveFiles: Record<string, string> = {};
    for (const f of cppFiles) transitiveFiles[f.path] = getRepoFileContent(repoRoot, repo, f.path) ?? "";
    let compilerDigest = "", targetTriple = "";
    const negProbes = new Set<string>();
    if (clang) {
      const [v, t] = await Promise.all([run(clang, ["--version"], repoRoot, frontendTimeoutMs), run(clang, ["-dumpmachine"], repoRoot, frontendTimeoutMs)]);
      compilerDigest = v.ok ? sha256Hex(v.stdout) : ""; targetTriple = t.ok ? t.stdout.trim() : "";
      const tmp = mkdtempSync(join(tmpdir(), "bp-ingest-"));
      try {
        let ok = 0;
        const safeCppFiles: typeof cppFiles = [];
        for (const f of cppFiles) {
          const dest = safeTmpDest(tmp, f.path);
          if (!dest) { blocks.push(mkBlock("UNSAFE_REPO_PATH", `cpp:${f.path}`, `Rejected path-escaping repo entry "${f.path}".`, "Remove path traversal or absolute segments from repository tree entries before running `bp-ingest`.")); continue; }
          mkdirSync(dirname(dest), { recursive: true }); writeFileSync(dest, transitiveFiles[f.path]!); safeCppFiles.push(f);
        }
        const allSrcs = safeCppFiles.filter((f) => CPP_SRC_RE.test(f.path)), srcs = allSrcs.slice(0, maxClangFiles); clangFilesCapHit = allSrcs.length > maxClangFiles;
        const results = new Array<{ file: string; extraction: ClangExtraction }>(srcs.length);
        const cacheDir = compilerDigest && targetTriple ? openTuCache(repoRoot, opts.tuCacheDir) : null, realTmp = realpathSync(tmp);
        const relTmp = (s: string) => s.replaceAll(realTmp + "/", "").replaceAll(tmp + "/", ""), paths = safeCppFiles.map((f) => f.path), byBase = new Map<string, string[]>(); for (const p of paths) { const k = foldPath(basename(p)), l = byBase.get(k); if (l) l.push(p); else byBase.set(k, [p]); }
        let nextIdx = 0, hits = 0;
        await Promise.all(Array.from({ length: Math.min(4, Math.max(1, srcs.length)) }, async () => {
          while (nextIdx < srcs.length) {
            const i = nextIdx++, f = srcs[i]!, ce = validatedCompdb.get(f.path);
            const tuOpts = ce ? extractCompdbTuOpts(ce, repoRoot, tmp) : { std: undefined, includeDirs: [], defines: [] };
            const includeDirs = [...new Set([...tuOpts.includeDirs, ...discoverInRepoIncludeDirs(tmp, f.path)])];
            const volatileArgs = [...tuOpts.defines, ...(ce?.arguments ?? [])].some((a) => TU_VOLATILE_RE.test(a.replace(TU_SPLICE_RE, "")));
            const deps = cacheDir && !volatileArgs ? tuClosure(f.path, transitiveFiles, byBase) : null;
            const envKeys = [...new Set([...TU_ENV, ...Object.keys(process.env).filter((k) => k.endsWith("_DEPLOYMENT_TARGET"))])].sort(cmpCodeUnit);
            const envDirSig = (d: string) => { const abs = resolve(realTmp, d); return abs === realTmp || abs.startsWith(`${realTmp}/`) ? existsSync(abs) : statSig(abs); };
            const key = deps && sha256Hex(canonicalJson({ schema: TU_SCHEMA, clang: [clang, statSig(clang)], clang_version: compilerDigest, clang_target: targetTriple, tree: paths, file: f.path, files: deps.map((p) => [p, sha256Hex(transitiveFiles[p]!)]), argv: ce?.arguments ?? [], directory: ce?.directory ?? "", std: tuOpts.std ?? "", defines: tuOpts.defines, include_dirs: includeDirs.map((d) => [relTmp(d + "/"), d.startsWith(tmp) ? existsSync(d) : statSig(d)]), local_dir: statSig("/usr/local/include"), env: envKeys.map((k) => [k, process.env[k] ?? null, (process.env[k] ?? "").split(":").filter(Boolean).map(envDirSig)]) }));
            const hit = key ? readTuCache(cacheDir!, key) : null; if (hit) { hits++; results[i] = { file: f.path, extraction: hit }; continue; }
            const { dep_files, ...raw } = await extractWithClang({ file: f.path, cwd: tmp, projectRoot: tmp, includeDirs, defines: tuOpts.defines, std: tuOpts.std, timeoutMs: frontendTimeoutMs });
            const { extraction } = (results[i] = { file: f.path, extraction: JSON.parse(relTmp(JSON.stringify(raw))) as ClangExtraction });
            if (key && extraction.ok && dep_files) writeTuCache(cacheDir!, key, extraction, dep_files, deps!, realTmp);
          }
        }));
        const seenAbiScope = new Set<string>();
        for (const r of results) {
          clangByFile.push(r);
          if (r.extraction.ok) {
            ok++;
            const hdrFileByRec = new Map((r.extraction.header_records ?? []).map((hr) => [hr.name, hr.file]));
            for (const w of r.extraction.cache_line_warnings) {
              const scope = `cpp:${hdrFileByRec.get(w.record) ?? r.file}#${w.record}:${w.target}`;
              if (!seenAbiScope.has(scope)) { seenAbiScope.add(scope); blocks.push(mkBlock("ABI_CACHE_LINE_RISK", scope, `${w.record} alignas(${w.alignas}) < ${w.target} cache line (${w.cache_line_bytes}B): ${w.flag}`, `Raise alignas on ${w.record} to at least ${w.cache_line_bytes} bytes for ${w.target} ABI safety.`)); }
            }
          }
          for (const p of r.extraction.negative_dep_probes) negProbes.add(p);
        }
        facts.clang_ok_tus = ok; facts.clang_tus = srcs.length; facts.clang_cache_hits = hits; facts.clang_cache_misses = srcs.length - hits;
        if (ok < srcs.length || allSrcs.length > maxClangFiles) blocks.push(mkBlock("CPP_PARTIAL_EXTRACTION", "cpp", `Only ${ok}/${allSrcs.length} C/C++ translation unit(s) extracted cleanly (cap=${maxClangFiles}).`, "Fix failing C/C++ translation units or raise --max-clang-files so all TUs extract cleanly."));
      } finally { rmSync(tmp, { recursive: true, force: true }); }
    }
    const res = computeClosureHash({ argv: ["-c"], transitiveFiles, negativeDepProbes: [...negProbes], compilerDigest, sysrootDigest: "", targetTriple, indexerVersion: "", linkerDigest: "", scopedDepClosureDigest: repo.lockfile_manifest_sha256, scopedCodegenDigest: "", scopedEnvHash: "" });
    const reasons = [...new Set(res.incomplete.map((i) => i.reason))].sort();
    closure = { evaluated: true, closure_hash: res.closure_hash, closure_complete: res.closure_complete, incomplete_reasons: reasons };
    if (!res.closure_complete) blocks.push(mkBlock("CLOSURE_INCOMPLETE_UNVERIFIED", "cpp", `C/C++ closure cannot be proven (${reasons.join(",")}).`, "Generate compile_commands.json (e.g. `cmake -DCMAKE_EXPORT_COMPILE_COMMANDS=ON`) with pinned sysroot/linker and run scip-clang so every closure field is populated."));
    frontends.push({ language: "cpp", tool: "clang+scip-clang", status: clang ? "OK" : "MISSING", facts });
    if (!clang) blocks.push(mkBlock("FRONTEND_MISSING", "cpp", "clang++ not found; no compiler-exact C/C++ extraction.", "Install LLVM (`brew install llvm` or `apt install clang`) and put clang++ on PATH."));
  }

  // ---- TypeScript ----------------------------------------------------------
  if (!hasFile(repo, "tsconfig.json")) frontends.push({ language: "typescript", tool: "tsc", status: "NOT_APPLICABLE", facts: {} });
  else {
    const tsc = Bun.which("tsc");
    if (!tsc) {
      frontends.push({ language: "typescript", tool: "tsc", status: "MISSING", facts: {} });
      blocks.push(mkBlock("FRONTEND_MISSING", "typescript", "tsc not found though tsconfig.json is present.", "Run `bun add -d typescript` (or `npm i -g typescript`) so `tsc` is on PATH."));
    } else {
      const r = await run(tsc, ["--noEmit", "--listFilesOnly"], repoRoot, frontendTimeoutMs);
      const prefix = repoRoot.replace(/\/+$/, "") + "/";
      const rel = r.stdout.split("\n").map((l: string) => l.trim()).filter((l: string) => l.startsWith(prefix) && !l.includes("/node_modules/")).map((l: string) => l.slice(prefix.length)).sort(cmpCodeUnit);
      const status: FrontendReport["status"] = r.timedOut ? "TIMEOUT" : rel.length > 0 ? "OK" : "FAILED";
      frontends.push({ language: "typescript", tool: "tsc", status, facts: { project_files: rel.length, project_files_sha256: sha256Hex(canonicalJson(rel)) } });
      if (status !== "OK") blocks.push(mkBlock(r.timedOut ? "FRONTEND_TIMEOUT" : "FRONTEND_FAILED", "typescript", `tsc --listFilesOnly ${r.timedOut ? "exceeded 15s" : "listed no project files"}.`, "Run `tsc --noEmit --listFilesOnly` in the repo root, fix tsconfig.json include/exclude, and re-run `bp-ingest`."));
    }
    if (!Bun.which("scip-typescript")) blocks.push(mkBlock("FRONTEND_MISSING", "typescript:scip", "scip-typescript not found; TS references are not compiler-exact.", "Run `bun add -g @sourcegraph/scip-typescript` (or `npm i -g @sourcegraph/scip-typescript`) and re-run `bp-ingest`."));
  }

  // ---- Go ------------------------------------------------------------------
  if (!hasFile(repo, "go.mod")) frontends.push({ language: "go", tool: "go", status: "NOT_APPLICABLE", facts: {} });
  else if (!Bun.which("go")) {
    frontends.push({ language: "go", tool: "go", status: "MISSING", facts: {} });
    blocks.push(mkBlock("FRONTEND_MISSING", "go", "go toolchain not found though go.mod is present.", "Install Go (`brew install go`) and ensure `go` is on PATH."));
  } else {
    const r = await run("go", ["list", "-mod=readonly", "-json", "./..."], repoRoot, frontendTimeoutMs, { GOPROXY: "off", GOTOOLCHAIN: "local", CGO_ENABLED: "0" });
    const goObjs: Array<{ ImportPath?: string; Dir?: string; GoFiles?: string[]; Imports?: string[]; Error?: unknown; Incomplete?: boolean; DepsErrors?: unknown[] }> = [];
    for (const chunk of r.stdout.split(/^}\s*$/m)) { const t = chunk.trim(); if (!t.startsWith("{")) continue; try { goObjs.push(JSON.parse(t + "}")); } catch { /* fail closed: ignore malformed chunk */ } }
    const goFailed = !r.ok || r.timedOut || goObjs.some((o) => o.Error || o.Incomplete || (o.DepsErrors?.length ?? 0) > 0); // go list exits 0 on unresolved imports; errors live in the JSON
    const pkgs = goObjs.map((o) => o.ImportPath).filter((x): x is string => typeof x === "string").sort();
    const pkgSet = new Set(pkgs), gid = (ip: string) => `gopkg:${repo.repo_id}:${ip}`;
    for (const o of goObjs) {
      if (goFailed) break; // failed/timed-out/incomplete `go list`: never emit COMPILER_EXACT facts
      if (!o.ImportPath) continue;
      const dir = o.Dir ? relative(realpathSync(repoRoot), o.Dir).replace(/\\/g, "/") || "." : ".";
      if (dir.startsWith("..")) continue;
      extraNodes.push({ logical_node_id: gid(o.ImportPath), file_path: dir === "." ? (o.GoFiles?.[0] ?? "go.mod") : `${dir}/${o.GoFiles?.[0] ?? ""}`.replace(/\/$/, ""), symbol_name: o.ImportPath, kind: "file_module", line: null, precision_tier: "COMPILER_EXACT", summary_text: `Go package ${o.ImportPath} (${o.GoFiles?.length ?? 0} files)` });
      for (const imp of o.Imports ?? []) if (pkgSet.has(imp) && imp !== o.ImportPath) extraEdges.push({ from_node_id: gid(o.ImportPath), to_node_id: gid(imp), edge_kind: "IMPORTS", precision_tier: "COMPILER_EXACT" });
    }
    const status: FrontendReport["status"] = r.timedOut ? "TIMEOUT" : !goFailed ? "OK" : "FAILED";
    frontends.push({ language: "go", tool: "go", status, facts: { packages: pkgs.length, packages_sha256: sha256Hex(canonicalJson(pkgs)) } });
    if (status !== "OK") blocks.push(mkBlock(r.timedOut ? "FRONTEND_TIMEOUT" : "FRONTEND_FAILED", "go", "`go list -json ./...` did not complete.", "Run `go mod download && go list ./...` in the repo root, fix the reported module errors, then re-run `bp-ingest`."));
  }

  // ---- Rust ----------------------------------------------------------------
  if (!hasFile(repo, "Cargo.toml")) frontends.push({ language: "rust", tool: "rust-analyzer", status: "NOT_APPLICABLE", facts: {} });
  else if (!Bun.which("rust-analyzer")) {
    frontends.push({ language: "rust", tool: "rust-analyzer", status: "MISSING", facts: {} });
    blocks.push(mkBlock("FRONTEND_MISSING", "rust", "rust-analyzer not found though Cargo.toml is present.", "Run `rustup component add rust-analyzer` and ensure it is on PATH."));
  } else frontends.push({ language: "rust", tool: "rust-analyzer", status: "OK", facts: {} });

  // ---- Cross-boundary seams ------------------------------------------------
  const srcFiles: SourceFile[] = [];
  for (const f of repo.files) {
    if (!SEAM_CODE_RE.test(f.path)) continue;
    const content = getRepoFileContent(repoRoot, repo, f.path);
    if (content !== undefined) srcFiles.push({ path: f.path, content });
  }
  const ex = extractSeams(srcFiles);
  const seams = { count: ex.seams.length, dynamic_count: ex.dynamic.length, kinds: [...ex.kinds_found].sort(), receipt_state: ex.receipt_state, seams_sha256: sha256Hex(canonicalJson({ seams: ex.seams, dynamic: ex.dynamic })) };
  if (ex.receipt_state === "SEAM_COVERAGE_INCOMPLETE") for (const file of [...new Set(ex.dynamic.map((d) => d.file))].sort(cmpCodeUnit)) blocks.push(mkBlock("SEAM_COVERAGE_INCOMPLETE", `repo:${file}`, `${ex.dynamic.filter((d) => d.file === file).length} dynamic/unextractable seam(s) in "${file}" (computed routes, dlopen, env keys or macro-built bindings).`, "Replace each dynamic seam in this file with a static literal route/env key/symbol, or declare it in an explicit seam manifest."));

  for (const sp of opts.scipPaths ?? []) {
    try { mergeScip(readFileSync(resolve(repoRoot, sp)), `scip:${basename(sp)}`, blocks); }
    catch { blocks.push(mkBlock("SCIP_DECODE_FAILED", `scip:${basename(sp)}`, "Could not read SCIP index file.", "Pass an existing readable `index.scip` via --scip.")); }
  }
  const base = buildCodeGraph(repoRoot, repo, clangByFile, ex.seams, { maxGraphNodes: opts.maxGraphNodes, maxGraphEdges: opts.maxGraphEdges, boundaryMap: opts.boundaryMap });
  const cap_hit: string[] = [];
  if (base.truncated) cap_hit.push("graph");
  if (scipTruncated) cap_hit.push("scip");
  if (clangFilesCapHit) cap_hit.push("clang_files");
  const nodeMap = new Map<string, ExtractedSymbolNode>(); for (const n of [...base.nodes, ...extraNodes]) if (!nodeMap.has(n.logical_node_id)) nodeMap.set(n.logical_node_id, n);
  const edgeMap = new Map<string, ExtractedGraphEdge>();
  for (const e of [...base.edges, ...extraEdges]) edgeMap.set(`${e.from_node_id}\0${e.to_node_id}\0${e.edge_kind}\0${e.precision_tier}`, e); // tsc --listFilesOnly proves membership only: regex TS edges stay LEXICAL_CANDIDATE
  const maxN = opts.maxGraphNodes ?? DEFAULT_MAX_GRAPH_NODES, maxE = opts.maxGraphEdges ?? DEFAULT_MAX_GRAPH_EDGES;
  let mn = [...nodeMap.values()].sort((a, b) => cmpCodeUnit(a.logical_node_id, b.logical_node_id)), me = [...edgeMap.values()].sort((a, b) => cmpCodeUnit(`${a.from_node_id}\0${a.to_node_id}\0${a.edge_kind}`, `${b.from_node_id}\0${b.to_node_id}\0${b.edge_kind}`));
  let mergedTrunc = false;
  if (mn.length > maxN) { mn = mn.slice(0, maxN); const keep = new Set(mn.map((n) => n.logical_node_id)); me = me.filter((e) => keep.has(e.from_node_id) && keep.has(e.to_node_id)); mergedTrunc = true; }
  if (me.length > maxE) { me = me.slice(0, maxE); mergedTrunc = true; }
  if (mergedTrunc && !cap_hit.includes("graph")) cap_hit.push("graph");
  const truncated = base.truncated || scipTruncated || mergedTrunc;
  const graph: CodeGraphExtraction = extraNodes.length === 0 && extraEdges.length === 0 ? base : { nodes: mn, edges: me, truncated, graph_sha256: sha256Hex(canonicalJson({ v: "bp-code-graph/1", nodes: mn, edges: me, truncated })) };
  if (graph.truncated) blocks.push(mkBlock("GRAPH_TRUNCATED", "graph", `Code graph truncated to ${graph.nodes.length} node(s) / ${graph.edges.length} edge(s).`, "Raise --max-graph-nodes / --max-graph-edges or narrow repository scope so no dependency edges are dropped."));
  blocks.sort((a, b) => cmpCodeUnit(a.code + "\0" + a.scope, b.code + "\0" + b.scope));
  return { frontends, seams, closure, graph, blocks, cap_hit, /* cache counters differ cold vs warm; the digest must not */ codebase_sha256: sha256Hex(canonicalJson({ v: "bp-ingest-codebase/1", frontends: frontends.map((f) => ({ ...f, facts: { ...f.facts, clang_cache_hits: undefined, clang_cache_misses: undefined } })), seams, closure, graph_sha256: graph.graph_sha256, blocks })) };
}
