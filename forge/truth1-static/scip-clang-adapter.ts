/**
 * scip-clang adapter + real local clang++ ABI/AST extractor (Truth 1).
 *
 * - PCH-disabled compile_commands.json preset.
 * - Explicit fail-closed `SCIP_CLANG_NOT_INSTALLED` when scip-clang is absent: lexical edges are
 *   never promoted to COMPILER_EXACT.
 * - clang++ -MM / -Xclang -ast-dump=json extraction with cache-line (alignas) verification.
 */
import { accessSync, constants, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, delimiter, dirname, isAbsolute, join, relative, resolve } from "node:path";
import type { IsolationTier, PrecisionTier } from "../../packages/overlay/src/types.ts";
import { spawnIsolatedGroup } from "../../packages/shared/src/proc.ts";
import { parseClangNegativeDepProbes, tokenizeResponseFile } from "./closure-hash.ts";

// ---------------------------------------------------------------------------
// PCH-disabled compile_commands.json preset
// ---------------------------------------------------------------------------

export interface CompileCommand { directory: string; file: string; arguments?: string[]; command?: string; output?: string; }
export interface PchStripOptions { projectRoot: string; pchSourceHeaders?: Readonly<Record<string, string>>; }
export interface PchStripReport { entries: number; removed_flags: string[]; replaced_pch_with_header: string[]; header_order_preserved: boolean; directory_is_project_root: boolean; problems: string[]; }

const PATH_VALUE_FLAGS = new Set(["-I", "-isystem", "-iquote", "-idirafter", "-include", "--include", "-imacros", "--imacros", "-isysroot", "--sysroot", "-o"]);
const ORDER_FLAGS = ["-I", "-isystem", "-iquote", "-idirafter", "-include", "-imacros"];
const PCH_EXT_RE = /\.(pch|gch)$/i;
const isPassThruFlag = (a: string) => a === "-Xclang" || a === "-Xpreprocessor";
const isUnsafePluginSubflag = (s: string) =>
  s === "-load" || s === "-plugin" || s === "-add-plugin" || s === "-fplugin" || s.startsWith("-fplugin=") ||
  s === "-fpass-plugin" || s.startsWith("-fpass-plugin=") || s.startsWith("-plugin-arg-") ||
  s === "--config" || s.startsWith("--config=") || s.startsWith("--config-") || s === "--no-default-config";
const isIncOrImacSubflag = (s: string) =>
  s === "-include-pch" || s === "--include-pch" || s.startsWith("-include-pch=") || s.startsWith("--include-pch=") ||
  s === "-include" || s === "--include" || s.startsWith("-include=") || s.startsWith("--include=") ||
  s === "-imacros" || s === "--imacros" || s.startsWith("-imacros=") || s.startsWith("--imacros=");
const isUnsafeWpOrWl = (a: string): boolean => {
  if (a.startsWith("-Wp,")) {
    return a.slice(4).split(",").some((t) =>
      isUnsafePluginSubflag(t) || isPassThruFlag(t) || isIncOrImacSubflag(t) || t === "-emit-pch" ||
      t === "--config" || t.startsWith("--config=") || t === "-B" || (t.startsWith("-B") && t.length > 2) || t.startsWith("@"));
  }
  if (a.startsWith("-Wl,")) {
    return a.slice(4).split(",").some((t) =>
      t === "--plugin" || t.startsWith("--plugin=") || t === "-plugin" || t.startsWith("-plugin=") ||
      t.startsWith("--plugin-opt") || t.startsWith("-plugin-opt") || t.startsWith("--load-pass-plugin") || t.startsWith("-load-pass-plugin") || t.startsWith("@"));
  }
  return false;
};

function argvOf(e: CompileCommand): string[] { return e.arguments ? [...e.arguments] : e.command ? tokenizeResponseFile(e.command) : []; }

export function headerOrderSignature(args: readonly string[]): string[] {
  const sig: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!, flag = ORDER_FLAGS.find((f) => a === f);
    if (flag) { sig.push(`${flag} ${args[++i] ?? ""}`); continue; }
    const joined = ORDER_FLAGS.find((f) => a.startsWith(f) && a.length > f.length && !a.startsWith("-include-"));
    if (joined) sig.push(`${joined} ${a.slice(joined.length)}`);
  }
  return sig;
}
const absolutize = (p: string, dir: string) => (isAbsolute(p) ? p : resolve(dir, p));
const lookupPchHeader = (map: Readonly<Record<string, string>> | undefined, key: string) => (!map || !Object.hasOwn(map, key) ? undefined : map[key]);

function computePreStripExpectedOrder(args: readonly string[], origDir: string, pchSourceHeaders: Readonly<Record<string, string>> | undefined): string[] {
  const expected: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === "-include-pch" || a === "--include-pch" || a.startsWith("-include-pch=") || a.startsWith("--include-pch=")) {
      const header = lookupPchHeader(pchSourceHeaders, a.includes("=") ? a.slice(a.indexOf("=") + 1) : (args[++i] ?? ""));
      if (header) expected.push(`-include ${absolutize(header, origDir)}`);
      continue;
    }
    if (isPassThruFlag(a)) {
      const sub = args[i + 1] ?? "";
      if (isIncOrImacSubflag(sub)) {
        i++;
        const isPchFlag = sub.includes("-pch"), isImac = sub.includes("imacros");
        let val: string;
        if (sub.includes("=")) val = sub.slice(sub.indexOf("=") + 1);
        else { i++; if (isPassThruFlag(args[i] ?? "")) i++; val = args[i] ?? ""; }
        if (!isImac && (isPchFlag || PCH_EXT_RE.test(val))) { const header = lookupPchHeader(pchSourceHeaders, val); if (header) expected.push(`-include ${absolutize(header, origDir)}`); }
        else if (val) expected.push(`${isImac ? "-imacros" : "-include"} ${absolutize(val, origDir)}`);
        continue;
      }
      if (ORDER_FLAGS.includes(sub)) { i += 2; if (isPassThruFlag(args[i] ?? "")) i++; const val = args[i] ?? ""; if (val) expected.push(`${sub} ${absolutize(val, origDir)}`); continue; }
    }
    if (a === "-include" || a === "--include" || a.startsWith("--include=") || (a.startsWith("-include") && a.length > "-include".length && !a.startsWith("-include-"))) {
      const val = a === "-include" || a === "--include" ? (args[++i] ?? "") : a.startsWith("--include=") ? a.slice("--include=".length) : a.slice("-include".length);
      if (PCH_EXT_RE.test(val)) { const header = lookupPchHeader(pchSourceHeaders, val); if (header) expected.push(`-include ${absolutize(header, origDir)}`); }
      else expected.push(`-include ${absolutize(val, origDir)}`);
      continue;
    }
    if (a === "--imacros" || a.startsWith("--imacros=")) { expected.push(`-imacros ${absolutize(a === "--imacros" ? (args[++i] ?? "") : a.slice("--imacros=".length), origDir)}`); continue; }
    const flag = ORDER_FLAGS.find((f) => a === f);
    if (flag) { expected.push(`${flag} ${absolutize(args[++i] ?? "", origDir)}`); continue; }
    const joined = ORDER_FLAGS.find((f) => a.startsWith(f) && a.length > f.length && !a.startsWith("-include-"));
    if (joined) expected.push(`${joined} ${absolutize(a.slice(joined.length), origDir)}`);
  }
  return expected;
}

export function stripPch(entries: readonly CompileCommand[], opts: PchStripOptions): { entries: CompileCommand[]; report: PchStripReport } {
  const projectRoot = resolve(opts.projectRoot), removed = new Set<string>(), replaced: string[] = [], problems: string[] = [], outEntries: CompileCommand[] = [];
  let orderOk = true;
  for (const e of entries) {
    const origDir = absolutize(e.directory, projectRoot), origFileAbs = absolutize(e.file, origDir);
    const realProjectRoot = existsSync(projectRoot) ? realpathSync(projectRoot) : projectRoot;
    const rawQueue = [...argvOf(e)], args: string[] = [];
    let rspExpansions = 0;
    for (let q = 0; q < rawQueue.length; q++) {
      const tok = rawQueue[q]!;
      if (tok.startsWith("@") && tok.length > 1) {
        const rspAbs = absolutize(tok.slice(1), origDir), relRsp = relative(projectRoot, rspAbs);
        if (relRsp.startsWith("..") || isAbsolute(relRsp)) { removed.add("@rsp"); problems.push(`UNSAFE_RESPONSE_FILE rejected for ${e.file}: ${tok}`); continue; }
        if (!existsSync(rspAbs)) { removed.add("@rsp"); problems.push(`UNSAFE_RESPONSE_FILE_UNREADABLE rejected for ${e.file}: ${tok}`); continue; }
        let expandedTokens: string[];
        try {
          const realRsp = realpathSync(rspAbs), relReal = relative(realProjectRoot, realRsp);
          if (relReal.startsWith("..") || isAbsolute(relReal)) { removed.add("@rsp"); problems.push(`UNSAFE_RESPONSE_FILE_SYMLINK_ESCAPE rejected for ${e.file}: ${tok}`); continue; }
          const st = statSync(realRsp);
          if (!st.isFile() || st.size > 64 * 1024 || rspExpansions >= 8) { removed.add("@rsp"); problems.push(`UNSAFE_RESPONSE_FILE_LIMIT rejected for ${e.file}: ${tok}`); continue; }
          expandedTokens = tokenizeResponseFile(readFileSync(realRsp, "utf8"));
        } catch { removed.add("@rsp"); problems.push(`UNSAFE_RESPONSE_FILE_UNREADABLE rejected for ${e.file}: ${tok}`); continue; }
        rspExpansions++; rawQueue.splice(q + 1, 0, ...expandedTokens); continue;
      }
      args.push(tok);
    }
    const expected = computePreStripExpectedOrder(args, origDir, opts.pchSourceHeaders), out: string[] = [];
    for (let i = 0; i < args.length; i++) {
      const a = args[i]!, nextArg = args[i + 1] ?? "", isUnsafePassThru = isPassThruFlag(a) && isUnsafePluginSubflag(nextArg);
      if (a === "-fplugin" || a.startsWith("-fplugin=") || a === "-fpass-plugin" || a.startsWith("-fpass-plugin=") || a === "--config" || a.startsWith("--config=") || a.startsWith("--config-") || a === "--no-default-config" || a === "-B" || (a.startsWith("-B") && a.length > 2) || isUnsafeWpOrWl(a) || isUnsafePassThru) {
        removed.add(a); problems.push(`UNSAFE_COMPILER_FLAG rejected for ${e.file}: ${a}${isUnsafePassThru ? ` ${nextArg}` : ""}`);
        if (a === "-fplugin" || a === "-fpass-plugin" || a === "--config" || a === "--config-user-dir" || a === "--config-system-dir" || a === "-B") i++;
        else if (isUnsafePassThru) { i++; if (!nextArg.includes("=")) i += isPassThruFlag(args[i + 1] ?? "") ? 2 : 1; }
        continue;
      }
      if (a === "-include-pch" || a === "--include-pch" || a.startsWith("-include-pch=") || a.startsWith("--include-pch=")) {
        const val = a.includes("=") ? a.slice(a.indexOf("=") + 1) : (args[++i] ?? "");
        removed.add("-include-pch");
        const header = lookupPchHeader(opts.pchSourceHeaders, val);
        if (header) { out.push("-include", absolutize(header, origDir)); replaced.push(val); }
        continue;
      }
      if (a === "-Winvalid-pch" || a === "-fpch-preprocess" || a === "-fpch-instantiate-templates" || a === "-fpch-codegen" || a === "-fpch-debuginfo" || a === "-xc++-header" || a === "-xc-header" || a === "-emit-pch") { removed.add(a); continue; }
      if (a === "-x" && (args[i + 1] === "c++-header" || args[i + 1] === "c-header")) { removed.add(`-x ${args[i + 1]}`); i++; continue; }
      if (isPassThruFlag(a)) {
        const sub = args[i + 1] ?? "";
        if (sub === "-emit-pch" || isIncOrImacSubflag(sub)) {
          i++; if (sub === "-emit-pch") { removed.add(`${a} ${sub}`); continue; }
          const isPchFlag = sub.includes("-pch"), isImac = sub.includes("imacros");
          let val: string;
          if (sub.includes("=")) val = sub.slice(sub.indexOf("=") + 1);
          else { i++; if (isPassThruFlag(args[i] ?? "")) i++; val = args[i] ?? ""; }
          if (!isImac && (isPchFlag || PCH_EXT_RE.test(val))) { removed.add(`${a} ${sub.split("=")[0]}`); const header = lookupPchHeader(opts.pchSourceHeaders, val); if (header) { out.push("-include", absolutize(header, origDir)); replaced.push(val); } }
          else if (val) out.push(isImac ? "-imacros" : "-include", absolutize(val, origDir));
          continue;
        }
        if (PATH_VALUE_FLAGS.has(sub)) { i += 2; if (isPassThruFlag(args[i] ?? "")) i++; const val = args[i] ?? ""; if (val) out.push(sub, absolutize(val, origDir)); continue; }
      }
      if (a === "-include" || a === "--include" || a.startsWith("--include=") || (a.startsWith("-include") && a.length > "-include".length && !a.startsWith("-include-"))) {
        const val = a === "-include" || a === "--include" ? (args[++i] ?? "") : a.startsWith("--include=") ? a.slice("--include=".length) : a.slice("-include".length);
        if (PCH_EXT_RE.test(val)) { removed.add("-include *.pch"); const header = lookupPchHeader(opts.pchSourceHeaders, val); if (header) { out.push("-include", absolutize(header, origDir)); replaced.push(val); } }
        else out.push("-include", absolutize(val, origDir));
        continue;
      }
      if (a === "--imacros" || a.startsWith("--imacros=") || (a.startsWith("-imacros") && a.length > "-imacros".length)) {
        out.push("-imacros", absolutize(a === "--imacros" ? (args[++i] ?? "") : a.startsWith("--imacros=") ? a.slice("--imacros=".length) : a.slice("-imacros".length), origDir)); continue;
      }
      if (a.startsWith("--sysroot=")) { out.push(`--sysroot=${absolutize(a.slice("--sysroot=".length), origDir)}`); continue; }
      if (PATH_VALUE_FLAGS.has(a)) { out.push(a, absolutize(args[++i] ?? "", origDir)); continue; }
      const joined = ["-I", "-isystem", "-iquote", "-idirafter"].find((f) => a.startsWith(f) && a.length > f.length);
      if (joined) { out.push(joined, absolutize(a.slice(joined.length), origDir)); continue; }
      if (i > 0 && !a.startsWith("-") && (a === e.file || absolutize(a, origDir) === origFileAbs)) { out.push(origFileAbs); continue; }
      out.push(a);
    }
    const actual = headerOrderSignature(out);
    if (actual.length !== expected.length || actual.some((s, idx) => s !== expected[idx])) { orderOk = false; problems.push(`header order changed for ${e.file}`); }
    const { command: _drop, ...rest } = e;
    outEntries.push({ ...rest, directory: projectRoot, file: origFileAbs, arguments: out });
  }
  return { entries: outEntries, report: { entries: outEntries.length, removed_flags: [...removed].sort(), replaced_pch_with_header: replaced, header_order_preserved: orderOk, directory_is_project_root: outEntries.every((x) => x.directory === projectRoot), problems } };
}

export function writePchDisabledCompileCommands(entries: readonly CompileCommand[], opts: PchStripOptions & { outDir: string }): { path: string; report: PchStripReport } {
  const { entries: stripped, report } = stripPch(entries, opts);
  if (!report.header_order_preserved) throw new Error(`PCH strip failed closed: ${report.problems.join("; ")}`);
  mkdirSync(opts.outDir, { recursive: true });
  const path = join(opts.outDir, "compile_commands.json");
  writeFileSync(path, JSON.stringify(stripped, null, 2) + "\n");
  return { path, report };
}

export type ScipClangStatus = { status: "SCIP_CLANG_AVAILABLE"; binary: string; precision_tier: "COMPILER_EXACT" } | { status: "SCIP_CLANG_NOT_INSTALLED"; binary: null; precision_tier: "LEXICAL_CANDIDATE" };
export function detectScipClang(searchPath: string = process.env.PATH ?? ""): ScipClangStatus {
  for (const dir of searchPath.split(delimiter)) {
    if (!dir) continue;
    const candidate = join(dir, "scip-clang");
    try { if (existsSync(candidate) && statSync(candidate).isFile()) { accessSync(candidate, constants.X_OK); return { status: "SCIP_CLANG_AVAILABLE", binary: candidate, precision_tier: "COMPILER_EXACT" }; } } catch { /* ignore */ }
  }
  return { status: "SCIP_CLANG_NOT_INSTALLED", binary: null, precision_tier: "LEXICAL_CANDIDATE" };
}
export interface ScipRunResult { status: "SCIP_CLANG_NOT_INSTALLED" | "SCIP_CLANG_OK" | "SCIP_CLANG_FAILED"; precision_tier: PrecisionTier; index_path?: string; detail?: string; }
const DEFAULT_SUBPROCESS_TIMEOUT_MS = 15_000, MAX_SUBPROCESS_BUFFER_BYTES = 16 * 1024 * 1024;
export async function runScipClang(projectRoot: string, compdbPath: string, searchPath?: string, timeoutMs = DEFAULT_SUBPROCESS_TIMEOUT_MS, indexOutputPath?: string): Promise<ScipRunResult> {
  const det = detectScipClang(searchPath);
  if (det.status === "SCIP_CLANG_NOT_INSTALLED") return { status: "SCIP_CLANG_NOT_INSTALLED", precision_tier: "LEXICAL_CANDIDATE", detail: "scip-clang binary not found on PATH" };
  const root = resolve(projectRoot), indexPath = indexOutputPath ? resolve(indexOutputPath) : join(root, "index.scip");
  rmSync(indexPath, { force: true });
  const r = await spawnIsolatedGroup(det.binary, [`--compdb-path=${compdbPath}`, `--index-output-path=${indexPath}`], { cwd: root, timeoutMs, maxOutputBytes: MAX_SUBPROCESS_BUFFER_BYTES });
  if (r.errorCode || r.timedOut || r.exitCode !== 0) return { status: "SCIP_CLANG_FAILED", precision_tier: "LEXICAL_CANDIDATE", detail: scrubClangStderr(r.stderr || r.errorCode || (r.timedOut ? "TIMEOUT" : `exit ${r.exitCode}`), root).slice(0, 500) };
  try { const st = lstatSync(indexPath); if (st.isSymbolicLink() || !st.isFile() || st.size <= 0) return { status: "SCIP_CLANG_FAILED", precision_tier: "LEXICAL_CANDIDATE", detail: "index.scip symlink or empty" }; }
  catch { return { status: "SCIP_CLANG_FAILED", precision_tier: "LEXICAL_CANDIDATE", detail: "index.scip missing" }; }
  return { status: "SCIP_CLANG_OK", precision_tier: "COMPILER_EXACT", index_path: indexPath };
}
export interface EdgeLike { from: string; to: string; precision_tier?: PrecisionTier; [k: string]: unknown; }
export function quarantineLexicalEdges<T extends EdgeLike>(edges: readonly T[]): Array<T & { precision_tier: "LEXICAL_CANDIDATE" }> {
  return edges.map((e) => ({ ...e, precision_tier: "LEXICAL_CANDIDATE" as const }));
}

// ---------------------------------------------------------------------------
// Real clang++ ABI / AST extractor
// ---------------------------------------------------------------------------

export const CACHE_LINE_TARGETS = { M4: 128, GB10: 64 } as const;
export type CacheLineTargets = Record<string, number>;

export interface ExtractedField { name: string; alignas: number | null; }
export interface ExtractedRecord { name: string; kind: "struct" | "class" | "union"; line: number | null; alignas: number | null; effective_alignas: number | null; fields: ExtractedField[]; file?: string; }
export interface CacheLineWarning { record: string; target: string; cache_line_bytes: number; alignas: number; flag: string; risk: "abi_break"; }

export interface ClangExtraction {
  ok: boolean; isolation_tier: IsolationTier; clang_version: string; exit_code: number | null; diagnostics: string;
  transitive_headers: string[]; negative_dep_probes: string[]; records: ExtractedRecord[]; /** Full `-M` list, system headers included. */ dep_files?: string[];
  header_records?: Array<ExtractedRecord & { file: string }>;
  functions: Array<{ name: string; line: number | null }>;
  header_functions?: Array<{ name: string; line: number | null; file: string }>;
  calls: Array<{ caller: string; callee: string; exact?: boolean }>;
  cache_line_warnings: CacheLineWarning[];
  /** COMPILER_EXACT only when clang parsed the TU cleanly; otherwise the output is a candidate. */
  precision_tier: "COMPILER_EXACT" | "LEXICAL_CANDIDATE";
}

export interface ExtractOptions {
  file: string; std?: string; includeDirs?: readonly string[]; defines?: readonly string[]; clang?: string;
  cwd?: string; projectRoot?: string; allowedSysroots?: readonly string[]; timeoutMs?: number; targets?: CacheLineTargets;
}

const ALLOWED_CLANG_BASENAME = /^clang(\+\+)?(-(1[6-9]|2[0-9]))?$/;
const TRUSTED_CLANG_DIRS = [
  "/usr/bin/", "/usr/local/bin/", "/opt/homebrew/bin/", "/opt/homebrew/opt/llvm/bin/",
  "/Library/Developer/CommandLineTools/usr/bin/", "/Applications/Xcode.app/", "/usr/lib/llvm-",
];

/** Validates clang binary basename AND rejects untrusted absolute/relative paths (e.g. /tmp/attacker/clang++). */
export function isAllowedClangBinary(bin: string): boolean {
  const trimmed = bin.trim();
  if (!trimmed || trimmed.includes("\0")) return false;
  const base = basename(trimmed);
  if (!ALLOWED_CLANG_BASENAME.test(base)) return false;
  // Bare command name (resolved via PATH) is allowed; explicit paths must live in trusted system dirs.
  if (!trimmed.includes("/") && !trimmed.includes("\\")) return true;
  const resolved = resolve(trimmed);
  return TRUSTED_CLANG_DIRS.some((prefix) => resolved.startsWith(prefix));
}

export const DEFAULT_ALLOWED_SYSROOTS: readonly string[] = [
  "/Library/Developer/CommandLineTools", "/Applications/Xcode.app", "/usr/include",
  "/usr/local/include", "/opt/homebrew/include", "/opt/homebrew/Cellar", "/usr/lib/clang", "/usr/lib/gcc", "/usr/lib/llvm-18", "/usr/lib/llvm-19", "/usr/lib/llvm-20", "/usr/lib/llvm-21", "/lib",
];
const clangMetaCache = new Map<string, Promise<{ version: string; sysroots: string[] }>>();

function getClangMeta(clang: string): Promise<{ version: string; sysroots: string[] }> {
  const bin = Bun.which(clang, { PATH: process.env.PATH ?? "" }) ?? clang, st = statSync(bin, { throwIfNoEntry: false });
  const ck = `${bin}:${st ? `${st.dev}:${st.ino}:${st.mtimeMs}:${st.size}` : "missing"}`;
  let p = clangMetaCache.get(ck);
  if (!p) {
    p = Promise.all([
      spawnIsolatedGroup(clang, ["--version"], { timeoutMs: 5_000, maxOutputBytes: 65_536 }),
      spawnIsolatedGroup(clang, ["-print-resource-dir"], { timeoutMs: 5_000, maxOutputBytes: 65_536 }),
      process.platform === "darwin" ? spawnIsolatedGroup("xcrun", ["--show-sdk-path"], { timeoutMs: 5_000, maxOutputBytes: 65_536 }) : Promise.resolve(null),
    ]).then(([v, r, s]) => {
      const meta = { version: v.stdout.split("\n")[0] ?? "", sysroots: [r.stdout.trim(), s?.stdout.trim() ?? ""].filter((x) => isAbsolute(x)) };
      if (!meta.version) clangMetaCache.delete(ck);
      return meta;
    });
    clangMetaCache.set(ck, p);
  }
  return p;
}

/** POSIX left-to-right path resolution: expands symlinks BEFORE collapsing `..` (SUB-15). */
export function safeRealpath(p: string, cwd?: string): string {
  if (p.includes("\0")) return `\0UNSAFE:${p}`;
  const start = isAbsolute(p) ? "/" : cwd ? safeRealpath(cwd) : safeRealpath(process.cwd());
  if (start.startsWith("\0")) return start;
  const queue = p.split("/").filter((s) => s.length > 0 && s !== ".");
  let cur = start, hops = 0;
  while (queue.length > 0) {
    const seg = queue.shift()!;
    if (seg === "..") { cur = dirname(cur); continue; }
    const next = cur === "/" ? `/${seg}` : `${cur}/${seg}`;
    try {
      if (lstatSync(next).isSymbolicLink()) {
        if (++hops > 40) return `\0SYMLINK_LOOP:${next}`;
        const target = readlinkSync(next);
        if (isAbsolute(target)) cur = "/";
        queue.unshift(...target.split("/").filter((s) => s.length > 0 && s !== "."));
        continue;
      }
    } catch { /* missing leaf or unreadable dir: keep literal resolved prefix */ }
    cur = next;
  }
  return cur;
}

const isInsideRoot = (c: string, r: string): boolean => !c.startsWith("\0") && (c === r || c.startsWith(r.endsWith("/") ? r : `${r}/`));

/** Post-clang realpath confinement (SUB-15): rejects paths escaping projectRoot and allowedSysroots. */
export function confineResolvedPaths(
  paths: readonly string[], projectRoot: string, allowedSysroots: readonly string[] = DEFAULT_ALLOWED_SYSROOTS, cwd?: string,
): { ok: boolean; escaped: string[] } {
  const realRoot = safeRealpath(projectRoot), realSys = allowedSysroots.map((s) => safeRealpath(s)), base = cwd ?? projectRoot;
  const escaped = new Set<string>();
  for (const p of paths) {
    if (!p) continue;
    const real = safeRealpath(p, base);
    if (!isInsideRoot(real, realRoot) && !realSys.some((s) => isInsideRoot(real, s))) escaped.add(real);
  }
  return { ok: escaped.size === 0, escaped: [...escaped] };
}

/** Scrub clang stderr (S17-05): strip source excerpts/carets and redact host paths outside projectRoot. */
export function scrubClangStderr(stderr: string, projectRoot: string, allowedSysroots: readonly string[] = []): string {
  if (!stderr) return "";
  const realRoot = safeRealpath(projectRoot), realSys = allowedSysroots.map((s) => safeRealpath(s));
  const okPath = (p: string) => { const r = safeRealpath(p, projectRoot); return isInsideRoot(r, realRoot) || realSys.some((s) => isInsideRoot(r, s)); };
  const out: string[] = [];
  for (const line of stderr.split("\n")) {
    if (/^\s*(?:\d+\s*)?\|/.test(line) || /^\s*[\^~][\s^~]*$/.test(line)) continue;
    const loc = /^(.+?):\d+(?::\d+)?:\s/.exec(line);
    if (loc && !okPath(loc[1]!)) { out.push("[REDACTED_HOST_PATH]: diagnostic redacted"); continue; }
    const incFrom = /^(In file included from\s+)(.+?):\d+(?::\d+)?:(.*)$/.exec(line);
    if (incFrom && !okPath(incFrom[2]!)) { out.push(`${incFrom[1]}[REDACTED_HOST_PATH]:`); continue; }
    out.push(
      line
        .replace(/(['"<])(\/[^'"<>\n]+)(['">])/g, (m, q1: string, p: string, q2: string) => (okPath(p) ? m : `${q1}[REDACTED_HOST_PATH]${q2}`))
        .replace(/(?<![A-Za-z0-9_./])\/[A-Za-z0-9_.+-][^\s:'"<>|()[\],;]*(?:(?: [^\s/:'"<>|()[\],;]+){0,5} [^\s/:'"<>|()[\],;]+\/[^\s:'"<>|()[\],;]*)*/g, (m) => (okPath(m) ? m : "[REDACTED_HOST_PATH]")),
    );
  }
  return out.join("\n");
}

/** Parse `clang++ -M/-MM` output, faithfully unescaping Clang Make sequences (`\ `, `\#`, `$$`, `\\`). */
export function parseMakeDeps(out: string): string[] {
  const flat = out.replace(/\\\r?\n/g, " ");
  let colon = -1;
  for (let i = 0; i < flat.length; i++) {
    if (flat[i] === "\\") { i++; continue; }
    if (flat[i] === ":" && (i + 1 === flat.length || /\s/.test(flat[i + 1]!))) { colon = i; break; }
  }
  const rhs = colon >= 0 ? flat.slice(colon + 1) : flat;
  const deps: string[] = [];
  let cur = "";
  for (let i = 0; i < rhs.length; ) {
    const c = rhs[i]!;
    if (c === "\\") {
      let bs = 0;
      while (rhs[i + bs] === "\\") bs++;
      const after = rhs[i + bs];
      if (after === " " || after === "#" || after === "\t") {
        cur += "\\".repeat(Math.floor(bs / 2));
        if (bs % 2 === 1) { cur += after; i += bs + 1; } else { i += bs; }
      } else { cur += "\\".repeat(bs); i += bs; }
    } else if (c === "$" && rhs[i + 1] === "$") {
      cur += "$"; i += 2;
    } else if (/\s/.test(c)) {
      if (cur) deps.push(cur);
      cur = ""; i++;
    } else { cur += c; i++; }
  }
  if (cur) deps.push(cur);
  return deps.slice(1);
}

interface AstNode {
  id?: string; kind?: string; name?: string; tagUsed?: string; completeDefinition?: boolean; isImplicit?: boolean;
  parentDeclContextId?: string; referencedMemberDecl?: string;
  loc?: AstLoc; range?: { begin?: AstLoc; end?: AstLoc }; value?: string | number;
  referencedDecl?: { id?: string; name?: string; kind?: string }; inner?: AstNode[];
}
interface AstLoc { file?: string; line?: number; expansionLoc?: AstLoc; spellingLoc?: AstLoc; includedFrom?: unknown; }

function alignFromAttr(attr: AstNode): number | null {
  const stack = [...(attr.inner ?? [])];
  while (stack.length) {
    const n = stack.shift()!;
    if (n.value !== undefined && /^\d+$/.test(String(n.value))) return Number(n.value);
    stack.push(...(n.inner ?? []));
  }
  return null;
}

function maxAlignFromNodes(nodes: readonly AstNode[] | undefined): number | null {
  let best: number | null = null;
  for (const c of nodes ?? []) {
    if (c.kind === "AlignedAttr") {
      const v = alignFromAttr(c);
      if (v !== null && (best === null || v > best)) best = v;
    }
  }
  return best;
}

function calleeFromExpr(n: AstNode | undefined): { name: string; id?: string } | null {
  let cur = n;
  for (let d = 0; cur && d < 16; d++) {
    if (cur.kind === "MemberExpr") {
      const name = cur.name || cur.referencedDecl?.name;
      return name ? { name, id: cur.referencedMemberDecl || cur.referencedDecl?.id } : null;
    }
    if (cur.kind === "DeclRefExpr") {
      const name = cur.referencedDecl?.name || cur.name;
      return name ? { name, id: cur.referencedDecl?.id } : null;
    }
    if (cur.kind === "UnresolvedLookupExpr" && cur.name) return { name: cur.name };
    cur = cur.inner?.[0];
  }
  return null;
}

const MAX_AST_NODES = 250_000;

/** Strip nested JSON object values for a given key (e.g. "includedFrom") before scanning header file locations. */
function stripJsonObjField(src: string, key: string): string {
  const needle = `"${key}"`;
  let out = "", pos = 0;
  for (;;) {
    const idx = src.indexOf(needle, pos);
    if (idx === -1) return out + src.slice(pos);
    const brace = src.indexOf("{", idx + needle.length);
    if (brace === -1) return out + src.slice(pos);
    out += src.slice(pos, idx);
    let d = 0, inS = false, esc = false, j = brace;
    for (; j < src.length; j++) {
      const ch = src.charCodeAt(j);
      if (inS) { if (esc) esc = false; else if (ch === 92) esc = true; else if (ch === 34) inS = false; }
      else if (ch === 34) inS = true;
      else if (ch === 123) d++;
      else if (ch === 125 && --d === 0) { j++; break; }
    }
    pos = j;
  }
}

/** Stream-filter `clang++ -Xclang -ast-dump=json` keeping only top-level decls inside projectRoot (avoids >100MiB STL JSON bloat). */
function createAstStreamFilter(projectRoot: string, baseDir: string, maxKeptBytes: number) {
  const realRoot = safeRealpath(projectRoot);
  const keptInner: AstNode[] = [];
  let depth = 0, inStr = false, esc = false, inTopInner = false, sawRoot = false, rootClosed = false;
  let inDecl = false, decided = false, keep = false, curFile = "", keptBytes = 0, parseErr = false;
  let headChunks: Buffer[] = [], headBytes = 0, declChunks: Buffer[] = [];
  const HEAD_LIMIT = 4096;

  const isPseudoFile = (f: string) => f.startsWith("<") && f.endsWith(">");
  const decideHeader = (headStr: string): boolean => {
    const clean = stripJsonObjField(headStr, "includedFrom");
    const files: string[] = [];
    for (const m of clean.matchAll(/"file"\s*:\s*"((?:[^"\\]|\\.)*)"/g)) {
      try { const f = JSON.parse(`"${m[1]!}"`) as string; if (!isPseudoFile(f)) { files.push(f); curFile = safeRealpath(f, baseDir); } } catch { /* ignore */ }
    }
    if (files.length > 0) return files.some((f) => isInsideRoot(safeRealpath(f, baseDir), realRoot));
    return Boolean(curFile) && isInsideRoot(curFile, realRoot);
  };
  const updateCurFileFromAst = (node: AstNode) => {
    const locs = [node.range?.end?.expansionLoc, node.range?.end, node.range?.end?.spellingLoc, node.loc?.expansionLoc, node.loc, node.loc?.spellingLoc];
    for (const l of locs) if (l?.file && !isPseudoFile(l.file)) { curFile = safeRealpath(l.file, baseDir); return; }
  };
  const appendHead = (slice: Buffer): boolean => {
    headChunks.push(slice); headBytes += slice.length;
    if (headBytes >= HEAD_LIMIT || (headBytes >= 24 && slice.includes(0x5b))) {
      const hs = Buffer.concat(headChunks).toString("utf8");
      if (headBytes >= HEAD_LIMIT || hs.includes('"inner"')) {
        decided = true; keep = decideHeader(hs);
        if (keep) { declChunks = headChunks; keptBytes += headBytes; if (keptBytes > maxKeptBytes) return false; }
        headChunks = []; headBytes = 0;
      }
    }
    return true;
  };
  const onChunk = (buf: Buffer): boolean => {
    let segStart = inDecl ? 0 : -1;
    const flushSeg = (end: number): boolean => {
      if (segStart < 0 || end <= segStart) return true;
      const slice = Buffer.from(buf.subarray(segStart, end));
      if (!decided) return appendHead(slice);
      if (keep) { declChunks.push(slice); keptBytes += slice.length; if (keptBytes > maxKeptBytes) return false; }
      return true;
    };
    for (let i = 0; i < buf.length; i++) {
      const b = buf[i]!;
      if (inStr) { if (esc) esc = false; else if (b === 92) esc = true; else if (b === 34) inStr = false; continue; }
      if (b === 34) { inStr = true; continue; }
      if (b === 91 && depth === 1) { inTopInner = true; continue; }
      if (b === 93 && depth === 1) { inTopInner = false; continue; }
      if (b === 123) {
        depth++;
        if (depth === 1) sawRoot = true;
        else if (depth === 2 && inTopInner) { inDecl = true; decided = false; keep = false; headChunks = []; headBytes = 0; declChunks = []; segStart = i; }
      } else if (b === 125) {
        if (depth === 2 && inDecl) {
          if (!flushSeg(i + 1)) return false;
          if (!decided) {
            const hs = Buffer.concat(headChunks).toString("utf8");
            keep = decideHeader(hs);
            if (keep) { keptBytes += headBytes; if (keptBytes > maxKeptBytes) return false; declChunks = headChunks; }
          }
          if (keep) {
            try { const obj = JSON.parse(Buffer.concat(declChunks).toString("utf8")) as AstNode; keptInner.push(obj); updateCurFileFromAst(obj); }
            catch { parseErr = true; }
          }
          inDecl = false; decided = false; keep = false; headChunks = []; headBytes = 0; declChunks = []; segStart = -1;
        }
        depth--;
        if (depth === 0 && sawRoot) rootClosed = true;
      }
    }
    return inDecl ? flushSeg(buf.length) : true;
  };
  return { onChunk, finish: (): { ok: boolean; ast: AstNode } => ({ ok: sawRoot && rootClosed && !parseErr && depth === 0, ast: { kind: "TranslationUnitDecl", inner: keptInner } }) };
}

export function extractFromAst(
  ast: AstNode, mainFile: string, baseDir: string = process.cwd(), maxNodes = MAX_AST_NODES, projectRoot?: string,
): {
  records: ExtractedRecord[]; header_records: Array<ExtractedRecord & { file: string }>;
  functions: Array<{ name: string; line: number | null }>; header_functions: Array<{ name: string; line: number | null; file: string }>;
  calls: Array<{ caller: string; callee: string; exact?: boolean }>; truncated: boolean;
} {
  const records: ExtractedRecord[] = [], header_records: Array<ExtractedRecord & { file: string }> = [];
  const functions: Array<{ name: string; line: number | null }> = [], header_functions: Array<{ name: string; line: number | null; file: string }> = [];
  const rawCalls: Array<{ caller: string; calleeName: string; calleeId?: string }> = [];
  const recNameById = new Map<string, string>(), declNameById = new Map<string, string>();
  const recordStack: string[] = [], callerStack: string[] = [];
  const absMain = safeRealpath(mainFile, baseDir), realRoot = projectRoot ? safeRealpath(projectRoot) : null;
  let curFile = "", curLine: number | null = null, visited = 0;

  const isMainFile = (f: string | undefined): boolean => Boolean(f) && (f === mainFile || safeRealpath(f!, baseDir) === absMain);
  const relProjectFile = (f: string | undefined): string | null => {
    if (!realRoot || !f) return null;
    const real = safeRealpath(f, baseDir);
    if (!isInsideRoot(real, realRoot)) return null;
    const rel = relative(realRoot, real).replace(/\\/g, "/");
    return rel && !rel.startsWith("..") && !isAbsolute(rel) ? rel : null;
  };
  const track = (loc: AstLoc | undefined, rangeBegin?: AstLoc): { inMain: boolean; projRel: string | null } => {
    const candidates = [loc?.expansionLoc, loc, loc?.spellingLoc, rangeBegin?.expansionLoc, rangeBegin, rangeBegin?.spellingLoc];
    for (const c of candidates) if (c?.file !== undefined) { curFile = c.file; break; }
    for (const c of candidates) if (c?.line !== undefined) { curLine = c.line; break; }
    const inMain = candidates.some((c) => isMainFile(c?.file)) || isMainFile(curFile);
    const projRel = inMain ? null : (candidates.map((c) => relProjectFile(c?.file)).find(Boolean) ?? relProjectFile(curFile));
    return { inMain, projRel };
  };

  type Frame = { n: AstNode; exitRec?: boolean; exitCaller?: boolean };
  const stack: Frame[] = [{ n: ast }];
  while (stack.length > 0 && visited < maxNodes) {
    const top = stack.pop()!;
    if (top.exitCaller) { callerStack.pop(); continue; }
    if (top.exitRec) { recordStack.pop(); continue; }
    visited++;
    const n = top.n, { inMain, projRel } = track(n.loc, n.range?.begin);
    let pushedRec = false, pushedCaller = false;
    if (n.kind === "CXXRecordDecl" && n.name && !n.isImplicit) {
      const qualRec = recordStack.length > 0 ? `${recordStack.join("::")}::${n.name}` : n.name;
      if (n.id) recNameById.set(n.id, qualRec);
      if (n.completeDefinition && (inMain || projRel)) {
        const recAlign = maxAlignFromNodes(n.inner);
        const fields: ExtractedField[] = (n.inner ?? []).filter((c) => c.kind === "FieldDecl").map((c) => ({ name: c.name ?? "", alignas: maxAlignFromNodes(c.inner) }));
        const all = [recAlign, ...fields.map((f) => f.alignas)].filter((x): x is number => x !== null);
        const rec: ExtractedRecord = { name: n.name, kind: (n.tagUsed as ExtractedRecord["kind"]) ?? "struct", line: curLine, alignas: recAlign, effective_alignas: all.length ? Math.max(...all) : null, fields };
        if (inMain) records.push(rec);
        else if (projRel) header_records.push({ ...rec, file: projRel });
      }
      if (n.completeDefinition) { recordStack.push(n.name); pushedRec = true; }
    } else if ((n.kind === "FunctionDecl" || n.kind === "CXXMethodDecl") && n.name && !n.isImplicit) {
      const parentRec = n.kind === "CXXMethodDecl" ? (recordStack.length > 0 ? recordStack.join("::") : (n.parentDeclContextId ? recNameById.get(n.parentDeclContextId) : undefined)) : undefined;
      const qual = parentRec ? `${parentRec}::${n.name}` : n.name;
      if (n.id) declNameById.set(n.id, qual);
      if (inMain) { functions.push({ name: qual, line: curLine }); callerStack.push(qual); pushedCaller = true; }
      else if (projRel && (n.inner ?? []).some((c) => c.kind === "CompoundStmt")) { header_functions.push({ name: qual, line: curLine, file: projRel }); callerStack.push(qual); pushedCaller = true; }
    } else if ((n.kind === "CallExpr" || n.kind === "CXXMemberCallExpr") && callerStack.length > 0 && (inMain || projRel)) {
      const callee = calleeFromExpr(n.inner?.[0]);
      if (callee) rawCalls.push({ caller: callerStack[callerStack.length - 1]!, calleeName: callee.name, calleeId: callee.id });
    }
    if (pushedRec) stack.push({ n, exitRec: true });
    if (pushedCaller) stack.push({ n, exitCaller: true });
    const inner = n.inner;
    if (inner) for (let i = inner.length - 1; i >= 0; i--) stack.push({ n: inner[i]! });
  }
  const calls: Array<{ caller: string; callee: string; exact?: boolean }> = [];
  const seenCalls = new Set<string>();
  for (const rc of rawCalls) {
    const resolved = rc.calleeId ? declNameById.get(rc.calleeId) : undefined;
    const callee = resolved ?? rc.calleeName, exact = Boolean(resolved);
    const k = `${rc.caller}\0${callee}\0${exact ? 1 : 0}`;
    if (!seenCalls.has(k)) { seenCalls.add(k); calls.push({ caller: rc.caller, callee, exact }); }
  }
  return { records, header_records, functions, header_functions, calls, truncated: stack.length > 0 };
}

export function checkCacheLines(records: readonly ExtractedRecord[], targets: CacheLineTargets = CACHE_LINE_TARGETS): CacheLineWarning[] {
  const out: CacheLineWarning[] = [];
  for (const r of records) {
    if (r.effective_alignas === null) continue;
    for (const [target, line] of Object.entries(targets)) {
      if (r.effective_alignas < line) {
        out.push({ record: r.name, target, cache_line_bytes: line, alignas: r.effective_alignas, flag: `CACHE_LINE_UNDERALIGNED_${r.effective_alignas}_LT_${line}`, risk: "abi_break" });
      }
    }
  }
  return out;
}

export async function extractWithClang(opts: ExtractOptions): Promise<ClangExtraction> {
  const clang = opts.clang ?? "clang++";
  const baseDir = opts.cwd ?? process.cwd();
  const projectRoot = resolve(opts.projectRoot ?? baseDir);
  const timeout = opts.timeoutMs ?? DEFAULT_SUBPROCESS_TIMEOUT_MS;

  const failClosed = (diagnostics: string, exit_code: number | null = null, clang_version = ""): ClangExtraction => ({
    ok: false, isolation_tier: "HOST_CONFINED", clang_version, exit_code, diagnostics,
    transitive_headers: [], negative_dep_probes: [], records: [], functions: [], calls: [], cache_line_warnings: [],
    precision_tier: "LEXICAL_CANDIDATE",
  });

  if (!isAllowedClangBinary(clang)) return failClosed(`DISALLOWED_COMPILER_BINARY: ${clang}`);
  if (!confineResolvedPaths([opts.file], projectRoot, [], baseDir).ok) return failClosed("UNSAFE_INCLUDE_OR_EMBED: source file escapes projectRoot");
  const file = safeRealpath(opts.file, baseDir);

  const meta = await getClangMeta(clang);
  const sysroots = opts.allowedSysroots ?? [...DEFAULT_ALLOWED_SYSROOTS, ...meta.sysroots];
  const common = [`-std=${opts.std ?? "c++23"}`, ...(opts.includeDirs ?? []).map((d) => `-I${d}`), ...(opts.defines ?? []).map((d) => `-D${d}`)];
  const run = (extra: string[]) =>
    spawnIsolatedGroup(clang, [...common, ...extra, file], { cwd: baseDir, timeoutMs: timeout, maxOutputBytes: MAX_SUBPROCESS_BUFFER_BYTES });

  // Confinement preflight via compiler preprocessor (-M -MG -H) BEFORE running AST dump (SUB-15 + S17-05)
  const pre = await run(["-M", "-MG", "-H"]);
  if (pre.errorCode || pre.timedOut || pre.stdoutTruncated || pre.stderrTruncated) return failClosed(pre.stdoutTruncated || pre.stderrTruncated ? "M_OUTPUT_TRUNCATED" : (pre.errorCode ?? "M_TIMEOUT"), pre.exitCode, meta.version);
  const hPaths = [...pre.stderr.matchAll(/^\.+\s+(.+)$/gm)].map((m) => m[1]!.trim());
  const missAbs = [...pre.stderr.matchAll(/^(?:(.+?):\d+:\d+:\s+)?fatal error:\s*'([^']+)'\s*file not found/gm)].map((m) => {
    const incDir = m[1] ? dirname(safeRealpath(m[1], baseDir)) : dirname(file);
    return isAbsolute(m[2]!) ? m[2]! : `${incDir}/${m[2]!}`;
  });
  const depFiles = parseMakeDeps(pre.stdout), depCheck = confineResolvedPaths([...depFiles, ...hPaths, ...missAbs], projectRoot, sysroots, baseDir);
  if (!depCheck.ok) return failClosed(`UNSAFE_INCLUDE_OR_EMBED: ${depCheck.escaped.length} path(s) escaped projectRoot/allowedSysroots`, pre.exitCode, meta.version);

  const astFilter = createAstStreamFilter(projectRoot, baseDir, MAX_SUBPROCESS_BUFFER_BYTES);
  const [mm, ast, neg] = await Promise.all([
    run(["-MM"]),
    spawnIsolatedGroup(clang, [...common, "-fsyntax-only", "-Xclang", "-ast-dump=json", file], { cwd: baseDir, timeoutMs: timeout, maxOutputBytes: MAX_SUBPROCESS_BUFFER_BYTES, onStdout: astFilter.onChunk }),
    run(["-fsyntax-only", "-H", "-v", "-Wno-everything", "-Wdate-time", "-Wsystem-headers"]),
  ]);
  if (mm.stdoutTruncated || ast.stdoutTruncated) return failClosed("CLANG_OUTPUT_TRUNCATED", ast.exitCode, meta.version);
  const mmDeps = !mm.errorCode && !mm.timedOut && mm.exitCode === 0 ? parseMakeDeps(mm.stdout) : [];
  if (!confineResolvedPaths(mmDeps, projectRoot, sysroots, baseDir).ok) return failClosed("UNSAFE_INCLUDE_OR_EMBED: dependency escaped projectRoot/allowedSysroots", mm.exitCode, meta.version);

  let records: ExtractedRecord[] = [], header_records: Array<ExtractedRecord & { file: string }> = [];
  let functions: Array<{ name: string; line: number | null }> = [], header_functions: Array<{ name: string; line: number | null; file: string }> = [];
  let calls: Array<{ caller: string; callee: string; exact?: boolean }> = [], parsed = false, astTruncated = false;
  if (!ast.errorCode && !ast.timedOut) {
    const done = astFilter.finish();
    if (done.ok) { ({ records, header_records, functions, header_functions, calls, truncated: astTruncated } = extractFromAst(done.ast, file, baseDir, MAX_AST_NODES, projectRoot)); parsed = true; }
  }
  const ok = !mm.errorCode && !mm.timedOut && !ast.errorCode && !ast.timedOut && !neg.errorCode && !neg.timedOut && !neg.stderrTruncated && mm.exitCode === 0 && ast.exitCode === 0 && neg.exitCode === 0 && parsed && !astTruncated;
  const errNote = [mm.errorCode, ast.errorCode, neg.errorCode, mm.timedOut ? "MM_TIMEOUT" : null, ast.timedOut ? "AST_TIMEOUT" : null, neg.timedOut ? "NEG_TIMEOUT" : null, neg.stderrTruncated ? "NEG_TRUNCATED" : null, astTruncated ? "AST_NODE_CAP_TRUNCATED" : null].filter(Boolean).join("; ");
  const negativeProbes = !neg.errorCode && !neg.timedOut && !neg.stderrTruncated && neg.exitCode === 0 ? parseClangNegativeDepProbes(neg.stderr, { projectRoot }) : [];
  return {
    ok, isolation_tier: "HOST_CONFINED", clang_version: meta.version, exit_code: ast.exitCode,
    diagnostics: scrubClangStderr(`${errNote ? errNote + "\n" : ""}${mm.stderr}${ast.stderr}`, projectRoot, sysroots).slice(0, 4000),
    transitive_headers: mmDeps, dep_files: neg.stderr.includes("[-Wdate-time]") ? undefined : depFiles, negative_dep_probes: negativeProbes, records, header_records, functions, header_functions, calls,
    cache_line_warnings: checkCacheLines([...records, ...header_records], opts.targets), precision_tier: ok ? "COMPILER_EXACT" : "LEXICAL_CANDIDATE",
  };
}

export interface HostAbiProbeResult {
  ok: boolean; target_triple: string; pointer_bytes: number; long_bytes: number; cplusplus: string; byte_order: string;
  records: ExtractedRecord[]; cache_line_warnings: CacheLineWarning[]; alignas128_clean: boolean;
}

/** S03-01: Live C++23 64B/128B cache-line probe TU verifying host ABI & alignas warnings. */
export async function probeHostCacheLineAbi(opts: { clang?: string; targets?: CacheLineTargets } = {}): Promise<HostAbiProbeResult> {
  const clang = opts.clang ?? "clang++";
  if (!isAllowedClangBinary(clang)) return { ok: false, target_triple: "", pointer_bytes: 0, long_bytes: 0, cplusplus: "", byte_order: "", records: [], cache_line_warnings: [], alignas128_clean: false };
  const dir = mkdtempSync(join(tmpdir(), "bp-abi-probe-"));
  try {
    const tu = join(dir, "probe.cpp");
    writeFileSync(tu, "#include <cstdint>\nstruct alignas(64) Probe64 { uint64_t v; };\nstruct alignas(128) Probe128 { uint64_t v; };\nstatic_assert(alignof(Probe64) == 64 && alignof(Probe128) == 128);\n");
    const [tripleR, macroR, ext] = await Promise.all([
      spawnIsolatedGroup(clang, ["-dumpmachine"], { timeoutMs: 5_000, maxOutputBytes: 4096 }),
      spawnIsolatedGroup(clang, ["-std=c++23", "-dM", "-E", "-x", "c++", "-"], { input: "", timeoutMs: 5_000, maxOutputBytes: 512 * 1024 }),
      extractWithClang({ file: tu, cwd: dir, projectRoot: dir, clang, std: "c++23", targets: opts.targets }),
    ]);
    const macro = (k: string) => new RegExp(`^#define\\s+${k}\\s+(.+)$`, "m").exec(macroR.stdout)?.[1]?.trim() ?? "";
    const pointer_bytes = Number.parseInt(macro("__SIZEOF_POINTER__"), 10) || 0, long_bytes = Number.parseInt(macro("__SIZEOF_LONG__"), 10) || 0;
    const alignas128_clean = ext.ok && !ext.cache_line_warnings.some((w) => w.record === "Probe128"), target_triple = tripleR.stdout.trim();
    return { ok: ext.ok && Boolean(target_triple) && pointer_bytes > 0 && long_bytes > 0 && alignas128_clean, target_triple, pointer_bytes, long_bytes, cplusplus: macro("__cplusplus"), byte_order: macro("__BYTE_ORDER__"), records: ext.records, cache_line_warnings: ext.cache_line_warnings, alignas128_clean };
  } finally { rmSync(dir, { recursive: true, force: true }); }
}
