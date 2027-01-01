/** scip-clang adapter + local clang++ ABI/AST extractor (Truth 1). */
import { accessSync, constants, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, delimiter, dirname, isAbsolute, join, relative, resolve } from "node:path";
import type { IsolationTier, PrecisionTier } from "../../overlay/src/types.ts";
import { spawnIsolatedGroup } from "../../shared/src/proc.ts";
import { parseClangNegativeDepProbes, tokenizeResponseFile } from "./closure-hash.ts";

export interface CompileCommand { directory: string; file: string; arguments?: string[]; command?: string; output?: string; }
export interface PchStripOptions { projectRoot: string; pchSourceHeaders?: Readonly<Record<string, string>>; }
export interface PchStripReport { entries: number; removed_flags: string[]; replaced_pch_with_header: string[]; header_order_preserved: boolean; directory_is_project_root: boolean; problems: string[]; }

const PATH_VALUE_FLAGS = new Set(["-I", "-isystem", "-iquote", "-idirafter", "-include", "--include", "-imacros", "--imacros", "-isysroot", "--sysroot", "-o"]);
const ORDER_FLAGS = ["-I", "-isystem", "-iquote", "-idirafter", "-include", "-imacros"];
const PCH_EXT_RE = /\.(pch|gch)$/i;
const isPassThruFlag = (a: string) => a === "-Xclang" || a === "-Xpreprocessor";
const isUnsafePluginSubflag = (s: string) => /^(?:-load|-plugin|-add-plugin|--no-default-config)$|^-f(?:pass-)?plugin(?:=|$)|^-plugin-arg-|^--config(?:=|-|$)/.test(s);
const isIncOrImacSubflag = (s: string) => /^--?(?:include-pch|include|imacros)(?:=|$)/.test(s);
const isUnsafeWpOrWl = (a: string): boolean => {
  if (a.startsWith("-Wp,")) return a.slice(4).split(",").some((t) => isUnsafePluginSubflag(t) || isPassThruFlag(t) || isIncOrImacSubflag(t) || t === "-emit-pch" || t === "-B" || (t.startsWith("-B") && t.length > 2) || t.startsWith("@"));
  if (a.startsWith("-Wl,")) return a.slice(4).split(",").some((t) => /^--?(?:plugin(?:=|-opt|$)|load-pass-plugin)/.test(t) || t.startsWith("@"));
  return false;
};
const argvOf = (e: CompileCommand) => (e.arguments ? [...e.arguments] : e.command ? tokenizeResponseFile(e.command) : []);
const absolutize = (p: string, dir: string) => (isAbsolute(p) ? p : resolve(dir, p));
const lookupPchHeader = (map: Readonly<Record<string, string>> | undefined, key: string) => (!map || !Object.hasOwn(map, key) ? undefined : map[key]);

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

function computePreStripExpectedOrder(args: readonly string[], origDir: string, pchSourceHeaders: Readonly<Record<string, string>> | undefined): string[] {
  const expected: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (/^--?include-pch(?:=|$)/.test(a)) { const h = lookupPchHeader(pchSourceHeaders, a.includes("=") ? a.slice(a.indexOf("=") + 1) : (args[++i] ?? "")); if (h) expected.push(`-include ${absolutize(h, origDir)}`); continue; }
    if (isPassThruFlag(a)) {
      const sub = args[i + 1] ?? "";
      if (isIncOrImacSubflag(sub)) {
        i++;
        const isPchFlag = sub.includes("-pch"), isImac = sub.includes("imacros");
        let val: string;
        if (sub.includes("=")) val = sub.slice(sub.indexOf("=") + 1);
        else { i++; if (isPassThruFlag(args[i] ?? "")) i++; val = args[i] ?? ""; }
        if (!isImac && (isPchFlag || PCH_EXT_RE.test(val))) { const h = lookupPchHeader(pchSourceHeaders, val); if (h) expected.push(`-include ${absolutize(h, origDir)}`); }
        else if (val) expected.push(`${isImac ? "-imacros" : "-include"} ${absolutize(val, origDir)}`);
        continue;
      }
      if (ORDER_FLAGS.includes(sub)) { i += 2; if (isPassThruFlag(args[i] ?? "")) i++; const val = args[i] ?? ""; if (val) expected.push(`${sub} ${absolutize(val, origDir)}`); continue; }
    }
    if (a === "-include" || a === "--include" || a.startsWith("--include=") || (a.startsWith("-include") && a.length > 8 && !a.startsWith("-include-"))) {
      const val = a === "-include" || a === "--include" ? (args[++i] ?? "") : a.startsWith("--include=") ? a.slice(10) : a.slice(8);
      if (PCH_EXT_RE.test(val)) { const h = lookupPchHeader(pchSourceHeaders, val); if (h) expected.push(`-include ${absolutize(h, origDir)}`); }
      else expected.push(`-include ${absolutize(val, origDir)}`);
      continue;
    }
    if (a === "--imacros" || a.startsWith("--imacros=")) { expected.push(`-imacros ${absolutize(a === "--imacros" ? (args[++i] ?? "") : a.slice(10), origDir)}`); continue; }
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
        try {
          const realRsp = realpathSync(rspAbs), relReal = relative(realProjectRoot, realRsp);
          if (relReal.startsWith("..") || isAbsolute(relReal)) { removed.add("@rsp"); problems.push(`UNSAFE_RESPONSE_FILE_SYMLINK_ESCAPE rejected for ${e.file}: ${tok}`); continue; }
          const st = statSync(realRsp);
          if (!st.isFile() || st.size > 64 * 1024 || rspExpansions >= 8) { removed.add("@rsp"); problems.push(`UNSAFE_RESPONSE_FILE_LIMIT rejected for ${e.file}: ${tok}`); continue; }
          rspExpansions++; rawQueue.splice(q + 1, 0, ...tokenizeResponseFile(readFileSync(realRsp, "utf8")));
        } catch { removed.add("@rsp"); problems.push(`UNSAFE_RESPONSE_FILE_UNREADABLE rejected for ${e.file}: ${tok}`); }
        continue;
      }
      args.push(tok);
    }
    const expected = computePreStripExpectedOrder(args, origDir, opts.pchSourceHeaders), out: string[] = [];
    for (let i = 0; i < args.length; i++) {
      const a = args[i]!, nextArg = args[i + 1] ?? "", isUnsafePassThru = isPassThruFlag(a) && isUnsafePluginSubflag(nextArg);
      if (/^(?:-f(?:pass-)?plugin(?:=|$)|--config(?:=|-|$)|--no-default-config$|-B)/.test(a) || isUnsafeWpOrWl(a) || isUnsafePassThru) {
        removed.add(a); problems.push(`UNSAFE_COMPILER_FLAG rejected for ${e.file}: ${a}${isUnsafePassThru ? ` ${nextArg}` : ""}`);
        if (a === "-fplugin" || a === "-fpass-plugin" || a === "--config" || a === "--config-user-dir" || a === "--config-system-dir" || a === "-B") i++;
        else if (isUnsafePassThru) { i++; if (!nextArg.includes("=")) i += isPassThruFlag(args[i + 1] ?? "") ? 2 : 1; }
        continue;
      }
      if (/^--?include-pch(?:=|$)/.test(a)) {
        const val = a.includes("=") ? a.slice(a.indexOf("=") + 1) : (args[++i] ?? "");
        removed.add("-include-pch");
        const h = lookupPchHeader(opts.pchSourceHeaders, val);
        if (h) { out.push("-include", absolutize(h, origDir)); replaced.push(val); }
        continue;
      }
      if (/^-(?:Winvalid-pch|fpch-(?:preprocess|instantiate-templates|codegen|debuginfo)|xc(?:\+\+)?-header|emit-pch)$/.test(a)) { removed.add(a); continue; }
      if (a === "-x" && (args[i + 1] === "c++-header" || args[i + 1] === "c-header")) { removed.add(`-x ${args[++i]}`); continue; }
      if (isPassThruFlag(a)) {
        const sub = args[i + 1] ?? "";
        if (sub === "-emit-pch" || isIncOrImacSubflag(sub)) {
          i++; if (sub === "-emit-pch") { removed.add(`${a} ${sub}`); continue; }
          const isPchFlag = sub.includes("-pch"), isImac = sub.includes("imacros");
          let val: string;
          if (sub.includes("=")) val = sub.slice(sub.indexOf("=") + 1);
          else { i++; if (isPassThruFlag(args[i] ?? "")) i++; val = args[i] ?? ""; }
          if (!isImac && (isPchFlag || PCH_EXT_RE.test(val))) { removed.add(`${a} ${sub.split("=")[0]}`); const h = lookupPchHeader(opts.pchSourceHeaders, val); if (h) { out.push("-include", absolutize(h, origDir)); replaced.push(val); } }
          else if (val) out.push(isImac ? "-imacros" : "-include", absolutize(val, origDir));
          continue;
        }
        if (PATH_VALUE_FLAGS.has(sub)) { i += 2; if (isPassThruFlag(args[i] ?? "")) i++; const val = args[i] ?? ""; if (val) out.push(sub, absolutize(val, origDir)); continue; }
      }
      if (a === "-include" || a === "--include" || a.startsWith("--include=") || (a.startsWith("-include") && a.length > 8 && !a.startsWith("-include-"))) {
        const val = a === "-include" || a === "--include" ? (args[++i] ?? "") : a.startsWith("--include=") ? a.slice(10) : a.slice(8);
        if (PCH_EXT_RE.test(val)) { removed.add("-include *.pch"); const h = lookupPchHeader(opts.pchSourceHeaders, val); if (h) { out.push("-include", absolutize(h, origDir)); replaced.push(val); } }
        else out.push("-include", absolutize(val, origDir));
        continue;
      }
      if (a === "--imacros" || a.startsWith("--imacros=") || (a.startsWith("-imacros") && a.length > 8)) {
        out.push("-imacros", absolutize(a === "--imacros" ? (args[++i] ?? "") : a.startsWith("--imacros=") ? a.slice(10) : a.slice(8), origDir)); continue;
      }
      if (a.startsWith("--sysroot=")) { out.push(`--sysroot=${absolutize(a.slice(10), origDir)}`); continue; }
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
export const quarantineLexicalEdges = <T extends EdgeLike>(edges: readonly T[]): Array<T & { precision_tier: "LEXICAL_CANDIDATE" }> =>
  edges.map((e) => ({ ...e, precision_tier: "LEXICAL_CANDIDATE" as const }));

export const CACHE_LINE_TARGETS = { M4: 128, GB10: 64 } as const;
export type CacheLineTargets = Record<string, number>;
export interface ExtractedField { name: string; alignas: number | null; }
export interface ExtractedRecord { name: string; kind: "struct" | "class" | "union"; line: number | null; alignas: number | null; effective_alignas: number | null; fields: ExtractedField[]; file?: string; }
export interface CacheLineWarning { record: string; target: string; cache_line_bytes: number; alignas: number; flag: string; risk: "abi_break"; }
export interface ClangExtraction {
  ok: boolean; isolation_tier: IsolationTier; clang_version: string; exit_code: number | null; diagnostics: string;
  transitive_headers: string[]; negative_dep_probes: string[]; records: ExtractedRecord[]; dep_files?: string[];
  header_records?: Array<ExtractedRecord & { file: string }>; functions: Array<{ name: string; line: number | null }>;
  header_functions?: Array<{ name: string; line: number | null; file: string }>; calls: Array<{ caller: string; callee: string; exact?: boolean }>;
  cache_line_warnings: CacheLineWarning[]; precision_tier: "COMPILER_EXACT" | "LEXICAL_CANDIDATE";
}
export interface ExtractOptions { file: string; std?: string; includeDirs?: readonly string[]; defines?: readonly string[]; clang?: string; cwd?: string; projectRoot?: string; allowedSysroots?: readonly string[]; timeoutMs?: number; targets?: CacheLineTargets; }

const ALLOWED_CLANG_BASENAME = /^clang(\+\+)?(-(1[6-9]|2[0-9]))?$/;
const TRUSTED_CLANG_DIRS = ["/usr/bin/", "/usr/local/bin/", "/opt/homebrew/bin/", "/opt/homebrew/opt/llvm/bin/", "/Library/Developer/CommandLineTools/usr/bin/", "/Applications/Xcode.app/", "/usr/lib/llvm-"];
export function isAllowedClangBinary(bin: string): boolean {
  const trimmed = bin.trim();
  if (!trimmed || trimmed.includes("\0") || !ALLOWED_CLANG_BASENAME.test(basename(trimmed))) return false;
  return (!trimmed.includes("/") && !trimmed.includes("\\")) || TRUSTED_CLANG_DIRS.some((p) => resolve(trimmed).startsWith(p));
}
export const DEFAULT_ALLOWED_SYSROOTS: readonly string[] = ["/Library/Developer/CommandLineTools", "/Applications/Xcode.app", "/usr/include", "/usr/local/include", "/opt/homebrew/include", "/opt/homebrew/Cellar", "/usr/lib/clang", "/usr/lib/gcc", "/usr/lib/llvm-18", "/usr/lib/llvm-19", "/usr/lib/llvm-20", "/usr/lib/llvm-21", "/lib"];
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
    } catch { /* missing leaf or unreadable dir */ }
    cur = next;
  }
  return cur;
}

const isInsideRoot = (c: string, r: string) => !c.startsWith("\0") && (c === r || c.startsWith(r.endsWith("/") ? r : `${r}/`));

export function confineResolvedPaths(paths: readonly string[], projectRoot: string, allowedSysroots: readonly string[] = DEFAULT_ALLOWED_SYSROOTS, cwd?: string): { ok: boolean; escaped: string[] } {
  const realRoot = safeRealpath(projectRoot), realSys = allowedSysroots.map((s) => safeRealpath(s)), base = cwd ?? projectRoot, escaped = new Set<string>();
  for (const p of paths) {
    if (!p) continue;
    const real = safeRealpath(p, base);
    if (!isInsideRoot(real, realRoot) && !realSys.some((s) => isInsideRoot(real, s))) escaped.add(real);
  }
  return { ok: escaped.size === 0, escaped: [...escaped] };
}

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

export function parseMakeDeps(out: string): string[] {
  const flat = out.replace(/\\\r?\n/g, " ");
  let colon = -1;
  for (let i = 0; i < flat.length; i++) { if (flat[i] === "\\") i++; else if (flat[i] === ":" && (i + 1 === flat.length || /\s/.test(flat[i + 1]!))) { colon = i; break; } }
  const rhs = colon >= 0 ? flat.slice(colon + 1) : flat, deps: string[] = [];
  let cur = "";
  for (let i = 0; i < rhs.length; ) {
    const c = rhs[i]!;
    if (c === "\\") {
      let bs = 0; while (rhs[i + bs] === "\\") bs++;
      const after = rhs[i + bs];
      if (after === " " || after === "#" || after === "\t") { cur += "\\".repeat(Math.floor(bs / 2)) + (bs % 2 === 1 ? after : ""); i += bs + (bs % 2); }
      else { cur += "\\".repeat(bs); i += bs; }
    } else if (c === "$" && rhs[i + 1] === "$") { cur += "$"; i += 2; }
    else if (/\s/.test(c)) { if (cur) deps.push(cur); cur = ""; i++; }
    else { cur += c; i++; }
  }
  if (cur) deps.push(cur);
  return deps.slice(1);
}

interface AstNode { id?: string; kind?: string; name?: string; tagUsed?: string; completeDefinition?: boolean; isImplicit?: boolean; parentDeclContextId?: string; referencedMemberDecl?: string; loc?: AstLoc; range?: { begin?: AstLoc; end?: AstLoc }; value?: string | number; referencedDecl?: { id?: string; name?: string; kind?: string }; inner?: AstNode[]; }
interface AstLoc { file?: string; line?: number; expansionLoc?: AstLoc; spellingLoc?: AstLoc; includedFrom?: unknown; }

function alignFromAttr(attr: AstNode): number | null {
  const stack = [...(attr.inner ?? [])];
  while (stack.length) { const n = stack.shift()!; if (n.value !== undefined && /^\d+$/.test(String(n.value))) return Number(n.value); stack.push(...(n.inner ?? [])); }
  return null;
}
function maxAlignFromNodes(nodes: readonly AstNode[] | undefined): number | null {
  let best: number | null = null;
  for (const c of nodes ?? []) if (c.kind === "AlignedAttr") { const v = alignFromAttr(c); if (v !== null && (best === null || v > best)) best = v; }
  return best;
}
function calleeFromExpr(n: AstNode | undefined): { name: string; id?: string } | null {
  for (let cur = n, d = 0; cur && d < 16; d++, cur = cur.inner?.[0]) {
    if (cur.kind === "MemberExpr") { const name = cur.name || cur.referencedDecl?.name; return name ? { name, id: cur.referencedMemberDecl || cur.referencedDecl?.id } : null; }
    if (cur.kind === "DeclRefExpr") { const name = cur.referencedDecl?.name || cur.name; return name ? { name, id: cur.referencedDecl?.id } : null; }
    if (cur.kind === "UnresolvedLookupExpr" && cur.name) return { name: cur.name };
  }
  return null;
}

const MAX_AST_NODES = 250_000;

function stripJsonObjField(src: string, key: string): string {
  const needle = `"${key}"`;
  let out = "", pos = 0;
  for (;;) {
    const idx = src.indexOf(needle, pos), brace = idx === -1 ? -1 : src.indexOf("{", idx + needle.length);
    if (brace === -1) return out + src.slice(pos);
    out += src.slice(pos, idx);
    let d = 0, inS = false, esc = false, j = brace;
    for (; j < src.length; j++) {
      const ch = src.charCodeAt(j);
      if (inS) { if (esc) esc = false; else if (ch === 92) esc = true; else if (ch === 34) inS = false; }
      else if (ch === 34) inS = true; else if (ch === 123) d++; else if (ch === 125 && --d === 0) { j++; break; }
    }
    pos = j;
  }
}

export function createAstStreamFilter(projectRoot: string, baseDir: string, maxKeptBytes: number) {
  const realRoot = safeRealpath(projectRoot), keptInner: AstNode[] = [], HEAD_LIMIT = 4096, STR_CAP = 4096;
  let depth = 0, inStr = false, esc = false, inTopInner = false, sawRoot = false, rootClosed = false;
  let inDecl = false, decided = false, keep = false, keptBytes = 0, parseErr = false, headChunks: Buffer[] = [], headBytes = 0, declChunks: Buffer[] = [];
  // Clang's JSONNodeDumper keeps one LastLocFilename for the whole stream (DFS order, "includedFrom" sub-objects excluded); curFile mirrors it byte-by-byte.
  let curFile = "", declStartFile = "";
  // Key tags: 0 = other, 1 = "file", 2 = "includedFrom" (no per-key string allocation in the hot loop).
  let trackStr = false, strIsFileValue = false, strHasEsc = false, strLen = 0, lastKey = 0, pendingKey = 0, expectVal = false, incStart = -1, lastRawFile = "";
  const strBuf = Buffer.allocUnsafe(STR_CAP);
  const realCache = new Map<string, string>(); // realpath per distinct header path: avoids a syscall per "file" value
  const realOf = (f: string) => { let r = realCache.get(f); if (r === undefined) { r = safeRealpath(f, baseDir); realCache.set(f, r); } return r; };
  const isPseudoFile = (f: string) => f.startsWith("<") && f.endsWith(">");
  // Header-only decision; `fallbackFile` is curFile as it stood when this decl began. Must not mutate curFile.
  const decideHeader = (headStr: string, fallbackFile: string): boolean => {
    const files: string[] = [], cut = headStr.indexOf('"inner"'), hdr = cut >= 0 ? headStr.slice(0, cut) : headStr; // child "file"s must not steer the decl's own file
    for (const m of stripJsonObjField(hdr, "includedFrom").matchAll(/"file"\s*:\s*"((?:[^"\\]|\\.)*)"/g)) {
      try { const f = JSON.parse(`"${m[1]!}"`) as string; if (!isPseudoFile(f)) files.push(f); } catch { /* ignore */ }
    }
    return files.length > 0 ? files.some((f) => isInsideRoot(realOf(f), realRoot)) : Boolean(fallbackFile) && isInsideRoot(fallbackFile, realRoot);
  };
  const closeString = () => {
    if (strIsFileValue) {
      if (incStart < 0 && strLen <= STR_CAP) {
        try { const raw = strHasEsc ? JSON.parse(`"${strBuf.toString("utf8", 0, strLen)}"`) as string : strBuf.toString("utf8", 0, strLen); if (raw !== lastRawFile) { lastRawFile = raw; if (!isPseudoFile(raw)) curFile = realOf(raw); } } catch { /* ignore */ }
      }
      expectVal = false;
    } else if (trackStr && !expectVal) lastKey = strLen === 4 && strBuf[0] === 102 && strBuf[1] === 105 && strBuf[2] === 108 && strBuf[3] === 101 ? 1
      : strLen === 12 && strBuf[0] === 105 && strBuf[11] === 109 && strBuf.latin1Slice(0, 12) === "includedFrom" ? 2 : 0;
  };
  const appendHead = (slice: Buffer): boolean => {
    headChunks.push(slice); headBytes += slice.length;
    if (headBytes >= HEAD_LIMIT || (headBytes >= 24 && slice.includes(0x5b))) {
      // Decide only on the first HEAD_LIMIT bytes so the result never depends on pipe chunk size.
      const hs = Buffer.concat(headChunks).subarray(0, HEAD_LIMIT).toString("utf8");
      if (headBytes >= HEAD_LIMIT || hs.includes('"inner"')) {
        decided = true; keep = decideHeader(hs, declStartFile);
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
      if (inStr) {
        if (esc) esc = false; else if (b === 92) { esc = true; strHasEsc = true; } else if (b === 34) { inStr = false; if (trackStr) closeString(); continue; }
        if (trackStr) { if (strIsFileValue ? strLen < STR_CAP : strLen < 12) strBuf[strLen++] = b; else strLen = strIsFileValue ? STR_CAP + 1 : 13; }
        continue;
      }
      if (b === 34) {
        inStr = true; strLen = 0; strHasEsc = false; trackStr = depth >= 2 && (!expectVal || pendingKey === 1); strIsFileValue = trackStr && expectVal;
        continue;
      }
      if (b === 58) { if (depth >= 2) { pendingKey = lastKey; expectVal = true; } continue; }
      if (b === 44) { expectVal = false; continue; }
      if (b === 91 || b === 93) { expectVal = false; if (depth === 1) inTopInner = b === 91; continue; }
      if (b === 123) {
        const incObj = expectVal && pendingKey === 2; expectVal = false;
        if (++depth === 1) sawRoot = true;
        else if (depth === 2 && inTopInner) { inDecl = true; decided = false; keep = false; headChunks = []; headBytes = 0; declChunks = []; segStart = i; declStartFile = curFile; }
        if (incObj && incStart < 0) incStart = depth;
      } else if (b === 125) {
        expectVal = false;
        if (depth === incStart) incStart = -1;
        if (depth === 2 && inDecl) {
          if (!flushSeg(i + 1)) return false;
          if (!decided) { keep = decideHeader(Buffer.concat(headChunks).toString("utf8"), declStartFile); if (keep) { keptBytes += headBytes; if (keptBytes > maxKeptBytes) return false; declChunks = headChunks; } }
          if (keep) { try { keptInner.push(JSON.parse(Buffer.concat(declChunks).toString("utf8")) as AstNode); } catch { parseErr = true; } }
          inDecl = false; decided = false; keep = false; headChunks = []; headBytes = 0; declChunks = []; segStart = -1;
        }
        if (--depth === 0 && sawRoot) rootClosed = true;
      }
    }
    return inDecl ? flushSeg(buf.length) : true;
  };
  return { onChunk, finish: (): { ok: boolean; ast: AstNode } => ({ ok: sawRoot && rootClosed && !parseErr && depth === 0, ast: { kind: "TranslationUnitDecl", inner: keptInner } }) };
}

export function extractFromAst(ast: AstNode, mainFile: string, baseDir: string = process.cwd(), maxNodes = MAX_AST_NODES, projectRoot?: string) {
  const records: ExtractedRecord[] = [], header_records: Array<ExtractedRecord & { file: string }> = [];
  const functions: Array<{ name: string; line: number | null }> = [], header_functions: Array<{ name: string; line: number | null; file: string }> = [];
  const rawCalls: Array<{ caller: string; calleeName: string; calleeId?: string }> = [];
  const recNameById = new Map<string, string>(), declNameById = new Map<string, string>(), recordStack: string[] = [], callerStack: string[] = [];
  const absMain = safeRealpath(mainFile, baseDir), realRoot = projectRoot ? safeRealpath(projectRoot) : null;
  let curFile = "", curLine: number | null = null, visited = 0;
  const isMainFile = (f: string | undefined) => Boolean(f) && (f === mainFile || safeRealpath(f!, baseDir) === absMain);
  const relProjectFile = (f: string | undefined): string | null => {
    if (!realRoot || !f) return null;
    const real = safeRealpath(f, baseDir);
    if (!isInsideRoot(real, realRoot)) return null;
    const rel = relative(realRoot, real).replace(/\\/g, "/");
    return rel && !rel.startsWith("..") && !isAbsolute(rel) ? rel : null;
  };
  const track = (loc: AstLoc | undefined, rangeBegin?: AstLoc) => {
    const candidates = [loc?.expansionLoc, loc, loc?.spellingLoc, rangeBegin?.expansionLoc, rangeBegin, rangeBegin?.spellingLoc];
    for (const c of candidates) if (c?.file !== undefined) { curFile = c.file; break; }
    for (const c of candidates) if (c?.line !== undefined) { curLine = c.line; break; }
    const inMain = candidates.some((c) => isMainFile(c?.file)) || isMainFile(curFile);
    return { inMain, projRel: inMain ? null : (candidates.map((c) => relProjectFile(c?.file)).find(Boolean) ?? relProjectFile(curFile)) };
  };
  const stack: Array<{ n: AstNode; exitRec?: boolean; exitCaller?: boolean }> = [{ n: ast }];
  while (stack.length > 0 && visited < maxNodes) {
    const top = stack.pop()!;
    if (top.exitCaller) { callerStack.pop(); continue; }
    if (top.exitRec) { recordStack.pop(); continue; }
    visited++;
    const n = top.n, { inMain, projRel } = track(n.loc, n.range?.begin);
    let pushedRec = false, pushedCaller = false;
    if (n.kind === "CXXRecordDecl" && n.name && !n.isImplicit) {
      if (n.id) recNameById.set(n.id, recordStack.length > 0 ? `${recordStack.join("::")}::${n.name}` : n.name);
      if (n.completeDefinition && (inMain || projRel)) {
        const recAlign = maxAlignFromNodes(n.inner), fields: ExtractedField[] = (n.inner ?? []).filter((c) => c.kind === "FieldDecl").map((c) => ({ name: c.name ?? "", alignas: maxAlignFromNodes(c.inner) }));
        const all = [recAlign, ...fields.map((f) => f.alignas)].filter((x): x is number => x !== null);
        const rec: ExtractedRecord = { name: n.name, kind: (n.tagUsed as ExtractedRecord["kind"]) ?? "struct", line: curLine, alignas: recAlign, effective_alignas: all.length ? Math.max(...all) : null, fields };
        if (inMain) records.push(rec); else if (projRel) header_records.push({ ...rec, file: projRel });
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
    if (n.inner) for (let i = n.inner.length - 1; i >= 0; i--) stack.push({ n: n.inner[i]! });
  }
  const calls: Array<{ caller: string; callee: string; exact?: boolean }> = [], seenCalls = new Set<string>();
  for (const rc of rawCalls) {
    const resolved = rc.calleeId ? declNameById.get(rc.calleeId) : undefined, callee = resolved ?? rc.calleeName, exact = Boolean(resolved);
    const k = `${rc.caller}\0${callee}\0${exact ? 1 : 0}`;
    if (!seenCalls.has(k)) { seenCalls.add(k); calls.push({ caller: rc.caller, callee, exact }); }
  }
  return { records, header_records, functions, header_functions, calls, truncated: stack.length > 0 };
}

export function checkCacheLines(records: readonly ExtractedRecord[], targets: CacheLineTargets = CACHE_LINE_TARGETS): CacheLineWarning[] {
  const out: CacheLineWarning[] = [];
  for (const r of records) {
    if (r.effective_alignas === null) continue;
    for (const [target, line] of Object.entries(targets)) if (r.effective_alignas < line) out.push({ record: r.name, target, cache_line_bytes: line, alignas: r.effective_alignas, flag: `CACHE_LINE_UNDERALIGNED_${r.effective_alignas}_LT_${line}`, risk: "abi_break" });
  }
  return out;
}

export async function extractWithClang(opts: ExtractOptions): Promise<ClangExtraction> {
  const clang = opts.clang ?? "clang++", baseDir = opts.cwd ?? process.cwd(), projectRoot = resolve(opts.projectRoot ?? baseDir), timeout = opts.timeoutMs ?? DEFAULT_SUBPROCESS_TIMEOUT_MS;
  const failClosed = (diagnostics: string, exit_code: number | null = null, clang_version = ""): ClangExtraction => ({
    ok: false, isolation_tier: "HOST_CONFINED", clang_version, exit_code, diagnostics, transitive_headers: [], negative_dep_probes: [],
    records: [], functions: [], calls: [], cache_line_warnings: [], precision_tier: "LEXICAL_CANDIDATE",
  });
  if (!isAllowedClangBinary(clang)) return failClosed(`DISALLOWED_COMPILER_BINARY: ${clang}`);
  if (!confineResolvedPaths([opts.file], projectRoot, [], baseDir).ok) return failClosed("UNSAFE_INCLUDE_OR_EMBED: source file escapes projectRoot");
  const file = safeRealpath(opts.file, baseDir), meta = await getClangMeta(clang);
  const sysroots = opts.allowedSysroots ?? [...DEFAULT_ALLOWED_SYSROOTS, ...meta.sysroots];
  const common = [`-std=${opts.std ?? "c++23"}`, ...(opts.includeDirs ?? []).map((d) => `-I${d}`), ...(opts.defines ?? []).map((d) => `-D${d}`)];
  const run = (extra: string[]) => spawnIsolatedGroup(clang, [...common, ...extra, file], { cwd: baseDir, timeoutMs: timeout, maxOutputBytes: MAX_SUBPROCESS_BUFFER_BYTES });

  const pre = await run(["-M", "-MG", "-H"]);
  if (pre.errorCode || pre.timedOut || pre.stdoutTruncated || pre.stderrTruncated) return failClosed(pre.stdoutTruncated || pre.stderrTruncated ? "M_OUTPUT_TRUNCATED" : (pre.errorCode ?? "M_TIMEOUT"), pre.exitCode, meta.version);
  const hPaths = [...pre.stderr.matchAll(/^\.+\s+(.+)$/gm)].map((m) => m[1]!.trim());
  const missAbs = [...pre.stderr.matchAll(/^(?:(.+?):\d+:\d+:\s+)?fatal error:\s*'([^']+)'\s*file not found/gm)].map((m) => { const incDir = m[1] ? dirname(safeRealpath(m[1], baseDir)) : dirname(file); return isAbsolute(m[2]!) ? m[2]! : `${incDir}/${m[2]!}`; });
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

  let records: ExtractedRecord[] = [], header_records: Array<ExtractedRecord & { file: string }> = [], functions: Array<{ name: string; line: number | null }> = [], header_functions: Array<{ name: string; line: number | null; file: string }> = [], calls: Array<{ caller: string; callee: string; exact?: boolean }> = [], parsed = false, astTruncated = false;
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
    transitive_headers: mmDeps, dep_files: neg.stderr.includes("[-Wdate-time]") ? undefined : depFiles, negative_dep_probes: negativeProbes,
    records, header_records, functions, header_functions, calls, cache_line_warnings: checkCacheLines([...records, ...header_records], opts.targets),
    precision_tier: ok ? "COMPILER_EXACT" : "LEXICAL_CANDIDATE",
  };
}

export interface HostAbiProbeResult { ok: boolean; target_triple: string; pointer_bytes: number; long_bytes: number; cplusplus: string; byte_order: string; records: ExtractedRecord[]; cache_line_warnings: CacheLineWarning[]; alignas128_clean: boolean; }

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
