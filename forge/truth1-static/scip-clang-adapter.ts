/**
 * scip-clang adapter + real local clang++ ABI/AST extractor (Truth 1).
 *
 * - PCH-disabled compile_commands.json preset.
 * - Explicit fail-closed `SCIP_CLANG_NOT_INSTALLED` when scip-clang is absent: lexical edges are
 *   never promoted to COMPILER_EXACT.
 * - clang++ -MM / -Xclang -ast-dump=json extraction with cache-line (alignas) verification.
 */
import { accessSync, constants, existsSync, mkdirSync, readFileSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { basename, delimiter, isAbsolute, join, relative, resolve } from "node:path";
import type { IsolationTier, PrecisionTier } from "../../packages/overlay/src/types.ts";
import { spawnIsolatedGroup } from "../../packages/shared/src/proc.ts";
import { parseClangNegativeDepProbes, tokenizeResponseFile } from "./closure-hash.ts";

// ---------------------------------------------------------------------------
// PCH-disabled compile_commands.json preset
// ---------------------------------------------------------------------------

export interface CompileCommand {
  directory: string;
  file: string;
  arguments?: string[];
  command?: string;
  output?: string;
}

export interface PchStripOptions {
  projectRoot: string;
  /** Map of PCH artifact path (as written in argv) -> source header to force-include in its place. */
  pchSourceHeaders?: Readonly<Record<string, string>>;
}

export interface PchStripReport {
  entries: number;
  removed_flags: string[];
  replaced_pch_with_header: string[];
  header_order_preserved: boolean;
  directory_is_project_root: boolean;
  problems: string[];
}

const PATH_VALUE_FLAGS = new Set(["-I", "-isystem", "-iquote", "-idirafter", "-include", "-imacros", "-isysroot", "--sysroot", "-o"]);
const ORDER_FLAGS = ["-I", "-isystem", "-iquote", "-idirafter", "-include", "-imacros"];

function argvOf(e: CompileCommand): string[] {
  if (e.arguments) return [...e.arguments];
  return e.command ? tokenizeResponseFile(e.command) : [];
}

/** Ordered list of header-search-affecting flags (flag+value joined), used to verify order preservation. */
export function headerOrderSignature(args: readonly string[]): string[] {
  const sig: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    const flag = ORDER_FLAGS.find((f) => a === f);
    if (flag) {
      sig.push(`${flag} ${args[++i] ?? ""}`);
      continue;
    }
    const joined = ORDER_FLAGS.find((f) => a.startsWith(f) && a.length > f.length && !a.startsWith("-include-"));
    if (joined) sig.push(`${joined} ${a.slice(joined.length)}`);
  }
  return sig;
}

function absolutize(p: string, dir: string): string {
  return isAbsolute(p) ? p : resolve(dir, p);
}

function lookupPchHeader(
  map: Readonly<Record<string, string>> | undefined,
  key: string,
): string | undefined {
  if (!map || !Object.hasOwn(map, key)) return undefined;
  return map[key];
}

/** Compute expected header order independently from original argv before stripping PCH. */
function computePreStripExpectedOrder(
  args: readonly string[],
  origDir: string,
  pchSourceHeaders: Readonly<Record<string, string>> | undefined,
): string[] {
  const expected: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === "-include-pch" || a.startsWith("-include-pch=")) {
      const val = a === "-include-pch" ? (args[++i] ?? "") : a.slice("-include-pch=".length);
      const header = lookupPchHeader(pchSourceHeaders, val);
      if (header) expected.push(`-include ${absolutize(header, origDir)}`);
      continue;
    }
    if (a === "-Xclang" && args[i + 1] === "-include-pch") {
      i += 2;
      if (args[i] === "-Xclang") i++;
      const val = args[i] ?? "";
      const header = lookupPchHeader(pchSourceHeaders, val);
      if (header) expected.push(`-include ${absolutize(header, origDir)}`);
      continue;
    }
    if (a === "-include" || (a.startsWith("-include") && a.length > "-include".length && !a.startsWith("-include-"))) {
      const val = a === "-include" ? (args[++i] ?? "") : a.slice("-include".length);
      if (/\.(pch|gch)$/.test(val)) {
        const header = lookupPchHeader(pchSourceHeaders, val);
        if (header) expected.push(`-include ${absolutize(header, origDir)}`);
      } else {
        expected.push(`-include ${absolutize(val, origDir)}`);
      }
      continue;
    }
    const flag = ORDER_FLAGS.find((f) => a === f);
    if (flag) {
      expected.push(`${flag} ${absolutize(args[++i] ?? "", origDir)}`);
      continue;
    }
    const joined = ORDER_FLAGS.find((f) => a.startsWith(f) && a.length > f.length && !a.startsWith("-include-"));
    if (joined) {
      expected.push(`${joined} ${absolutize(a.slice(joined.length), origDir)}`);
    }
  }
  return expected;
}

export function stripPch(
  entries: readonly CompileCommand[],
  opts: PchStripOptions,
): { entries: CompileCommand[]; report: PchStripReport } {
  const projectRoot = resolve(opts.projectRoot);
  const removed = new Set<string>();
  const replaced: string[] = [];
  const problems: string[] = [];
  let orderOk = true;
  const outEntries: CompileCommand[] = [];

  for (const e of entries) {
    const origDir = absolutize(e.directory, projectRoot);
    const origFileAbs = absolutize(e.file, origDir);
    const realProjectRoot = existsSync(projectRoot) ? realpathSync(projectRoot) : projectRoot;
    const rawQueue = [...argvOf(e)];
    const args: string[] = [];
    let rspExpansions = 0;
    const MAX_RSP_EXPANSIONS = 8;
    const MAX_RSP_BYTES = 64 * 1024;
    // Expand & confine all @response-files BEFORE header-order computation and unsafe-flag filtering,
    // so NO unexpanded @file (or symlink escape) can ever smuggle -fplugin/-fpass-plugin/-B past stripPch!
    for (let q = 0; q < rawQueue.length; q++) {
      const tok = rawQueue[q]!;
      if (tok.startsWith("@") && tok.length > 1) {
        const rspAbs = absolutize(tok.slice(1), origDir);
        const relRsp = relative(projectRoot, rspAbs);
        if (relRsp.startsWith("..") || isAbsolute(relRsp)) {
          removed.add("@rsp");
          problems.push(`UNSAFE_RESPONSE_FILE rejected for ${e.file}: ${tok}`);
          continue;
        }
        if (!existsSync(rspAbs)) {
          removed.add("@rsp");
          problems.push(`UNSAFE_RESPONSE_FILE_UNREADABLE rejected for ${e.file}: ${tok}`);
          continue;
        }
        let realRsp: string;
        let expandedTokens: string[];
        try {
          realRsp = realpathSync(rspAbs);
          const relReal = relative(realProjectRoot, realRsp);
          if (relReal.startsWith("..") || isAbsolute(relReal)) {
            removed.add("@rsp");
            problems.push(`UNSAFE_RESPONSE_FILE_SYMLINK_ESCAPE rejected for ${e.file}: ${tok}`);
            continue;
          }
          const st = statSync(realRsp);
          if (!st.isFile() || st.size > MAX_RSP_BYTES || rspExpansions >= MAX_RSP_EXPANSIONS) {
            removed.add("@rsp");
            problems.push(`UNSAFE_RESPONSE_FILE_LIMIT rejected for ${e.file}: ${tok}`);
            continue;
          }
          expandedTokens = tokenizeResponseFile(readFileSync(realRsp, "utf8"));
        } catch {
          removed.add("@rsp");
          problems.push(`UNSAFE_RESPONSE_FILE_UNREADABLE rejected for ${e.file}: ${tok}`);
          continue;
        }
        rspExpansions++;
        rawQueue.splice(q + 1, 0, ...expandedTokens);
        continue;
      }
      args.push(tok);
    }
    const expected = computePreStripExpectedOrder(args, origDir, opts.pchSourceHeaders);
    const out: string[] = [];

    for (let i = 0; i < args.length; i++) {
      const a = args[i]!;
      // Reject code-execution & untrusted-search compiler flags from untrusted compile_commands.json (W3-C V-01 / S17-05)
      const nextArg = args[i + 1] ?? "";
      const isUnsafeXclang =
        a === "-Xclang" &&
        (nextArg === "-load" ||
          nextArg === "-plugin" ||
          nextArg === "-add-plugin" ||
          nextArg === "-fplugin" ||
          nextArg.startsWith("-fplugin=") ||
          nextArg === "-fpass-plugin" ||
          nextArg.startsWith("-fpass-plugin=") ||
          nextArg.startsWith("-plugin-arg-"));
      if (
        a === "-fplugin" ||
        a.startsWith("-fplugin=") ||
        a === "-fpass-plugin" ||
        a.startsWith("-fpass-plugin=") ||
        a === "--config" ||
        a.startsWith("--config=") ||
        a === "-B" ||
        (a.startsWith("-B") && a.length > 2) ||
        isUnsafeXclang
      ) {
        removed.add(a);
        problems.push(`UNSAFE_COMPILER_FLAG rejected for ${e.file}: ${a}${isUnsafeXclang ? ` ${nextArg}` : ""}`);
        if (a === "-fplugin" || a === "-fpass-plugin" || a === "--config" || a === "-B") i++;
        else if (isUnsafeXclang) {
          // Consume -Xclang <subflag> and its value if -load/-plugin/-add-plugin takes a separate argument
          i += nextArg.includes("=") ? 1 : 2;
        }
        continue;
      }
      if (a === "-include-pch" || a.startsWith("-include-pch=")) {
        const val = a === "-include-pch" ? (args[++i] ?? "") : a.slice("-include-pch=".length);
        removed.add("-include-pch");
        const header = lookupPchHeader(opts.pchSourceHeaders, val);
        if (header) {
          out.push("-include", absolutize(header, origDir));
          replaced.push(val);
        }
        continue;
      }
      if (a === "-Winvalid-pch" || a === "-fpch-preprocess" || a === "-fpch-instantiate-templates" || a === "-fpch-codegen" || a === "-fpch-debuginfo") {
        removed.add(a);
        continue;
      }
      if (a === "-x" && (args[i + 1] === "c++-header" || args[i + 1] === "c-header")) {
        removed.add(`-x ${args[i + 1]}`);
        i++;
        continue;
      }
      if (a === "-xc++-header" || a === "-xc-header") {
        removed.add(a);
        continue;
      }
      if (a === "-Xclang" && (args[i + 1] === "-emit-pch" || args[i + 1] === "-include-pch")) {
        const sub = args[i + 1]!;
        removed.add(`-Xclang ${sub}`);
        if (sub === "-include-pch") {
          i += 2;
          if (args[i] === "-Xclang") i++;
          const val = args[i] ?? "";
          const header = lookupPchHeader(opts.pchSourceHeaders, val);
          if (header) {
            out.push("-include", absolutize(header, origDir));
            replaced.push(val);
          }
        } else {
          i += 1;
        }
        continue;
      }
      if (a === "-emit-pch") {
        removed.add(a);
        continue;
      }
      if (a === "-include" && /\.(pch|gch)$/.test(args[i + 1] ?? "")) {
        removed.add("-include *.pch");
        const val = args[++i]!;
        const header = lookupPchHeader(opts.pchSourceHeaders, val);
        if (header) {
          out.push("-include", absolutize(header, origDir));
          replaced.push(val);
        }
        continue;
      }
      // Joined `-include<path>` / `-imacros<path>` (including joined `-include*.pch`)
      if (a.startsWith("-include") && a.length > "-include".length && !a.startsWith("-include-")) {
        const val = a.slice("-include".length);
        if (/\.(pch|gch)$/.test(val)) {
          removed.add("-include *.pch");
          const header = lookupPchHeader(opts.pchSourceHeaders, val);
          if (header) {
            out.push("-include", absolutize(header, origDir));
            replaced.push(val);
          }
        } else {
          out.push("-include", absolutize(val, origDir));
        }
        continue;
      }
      if (a.startsWith("-imacros") && a.length > "-imacros".length) {
        out.push("-imacros", absolutize(a.slice("-imacros".length), origDir));
        continue;
      }
      if (a.startsWith("--sysroot=")) {
        out.push(`--sysroot=${absolutize(a.slice("--sysroot=".length), origDir)}`);
        continue;
      }
      if (PATH_VALUE_FLAGS.has(a)) {
        const v = args[++i] ?? "";
        out.push(a, absolutize(v, origDir));
        continue;
      }
      const joined = ["-I", "-isystem", "-iquote", "-idirafter"].find((f) => a.startsWith(f) && a.length > f.length);
      if (joined) {
        out.push(joined, absolutize(a.slice(joined.length), origDir));
        continue;
      }
      // Rebase relative source file argument matching entry.file or trailing relative C/C++ source path
      if (i > 0 && !a.startsWith("-") && (a === e.file || absolutize(a, origDir) === origFileAbs)) {
        out.push(origFileAbs);
        continue;
      }
      out.push(a);
    }

    const actual = headerOrderSignature(out);
    if (actual.length !== expected.length || actual.some((s, idx) => s !== expected[idx])) {
      orderOk = false;
      problems.push(`header order changed for ${e.file}`);
    }
    const { command: _drop, ...rest } = e;
    outEntries.push({ ...rest, directory: projectRoot, file: origFileAbs, arguments: out });
  }

  return {
    entries: outEntries,
    report: {
      entries: outEntries.length,
      removed_flags: [...removed].sort(),
      replaced_pch_with_header: replaced,
      header_order_preserved: orderOk,
      directory_is_project_root: outEntries.every((x) => x.directory === projectRoot),
      problems,
    },
  };
}

/** Write the PCH-disabled preset to `<outDir>/compile_commands.json`. Fails closed on order drift. */
export function writePchDisabledCompileCommands(
  entries: readonly CompileCommand[],
  opts: PchStripOptions & { outDir: string },
): { path: string; report: PchStripReport } {
  const { entries: stripped, report } = stripPch(entries, opts);
  if (!report.header_order_preserved) {
    throw new Error(`PCH strip failed closed: ${report.problems.join("; ")}`);
  }
  mkdirSync(opts.outDir, { recursive: true });
  const path = join(opts.outDir, "compile_commands.json");
  writeFileSync(path, JSON.stringify(stripped, null, 2) + "\n");
  return { path, report };
}

// ---------------------------------------------------------------------------
// scip-clang detection (fail closed)
// ---------------------------------------------------------------------------

export type ScipClangStatus =
  | { status: "SCIP_CLANG_AVAILABLE"; binary: string; precision_tier: "COMPILER_EXACT" }
  | { status: "SCIP_CLANG_NOT_INSTALLED"; binary: null; precision_tier: "LEXICAL_CANDIDATE" };

export function detectScipClang(searchPath: string = process.env.PATH ?? ""): ScipClangStatus {
  for (const dir of searchPath.split(delimiter)) {
    if (!dir) continue;
    const candidate = join(dir, "scip-clang");
    try {
      if (existsSync(candidate) && statSync(candidate).isFile()) {
        accessSync(candidate, constants.X_OK);
        return { status: "SCIP_CLANG_AVAILABLE", binary: candidate, precision_tier: "COMPILER_EXACT" };
      }
    } catch {
      /* ignore non-executable or inaccessible */
    }
  }
  return { status: "SCIP_CLANG_NOT_INSTALLED", binary: null, precision_tier: "LEXICAL_CANDIDATE" };
}

export interface ScipRunResult {
  status: "SCIP_CLANG_NOT_INSTALLED" | "SCIP_CLANG_OK" | "SCIP_CLANG_FAILED";
  precision_tier: PrecisionTier;
  index_path?: string;
  detail?: string;
}

const DEFAULT_SUBPROCESS_TIMEOUT_MS = 15_000;
const MAX_SUBPROCESS_BUFFER_BYTES = 16 * 1024 * 1024; // 16 MiB cap (never 1 GiB)

/** Run scip-clang from the project root in an isolated process group. Never reports COMPILER_EXACT unless exit 0. */
export async function runScipClang(
  projectRoot: string,
  compdbPath: string,
  searchPath?: string,
  timeoutMs = DEFAULT_SUBPROCESS_TIMEOUT_MS,
): Promise<ScipRunResult> {
  const det = detectScipClang(searchPath);
  if (det.status === "SCIP_CLANG_NOT_INSTALLED") {
    return { status: "SCIP_CLANG_NOT_INSTALLED", precision_tier: "LEXICAL_CANDIDATE", detail: "scip-clang binary not found on PATH" };
  }
  const root = resolve(projectRoot);
  const indexPath = join(root, "index.scip");
  const r = await spawnIsolatedGroup(det.binary, [`--compdb-path=${compdbPath}`, `--index-output-path=${indexPath}`], {
    cwd: root,
    timeoutMs,
    maxOutputBytes: MAX_SUBPROCESS_BUFFER_BYTES,
  });
  if (r.errorCode || r.timedOut || r.exitCode !== 0) {
    const detail = (r.stderr || r.errorCode || (r.timedOut ? "TIMEOUT" : `exit ${r.exitCode}`)).slice(0, 500);
    return { status: "SCIP_CLANG_FAILED", precision_tier: "LEXICAL_CANDIDATE", detail };
  }
  return { status: "SCIP_CLANG_OK", precision_tier: "COMPILER_EXACT", index_path: indexPath };
}

// ---------------------------------------------------------------------------
// Lexical quarantine
// ---------------------------------------------------------------------------

export interface EdgeLike {
  from: string;
  to: string;
  precision_tier?: PrecisionTier;
  [k: string]: unknown;
}

/** Any edge produced without a compiler (tree-sitter, regex, ...) is forced to LEXICAL_CANDIDATE. */
export function quarantineLexicalEdges<T extends EdgeLike>(edges: readonly T[]): Array<T & { precision_tier: "LEXICAL_CANDIDATE" }> {
  return edges.map((e) => ({ ...e, precision_tier: "LEXICAL_CANDIDATE" as const }));
}

// ---------------------------------------------------------------------------
// Real clang++ ABI / AST extractor
// ---------------------------------------------------------------------------

export const CACHE_LINE_TARGETS = { M4: 128, GB10: 64 } as const;
export type CacheLineTargets = Record<string, number>;

export interface ExtractedField {
  name: string;
  alignas: number | null;
}

export interface ExtractedRecord {
  name: string;
  kind: "struct" | "class" | "union";
  line: number | null;
  alignas: number | null;
  /** Max of the record's own alignas and its fields' alignas; null when nothing explicit. */
  effective_alignas: number | null;
  fields: ExtractedField[];
}

export interface CacheLineWarning {
  record: string;
  target: string;
  cache_line_bytes: number;
  alignas: number;
  flag: string;
  risk: "abi_break";
}

export interface ClangExtraction {
  ok: boolean;
  isolation_tier: IsolationTier;
  clang_version: string;
  exit_code: number | null;
  diagnostics: string;
  transitive_headers: string[];
  negative_dep_probes: string[];
  records: ExtractedRecord[];
  functions: Array<{ name: string; line: number | null }>;
  cache_line_warnings: CacheLineWarning[];
  /** COMPILER_EXACT only when clang parsed the TU cleanly; otherwise the output is a candidate. */
  precision_tier: "COMPILER_EXACT" | "LEXICAL_CANDIDATE";
}

export interface ExtractOptions {
  file: string;
  std?: string;
  includeDirs?: readonly string[];
  defines?: readonly string[];
  clang?: string;
  cwd?: string;
  projectRoot?: string;
  timeoutMs?: number;
  targets?: CacheLineTargets;
}

const ALLOWED_CLANG_BASENAME = /^clang(\+\+)?(-(1[6-9]|2[0-9]))?$/;
const TRUSTED_CLANG_DIRS = [
  "/usr/bin/",
  "/usr/local/bin/",
  "/opt/homebrew/bin/",
  "/opt/homebrew/opt/llvm/bin/",
  "/Library/Developer/CommandLineTools/usr/bin/",
  "/Applications/Xcode.app/",
  "/usr/lib/llvm-",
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

/** Reject absolute-path `#include "/..."` or `#embed` directives escaping `projectRoot`. */
export function hasUnsafeHostPathDirective(source: string, projectRoot: string): string | null {
  const absRoot = resolve(projectRoot);
  const re = /^\s*#\s*(?:include|include_next|import|embed)\s*["<]([^">]+)[">]/gm;
  let m: RegExpExecArray | null;
  while ((m = re.exec(source)) !== null) {
    const target = m[1]!;
    if (isAbsolute(target)) {
      const resolved = resolve(target);
      if (resolved !== absRoot && !resolved.startsWith(absRoot + "/")) {
        return `UNSAFE_INCLUDE_OR_EMBED: ${target}`;
      }
    }
    if (/^\s*#\s*embed\b/.test(m[0])) {
      const resolved = resolve(absRoot, target);
      if (resolved !== absRoot && !resolved.startsWith(absRoot + "/")) {
        return `UNSAFE_INCLUDE_OR_EMBED: ${target}`;
      }
    }
  }
  return null;
}

/** Parse `clang++ -MM` output (`a.o: a.cpp b.h \`) into the dependency list (excluding the TU itself). */
export function parseMakeDeps(out: string): string[] {
  const flat = out.replace(/\\\r?\n/g, " ");
  const idx = flat.indexOf(": ");
  const rhs = idx >= 0 ? flat.slice(idx + 2) : flat;
  const deps: string[] = [];
  let cur = "";
  for (let i = 0; i < rhs.length; i++) {
    const c = rhs[i]!;
    if (c === "\\" && rhs[i + 1] === " ") {
      cur += " ";
      i++;
    } else if (/\s/.test(c)) {
      if (cur) deps.push(cur);
      cur = "";
    } else cur += c;
  }
  if (cur) deps.push(cur);
  return deps.slice(1);
}

interface AstNode {
  kind?: string;
  name?: string;
  tagUsed?: string;
  completeDefinition?: boolean;
  isImplicit?: boolean;
  loc?: AstLoc;
  range?: { begin?: AstLoc; end?: AstLoc };
  value?: string | number;
  inner?: AstNode[];
}
interface AstLoc {
  file?: string;
  line?: number;
  expansionLoc?: AstLoc;
  spellingLoc?: AstLoc;
  includedFrom?: unknown;
}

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

/**
 * Walk the clang JSON AST in source order, tracking the "current file" across
 * expansionLoc, spellingLoc, and range.begin so macro-expanded declarations in
 * `mainFile` are preserved, and compute max() across multiple `alignas` attrs.
 */
export function extractFromAst(
  ast: AstNode,
  mainFile: string,
  baseDir: string = process.cwd(),
): { records: ExtractedRecord[]; functions: Array<{ name: string; line: number | null }> } {
  const records: ExtractedRecord[] = [];
  const functions: Array<{ name: string; line: number | null }> = [];
  const absMain = resolve(baseDir, mainFile);
  let curFile = "";
  let curLine: number | null = null;

  const isMainFile = (f: string | undefined): boolean => {
    if (!f) return false;
    return f === mainFile || resolve(baseDir, f) === absMain;
  };

  const track = (loc: AstLoc | undefined, rangeBegin?: AstLoc): boolean => {
    const candidates = [loc?.expansionLoc, loc, loc?.spellingLoc, rangeBegin?.expansionLoc, rangeBegin, rangeBegin?.spellingLoc];
    for (const c of candidates) {
      if (c?.file !== undefined) {
        curFile = c.file;
        break;
      }
    }
    for (const c of candidates) {
      if (c?.line !== undefined) {
        curLine = c.line;
        break;
      }
    }
    // Check if ANY loc candidate explicitly names mainFile (handles macro-expanded decls).
    if (candidates.some((c) => isMainFile(c?.file))) return true;
    return isMainFile(curFile);
  };

  const visit = (n: AstNode): void => {
    const inMain = track(n.loc, n.range?.begin);
    if (n.kind === "CXXRecordDecl" && n.completeDefinition && n.name && !n.isImplicit && inMain) {
      const recAlign = maxAlignFromNodes(n.inner);
      const fields: ExtractedField[] = [];
      for (const c of n.inner ?? []) {
        if (c.kind === "FieldDecl") {
          fields.push({ name: c.name ?? "", alignas: maxAlignFromNodes(c.inner) });
        }
      }
      const all = [recAlign, ...fields.map((f) => f.alignas)].filter((x): x is number => x !== null);
      records.push({
        name: n.name,
        kind: (n.tagUsed as ExtractedRecord["kind"]) ?? "struct",
        line: curLine,
        alignas: recAlign,
        effective_alignas: all.length ? Math.max(...all) : null,
        fields,
      });
    } else if (n.kind === "FunctionDecl" && n.name && !n.isImplicit && inMain) {
      functions.push({ name: n.name, line: curLine });
    }
    for (const c of n.inner ?? []) visit(c);
  };
  visit(ast);
  return { records, functions };
}

export function checkCacheLines(records: readonly ExtractedRecord[], targets: CacheLineTargets = CACHE_LINE_TARGETS): CacheLineWarning[] {
  const out: CacheLineWarning[] = [];
  for (const r of records) {
    if (r.effective_alignas === null) continue;
    for (const [target, line] of Object.entries(targets)) {
      if (r.effective_alignas < line) {
        out.push({
          record: r.name,
          target,
          cache_line_bytes: line,
          alignas: r.effective_alignas,
          flag: `CACHE_LINE_UNDERALIGNED_${r.effective_alignas}_LT_${line}`,
          risk: "abi_break",
        });
      }
    }
  }
  return out;
}

export async function extractWithClang(opts: ExtractOptions): Promise<ClangExtraction> {
  const clang = opts.clang ?? "clang++";
  const baseDir = opts.cwd ?? process.cwd();
  const file = resolve(baseDir, opts.file);
  const projectRoot = resolve(opts.projectRoot ?? baseDir);
  const timeout = opts.timeoutMs ?? DEFAULT_SUBPROCESS_TIMEOUT_MS;

  if (!isAllowedClangBinary(clang)) {
    return {
      ok: false,
      isolation_tier: "HOST_CONFINED",
      clang_version: "",
      exit_code: null,
      diagnostics: `DISALLOWED_COMPILER_BINARY: ${clang}`,
      transitive_headers: [],
      negative_dep_probes: [],
      records: [],
      functions: [],
      cache_line_warnings: [],
      precision_tier: "LEXICAL_CANDIDATE",
    };
  }

  if (existsSync(file)) {
    const srcText = readFileSync(file, "utf8");
    const unsafe = hasUnsafeHostPathDirective(srcText, projectRoot);
    if (unsafe) {
      return {
        ok: false,
        isolation_tier: "HOST_CONFINED",
        clang_version: "",
        exit_code: null,
        diagnostics: unsafe,
        transitive_headers: [],
        negative_dep_probes: [],
        records: [],
        functions: [],
        cache_line_warnings: [],
        precision_tier: "LEXICAL_CANDIDATE",
      };
    }
  }

  const common = [
    `-std=${opts.std ?? "c++23"}`,
    ...(opts.includeDirs ?? []).map((d) => `-I${d}`),
    ...(opts.defines ?? []).map((d) => `-D${d}`),
  ];
  const run = (extra: string[]) =>
    spawnIsolatedGroup(clang, [...common, ...extra, file], {
      cwd: baseDir,
      timeoutMs: timeout,
      maxOutputBytes: MAX_SUBPROCESS_BUFFER_BYTES,
    });

  const [ver, mm, ast, neg] = await Promise.all([
    spawnIsolatedGroup(clang, ["--version"], { timeoutMs: 5_000, maxOutputBytes: 1024 * 1024 }),
    run(["-MM"]),
    run(["-fsyntax-only", "-Xclang", "-ast-dump=json"]),
    run(["-fsyntax-only", "-H", "-v"]),
  ]);

  let records: ExtractedRecord[] = [];
  let functions: Array<{ name: string; line: number | null }> = [];
  let parsed = false;
  if (ast.stdout && !ast.errorCode && !ast.timedOut) {
    try {
      const r = extractFromAst(JSON.parse(ast.stdout) as AstNode, file, baseDir);
      records = r.records;
      functions = r.functions;
      parsed = true;
    } catch {
      parsed = false;
    }
  }
  const ok = !mm.errorCode && !mm.timedOut && !ast.errorCode && !ast.timedOut && mm.exitCode === 0 && ast.exitCode === 0 && parsed;
  const errNote = [mm.errorCode, ast.errorCode, mm.timedOut ? "MM_TIMEOUT" : null, ast.timedOut ? "AST_TIMEOUT" : null].filter(Boolean).join("; ");
  const negativeProbes = !neg.errorCode && !neg.timedOut && neg.exitCode === 0 ? parseClangNegativeDepProbes(neg.stderr, { projectRoot }) : [];
  return {
    ok,
    isolation_tier: "HOST_CONFINED",
    clang_version: ver.stdout.split("\n")[0] ?? "",
    exit_code: ast.exitCode,
    diagnostics: `${errNote ? errNote + "\n" : ""}${mm.stderr}${ast.stderr}`.slice(0, 4000),
    transitive_headers: !mm.errorCode && !mm.timedOut && mm.exitCode === 0 ? parseMakeDeps(mm.stdout) : [],
    negative_dep_probes: negativeProbes,
    records,
    functions,
    cache_line_warnings: checkCacheLines(records, opts.targets),
    precision_tier: ok ? "COMPILER_EXACT" : "LEXICAL_CANDIDATE",
  };
}
