/**
 * scip-clang adapter + real local clang++ ABI/AST extractor (Truth 1).
 *
 * - PCH-disabled compile_commands.json preset.
 * - Explicit fail-closed `SCIP_CLANG_NOT_INSTALLED` when scip-clang is absent: lexical edges are
 *   never promoted to COMPILER_EXACT.
 * - clang++ -MM / -Xclang -ast-dump=json extraction with cache-line (alignas) verification.
 */
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, statSync, writeFileSync } from "node:fs";
import { delimiter, isAbsolute, join, resolve } from "node:path";
import type { PrecisionTier } from "../../packages/overlay/src/types.ts";
import { tokenizeResponseFile } from "./closure-hash.ts";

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

const PATH_VALUE_FLAGS = new Set(["-I", "-isystem", "-iquote", "-idirafter", "-include", "-imacros", "-isysroot", "--sysroot"]);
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
    const joined = ORDER_FLAGS.find((f) => f !== "-include" && f !== "-imacros" && a.startsWith(f) && a.length > f.length);
    if (joined) sig.push(`${joined} ${a.slice(joined.length)}`);
  }
  return sig;
}

function absolutize(p: string, dir: string): string {
  return isAbsolute(p) ? p : resolve(dir, p);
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
    const args = argvOf(e);
    const out: string[] = [];
    // expected signature = original signature with PCH entries replaced / dropped
    const expected: string[] = [];

    for (let i = 0; i < args.length; i++) {
      const a = args[i]!;
      if (a === "-include-pch" || a.startsWith("-include-pch=")) {
        const val = a === "-include-pch" ? (args[++i] ?? "") : a.slice("-include-pch=".length);
        removed.add("-include-pch");
        const header = opts.pchSourceHeaders?.[val];
        if (header) {
          const abs = absolutize(header, origDir);
          out.push("-include", abs);
          expected.push(`-include ${abs}`);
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
        removed.add(`-Xclang ${args[i + 1]}`);
        i += args[i + 1] === "-include-pch" ? 2 : 1;
        // `-Xclang -include-pch -Xclang file`: drop the trailing -Xclang too
        if (args[i] === "-Xclang") i++;
        continue;
      }
      if (a === "-emit-pch") {
        removed.add(a);
        continue;
      }
      // `-include foo.pch/.gch` is a PCH include in disguise
      if (a === "-include" && /\.(pch|gch)$/.test(args[i + 1] ?? "")) {
        removed.add("-include *.pch");
        const val = args[++i]!;
        const header = opts.pchSourceHeaders?.[val];
        if (header) {
          const abs = absolutize(header, origDir);
          out.push("-include", abs);
          expected.push(`-include ${abs}`);
          replaced.push(val);
        }
        continue;
      }
      if (PATH_VALUE_FLAGS.has(a)) {
        const v = args[++i] ?? "";
        const abs = absolutize(v, origDir);
        out.push(a, abs);
        if (ORDER_FLAGS.includes(a)) expected.push(`${a} ${abs}`);
        continue;
      }
      const joined = ["-I", "-isystem", "-iquote", "-idirafter"].find((f) => a.startsWith(f) && a.length > f.length);
      if (joined) {
        const abs = absolutize(a.slice(joined.length), origDir);
        out.push(joined, abs);
        expected.push(`${joined} ${abs}`);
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
    outEntries.push({ ...rest, directory: projectRoot, file: absolutize(e.file, origDir), arguments: out });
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
        return { status: "SCIP_CLANG_AVAILABLE", binary: candidate, precision_tier: "COMPILER_EXACT" };
      }
    } catch {
      /* ignore */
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

/** Run scip-clang from the project root. Never reports COMPILER_EXACT unless the binary ran and exited 0. */
export function runScipClang(projectRoot: string, compdbPath: string, searchPath?: string): ScipRunResult {
  const det = detectScipClang(searchPath);
  if (det.status === "SCIP_CLANG_NOT_INSTALLED") {
    return { status: "SCIP_CLANG_NOT_INSTALLED", precision_tier: "LEXICAL_CANDIDATE", detail: "scip-clang binary not found on PATH" };
  }
  const root = resolve(projectRoot);
  const indexPath = join(root, "index.scip");
  const r = spawnSync(det.binary, [`--compdb-path=${compdbPath}`, `--index-output-path=${indexPath}`], { cwd: root, encoding: "utf8" });
  if (r.status !== 0) {
    return { status: "SCIP_CLANG_FAILED", precision_tier: "LEXICAL_CANDIDATE", detail: (r.stderr ?? "").slice(0, 500) };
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
  clang_version: string;
  exit_code: number | null;
  diagnostics: string;
  transitive_headers: string[];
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
  targets?: CacheLineTargets;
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

/**
 * Walk the clang JSON AST in source order, tracking the "current file" the way clang's JSON dumper
 * elides repeated file names, and keep only declarations located in `mainFile`.
 */
export function extractFromAst(ast: AstNode, mainFile: string): { records: ExtractedRecord[]; functions: Array<{ name: string; line: number | null }> } {
  const records: ExtractedRecord[] = [];
  const functions: Array<{ name: string; line: number | null }> = [];
  let curFile = "";
  let curLine: number | null = null;
  const track = (loc: AstLoc | undefined): void => {
    if (!loc) return;
    const l = loc.expansionLoc ?? loc;
    if (l.file !== undefined) curFile = l.file;
    if (l.line !== undefined) curLine = l.line;
  };
  const inMain = (): boolean => curFile === mainFile || resolve(curFile) === resolve(mainFile);

  const visit = (n: AstNode): void => {
    track(n.loc);
    if (n.kind === "CXXRecordDecl" && n.completeDefinition && n.name && !n.isImplicit && inMain()) {
      const rec: ExtractedRecord = {
        name: n.name,
        kind: (n.tagUsed as ExtractedRecord["kind"]) ?? "struct",
        line: curLine,
        alignas: null,
        effective_alignas: null,
        fields: [],
      };
      for (const c of n.inner ?? []) {
        if (c.kind === "AlignedAttr") rec.alignas = alignFromAttr(c);
        else if (c.kind === "FieldDecl") {
          const attr = (c.inner ?? []).find((x) => x.kind === "AlignedAttr");
          rec.fields.push({ name: c.name ?? "", alignas: attr ? alignFromAttr(attr) : null });
        }
      }
      const all = [rec.alignas, ...rec.fields.map((f) => f.alignas)].filter((x): x is number => x !== null);
      rec.effective_alignas = all.length ? Math.max(...all) : null;
      records.push(rec);
    } else if (n.kind === "FunctionDecl" && n.name && !n.isImplicit && inMain()) {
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

export function extractWithClang(opts: ExtractOptions): ClangExtraction {
  const clang = opts.clang ?? "clang++";
  const file = resolve(opts.cwd ?? process.cwd(), opts.file);
  const common = [
    `-std=${opts.std ?? "c++23"}`,
    ...(opts.includeDirs ?? []).map((d) => `-I${d}`),
    ...(opts.defines ?? []).map((d) => `-D${d}`),
  ];
  const run = (extra: string[]) =>
    spawnSync(clang, [...common, ...extra, file], { cwd: opts.cwd, encoding: "utf8", maxBuffer: 1 << 30 });

  const ver = spawnSync(clang, ["--version"], { encoding: "utf8" });
  const mm = run(["-MM"]);
  const ast = run(["-fsyntax-only", "-Xclang", "-ast-dump=json"]);

  let records: ExtractedRecord[] = [];
  let functions: Array<{ name: string; line: number | null }> = [];
  let parsed = false;
  if (ast.stdout) {
    try {
      const r = extractFromAst(JSON.parse(ast.stdout) as AstNode, file);
      records = r.records;
      functions = r.functions;
      parsed = true;
    } catch {
      parsed = false;
    }
  }
  const ok = mm.status === 0 && ast.status === 0 && parsed;
  return {
    ok,
    clang_version: (ver.stdout ?? "").split("\n")[0] ?? "",
    exit_code: ast.status,
    diagnostics: `${mm.stderr ?? ""}${ast.stderr ?? ""}`.slice(0, 4000),
    transitive_headers: mm.status === 0 ? parseMakeDeps(mm.stdout ?? "") : [],
    records,
    functions,
    cache_line_warnings: checkCacheLines(records, opts.targets),
    precision_tier: ok ? "COMPILER_EXACT" : "LEXICAL_CANDIDATE",
  };
}
