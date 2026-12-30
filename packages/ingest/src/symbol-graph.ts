/**
 * Track 1 — deterministic symbol & edge graph extraction for Fact Index persistence.
 *
 * Precision discipline (fail closed):
 * - Clang AST records, functions, and in-repo transitive `#include` edges are `COMPILER_EXACT`
 *   ONLY when `extractWithClang` succeeded (`ex.ok === true`).
 * - Schema seams (OpenAPI, Protobuf, GraphQL, SQL DDL, JSON Schema) retain `SCHEMA_VERIFIED`.
 * - Static TypeScript/JavaScript/Go symbols, imports, and call edges are ALWAYS quarantined at
 *   `LEXICAL_CANDIDATE` and never promoted to `COMPILER_EXACT`.
 */
import { dirname, normalize, posix } from "node:path";
import { lexLangFor, stripCommentsAndStrings } from "../../../forge/truth1-static/closure-hash.ts";
import type { ClangExtraction } from "../../../forge/truth1-static/scip-clang-adapter.ts";
import type { Seam } from "../../../forge/truth1-static/seam-extractor.ts";
import type { PrecisionTier } from "../../overlay/src/types.ts";
import { canonicalJson, cmpCodeUnit, sha256Hex } from "../../shared/src/canonical.ts";
import { getRepoFileContent, type IngestedRepo } from "./repo-intake.ts";

export const DEFAULT_MAX_GRAPH_NODES = 500;
export const DEFAULT_MAX_GRAPH_EDGES = 1500;

export type SymbolNodeKind = "cpp_record" | "cpp_function" | "cpp_header" | "ts_function" | "ts_class" | "ts_module" | "go_function" | "go_type" | "py_class" | "py_function" | "rust_type" | "rust_function" | "jvm_type" | "jvm_function" | "dotnet_type" | "dotnet_function" | "swift_type" | "swift_function" | "ruby_type" | "ruby_function" | "php_type" | "php_function" | "shell_function" | "sql_object" | "hcl_block" | "poly_type" | "poly_function" | "file_module" | "seam";
export type GraphEdgeKind = "CONTAINS" | "INCLUDES" | "IMPORTS" | "CALLS" | "EXPOSES_SEAM";

export interface ExtractedSymbolNode { logical_node_id: string; file_path: string; symbol_name: string; kind: SymbolNodeKind; line: number | null; precision_tier: PrecisionTier; summary_text: string; }
export interface ExtractedGraphEdge { from_node_id: string; to_node_id: string; edge_kind: GraphEdgeKind; precision_tier: PrecisionTier; }
export interface CodeGraphExtraction { nodes: ExtractedSymbolNode[]; edges: ExtractedGraphEdge[]; truncated: boolean; graph_sha256: string; }
export interface BuildCodeGraphOptions { maxGraphNodes?: number; maxGraphEdges?: number; }

const TS_JS_RE = /\.(ts|tsx|mts|cts|js|jsx|mjs|cjs)$/i;
const GO_RE = /\.go$/i;
const TS_DECL_RE = /^\s*(?:export\s+(?:default\s+)?)?(?:(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*[<(]|class\s+([A-Za-z_$][\w$]*)\b|(?:const|let)\s+([A-Za-z_$][\w$]*)(?:\s*:\s*[^=]+)?\s*=\s*(?:async\s*)?(?:\([^)]*\)(?:\s*:\s*[^=>{]+)?|[A-Za-z_$][\w$]*)\s*=>)/;
const TS_METHOD_RE = /^\s*(?:(?:public|private|protected|static|readonly|override|abstract|async)\s+)*(?:(?:get|set)\s+)?([A-Za-z_$][\w$]*)\s*(?:<[^>{}]*>)?\s*\([^)]*\)(?:\s*:\s*[^{;]+)?\s*\{/;
const TS_IMPORT_RE = /(?:\b(?:import|export)\s+(?:type\s+)?(?:[^;]*?\bfrom\s+)?|\b(?:import|require)\s*\(\s*)["'](\.[^"'\n]+)["']/g;
const GO_FUNC_RE = /^\s*func\s+(?:\(\s*(?:[A-Za-z_]\w*\s+)?\*?([A-Za-z_]\w*)(?:\[[^\]]*\])?\s*\)\s*)?([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*\(/;
const GO_TYPE_RE = /^\s*type\s+([A-Za-z_]\w*)\s+(?:struct|interface)\b/;
const GO_SINGLE_IMPORT_RE = /\bimport\s+(?:[A-Za-z_.]\w*\s+)?"([^"\n]+)"/g;
const GO_BLOCK_IMPORT_RE = /\bimport\s*\(([\s\S]*?)\)/g;
const GO_QUOTED_RE = /"([^"\n]+)"/g;
const CALL_RE = /\b([A-Za-z_$][\w$]{1,63})\s*\(/g;
const CALL_SKIP = new Set([
  "if", "for", "while", "switch", "catch", "return", "typeof", "new", "await", "function", "class",
  "super", "import", "export", "describe", "test", "it", "expect", "console", "JSON", "Object",
  "Array", "String", "Number", "Boolean", "Map", "Set", "Error", "Promise", "Math", "Date", "RegExp",
  "make", "len", "cap", "append", "copy", "delete", "close", "panic", "recover", "print", "println",
  "range", "str", "int", "float", "bool", "list", "dict", "set", "tuple", "type", "isinstance", "None", "Some", "Ok", "Err", "vec", "format", "assert",
]);
interface PolySpec {
  id: string; extRe: RegExp; typeKind: SymbolNodeKind; fnKind: SymbolNodeKind;
  typeRe?: RegExp; fnRe?: RegExp; impRe?: RegExp; indentScoped?: boolean;
}
const POLYGLOT_SPECS: readonly PolySpec[] = [
  { id: "py", extRe: /\.(py|pyi)$/i, typeKind: "py_class", fnKind: "py_function", indentScoped: true, typeRe: /^\s*class\s+([A-Za-z_]\w*)\b/, fnRe: /^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(/, impRe: /^\s*(?:from\s+(\.+[A-Za-z0-9_.]*|[A-Za-z_][A-Za-z0-9_.]*)\s+import|import\s+([A-Za-z_][A-Za-z0-9_.]*))/gm },
  { id: "rust", extRe: /\.rs$/i, typeKind: "rust_type", fnKind: "rust_function", typeRe: /^\s*(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum|trait|type)\s+([A-Za-z_]\w*)\b|^\s*impl(?:<[^>]*>)?\s+(?:[A-Za-z0-9_:<>]+\s+for\s+)?([A-Za-z_]\w*)\b/, fnRe: /^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern\s+"[^"]*"\s+)?fn\s+([A-Za-z_]\w*)\s*[<(]/, impRe: /^\s*(?:pub\s+)?(?:use|mod)\s+([A-Za-z0-9_:]+)/gm },
  { id: "jvm", extRe: /\.(java|kt|kts|scala)$/i, typeKind: "jvm_type", fnKind: "jvm_function", typeRe: /^\s*(?:(?:public|private|protected|internal|abstract|final|sealed|data|open|static|case)\s+)*(?:class|interface|record|enum|object|trait)\s+([A-Za-z_]\w*)\b/, fnRe: /^\s*(?:(?:public|private|protected|internal|static|final|abstract|override|suspend|inline|synchronized)\s+)*(?:(?:fun|def)\s+([A-Za-z_]\w*)|[A-Za-z_][\w<>[\]?,]*(?:\s+[A-Za-z_][\w<>[\]?,]*)?\s+([A-Za-z_]\w*))\s*\(/, impRe: /^\s*import\s+(?:static\s+)?([A-Za-z0-9_.]+)/gm },
  { id: "dotnet", extRe: /\.cs$/i, typeKind: "dotnet_type", fnKind: "dotnet_function", typeRe: /^\s*(?:(?:public|private|protected|internal|static|abstract|sealed|partial|readonly)\s+)*(?:class|struct|interface|record|enum)\s+([A-Za-z_]\w*)\b/, fnRe: /^\s*(?:(?:public|private|protected|internal|static|virtual|override|async|abstract|sealed)\s+)+[A-Za-z_][\w<>[\]?,]*\s+([A-Za-z_]\w*)\s*(?:<[^>]*>)?\s*\(/, impRe: /^\s*using\s+(?:static\s+)?([A-Za-z0-9_.]+)\s*;/gm },
  { id: "swift", extRe: /\.swift$/i, typeKind: "swift_type", fnKind: "swift_function", typeRe: /^\s*(?:(?:public|private|fileprivate|internal|open|final|actor)\s+)*(?:class|struct|enum|protocol|actor)\s+([A-Za-z_]\w*)\b/, fnRe: /^\s*(?:(?:public|private|fileprivate|internal|open|static|class|override|mutating|async)\s+)*func\s+([A-Za-z_]\w*)\s*[<(]/, impRe: /^\s*import\s+([A-Za-z0-9_.]+)/gm },
  { id: "ruby", extRe: /\.rb$/i, typeKind: "ruby_type", fnKind: "ruby_function", indentScoped: true, typeRe: /^\s*(?:class|module)\s+([A-Za-z_][\w:]*)\b/, fnRe: /^\s*def\s+(?:self\.)?([A-Za-z_]\w*[!?]?)\b/, impRe: /^\s*require(?:_relative)?\s+["']([^"'\n]+)["']/gm },
  { id: "php", extRe: /\.php$/i, typeKind: "php_type", fnKind: "php_function", typeRe: /^\s*(?:(?:abstract|final|readonly)\s+)*(?:class|interface|trait|enum)\s+([A-Za-z_]\w*)\b/, fnRe: /^\s*(?:(?:public|private|protected|static|final|abstract)\s+)*function\s+&?\s*([A-Za-z_]\w*)\s*\(/, impRe: /^\s*(?:use\s+([A-Za-z0-9_\\]+)|(?:require|include)(?:_once)?\s*\(?\s*["']([^"'\n]+)["'])/gm },
  { id: "shell", extRe: /\.(sh|bash|zsh)$/i, typeKind: "shell_function", fnKind: "shell_function", fnRe: /^\s*(?:function\s+([A-Za-z_][\w-]*)|([A-Za-z_][\w-]*)\s*\(\s*\)\s*\{)/, impRe: /^\s*(?:source|\.)\s+["']?([^"'\s\n]+)["']?/gm },
  { id: "sql", extRe: /\.(sql|ddl)$/i, typeKind: "sql_object", fnKind: "sql_object", typeRe: /^\s*CREATE\s+(?:OR\s+REPLACE\s+)?(?:TEMP(?:ORARY)?\s+|MATERIALIZED\s+)?(?:TABLE|VIEW|FUNCTION|PROCEDURE|TRIGGER|TYPE)\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z_][\w."]*)/i },
  { id: "hcl", extRe: /\.(tf|hcl)$/i, typeKind: "hcl_block", fnKind: "hcl_block", typeRe: /^\s*(?:resource|data|module|variable|output)\s+"([^"]+)"(?:\s+"([^"]+)")?/ },
  { id: "poly", extRe: /\.(zig|dart|lua|ex|exs)$/i, typeKind: "poly_type", fnKind: "poly_function", typeRe: /^\s*(?:defmodule|class|struct|enum|pub\s+const)\s+([A-Za-z_][\w.]*)\b/, fnRe: /^\s*(?:pub\s+)?(?:fn|defp?|local\s+function|function)\s+([A-Za-z_][\w.]*)\s*\(/, impRe: /^\s*(?:import|alias|require|use|@import)\s*\(?\s*["']?([A-Za-z0-9_./:-]+)["']?/gm },
];

function resolvePolyImport(fromFile: string, spec: string, repoPaths: ReadonlySet<string>): string | null {
  const clean = spec.replace(/\\/g, "/").replace(/::/g, "/").replace(/^\.\//, "");
  if (clean.startsWith(".")) {
    const dots = /^\.+/.exec(clean)![0]!.length, rest = clean.slice(dots).replace(/\./g, "/");
    let base = dirname(fromFile);
    for (let k = 1; k < dots; k++) base = dirname(base);
    const joined = posix.normalize(rest ? posix.join(base, rest) : base);
    for (const ext of ["", ".py", "/__init__.py", ".rb", ".php", ".sh", ".lua", ".zig", ".dart", ".ex"]) if (repoPaths.has(joined + ext)) return joined + ext;
  }
  const slash = clean.includes("/") ? clean : clean.replace(/\./g, "/");
  for (const p of repoPaths) {
    const noExt = p.replace(/\.[^/.]+$/, "");
    if (p === clean || noExt === slash || noExt.endsWith(`/${slash}`) || p.endsWith(`/${slash}/mod.rs`) || p.endsWith(`/${slash}/__init__.py`)) return p;
  }
  return null;
}
const countChar = (s: string, ch: string): number => { let n = 0; for (let i = 0; i < s.length; i++) if (s[i] === ch) n++; return n; };
const pushMap = (m: Map<string, string[]>, k: string, v: string) => { const a = m.get(k); if (a) { if (!a.includes(v)) a.push(v); } else m.set(k, [v]); };
function resolveRepoImport(fromFile: string, spec: string, repoPaths: ReadonlySet<string>): string | null {
  const base = posix.normalize(posix.join(dirname(fromFile), spec));
  if (base.startsWith("..")) return null;
  if (repoPaths.has(base)) return base;
  const stem = base.replace(/\.(js|jsx|mjs|cjs)$/i, "");
  for (const ext of [".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", "/index.ts", "/index.tsx", "/index.js"]) if (repoPaths.has(stem + ext)) return stem + ext;
  return null;
}
function normalizeHeaderRel(hdr: string, repoPaths: ReadonlySet<string>): string | null {
  const clean = normalize(hdr).replace(/\\/g, "/").replace(/^\.\//, "");
  if (repoPaths.has(clean)) return clean;
  for (const p of repoPaths) if (clean.endsWith(`/${p}`)) return p;
  return null;
}

export function buildCodeGraph(repoRoot: string, repo: IngestedRepo, clangByFile: ReadonlyArray<{ file: string; extraction: ClangExtraction }>, seams: readonly Seam[], opts: BuildCodeGraphOptions = {}): CodeGraphExtraction {
  const maxNodes = Number.isFinite(opts.maxGraphNodes) && (opts.maxGraphNodes ?? 0) >= 0 ? Math.floor(opts.maxGraphNodes!) : DEFAULT_MAX_GRAPH_NODES;
  const maxEdges = Number.isFinite(opts.maxGraphEdges) && (opts.maxGraphEdges ?? 0) >= 0 ? Math.floor(opts.maxGraphEdges!) : DEFAULT_MAX_GRAPH_EDGES;
  const repoNodeId = `repo:${repo.repo_id}`, repoPaths = new Set(repo.files.map((f) => f.path));
  const nodeMap = new Map<string, ExtractedSymbolNode>(), edgeMap = new Map<string, ExtractedGraphEdge>();
  const addNode = (n: ExtractedSymbolNode) => { if (!nodeMap.has(n.logical_node_id)) nodeMap.set(n.logical_node_id, n); };
  const addEdge = (e: ExtractedGraphEdge) => {
    if (e.from_node_id === e.to_node_id) return;
    const k = `${e.from_node_id}\0${e.to_node_id}\0${e.edge_kind}\0${e.precision_tier}`;
    if (!edgeMap.has(k)) edgeMap.set(k, e);
  };

  // 1. C/C++ Clang AST symbols, calls & in-repo header edges (COMPILER_EXACT only when ex.ok)
  const cppExact = new Map<string, string[]>(), cppUnqual = new Map<string, string[]>(), cppByFile = new Map<string, string>();
  for (const { file, extraction: ex } of clangByFile) {
    if (!ex.ok || ex.precision_tier !== "COMPILER_EXACT") continue;
    const fileSymIds: string[] = [];
    for (const rec of ex.records) {
      const id = `sym:${repo.repo_id}:${file}#${rec.name}`, align = rec.effective_alignas !== null ? ` alignas(${rec.effective_alignas})` : "";
      fileSymIds.push(id);
      addNode({ logical_node_id: id, file_path: file, symbol_name: rec.name, kind: "cpp_record", line: rec.line, precision_tier: "COMPILER_EXACT", summary_text: `C++ ${rec.kind} ${rec.name} in ${file}${rec.line ? `:${rec.line}` : ""} (${rec.fields.length} field(s)${align})` });
      addEdge({ from_node_id: repoNodeId, to_node_id: id, edge_kind: "CONTAINS", precision_tier: "COMPILER_EXACT" });
    }
    for (const hrec of ex.header_records ?? []) {
      const hdrRel = normalizeHeaderRel(hrec.file, repoPaths);
      if (!hdrRel) continue;
      const id = `sym:${repo.repo_id}:${hdrRel}#${hrec.name}`, align = hrec.effective_alignas !== null ? ` alignas(${hrec.effective_alignas})` : "";
      addNode({ logical_node_id: id, file_path: hdrRel, symbol_name: hrec.name, kind: "cpp_record", line: hrec.line, precision_tier: "COMPILER_EXACT", summary_text: `C++ ${hrec.kind} ${hrec.name} in ${hdrRel}${hrec.line ? `:${hrec.line}` : ""} (${hrec.fields.length} field(s)${align})` });
      addEdge({ from_node_id: repoNodeId, to_node_id: id, edge_kind: "CONTAINS", precision_tier: "COMPILER_EXACT" });
    }
    for (const fn of ex.functions) {
      const id = `sym:${repo.repo_id}:${file}#${fn.name}`;
      fileSymIds.push(id);
      cppByFile.set(`${file}\0${fn.name}`, id);
      pushMap(cppExact, fn.name, id);
      const sep = fn.name.lastIndexOf("::");
      if (sep >= 0) pushMap(cppUnqual, fn.name.slice(sep + 2), id);
      addNode({ logical_node_id: id, file_path: file, symbol_name: fn.name, kind: "cpp_function", line: fn.line, precision_tier: "COMPILER_EXACT", summary_text: `C++ function ${fn.name} in ${file}${fn.line ? `:${fn.line}` : ""}` });
      addEdge({ from_node_id: repoNodeId, to_node_id: id, edge_kind: "CONTAINS", precision_tier: "COMPILER_EXACT" });
    }
    for (const hfn of ex.header_functions ?? []) {
      const hdrRel = normalizeHeaderRel(hfn.file, repoPaths);
      if (!hdrRel) continue;
      const id = `sym:${repo.repo_id}:${hdrRel}#${hfn.name}`;
      cppByFile.set(`${file}\0${hfn.name}`, id);
      pushMap(cppExact, hfn.name, id);
      const sep = hfn.name.lastIndexOf("::");
      if (sep >= 0) pushMap(cppUnqual, hfn.name.slice(sep + 2), id);
      addNode({ logical_node_id: id, file_path: hdrRel, symbol_name: hfn.name, kind: "cpp_function", line: hfn.line, precision_tier: "COMPILER_EXACT", summary_text: `C++ function ${hfn.name} in ${hdrRel}${hfn.line ? `:${hfn.line}` : ""}` });
      addEdge({ from_node_id: repoNodeId, to_node_id: id, edge_kind: "CONTAINS", precision_tier: "COMPILER_EXACT" });
    }
    for (const rawHdr of ex.transitive_headers) {
      const hdrRel = normalizeHeaderRel(rawHdr, repoPaths);
      if (!hdrRel || hdrRel === file) continue;
      const hdrId = `hdr:${repo.repo_id}:${hdrRel}`;
      addNode({ logical_node_id: hdrId, file_path: hdrRel, symbol_name: hdrRel, kind: "cpp_header", line: null, precision_tier: "COMPILER_EXACT", summary_text: `C++ header ${hdrRel} included by ${file}` });
      addEdge({ from_node_id: repoNodeId, to_node_id: hdrId, edge_kind: "CONTAINS", precision_tier: "COMPILER_EXACT" });
      for (const symId of fileSymIds) addEdge({ from_node_id: symId, to_node_id: hdrId, edge_kind: "INCLUDES", precision_tier: "COMPILER_EXACT" });
    }
  }
  for (const { file, extraction: ex } of clangByFile) {
    if (!ex.ok || ex.precision_tier !== "COMPILER_EXACT") continue;
    for (const c of ex.calls ?? []) {
      const fromId = cppByFile.get(`${file}\0${c.caller}`);
      if (!fromId) continue;
      const sameTuId = c.exact ? cppByFile.get(`${file}\0${c.callee}`) : undefined;
      if (sameTuId) {
        addEdge({ from_node_id: fromId, to_node_id: sameTuId, edge_kind: "CALLS", precision_tier: "COMPILER_EXACT" });
        continue;
      }
      const targets = cppExact.get(c.callee) ?? (!c.exact ? cppUnqual.get(c.callee) : undefined);
      for (const toId of targets ?? []) addEdge({ from_node_id: fromId, to_node_id: toId, edge_kind: "CALLS", precision_tier: "LEXICAL_CANDIDATE" });
    }
  }

  // 2. Static TypeScript/JavaScript & Go symbols + imports + calls (strictly LEXICAL_CANDIDATE)
  const filePrimarySym = new Map<string, string>();
  const symByName = new Map<string, string[]>(), goSymByName = new Map<string, string[]>();
  const tsParsedFiles: Array<{ path: string; lines: string[]; lineOwner: Array<string | null>; imports: string[]; symIds: string[] }> = [];
  const goParsedFiles: Array<{ path: string; lines: string[]; lineOwner: Array<string | null>; importPaths: string[] }> = [];

  for (const f of repo.files) {
    const content = getRepoFileContent(repoRoot, repo, f.path);
    if (!content) continue;
    if (TS_JS_RE.test(f.path)) {
      const lang = lexLangFor(f.path);
      const stripped = stripCommentsAndStrings(content, false, true, false, false, lang);
      const withStr = stripCommentsAndStrings(content, true, true, false, false, lang);
      const lines = stripped.split("\n"), symIds: string[] = [], lineOwner: Array<string | null> = [];
      const fnStack: Array<{ id: string; depth: number }> = [];
      let depth = 0, activeClass: { name: string; depth: number } | null = null;
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i]!, opens = countChar(line, "{"), closes = countChar(line, "}");
        let declaredFnId: string | null = null;
        const m = TS_DECL_RE.exec(line);
        if (m) {
          const name = m[1] ?? m[2] ?? m[3];
          if (name) {
            const kind: SymbolNodeKind = m[2] ? "ts_class" : "ts_function", id = `sym:${repo.repo_id}:${f.path}#${name}`;
            addNode({ logical_node_id: id, file_path: f.path, symbol_name: name, kind, line: i + 1, precision_tier: "LEXICAL_CANDIDATE", summary_text: `${kind === "ts_class" ? "TS/JS class" : "TS/JS function"} ${name} in ${f.path}:${i + 1}` });
            addEdge({ from_node_id: repoNodeId, to_node_id: id, edge_kind: "CONTAINS", precision_tier: "LEXICAL_CANDIDATE" });
            symIds.push(id);
            if (!filePrimarySym.has(f.path)) filePrimarySym.set(f.path, id);
            pushMap(symByName, name, id);
            if (kind === "ts_class") activeClass = { name, depth: depth + 1 };
            else declaredFnId = id;
          }
        } else if (activeClass && depth === activeClass.depth) {
          const mm = TS_METHOD_RE.exec(line);
          if (mm && !CALL_SKIP.has(mm[1]!)) {
            const mName = mm[1]!, qual = `${activeClass.name}.${mName}`, id = `sym:${repo.repo_id}:${f.path}#${qual}`;
            addNode({ logical_node_id: id, file_path: f.path, symbol_name: qual, kind: "ts_function", line: i + 1, precision_tier: "LEXICAL_CANDIDATE", summary_text: `TS/JS method ${qual} in ${f.path}:${i + 1}` });
            addEdge({ from_node_id: repoNodeId, to_node_id: id, edge_kind: "CONTAINS", precision_tier: "LEXICAL_CANDIDATE" });
            symIds.push(id);
            if (!filePrimarySym.has(f.path)) filePrimarySym.set(f.path, id);
            pushMap(symByName, qual, id);
            pushMap(symByName, mName, id);
            declaredFnId = id;
          }
        }
        if (declaredFnId && opens > 0) fnStack.push({ id: declaredFnId, depth: depth + 1 });
        lineOwner.push(fnStack[fnStack.length - 1]?.id ?? declaredFnId ?? null);
        depth = Math.max(0, depth + opens - closes);
        while (fnStack.length > 0 && depth < fnStack[fnStack.length - 1]!.depth) fnStack.pop();
        if (activeClass && depth < activeClass.depth && (opens > 0 || closes > 0)) activeClass = null;
      }
      const imports: string[] = [];
      TS_IMPORT_RE.lastIndex = 0;
      for (let im: RegExpExecArray | null; (im = TS_IMPORT_RE.exec(withStr)) !== null; ) {
        const target = resolveRepoImport(f.path, im[1]!, repoPaths);
        if (target) imports.push(target);
      }
      tsParsedFiles.push({ path: f.path, lines, lineOwner, imports, symIds });
    } else if (GO_RE.test(f.path)) {
      const stripped = stripCommentsAndStrings(content, false, true, false, false, "go");
      const withStr = stripCommentsAndStrings(content, true, true, false, false, "go");
      const lines = stripped.split("\n"), lineOwner: Array<string | null> = [], fnStack: Array<{ id: string; depth: number }> = [];
      let depth = 0;
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i]!, opens = countChar(line, "{"), closes = countChar(line, "}");
        const fm = GO_FUNC_RE.exec(line), tm = fm ? null : GO_TYPE_RE.exec(line);
        const name = fm ? (fm[1] ? `${fm[1]}.${fm[2]}` : fm[2]!) : tm?.[1];
        let declaredFnId: string | null = null;
        if (name) {
          const kind: SymbolNodeKind = fm ? "go_function" : "go_type", id = `sym:${repo.repo_id}:${f.path}#${name}`;
          addNode({ logical_node_id: id, file_path: f.path, symbol_name: name, kind, line: i + 1, precision_tier: "LEXICAL_CANDIDATE", summary_text: `${kind === "go_function" ? "Go func" : "Go type"} ${name} in ${f.path}:${i + 1}` });
          addEdge({ from_node_id: repoNodeId, to_node_id: id, edge_kind: "CONTAINS", precision_tier: "LEXICAL_CANDIDATE" });
          if (fm) { pushMap(goSymByName, name, id); pushMap(goSymByName, fm[2]!, id); declaredFnId = id; }
        }
        if (declaredFnId && opens > 0) fnStack.push({ id: declaredFnId, depth: depth + 1 });
        lineOwner.push(fnStack[fnStack.length - 1]?.id ?? declaredFnId ?? null);
        depth = Math.max(0, depth + opens - closes);
        while (fnStack.length > 0 && depth < fnStack[fnStack.length - 1]!.depth) fnStack.pop();
      }
      const importPaths: string[] = [];
      GO_SINGLE_IMPORT_RE.lastIndex = 0;
      for (let im: RegExpExecArray | null; (im = GO_SINGLE_IMPORT_RE.exec(withStr)) !== null; ) importPaths.push(im[1]!);
      GO_BLOCK_IMPORT_RE.lastIndex = 0;
      for (let bm: RegExpExecArray | null; (bm = GO_BLOCK_IMPORT_RE.exec(withStr)) !== null; ) {
        GO_QUOTED_RE.lastIndex = 0;
        for (let qm: RegExpExecArray | null; (qm = GO_QUOTED_RE.exec(bm[1]!)) !== null; ) importPaths.push(qm[1]!);
      }
      goParsedFiles.push({ path: f.path, lines, lineOwner, importPaths });
    }
  }

  const ensureTsModule = (filePath: string): string => {
    const id = `mod:${repo.repo_id}:${filePath}`;
    addNode({ logical_node_id: id, file_path: filePath, symbol_name: filePath, kind: "ts_module", line: 1, precision_tier: "LEXICAL_CANDIDATE", summary_text: `TS/JS module ${filePath}` });
    addEdge({ from_node_id: repoNodeId, to_node_id: id, edge_kind: "CONTAINS", precision_tier: "LEXICAL_CANDIDATE" });
    return id;
  };
  for (const tf of tsParsedFiles) {
    const srcNode = tf.symIds[0] ?? (tf.imports.length > 0 ? ensureTsModule(tf.path) : repoNodeId);
    const importedTargets = new Set(tf.imports);
    for (const targetFile of importedTargets) {
      addEdge({ from_node_id: srcNode, to_node_id: filePrimarySym.get(targetFile) ?? ensureTsModule(targetFile), edge_kind: "IMPORTS", precision_tier: "LEXICAL_CANDIDATE" });
    }
    for (let i = 0; i < tf.lines.length; i++) {
      const callerId = tf.lineOwner[i];
      if (!callerId) continue;
      CALL_RE.lastIndex = 0;
      for (let cm: RegExpExecArray | null; (cm = CALL_RE.exec(tf.lines[i]!)) !== null; ) {
        const callee = cm[1]!;
        if (CALL_SKIP.has(callee)) continue;
        for (const targetId of symByName.get(callee) ?? []) {
          const targetFile = nodeMap.get(targetId)?.file_path;
          if (targetFile && (targetFile === tf.path || importedTargets.has(targetFile))) {
            addEdge({ from_node_id: callerId, to_node_id: targetId, edge_kind: "CALLS", precision_tier: "LEXICAL_CANDIDATE" });
          }
        }
      }
    }
  }
  for (const gf of goParsedFiles) {
    const srcDir = dirname(gf.path);
    for (let i = 0; i < gf.lines.length; i++) {
      const callerId = gf.lineOwner[i];
      if (!callerId) continue;
      CALL_RE.lastIndex = 0;
      for (let cm: RegExpExecArray | null; (cm = CALL_RE.exec(gf.lines[i]!)) !== null; ) {
        const callee = cm[1]!;
        if (CALL_SKIP.has(callee)) continue;
        for (const targetId of goSymByName.get(callee) ?? []) {
          const targetFile = nodeMap.get(targetId)?.file_path;
          if (!targetFile) continue;
          const targetDir = dirname(targetFile);
          if (targetDir === srcDir || gf.importPaths.some((imp) => imp === targetDir || imp.endsWith(`/${targetDir}`))) {
            addEdge({ from_node_id: callerId, to_node_id: targetId, edge_kind: "CALLS", precision_tier: "LEXICAL_CANDIDATE" });
          }
        }
      }
    }
  }

  // 2b. Universal polyglot extraction (Python, Rust, JVM, C#, Swift, Ruby, PHP, Shell, SQL, HCL, Zig, Dart, Lua, Elixir — LEXICAL_CANDIDATE)
  const polySymByName = new Map<string, string[]>(), polyPrimary = new Map<string, string>();
  const polyParsed: Array<{ path: string; lines: string[]; lineOwner: Array<string | null>; imports: string[]; symIds: string[] }> = [];
  for (const f of repo.files) {
    if (TS_JS_RE.test(f.path) || GO_RE.test(f.path)) continue;
    const spec = POLYGLOT_SPECS.find((s) => s.extRe.test(f.path));
    if (!spec) continue;
    const content = getRepoFileContent(repoRoot, repo, f.path);
    if (!content) continue;
    const lang = lexLangFor(f.path);
    const stripped = spec.id === "hcl" || spec.id === "sql" || spec.id === "shell" ? content.replace(/(?:--|#)[^\n]*/g, "") : stripCommentsAndStrings(content, false, true, false, false, lang);
    const lines = stripped.split("\n"), lineOwner: Array<string | null> = [], symIds: string[] = [];
    const fnStack: Array<{ id: string; depth: number }> = [];
    let depth = 0, activeType: { name: string; depth: number } | null = null;
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]!, trimmed = line.trim();
      const indent = line.length - line.trimStart().length, opens = countChar(line, "{"), closes = countChar(line, "}");
      if (spec.indentScoped && trimmed) {
        while (fnStack.length > 0 && indent <= fnStack[fnStack.length - 1]!.depth) fnStack.pop();
        if (activeType && indent <= activeType.depth) activeType = null;
      }
      let declaredFnId: string | null = null;
      const scanLine = line.length <= 2048 ? line : "";
      const tm = scanLine ? spec.typeRe?.exec(scanLine) : null, fm = !tm && scanLine ? spec.fnRe?.exec(scanLine) : null;
      if (tm) {
        const rawName = (tm[1] && tm[2] && spec.id === "hcl" ? `${tm[1]}.${tm[2]}` : (tm[1] ?? tm[2] ?? "")).replace(/"/g, "");
        if (rawName && !CALL_SKIP.has(rawName)) {
          const isImpl = spec.id === "rust" && /^\s*impl\b/.test(line);
          if (!isImpl) {
            const id = `sym:${repo.repo_id}:${f.path}#${rawName}`;
            addNode({ logical_node_id: id, file_path: f.path, symbol_name: rawName, kind: spec.typeKind, line: i + 1, precision_tier: "LEXICAL_CANDIDATE", summary_text: `${spec.id} ${rawName} in ${f.path}:${i + 1}` });
            addEdge({ from_node_id: repoNodeId, to_node_id: id, edge_kind: "CONTAINS", precision_tier: "LEXICAL_CANDIDATE" });
            symIds.push(id); if (!polyPrimary.has(f.path)) polyPrimary.set(f.path, id);
          }
          if (spec.indentScoped || opens > 0 || trimmed.endsWith(":")) activeType = { name: rawName, depth: spec.indentScoped ? indent : depth + 1 };
        }
      } else if (fm) {
        const bare = fm[1] ?? fm[2];
        if (bare && !CALL_SKIP.has(bare)) {
          const qual = activeType && !bare.includes(".") ? `${activeType.name}.${bare}` : bare;
          const id = `sym:${repo.repo_id}:${f.path}#${qual}`;
          addNode({ logical_node_id: id, file_path: f.path, symbol_name: qual, kind: spec.fnKind, line: i + 1, precision_tier: "LEXICAL_CANDIDATE", summary_text: `${spec.id} fn ${qual} in ${f.path}:${i + 1}` });
          addEdge({ from_node_id: repoNodeId, to_node_id: id, edge_kind: "CONTAINS", precision_tier: "LEXICAL_CANDIDATE" });
          symIds.push(id); if (!polyPrimary.has(f.path)) polyPrimary.set(f.path, id);
          pushMap(polySymByName, qual, id); pushMap(polySymByName, bare, id);
          declaredFnId = id;
        }
      }
      if (declaredFnId && (spec.indentScoped || opens > 0)) fnStack.push({ id: declaredFnId, depth: spec.indentScoped ? indent : depth + 1 });
      lineOwner.push(fnStack[fnStack.length - 1]?.id ?? declaredFnId ?? null);
      if (!spec.indentScoped) {
        depth = Math.max(0, depth + opens - closes);
        while (fnStack.length > 0 && depth < fnStack[fnStack.length - 1]!.depth) fnStack.pop();
        if (activeType && depth < activeType.depth && (opens > 0 || closes > 0)) activeType = null;
      }
    }
    const imports: string[] = [];
    if (spec.impRe) {
      spec.impRe.lastIndex = 0;
      for (let im: RegExpExecArray | null; (im = spec.impRe.exec(content)) !== null; ) {
        const rawSpec = im[1] ?? im[2];
        const target = rawSpec ? resolvePolyImport(f.path, rawSpec, repoPaths) : null;
        if (target && target !== f.path) imports.push(target);
      }
    }
    polyParsed.push({ path: f.path, lines, lineOwner, imports: [...new Set(imports)], symIds });
  }
  for (const pf of polyParsed) {
    const srcNode = pf.symIds[0] ?? repoNodeId, impSet = new Set(pf.imports);
    for (const tf of impSet) { const tgt = polyPrimary.get(tf); if (tgt) addEdge({ from_node_id: srcNode, to_node_id: tgt, edge_kind: "IMPORTS", precision_tier: "LEXICAL_CANDIDATE" }); }
    for (let i = 0; i < pf.lines.length; i++) {
      const callerId = pf.lineOwner[i]; if (!callerId) continue;
      CALL_RE.lastIndex = 0;
      for (let cm: RegExpExecArray | null; (cm = CALL_RE.exec(pf.lines[i]!)) !== null; ) {
        const callee = cm[1]!; if (CALL_SKIP.has(callee)) continue;
        for (const tid of polySymByName.get(callee) ?? []) {
          const tf = nodeMap.get(tid)?.file_path;
          if (tf && (tf === pf.path || impSet.has(tf))) addEdge({ from_node_id: callerId, to_node_id: tid, edge_kind: "CALLS", precision_tier: "LEXICAL_CANDIDATE" });
        }
      }
    }
  }

  // 3. Cross-boundary seams (SCHEMA_VERIFIED or LEXICAL_CANDIDATE from extractSeams)
  for (const s of seams) {
    const label = s.name ? `${s.kind}:${s.name}` : s.kind, id = `seam:${repo.repo_id}:${s.file}:${s.line}#${label}`;
    addNode({ logical_node_id: id, file_path: s.file, symbol_name: label, kind: "seam", line: s.line, precision_tier: s.precision_tier, summary_text: `Seam ${label} (${s.precision_tier}) at ${s.file}:${s.line}` });
    addEdge({ from_node_id: repoNodeId, to_node_id: id, edge_kind: "EXPOSES_SEAM", precision_tier: s.precision_tier });
  }

  // 4. Universal file-module fallback for docs/configs/unrecognized-language repos (fills remaining budget after symbols & seams)
  const coveredFiles = new Set([...nodeMap.values()].map((n) => n.file_path));
  let droppedFileModules = false;
  for (const f of repo.files) {
    if (coveredFiles.has(f.path)) continue;
    if (nodeMap.size >= maxNodes) { droppedFileModules = true; break; }
    const id = `file:${repo.repo_id}:${f.path}`;
    addNode({ logical_node_id: id, file_path: f.path, symbol_name: f.path, kind: "file_module", line: 1, precision_tier: "LEXICAL_CANDIDATE", summary_text: `File module ${f.path} (${f.size}B)` });
    addEdge({ from_node_id: repoNodeId, to_node_id: id, edge_kind: "CONTAINS", precision_tier: "LEXICAL_CANDIDATE" });
  }

  const allNodes = [...nodeMap.values()].sort((a, b) => cmpCodeUnit(a.logical_node_id, b.logical_node_id));
  const truncatedNodes = allNodes.length > maxNodes || droppedFileModules;
  const nodes = allNodes.slice(0, maxNodes);
  const keptIds = new Set<string>([repoNodeId, ...nodes.map((n) => n.logical_node_id)]);

  const allEdges = [...edgeMap.values()]
    .filter((e) => keptIds.has(e.from_node_id) && keptIds.has(e.to_node_id))
    .sort((a, b) => cmpCodeUnit(`${a.from_node_id}\0${a.to_node_id}\0${a.edge_kind}`, `${b.from_node_id}\0${b.to_node_id}\0${b.edge_kind}`));
  const truncatedEdges = allEdges.length > maxEdges;
  const edges = allEdges.slice(0, maxEdges);
  const truncated = truncatedNodes || truncatedEdges;

  const graph_sha256 = sha256Hex(canonicalJson({ v: "bp-code-graph/1", nodes, edges, truncated }));
  return { nodes, edges, truncated, graph_sha256 };
}
