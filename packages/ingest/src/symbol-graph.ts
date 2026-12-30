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
import { stripCommentsAndStrings } from "../../../forge/truth1-static/closure-hash.ts";
import type { ClangExtraction } from "../../../forge/truth1-static/scip-clang-adapter.ts";
import type { Seam } from "../../../forge/truth1-static/seam-extractor.ts";
import type { PrecisionTier } from "../../overlay/src/types.ts";
import { canonicalJson, cmpCodeUnit, sha256Hex } from "../../shared/src/canonical.ts";
import { getRepoFileContent, type IngestedRepo } from "./repo-intake.ts";

export const DEFAULT_MAX_GRAPH_NODES = 500;
export const DEFAULT_MAX_GRAPH_EDGES = 1500;

export type SymbolNodeKind =
  | "cpp_record"
  | "cpp_function"
  | "cpp_header"
  | "ts_function"
  | "ts_class"
  | "ts_module"
  | "go_function"
  | "go_type"
  | "seam";

export type GraphEdgeKind = "CONTAINS" | "INCLUDES" | "IMPORTS" | "CALLS" | "EXPOSES_SEAM";

export interface ExtractedSymbolNode {
  logical_node_id: string;
  file_path: string;
  symbol_name: string;
  kind: SymbolNodeKind;
  line: number | null;
  precision_tier: PrecisionTier;
  summary_text: string;
}

export interface ExtractedGraphEdge {
  from_node_id: string;
  to_node_id: string;
  edge_kind: GraphEdgeKind;
  precision_tier: PrecisionTier;
}

export interface CodeGraphExtraction {
  nodes: ExtractedSymbolNode[];
  edges: ExtractedGraphEdge[];
  truncated: boolean;
  graph_sha256: string;
}

export interface BuildCodeGraphOptions {
  maxGraphNodes?: number;
  maxGraphEdges?: number;
}

const TS_JS_RE = /\.(ts|tsx|mts|cts|js|jsx|mjs|cjs)$/i;
const GO_RE = /\.go$/i;
const TS_DECL_RE = /^\s*(?:export\s+(?:default\s+)?)?(?:(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*[<(]|class\s+([A-Za-z_$][\w$]*)\b|(?:const|let)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>)/;
const TS_IMPORT_RE = /(?:\b(?:import|export)\s+(?:type\s+)?(?:[^;]*?\bfrom\s+)?|\b(?:import|require)\s*\(\s*)["'](\.[^"'\n]+)["']/g;
const GO_FUNC_RE = /^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(/;
const GO_TYPE_RE = /^\s*type\s+([A-Za-z_]\w*)\s+(?:struct|interface)\b/;
const CALL_RE = /\b([A-Za-z_$][\w$]{1,63})\s*\(/g;
const CALL_SKIP = new Set([
  "if", "for", "while", "switch", "catch", "return", "typeof", "new", "await", "function", "class",
  "super", "import", "export", "describe", "test", "it", "expect", "console", "JSON", "Object",
  "Array", "String", "Number", "Boolean", "Map", "Set", "Error", "Promise", "Math", "Date", "RegExp",
]);

function resolveRepoImport(fromFile: string, spec: string, repoPaths: ReadonlySet<string>): string | null {
  const base = posix.normalize(posix.join(dirname(fromFile), spec));
  if (base.startsWith("..")) return null;
  if (repoPaths.has(base)) return base;
  const stem = base.replace(/\.(js|jsx|mjs|cjs)$/i, "");
  for (const ext of [".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", "/index.ts", "/index.tsx", "/index.js"]) {
    const cand = stem + ext;
    if (repoPaths.has(cand)) return cand;
  }
  return null;
}

function normalizeHeaderRel(hdr: string, repoPaths: ReadonlySet<string>): string | null {
  const clean = normalize(hdr).replace(/\\/g, "/").replace(/^\.\//, "");
  if (repoPaths.has(clean)) return clean;
  for (const p of repoPaths) {
    if (clean.endsWith(`/${p}`)) return p;
  }
  return null;
}

export function buildCodeGraph(
  repoRoot: string,
  repo: IngestedRepo,
  clangByFile: ReadonlyArray<{ file: string; extraction: ClangExtraction }>,
  seams: readonly Seam[],
  opts: BuildCodeGraphOptions = {},
): CodeGraphExtraction {
  const maxNodes = Number.isFinite(opts.maxGraphNodes) && (opts.maxGraphNodes ?? 0) >= 0 ? Math.floor(opts.maxGraphNodes!) : DEFAULT_MAX_GRAPH_NODES;
  const maxEdges = Number.isFinite(opts.maxGraphEdges) && (opts.maxGraphEdges ?? 0) >= 0 ? Math.floor(opts.maxGraphEdges!) : DEFAULT_MAX_GRAPH_EDGES;
  const repoNodeId = `repo:${repo.repo_id}`;
  const repoPaths = new Set(repo.files.map((f) => f.path));

  const nodeMap = new Map<string, ExtractedSymbolNode>();
  const edgeMap = new Map<string, ExtractedGraphEdge>();
  const addNode = (n: ExtractedSymbolNode) => {
    if (!nodeMap.has(n.logical_node_id)) nodeMap.set(n.logical_node_id, n);
  };
  const addEdge = (e: ExtractedGraphEdge) => {
    if (e.from_node_id === e.to_node_id) return;
    const k = `${e.from_node_id}\0${e.to_node_id}\0${e.edge_kind}\0${e.precision_tier}`;
    if (!edgeMap.has(k)) edgeMap.set(k, e);
  };

  // 1. C/C++ Clang AST symbols & in-repo header edges (COMPILER_EXACT only when ex.ok)
  for (const { file, extraction: ex } of clangByFile) {
    if (!ex.ok || ex.precision_tier !== "COMPILER_EXACT") continue;
    const fileSymIds: string[] = [];
    for (const rec of ex.records) {
      const id = `sym:${repo.repo_id}:${file}#${rec.name}`;
      fileSymIds.push(id);
      const align = rec.effective_alignas !== null ? ` alignas(${rec.effective_alignas})` : "";
      addNode({
        logical_node_id: id,
        file_path: file,
        symbol_name: rec.name,
        kind: "cpp_record",
        line: rec.line,
        precision_tier: "COMPILER_EXACT",
        summary_text: `C++ ${rec.kind} ${rec.name} in ${file}${rec.line ? `:${rec.line}` : ""} (${rec.fields.length} field(s)${align})`,
      });
      addEdge({ from_node_id: repoNodeId, to_node_id: id, edge_kind: "CONTAINS", precision_tier: "COMPILER_EXACT" });
    }
    for (const fn of ex.functions) {
      const id = `sym:${repo.repo_id}:${file}#${fn.name}`;
      fileSymIds.push(id);
      addNode({
        logical_node_id: id,
        file_path: file,
        symbol_name: fn.name,
        kind: "cpp_function",
        line: fn.line,
        precision_tier: "COMPILER_EXACT",
        summary_text: `C++ function ${fn.name} in ${file}${fn.line ? `:${fn.line}` : ""}`,
      });
      addEdge({ from_node_id: repoNodeId, to_node_id: id, edge_kind: "CONTAINS", precision_tier: "COMPILER_EXACT" });
    }
    for (const rawHdr of ex.transitive_headers) {
      const hdrRel = normalizeHeaderRel(rawHdr, repoPaths);
      if (!hdrRel || hdrRel === file) continue;
      const hdrId = `hdr:${repo.repo_id}:${hdrRel}`;
      addNode({
        logical_node_id: hdrId,
        file_path: hdrRel,
        symbol_name: hdrRel,
        kind: "cpp_header",
        line: null,
        precision_tier: "COMPILER_EXACT",
        summary_text: `C++ header ${hdrRel} included by ${file}`,
      });
      addEdge({ from_node_id: repoNodeId, to_node_id: hdrId, edge_kind: "CONTAINS", precision_tier: "COMPILER_EXACT" });
      for (const symId of fileSymIds) {
        addEdge({ from_node_id: symId, to_node_id: hdrId, edge_kind: "INCLUDES", precision_tier: "COMPILER_EXACT" });
      }
    }
  }

  // 2. Static TypeScript/JavaScript & Go symbols + imports + calls (strictly LEXICAL_CANDIDATE)
  const filePrimarySym = new Map<string, string>();
  const symByName = new Map<string, string[]>();
  const tsParsedFiles: Array<{ path: string; stripped: string; imports: string[]; symIds: string[] }> = [];

  for (const f of repo.files) {
    const content = getRepoFileContent(repoRoot, repo, f.path);
    if (!content) continue;
    if (TS_JS_RE.test(f.path)) {
      const stripped = stripCommentsAndStrings(content, false, true, false, false, "js");
      const withStr = stripCommentsAndStrings(content, true, true, false, false, "js");
      const lines = stripped.split("\n");
      const symIds: string[] = [];
      for (let i = 0; i < lines.length; i++) {
        const m = TS_DECL_RE.exec(lines[i]!);
        if (!m) continue;
        const name = m[1] ?? m[2] ?? m[3];
        if (!name) continue;
        const kind: SymbolNodeKind = m[2] ? "ts_class" : "ts_function";
        const id = `sym:${repo.repo_id}:${f.path}#${name}`;
        addNode({
          logical_node_id: id,
          file_path: f.path,
          symbol_name: name,
          kind,
          line: i + 1,
          precision_tier: "LEXICAL_CANDIDATE",
          summary_text: `${kind === "ts_class" ? "TS/JS class" : "TS/JS function"} ${name} in ${f.path}:${i + 1}`,
        });
        addEdge({ from_node_id: repoNodeId, to_node_id: id, edge_kind: "CONTAINS", precision_tier: "LEXICAL_CANDIDATE" });
        symIds.push(id);
        if (!filePrimarySym.has(f.path)) filePrimarySym.set(f.path, id);
        const list = symByName.get(name) ?? [];
        list.push(id);
        symByName.set(name, list);
      }
      const imports: string[] = [];
      TS_IMPORT_RE.lastIndex = 0;
      for (let im: RegExpExecArray | null; (im = TS_IMPORT_RE.exec(withStr)) !== null; ) {
        const target = resolveRepoImport(f.path, im[1]!, repoPaths);
        if (target) imports.push(target);
      }
      tsParsedFiles.push({ path: f.path, stripped, imports, symIds });
    } else if (GO_RE.test(f.path)) {
      const stripped = stripCommentsAndStrings(content, false, true, false, false, "go");
      const lines = stripped.split("\n");
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i]!;
        const fm = GO_FUNC_RE.exec(line);
        const tm = fm ? null : GO_TYPE_RE.exec(line);
        const name = fm?.[1] ?? tm?.[1];
        if (!name) continue;
        const kind: SymbolNodeKind = fm ? "go_function" : "go_type";
        const id = `sym:${repo.repo_id}:${f.path}#${name}`;
        addNode({
          logical_node_id: id,
          file_path: f.path,
          symbol_name: name,
          kind,
          line: i + 1,
          precision_tier: "LEXICAL_CANDIDATE",
          summary_text: `${kind === "go_function" ? "Go func" : "Go type"} ${name} in ${f.path}:${i + 1}`,
        });
        addEdge({ from_node_id: repoNodeId, to_node_id: id, edge_kind: "CONTAINS", precision_tier: "LEXICAL_CANDIDATE" });
      }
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
      const targetSym = filePrimarySym.get(targetFile) ?? ensureTsModule(targetFile);
      addEdge({ from_node_id: srcNode, to_node_id: targetSym, edge_kind: "IMPORTS", precision_tier: "LEXICAL_CANDIDATE" });
    }
    if (tf.symIds.length > 0) {
      CALL_RE.lastIndex = 0;
      const seenCalls = new Set<string>();
      for (let cm: RegExpExecArray | null; (cm = CALL_RE.exec(tf.stripped)) !== null; ) {
        const callee = cm[1]!;
        if (CALL_SKIP.has(callee) || seenCalls.has(callee)) continue;
        seenCalls.add(callee);
        const candidates = symByName.get(callee);
        if (!candidates) continue;
        for (const targetId of candidates) {
          const targetFile = nodeMap.get(targetId)?.file_path;
          if (!targetFile) continue;
          if (targetFile === tf.path || importedTargets.has(targetFile)) {
            addEdge({ from_node_id: srcNode, to_node_id: targetId, edge_kind: "CALLS", precision_tier: "LEXICAL_CANDIDATE" });
          }
        }
      }
    }
  }

  // 3. Cross-boundary seams (SCHEMA_VERIFIED or LEXICAL_CANDIDATE from extractSeams)
  for (const s of seams) {
    const label = s.name ? `${s.kind}:${s.name}` : s.kind;
    const id = `seam:${repo.repo_id}:${s.file}:${s.line}#${label}`;
    addNode({
      logical_node_id: id,
      file_path: s.file,
      symbol_name: label,
      kind: "seam",
      line: s.line,
      precision_tier: s.precision_tier,
      summary_text: `Seam ${label} (${s.precision_tier}) at ${s.file}:${s.line}`,
    });
    addEdge({ from_node_id: repoNodeId, to_node_id: id, edge_kind: "EXPOSES_SEAM", precision_tier: s.precision_tier });
  }

  const allNodes = [...nodeMap.values()].sort((a, b) => cmpCodeUnit(a.logical_node_id, b.logical_node_id));
  const truncatedNodes = allNodes.length > maxNodes;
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
