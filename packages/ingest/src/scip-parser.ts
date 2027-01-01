/** Zero-dep SCIP `index.scip` protobuf decoder -> COMPILER_EXACT nodes/edges. Fails closed (throws ScipDecodeError) on malformed input. */
import { cmpCodeUnit } from "../../shared/src/canonical.ts";
import type { ExtractedGraphEdge, ExtractedSymbolNode } from "./symbol-graph.ts";

export class ScipDecodeError extends Error { constructor(m: string) { super(`SCIP_DECODE_ERROR: ${m}`); } }
type Field = { n: number; w: number; v: number; b?: Uint8Array };

function* fields(buf: Uint8Array): Generator<Field> {
  let p = 0;
  const varint = (): number => {
    let r = 0, mul = 1;
    for (let i = 0; i < 10; i++) {
      if (p >= buf.length) throw new ScipDecodeError("truncated varint");
      const b = buf[p++]!; r += (b & 0x7f) * mul; mul *= 128;
      if (!(b & 0x80)) return r;
    }
    throw new ScipDecodeError("varint too long");
  };
  while (p < buf.length) {
    const tag = varint(), n = Math.floor(tag / 8), w = tag % 8;
    if (n === 0) throw new ScipDecodeError("field 0");
    if (w === 0) yield { n, w, v: varint() };
    else if (w === 2) { const l = varint(); if (p + l > buf.length) throw new ScipDecodeError("truncated field"); yield { n, w, v: l, b: buf.subarray(p, p + l) }; p += l; }
    else if (w === 1 || w === 5) { const l = w === 1 ? 8 : 4; if (p + l > buf.length) throw new ScipDecodeError("truncated fixed"); p += l; }
    else throw new ScipDecodeError(`bad wire type ${w}`);
  }
}
const td = new TextDecoder("utf-8", { fatal: true });
const str = (b: Uint8Array): string => { try { return td.decode(b); } catch { throw new ScipDecodeError("invalid utf8"); } };
function packedInts(b: Uint8Array): number[] { const out: number[] = []; let p = 0; while (p < b.length) { let r = 0, mul = 1, done = false; for (let i = 0; i < 10 && p < b.length; i++) { const x = b[p++]!; r += (x & 0x7f) * mul; mul *= 128; if (!(x & 0x80)) { done = true; break; } } if (!done) throw new ScipDecodeError("truncated packed int"); out.push(r); } return out; }

export interface ScipGraph { nodes: ExtractedSymbolNode[]; edges: ExtractedGraphEdge[]; documents: number; truncated: boolean; }

export function parseScipIndex(buf: Uint8Array, repoId: string, caps: { maxNodes?: number; maxEdges?: number } = {}): ScipGraph {
  const maxN = caps.maxNodes ?? 10_000, maxE = caps.maxEdges ?? 40_000;
  const nodes = new Map<string, ExtractedSymbolNode>(), edges = new Map<string, ExtractedGraphEdge>();
  let documents = 0, truncated = false;
  const addNode = (n: ExtractedSymbolNode) => { if (nodes.has(n.logical_node_id)) return true; if (nodes.size >= maxN) { truncated = true; return false; } nodes.set(n.logical_node_id, n); return true; };
  const addEdge = (from_node_id: string, to_node_id: string, edge_kind: ExtractedGraphEdge["edge_kind"]) => { const k = `${from_node_id}\0${to_node_id}\0${edge_kind}`; if (edges.has(k)) return; if (edges.size >= maxE) { truncated = true; return; } edges.set(k, { from_node_id, to_node_id, edge_kind, precision_tier: "COMPILER_EXACT" }); };
  const symId = (s: string) => `scip:${repoId}:${s}`;
  const pending: Array<[string, string, ExtractedGraphEdge["edge_kind"]]> = [];
  for (const f of fields(buf)) {
    if (f.n !== 2 || f.w !== 2) continue;
    documents++;
    let path = ""; const occ: Array<{ sym: string; line: number; def: boolean }> = [];
    for (const d of fields(f.b!)) {
      if (d.n === 1 && d.w === 2) path = str(d.b!);
      else if (d.n === 2 && d.w === 2) {
        let sym = "", roles = 0, range: number[] = [];
        for (const o of fields(d.b!)) { if (o.n === 1 && o.w === 2) range = packedInts(o.b!); else if (o.n === 2 && o.w === 2) sym = str(o.b!); else if (o.n === 3 && o.w === 0) roles = o.v; }
        if (sym && !sym.startsWith("local ")) occ.push({ sym, line: (range[0] ?? 0) + 1, def: (roles & 1) === 1 });
      }
    }
    if (!path || path.startsWith("/") || path.split("/").includes("..")) throw new ScipDecodeError("unsafe or missing relative_path");
    const doc = `scipdoc:${repoId}:${path}`;
    if (!addNode({ logical_node_id: doc, file_path: path, symbol_name: path, kind: "file_module", line: 1, precision_tier: "COMPILER_EXACT", summary_text: `SCIP document ${path}` })) continue;
    for (const o of occ.sort((a, b) => cmpCodeUnit(a.sym, b.sym) || a.line - b.line)) {
      const id = symId(o.sym), name = o.sym.split(" ").slice(4).join(" ") || o.sym;
      if (o.def) { if (!nodes.has(id) && !addNode({ logical_node_id: id, file_path: path, symbol_name: name, kind: "scip_symbol", line: o.line, precision_tier: "COMPILER_EXACT", summary_text: `SCIP symbol ${name}` })) continue; addEdge(doc, id, "DEFINES"); }
      else { pending.push([doc, id, "REFERENCES"]); if (/\(\)\.$/.test(o.sym)) pending.push([doc, id, "CALLS"]); }
    }
  }
  for (const [a, b, k] of pending) if (nodes.has(b)) addEdge(a, b, k);
  const cmp = (a: string, b: string) => cmpCodeUnit(a, b);
  return { nodes: [...nodes.values()].sort((a, b) => cmp(a.logical_node_id, b.logical_node_id)), edges: [...edges.values()].sort((a, b) => cmp(`${a.from_node_id}\0${a.to_node_id}\0${a.edge_kind}`, `${b.from_node_id}\0${b.to_node_id}\0${b.edge_kind}`)), documents, truncated };
}
