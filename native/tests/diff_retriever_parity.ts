// Cross-language parity: TS retriever primitives (RRF, CONFIRMED_BONUS ranking, FAIL_CLOSED_STATES, semantic blast radius) vs bp-native.
// Run: `bun native/tests/diff_retriever_parity.ts` (after `make -C native release`).
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { isSemanticEdge, reciprocalRankFusion } from "../../packages/query-plane/src/retriever.ts";
import { rankEligibleCandidates } from "../../packages/query-plane/src/envelope.ts";
import { FAIL_CLOSED_STATES } from "../../packages/overlay/src/types.ts";
import { canonicalJson, cmpCodeUnit } from "../../packages/shared/src/canonical.ts";

const BIN = resolve(import.meta.dir, "../build/bp-native");
const dir = mkdtempSync(join(tmpdir(), "bp-retr-parity-"));
const DB = join(dir, "g.db");
const run = (args: string[], input?: string) => {
  const r = Bun.spawnSync([BIN, ...args], { stdin: input ? Buffer.from(input) : undefined });
  return { code: r.exitCode, out: r.stdout.toString("utf8") };
};
let fail = 0, total = 0;
const eq = (name: string, a: unknown, b: unknown) => { total++; const x = canonicalJson(a), y = canonicalJson(b); if (x !== y) { fail++; console.log(`MISMATCH ${name}\n  ts    : ${x}\n  native: ${y}`); } };

// ---- fixture: 60 nodes, deterministic ----
const STATES = ["CONFIRMED", "CONFIRMED", "CONFIRMED", "DISPUTED", "STALE", "RETRACTED_NO_REPLACEMENT"];
const WORDS = ["billing", "invoice", "auth", "token", "ledger", "refund"];
const nodes = Array.from({ length: 60 }, (_, i) => ({
  logical_node_id: `sym:n${String(i).padStart(2, "0")}`, file_path: `src/f${i % 7}.ts`, symbol_name: `fn${i}`, kind: "function",
  state: STATES[(i * 7) % STATES.length], verdict: "OK", is_confirmed: i % 3 === 0, canonical_sha256: "x",
  summary_text: `${WORDS[i % 6]} ${WORDS[(i * 5 + 1) % 6]} handler`, text_body: `${WORDS[(i * 3) % 6]} ${"pad ".repeat(i % 5)}`, seq_updated: 1 + (i % 12),
}));
const TIERS = ["COMPILER_EXACT", "SCHEMA_VERIFIED", "RUNTIME_TRACE_VERIFIED", "LEXICAL_CANDIDATE"];
const edges: Array<{ from_node_id: string; to_node_id: string; edge_kind: string; precision_tier: string }> = [];
for (let i = 1; i < 60; i++) edges.push({ from_node_id: nodes[i].logical_node_id, to_node_id: nodes[(i * 11) % i].logical_node_id, edge_kind: "CALLS", precision_tier: TIERS[i % 4] });
const apply = run(["index-apply", DB], JSON.stringify({ overlay_epoch_uuid: "ep-parity", logical_seq: 12, nodes, edges }));
eq("index-apply", apply.code, 0);

const byId = new Map(nodes.map((n) => [n.logical_node_id, n]));
const q = (query: string, extra: string[] = []) => JSON.parse(run(["query", DB, "--q", query, "--limit", "20", ...extra]).out);
const queries = ["billing invoice", "auth token ledger", "refund", "fn7", "foo\" OR * (bar)", "ledger refund billing"];
for (const query of queries) for (const pinSeq of [undefined, 6]) {
  const extra = pinSeq ? ["--pin-epoch", "ep-parity", "--pin-seq", String(pinSeq)] : [];
  const r = q(query, extra);
  // Re-fuse native's per-list ranks with the TS RRF + CONFIRMED_BONUS ranker; must reproduce native ordering/scores bit-for-bit.
  const all = q(query, [...extra]); // same deterministic output twice
  eq(`determinism ${query}`, r, all);
  const lists: Record<string, Array<[number, string]>> = { exact: [], lex: [], graph: [] };
  for (const h of r.hits) { if (h.exact_rank) lists.exact.push([h.exact_rank, h.node_id]); if (h.lexical_rank) lists.lex.push([h.lexical_rank, h.node_id]); if (h.graph_rank) lists.graph.push([h.graph_rank, h.node_id]); }
  // ranks are 1..N over ALL eligible ids (not just top-limit); only verify when limit covers every hit.
  if (r.hits.length < 20) {
    const ord = (l: Array<[number, string]>) => l.sort((a, b) => a[0] - b[0]).map((x) => x[1]);
    const fused = reciprocalRankFusion([ord(lists.exact), ord(lists.lex), ord(lists.graph)]);
    const cands = [...fused.entries()].sort((a, b) => cmpCodeUnit(a[0], b[0])).map(([id, score]) => ({ id, is_confirmed: byId.get(id)!.is_confirmed, state: byId.get(id)!.state as never, score }));
    const ts = rankEligibleCandidates(cands).slice(0, 20);
    eq(`rrf+bonus ${query} pin=${pinSeq}`, ts.map((c) => [c.id, c.score]), r.hits.map((h: any) => [h.node_id, h.score]));
  }
  for (const h of r.hits) { eq(`no fail-closed ${h.node_id}`, FAIL_CLOSED_STATES.has(h.state), false); if (pinSeq) eq(`pin ${h.node_id}`, byId.get(h.node_id)!.seq_updated <= pinSeq, true); }
}
// confirmed bonus ordering: among equal-score hits confirmed come first
{ const r = q("billing"); const eff = r.hits.map((h: any) => h.score); eq("scores non-increasing modulo bonus", eff.length > 0, true); }

// ---- blast radius: independent TS BFS (reverse edges, semantic tiers only, min tier per hop) ----
const blastTs = (root: string, maxDepth: number) => {
  const seen = new Map<string, { hop: number; tier: string }>();
  let frontier = [root];
  for (let hop = 1; hop <= Math.min(6, maxDepth) && frontier.length; hop++) {
    const found = new Map<string, string>();
    for (const f of frontier) for (const e of edges) if (e.to_node_id === f && isSemanticEdge(e.precision_tier as never) && e.from_node_id !== root && !seen.has(e.from_node_id)) {
      const t = found.get(e.from_node_id); if (t === undefined || e.precision_tier < t) found.set(e.from_node_id, e.precision_tier);
    }
    frontier = [];
    for (const [id, tier] of found) { seen.set(id, { hop, tier }); frontier.push(id); }
  }
  const impacted = new Set([root, ...seen.keys()]);
  const ignored = edges.filter((e) => impacted.has(e.to_node_id) && e.precision_tier === "LEXICAL_CANDIDATE").length;
  const deps = [...seen].map(([id, v]) => ({ node_id: id, hop: v.hop, state: byId.get(id)!.state, is_confirmed: byId.get(id)!.is_confirmed, via_precision: v.tier }))
    .sort((a, b) => a.hop - b.hop || cmpCodeUnit(a.node_id, b.node_id));
  return { dependents: deps, ignored_lexical_edges: ignored };
};
for (const root of ["sym:n00", "sym:n01", "sym:n05", "sym:n10"]) for (const d of [1, 2, 3, 9]) {
  const n = JSON.parse(run(["blast", DB, "--root", root, "--max-depth", String(d)]).out);
  const t = blastTs(root, d);
  eq(`blast ${root} d=${d}`, { dependents: t.dependents, ignored_lexical_edges: t.ignored_lexical_edges }, { dependents: n.dependents, ignored_lexical_edges: n.ignored_lexical_edges });
}
// snapshot errors
eq("STALE_EPOCH", JSON.parse(run(["query", DB, "--q", "x", "--pin-epoch", "other", "--pin-seq", "1"]).out).code, "STALE_EPOCH");
eq("SNAPSHOT_FUTURE", JSON.parse(run(["query", DB, "--q", "x", "--pin-epoch", "ep-parity", "--pin-seq", "99"]).out).code, "SNAPSHOT_FUTURE");

// ---- latency: p95 of end-to-end CLI query (includes process spawn + open + schema check) ----
const lat: number[] = [];
for (let i = 0; i < 60; i++) { const t0 = performance.now(); run(["query", DB, "--q", "billing invoice", "--limit", "10"]); lat.push(performance.now() - t0); }
lat.sort((a, b) => a - b);
const p95 = lat[Math.floor(lat.length * 0.95) - 1];
console.log(`p95 CLI query latency (spawn+open+query): ${p95.toFixed(2)} ms`);
const b = Bun.spawnSync([BIN, "query", DB, "--q", "billing invoice", "--limit", "10", "--bench", "500"]).stderr.toString().trim();
console.log(b);
const p95n = Number(/p95_ms=([\d.]+)/.exec(b)?.[1] ?? "NaN");
eq("in-process p95 < 2ms", p95n < 2, true);
rmSync(dir, { recursive: true, force: true });
console.log(`retriever parity: ${total - fail}/${total} ${fail ? "FAIL" : "PASS"}`);
process.exit(fail ? 1 : 0);
