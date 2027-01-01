/**
 * Standalone wall-clock benchmark for the Tier-0 context assembler (NOT a `bun test` file: no `.test.ts` suffix, so the gate suite never
 * flakes on host load). Run: `bun run tests/perf-curation-s1.ts`. Exit 0 iff 10,000-node cold p95 <= 50 ms AND warm (Merkle skip) p95 <= 2 ms.
 */
import { loadavg } from "node:os";
import { createHash } from "node:crypto";
import { assembleContext, clearContextCache, type ContextCandidate } from "../packages/query-plane/src/context-assembler.ts";

const N = 10_000, ITERS = 24, WARMUP = 3, COLD_MAX_MS = 50, WARM_MAX_MS = 2;
const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const pct = (xs: number[], p: number) => [...xs].sort((a, b) => a - b)[Math.min(xs.length - 1, Math.ceil((p / 100) * xs.length) - 1)]!;
const fixture = (): ContextCandidate[] => Array.from({ length: N }, (_, i) => {
  const text = `node ${i}: ${"lorem ipsum dolor sit amet ".repeat(4)}`;
  return {
    id: `n${String(i).padStart(5, "0")}`, text, content_sha256: sha(text), taint_rank: i % 3, topology: (["code", "symbol", "ticket", "prose", "doc"] as const)[i % 5]!,
    kind: i < 4 ? "rule_band1" : i < 8 ? "rule_band2" : i % 11 === 0 ? "context" : "evidence", ranks: [i + 1, ((i * 7919) % N) + 1],
    ...(i % 5 >= 3 ? { unit: { doc: `d${i % 50}`, section: i } } : {}),
  };
});
const o = { query: "how does billing retry?", budgetBytes: 6000, as_of: "2026-06-01T00:00:00Z" };
const cold: number[] = [], warm: number[] = [];
console.log(`PERF_HOST loadavg(1/5/15)=${loadavg().map((x) => x.toFixed(2)).join("/")} cpus=${navigator.hardwareConcurrency}`);
for (let it = -WARMUP; it < ITERS; it++) { // it < 0: untimed JIT warm-up
  const cands = fixture();
  clearContextCache(); Bun.gc(true); // symmetric: a fresh heap before BOTH timed sections
  let t = performance.now(); const p = assembleContext(cands, o); const c = performance.now() - t;
  if (p.merkle_cache_hit || p.llm_calls !== 0) throw new Error("cold path invariant violated");
  Bun.gc(true);
  t = performance.now(); const p2 = assembleContext(cands, o); const w = performance.now() - t;
  if (!p2.merkle_cache_hit || p2.llm_calls !== 0 || p2.text !== p.text) throw new Error("warm path invariant violated");
  if (it >= 0) { cold.push(c); warm.push(w); }
}
const [c50, c95, w50, w95] = [pct(cold, 50), pct(cold, 95), pct(warm, 50), pct(warm, 95)];
console.log(`PERF n=${N} iters=${ITERS} cold p50=${c50.toFixed(2)}ms p95=${c95.toFixed(2)}ms max=${Math.max(...cold).toFixed(2)}ms | warm p50=${w50.toFixed(3)}ms p95=${w95.toFixed(3)}ms`);
const ok = c95 <= COLD_MAX_MS && w95 <= WARM_MAX_MS;
console.log(`${ok ? "PASS" : "FAIL"} observed: cold p95 ${c95.toFixed(2)} <= ${COLD_MAX_MS} ms, warm p95 ${w95.toFixed(3)} <= ${WARM_MAX_MS} ms`);
process.exit(ok ? 0 : 1);
