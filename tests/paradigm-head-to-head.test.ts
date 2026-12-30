import { describe, expect, test } from "bun:test";
import { runParadigmHeadToHead } from "../benchmarks/paradigm_head_to_head.ts";
import { VerifyingMemoKernel } from "../packages/memo-kernel/src/kernel.ts";

const expectProps = (o: object, want: Record<string, unknown>) => {
  for (const [k, v] of Object.entries(want)) expect((o as Record<string, unknown>)[k], k).toEqual(v);
};

describe("Wave 5 Tie-Breaker — S25 Clean-Sheet Paradigm vs v5 Head-to-Head Micro-Spike", () => {
  test("135-case 9-class varied corpus proves file-backed S25 kernel achieves 0 false_fresh, 0 clean_mismatch, 0% false_stale, and >3x measured LOC reduction", () => {
    const r = runParadigmHeadToHead(15);
    expectProps(r, { corpus_cases: 135, decision: "ADOPT_S25_HYBRID_KERNEL" });
    expectProps(r.s25_memo_kernel, { passes_hard_gates: true, persisted_across_reopen: true, false_fresh: 0, clean_vs_incremental_mismatch: 0, false_stale: 0 });
    expect(r.loc_reduction_ratio).toBeGreaterThanOrEqual(3);
    expectProps(r.v5_baseline.class_failures, { flag_change: 0, include_shadow_negative_dep: 15, revert_after_retract: 15 });
    expectProps(r.v5_baseline, { false_fresh: 30, false_stale: 15 });
  });
  test("VerifyingMemoKernel handles cycles fail-closed (UNKNOWN), S25-04 global env key closure, and 3-valued relational verdict", () => {
    const k = new VerifyingMemoKernel();
    try {
      k.registerRule("a", { code_digest: "1", fn: (key, ctx) => ctx.evalRule("b", key).value });
      k.registerRule("b", { code_digest: "1", fn: (key, ctx) => ctx.evalRule("a", key).value });
      const cyc = k.evaluate("a", "x");
      expect(cyc.state).toBe("UNKNOWN");
      expect(cyc.reason).toContain("MEMO_CYCLE");
      k.registerRule("pure", { code_digest: "1", fn: (key) => `v:${key}` });
      k.setEnv("compiler", "clang-21");
      const r1 = k.evaluate("pure", "k1");
      k.setEnv("compiler", "clang-22");
      const r2 = k.evaluate("pure", "k1");
      expect(r1.node).not.toBe(r2.node);
      expect(r2.cache_hit).toBe(false);
      const rows = k.evaluateRelationalVerdict([
        { src: "leaf", dst: "mid", pinned: "h_mid" }, { src: "mid", dst: "root", pinned: "h_root" }, { src: "root", dst: "mid", pinned: "h_mid" },
        { src: "missing_dep_node", dst: "absent_fact", pinned: "h_x" }, { src: "stale_node", dst: "changed_fact", pinned: "h_old" },
      ], { mid: "h_mid", root: "h_root", absent_fact: null, changed_fact: "h_new" }, ["root"]);
      const map = new Map(rows.map((row) => [`${row.id}:${row.why}`, row.root]));
      for (const [key, root] of [["leaf:RETRACTED", "root"], ["mid:RETRACTED", "root"], ["missing_dep_node:UNKNOWN", "absent_fact"], ["stale_node:STALE", "changed_fact"]]) expect(map.get(key)).toBe(root);
    } finally { k.close(); }
  });
});
