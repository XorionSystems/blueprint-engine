import { describe, expect, test } from "bun:test";
import { runParadigmHeadToHead } from "../benchmarks/paradigm_head_to_head.ts";
import { VerifyingMemoKernel } from "../packages/memo-kernel/src/kernel.ts";

describe("Wave 5 Tie-Breaker — S25 Clean-Sheet Paradigm vs v5 Head-to-Head Micro-Spike", () => {
  test("135-case 9-class varied corpus proves file-backed S25 kernel achieves 0 false_fresh, 0 clean_mismatch, 0% false_stale, and >3x measured LOC reduction", () => {
    const report = runParadigmHeadToHead(15);
    expect(report.corpus_cases).toBe(135);

    // S25 challenger passes all live measured hard gates (zero hardcoded path-count constants!)
    expect(report.s25_memo_kernel.passes_hard_gates).toBe(true);
    expect(report.s25_memo_kernel.persisted_across_reopen).toBe(true);
    expect(report.s25_memo_kernel.false_fresh).toBe(0);
    expect(report.s25_memo_kernel.clean_vs_incremental_mismatch).toBe(0);
    expect(report.s25_memo_kernel.false_stale).toBe(0);
    expect(report.loc_reduction_ratio).toBeGreaterThanOrEqual(3);

    // Post-Wave-5-hardening v5 closed flag_change (-O/-Wl now hashed in closure-hash.ts),
    // yet 2 structural soundness gaps + comment-only over-invalidation remain vs S25:
    expect(report.v5_baseline.class_failures.flag_change).toBe(0);
    expect(report.v5_baseline.class_failures.include_shadow_negative_dep).toBe(15);
    expect(report.v5_baseline.class_failures.revert_after_retract).toBe(15);
    expect(report.v5_baseline.false_fresh).toBe(30);
    expect(report.v5_baseline.false_stale).toBe(15);

    expect(report.decision).toBe("ADOPT_S25_HYBRID_KERNEL");
  });

  test("VerifyingMemoKernel handles cycles fail-closed (UNKNOWN), S25-04 global env key closure, and 3-valued relational verdict", () => {
    const k = new VerifyingMemoKernel();
    try {
      // Cycle returns UNKNOWN instead of throwing uncaught exception
      k.registerRule("a", { code_digest: "1", fn: (key, ctx) => ctx.evalRule("b", key).value });
      k.registerRule("b", { code_digest: "1", fn: (key, ctx) => ctx.evalRule("a", key).value });
      const cyc = k.evaluate("a", "x");
      expect(cyc.state).toBe("UNKNOWN");
      expect(cyc.reason).toContain("MEMO_CYCLE");

      // S25-04: global env change invalidates node key even if rule didn't explicitly call readEnv
      k.registerRule("pure", { code_digest: "1", fn: (key) => `v:${key}` });
      k.setEnv("compiler", "clang-21");
      const r1 = k.evaluate("pure", "k1");
      k.setEnv("compiler", "clang-22");
      const r2 = k.evaluate("pure", "k1");
      expect(r1.node).not.toBe(r2.node);
      expect(r2.cache_hit).toBe(false);

      // 3-valued relational verdict view detects RETRACTED, STALE, and UNKNOWN transitively without cycle hang
      const rows = k.evaluateRelationalVerdict(
        [
          { src: "leaf", dst: "mid", pinned: "h_mid" },
          { src: "mid", dst: "root", pinned: "h_root" },
          { src: "root", dst: "mid", pinned: "h_mid" },
          { src: "missing_dep_node", dst: "absent_fact", pinned: "h_x" },
          { src: "stale_node", dst: "changed_fact", pinned: "h_old" },
        ],
        { mid: "h_mid", root: "h_root", absent_fact: null, changed_fact: "h_new" },
        ["root"],
      );
      const map = new Map(rows.map((r) => [`${r.id}:${r.why}`, r.root]));
      expect(map.get("leaf:RETRACTED")).toBe("root");
      expect(map.get("mid:RETRACTED")).toBe("root");
      expect(map.get("missing_dep_node:UNKNOWN")).toBe("absent_fact");
      expect(map.get("stale_node:STALE")).toBe("changed_fact");
    } finally {
      k.close();
    }
  });
});
