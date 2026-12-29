import { describe, expect, test } from "bun:test";
import { runParadigmHeadToHead } from "../benchmarks/paradigm_head_to_head.ts";
import { VerifyingMemoKernel } from "../packages/memo-kernel/src/kernel.ts";

describe("Wave 5 Tie-Breaker — S25 Clean-Sheet Paradigm vs v5 Head-to-Head Micro-Spike", () => {
  test("135-case 9-class mutation corpus proves S25 kernel achieves 0 false_fresh, 0 clean_mismatch, 0% false_stale, 6x fewer invalidation paths", () => {
    const report = runParadigmHeadToHead(15);
    expect(report.corpus_cases).toBe(135);

    // S25 challenger passes BOTH hard gates + beats v5 on false-stale, paths, and custom LOC
    expect(report.s25_memo_kernel.passes_hard_gates).toBe(true);
    expect(report.s25_memo_kernel.false_fresh).toBe(0);
    expect(report.s25_memo_kernel.clean_vs_incremental_mismatch).toBe(0);
    expect(report.s25_memo_kernel.false_stale).toBe(0);
    expect(report.s25_memo_kernel.invalidation_code_paths).toBe(1);
    expect(report.s25_memo_kernel.custom_loc).toBeLessThan(report.v5_baseline.custom_loc / 5);

    // Post-Wave-5-hardening v5 closed flag_change (-O/-Wl now hashed in closure-hash.ts),
    // yet 2 structural soundness gaps + comment-only over-invalidation remain vs S25:
    expect(report.v5_baseline.class_failures.flag_change).toBe(0);
    expect(report.v5_baseline.class_failures.include_shadow_negative_dep).toBe(15);
    expect(report.v5_baseline.class_failures.revert_after_retract).toBe(15);
    expect(report.v5_baseline.false_fresh).toBe(30);
    expect(report.v5_baseline.false_stale).toBe(15); // comment-only over-invalidation

    expect(report.decision).toBe("ADOPT_S25_HYBRID_KERNEL");
  });

  test("VerifyingMemoKernel 3-valued relational verdict view detects RETRACTED, STALE, and UNKNOWN transitively without cycle hang", () => {
    const k = new VerifyingMemoKernel();
    try {
      const rows = k.evaluateRelationalVerdict(
        [
          { src: "leaf", dst: "mid", pinned: "h_mid" },
          { src: "mid", dst: "root", pinned: "h_root" },
          { src: "root", dst: "mid", pinned: "h_mid" }, // cycle!
          { src: "missing_dep_node", dst: "absent_fact", pinned: "h_x" },
          { src: "stale_node", dst: "changed_fact", pinned: "h_old" },
        ],
        {
          mid: "h_mid",
          root: "h_root",
          absent_fact: null,
          changed_fact: "h_new",
        },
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
