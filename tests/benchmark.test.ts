import { describe, expect, test } from "bun:test";
import { runQualityBenchmark } from "../benchmarks/run_quality_benchmark.ts";

describe("Phase 4 Market-Beating Quality Benchmark Harness (Live PG16)", () => {
  test("blueprint_forge_v5 measurably beats raw_repo, treesitter_rag, and static_scip_only with 0% stale citations and lower token budget", async () => {
    const report = await runQualityBenchmark();
    expect(report.v5_beats_all_baselines_on_quality).toBe(true);
    expect(report.v5_beats_null_policies_on_quality_and_fp).toBe(true);
    expect(report.v5_zero_stale_citations).toBe(true);
    expect(report.v5_token_budget_beats_raw_and_rag).toBe(true);

    const v5 = report.scores.blueprint_forge_v5;
    expect(v5.seeded_bug_recall).toBe(1);
    expect(v5.sealed_holdout_pass_rate).toBe(1);
    expect(v5.mutant_kill_rate).toBeGreaterThanOrEqual(0.9);
    expect(v5.stale_retracted_citation_rate).toBe(0);
    expect(v5.median_tokens_per_query).toBeLessThan(500);
  });
});
