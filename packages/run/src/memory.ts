/** Compounding Memory: run metrics, Brier calibration, bidirectional auto-calibration (demote noisy rules / promote bug classes to invariants). */
export type MemEntry =
  | { kind: "CALIBRATION_PRED"; run_id: string; confidence: number }
  | { kind: "CALIBRATION_OUTCOME"; run_id: string; outcome: 0 | 1 }
  | { kind: "RUN"; run_id: string; first_try_green: boolean; rework_loops: number; override_bypass_count: number; post_merge_redo_count: number; pre_check_cost?: number; build_cost?: number; loop_cost?: number; break_prob?: number; recovery_cost?: number; overridden_rules?: string[]; bug_class?: string; boundary?: string };
export interface Recommendation { action: "DEMOTE_NOISY_RULE" | "PROMOTE_TO_INVARIANT"; rule?: string; boundary?: string; bug_class?: string; count: number }
const OVERCONFIDENT_BRIER = 0.25;
export function computeCompoundingMemoryReport(entries: MemEntry[], clusterThreshold = 2) {
  const runs = entries.filter((e): e is Extract<MemEntry, { kind: "RUN" }> => e.kind === "RUN"), n = runs.length || 1;
  const preds = new Map<string, number>();
  for (const e of entries) if (e.kind === "CALIBRATION_PRED") { if (!(e.confidence >= 0 && e.confidence <= 1)) throw new Error("CALIBRATION_INVALID: confidence not in [0,1]"); preds.set(e.run_id, e.confidence); }
  let sq = 0, pairs = 0, highMiss = false;
  for (const e of entries) if (e.kind === "CALIBRATION_OUTCOME") {
    if (e.outcome !== 0 && e.outcome !== 1) throw new Error("CALIBRATION_INVALID: outcome not in {0,1}");
    const c = preds.get(e.run_id); if (c === undefined) continue;
    sq += (c - e.outcome) ** 2; pairs++; if (c >= 0.9 && e.outcome === 0) highMiss = true;
  }
  const brier = pairs ? sq / pairs : null;
  const cost = runs.reduce((s, r) => s + (r.pre_check_cost ?? 0) + (r.build_cost ?? 0) + r.rework_loops * (r.loop_cost ?? 0) + (r.break_prob ?? 0) * (r.recovery_cost ?? 0), 0);
  const recs: Recommendation[] = [], byRule = new Map<string, { n: number; bugs: number }>(), byBug = new Map<string, { n: number; boundary?: string; bug_class: string }>();
  for (const r of runs) {
    for (const rule of new Set(r.overridden_rules ?? [])) { const x = byRule.get(rule) ?? { n: 0, bugs: 0 }; x.n++; x.bugs += r.post_merge_redo_count; byRule.set(rule, x); }
    if (r.bug_class) { const k = `${r.boundary ?? ""}|${r.bug_class}`; const x = byBug.get(k) ?? { n: 0, bug_class: r.bug_class, ...(r.boundary ? { boundary: r.boundary } : {}) }; x.n++; byBug.set(k, x); }
  }
  for (const [rule, x] of [...byRule].sort()) if (x.n >= clusterThreshold && x.bugs === 0) recs.push({ action: "DEMOTE_NOISY_RULE", rule, count: x.n });
  for (const [, x] of [...byBug].sort()) if (x.n >= clusterThreshold) recs.push({ action: "PROMOTE_TO_INVARIANT", bug_class: x.bug_class, count: x.n, ...(x.boundary ? { boundary: x.boundary } : {}) });
  return {
    runs: runs.length, first_try_green_rate: runs.filter((r) => r.first_try_green).length / n, durable_green_total_cost: cost,
    override_bypass_rate: runs.filter((r) => r.override_bypass_count > 0).length / n, post_merge_redo_rate: runs.filter((r) => r.post_merge_redo_count > 0).length / n,
    brier_score: brier, overconfident_alert: highMiss || (brier !== null && brier > OVERCONFIDENT_BRIER), recommendations: recs,
  };
}
