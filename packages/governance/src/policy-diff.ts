/**
 * Two-sided base-vs-head policy diff (Wave A2 / Idea #1).
 * Side A `diff-refusals`: clean corpus must not gain refusals (anti-overreach), compared as full per-file finding sets.
 * Side B `diff-recalls`: every base rule must exist in head and still catch its known defect (anti-silent-weakening).
 * Fail-closed: anything that cannot settle the question is UNSETTLED_CONCLUSION, never PASS.
 */
import type { PackFile, PackFinding } from "./contract-packs.ts";

export type PolicyEvaluate = (files: PackFile[]) => PackFinding[];
export interface PositiveDefect { file: PackFile; ruleId: string }
export interface PolicyDiffOpts {
  runnerSource: string;
  baseEvaluate: PolicyEvaluate;
  headEvaluate: PolicyEvaluate;
  baseRuleIds: string[]; // full rule inventory of the BASE registry (`pack@ver:rule`)
  headRuleIds: string[];
  cleanFiles: PackFile[];
  positiveDefects: PositiveDefect[];
  maxMsPerFile?: number;
  maxTotalMs?: number;
}
export interface PolicyDiffResult {
  verdict: "PASS" | "FAIL" | "UNSETTLED_CONCLUSION";
  reason?: string;
  newlyRefused: { path: string; ruleId: string }[];
  lostRecalls: { path: string; ruleId: string }[];
  evaluatedRules: number;
}

export const ruleIdOf = (f: PackFinding) => `${f.pack}:${f.rule}`;
const errText = (e: unknown): string => { try { return (e instanceof Error ? e.message : String(e)).slice(0, 80); } catch { return "UNPRINTABLE_THROW"; } };
const okMs = (n: unknown): n is number => typeof n === "number" && Number.isFinite(n) && n > 0;
const okIds = (v: unknown): v is string[] => Array.isArray(v) && v.length > 0 && v.every((x) => typeof x === "string" && x.length > 0);

export function runTwoSidedPolicyDiff(opts: PolicyDiffOpts): PolicyDiffResult {
  const newlyRefused: PolicyDiffResult["newlyRefused"] = [], lostRecalls: PolicyDiffResult["lostRecalls"] = [];
  const res = (verdict: PolicyDiffResult["verdict"], reason?: string, evaluatedRules = 0): PolicyDiffResult => ({ verdict, ...(reason ? { reason } : {}), newlyRefused, lostRecalls, evaluatedRules });
  if (opts.runnerSource !== "base_ref") return res("UNSETTLED_CONCLUSION", "RUNNER_SOURCE_NOT_BASE_REF");
  const maxMs = opts.maxMsPerFile ?? 50, maxTotal = opts.maxTotalMs ?? 10_000;
  if (!okMs(maxMs) || !okMs(maxTotal)) return res("UNSETTLED_CONCLUSION", "INVALID_TIME_BUDGET");
  if (!opts.cleanFiles?.length) return res("UNSETTLED_CONCLUSION", "EMPTY_CLEAN_CORPUS");
  if (!opts.positiveDefects?.length) return res("UNSETTLED_CONCLUSION", "EMPTY_POSITIVE_CORPUS");
  if (!okIds(opts.baseRuleIds) || !okIds(opts.headRuleIds)) return res("UNSETTLED_CONCLUSION", "MISSING_RULE_INVENTORY");
  const headIds = new Set(opts.headRuleIds), removed = opts.baseRuleIds.filter((r) => !headIds.has(r));
  if (removed.length) return res("FAIL", `RULE_REMOVED:${removed.join(",").slice(0, 120)}`);
  const start = performance.now();
  const timed = (fn: PolicyEvaluate, f: PackFile): string[] => {
    const t0 = performance.now(), out = fn([f]), t1 = performance.now();
    if (t1 - t0 > maxMs) throw new Error("PER_FILE_TIMEOUT");
    if (t1 - start > maxTotal) throw new Error("TOTAL_TIMEOUT");
    if (!Array.isArray(out)) throw new Error("EVALUATOR_BAD_RESULT");
    return out.map(ruleIdOf);
  };
  const caught = new Set<string>();
  try {
    for (const f of opts.cleanFiles) {
      const base = new Set(timed(opts.baseEvaluate, f));
      for (const h of new Set(timed(opts.headEvaluate, f))) if (!base.has(h)) newlyRefused.push({ path: f.path, ruleId: h });
    }
    for (const d of opts.positiveDefects) {
      const base = timed(opts.baseEvaluate, d.file), head = timed(opts.headEvaluate, d.file);
      if (!base.includes(d.ruleId)) continue; // base never caught it: not evidence the rule was exercised
      caught.add(d.ruleId);
      if (!head.includes(d.ruleId)) lostRecalls.push({ path: d.file.path, ruleId: d.ruleId });
    }
  } catch (e) { return res("UNSETTLED_CONCLUSION", `EVALUATOR_ERROR:${errText(e)}`, caught.size); }
  const gap = opts.baseRuleIds.filter((r) => !caught.has(r));
  if (gap.length) return res("UNSETTLED_CONCLUSION", `RECALL_COVERAGE_GAP:${gap.join(",").slice(0, 120)}`, caught.size);
  return res(newlyRefused.length > 0 || lostRecalls.length > 0 ? "FAIL" : "PASS", undefined, caught.size);
}
