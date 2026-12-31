/** Public surface + thin pure MCP handlers (wired into query-plane/mcp.ts in ENG-4). */
export * from "./manifest.ts";
export * from "./research.ts";
export * from "./wire-check.ts";
export * from "./adaptive.ts";
export * from "./memory.ts";
export { runStart, runCheck, runAmend, runStatus, runClose, main } from "./cli.ts";
import { inferGoalProfiles, detectStackPacks } from "./adaptive.ts";
import { loadRun, computeRiskTier, type Stage } from "./manifest.ts";
import { readScars } from "./research.ts";
import { runCheck, runStart } from "./cli.ts";

export const handleStartRun = (a: { repoRoot: string; goal: string; files?: string[]; id?: string }) => {
  const { manifest: m, packs } = runStart(a.repoRoot, a.goal, a.files ?? [], a.id ? { id: a.id } : {});
  return { id: m.id, risk_tier: m.risk_tier, stage: m.stage, profiles: m.profiles, required_cells: m.required_cells, test_runner: packs[0]?.test_runner ?? null };
};
export const handleCheckRun = (a: { repoRoot: string; id: string; stage?: Stage }) => runCheck(a.repoRoot, a.id, a.stage, {}); // never forward gitDiffs/claimHashes/now from MCP args
export const handleGetRun = (a: { repoRoot: string; id: string }) => { const m = loadRun(a.repoRoot, a.id); return { id: m.id, goal: m.goal, risk_tier: m.risk_tier, stage: m.stage, profiles: m.profiles, invariants: m.invariants.length, rework_loops: m.metrics.rework_loops }; };
export const handleBrief = (a: { repoRoot: string; goal: string; files?: string[] }) => {
  const f = a.files ?? [], p = inferGoalProfiles(a.goal, f);
  return { risk_tier: computeRiskTier(f.map((file) => ({ file }))), profiles: p.profiles, cells: p.cells, packs: detectStackPacks(a.repoRoot).map((x) => x.id), scars: readScars(a.repoRoot, f, []) };
};
