/** `bp run` / `bp init` commands (pure functions + thin argv main). */
import { appendFileSync, mkdirSync, readFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { detectStackPacks, inferGoalProfiles, initProjectProfile, type StackPack } from "./adaptive.ts";
import { checkBuild, checkClaims, checkPrep, checkProve, checkRisk, computeRiskTier, loadRun, saveRun, STAGES, type Failure, type RunManifest, type Stage } from "./manifest.ts";
import { compileResearchTruthPacket, sha256, type ResearchInput } from "./research.ts";
import { runWireChecks, type WireInput } from "./wire-check.ts";

export { initProjectProfile };
export interface StartOpts { id?: string; now?: number; bins?: string[]; research?: Partial<ResearchInput> }
export function runStart(root: string, goal: string, files: string[] = [], o: StartOpts = {}): { manifest: RunManifest; packs: StackPack[] } {
  const now = o.now ?? Date.now(), packs = detectStackPacks(root, o.bins), { profiles, cells } = inferGoalProfiles(goal, files);
  const tier = computeRiskTier(files.map((file) => ({ file })));
  const r = compileResearchTruthPacket({ repoRoot: root, goal, files, now, ...o.research });
  const manifest: RunManifest = {
    id: o.id ?? `r-${sha256(goal + now).slice(0, 12)}`, goal, risk_tier: tier, stage: "RESEARCH", truth_packet: r.claims, invariants: [], profiles,
    failure_matrix: Object.fromEntries(cells.map((c) => [c, ""])), required_cells: profiles.includes("prototype") ? [] : cells, rollout_order: [], scars: r.scars,
    touched_files: [...files], touched_boundaries: r.touched_boundaries, wire: {}, metrics: { started_at: now, rework_loops: 0, override_bypass_count: 0, post_merge_redo_count: 0, first_try_green: true },
  };
  saveRun(root, manifest);
  return { manifest, packs };
}
const FIX: Record<Stage, string> = { RESEARCH: "bp run check --stage research", PREP: "bp run check --stage prep", BUILD: "bp run check --stage build", WIRE: "bp run check --stage wire", PROVE: "bp run check --stage prove" };
export function runCheck(root: string, id: string, stage?: Stage, o: { now?: number; currentHashes?: Record<string, string> } = {}): { ok: boolean; stage: Stage; failures: Failure[] } {
  const m = loadRun(root, id), st = stage ?? m.stage, now = o.now ?? Date.now();
  let failures: Failure[] = [];
  if (st === "RESEARCH") failures = [...checkRisk(m, computeRiskTier(m.touched_files.map((file) => ({ file })))), ...checkClaims(m)];
  else if (st === "PREP") failures = checkPrep(m, now);
  else if (st === "BUILD") failures = checkBuild(m, o.currentHashes ?? {});
  else if (st === "WIRE") failures = runWireChecks({ invariants: m.invariants, rollout_order: m.rollout_order, ...(m.wire as WireInput) }).failures;
  else failures = checkProve(m);
  const ok = !failures.length;
  if (ok && m.stage === st && STAGES.indexOf(st) < STAGES.length - 1) saveRun(root, { ...m, stage: STAGES[STAGES.indexOf(st) + 1]! });
  else if (!ok) saveRun(root, { ...m, metrics: { ...m.metrics, rework_loops: m.metrics.rework_loops + 1, first_try_green: false } });
  return { ok, stage: st, failures: failures.map((f) => ({ ...f, fix: `${f.fix} (then: ${FIX[st]})` })) };
}
const esc = (s: unknown): string => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
export function runStatus(root: string, id: string, fmt: "md" | "html" = "md"): string {
  const m = loadRun(root, id), n = STAGES.indexOf(m.stage) + 1;
  const head = `Header: ${m.risk_tier} | Stage: ${m.stage} (${n}/5) | Rework: ${m.metrics.rework_loops} | Rollout: ${m.rollout_order.join(" > ") || "-"}`;
  const row = (i: RunManifest["invariants"][number]) => [i.boundary ?? i.id, i.spec_ref, i.code_ref && i.test_ref, i.caller_ref, i.status === "PASS" && i.trace_ref].map((v) => (v ? "✓" : "·"));
  const cols = ["Research", "Prep", "Build", "Wire", "Prove"];
  if (fmt === "md") return [head, `| INV | ${cols.join(" | ")} |`, `|---|${cols.map(() => "---").join("|")}|`, ...m.invariants.map((i) => `| ${i.id} | ${row(i).join(" | ")} |`)].join("\n");
  return `<pre>${esc(head)}</pre><table><tr><th>INV</th>${cols.map((c) => `<th>${esc(c)}</th>`).join("")}</tr>${m.invariants.map((i) => `<tr><td>${esc(i.id)}</td>${row(i).map((c) => `<td>${esc(c)}</td>`).join("")}</tr>`).join("")}</table>`;
}
export function runClose(root: string, id: string, o: { outcome_tag: NonNullable<RunManifest["metrics"]["outcome_tag"]>; surprises?: string[]; confidence?: number; now?: number }) {
  const m = loadRun(root, id), dir = join(root, ".blueprint"), done = { ...m, metrics: { ...m.metrics, outcome_tag: o.outcome_tag, total_ms_to_durable_green: (o.now ?? Date.now()) - m.metrics.started_at } };
  saveRun(root, done);
  mkdirSync(dir, { recursive: true });
  const entries = [{ kind: "CALIBRATION_OUTCOME", run_id: id, outcome: o.outcome_tag === "CLEAN" ? 1 : 0 }, ...(o.confidence === undefined ? [] : [{ kind: "CALIBRATION_PRED", run_id: id, confidence: o.confidence }]),
    { kind: "RUN", run_id: id, first_try_green: m.metrics.first_try_green, rework_loops: m.metrics.rework_loops, override_bypass_count: m.metrics.override_bypass_count, post_merge_redo_count: m.metrics.post_merge_redo_count }];
  appendFileSync(join(dir, "calibration.jsonl"), entries.map((e) => JSON.stringify(e)).join("\n") + "\n");
  for (const s of o.surprises ?? []) appendFileSync(join(dir, "contracts.jsonl"), JSON.stringify({ scope: m.touched_boundaries[0] ?? m.touched_files[0], text: s, run: id }) + "\n");
  return { receipt: { run_id: id, outcome_tag: o.outcome_tag, manifest_sha256: sha256(JSON.stringify(done)) }, entries };
}
export function main(argv: string[], root = process.cwd()): number {
  const [a, b, ...rest] = argv, flag = (k: string) => { const i = rest.indexOf(k); return i < 0 ? undefined : rest[i + 1]; };
  if (a === "init") { console.log(JSON.stringify(initProjectProfile(root))); return 0; }
  if (a !== "run") { console.error("usage: bp init | bp run start|check|status|close"); return 2; }
  const fileList = (flag("--files") ?? "").split(",").filter(Boolean), id = flag("--id") ?? "";
  try {
    if (b === "start") { const { manifest, packs } = runStart(root, rest.find((x) => !x.startsWith("--")) ?? "", fileList, id ? { id } : {}); console.log(JSON.stringify({ id: manifest.id, risk_tier: manifest.risk_tier, profiles: manifest.profiles, test_runner: packs[0]?.test_runner })); return 0; }
    if (b === "check") { const r = runCheck(root, id, flag("--stage")?.toUpperCase() as Stage | undefined); console.log(JSON.stringify(r)); return r.ok ? 0 : 1; }
    if (b === "status") { console.log(runStatus(root, id, rest.includes("--html") ? "html" : "md")); return 0; }
    if (b === "close") { console.log(JSON.stringify(runClose(root, id, { outcome_tag: (flag("--outcome") ?? "CLEAN") as "CLEAN" }).receipt)); return 0; }
  } catch (e) { console.error((e as Error).message); return 1; }
  return 2;
}
if (import.meta.main) process.exit(main(process.argv.slice(2)));
