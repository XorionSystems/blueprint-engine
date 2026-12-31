/** `bp run` / `bp init` commands (pure functions + thin argv main). */
import { spawnSync } from "node:child_process";
import { existsSync, lstatSync, readFileSync, realpathSync } from "node:fs";
import { join, sep } from "node:path";
import { detectStackPacks, inferGoalProfiles, initProjectProfile, type StackPack } from "./adaptive.ts";
import { checkBuild, checkClaims, checkPrep, checkProve, checkRisk, computeRiskTier, goalTier, loadReceipts, loadRun, maxTier, reconcileGitDiff, safeWriteBlueprintFile, saveRun, sealReceipt, STAGES, TIER_RANK, verifyReceipts, type Failure, type RunManifest, type Stage } from "./manifest.ts";
import { compileResearchTruthPacket, demoteStale, sha256, type ResearchInput } from "./research.ts";
import { runWireChecks, type WireInput } from "./wire-check.ts";

export { initProjectProfile };
const git = (root: string, args: string[]) => { const r = spawnSync("git", ["-C", root, ...args], { encoding: "utf8" }); return { ok: r.status === 0, out: (r.stdout ?? "").split("\n").filter(Boolean) }; };
export interface StartOpts { id?: string; now?: number; bins?: string[]; research?: Partial<ResearchInput> }
export function runStart(root: string, goal: string, files: string[] = [], o: StartOpts = {}): { manifest: RunManifest; packs: StackPack[] } {
  const now = o.now ?? Date.now(), base = git(root, ["rev-parse", "HEAD"]), packs = detectStackPacks(root, o.bins);
  const tier = maxTier(computeRiskTier(files.map((file) => ({ file }))), goalTier(goal, files)), { profiles, cells } = inferGoalProfiles(goal, files, TIER_RANK[tier] < 2);
  const r = compileResearchTruthPacket({ repoRoot: root, goal, files, now, ...o.research });
  const manifest: RunManifest = {
    id: o.id ?? `r-${sha256(goal + now).slice(0, 12)}`, goal, risk_tier: tier, stage: "RESEARCH", truth_packet: r.claims, invariants: [], profiles,
    failure_matrix: Object.fromEntries(cells.map((c) => [c, ""])), required_cells: profiles.includes("prototype") ? [] : cells, rollout_order: [], scars: r.scars,
    touched_files: [...files], ...(base.ok && base.out[0] ? { base_commit_sha: base.out[0] } : {}), touched_boundaries: r.touched_boundaries, wire: {}, metrics: { started_at: now, rework_loops: 0, override_bypass_count: 0, post_merge_redo_count: 0, first_try_green: true },
  };
  saveRun(root, manifest);
  return { manifest, packs };
}
const FIX: Record<Stage, string> = { RESEARCH: "bp run check --stage research", PREP: "bp run check --stage prep", BUILD: "bp run check --stage build", WIRE: "bp run check --stage wire", PROVE: "bp run check --stage prove" };
export interface CheckOpts { now?: number; currentHashes?: Record<string, string>; claimHashes?: Record<string, string>; gitDiffs?: { file: string; diff?: string; boundaries?: string[] }[]; gitDiffFiles?: string[]; receiptKey?: string; provenanceMap?: Record<string, string> }
/** Union of committed-since-start + working-tree + untracked; any git failure fails closed. */
const liveDiff = (root: string, base?: string): { ok: boolean; files: { file: string }[] } => {
  if (!existsSync(join(root, ".git"))) return { ok: true, files: [] };
  const rs = [...(base ? [git(root, ["diff", "--name-only", `${base}...HEAD`])] : []), git(root, ["diff", "--name-only", "HEAD"]), git(root, ["ls-files", "-o", "--exclude-standard"])];
  return rs.some((r) => !r.ok) ? { ok: false, files: [] } : { ok: true, files: [...new Set(rs.flatMap((r) => r.out))].filter((f) => !f.startsWith(".blueprint/")).map((file) => ({ file })) };
};
/** Real on-disk sha256 of a repo-confined, non-symlink file ("" when missing/escaping). */
const diskSha = (root: string, ref: string): string => {
  try { const f = join(root, ref); if (lstatSync(f).isSymbolicLink() || !lstatSync(f).isFile() || !realpathSync(f).startsWith(realpathSync(root) + sep)) return ""; return sha256(readFileSync(f, "utf8")); } catch { return ""; }
};
const SCHEMA_RE = /migrations?\/|\.sql$|(^|:)db:|schema/i, API_RE = /(^|:)http:|(^|\/)api\/|routes?\/|openapi|\.proto$|\.graphql$/i;
export function runCheck(root: string, id: string, stage?: Stage | string, o: CheckOpts = {}): { ok: boolean; stage: Stage; failures: Failure[] } {
  let m = loadRun(root, id);
  const now = o.now ?? Date.now(), st = String(stage ?? m.stage).toUpperCase() as Stage;
  if (!STAGES.includes(st)) return { ok: false, stage: m.stage, failures: [{ code: "INVALID_STAGE", detail: String(stage), fix: `use one of ${STAGES.join("|")}` }] };
  const key = o.receiptKey ?? process.env.BP_RECEIPT_KEY, ld = o.gitDiffs || o.gitDiffFiles ? { ok: true, files: [] } : liveDiff(root, m.base_commit_sha);
  const changes = o.gitDiffs ?? (o.gitDiffFiles ? o.gitDiffFiles.map((file) => ({ file })) : ld.files);
  const list = [...m.touched_files.filter((f) => !changes.some((c) => c.file === f)).map((file) => ({ file })), ...changes];
  const computed = maxTier(computeRiskTier(list), goalTier(m.goal, list.map((c) => c.file))), rec = reconcileGitDiff(m, changes);
  m = rec.manifest;
  const me: RunManifest = { ...m, risk_tier: maxTier(m.risk_tier, computed) };
  if (TIER_RANK[me.risk_tier] >= 2 && !me.required_cells.length) { me.required_cells = inferGoalProfiles(m.goal, list.map((c) => c.file), false).cells; me.failure_matrix = { ...Object.fromEntries(me.required_cells.map((c) => [c, ""])), ...m.failure_matrix }; }
  const hashes = o.claimHashes ?? Object.fromEntries(m.truth_packet.filter((c) => c.state === "PROVEN" && c.ref).map((c) => [c.ref!, c.source_kind === "REPO_FILE" || c.source_kind === "S1_LOCKFILE_ADVISORY" ? diskSha(root, c.ref!) : o.provenanceMap?.[c.ref!] ?? ""]));
  const claims = demoteStale(m.truth_packet, hashes, now);
  let failures: Failure[] = [...(ld.ok ? [] : [{ code: "GIT_DIFF_FAILED", detail: "git diff/ls-files failed", fix: "repair git state; check fails closed" }]), ...verifyReceipts(m, loadReceipts(root, id), key), ...checkRisk(m, computed), ...(rec.ok ? [] : [{ code: rec.code, detail: rec.extra.join(","), fix: "update touched_files/boundaries (DELTA_UPDATE_REQUIRED)" }]), ...checkClaims(m).filter((f) => f.code === "S2_LAUNDERING_FORBIDDEN"), ...checkClaims({ ...m, truth_packet: claims })];
  if (st === "PREP") failures.push(...checkPrep(me, now));
  else if (st === "BUILD") failures.push(...checkBuild(me, o.currentHashes ?? {}));
  else if (st === "WIRE") {
    const t = [...m.touched_files, ...m.touched_boundaries], w = (m.wire ?? {}) as WireInput;
    failures.push(...runWireChecks({ ...w, invariants: m.invariants, rollout_order: m.rollout_order, schemaChanged: t.some((x) => SCHEMA_RE.test(x)) || !!w.schemaChanged, apiChanged: t.some((x) => API_RE.test(x)) || !!w.apiChanged }).failures);
  } else if (st === "PROVE") failures.push(...checkProve(me));
  const ok = !failures.length, idx = STAGES.indexOf(st);
  if (ok && m.stage === st) {
    if (idx < STAGES.length - 1 || loadReceipts(root, id).at(-1)?.stage !== "PROVE") sealReceipt(root, m, st, me.risk_tier, now, key);
    if (idx < STAGES.length - 1) saveRun(root, { ...m, stage: STAGES[idx + 1]! });
  } else if (!ok) saveRun(root, { ...m, metrics: { ...m.metrics, rework_loops: m.metrics.rework_loops + 1, first_try_green: false } });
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
  const m = loadRun(root, id), done = { ...m, metrics: { ...m.metrics, outcome_tag: o.outcome_tag, total_ms_to_durable_green: (o.now ?? Date.now()) - m.metrics.started_at } };
  saveRun(root, done);
  const entries = [{ kind: "CALIBRATION_OUTCOME", run_id: id, outcome: o.outcome_tag === "CLEAN" ? 1 : 0 }, ...(o.confidence === undefined ? [] : [{ kind: "CALIBRATION_PRED", run_id: id, confidence: o.confidence }]),
    { kind: "RUN", run_id: id, first_try_green: m.metrics.first_try_green, rework_loops: m.metrics.rework_loops, override_bypass_count: m.metrics.override_bypass_count, post_merge_redo_count: m.metrics.post_merge_redo_count }];
  safeWriteBlueprintFile(root, ".blueprint/calibration.jsonl", entries.map((e) => JSON.stringify(e)).join("\n") + "\n", true);
  for (const s of o.surprises ?? []) safeWriteBlueprintFile(root, ".blueprint/contracts.jsonl", JSON.stringify({ scope: m.touched_boundaries[0] ?? m.touched_files[0], text: s, run: id }) + "\n", true);
  return { receipt: { run_id: id, outcome_tag: o.outcome_tag, manifest_sha256: sha256(JSON.stringify(done)) }, entries };
}
export function main(argv: string[], root = process.cwd()): number {
  const [a, b, ...rest] = argv, flag = (k: string) => { const i = rest.indexOf(k); return i < 0 ? undefined : rest[i + 1]; };
  if (a === "init") { console.log(JSON.stringify(initProjectProfile(root))); return 0; }
  if (a !== "run") { console.error("usage: bp init | bp run start|check|status|close"); return 2; }
  const fileList = (flag("--files") ?? "").split(",").filter(Boolean), id = flag("--id") ?? "";
  try {
    if (b === "start") { const { manifest, packs } = runStart(root, rest.find((x) => !x.startsWith("--")) ?? "", fileList, id ? { id } : {}); console.log(JSON.stringify({ id: manifest.id, risk_tier: manifest.risk_tier, profiles: manifest.profiles, test_runner: packs[0]?.test_runner })); return 0; }
    if (b === "check") { const r = runCheck(root, id, flag("--stage")); console.log(JSON.stringify(r)); return r.ok ? 0 : 1; }
    if (b === "status") { console.log(runStatus(root, id, rest.includes("--html") ? "html" : "md")); return 0; }
    if (b === "close") { console.log(JSON.stringify(runClose(root, id, { outcome_tag: (flag("--outcome") ?? "CLEAN") as "CLEAN" }).receipt)); return 0; }
  } catch (e) { console.error((e as Error).message); return 1; }
  return 2;
}
if (import.meta.main) process.exit(main(process.argv.slice(2)));
