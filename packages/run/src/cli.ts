/** `bp run` / `bp init` commands (pure functions + thin argv main). */
import { spawnSync } from "node:child_process";
import { existsSync, lstatSync, readFileSync, realpathSync } from "node:fs";
import { isAbsolute } from "node:path";
import { join, resolve, sep } from "node:path";
import { detectStackPacks, inferGoalProfiles, initProjectProfile, type StackPack } from "./adaptive.ts";
import { checkBuild, checkClaims, checkPrep, checkProve, checkRisk, computeRiskTier, goalTier, loadReceipts, loadRun, maxTier, reconcileGitDiff, safeWriteBlueprintFile, saveRun, sealReceipt, STAGES, TIER_RANK, verifyReceipts, type Failure, type RunManifest, type Stage } from "./manifest.ts";
import { compileResearchTruthPacket, demoteStale, sha256, type ResearchInput } from "./research.ts";
import { runWireChecks, type WireInput } from "./wire-check.ts";

export { initProjectProfile };
/** Isolated git: no user/system config, hooks, fsmonitor, quoting or prompts. `-z` args split on NUL. */
const GIT_ENV = { PATH: process.env.PATH ?? "", LANG: "C", GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", GIT_TERMINAL_PROMPT: "0", GIT_ATTR_NOSYSTEM: "1" };
/** Repo-local filter drivers / info/attributes can run arbitrary commands or hide diffs: fail closed before any diff/status. */
const gitGuard = (root: string): Failure | null => {
  const top = git(root, ["rev-parse", "--show-toplevel"]); if (!top.ok) return null;
  try { if (realpathSync(top.out[0]!) !== realpathSync(root)) return { code: "GIT_UNSAFE_FILTER_CONFIG", detail: "toplevel != root", fix: "run from the real repo toplevel" }; } catch { return { code: "GIT_UNSAFE_FILTER_CONFIG", detail: "toplevel unresolved", fix: "run from the real repo toplevel" }; }
  const c = git(root, ["config", "--includes", "--list", "-z"]);
  if (!c.ok) return { code: "GIT_DIFF_FAILED", detail: "git config --list failed", fix: "repair git config; check fails closed" };
  for (const e of c.raw.split("\0").filter(Boolean)) { const k = e.split("\n")[0]!.toLowerCase(); if (k.startsWith("filter.") || k.startsWith("include.") || k.startsWith("includeif.") || k === "extensions.worktreeconfig" || k === "core.worktree") return { code: "GIT_UNSAFE_FILTER_CONFIG", detail: k, fix: "remove repo-local filter.*/include*/worktreeConfig git config" }; }
  for (const name of ["info/attributes", "info/exclude"]) {
    const gp = git(root, ["rev-parse", "--git-path", name]);
    try { if (gp.ok && gp.out[0] && readFileSync(resolve(root, gp.out[0]), "utf8").split("\n").some((l) => l.trim().length > 0 && !l.startsWith("#"))) return { code: "GIT_UNSAFE_ATTRIBUTES", detail: `.git/${name}`, fix: `empty .git/${name}` }; } catch { /* absent */ }
  }
  const ls = git(root, ["ls-files", "-v", "-z"]), ig = git(root, ["ls-files", "-z", "--others", "--ignored", "--exclude-standard"]);
  if (!ls.ok || !ig.ok) return { code: "GIT_DIFF_FAILED", detail: "git ls-files failed", fix: "repair git index; check fails closed" };
  const bad = ls.raw.split("\0").find((e) => e && (e[0] === "S" || (e[0]! >= "a" && e[0]! <= "z")));
  if (bad) return { code: "GIT_UNSAFE_INDEX_FLAGS", detail: bad.slice(0, 64), fix: "clear skip-worktree/assume-unchanged index flags" };
  if (ig.out.some((f) => f === ".gitignore" || f.endsWith("/.gitignore"))) return { code: "GIT_UNSAFE_ATTRIBUTES", detail: "untracked .gitignore", fix: "remove or commit untracked .gitignore" };
  return null;
};
const DIFF = ["diff", "--ignore-submodules=dirty", "--no-ext-diff", "--no-textconv", "-a"];
const git = (root: string, args: string[]) => {
  const r = spawnSync("git", ["-C", root, "-c", "core.quotePath=false", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "core.excludesFile=/dev/null", "-c", "core.attributesFile=/dev/null", ...args], { encoding: "utf8", maxBuffer: 64 << 20, timeout: 15_000, env: GIT_ENV });
  return { ok: r.status === 0, raw: r.stdout ?? "", out: (r.stdout ?? "").split(args.includes("-z") ? "\0" : "\n").filter(Boolean) };
};
const gstate = (root: string) => { const h = git(root, ["rev-parse", "HEAD"]), t = git(root, ["write-tree"]); return { head: h.ok ? h.out[0] : "", tree: t.ok ? t.out[0] : "" }; };
/** receiptKey: in production enforcement it is held ONLY by the out-of-process MCP server / PR-bot control plane, never in the gated agent's env; local unsigned mode is advisory dev-only. */
const keyOf = (o: { receiptKey?: string }) => (o.receiptKey ?? process.env.BP_RECEIPT_KEY ?? "").trim();
/** Branch point: merge-base HEAD with baseRef / origin/main / main (when HEAD is elsewhere); HEAD only on main/single-branch checkouts. */
const baseSha = (root: string, ref?: string) => {
  for (const r of [ref, "refs/remotes/origin/main", "refs/heads/main"]) { if (!r) continue; const b = git(root, ["merge-base", "HEAD", r]); if (b.ok && b.out[0]) return b; }
  return git(root, ["rev-parse", "HEAD"]);
};
export interface StartOpts { receiptKey?: string; allowUnsignedLocal?: boolean; baseRef?: string; id?: string; now?: number; bins?: string[]; research?: Partial<ResearchInput> }
export function runStart(root: string, goal: string, files: string[] = [], o: StartOpts = {}): { manifest: RunManifest; packs: StackPack[] } {
  const key = keyOf(o); if (!key && !o.allowUnsignedLocal) throw new Error("RECEIPT_KEY_MISSING");
  const now = o.now ?? Date.now(), base = baseSha(root, o.baseRef), packs = detectStackPacks(root, o.bins);
  const tier = maxTier(computeRiskTier(files.map((file) => ({ file }))), goalTier(goal, files)), { profiles, cells } = inferGoalProfiles(goal, files, TIER_RANK[tier] < 2);
  const r = compileResearchTruthPacket({ repoRoot: root, goal, files, now, ...o.research });
  const manifest: RunManifest = {
    id: o.id ?? `r-${sha256(goal + now).slice(0, 12)}`, goal, risk_tier: tier, stage: "RESEARCH", truth_packet: r.claims, invariants: [], profiles,
    failure_matrix: Object.fromEntries(cells.map((c) => [c, ""])), required_cells: profiles.includes("prototype") ? [] : cells, rollout_order: [], scars: r.scars,
    touched_files: [...files], ...(base.ok && base.out[0] ? { base_commit_sha: base.out[0] } : {}), touched_boundaries: r.touched_boundaries, wire: {}, metrics: { started_at: now, rework_loops: 0, override_bypass_count: 0, post_merge_redo_count: 0, first_try_green: true },
  };
  saveRun(root, manifest);
  sealReceipt(root, manifest, "INIT", tier, now, key, o.allowUnsignedLocal, gstate(root));
  return { manifest, packs };
}
const FIX: Record<Stage, string> = { RESEARCH: "bp run check --stage research", PREP: "bp run check --stage prep", BUILD: "bp run check --stage build", WIRE: "bp run check --stage wire", PROVE: "bp run check --stage prove" };
export interface CheckOpts { now?: number; currentHashes?: Record<string, string>; claimHashes?: Record<string, string>; gitDiffs?: { file: string; diff?: string; boundaries?: string[] }[]; gitDiffFiles?: string[]; receiptKey?: string; allowUnsignedLocal?: boolean; provenanceMap?: Record<string, string> }
/** Union of committed-since-start + working-tree + untracked (with real diff text); any git failure / missing .git under a base commit fails closed. */
const liveDiff = (root: string, base?: string): { ok: boolean; files: { file: string; diff?: string }[] } => {
  const bad = { ok: false, files: [] }, top = git(root, ["rev-parse", "--show-toplevel"]);
  if (!top.ok || !top.out[0] || realpathSync(top.out[0]) !== realpathSync(root)) return base || existsSync(join(root, ".git")) ? bad : { ok: true, files: [] };
  const tr = [...(base ? [git(root, [...DIFF, "--name-only", "--no-renames", "-z", `${base}...HEAD`])] : []), git(root, [...DIFF, "--name-only", "--no-renames", "-z", "HEAD"])], un = git(root, ["ls-files", "-o", "--exclude-standard", "-z"]);
  if ([...tr, un].some((r) => !r.ok)) return bad;
  const keep = (f: string) => !f.startsWith(".blueprint/runs/"), tracked = [...new Set(tr.flatMap((r) => r.out))].filter(keep), fresh = un.out.filter(keep).filter((f) => !tracked.includes(f)), files: { file: string; diff?: string }[] = [];
  for (const file of tracked) { const d = git(root, [...DIFF, "-U0", "--no-renames", base ?? "HEAD", "--", file]); if (!d.ok) return bad; files.push({ file, diff: d.raw }); }
  for (const file of fresh) {
    try { const f = join(root, file), st = lstatSync(f); files.push({ file, diff: st.isFile() ? (st.size > 65536 ? "+boundary: oversized untracked file" : readFileSync(f, "utf8").split("\n").map((l) => "+" + l).join("\n")) : undefined }); } catch { return bad; }
  }
  return { ok: true, files };
};
/** Claim-bound sha256: immutable blob at base_commit_sha inside git (agent-written working files never count); confined non-symlink disk file outside git. "" when missing/escaping. */
const claimSha = (root: string, ref: string, base?: string): string => {
  if (isAbsolute(ref) || ref.split("/").includes("..")) return "";
  if (base) { const b = git(root, ["cat-file", "blob", `${base}:${ref}`]); return b.ok ? sha256(b.raw) : ""; }
  try { const f = join(root, ref); if (lstatSync(f).isSymbolicLink() || !lstatSync(f).isFile() || !realpathSync(f).startsWith(realpathSync(root) + sep)) return ""; return sha256(readFileSync(f, "utf8")); } catch { return ""; }
};
const SCHEMA_RE = /migrations?\/|\.sql$|(^|:)db:|schema/i, API_RE = /(^|:)http:|(^|\/)api\/|routes?\/|openapi|\.proto$|\.graphql$/i;
export function runCheck(root: string, id: string, stage?: Stage | string, o: CheckOpts = {}): { ok: boolean; stage: Stage; certified?: boolean; unsigned_local_only?: boolean; failures: Failure[] } {
  let m = loadRun(root, id);
  const key = keyOf(o), m0 = m;
  const now = o.now ?? Date.now(), st = String(stage ?? m.stage).toUpperCase() as Stage;
  if (!STAGES.includes(st)) return { ok: false, stage: m.stage, failures: [{ code: "INVALID_STAGE", detail: String(stage), fix: `use one of ${STAGES.join("|")}` }] };
  const unsafe = gitGuard(root), isGit = !!m.base_commit_sha || existsSync(join(root, ".git"));
  if (unsafe) return { ok: false, stage: st, failures: [{ ...unsafe, fix: `${unsafe.fix} (then: ${FIX[st]})` }] };
  const ld = o.gitDiffs || o.gitDiffFiles ? { ok: true, files: [] } : liveDiff(root, m.base_commit_sha);
  if (!key && !o.allowUnsignedLocal) return { ok: false, stage: st, failures: [{ code: "RECEIPT_KEY_MISSING", detail: "BP_RECEIPT_KEY unset/empty", fix: "set BP_RECEIPT_KEY (control-plane key)" }] };
  const changes = o.gitDiffs ?? (o.gitDiffFiles ? o.gitDiffFiles.map((file) => ({ file })) : ld.files);
  const list = [...m.touched_files.filter((f) => !changes.some((c) => c.file === f)).map((file) => ({ file })), ...changes];
  const computed = maxTier(computeRiskTier(list), goalTier(m.goal, list.map((c) => c.file))), rec = reconcileGitDiff(m, changes);
  m = rec.manifest;
  const me: RunManifest = { ...m, risk_tier: maxTier(m.risk_tier, computed) };
  if (TIER_RANK[me.risk_tier] >= 2) { const ic = inferGoalProfiles(m.goal, list.map((c) => c.file), false); me.profiles = ic.profiles.filter((p) => p !== "prototype"); me.required_cells = [...new Set([...ic.cells, ...m.required_cells])]; me.failure_matrix = { ...Object.fromEntries(me.required_cells.map((c) => [c, ""])), ...m.failure_matrix }; }
  const touched = new Set(list.map((c) => c.file)), tainted = m.truth_packet.filter((c) => c.state === "PROVEN" && c.ref && (c.source_kind === "REPO_FILE" || c.source_kind === "S1_LOCKFILE_ADVISORY") && touched.has(c.ref));
  const hashes = o.claimHashes ?? Object.fromEntries(m.truth_packet.filter((c) => c.state === "PROVEN" && c.ref).map((c) => [c.ref!, c.source_kind === "REPO_FILE" || c.source_kind === "S1_LOCKFILE_ADVISORY" ? (touched.has(c.ref!) ? "" : claimSha(root, c.ref!, m.base_commit_sha)) : o.provenanceMap?.[c.ref!] ?? ""]));
  const claims = demoteStale(m.truth_packet, hashes, now);
  let failures: Failure[] = [...(ld.ok ? [] : [{ code: "GIT_DIFF_FAILED", detail: "git diff/ls-files failed", fix: "repair git state; check fails closed" }]), ...verifyReceipts(m0, loadReceipts(root, id), key, o.allowUnsignedLocal), ...tainted.map((c) => ({ code: "PROVEN_CLAIM_UNVERIFIED_MODIFIED", detail: c.id, fix: "REPO_FILE/lockfile claims cannot cite files modified since base_commit_sha" })), ...checkRisk(m, computed), ...(rec.ok ? [] : [{ code: rec.code, detail: rec.extra.join(","), fix: "update touched_files/boundaries (DELTA_UPDATE_REQUIRED)" }]), ...checkClaims(m).filter((f) => f.code === "S2_LAUNDERING_FORBIDDEN"), ...checkClaims({ ...m, truth_packet: claims })];
  if (st === "BUILD" || st === "WIRE" || st === "PROVE") {
    const pr = loadReceipts(root, id).filter((r) => r.stage === "PREP").at(-1);
    if (pr && TIER_RANK[me.risk_tier] > TIER_RANK[pr.risk_tier]) failures.push({ code: "ESCALATED_REQUIRES_AMEND_PREP", detail: `PREP sealed ${pr.risk_tier}, now ${me.risk_tier}`, fix: `bp run amend ${id} --to PREP` });
  }
  if (st === "PREP") failures.push(...checkPrep(me, now));
  else if (st === "BUILD") {
    failures.push(...checkBuild(me, o.currentHashes ?? {}));
  }
  else if (st === "WIRE") {
    const t = [...m.touched_files, ...m.touched_boundaries], w = (m.wire ?? {}) as WireInput;
    failures.push(...runWireChecks({ ...w, invariants: m.invariants, rollout_order: m.rollout_order, schemaChanged: t.some((x) => SCHEMA_RE.test(x)) || !!w.schemaChanged, apiChanged: t.some((x) => API_RE.test(x)) || !!w.apiChanged }).failures);
  } else if (st === "PROVE") { failures.push(...checkProve(me)); const l = loadReceipts(root, id).at(-1), g = gstate(root); if (l?.head_sha && (g.head !== l.head_sha || g.tree !== l.tree_sha)) failures.push({ code: "TREE_CHANGED_SINCE_BUILD", detail: `${l.head_sha.slice(0, 8)}/${(l.tree_sha ?? "").slice(0, 8)} -> ${g.head?.slice(0, 8)}/${g.tree?.slice(0, 8)}`, fix: "re-run WIRE after the tree changes" }); }
  if (st === "WIRE" || st === "PROVE") {
    const ds = git(root, ["status", "--ignore-submodules=dirty", "--porcelain=v1", "-z", "--no-renames", "--untracked-files=all"]), dirty = ds.out.filter((e) => !e.slice(3).startsWith(".blueprint/runs/"));
    if (!ds.ok && isGit) failures.push({ code: "GIT_DIFF_FAILED", detail: "git status failed", fix: "repair git state; check fails closed" });
    else if (dirty.length) failures.push({ code: `DIRTY_TREE_AT_${st}`, detail: dirty.slice(0, 5).join(","), fix: "commit all code before WIRE so HEAD/tree bind it" });
  }
  const ok = !failures.length, idx = STAGES.indexOf(st);
  if (ok && m.stage === st) {
    m = { ...m, risk_tier: me.risk_tier, profiles: me.profiles, required_cells: me.required_cells, failure_matrix: me.failure_matrix };
    if (idx < STAGES.length - 1 || loadReceipts(root, id).at(-1)?.stage !== "PROVE") sealReceipt(root, m, st, me.risk_tier, now, key, o.allowUnsignedLocal, gstate(root));
    saveRun(root, idx < STAGES.length - 1 ? { ...m, stage: STAGES[idx + 1]! } : m);
  } else if (!ok && !failures.some((f) => f.code === "ESCALATED_REQUIRES_AMEND_PREP")) saveRun(root, { ...m0, metrics: { ...m0.metrics, rework_loops: m0.metrics.rework_loops + 1, first_try_green: false } });
  return { ok, stage: st, ...(st === "PROVE" ? { certified: ok && !!key, unsigned_local_only: !key } : {}), failures: failures.map((f) => ({ ...f, fix: `${f.fix} (then: ${FIX[st]})` })) };
}
/** Audited rewind to PREP|WIRE: verifies the chain, bumps rework, seals a signed AMEND receipt (INIT + files ratchet stay intact). */
export function runAmend(root: string, id: string, to: "PREP" | "WIRE", o: CheckOpts = {}): { ok: boolean; stage?: Stage; failures: Failure[] } {
  const key = keyOf(o), m = loadRun(root, id), now = o.now ?? Date.now();
  const ug = gitGuard(root); if (ug) return { ok: false, failures: [ug] };
  if (to !== "PREP" && to !== "WIRE") return { ok: false, failures: [{ code: "INVALID_STAGE", detail: String(to), fix: "amend --to PREP|WIRE" }] };
  const f = verifyReceipts(m, loadReceipts(root, id), key, o.allowUnsignedLocal);
  if (f.length) return { ok: false, failures: f };
  if (STAGES.indexOf(m.stage) < STAGES.indexOf(to)) return { ok: false, failures: [{ code: "AMEND_FORWARD_FORBIDDEN", detail: `${m.stage} -> ${to}`, fix: "amend only rewinds" }] };
  const n = { ...m, stage: to as Stage, metrics: { ...m.metrics, rework_loops: m.metrics.rework_loops + 1 } };
  sealReceipt(root, n, "AMEND", n.risk_tier, now, key, o.allowUnsignedLocal, gstate(root), to); saveRun(root, n);
  return { ok: true, stage: to, failures: [] };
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
    if (b === "amend") { const r = runAmend(root, id, (flag("--to") ?? "").toUpperCase() as "PREP"); console.log(JSON.stringify(r)); return r.ok ? 0 : 1; }
    if (b === "status") { console.log(runStatus(root, id, rest.includes("--html") ? "html" : "md")); return 0; }
    if (b === "close") { console.log(JSON.stringify(runClose(root, id, { outcome_tag: (flag("--outcome") ?? "CLEAN") as "CLEAN" }).receipt)); return 0; }
  } catch (e) { console.error((e as Error).message); return 1; }
  return 2;
}
if (import.meta.main) process.exit(main(process.argv.slice(2)));
