/** Single Run Manifest: schema, semantic risk tiering, mid-flight drift reconciliation, fail-closed validators. Zero-dep, network-free. */
import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { closeSync, constants, existsSync, lstatSync, mkdirSync, openSync, readFileSync, realpathSync, writeSync } from "node:fs";
import { join, sep } from "node:path";

export type Tier = "R0" | "R1" | "R2" | "R3";
export const STAGES = ["RESEARCH", "PREP", "BUILD", "WIRE", "PROVE"] as const;
export type Stage = (typeof STAGES)[number];
export const TIER_RANK: Record<Tier, number> = { R0: 0, R1: 1, R2: 2, R3: 3 };
export const RUN_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
export interface Claim { id: string; text: string; state: "PROVEN" | "ASSUMED" | "UNKNOWN" | "STALE"; source_kind?: string; ref?: string; sha256?: string; ttl_ms?: number; bound_at?: number; spike_cmd?: string; owner_question?: string }
export interface Invariant { id: string; text: string; boundary?: string; spec_ref?: string; code_ref?: string; test_ref?: string; caller_ref?: string; trace_ref?: string; status: "PENDING" | "PASS" | "FAIL" }
export interface Override { owner: string; reason: string; expiry: string; audit: string }
export interface RunManifest {
  id: string; goal: string; risk_tier: Tier; stage: Stage; lifecycle_stage?: "explore" | "validate" | "harden"; override?: Override;
  truth_packet: Claim[]; invariants: Invariant[]; failure_matrix: Record<string, string>; required_cells: string[]; profiles: string[];
  sealed_tests?: { test_hashes: Record<string, string>; holdout_test_hashes?: Record<string, string>; red_on_base: boolean; red_on_sabotage_mutant: boolean; writer_edit_scope: string[] };
  rollout_order: string[]; scars: string[]; touched_files: string[]; touched_boundaries: string[]; base_commit_sha?: string;
  pre_code_critic?: { author_family: string; critic_family: string; verdict: string; plan_sha256: string };
  behavioral_examples?: string[]; non_goals?: string[]; kill_criteria?: string[]; worst_downside_ack?: string;
  active_adrs?: { id: string; boundaries: string[] }[]; supersedes?: string[]; adr_owner_ack?: string;
  wire?: Record<string, unknown>; proof?: { class: string; evidence: string };
  metrics: { started_at: number; total_ms_to_durable_green?: number; total_tokens?: number; rework_loops: number; override_bypass_count: number; post_merge_redo_count: number; first_try_green: boolean; outcome_tag?: "CLEAN" | "INTENT_MISMATCH" | "SPEC_GAP" | "CONTRACT_BREAK" | "RUNTIME_DRIFT" | "TEST_ESCAPE" };
}
export interface Failure { code: string; detail: string; fix: string }
const F = (code: string, detail: string, fix: string): Failure => ({ code, detail, fix });

// ---- file I/O (strict id + symlink confinement) ----
function runDir(root: string, create: boolean): string {
  const bp = join(root, ".blueprint"), dir = join(bp, "runs");
  for (const p of [bp, dir]) if (existsSync(p) && lstatSync(p).isSymbolicLink()) throw new Error("RUN_SYMLINK_FORBIDDEN");
  if (create) mkdirSync(dir, { recursive: true });
  if (!existsSync(dir)) throw new Error("RUN_NOT_FOUND");
  if (!realpathSync(dir).startsWith(realpathSync(root) + sep)) throw new Error("RUN_PATH_ESCAPE");
  return dir;
}
function runFile(root: string, id: string, create: boolean): string {
  if (typeof id !== "string" || !RUN_ID_RE.test(id)) throw new Error("RUN_ID_INVALID");
  const f = join(runDir(root, create), `${id}.json`);
  if (existsSync(f) && lstatSync(f).isSymbolicLink()) throw new Error("RUN_SYMLINK_FORBIDDEN");
  return f;
}
const lst = (p: string) => { try { return lstatSync(p); } catch { return null; } };
/** The ONLY writer under .blueprint/: lstat every dir + target (no symlinks, even dangling), realpath confinement, O_NOFOLLOW open. */
export function safeWriteBlueprintFile(root: string, rel: string, content: string, append = false): void {
  const parts = rel.split("/");
  if (parts[0] !== ".blueprint" || parts.length < 2 || parts.some((p) => !p || p === "." || p === "..")) throw new Error("RUN_PATH_ESCAPE");
  const real = realpathSync(root); let cur = root;
  for (const p of parts.slice(0, -1)) { cur = join(cur, p); if (lst(cur)?.isSymbolicLink()) throw new Error("RUN_SYMLINK_FORBIDDEN"); if (!existsSync(cur)) mkdirSync(cur); }
  if (!realpathSync(cur).startsWith(real + sep)) throw new Error("RUN_PATH_ESCAPE");
  const f = join(cur, parts.at(-1)!);
  if (lst(f)?.isSymbolicLink()) throw new Error("RUN_SYMLINK_FORBIDDEN");
  const fd = openSync(f, constants.O_WRONLY | constants.O_CREAT | constants.O_NOFOLLOW | (append ? constants.O_APPEND : constants.O_TRUNC), 0o644);
  try { writeSync(fd, content); } finally { closeSync(fd); }
}
export function saveRun(root: string, m: RunManifest): void {
  if (typeof m.id !== "string" || !RUN_ID_RE.test(m.id)) throw new Error("RUN_ID_INVALID");
  safeWriteBlueprintFile(root, `.blueprint/runs/${m.id}.json`, JSON.stringify(m, null, 2));
}
export function loadRun(root: string, id: string): RunManifest {
  const f = runFile(root, id, false);
  if (!existsSync(f)) throw new Error("RUN_NOT_FOUND");
  return JSON.parse(readFileSync(f, "utf8")) as RunManifest;
}

// ---- Trap #4: semantic-diff risk classifier (path first; comment downgrade is extension-aware) ----
const DOC = /\.(md|mdx|rst)$/i;
const R3_PATH = /(^|\/)(migrations?)\/|\.sql$|\.hpp?$|billing|stripe|payment|auth|oauth|crypto|secret|(^|[/_.-])abi\b/i, R2_PATH = /(^|\/)(api|routes?|schema)\/|security|policy|webhook|mcp|deploy|money|permission|\.proto$|openapi|CMakeLists|(^|\/)requirements[^/]*\/?[^/]*\.txt$/i;
const R3_LINE = /\b(ALTER|CREATE|DROP)\s+TABLE\b|\bmigrat|\bABI\b|boundary:/i, R2_LINE = /\b(auth\w*|token|password|charge|payment|price|amount|balance|refund|permission|session)\b/i;
const CMT_RE = (f: string): RegExp | null => /\.(c|cc|cpp|h|hpp|ts|tsx|js|jsx|go|rs|java)$/i.test(f) ? /^\s*\/\// : /\.(py|sh|ya?ml|toml)$/i.test(f) ? /^\s*#/ : /\.sql$/i.test(f) ? /^\s*-- / : null;
export function classifySemanticRiskTier(file: string, diff?: string): Tier {
  const path: Tier = R3_PATH.test(file) ? "R3" : R2_PATH.test(file) ? "R2" : "R1";
  if (DOC.test(file) && path === "R1") return "R0";
  if (!diff || !diff.trim()) return path;
  const lines = diff.split("\n").filter((l) => /^[+-]/.test(l) && !/^(\+\+\+|---) /.test(l)).map((l) => l.slice(1)).filter((l) => l.trim());
  const cm = CMT_RE(file);
  if (lines.length && cm && lines.every((l) => cm.test(l))) return "R0";
  const line: Tier = lines.some((l) => R3_LINE.test(l)) ? "R3" : lines.some((l) => R2_LINE.test(l)) ? "R2" : "R1";
  return TIER_RANK[line] > TIER_RANK[path] ? line : path;
}
export const computeRiskTier = (changes: { file: string; diff?: string }[]): Tier =>
  changes.reduce<Tier>((t, c) => { const x = classifySemanticRiskTier(c.file, c.diff); return TIER_RANK[x] > TIER_RANK[t] ? x : t; }, "R0");

// ---- Trap #2: mid-flight drift reconciliation ----
export function reconcileGitDiff(m: RunManifest, changes: { file: string; diff?: string; boundaries?: string[] }[]) {
  const have = new Set(m.touched_files), extra: string[] = [], attach: string[] = [];
  for (const c of changes) {
    if (!have.has(c.file)) (TIER_RANK[classifySemanticRiskTier(c.file, c.diff)] >= 2 ? extra : attach).push(c.file);
    for (const b of c.boundaries ?? []) if (!m.touched_boundaries.includes(b) && !extra.includes(b)) extra.push(b);
  }
  const manifest = { ...m, touched_files: [...m.touched_files, ...attach] };
  return extra.length ? { ok: false as const, code: "DELTA_UPDATE_REQUIRED", extra, manifest } : { ok: true as const, extra, manifest };
}

// ---- validators ----
const THEATER = /^\s*(n\/?a|tbd|todo|none|-+)?\s*[.!]?\s*$/i, NA_OK = /^n\/?a\s*[:—-]\s*\S.{7,}/i;
export const cellOk = (v: unknown): boolean => typeof v === "string" && (NA_OK.test(v) || !(THEATER.test(v) || /^\s*(n\/?a|tbd|todo)\b/i.test(v)));
export function checkRisk(m: RunManifest, computed: Tier): Failure[] {
  return TIER_RANK[m.risk_tier] < TIER_RANK[computed] ? [F("RISK_DOWNGRADE_FORBIDDEN", `${m.risk_tier} < computed ${computed}`, "restore computed risk_tier")] : [];
}
export const VERIFIED_KINDS = ["REPO_FILE", "S1_LOCKFILE_ADVISORY", "DB_CATALOG", "HUMAN_SIGNED"];
export function checkClaims(m: RunManifest): Failure[] {
  const out: Failure[] = [];
  for (const c of m.truth_packet) {
    if (c.state === "PROVEN") {
      if (!c.ref || !c.sha256 || !c.ttl_ms || !(c.ttl_ms > 0) || c.ttl_ms > 180 * 86_400_000) out.push(F("PROVEN_UNBOUND", c.id, "bind ref + sha256 + 0<ttl_ms<=180d or mark ASSUMED"));
      else if (/^[a-z][a-z0-9+.-]*:\/\//i.test(c.ref) || !VERIFIED_KINDS.includes(c.source_kind ?? "")) out.push(F("S2_LAUNDERING_FORBIDDEN", c.id, "keep web/unverified claims ASSUMED until a verified-kind ref+sha256 proves them"));
    } else if (c.state === "STALE") out.push(F("CLAIM_STALE", c.id, "re-prove claim against current hashes"));
    else if (c.state === "ASSUMED" && !c.spike_cmd) out.push(F("ASSUMED_NO_SPIKE", c.id, "add 5s read-only spike_cmd"));
    else if (c.state === "UNKNOWN" && !c.owner_question) out.push(F("UNKNOWN_NO_QUESTION", c.id, "add owner_question"));
  }
  return out;
}
export function checkOverride(o: Override | undefined, now: number): Failure[] {
  if (!o) return [];
  const bad = (["owner", "reason", "expiry", "audit"] as const).filter((k) => !o[k] || !String(o[k]).trim());
  if (bad.length) return [F("OVERRIDE_INVALID", `missing ${bad.join(",")}`, "supply owner+reason+expiry+audit")];
  return Date.parse(o.expiry) > now ? [] : [F("OVERRIDE_EXPIRED", o.expiry, "renew override with a future expiry")];
}
export function checkPrep(m: RunManifest, now: number): Failure[] {
  const out = checkOverride(m.override, now);
  if (TIER_RANK[m.risk_tier] < 2 || (m.lifecycle_stage === "explore" && !!m.override && !out.length)) return out;
  for (const k of m.required_cells) if (!cellOk(m.failure_matrix[k])) out.push(F("CHECKLIST_THEATER_REJECTED", k, `fill cell "${k}" with a checkable condition`));
  const n = m.behavioral_examples?.length ?? 0;
  if (n < 3 || n > 5) out.push(F("INTENT_EXAMPLES_REQUIRED", `${n} examples`, "add 3-5 input->output examples incl. 1 surprising edge"));
  for (const k of ["non_goals", "kill_criteria"] as const) if (!m[k]?.length) out.push(F("INTENT_FIELD_MISSING", k, `add ${k}`));
  if (!m.worst_downside_ack?.trim()) out.push(F("INTENT_FIELD_MISSING", "worst_downside_ack", "add worst_downside_ack"));
  if (!m.invariants.length) out.push(F("INVARIANT_REQUIRED", m.id, "add >=1 INV-* one-liner"));
  for (const a of m.active_adrs ?? []) if (a.boundaries.some((b) => m.touched_boundaries.includes(b)) && !(m.supersedes?.includes(a.id) && m.adr_owner_ack?.trim()))
    out.push(F("ADR_CONFLICT", a.id, `add SUPERSEDES ${a.id} + adr_owner_ack`));
  return out;
}
export function checkBuild(m: RunManifest, currentHashes: Record<string, string>): Failure[] {
  if (TIER_RANK[m.risk_tier] < 2) return [];
  const s = m.sealed_tests, out: Failure[] = [];
  if (!s || !Object.keys(s.test_hashes).length) return [F("SEALED_TESTS_MISSING", m.id, "seal tests before build")];
  if (!s.red_on_base) out.push(F("NOT_RED_ON_BASE", m.id, "prove tests fail on base"));
  if (!s.red_on_sabotage_mutant) out.push(F("NOT_RED_ON_SABOTAGE", m.id, "prove tests fail on a sabotage mutant"));
  for (const [f, h] of Object.entries({ ...s.test_hashes, ...(s.holdout_test_hashes ?? {}) })) if (currentHashes[f] !== h) out.push(F("TEST_HASH_CHANGED", f, "restore sealed test"));
  for (const f of s.writer_edit_scope) if (f in s.test_hashes) out.push(F("WRITER_SCOPE_TOUCHES_TEST", f, "remove test from writer_edit_scope"));
  return out;
}
export function checkProve(m: RunManifest): Failure[] {
  if (TIER_RANK[m.risk_tier] < 2) return [];
  const out: Failure[] = [];
  if (!["INTEGRATION", "E2E", "LIVE"].includes(m.proof?.class ?? "")) out.push(F("WEAK_PROOF_CLASS", m.proof?.class ?? "none", "run an INTEGRATION/E2E/LIVE proof (not grep/mock-only)"));
  if (!m.invariants.length) out.push(F("INVARIANT_REQUIRED", m.id, "R2/R3 PROVE needs >=1 INV-*"));
  for (const i of m.invariants) if (i.status !== "PASS") out.push(F("INVARIANT_NOT_PASS", i.id, "prove invariant end-to-end"));
  if (!m.sealed_tests?.holdout_test_hashes || !Object.keys(m.sealed_tests.holdout_test_hashes).length) out.push(F("HOLDOUT_MISSING", m.id, "seal 1-2 hidden holdout cases"));
  return out;
}

// ---- tier helpers + tamper-evident stage receipts (sibling jsonl; hash chain over prev|stage|tier|files|time) ----
export const maxTier = (...t: Tier[]): Tier => t.reduce((a, b) => (TIER_RANK[b] > TIER_RANK[a] ? b : a), "R0" as Tier);
export const goalTier = (goal: string, files: string[]): Tier => (!files.length && /migrat|auth|payment|schema|billing|deploy|security/i.test(goal) ? "R2" : "R0");
export interface Receipt { prev: string; stage: Stage | "INIT" | "AMEND"; rewind_to?: Stage; risk_tier: Tier; manifest_sha256: string; files: string[]; files_sha256: string; base_commit_sha: string; head_sha?: string; tree_sha?: string; checked_at: number; hash: string; sig?: string; unsigned_local_receipt?: boolean }
export interface GitState { head?: string; tree?: string }
const sh = (s: string) => createHash("sha256").update(s).digest("hex");
const rh = (r: Omit<Receipt, "hash" | "sig" | "unsigned_local_receipt">) => sh([r.prev, r.stage, r.rewind_to ?? "", r.risk_tier, r.manifest_sha256, r.files_sha256, r.base_commit_sha, r.head_sha ?? "", r.tree_sha ?? "", r.checked_at].join("|"));
const canon = (v: unknown): unknown => Array.isArray(v) ? v.map(canon) : v && typeof v === "object" ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, canon((v as Record<string, unknown>)[k])])) : v;
/** Per-stage frozen subset: INIT binds identity; RESEARCH adds truth_packet; PREP+ adds the plan (BUILD/WIRE/PROVE legitimately add sealed_tests/wire/proof/invariant status+refs). */
const msha = (m: RunManifest, s: string) => { const n = s === "INIT" ? 0 : Math.min(STAGES.indexOf(s as Stage) + 1, 2), x = { id: m.id, goal: m.goal, base_commit_sha: m.base_commit_sha, started_at: m.metrics.started_at, ...(n >= 1 ? { truth_packet: m.truth_packet } : {}), ...(n >= 2 ? { failure_matrix: m.failure_matrix, behavioral_examples: m.behavioral_examples, non_goals: m.non_goals, kill_criteria: m.kill_criteria, worst_downside_ack: m.worst_downside_ack, required_cells: m.required_cells, invariant_ids: m.invariants.map((i) => [i.id, i.text]) } : {}) }; return sh(JSON.stringify(canon(JSON.parse(JSON.stringify(x))))); };
const sig = (k: string, h: string) => createHmac("sha256", k).update(h).digest("hex");
const rcpt = (root: string, id: string) => join(runDir(root, false), `${id}.receipts.jsonl`);
export function loadReceipts(root: string, id: string): Receipt[] {
  const f = rcpt(root, id);
  if (lst(f)?.isSymbolicLink()) throw new Error("RUN_SYMLINK_FORBIDDEN");
  return existsSync(f) ? readFileSync(f, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l) as Receipt) : [];
}
export function sealReceipt(root: string, m: RunManifest, stage: Stage | "INIT" | "AMEND", tier: Tier, now: number, key = "", allowUnsigned = false, g: GitState = {}, rewind?: Stage): void {
  if (!key && !allowUnsigned) throw new Error("RECEIPT_KEY_MISSING");
  const files = [...m.touched_files].sort(), r = { prev: loadReceipts(root, m.id).at(-1)?.hash ?? "", stage, risk_tier: tier, ...(rewind ? { rewind_to: rewind } : {}), manifest_sha256: msha(m, rewind ? (rewind === "PREP" ? "RESEARCH" : "PREP") : stage), files, files_sha256: sh(files.join("\n")), base_commit_sha: m.base_commit_sha ?? "", head_sha: g.head ?? "", tree_sha: g.tree ?? "", checked_at: now }, hash = rh(r);
  safeWriteBlueprintFile(root, `.blueprint/runs/${m.id}.receipts.jsonl`, JSON.stringify({ ...r, hash, ...(key ? { sig: sig(key, hash) } : { unsigned_local_receipt: true }) }) + "\n", true);
}
/** m must be the manifest as loaded from disk. Fail closed without a key unless allowUnsigned (local dev, never certified). The per-stage frozen subset is enforced against the latest receipt. A signed chain is ALWAYS HMAC-verified, even with allowUnsigned. */
export function verifyReceipts(m: RunManifest, rs: Receipt[], key = "", allowUnsigned = false): Failure[] {
  const T = (d: string) => [F("MANIFEST_STAGE_TAMPERED", d, "restore .blueprint/runs receipts")];
  if (!key && !allowUnsigned) return [F("RECEIPT_KEY_MISSING", "BP_RECEIPT_KEY unset/empty", "set BP_RECEIPT_KEY (control-plane key)")];
  if (!rs.length) return T("INIT receipt missing");
  let prev = "", top: Tier = "R0"; const dropped: string[] = [];
  for (const r of rs) {
    if (!Array.isArray(r.files) || r.prev !== prev || r.hash !== rh(r) || r.files_sha256 !== sh([...r.files].join("\n")) || (r.base_commit_sha ?? "") !== (m.base_commit_sha ?? "")) return T("receipt chain/base binding broken");
    if (key || r.sig) { const a = Buffer.from(r.sig ?? ""), b = Buffer.from(sig(key, r.hash)); if (a.length !== b.length || !timingSafeEqual(a, b)) return T("receipt signature invalid/missing"); }
    dropped.push(...r.files.filter((f) => !m.touched_files.includes(f))); prev = r.hash; top = maxTier(top, r.risk_tier);
  }
  const last = rs.at(-1)!;
  if (last.stage === "AMEND" && last.rewind_to !== "PREP" && last.rewind_to !== "WIRE") return T("bad AMEND rewind target");
  if (last.manifest_sha256 !== msha(m, last.stage === "AMEND" ? (last.rewind_to === "PREP" ? "RESEARCH" : "PREP") : last.stage)) return T("manifest edited after seal (per-stage frozen subset mismatch)");
  const want = last.stage === "AMEND" ? STAGES.indexOf(last.rewind_to!) : Math.min(STAGES.indexOf(last.stage as Stage) + 1, STAGES.length - 1), out: Failure[] = [];
  if (dropped.length) out.push(F("MANIFEST_FILES_DROPPED", [...new Set(dropped)].join(","), "touched_files is a ratchet: restore dropped files"));
  if (STAGES.indexOf(m.stage) !== want) out.push(F("MANIFEST_STAGE_TAMPERED", `stage ${m.stage} != sealed ${STAGES[want]}`, "restore manifest stage; stages advance only via bp run check"));
  if (TIER_RANK[m.risk_tier] < TIER_RANK[top]) out.push(F("RISK_TIER_DOWNGRADE_FORBIDDEN", `${m.risk_tier} < sealed ${top}`, "restore sealed risk_tier"));
  return out;
}
