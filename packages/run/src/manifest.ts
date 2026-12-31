/** Single Run Manifest: schema, semantic risk tiering, mid-flight drift reconciliation, fail-closed validators. Zero-dep, network-free. */
import { existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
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
  rollout_order: string[]; scars: string[]; touched_files: string[]; touched_boundaries: string[];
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
export const saveRun = (root: string, m: RunManifest): void => writeFileSync(runFile(root, m.id, true), JSON.stringify(m, null, 2));
export function loadRun(root: string, id: string): RunManifest {
  const f = runFile(root, id, false);
  if (!existsSync(f)) throw new Error("RUN_NOT_FOUND");
  return JSON.parse(readFileSync(f, "utf8")) as RunManifest;
}

// ---- Trap #4: semantic-diff risk classifier ----
const COMMENT = /^\s*(\/\/|#|\*|\/\*|\*\/|--|<!--|"""|''')/, DOC = /\.(md|mdx|txt|rst)$|(^|\/)docs?\//i;
const R3_PATH = /(^|\/)(migrations?|schema)\/|\.sql$|\.hpp?$|(^|\/)abi\b/i, R2_PATH = /auth|payment|billing|stripe|money|crypto|secret|permission|\.proto$|openapi|CMakeLists/i;
const R3_LINE = /\b(ALTER|CREATE|DROP)\s+TABLE\b|\bmigrat|\bABI\b|boundary:/i, R2_LINE = /\b(auth\w*|token|password|charge|payment|price|amount|balance|refund|permission|session)\b/i;
export function classifySemanticRiskTier(file: string, diff?: string): Tier {
  if (DOC.test(file)) return "R0";
  const lines = diff === undefined ? null : diff.split("\n").filter((l) => /^[+-](?![+-]{2})/.test(l)).map((l) => l.slice(1)).filter((l) => l.trim());
  if (lines && lines.every((l) => COMMENT.test(l))) return "R0";
  if (R3_PATH.test(file) || lines?.some((l) => R3_LINE.test(l))) return "R3";
  if (R2_PATH.test(file) || lines?.some((l) => R2_LINE.test(l))) return "R2";
  return "R1";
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
export function checkClaims(m: RunManifest): Failure[] {
  const out: Failure[] = [];
  for (const c of m.truth_packet) {
    if (c.state === "PROVEN") {
      if (c.source_kind === "S2_WEB_DISCOVERY") out.push(F("S2_LAUNDERING_FORBIDDEN", c.id, "keep S2 claims ASSUMED until an S1 ref+sha256 proves them"));
      else if (!c.ref || !c.sha256 || !c.ttl_ms) out.push(F("PROVEN_UNBOUND", c.id, "bind ref + sha256 + ttl_ms or mark ASSUMED"));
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
  if (TIER_RANK[m.risk_tier] < 2 || (m.lifecycle_stage === "explore" && !out.length)) return out;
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
  for (const i of m.invariants) if (i.status !== "PASS") out.push(F("INVARIANT_NOT_PASS", i.id, "prove invariant end-to-end"));
  if (!m.sealed_tests?.holdout_test_hashes || !Object.keys(m.sealed_tests.holdout_test_hashes).length) out.push(F("HOLDOUT_MISSING", m.id, "seal 1-2 hidden holdout cases"));
  return out;
}
