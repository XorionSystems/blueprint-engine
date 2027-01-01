/**
 * Idea #2: deterministic 3-axis merge risk (`<50ms`, network-free, zero-dep) and the base-pinned
 * auto-clear fast lane with anti-Goodhart rolling caps. Composes existing signals (PPR fan-out, SCIP tier,
 * temporal co-change, AST deltas, semantic sinks); it never reads files or the clock.
 */
export type SemanticSink = "auth_guard_sink" | "migration_sql_sink" | "billing_money_sink" | "ifc_secret_sink" | "boundary_policy_sink" | "ROLLBACK_UNSAFE";
export type SpeedGear = "gear1_inner" | "gear2_pr" | "gear3_risk";
export type RiskBand = "LOW" | "MEDIUM" | "HIGH";

const SINKS: readonly SemanticSink[] = ["auth_guard_sink", "migration_sql_sink", "billing_money_sink", "ifc_secret_sink", "boundary_policy_sink", "ROLLBACK_UNSAFE"];
const SINK_DAMAGE: Record<SemanticSink, number> = { auth_guard_sink: 0.95, migration_sql_sink: 0.95, billing_money_sink: 0.9, ifc_secret_sink: 0.95, boundary_policy_sink: 0.85, ROLLBACK_UNSAFE: 1 };
/** Any semantic sink floors potentialDamage here, regardless of diff size. */
export const CATASTROPHE_FLOOR = 0.85;
export const DEFAULT_MAX_MS = 50;
export const HIGH_RISK = 0.6;
/** Immutable org approval guard: no workflow JSON can exempt these paths from human approval. */
export const IMMUTABLE_GUARD_RE = new RegExp(
  "(^|/)(\\.github/(workflows|actions)/|\\.github/codeowners$|codeowners$|\\.gitlab-ci\\.ya?ml$|\\.circleci/|\\.blueprint/|bin/(bp-)?gate$|bin/check-merge-risk$|governance/|packages/governance/|packages/forge/truth1-static/merge-risk\\.ts$|package\\.json$|package-lock\\.json$|bun\\.lockb?$|yarn\\.lock$|pnpm-lock\\.yaml$|cargo\\.lock$|go\\.sum$|bunfig\\.toml$|dockerfile[^/]*$|go\\.mod$|cargo\\.toml$|build\\.rs$|pyproject\\.toml$|requirements[^/]*\\.txt$|setup\\.py$|makefile$|\\.npmrc$|\\.yarnrc[^/]*$|\\.gitattributes$|\\.gitmodules$|\\.husky/|\\.pre-commit-config\\.ya?ml$|jenkinsfile$|azure-pipelines\\.ya?ml$|\\.buildkite/|docker-compose[^/]*$|containerfile[^/]*$|packages/forge/truth1-static/contract-packs\\.ts$|packages/governance/src/contract-packs\\.ts$|packages/shared/src/(?:canonical|proc|redact)\\.ts$|(?:tests?|__tests__)/.*(?:governance|merge-risk|policy-diff|cert-tier|kernel)|cmakelists\\.txt$|[^/]*\\.cmake$|meson\\.build$|build(?:\\.bazel)?$|(?:workspace(?:\\.(?:bazel|bzlmod))?|module\\.bazel)$|[^/]*\\.bzl$|\\.bazelversion$|cmake(?:user)?presets\\.json$|[^/]*\\.cmake\\.in$|configure(?:\\.ac)?$|makefile\\.(?:am|in)$|meson[_.]options(?:\\.txt)?$|\\.bazelrc|conanfile\\.|vcpkg\\.json$|gnumakefile$|[^/]*\\.mk$|\\.cargo/config|rust-toolchain|\\.envrc$|\\.devcontainer/|\\.vscode/tasks\\.json$)"
  + "|(^|/)[^/]*?(auth|oauth|billing|payment|iam|crypto|secret|security|migrat|governance|rbac|acl|credential|stripe|webhook)[^/]*(/|$)|\\.sql$", "i");
const GEAR_ORDER: readonly SpeedGear[] = ["gear1_inner", "gear2_pr", "gear3_risk"];
export const maxGear = (a: SpeedGear, b: SpeedGear): SpeedGear => GEAR_ORDER[Math.max(GEAR_ORDER.indexOf(a), GEAR_ORDER.indexOf(b))]!;

/** Path-only gear (migrations/auth/billing/schema/secret => gear3). */
export function selectSpeedGear(changed: readonly string[]): SpeedGear {
  if (changed.some((p) => /(^|\/)(migrations?|auth|billing|payments?|iam|abi)\b|\.sql$|schema|secret/i.test(p))) return "gear3_risk";
  return changed.every((p) => /\.(md|txt)$|(^|\/)tests?\//.test(p)) && changed.length <= 3 ? "gear1_inner" : "gear2_pr";
}

export interface MergeRiskInput {
  /** Axis 1 */
  fanOut: number; crossPackageEdges: number; resolutionTier: string;
  coChangeExpected: number; coChangeMissing: number;
  /** Axis 2 (production code only; test churn is accepted but never scored) */
  branchDelta: number; controlFlowDelta: number; concurrencyPrimitives: number; filesChanged: number;
  prodLinesAdded: number; prodLinesRemoved: number; testLinesChurn?: number;
  /** Axis 3 */
  sinks: readonly SemanticSink[];
  /** Optional: lets the risk-aware gear never fall below the path-only gear. */
  changedPaths?: readonly string[];
  /** Fail-closed signals */
  parseError?: boolean; unsupportedLanguage?: boolean; truncatedFiles?: number; ignoredFiles?: number;
  elapsedMs: number; maxMs?: number;
}
export interface MergeRiskScore {
  verdict: "SCORED" | "FAIL_CLOSED_INELIGIBLE"; risk: RiskBand; gear: SpeedGear;
  blastRadius: number; behavioralComplexity: number; potentialDamage: number; compositeRisk: number;
  autoClearEligible: boolean; sinks: SemanticSink[]; reasons: string[];
}

const sat = (x: number, k: number) => x / (x + k);
const r6 = (x: number) => Math.round(Math.min(1, Math.max(0, x)) * 1e6) / 1e6;
const okNum = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v) && v >= 0;
const RESOLVED_TIER_RE = /^(?!\w*(?:LEXICAL|FALLBACK|UNKNOWN))(?:L[1-9]\w*|SCIP\w*)$/i;

function failClosed(reasons: string[]): MergeRiskScore {
  return { verdict: "FAIL_CLOSED_INELIGIBLE", risk: "HIGH", gear: "gear3_risk", blastRadius: 1, behavioralComplexity: 1, potentialDamage: 1, compositeRisk: 1, autoClearEligible: false, sinks: [], reasons };
}

export function scoreMergeRisk(input: MergeRiskInput): MergeRiskScore {
  const i = input as Partial<MergeRiskInput> | null;
  if (!i || typeof i !== "object") return failClosed(["INPUT_NOT_OBJECT"]);
  const bad: string[] = [];
  for (const k of ["fanOut", "crossPackageEdges", "coChangeExpected", "coChangeMissing", "branchDelta", "controlFlowDelta", "concurrencyPrimitives", "filesChanged", "prodLinesAdded", "prodLinesRemoved", "elapsedMs"] as const)
    if (!okNum(i[k])) bad.push(`INVALID_METRIC_${k}`);
  for (const k of ["truncatedFiles", "ignoredFiles", "testLinesChurn"] as const) if (i[k] !== undefined && !okNum(i[k])) bad.push(`INVALID_METRIC_${k}`);
  if (i.maxMs !== undefined && !(okNum(i.maxMs) && i.maxMs > 0)) bad.push("INVALID_METRIC_maxMs");
  if (typeof i.resolutionTier !== "string") bad.push("INVALID_METRIC_resolutionTier");
  if (!Array.isArray(i.sinks) || i.sinks.some((s) => !SINKS.includes(s))) bad.push("INVALID_SINKS");
  if (okNum(i.coChangeExpected) && okNum(i.coChangeMissing) && i.coChangeMissing > i.coChangeExpected) bad.push("INVALID_METRIC_coChangeMissing_gt_expected");
  if (i.parseError !== undefined && typeof i.parseError !== "boolean") bad.push("INVALID_FLAG_parseError");
  if (i.unsupportedLanguage !== undefined && typeof i.unsupportedLanguage !== "boolean") bad.push("INVALID_FLAG_unsupportedLanguage");
  if (i.parseError === true) bad.push("AST_PARSE_ERROR");
  if (i.unsupportedLanguage === true) bad.push("UNSUPPORTED_LANGUAGE");
  if ((i.truncatedFiles ?? 0) > 0) bad.push("TRUNCATED_FILES");
  if ((i.ignoredFiles ?? 0) > 0) bad.push("IGNORED_FILES");
  if (okNum(i.elapsedMs) && i.elapsedMs > (okNum(i.maxMs) && i.maxMs > 0 ? i.maxMs : DEFAULT_MAX_MS)) bad.push("LATENCY_BUDGET_EXCEEDED");
  if (bad.length) return failClosed(bad);
  const m = i as MergeRiskInput;

  const lexical = !RESOLVED_TIER_RE.test(m.resolutionTier);
  const missingFrac = m.coChangeExpected > 0 ? m.coChangeMissing / m.coChangeExpected : 0;
  const blastRadius = r6(0.35 * sat(m.fanOut, 20) + 0.2 * sat(m.crossPackageEdges, 5) + 0.25 * missingFrac + (lexical ? 0.2 : 0));
  const behavioralComplexity = r6(0.25 * sat(m.branchDelta, 10) + 0.2 * sat(m.controlFlowDelta, 10) + 0.25 * sat(m.concurrencyPrimitives, 2) + 0.1 * sat(Math.max(0, m.filesChanged - 1), 8) + 0.2 * sat(m.prodLinesAdded + m.prodLinesRemoved, 200));
  const sinks = [...new Set(m.sinks)].sort();
  const potentialDamage = sinks.length ? r6(Math.max(CATASTROPHE_FLOOR, ...sinks.map((s) => SINK_DAMAGE[s]))) : 0;
  const compositeRisk = r6(Math.max(potentialDamage, 0.35 * blastRadius + 0.25 * behavioralComplexity + 0.4 * potentialDamage));
  const reasons = sinks.map((s) => `SEMANTIC_SINK_${s}`);
  if (lexical) reasons.push("SCIP_TIER_LEXICAL_OR_UNKNOWN");
  if (missingFrac > 0) reasons.push("CO_CHANGE_COMPANION_MISSING");
  const risk: RiskBand = compositeRisk >= HIGH_RISK ? "HIGH" : compositeRisk >= 0.25 ? "MEDIUM" : "LOW";
  const gear: SpeedGear = potentialDamage >= 0.5 || risk === "HIGH" ? "gear3_risk" : compositeRisk <= 0.1 && m.filesChanged <= 3 ? "gear1_inner" : "gear2_pr";
  return { verdict: "SCORED", risk, gear, blastRadius, behavioralComplexity, potentialDamage, compositeRisk, autoClearEligible: potentialDamage < 0.5 && compositeRisk < 0.25, sinks, reasons };
}

/** Token-level (camelCase/underscore-split, lowercased) and raw-line sink patterns. */
const SINK_TOKEN_RES: readonly [SemanticSink, RegExp][] = [
  ["auth_guard_sink", /\b(?:auth(?:n|z|enticat(?:e|ed|ion|or)|ori[sz](?:e|ed|ation))?|oauth|admin|rbac|acl|jwt|permission|signature|csrf|session|role|sudo|privilege|verify)s?\b/],
  ["billing_money_sink", /\b(?:stripe|invoice|billing|payment|entitlement|quota|price|charge|refund)s?\b/],
  ["ifc_secret_sink", /\b(?:secret|password|passwd|credential|token|pii|ssn|encrypt\w*|decrypt\w*|crypto\w*|bcrypt\w*|hmac|api key|private key)s?\b/],
];
const SINK_LINE_RES: readonly [SemanticSink, RegExp][] = [
  ["migration_sql_sink", /\b(?:ALTER|CREATE|DROP)\s+(?:TABLE|INDEX|VIEW|COLUMN)\b|\bTRUNCATE\b|\bmigrat(?:e|ion)|\bDELETE\s+FROM\b|\bUPDATE\s+\w+\s+SET\b/i],
  ["boundary_policy_sink", /\bextern\s+"C"|^\s*message\s+\w+\s*\{|\bexport\s+(?:interface|type)\b|\bopenapi\b|rejectUnauthorized\s*:\s*false|\bcors\([^)]*\*|\bsecure\s*:\s*false|\beval\s*\(|\bnew\s+Function\s*\(|\b(?:execSync|spawnSync)\b|\b(?:exec|spawn|system|popen)\s*\(|\bchild_process\b|\bBun\.spawn\b/i],
];
const SINK_PATH_RES: readonly [SemanticSink, RegExp][] = [
  ["auth_guard_sink", /(^|\/)[^/]*(?:auth|oauth|rbac|acl|iam)[^/]*(\/|$)/i], ["migration_sql_sink", /(^|\/)[^/]*migrat[^/]*(\/|$)|\.sql$/i],
  ["billing_money_sink", /(^|\/)[^/]*(?:billing|payment|stripe|invoice)[^/]*(\/|$)/i], ["ifc_secret_sink", /(^|\/)[^/]*(?:crypto|security|secret|credential)[^/]*(\/|$)/i],
  ["boundary_policy_sink", /\.proto$|(^|\/)(?:\.blueprint|\.github\/workflows|governance)\b|openapi|schema\.json$|webhook/i],
];
const splitIdents = (l: string) => l.replace(/([a-z0-9])([A-Z])/g, "$1 $2").replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2").replace(/[^A-Za-z0-9]+/g, " ").toLowerCase();
/**
 * Deterministic lexical + diff-line sink detector: path patterns, camelCase/underscore-split identifier tokens and raw
 * SQL/transport/code-exec patterns over *changed* lines only. Composable with upstream AST/IR sink extractors (union their sinks in).
 */
export function detectSinks(paths: readonly string[], changedLines: readonly string[] | string): SemanticSink[] {
  const out = new Set<SemanticSink>(), lines = typeof changedLines === "string" ? changedLines.split("\n") : changedLines;
  for (const p of paths) for (const [s, re] of SINK_PATH_RES) if (re.test(p.replace(/\\/g, "/"))) out.add(s);
  for (const raw of lines) {
    const hh = /^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@(.*)$/.exec(raw), l = hh ? hh[1]! : raw; // hunk header: only the enclosing-function text counts
    const t = splitIdents(l);
    for (const [s, re] of SINK_TOKEN_RES) if (re.test(t)) out.add(s);
    for (const [s, re] of SINK_LINE_RES) if (re.test(l)) out.add(s);
    if (/\bDROP\s+(?:TABLE|COLUMN)\b|\bTRUNCATE\b|\bRENAME\s+COLUMN\b|\bDELETE\s+FROM\b/i.test(l)) out.add("ROLLBACK_UNSAFE");
  }
  return [...out].sort();
}

// ---------------------------------------------------------------- base-pinned workflow policy
export interface WorkflowPolicy { schema: "bp-workflow/1.0"; enabled: boolean; windowHours: number; maxPrsPerWindow: number; maxProdLinesPerWindow: number; allowPathPrefixes: string[] }
export type WorkflowParse = { ok: true; policy: WorkflowPolicy } | { ok: false; code: string };
export const MAX_POLICY_BYTES = 64 * 1024;
const KEYS = new Set(["schema", "enabled", "windowHours", "maxPrsPerWindow", "maxProdLinesPerWindow", "allowPathPrefixes"]);
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
export const DEFAULT_WINDOW_HOURS = 24, DEFAULT_MAX_PRS = 3, DEFAULT_MAX_PROD_LINES = 150;
/** Caps: a workflow may only tighten (lengthen the window, lower counts) relative to these; never loosen past them. */
const MIN_WINDOW_HOURS = 24, MAX_WINDOW_HOURS = 168, MAX_PRS_CEILING = 10, MAX_LINES_CEILING = 500;
const normPath = (p: string) => p.replace(/\\/g, "/").replace(/^(?:\.?\/+|\.\/)+/, "");
/** Normalized allow-prefix without trailing slash; "" means invalid (empty, ".", or contains "..": would match everything or escape). */
export const normPrefix = (p: string): string => { const n = normPath(p).replace(/\/+$/, ""); return n === "" || n === "." || n.split("/").some((s) => s === ".." || s === "." || s === "") ? "" : n; };

export function parseBasePinnedWorkflowPolicy(text: string): WorkflowParse {
  if (typeof text !== "string" || Buffer.byteLength(text, "utf8") > MAX_POLICY_BYTES) return { ok: false, code: "POLICY_TOO_LARGE" };
  let raw: unknown;
  try { raw = JSON.parse(text, function (k, v) { if (FORBIDDEN_KEYS.has(k)) throw new Error("forbidden key"); return v; }); }
  catch (e) { return { ok: false, code: (e as Error).message === "forbidden key" ? "POLICY_FORBIDDEN_KEY" : "POLICY_INVALID_JSON" }; }
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return { ok: false, code: "POLICY_NOT_OBJECT" };
  const o = raw as Record<string, unknown>;
  if (Object.keys(o).some((k) => !KEYS.has(k))) return { ok: false, code: "POLICY_UNKNOWN_KEY" };
  if (o.schema !== "bp-workflow/1.0") return { ok: false, code: "POLICY_SCHEMA_VERSION" };
  if (o.enabled !== undefined && typeof o.enabled !== "boolean") return { ok: false, code: "POLICY_BAD_ENABLED" };
  const int = (v: unknown, def: number, min: number, max: number) => v === undefined ? def : Number.isInteger(v) && (v as number) >= min && (v as number) <= max ? (v as number) : null;
  const windowHours = int(o.windowHours, DEFAULT_WINDOW_HOURS, MIN_WINDOW_HOURS, MAX_WINDOW_HOURS), maxPrsPerWindow = int(o.maxPrsPerWindow, DEFAULT_MAX_PRS, 1, MAX_PRS_CEILING), maxProdLinesPerWindow = int(o.maxProdLinesPerWindow, DEFAULT_MAX_PROD_LINES, 1, MAX_LINES_CEILING);
  if (windowHours === null || maxPrsPerWindow === null || maxProdLinesPerWindow === null) return { ok: false, code: "POLICY_BAD_CAP" };
  const ap = o.allowPathPrefixes ?? [];
  if (!Array.isArray(ap) || ap.length > 32 || ap.some((p) => typeof p !== "string" || p.length > 200 || !normPrefix(p))) return { ok: false, code: "POLICY_BAD_ALLOW_PATHS" };
  return { ok: true, policy: { schema: "bp-workflow/1.0", enabled: o.enabled === true, windowHours, maxPrsPerWindow, maxProdLinesPerWindow, allowPathPrefixes: (ap as string[]).map(normPrefix) } };
}

// ---------------------------------------------------------------- auto-clear fast lane
export interface AutoClearRecord { actorId: string; modulePrefix: string; tsMs: number; prodLines: number; headSha?: string }
export interface AutoClearCalibration { p5Cutoff: number; ageDays: number; contractTilesSha256: string }
export interface AutoClearOpts {
  score: MergeRiskScore; changedPaths: readonly string[];
  policySource: "base_ref" | "head_ref" | string; policy: WorkflowPolicy | null; policySha256: string;
  headSha: string; approvalsMatchHeadSha: boolean;
  calibration: AutoClearCalibration | null; currentContractTilesSha256: string;
  /** Every identity the diff is attributable to; caps apply to each (caller may add, never remove). Case/space-normalized. */
  actorIds: readonly string[]; /** Every touched module prefix; caps apply to each. */ modulePrefixes: readonly string[];
  prodLines: number; nowMs: number; history: readonly (AutoClearRecord | null)[];
}
export interface AutoClearDecision { autoClearEligible: boolean; reasons: string[]; records: AutoClearRecord[] }
export const CALIBRATION_MAX_AGE_DAYS = 90, P5_CUTOFF_CEILING = 0.25;
const HEX40 = /^[0-9a-f]{40}$/, HEX64 = /^[0-9a-f]{64}$/;
export const normActor = (a: string) => a.trim().toLowerCase();

/** Pure: same inputs, same decision. Every failed check is reported; eligible only when none fail. */
export function evaluateAutoClearFastLane(opts: AutoClearOpts): AutoClearDecision {
  const o = opts as Partial<AutoClearOpts> | null;
  const deny = (reasons: string[]): AutoClearDecision => ({ autoClearEligible: false, reasons, records: [] });
  if (!o || typeof o !== "object" || !o.score || !Array.isArray(o.changedPaths)) return deny(["INPUT_INVALID"]);
  const r: string[] = [];
  const s = o.score;
  if (s.verdict !== "SCORED") r.push("SCORE_FAIL_CLOSED");
  if (!s.autoClearEligible) r.push("SCORE_NOT_AUTO_CLEAR_ELIGIBLE");
  if (o.policySource !== "base_ref") r.push("POLICY_UNTRUSTED_HEAD_REF");
  else if (!o.policy) r.push("POLICY_MISSING");
  else if (o.policy.schema !== "bp-workflow/1.0" || !o.policy.enabled) r.push("POLICY_DISABLED");
  if (typeof o.policySha256 !== "string" || !HEX64.test(o.policySha256)) r.push("POLICY_SHA256_INVALID");
  const paths = o.changedPaths.map((p) => typeof p === "string" ? normPath(p) : "");
  if (paths.length === 0 || paths.some((p) => !p)) r.push("CHANGED_PATHS_INVALID");
  const allow = (o.policy?.allowPathPrefixes ?? []).map((a) => normPrefix(String(a)));
  if (paths.some((p) => IMMUTABLE_GUARD_RE.test(p)) || allow.some((p) => p && (IMMUTABLE_GUARD_RE.test(p) || IMMUTABLE_GUARD_RE.test(`${p}/`)))) r.push("IMMUTABLE_GUARD_HIT");
  if (s.potentialDamage >= 0.5) r.push("POTENTIAL_DAMAGE_EXCEEDED");
  if (allow.length && (allow.some((a) => !a) || paths.some((p) => !allow.some((a) => p === a || p.startsWith(`${a}/`))))) r.push("PATH_OUTSIDE_ALLOWLIST");
  if (typeof o.headSha !== "string" || !HEX40.test(o.headSha)) r.push("HEAD_SHA_INVALID");
  if (o.approvalsMatchHeadSha !== true) r.push("STALE_HEAD_SHA");
  const c = o.calibration;
  if (!c || typeof c !== "object") r.push("CALIBRATION_MISSING");
  else {
    if (!Number.isFinite(c.p5Cutoff) || c.p5Cutoff <= 0 || c.p5Cutoff > P5_CUTOFF_CEILING) r.push("CALIBRATION_CUTOFF_INVALID");
    else if (!(s.compositeRisk <= c.p5Cutoff)) r.push("RISK_ABOVE_P5_CUTOFF");
    if (!Number.isFinite(c.ageDays) || c.ageDays < 0 || c.ageDays > CALIBRATION_MAX_AGE_DAYS) r.push("CALIBRATION_STALE_GT_90D");
    if (typeof c.contractTilesSha256 !== "string" || !HEX64.test(c.contractTilesSha256) || c.contractTilesSha256 !== o.currentContractTilesSha256) r.push("CALIBRATION_INVALIDATED_BY_TILE_UPDATE");
  }
  const actors = Array.isArray(o.actorIds) ? [...new Set(o.actorIds.map((a) => typeof a === "string" ? normActor(a) : ""))] : [];
  const prefixes = Array.isArray(o.modulePrefixes) ? [...new Set(o.modulePrefixes.map((m) => typeof m === "string" ? m.trim().toLowerCase() : ""))] : [];
  if (!o.policy || o.policy.schema !== "bp-workflow/1.0" || !actors.length || actors.some((a) => !a) || !prefixes.length || prefixes.some((m) => !m) || !okNum(o.prodLines) || !Number.isFinite(o.nowMs) || !Array.isArray(o.history)) r.push("ROLLING_CAP_INPUT_INVALID");
  else {
    const pol = o.policy, now = o.nowMs!, since = now - pol.windowHours * 3_600_000, hist = o.history!;
    // every actor bucket plus the module-wide bucket "*": rotating author/committer emails can never dodge the cap
    const exceeded = [...actors, "*"].some((a) => prefixes.some((m) => {
      let n = 0, lines = o.prodLines!;
      for (const h of hist) {
        if (h == null || typeof h !== "object") { n += pol.maxPrsPerWindow; lines += pol.maxProdLinesPerWindow; continue; } // unreadable record: full cap against every bucket
        if (typeof h.actorId !== "string" || typeof h.modulePrefix !== "string") { n += pol.maxPrsPerWindow; lines += pol.maxProdLinesPerWindow; continue; } // malformed bucket key: full cap
        if (normActor(h.actorId) !== a || h.modulePrefix.trim().toLowerCase() !== m) continue;
        if (!Number.isFinite(h.tsMs) || h.tsMs > now) { n += pol.maxPrsPerWindow; lines += pol.maxProdLinesPerWindow; continue; } // NaN/future timestamp: fail closed
        if (h.tsMs <= since) continue;
        n++; lines += okNum(h.prodLines) ? h.prodLines : pol.maxProdLinesPerWindow;
      }
      return n >= pol.maxPrsPerWindow || lines >= pol.maxProdLinesPerWindow;
    }));
    if (exceeded) r.push("GOODHART_ROLLING_CAP_EXCEEDED");
  }
  if (r.length) return deny([...new Set(r)]);
  const records = [...actors, "*"].flatMap((a) => prefixes.map((m) => ({ actorId: a, modulePrefix: m, tsMs: o.nowMs!, prodLines: o.prodLines!, headSha: o.headSha })));
  return { autoClearEligible: true, reasons: [], records };
}
