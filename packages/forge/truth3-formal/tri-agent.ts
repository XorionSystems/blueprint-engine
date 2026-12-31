// Truth-3 tri-agent primitives: Contract Formalizer validator, Blind Spec Critic
// feedback firewall, and bounded witness check. Node/Bun stdlib only.
import { sha256Hex } from "../../shared/src/canonical.ts";
export { sha256Hex };

export type ClauseTrust = "SPEC_DERIVED" | "LEGACY_OBSERVED";
export interface SpecAnchor { spec_file: string; start_line: number; end_line: number; expected_slice_sha256: string; }
export interface FormalizedClause { id: string; text: string; trust: ClauseTrust; anchor?: Partial<SpecAnchor> | null; negative_counterexample?: string; incident_ref?: string; }
export interface ValidatedClause {
  id: string; text: string; trust: ClauseTrust; anchor: SpecAnchor | null;
  downgraded: boolean; downgrade_reason: string | null;
  requires_owner_sign_off: boolean; normative_gate_eligible: boolean; negative_counterexample?: string; incident_ref?: string;
}

export function sliceSpecLines(content: string, start: number, end: number): string | null {
  if (!Number.isInteger(start) || !Number.isInteger(end) || start < 1 || end < start) return null;
  const lines = content.split("\n");
  return end > lines.length ? null : lines.slice(start - 1, end).join("\n");
}

const STOP = new Set("shall must should will would could that this with from have been does when then than into only also each every always never must".split(" "));
const NEG_RE = /\b(?:not|never|no|cannot|forbidden|prohibited|disallowed?|without)\b|n['’]t\b/i;
const ANTONYMS: ReadonlyArray<[string, string]> = [["allow", "deny"], ["enable", "disable"], ["required", "optional"], ["increase", "decrease"], ["accept", "reject"], ["before", "after"], ["open", "close"], ["grant", "revoke"]];
/** Lower-cased domain identifiers: camel/snake split, >= 4 chars, no modal/stop words. */
const idents = (t: string): Set<string> => new Set(t.replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9]+/).filter((w) => w.length >= 4 && !STOP.has(w)));
function semanticProblem(clause: string, slice: string): string | null {
  const c = idents(clause), sl = idents(slice);
  if (c.size === 0 || ![...c].some((w) => sl.has(w))) return "CLAUSE_SEMANTIC_MISMATCH";
  if (NEG_RE.test(clause) !== NEG_RE.test(slice)) return "CLAUSE_SEMANTIC_MISMATCH"; // direct polarity inversion
  const [lc, ls] = [clause.toLowerCase(), slice.toLowerCase()];
  return ANTONYMS.some(([a, b]) => (lc.includes(a) && ls.includes(b) && !ls.includes(a)) || (lc.includes(b) && ls.includes(a) && !ls.includes(b))) ? "CLAUSE_SEMANTIC_MISMATCH" : null;
}
/** Wall #2: clauses that cannot fail (no domain identifier, `x == x`, `A or not A`, `if A then A`, "always true") are not specs. */
export function isVacuousClause(text: string): boolean {
  const t = text.trim().toLowerCase();
  return idents(text).size === 0 || /\b(?:always\s+true|trivially|any\s+value|may\s+or\s+may\s+not|no\s+constraints?|\btrue\s+or\b|\bor\s+true)\b/.test(t) || /\b(\w+)\s*(?:===?|=)\s*\1\b/.test(t) || /\b(\w+)\s+or\s+not\s+\1\b/.test(t) || /\bif\s+(.{2,60}?)\s+then\s+\1\b/.test(t);
}

function anchorProblem(clauseText: string, anchor: FormalizedClause["anchor"], specFiles: Readonly<Record<string, string>>): string | null {
  if (!clauseText.trim()) return "EMPTY_CLAUSE_TEXT";
  if (!anchor) return "UNANCHORED";
  const { spec_file, start_line, end_line, expected_slice_sha256 } = anchor;
  if (typeof spec_file !== "string" || typeof start_line !== "number" || typeof end_line !== "number" || typeof expected_slice_sha256 !== "string") return "UNANCHORED";
  if (!Object.prototype.hasOwnProperty.call(specFiles, spec_file)) return "SPEC_FILE_UNKNOWN";
  const slice = sliceSpecLines(specFiles[spec_file]!, start_line, end_line);
  if (slice === null) return "LINE_RANGE_INVALID";
  if (!slice.trim()) return "EMPTY_SPEC_SLICE";
  return sha256Hex(slice) !== expected_slice_sha256.toLowerCase() ? "SLICE_HASH_MISMATCH" : semanticProblem(clauseText, slice);
}

/** Verifies every SPEC_DERIVED clause against immutable specs (hash + semantic alignment); bad/vacuous clauses downgrade to LEGACY_OBSERVED. */
export function validateFormalizedClauses(clauses: readonly FormalizedClause[], specFiles: Readonly<Record<string, string>>): ValidatedClause[] {
  return clauses.map((c): ValidatedClause => {
    const extra = { ...(c.negative_counterexample ? { negative_counterexample: c.negative_counterexample } : {}), ...(c.incident_ref ? { incident_ref: c.incident_ref } : {}) };
    const legacy = (downgrade_reason: string | null): ValidatedClause => ({ id: c.id, text: c.text, trust: "LEGACY_OBSERVED", anchor: null, downgraded: downgrade_reason !== null, downgrade_reason, requires_owner_sign_off: true, normative_gate_eligible: false, ...extra });
    if (isVacuousClause(c.text)) return legacy("SPEC_VACUOUS_OR_TAUTOLOGICAL");
    if (c.trust === "LEGACY_OBSERVED") return legacy(null);
    const problem = c.trust === "SPEC_DERIVED" ? anchorProblem(c.text, c.anchor, specFiles) : "UNKNOWN_TRUST";
    if (problem !== null) return legacy(problem);
    return { id: c.id, text: c.text, trust: "SPEC_DERIVED", anchor: c.anchor as SpecAnchor, downgraded: false, downgrade_reason: null, requires_owner_sign_off: false, normative_gate_eligible: true, ...extra };
  });
}

// ---- Wall #9: correlated-LLM-risk oracle diversity ----
export const DETERMINISTIC_ORACLES = ["compiler", "property_fuzz", "mutation_kill", "schema_check", "trace_diff"] as const;
export type OracleKind = (typeof DETERMINISTIC_ORACLES)[number] | "llm_critic";
export interface OracleVote { kind: OracleKind; pass: boolean; }
/** LLM critics share training bias: without >=1 passing non-LLM oracle the best verdict is PROVISIONAL, never CERTIFIED_PASS. */
export function evaluateOracleDiversity(votes: ReadonlyArray<OracleVote>): { verdict: "CERTIFIED_PASS" | "PROVISIONAL" | "FAIL"; oracle_kind: "DETERMINISTIC_PLUS_CRITICS" | "LLM_ONLY_CORRELATED_RISK" | "NO_EVIDENCE" } {
  if (votes.some((v) => !v.pass)) return { verdict: "FAIL", oracle_kind: "NO_EVIDENCE" };
  if (votes.length === 0) return { verdict: "PROVISIONAL", oracle_kind: "NO_EVIDENCE" };
  return votes.some((v) => (DETERMINISTIC_ORACLES as readonly string[]).includes(v.kind))
    ? { verdict: "CERTIFIED_PASS", oracle_kind: "DETERMINISTIC_PLUS_CRITICS" }
    : { verdict: "PROVISIONAL", oracle_kind: "LLM_ONLY_CORRELATED_RISK" };
}

// ---- Blind Spec Critic feedback firewall ----
export const SPEC_VIOLATION_CODES = [
  "PRECONDITION_VIOLATED", "POSTCONDITION_VIOLATED", "INVARIANT_BROKEN", "ERROR_CONTRACT_MISMATCH",
  "ORDERING_VIOLATED", "BOUNDARY_VIOLATED", "IDEMPOTENCY_VIOLATED", "RESOURCE_CONTRACT_VIOLATED",
] as const;
export type SpecViolationCode = (typeof SPEC_VIOLATION_CODES)[number];
const CODE_SET: ReadonlySet<string> = new Set(SPEC_VIOLATION_CODES);

export interface OracleFeedback { iteration: number; violation_codes: SpecViolationCode[]; }
export type FirewallResult =
  | { state: "CONTINUE"; feedback: OracleFeedback | null }
  | { state: "BLOCKED_NEEDS_SPEC"; assignee: "OWNER"; feedback: null; reason: string };

/** Allowlist filter: only `{iteration, violation_codes}` ever leaves; iteration 1 is blind. */
export function filterOracleFeedback(raw: unknown, opts: { iteration: number; maxIterations: number }): FirewallResult {
  const { iteration, maxIterations } = opts;
  if (!Number.isInteger(maxIterations) || maxIterations < 1 || !Number.isInteger(iteration) || iteration < 1 || iteration > maxIterations) {
    return { state: "BLOCKED_NEEDS_SPEC", assignee: "OWNER", feedback: null, reason: `iteration cap ${maxIterations} exhausted` };
  }
  if (iteration === 1) return { state: "CONTINUE", feedback: null };
  const rawCodes = (raw as { violation_codes?: unknown } | null | undefined)?.violation_codes;
  const codes = new Set<SpecViolationCode>();
  if (Array.isArray(rawCodes)) for (const c of rawCodes) if (typeof c === "string" && CODE_SET.has(c)) codes.add(c as SpecViolationCode);
  return { state: "CONTINUE", feedback: { iteration, violation_codes: [...codes].sort() } };
}

export interface BlindLoopResult {
  state: "CONVERGED" | "BLOCKED_NEEDS_SPEC"; assignee: "OWNER" | null; iterations: number; feedback_log: OracleFeedback[];
}

export function runBlindLoop<C>(params: {
  maxIterations: number;
  formalize: (feedback: OracleFeedback | null, iteration: number) => C;
  oracle: (candidate: C, iteration: number) => { violation_codes?: unknown[] } & Record<string, unknown>;
}): BlindLoopResult {
  const feedback_log: OracleFeedback[] = [];
  let feedback: OracleFeedback | null = null;
  for (let iteration = 1; iteration <= params.maxIterations; iteration++) {
    const raw = params.oracle(params.formalize(feedback, iteration), iteration);
    if (Array.isArray(raw.violation_codes) && raw.violation_codes.length === 0) {
      return { state: "CONVERGED", assignee: null, iterations: iteration, feedback_log };
    }
    const next = filterOracleFeedback(raw, { iteration: iteration + 1, maxIterations: params.maxIterations });
    if (next.state === "BLOCKED_NEEDS_SPEC") return { state: "BLOCKED_NEEDS_SPEC", assignee: "OWNER", iterations: iteration, feedback_log };
    feedback = next.feedback;
    if (feedback) feedback_log.push(feedback);
  }
  return { state: "BLOCKED_NEEDS_SPEC", assignee: "OWNER", iterations: params.maxIterations, feedback_log };
}

// ---- Bounded witness check ----
export type WitnessVerdict = "SAT" | "UNSAT" | "WITNESS_UNKNOWN";
export type SolverOutcome = "sat" | "unsat" | "unknown" | "timeout";
export interface WitnessResult { verdict: WitnessVerdict; vacuous: boolean; passes: boolean; reason: string; }

const unk = (reason: string): WitnessResult => ({ verdict: "WITNESS_UNKNOWN", vacuous: false, passes: false, reason });

export function evaluateWitnessCheck(solve: () => SolverOutcome, opts: { timeoutMs: number; now?: () => number }): WitnessResult {
  if (!Number.isFinite(opts.timeoutMs) || opts.timeoutMs < 0) return unk("invalid timeout");
  const now = opts.now ?? (() => performance.now()), t0 = now();
  let outcome: SolverOutcome;
  try { outcome = solve(); } catch { return unk("solver error"); }
  const elapsed = now() - t0;
  if (!Number.isFinite(elapsed) || elapsed < 0 || elapsed > opts.timeoutMs || outcome === "timeout") return unk("solver timeout");
  if (outcome === "sat") return { verdict: "SAT", vacuous: false, passes: true, reason: "witness found within bound" };
  if (outcome === "unsat") return { verdict: "UNSAT", vacuous: true, passes: false, reason: "no witness within bound" };
  return unk("solver unknown");
}

/** Zero-dep deterministic fallback: exhaustively enumerates <= 16 boolean vars. SAT = witness exists; `tautological` = holds for every assignment (vacuous spec). */
export function evaluateDeterministicWitness(pred: (a: Readonly<Record<string, boolean>>) => boolean, vars: readonly string[]): WitnessResult & { tautological: boolean; witness?: Record<string, boolean> } {
  if (vars.length > 16) return { ...unk("too many variables for exhaustive fallback"), tautological: false };
  let sat = 0, witness: Record<string, boolean> | undefined;
  const total = 1 << vars.length;
  for (let m = 0; m < total; m++) {
    const a = Object.fromEntries(vars.map((v, i) => [v, Boolean((m >> i) & 1)]));
    let ok: boolean;
    try { ok = pred(a) === true; } catch { return { ...unk("predicate error"), tautological: false }; }
    if (ok) { sat++; witness ??= a; }
  }
  const tautological = sat === total;
  return sat === 0 ? { verdict: "UNSAT", vacuous: true, passes: false, reason: "no satisfying assignment", tautological }
    : { verdict: "SAT", vacuous: tautological, passes: !tautological, reason: tautological ? "tautology: holds for every assignment" : "witness found", tautological, witness };
}
