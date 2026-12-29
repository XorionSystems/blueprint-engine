// Truth-3 tri-agent primitives: Contract Formalizer validator, Blind Spec Critic
// feedback firewall, and bounded witness check. Node/Bun stdlib only.
import { createHash } from "node:crypto";

export type ClauseTrust = "SPEC_DERIVED" | "LEGACY_OBSERVED";

export interface SpecAnchor {
  spec_file: string;
  start_line: number; // 1-indexed, inclusive
  end_line: number; // 1-indexed, inclusive
  expected_slice_sha256: string;
}

export interface FormalizedClause {
  id: string;
  text: string;
  trust: ClauseTrust;
  anchor?: Partial<SpecAnchor> | null;
}

export interface ValidatedClause {
  id: string;
  text: string;
  trust: ClauseTrust;
  anchor: SpecAnchor | null;
  downgraded: boolean;
  downgrade_reason: string | null;
  /** LEGACY_OBSERVED clauses may not become normative gate assertions without owner sign-off. */
  requires_owner_sign_off: boolean;
  normative_gate_eligible: boolean;
}

export function sha256Hex(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

export function sliceSpecLines(content: string, start: number, end: number): string | null {
  if (!Number.isInteger(start) || !Number.isInteger(end) || start < 1 || end < start) return null;
  const lines = content.split("\n");
  if (end > lines.length) return null;
  return lines.slice(start - 1, end).join("\n");
}

function anchorProblem(
  clauseText: string,
  anchor: FormalizedClause["anchor"],
  specFiles: Readonly<Record<string, string>>,
): string | null {
  if (!clauseText.trim()) return "EMPTY_CLAUSE_TEXT";
  if (!anchor) return "UNANCHORED";
  const { spec_file, start_line, end_line, expected_slice_sha256 } = anchor;
  if (typeof spec_file !== "string" || typeof start_line !== "number" || typeof end_line !== "number" || typeof expected_slice_sha256 !== "string") {
    return "UNANCHORED";
  }
  if (!Object.prototype.hasOwnProperty.call(specFiles, spec_file)) return "SPEC_FILE_UNKNOWN";
  const slice = sliceSpecLines(specFiles[spec_file]!, start_line, end_line);
  if (slice === null) return "LINE_RANGE_INVALID";
  if (!slice.trim()) return "EMPTY_SPEC_SLICE";
  if (sha256Hex(slice) !== expected_slice_sha256.toLowerCase()) return "SLICE_HASH_MISMATCH";
  return null;
}

/**
 * Mechanically verifies every SPEC_DERIVED clause against the immutable spec map.
 * Any unanchored / mismatched / empty clause is downgraded to LEGACY_OBSERVED (owner sign-off required).
 */
export function validateFormalizedClauses(
  clauses: readonly FormalizedClause[],
  specFiles: Readonly<Record<string, string>>,
): ValidatedClause[] {
  return clauses.map((c) => {
    if (c.trust === "LEGACY_OBSERVED") {
      return { id: c.id, text: c.text, trust: "LEGACY_OBSERVED", anchor: null, downgraded: false, downgrade_reason: null, requires_owner_sign_off: true, normative_gate_eligible: false };
    }
    const problem = c.trust === "SPEC_DERIVED" ? anchorProblem(c.text, c.anchor, specFiles) : "UNKNOWN_TRUST";
    if (problem === null) {
      return { id: c.id, text: c.text, trust: "SPEC_DERIVED", anchor: c.anchor as SpecAnchor, downgraded: false, downgrade_reason: null, requires_owner_sign_off: false, normative_gate_eligible: true };
    }
    return { id: c.id, text: c.text, trust: "LEGACY_OBSERVED", anchor: null, downgraded: true, downgrade_reason: problem, requires_owner_sign_off: true, normative_gate_eligible: false };
  });
}

// ---------------------------------------------------------------------------
// Blind Spec Critic feedback firewall
// ---------------------------------------------------------------------------

export const SPEC_VIOLATION_CODES = [
  "PRECONDITION_VIOLATED",
  "POSTCONDITION_VIOLATED",
  "INVARIANT_BROKEN",
  "ERROR_CONTRACT_MISMATCH",
  "ORDERING_VIOLATED",
  "BOUNDARY_VIOLATED",
  "IDEMPOTENCY_VIOLATED",
  "RESOURCE_CONTRACT_VIOLATED",
] as const;
export type SpecViolationCode = (typeof SPEC_VIOLATION_CODES)[number];
const CODE_SET: ReadonlySet<string> = new Set(SPEC_VIOLATION_CODES);

export interface OracleFeedback {
  iteration: number;
  violation_codes: SpecViolationCode[];
}

export type FirewallResult =
  | { state: "CONTINUE"; feedback: OracleFeedback | null }
  | { state: "BLOCKED_NEEDS_SPEC"; assignee: "OWNER"; feedback: null; reason: string };

/**
 * Allowlist filter: only `{iteration, violation_codes}` ever leaves. Everything else in
 * the raw oracle output (diffs, stacks, paths, messages) is dropped structurally, and
 * unknown code strings are discarded rather than passed through.
 * Iteration 1 is blind (no feedback). Iterations 2..N receive codes only.
 */
export function filterOracleFeedback(
  raw: unknown,
  opts: { iteration: number; maxIterations: number },
): FirewallResult {
  const { iteration, maxIterations } = opts;
  if (
    !Number.isInteger(maxIterations) ||
    maxIterations < 1 ||
    !Number.isInteger(iteration) ||
    iteration < 1 ||
    iteration > maxIterations
  ) {
    return { state: "BLOCKED_NEEDS_SPEC", assignee: "OWNER", feedback: null, reason: `iteration cap ${maxIterations} exhausted` };
  }
  if (iteration === 1) return { state: "CONTINUE", feedback: null };
  const rawCodes = (raw as { violation_codes?: unknown } | null | undefined)?.violation_codes;
  const codes = new Set<SpecViolationCode>();
  if (Array.isArray(rawCodes)) {
    for (const c of rawCodes) if (typeof c === "string" && CODE_SET.has(c)) codes.add(c as SpecViolationCode);
  }
  return { state: "CONTINUE", feedback: { iteration, violation_codes: [...codes].sort() } };
}

export interface BlindLoopResult {
  state: "CONVERGED" | "BLOCKED_NEEDS_SPEC";
  assignee: "OWNER" | null;
  iterations: number;
  /** Every feedback object handed to the formalizer (what the critic is allowed to see). */
  feedback_log: OracleFeedback[];
}

/** Drives formalize -> oracle iterations behind the firewall until clean or the cap is hit. */
export function runBlindLoop<C>(params: {
  maxIterations: number;
  formalize: (feedback: OracleFeedback | null, iteration: number) => C;
  oracle: (candidate: C, iteration: number) => { violation_codes?: unknown[] } & Record<string, unknown>;
}): BlindLoopResult {
  const feedback_log: OracleFeedback[] = [];
  let feedback: OracleFeedback | null = null;
  for (let iteration = 1; iteration <= params.maxIterations; iteration++) {
    const candidate = params.formalize(feedback, iteration);
    const raw = params.oracle(candidate, iteration);
    const clean = Array.isArray(raw.violation_codes) && raw.violation_codes.length === 0;
    if (clean) return { state: "CONVERGED", assignee: null, iterations: iteration, feedback_log };
    const next = filterOracleFeedback(raw, { iteration: iteration + 1, maxIterations: params.maxIterations });
    if (next.state === "BLOCKED_NEEDS_SPEC") return { state: "BLOCKED_NEEDS_SPEC", assignee: "OWNER", iterations: iteration, feedback_log };
    feedback = next.feedback;
    if (feedback) feedback_log.push(feedback);
  }
  return { state: "BLOCKED_NEEDS_SPEC", assignee: "OWNER", iterations: params.maxIterations, feedback_log };
}

// ---------------------------------------------------------------------------
// Bounded witness check
// ---------------------------------------------------------------------------

export type WitnessVerdict = "SAT" | "UNSAT" | "WITNESS_UNKNOWN";
export type SolverOutcome = "sat" | "unsat" | "unknown" | "timeout";

export interface WitnessResult {
  verdict: WitnessVerdict;
  /** UNSAT means the clause is vacuous within the bound; UNKNOWN is never treated as pass or vacuous. */
  vacuous: boolean;
  passes: boolean;
  reason: string;
}

export function evaluateWitnessCheck(
  solve: () => SolverOutcome,
  opts: { timeoutMs: number; now?: () => number },
): WitnessResult {
  if (!Number.isFinite(opts.timeoutMs) || opts.timeoutMs < 0) {
    return { verdict: "WITNESS_UNKNOWN", vacuous: false, passes: false, reason: "invalid timeout" };
  }
  const now = opts.now ?? (() => performance.now());
  const t0 = now();
  let outcome: SolverOutcome;
  try {
    outcome = solve();
  } catch {
    return { verdict: "WITNESS_UNKNOWN", vacuous: false, passes: false, reason: "solver error" };
  }
  const elapsed = now() - t0;
  if (!Number.isFinite(elapsed) || elapsed < 0 || elapsed > opts.timeoutMs || outcome === "timeout") {
    return { verdict: "WITNESS_UNKNOWN", vacuous: false, passes: false, reason: "solver timeout" };
  }
  if (outcome === "sat") return { verdict: "SAT", vacuous: false, passes: true, reason: "witness found within bound" };
  if (outcome === "unsat") return { verdict: "UNSAT", vacuous: true, passes: false, reason: "no witness within bound" };
  return { verdict: "WITNESS_UNKNOWN", vacuous: false, passes: false, reason: "solver unknown" };
}
