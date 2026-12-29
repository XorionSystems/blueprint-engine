// Truth-4 physics runner: perf-stat parsing, Tier-1 deterministic invariants, and the
// Tier-2 hardware budget gate (never fabricates a pass without the target runner).
// Uses consolidated shared receipt policy (SUB-07, breaks upward import S20-05) & shared stats (SUB-12).
import { evaluateNonPassReceipt } from "../../packages/shared/src/receipt-policy.ts";
import { bootstrapMedianRatioCI, evaluatePairedRegressionGate, mannWhitneyGreater } from "../../packages/shared/src/stats.ts";

export { bootstrapMedianRatioCI, mannWhitneyGreater };

export const PERF_COUNTERS = ["cycles", "instructions", "cache-misses", "branch-misses", "page-faults", "context-switches"] as const;
export type PerfCounter = (typeof PERF_COUNTERS)[number];
export type PerfCounters = Record<PerfCounter, number | null>;

function normalizeEvent(name: string): PerfCounter | null {
  let n = name.trim().toLowerCase();
  n = n.replace(/^cpu_(core|atom)\//, "").replace(/\/[a-z]*$/, "").replace(/:[a-z]+$/, "");
  if (n === "cs") n = "context-switches";
  return (PERF_COUNTERS as readonly string[]).includes(n) ? (n as PerfCounter) : null;
}

function parseValue(s: string): number | null {
  const t = s.trim();
  if (!t || t.startsWith("<")) return null;
  const v = Number(t.replace(/[,_\s]/g, ""));
  return Number.isFinite(v) ? v : null;
}

/** Parses `perf stat -x,` CSV lines and the default human-readable text format. */
export function parsePerfStat(text: string): { counters: PerfCounters; ipc: number | null } {
  const counters = Object.fromEntries(PERF_COUNTERS.map((c) => [c, null])) as PerfCounters;
  for (const rawLine of text.split("\n")) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    let ev: PerfCounter | null = null;
    let val: number | null = null;
    const f = line.split(",");
    if (f.length >= 3 && /^(<[^>]+>|[\d.]+)$/.test(f[0]!.trim()) && /^[A-Za-z]/.test(f[2]!.trim())) {
      ev = normalizeEvent(f[2] ?? "");
      val = parseValue(f[0]!);
    } else {
      const m = line.match(/^(<[^>]+>|[\d.,]+)\s+([A-Za-z_\/:\-]+)/);
      if (m) {
        ev = normalizeEvent(m[2]!);
        val = parseValue(m[1]!);
      }
    }
    if (ev && val !== null) counters[ev] = (counters[ev] ?? 0) + val;
  }
  const { cycles, instructions } = counters;
  const ipc = cycles && instructions !== null && cycles > 0 ? instructions / cycles : null;
  return { counters, ipc };
}

export interface Tier1Measured {
  alloc_count: number;
  syscall_count: number;
  static_bytes: number;
}
export interface Tier1Limits {
  max_alloc_count: number;
  max_syscall_count: number;
  static_ceiling_bytes: number;
}
export interface Tier1Result {
  status: "PASS" | "FAIL";
  violations: ("ALLOC_COUNT_EXCEEDED" | "SYSCALL_COUNT_EXCEEDED" | "STATIC_CEILING_EXCEEDED" | "MEASUREMENT_INVALID")[];
}

export function evaluateTier1Invariants(m: Tier1Measured, l: Tier1Limits): Tier1Result {
  const violations: Tier1Result["violations"] = [];
  const vals = [m.alloc_count, m.syscall_count, m.static_bytes, l.max_alloc_count, l.max_syscall_count, l.static_ceiling_bytes];
  if (vals.some((v) => !Number.isFinite(v) || v < 0)) violations.push("MEASUREMENT_INVALID");
  if (m.alloc_count > l.max_alloc_count) violations.push("ALLOC_COUNT_EXCEEDED");
  if (m.syscall_count > l.max_syscall_count) violations.push("SYSCALL_COUNT_EXCEEDED");
  if (m.static_bytes > l.static_ceiling_bytes) violations.push("STATIC_CEILING_EXCEEDED");
  return { status: violations.length ? "FAIL" : "PASS", violations };
}

export type RunnerIsolation = "TARGET_VM_ISOLATED" | "MICROVM_ISOLATED" | "HOST_CONFINED";

export interface Tier2Input {
  runnerArch: string | null;
  targetArch: string;
  isolation: RunnerIsolation | null;
  baseline: readonly number[];
  candidate: readonly number[];
  budget: number;
  alpha?: number;
  bootstrapIterations?: number;
  seed?: number;
}
export interface Tier2Result {
  status: "PASS" | "FAIL" | "INCONCLUSIVE" | "BUDGET_PENDING_RUNNER";
  action: "ALLOW" | "BLOCK" | "ESCALATE_WITH_OWNER";
  reason: string;
  p_value?: number;
  ratio?: number;
  ci95?: [number, number];
  timeout_hours?: number;
}

export function evaluateHardwareBudget(inp: Tier2Input): Tier2Result {
  const targetClean = inp.targetArch.trim();
  const runnerClean = inp.runnerArch?.trim() ?? "";
  const runnerOk =
    targetClean.length > 0 &&
    runnerClean.length > 0 &&
    runnerClean === targetClean &&
    (inp.isolation === "TARGET_VM_ISOLATED" || inp.isolation === "MICROVM_ISOLATED");
  if (!runnerOk) {
    const d = evaluateNonPassReceipt("BUDGET_PENDING_RUNNER");
    return {
      status: "BUDGET_PENDING_RUNNER",
      action: d.action as Tier2Result["action"],
      timeout_hours: d.timeout_hours,
      reason: `no isolated ${inp.targetArch} runner (runnerArch=${inp.runnerArch ?? "none"}, isolation=${inp.isolation ?? "none"})`,
    };
  }
  const stat = evaluatePairedRegressionGate({
    baseline: inp.baseline,
    candidate: inp.candidate,
    budget: inp.budget,
    alpha: inp.alpha,
    iterations: inp.bootstrapIterations,
    seed: inp.seed,
  });
  return {
    status: stat.status,
    action: stat.status === "PASS" ? "ALLOW" : "BLOCK",
    reason: stat.reason,
    ...(stat.p_value !== undefined ? { p_value: stat.p_value, ratio: stat.ratio, ci95: stat.ci95 } : {}),
  };
}
