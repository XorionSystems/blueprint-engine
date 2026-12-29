// Truth-4 physics runner: perf-stat parsing, Tier-1 deterministic invariants, and the
// Tier-2 hardware budget gate (never fabricates a pass without the target runner).
import { evaluateNonPassReceipt } from "../../packages/overlay/src/store.ts";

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
  if (!t || t.startsWith("<")) return null; // <not supported> / <not counted>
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
    if (ev && val !== null) {
      // Sum across hybrid CPU clusters (cpu_core + cpu_atom) and never let `<not counted>` wipe a valid count!
      counters[ev] = (counters[ev] ?? 0) + val;
    }
  }
  const { cycles, instructions } = counters;
  const ipc = cycles && instructions !== null && cycles > 0 ? instructions / cycles : null;
  return { counters, ipc };
}

// ---------------------------------------------------------------------------
// Tier 1
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Tier 2
// ---------------------------------------------------------------------------

export type RunnerIsolation = "TARGET_VM_ISOLATED" | "MICROVM_ISOLATED" | "HOST_CONFINED";

export interface Tier2Input {
  runnerArch: string | null;
  targetArch: string;
  isolation: RunnerIsolation | null;
  baseline: readonly number[];
  candidate: readonly number[];
  /** Allowed relative regression of the median, e.g. 0.05 = 5%. */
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

function median(xs: readonly number[]): number {
  const s = [...xs].sort((a, b) => a - b);
  const n = s.length;
  return n % 2 ? s[(n - 1) / 2]! : (s[n / 2 - 1]! + s[n / 2]!) / 2;
}

/** One-sided Mann-Whitney U (candidate stochastically greater), normal approx with tie correction. */
export function mannWhitneyGreater(candidate: readonly number[], baseline: readonly number[]): number {
  const n1 = candidate.length, n2 = baseline.length, N = n1 + n2;
  const all = [...candidate.map((v) => ({ v, c: true })), ...baseline.map((v) => ({ v, c: false }))].sort((a, b) => a.v - b.v);
  const ranks = new Array<number>(N);
  let tieTerm = 0;
  for (let i = 0; i < N; ) {
    let j = i;
    while (j + 1 < N && all[j + 1]!.v === all[i]!.v) j++;
    const r = (i + j) / 2 + 1;
    for (let k = i; k <= j; k++) ranks[k] = r;
    const t = j - i + 1;
    tieTerm += t * t * t - t;
    i = j + 1;
  }
  let r1 = 0;
  all.forEach((x, i) => { if (x.c) r1 += ranks[i]!; });
  const u1 = r1 - (n1 * (n1 + 1)) / 2;
  const mu = (n1 * n2) / 2;
  const sigma = Math.sqrt(((n1 * n2) / 12) * (N + 1 - tieTerm / (N * (N - 1))));
  if (sigma === 0) return u1 > mu ? 0 : 1;
  const z = (u1 - mu - 0.5) / sigma;
  return 0.5 * erfc(z / Math.SQRT2);
}

function erfc(x: number): number {
  const z = Math.abs(x);
  const t = 1 / (1 + 0.5 * z);
  const r = t * Math.exp(-z * z - 1.26551223 + t * (1.00002368 + t * (0.37409196 + t * (0.09678418 + t * (-0.18628806 + t * (0.27886807 + t * (-1.13520398 + t * (1.48851587 + t * (-0.82215223 + t * 0.17087277)))))))));
  return x >= 0 ? r : 2 - r;
}

function mulberry(seed: number) {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function bootstrapMedianRatioCI(candidate: readonly number[], baseline: readonly number[], iterations = 2000, seed = 1): [number, number] {
  const rnd = mulberry(seed);
  const resample = (xs: readonly number[]) => xs.map(() => xs[Math.floor(rnd() * xs.length)]!);
  const ratios: number[] = [];
  for (let i = 0; i < iterations; i++) {
    const b = median(resample(baseline));
    if (b > 0) ratios.push(median(resample(candidate)) / b);
  }
  ratios.sort((a, b) => a - b);
  return [ratios[Math.floor(0.025 * (ratios.length - 1))]!, ratios[Math.ceil(0.975 * (ratios.length - 1))]!];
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
      timeout_hours: "timeout_hours" in d ? d.timeout_hours : undefined,
      reason: `no isolated ${inp.targetArch} runner (runnerArch=${inp.runnerArch ?? "none"}, isolation=${inp.isolation ?? "none"})`,
    };
  }
  if (!Number.isFinite(inp.budget) || inp.budget < 0) {
    return { status: "INCONCLUSIVE", action: "BLOCK", reason: "invalid budget (must be finite >= 0)" };
  }
  const iters = inp.bootstrapIterations ?? 2000;
  if (!Number.isInteger(iters) || iters < 200) {
    return { status: "INCONCLUSIVE", action: "BLOCK", reason: "bootstrapIterations must be integer >= 200" };
  }
  const valid = (xs: readonly number[]) => xs.length >= 5 && xs.every((x) => Number.isFinite(x) && x > 0);
  if (!valid(inp.baseline) || !valid(inp.candidate)) {
    return { status: "INCONCLUSIVE", action: "BLOCK", reason: "need >=5 positive finite samples per side" };
  }
  const alpha = inp.alpha ?? 0.05;
  const p = mannWhitneyGreater(inp.candidate, inp.baseline);
  const ratio = median(inp.candidate) / median(inp.baseline);
  const ci = bootstrapMedianRatioCI(inp.candidate, inp.baseline, iters, inp.seed ?? 1);
  const limit = 1 + inp.budget;
  const base = { p_value: p, ratio, ci95: ci };
  if (ci[0] > limit || (p < alpha && ratio > limit)) {
    return { status: "FAIL", action: "BLOCK", reason: "regression exceeds budget", ...base };
  }
  if (ci[1] <= limit) return { status: "PASS", action: "ALLOW", reason: "CI upper bound within budget", ...base };
  return { status: "INCONCLUSIVE", action: "BLOCK", reason: "CI straddles budget", ...base };
}
