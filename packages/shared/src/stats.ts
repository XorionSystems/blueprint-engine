/**
 * Consolidated Paired Statistical Gate & Calibration Intervals (S13-05, S22-02, SUB-12).
 * Single pure zero-dep math module shared by Truth 4 physics runner and governance kernel.
 */

export function median(xs: readonly number[]): number {
  const s = [...xs].sort((a, b) => a - b);
  const n = s.length;
  return n % 2 ? s[(n - 1) / 2]! : (s[n / 2 - 1]! + s[n / 2]!) / 2;
}

export function seededPrng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = Math.imul(s ^ (s >>> 15), s | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function erfc(x: number): number {
  const z = Math.abs(x);
  const t = 1 / (1 + 0.5 * z);
  const r =
    t *
    Math.exp(
      -z * z -
        1.26551223 +
        t *
          (1.00002368 +
            t *
              (0.37409196 +
                t *
                  (0.09678418 +
                    t *
                      (-0.18628806 +
                        t *
                          (0.27886807 +
                            t * (-1.13520398 + t * (1.48851587 + t * (-0.82215223 + t * 0.17087277)))))))),
    );
  return x >= 0 ? r : 2 - r;
}

/** One-sided Mann-Whitney U p-value (candidate stochastically greater), tie-corrected normal approx. */
export function mannWhitneyGreater(candidate: readonly number[], baseline: readonly number[]): number {
  const n1 = candidate.length;
  const n2 = baseline.length;
  const N = n1 + n2;
  const all = [...candidate.map((v) => ({ v, c: true })), ...baseline.map((v) => ({ v, c: false }))].sort((a, b) => a.v - b.v);
  let tieTerm = 0;
  let r1 = 0;
  for (let i = 0; i < N; ) {
    let j = i;
    while (j + 1 < N && all[j + 1]!.v === all[i]!.v) j++;
    const rank = (i + j) / 2 + 1;
    for (let k = i; k <= j; k++) if (all[k]!.c) r1 += rank;
    const t = j - i + 1;
    tieTerm += t * t * t - t;
    i = j + 1;
  }
  const u1 = r1 - (n1 * (n1 + 1)) / 2;
  const mu = (n1 * n2) / 2;
  const sigma = Math.sqrt(((n1 * n2) / 12) * (N + 1 - tieTerm / (N * (N - 1))));
  if (sigma === 0) return u1 > mu ? 0 : 1;
  return 0.5 * erfc((u1 - mu - 0.5) / sigma / Math.SQRT2);
}

/** Deterministic bootstrap 95% CI for median(candidate) / median(baseline). */
export function bootstrapMedianRatioCI(
  candidate: readonly number[],
  baseline: readonly number[],
  iterations = 2000,
  seed = 1,
): [number, number] {
  const rnd = seededPrng(seed);
  const resample = (xs: readonly number[]) => xs.map(() => xs[Math.floor(rnd() * xs.length)]!);
  const ratios: number[] = [];
  for (let i = 0; i < iterations; i++) {
    const b = median(resample(baseline));
    if (b > 0) ratios.push(median(resample(candidate)) / b);
  }
  ratios.sort((a, b) => a - b);
  return [ratios[Math.floor(0.025 * (ratios.length - 1))]!, ratios[Math.ceil(0.975 * (ratios.length - 1))]!];
}

/** Wilson 95% confidence interval + exact Rule-of-Three upper bound when k == 0 (S22-02 / S13-06). */
export function wilson95(
  k: number,
  n: number,
): { rate: number | null; lo: number | null; hi: number | null; rule_of_three_ub95: number | null } {
  if (!Number.isInteger(k) || !Number.isInteger(n) || n <= 0 || k < 0 || k > n) {
    return { rate: null, lo: null, hi: null, rule_of_three_ub95: null };
  }
  const z = 1.959963984540054;
  const p = k / n;
  const denom = 1 + (z * z) / n;
  const center = (p + (z * z) / (2 * n)) / denom;
  const half = (z * Math.sqrt((p * (1 - p) + (z * z) / (4 * n)) / n)) / denom;
  return {
    rate: Number(p.toFixed(6)),
    lo: Number(Math.max(0, center - half).toFixed(6)),
    hi: Number(Math.min(1, center + half).toFixed(6)),
    rule_of_three_ub95: k === 0 ? Number(Math.min(1, 3 / n).toFixed(6)) : null,
  };
}

/** Consolidated paired regression gate (S13-05): rejects when CI95 or Mann-Whitney proves regression > budget. */
export function evaluatePairedRegressionGate(params: {
  baseline: readonly number[];
  candidate: readonly number[];
  budget: number;
  alpha?: number;
  iterations?: number;
  seed?: number;
}): { status: "PASS" | "FAIL" | "INCONCLUSIVE"; p_value?: number; ratio?: number; ci95?: [number, number]; reason: string } {
  const iters = params.iterations ?? 2000;
  const alpha = params.alpha ?? 0.05;
  if (!Number.isFinite(params.budget) || params.budget < 0 || params.budget > 100) return { status: "INCONCLUSIVE", reason: "invalid budget (must be finite in [0, 100])" };
  if (!Number.isFinite(alpha) || alpha <= 0 || alpha >= 1) return { status: "INCONCLUSIVE", reason: "invalid alpha (must be finite in (0, 1))" };
  if (!Number.isInteger(iters) || iters < 200 || iters > 20_000) return { status: "INCONCLUSIVE", reason: "bootstrapIterations must be integer in [200, 20000]" };
  const okArr = (xs: readonly number[]) => xs.length >= 5 && xs.every((x) => Number.isFinite(x) && x > 0);
  if (!okArr(params.baseline) || !okArr(params.candidate)) return { status: "INCONCLUSIVE", reason: "need >=5 positive finite samples per side" };
  const p_value = mannWhitneyGreater(params.candidate, params.baseline);
  const ratio = median(params.candidate) / median(params.baseline);
  const ci95 = bootstrapMedianRatioCI(params.candidate, params.baseline, iters, params.seed ?? 1);
  const limit = 1 + params.budget;
  if (ci95[0] > limit || (p_value < alpha && ratio > limit)) {
    return { status: "FAIL", p_value, ratio, ci95, reason: "regression exceeds budget" };
  }
  if (ci95[1] <= limit) return { status: "PASS", p_value, ratio, ci95, reason: "CI upper bound within budget" };
  return { status: "INCONCLUSIVE", p_value, ratio, ci95, reason: "CI straddles budget" };
}
