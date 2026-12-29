import { describe, expect, test } from "bun:test";
import { evaluateNonPassReceipt } from "../packages/shared/src/receipt-policy.ts";
import {
  evaluateWitnessCheck,
  filterOracleFeedback,
  runBlindLoop,
  sha256Hex,
  validateFormalizedClauses,
  type FormalizedClause,
} from "../forge/truth3-formal/tri-agent.ts";
import {
  runDeterministicDifferential,
  runMutantZoo,
  sealHoldoutSuite,
  revealHoldout,
  verifyCleanCloneReproducibility,
  verifyHoldoutSeal,
  type HoldoutCase,
} from "../forge/truth3-formal/verification-harness.ts";
import { evaluateHardwareBudget, evaluateTier1Invariants, parsePerfStat } from "../forge/truth4-physics/physics-runner.ts";

const SPEC = { "spec.md": "line one\nline two\nline three\nline four" };
const sliceHash = sha256Hex("line two\nline three");

describe("contract formalizer", () => {
  test("anchored clause stays SPEC_DERIVED; unanchored/mismatched downgrade to LEGACY_OBSERVED", () => {
    const clauses: FormalizedClause[] = [
      { id: "ok", text: "t", trust: "SPEC_DERIVED", anchor: { spec_file: "spec.md", start_line: 2, end_line: 3, expected_slice_sha256: sliceHash } },
      { id: "none", text: "t", trust: "SPEC_DERIVED" },
      { id: "bad-hash", text: "t", trust: "SPEC_DERIVED", anchor: { spec_file: "spec.md", start_line: 2, end_line: 3, expected_slice_sha256: sha256Hex("x") } },
      { id: "bad-range", text: "t", trust: "SPEC_DERIVED", anchor: { spec_file: "spec.md", start_line: 3, end_line: 99, expected_slice_sha256: sliceHash } },
      { id: "bad-file", text: "t", trust: "SPEC_DERIVED", anchor: { spec_file: "nope.md", start_line: 1, end_line: 1, expected_slice_sha256: sliceHash } },
    ];
    const [ok, ...rest] = validateFormalizedClauses(clauses, SPEC);
    expect(ok!.trust).toBe("SPEC_DERIVED");
    expect(ok!.normative_gate_eligible).toBe(true);
    for (const r of rest) {
      expect(r.trust).toBe("LEGACY_OBSERVED");
      expect(r.downgraded).toBe(true);
      expect(r.requires_owner_sign_off).toBe(true);
      expect(r.normative_gate_eligible).toBe(false);
    }
    expect(rest.map((r) => r.downgrade_reason)).toEqual(["UNANCHORED", "SLICE_HASH_MISMATCH", "LINE_RANGE_INVALID", "SPEC_FILE_UNKNOWN"]);
  });
});

describe("feedback firewall", () => {
  const leaky = (i: number) => ({
    iteration: i,
    violation_codes: ["POSTCONDITION_VIOLATED", "INVARIANT_BROKEN", "/Users/x/legacy.cpp:12 secret", "POSTCONDITION_VIOLATED"],
    diff: "--- a/legacy.cpp\n+++ b/legacy.cpp",
    stack: "at foo (/Users/x/legacy.cpp:12)\n at bar",
    path: "/Users/x/legacy.cpp",
    message: "Error: boom",
  });

  test("leaks nothing but allowlisted codes across iterations 2..N and blocks at cap", () => {
    const loop = runBlindLoop({ maxIterations: 4, formalize: () => 1, oracle: (_c, i) => leaky(i) });
    expect(loop.state).toBe("BLOCKED_NEEDS_SPEC");
    expect(loop.assignee).toBe("OWNER");
    expect(loop.iterations).toBe(4);
    expect(loop.feedback_log.map((f) => f.iteration)).toEqual([2, 3, 4]);
    const wire = JSON.stringify(loop.feedback_log);
    for (const needle of ["legacy.cpp", "/Users", "stack", "diff", "at foo", "boom", "secret"]) expect(wire.includes(needle)).toBe(false);
    for (const f of loop.feedback_log) {
      expect(Object.keys(f).sort()).toEqual(["iteration", "violation_codes"]);
      expect(f.violation_codes).toEqual(["INVARIANT_BROKEN", "POSTCONDITION_VIOLATED"]);
    }
  });

  test("iteration 1 is blind and iteration > cap is terminal", () => {
    expect(filterOracleFeedback(leaky(1), { iteration: 1, maxIterations: 3 })).toEqual({ state: "CONTINUE", feedback: null });
    expect(filterOracleFeedback(leaky(4), { iteration: 4, maxIterations: 3 }).state).toBe("BLOCKED_NEEDS_SPEC");
  });

  test("converges when oracle is clean", () => {
    const loop = runBlindLoop({ maxIterations: 5, formalize: () => 0, oracle: (_c, i) => ({ violation_codes: i < 3 ? ["BOUNDARY_VIOLATED"] : [] }) });
    expect(loop.state).toBe("CONVERGED");
    expect(loop.iterations).toBe(3);
  });
});

describe("witness check", () => {
  test("timeouts and errors are WITNESS_UNKNOWN, never pass or vacuous", () => {
    for (const r of [
      evaluateWitnessCheck(() => "timeout", { timeoutMs: 10 }),
      evaluateWitnessCheck(() => { throw new Error("x"); }, { timeoutMs: 10 }),
      evaluateWitnessCheck(() => "unknown", { timeoutMs: 10 }),
    ]) {
      expect(r.verdict).toBe("WITNESS_UNKNOWN");
      expect(r.passes).toBe(false);
      expect(r.vacuous).toBe(false);
    }
    let t = 0;
    expect(evaluateWitnessCheck(() => "sat", { timeoutMs: 10, now: () => (t += 100) }).verdict).toBe("WITNESS_UNKNOWN");
    expect(evaluateWitnessCheck(() => "sat", { timeoutMs: 10 }).verdict).toBe("SAT");
    expect(evaluateWitnessCheck(() => "unsat", { timeoutMs: 10 }).verdict).toBe("UNSAT");
    expect(evaluateNonPassReceipt("WITNESS_UNKNOWN").action).toBe("ESCALATE_WITH_OWNER");
  });
});

describe("deterministic differential", () => {
  test("stable tests pass; flipping test is FLAKY_DEFECT and blocks without retry-to-pass", () => {
    let calls = 0;
    const report = runDeterministicDifferential([
      { name: "stable", run: (env) => env.now() === 1_700_000_000_000 && env.random() === makeSame(env.seed) },
      { name: "flaky", run: () => ++calls % 2 === 0 },
      { name: "always-fails", run: () => false },
    ]);
    const by = Object.fromEntries(report.results.map((r) => [r.name, r.status]));
    expect(by).toEqual({ stable: "PASS", flaky: "FLAKY_DEFECT", "always-fails": "FAIL" });
    expect(report.quarantined).toEqual(["flaky"]);
    expect(report.blocked).toBe(true);
    expect(report.trust_state).toBe("FLAKY_DEFECT");
    expect(evaluateNonPassReceipt("FLAKY_DEFECT").action).toBe("BLOCK");
  });
});
function makeSame(seed: number): number {
  // independent PRNG instance with same seed must give same first draw
  return runDraw(seed);
}
import { makeDeterministicEnv } from "../forge/truth3-formal/verification-harness.ts";
function runDraw(seed: number): number {
  return makeDeterministicEnv(seed).random();
}

describe("sealed holdout", () => {
  const cases: HoldoutCase[] = [
    { id: "b", input: { x: 2 }, expected: 4 },
    { id: "a", input: { x: 1 }, expected: 1 },
  ];
  test("intact seal verifies (order independent); tampering fails verification and reveal", () => {
    const seal = sealHoldoutSuite(cases);
    expect(verifyHoldoutSeal([...cases].reverse(), seal).ok).toBe(true);
    expect(revealHoldout(cases, seal).length).toBe(2);
    const tampered = [cases[0]!, { ...cases[1]!, expected: 2 }];
    expect(verifyHoldoutSeal(tampered, seal)).toEqual({ ok: false, reason: "SEAL_DIGEST_MISMATCH" });
    expect(verifyHoldoutSeal(cases.slice(0, 1), seal).ok).toBe(false);
    expect(() => revealHoldout(tampered, seal)).toThrow();
  });
});

// Subject under test: clamp-and-count helper family.
interface Impl {
  clamp(x: number, lo: number, hi: number): number;
  sum(xs: number[]): number;
  isEven(n: number): boolean;
  dedupe(xs: number[]): number[];
  last(xs: number[]): number | undefined;
  max(xs: number[]): number;
}
const pristine: Impl = {
  clamp: (x, lo, hi) => Math.min(hi, Math.max(lo, x)),
  sum: (xs) => xs.reduce((a, b) => a + b, 0),
  isEven: (n) => n % 2 === 0,
  dedupe: (xs) => [...new Set(xs)],
  last: (xs) => xs[xs.length - 1],
  max: (xs) => Math.max(...xs),
};
const mut = (o: Partial<Impl>): Impl => ({ ...pristine, ...o });

describe("mutant zoo", () => {
  const tests = [
    { id: "clamp-bounds", run: (i: Impl) => i.clamp(5, 0, 3) === 3 && i.clamp(-1, 0, 3) === 0 && i.clamp(2, 0, 3) === 2 },
    { id: "clamp-edges", run: (i: Impl) => i.clamp(3, 0, 3) === 3 && i.clamp(0, 0, 3) === 0 },
    { id: "sum", run: (i: Impl) => i.sum([1, 2, 3]) === 6 && i.sum([]) === 0 },
    { id: "even", run: (i: Impl) => i.isEven(2) && !i.isEven(3) && i.isEven(0) && !i.isEven(-1) },
    { id: "dedupe", run: (i: Impl) => JSON.stringify(i.dedupe([1, 1, 2, 1, 3])) === "[1,2,3]" },
    { id: "last", run: (i: Impl) => i.last([1, 2, 3]) === 3 && i.last([]) === undefined },
    { id: "max", run: (i: Impl) => i.max([1, 9, 3]) === 9 && i.max([-5, -2]) === -2 },
  ];
  const mutants = [
    { id: "m1-clamp-swap", impl: mut({ clamp: (x, lo, hi) => Math.max(hi, Math.min(lo, x)) }) },
    { id: "m2-clamp-exclusive", impl: mut({ clamp: (x, lo, hi) => (x >= hi ? hi - 1 : Math.min(hi, Math.max(lo, x))) }) },
    { id: "m3-sum-off-by-one", impl: mut({ sum: (xs) => xs.slice(1).reduce((a, b) => a + b, 0) }) },
    { id: "m4-even-inverted", impl: mut({ isEven: (n) => n % 2 === 1 }) },
    { id: "m5-even-neg", impl: mut({ isEven: (n) => n >= 0 && n % 2 === 0 }) },
    { id: "m6-dedupe-noop", impl: mut({ dedupe: (xs) => [...xs] }) },
    { id: "m7-last-first", impl: mut({ last: (xs) => xs[0] }) },
    { id: "m8-max-min", impl: mut({ max: (xs) => Math.min(...xs) }) },
    { id: "m9-sum-nan-empty", impl: mut({ sum: (xs) => (xs.length ? xs.reduce((a, b) => a + b, 0) : NaN) }) },
    { id: "m10-last-throws", impl: mut({ last: (xs) => { if (!xs.length) throw new Error("empty"); return xs[xs.length - 1]; } }) },
  ];

  test("10-mutant zoo kills >=90% with 0 vacuous passes", () => {
    const r = runMutantZoo({ pristine, tests, mutants });
    expect(r.valid_mutants).toBe(10);
    expect(r.kill_rate).toBeGreaterThanOrEqual(0.9);
    expect(r.killed / r.valid_mutants).toBe(r.kill_rate);
    expect(r.vacuous_tests).toEqual([]);
    expect(r.baseline_bug_candidates).toEqual([]);
  });

  test("pristine-failing critic tests are BASELINE_BUG_CANDIDATE and never banked as kills", () => {
    const bogus = { id: "bogus-always-fails", run: () => false }; // would "kill" every mutant
    const r = runMutantZoo({ pristine, tests: [...tests, bogus], mutants });
    expect(r.baseline_bug_candidates).toEqual(["bogus-always-fails"]);
    expect(r.valid_tests).not.toContain("bogus-always-fails");
    expect(r.trust_states).toContain("BASELINE_BUG_CANDIDATE");
    const onlyBogus = runMutantZoo({ pristine, tests: [bogus], mutants });
    expect(onlyBogus.killed).toBe(0);
    expect(onlyBogus.kill_rate).toBe(0);
    expect(evaluateNonPassReceipt("BASELINE_BUG_CANDIDATE").action).toBe("ESCALATE_WITH_OWNER");
  });

  test("UB mutants excluded from denominator; surviving equivalents flagged", () => {
    const r = runMutantZoo({
      pristine,
      tests,
      mutants: [
        ...mutants.slice(0, 2),
        { id: "ub", impl: pristine, ub_dependent: true },
        { id: "equiv", impl: mut({ isEven: (n) => (n & 1) === 0 }), equivalent_suspect: true },
      ],
    });
    expect(r.excluded_ub_mutants).toEqual(["ub"]);
    expect(r.valid_mutants).toBe(3);
    expect(r.equivalent_mutant_suspects).toEqual(["equiv"]);
    expect(r.trust_states).toContain("EQUIVALENT_MUTANT_SUSPECT");
    expect(r.kill_rate).toBeCloseTo(2 / 3);
  });
});

describe("clean-clone reproducibility", () => {
  test("3 runs with identical digests despite differing workdirs", async () => {
    const seen: string[] = [];
    const r = await verifyCleanCloneReproducibility((ctx) => {
      seen.push(ctx.env.SOURCE_DATE_EPOCH);
      return `bin built ${ctx.env.SOURCE_DATE_EPOCH} from ${ctx.workdir}/src`;
    });
    expect(r.state).toBe("REPRODUCIBLE");
    expect(r.digests.length).toBe(3);
    expect(new Set(r.digests).size).toBe(1);
    expect(new Set(seen).size).toBe(1);
  });
  test("non-deterministic build is NON_REPRODUCIBLE", async () => {
    const r = await verifyCleanCloneReproducibility((ctx) => `n=${ctx.run_index}`);
    expect(r.state).toBe("NON_REPRODUCIBLE");
  });
});

describe("physics runner", () => {
  test("parses perf CSV and text, computes IPC, nulls unsupported", () => {
    const csv = "1000000,,cycles:u,100,100.00,,\n2500000,,instructions:u,100,100.00,,\n<not supported>,,cache-misses,0,0.00,,\n42,,branch-misses,1,1,,\n7,,page-faults,1,1,,\n3,,context-switches,1,1,,";
    const p = parsePerfStat(csv);
    expect(p.counters.cycles).toBe(1_000_000);
    expect(p.counters["cache-misses"]).toBeNull();
    expect(p.counters["context-switches"]).toBe(3);
    expect(p.ipc).toBeCloseTo(2.5);
    const txt = " Performance counter stats:\n\n     1,000,000      cycles   # 3.0 GHz\n     2,000,000      instructions   # 2.00 insn per cycle\n            12      page-faults\n";
    const t = parsePerfStat(txt);
    expect(t.counters.instructions).toBe(2_000_000);
    expect(t.counters["page-faults"]).toBe(12);
    expect(t.ipc).toBeCloseTo(2);
  });

  test("tier-1 invariants", () => {
    const lim = { max_alloc_count: 10, max_syscall_count: 5, static_ceiling_bytes: 1000 };
    expect(evaluateTier1Invariants({ alloc_count: 10, syscall_count: 5, static_bytes: 1000 }, lim).status).toBe("PASS");
    expect(evaluateTier1Invariants({ alloc_count: 11, syscall_count: 6, static_bytes: 1001 }, lim).violations).toEqual([
      "ALLOC_COUNT_EXCEEDED", "SYSCALL_COUNT_EXCEEDED", "STATIC_CEILING_EXCEEDED",
    ]);
    expect(evaluateTier1Invariants({ alloc_count: NaN, syscall_count: 0, static_bytes: 0 }, lim).status).toBe("FAIL");
  });

  const base = [100, 101, 99, 100, 102, 98, 100, 101];
  test("missing x86_64 runner emits BUDGET_PENDING_RUNNER and escalates; never PASS", () => {
    for (const [runnerArch, isolation] of [[null, null], ["arm64", "TARGET_VM_ISOLATED"], ["x86_64", "HOST_CONFINED"]] as const) {
      const r = evaluateHardwareBudget({ runnerArch, targetArch: "x86_64", isolation, baseline: base, candidate: base, budget: 0.05 });
      expect(r.status).toBe("BUDGET_PENDING_RUNNER");
      expect(r.action).toBe("ESCALATE_WITH_OWNER");
    }
  });

  test("with matching isolated runner: pass, fail, inconclusive", () => {
    const common = { runnerArch: "x86_64", targetArch: "x86_64", isolation: "MICROVM_ISOLATED", budget: 0.05, baseline: base } as const;
    expect(evaluateHardwareBudget({ ...common, candidate: base.map((x) => x + 0.5) }).status).toBe("PASS");
    const fail = evaluateHardwareBudget({ ...common, candidate: base.map((x) => x * 1.3) });
    expect(fail.status).toBe("FAIL");
    expect(fail.action).toBe("BLOCK");
    expect(evaluateHardwareBudget({ ...common, candidate: [100, 101] }).status).toBe("INCONCLUSIVE");
  });
});
