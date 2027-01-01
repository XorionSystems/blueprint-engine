import { describe, expect, test } from "bun:test";
import { evaluateNonPassReceipt } from "../packages/shared/src/receipt-policy.ts";
import { evaluateWitnessCheck, filterOracleFeedback, runBlindLoop, sha256Hex, validateFormalizedClauses, type FormalizedClause } from "../packages/forge/truth3-formal/tri-agent.ts";
import { makeDeterministicEnv, revealHoldout, runDeterministicDifferential, runMutantZoo, sealHoldoutSuite, verifyCleanCloneReproducibility, verifyHoldoutSeal, type HoldoutCase } from "../packages/forge/truth3-formal/verification-harness.ts";
import { evaluateHardwareBudget, evaluateTier1Invariants, parsePerfStat } from "../packages/forge/truth4-physics/physics-runner.ts";

const SPEC = { "spec.md": "line one\nline two\nline three\nline four" }, sliceHash = sha256Hex("line two\nline three");
const expectProps = (o: object, want: Record<string, unknown>) => {
  for (const [k, v] of Object.entries(want)) expect((o as Record<string, unknown>)[k], k).toEqual(v);
};

describe("contract formalizer", () => {
  test("anchored clause stays SPEC_DERIVED; unanchored/mismatched downgrade to LEGACY_OBSERVED", () => {
    const mk = (id: string, anchor?: FormalizedClause["anchor"]): FormalizedClause => ({ id, text: "line three follows line two", trust: "SPEC_DERIVED", ...(anchor ? { anchor } : {}) });
    const [ok, ...rest] = validateFormalizedClauses([
      mk("ok", { spec_file: "spec.md", start_line: 2, end_line: 3, expected_slice_sha256: sliceHash }), mk("none"),
      mk("bad-hash", { spec_file: "spec.md", start_line: 2, end_line: 3, expected_slice_sha256: sha256Hex("x") }),
      mk("bad-range", { spec_file: "spec.md", start_line: 3, end_line: 99, expected_slice_sha256: sliceHash }),
      mk("bad-file", { spec_file: "nope.md", start_line: 1, end_line: 1, expected_slice_sha256: sliceHash }),
    ], SPEC);
    expectProps(ok!, { trust: "SPEC_DERIVED", normative_gate_eligible: true });
    for (const r of rest) expectProps(r, { trust: "LEGACY_OBSERVED", downgraded: true, requires_owner_sign_off: true, normative_gate_eligible: false });
    expect(rest.map((r) => r.downgrade_reason)).toEqual(["UNANCHORED", "SLICE_HASH_MISMATCH", "LINE_RANGE_INVALID", "SPEC_FILE_UNKNOWN"]);
  });
});

describe("feedback firewall", () => {
  const leaky = (iteration: number) => ({
    iteration, violation_codes: ["POSTCONDITION_VIOLATED", "INVARIANT_BROKEN", "/Users/x/legacy.cpp:12 secret", "POSTCONDITION_VIOLATED"],
    diff: "--- a/legacy.cpp\n+++ b/legacy.cpp", stack: "at foo (/Users/x/legacy.cpp:12)\n at bar", path: "/Users/x/legacy.cpp", message: "Error: boom",
  });
  test("leaks nothing but allowlisted codes across iterations 2..N and blocks at cap", () => {
    const loop = runBlindLoop({ maxIterations: 4, formalize: () => 1, oracle: (_c, i) => leaky(i) });
    expectProps(loop, { state: "BLOCKED_NEEDS_SPEC", assignee: "OWNER", iterations: 4 });
    expect(loop.feedback_log.map((f) => f.iteration)).toEqual([2, 3, 4]);
    const wire = JSON.stringify(loop.feedback_log);
    for (const needle of ["legacy.cpp", "/Users", "stack", "diff", "at foo", "boom", "secret"]) expect(wire.includes(needle)).toBe(false);
    for (const f of loop.feedback_log) { expect(Object.keys(f).sort()).toEqual(["iteration", "violation_codes"]); expect(f.violation_codes).toEqual(["INVARIANT_BROKEN", "POSTCONDITION_VIOLATED"]); }
  });
  test("iteration 1 is blind and iteration > cap is terminal", () => {
    expect(filterOracleFeedback(leaky(1), { iteration: 1, maxIterations: 3 })).toEqual({ state: "CONTINUE", feedback: null });
    expect(filterOracleFeedback(leaky(4), { iteration: 4, maxIterations: 3 }).state).toBe("BLOCKED_NEEDS_SPEC");
  });
  test("converges when oracle is clean", () => expectProps(runBlindLoop({ maxIterations: 5, formalize: () => 0, oracle: (_c, i) => ({ violation_codes: i < 3 ? ["BOUNDARY_VIOLATED"] : [] }) }), { state: "CONVERGED", iterations: 3 }));
});

describe("witness check", () => {
  test("timeouts and errors are WITNESS_UNKNOWN, never pass or vacuous", () => {
    for (const fn of [() => "timeout" as const, () => { throw new Error("x"); }, () => "unknown" as const]) expectProps(evaluateWitnessCheck(fn, { timeoutMs: 10 }), { verdict: "WITNESS_UNKNOWN", passes: false, vacuous: false });
    let t = 0;
    expect(evaluateWitnessCheck(() => "sat", { timeoutMs: 10, now: () => (t += 100) }).verdict).toBe("WITNESS_UNKNOWN");
    for (const [res, want] of [["sat", "SAT"], ["unsat", "UNSAT"]] as const) expect(evaluateWitnessCheck(() => res, { timeoutMs: 10 }).verdict).toBe(want);
    expect(evaluateNonPassReceipt("WITNESS_UNKNOWN").action).toBe("ESCALATE_WITH_OWNER");
  });
});

describe("deterministic differential", () => {
  test("stable tests pass; flipping test is FLAKY_DEFECT and blocks without retry-to-pass", () => {
    let calls = 0;
    const report = runDeterministicDifferential([
      { name: "stable", run: (env) => env.now() === 1_700_000_000_000 && env.random() === makeDeterministicEnv(env.seed).random() },
      { name: "flaky", run: () => ++calls % 2 === 0 }, { name: "always-fails", run: () => false },
    ]);
    expect(Object.fromEntries(report.results.map((r) => [r.name, r.status]))).toEqual({ stable: "PASS", flaky: "FLAKY_DEFECT", "always-fails": "FAIL" });
    expectProps(report, { quarantined: ["flaky"], blocked: true, trust_state: "FLAKY_DEFECT" });
    expect(evaluateNonPassReceipt("FLAKY_DEFECT").action).toBe("BLOCK");
  });
});

describe("sealed holdout", () => {
  const cases: HoldoutCase[] = [{ id: "b", input: { x: 2 }, expected: 4 }, { id: "a", input: { x: 1 }, expected: 1 }];
  test("intact seal verifies (order independent); tampering fails verification and reveal", () => {
    const seal = sealHoldoutSuite(cases), tampered = [cases[0]!, { ...cases[1]!, expected: 2 }];
    expect(verifyHoldoutSeal([...cases].reverse(), seal).ok).toBe(true);
    expect(revealHoldout(cases, seal).length).toBe(2);
    expect(verifyHoldoutSeal(tampered, seal)).toEqual({ ok: false, reason: "SEAL_DIGEST_MISMATCH" });
    expect(verifyHoldoutSeal(cases.slice(0, 1), seal).ok).toBe(false);
    expect(() => revealHoldout(tampered, seal)).toThrow();
  });
});

const pristine = {
  clamp: (x: number, lo: number, hi: number) => Math.min(hi, Math.max(lo, x)), sum: (xs: number[]) => xs.reduce((a, b) => a + b, 0),
  isEven: (n: number) => n % 2 === 0, dedupe: (xs: number[]) => [...new Set(xs)], last: (xs: number[]) => xs[xs.length - 1], max: (xs: number[]) => Math.max(...xs),
};
type Impl = typeof pristine;
const mut = (o: Partial<Impl>): Impl => ({ ...pristine, ...o });

describe("mutant zoo", () => {
  const tests = Object.entries({
    "clamp-bounds": (i: Impl) => i.clamp(5, 0, 3) === 3 && i.clamp(-1, 0, 3) === 0 && i.clamp(2, 0, 3) === 2,
    "clamp-edges": (i: Impl) => i.clamp(3, 0, 3) === 3 && i.clamp(0, 0, 3) === 0, sum: (i: Impl) => i.sum([1, 2, 3]) === 6 && i.sum([]) === 0,
    even: (i: Impl) => i.isEven(2) && !i.isEven(3) && i.isEven(0) && !i.isEven(-1), dedupe: (i: Impl) => JSON.stringify(i.dedupe([1, 1, 2, 1, 3])) === "[1,2,3]",
    last: (i: Impl) => i.last([1, 2, 3]) === 3 && i.last([]) === undefined, max: (i: Impl) => i.max([1, 9, 3]) === 9 && i.max([-5, -2]) === -2,
  }).map(([id, run]) => ({ id, run }));
  const mutants: Array<{ id: string; impl: Impl }> = (Object.entries({
    "m1-clamp-swap": { clamp: (x: number, lo: number, hi: number) => Math.max(hi, Math.min(lo, x)) },
    "m2-clamp-exclusive": { clamp: (x: number, lo: number, hi: number) => (x >= hi ? hi - 1 : Math.min(hi, Math.max(lo, x))) },
    "m3-sum-off-by-one": { sum: (xs: number[]) => xs.slice(1).reduce((a, b) => a + b, 0) }, "m4-even-inverted": { isEven: (n: number) => n % 2 === 1 },
    "m5-even-neg": { isEven: (n: number) => n >= 0 && n % 2 === 0 }, "m6-dedupe-noop": { dedupe: (xs: number[]) => [...xs] },
    "m7-last-first": { last: (xs: number[]) => xs[0] }, "m8-max-min": { max: (xs: number[]) => Math.min(...xs) },
    "m9-sum-nan-empty": { sum: (xs: number[]) => (xs.length ? xs.reduce((a, b) => a + b, 0) : NaN) },
    "m10-last-throws": { last: (xs: number[]) => { if (!xs.length) throw new Error("empty"); return xs[xs.length - 1]; } },
  }) as Array<[string, Partial<Impl>]>).map(([id, o]) => ({ id, impl: mut(o) }));
  test("10-mutant zoo kills >=90% with 0 vacuous passes", () => {
    const r = runMutantZoo({ pristine, tests, mutants });
    expectProps(r, { valid_mutants: 10, vacuous_tests: [], baseline_bug_candidates: [] });
    expect(r.kill_rate).toBeGreaterThanOrEqual(0.9); expect(r.killed / r.valid_mutants).toBe(r.kill_rate);
  });
  test("pristine-failing critic tests are BASELINE_BUG_CANDIDATE and never banked as kills", () => {
    const bogus = { id: "bogus-always-fails", run: () => false }, r = runMutantZoo({ pristine, tests: [...tests, bogus], mutants });
    expect(r.baseline_bug_candidates).toEqual(["bogus-always-fails"]); expect(r.valid_tests).not.toContain("bogus-always-fails"); expect(r.trust_states).toContain("BASELINE_BUG_CANDIDATE");
    expectProps(runMutantZoo({ pristine, tests: [bogus], mutants }), { killed: 0, kill_rate: 0 });
    expect(evaluateNonPassReceipt("BASELINE_BUG_CANDIDATE").action).toBe("ESCALATE_WITH_OWNER");
  });
  test("UB mutants excluded from denominator; surviving equivalents flagged", () => {
    const r = runMutantZoo({ pristine, tests, mutants: [...mutants.slice(0, 2), { id: "ub", impl: pristine, ub_dependent: true }, { id: "equiv", impl: mut({ isEven: (n) => (n & 1) === 0 }), equivalent_suspect: true }] });
    expectProps(r, { excluded_ub_mutants: ["ub"], valid_mutants: 3, equivalent_mutant_suspects: ["equiv"] });
    expect(r.trust_states).toContain("EQUIVALENT_MUTANT_SUSPECT"); expect(r.kill_rate).toBeCloseTo(2 / 3);
  });
});

describe("clean-clone reproducibility", () => {
  test("3 runs with identical digests despite differing workdirs", async () => {
    const seen: string[] = [];
    const r = await verifyCleanCloneReproducibility((ctx) => { seen.push(ctx.env.SOURCE_DATE_EPOCH); return `bin built ${ctx.env.SOURCE_DATE_EPOCH} from ${ctx.workdir}/src`; });
    expect(r.state).toBe("REPRODUCIBLE"); expect(r.digests.length).toBe(3); expect(new Set(r.digests).size).toBe(1); expect(new Set(seen).size).toBe(1);
  });
  test("non-deterministic build is NON_REPRODUCIBLE", async () => expect((await verifyCleanCloneReproducibility((ctx) => `n=${ctx.run_index}`)).state).toBe("NON_REPRODUCIBLE"));
});

describe("physics runner", () => {
  test("parses perf CSV and text, computes IPC, nulls unsupported", () => {
    const p = parsePerfStat("1000000,,cycles:u,100,100.00,,\n2500000,,instructions:u,100,100.00,,\n<not supported>,,cache-misses,0,0.00,,\n42,,branch-misses,1,1,,\n7,,page-faults,1,1,,\n3,,context-switches,1,1,,");
    expectProps(p.counters, { cycles: 1_000_000, "cache-misses": null, "context-switches": 3 }); expect(p.ipc).toBeCloseTo(2.5);
    const t = parsePerfStat(" Performance counter stats:\n\n     1,000,000      cycles   # 3.0 GHz\n     2,000,000      instructions   # 2.00 insn per cycle\n            12      page-faults\n");
    expectProps(t.counters, { instructions: 2_000_000, "page-faults": 12 }); expect(t.ipc).toBeCloseTo(2);
  });
  test("tier-1 invariants", () => {
    const lim = { max_alloc_count: 10, max_syscall_count: 5, static_ceiling_bytes: 1000 };
    expect(evaluateTier1Invariants({ alloc_count: 10, syscall_count: 5, static_bytes: 1000 }, lim).status).toBe("PASS");
    expect(evaluateTier1Invariants({ alloc_count: 11, syscall_count: 6, static_bytes: 1001 }, lim).violations).toEqual(["ALLOC_COUNT_EXCEEDED", "SYSCALL_COUNT_EXCEEDED", "STATIC_CEILING_EXCEEDED"]);
    expect(evaluateTier1Invariants({ alloc_count: NaN, syscall_count: 0, static_bytes: 0 }, lim).status).toBe("FAIL");
  });
  const base = [100, 101, 99, 100, 102, 98, 100, 101];
  test("missing x86_64 runner emits BUDGET_PENDING_RUNNER and escalates; never PASS", () => {
    for (const [runnerArch, isolation] of [[null, null], ["arm64", "TARGET_VM_ISOLATED"], ["x86_64", "HOST_CONFINED"]] as const) {
      expectProps(evaluateHardwareBudget({ runnerArch, targetArch: "x86_64", isolation, baseline: base, candidate: base, budget: 0.05 }), { status: "BUDGET_PENDING_RUNNER", action: "ESCALATE_WITH_OWNER" });
    }
  });
  test("with matching isolated runner: pass, fail, inconclusive", () => {
    const common = { runnerArch: "x86_64", targetArch: "x86_64", isolation: "MICROVM_ISOLATED", budget: 0.05, baseline: base } as const;
    expect(evaluateHardwareBudget({ ...common, candidate: base.map((x) => x + 0.5) }).status).toBe("PASS");
    expectProps(evaluateHardwareBudget({ ...common, candidate: base.map((x) => x * 1.3) }), { status: "FAIL", action: "BLOCK" });
    expect(evaluateHardwareBudget({ ...common, candidate: [100, 101] }).status).toBe("INCONCLUSIVE");
  });
});
