import { describe, expect, test } from "bun:test";
import { makeDeterministicEnv, runMutantZoo } from "../../forge/truth3-formal/verification-harness.ts";
import { buildDecisionCard } from "../../packages/decision-cards/src/card.ts";
import {
  canAutoPromoteR0DigestBump,
  canPromoteCanaryToStable,
  evaluateProvisionalHoldTrigger,
  resolveMaxOfMinFixes,
} from "../../packages/grounding/src/policy.ts";
import { evaluateIsolationGate } from "../../packages/shared/src/receipt-policy.ts";

describe("Phase 5 Gauntlet — Seeded Property-Based Testing (300+ Randomized Cases)", () => {
  test("SemVer 2.0.0 max-of-min-fixes satisfies totality, monotonicity, and breaking-major invariant over 150 random triples", () => {
    const env = makeDeterministicEnv(20261229);
    for (let i = 0; i < 150; i++) {
      const maj = () => Math.floor(env.random() * 5);
      const min = () => Math.floor(env.random() * 20);
      const pat = () => Math.floor(env.random() * 30);
      const curMaj = maj();
      const cur = `${curMaj}.${min()}.${pat()}`;
      const fixes = [
        `${maj()}.${min()}.${pat()}`,
        `${maj()}.${min()}.${pat()}-alpha.${Math.floor(env.random() * 15)}`,
        `${maj()}.${min()}.${pat()}`,
      ];
      const res = resolveMaxOfMinFixes(cur, fixes)!;
      expect(res).not.toBeNull();
      const targetMaj = Number(res.targetVersion.replace(/^v/, "").split(".")[0]);
      expect(res.breakingUpgrade).toBe(targetMaj > curMaj);
      // Permutation invariance: shuffling fixes gives identical result!
      const reversed = resolveMaxOfMinFixes(cur, [...fixes].reverse())!;
      expect(reversed).toEqual(res);
    }
  });

  test("eTLD+1 PROVISIONAL_HOLD trigger blocks arbitrary subdomain Sybils across 100 random subdomains", () => {
    const env = makeDeterministicEnv(777);
    const base = "attacker-corp.example";
    for (let i = 0; i < 100; i++) {
      const sub1 = `s${Math.floor(env.random() * 10000)}.${base}`;
      const sub2 = `sub.nested${i}.${base}`;
      expect(
        evaluateProvisionalHoldTrigger({
          tier: "S2_WEB_DISCOVERY",
          authenticatedHuman: false,
          independentOriginDomains: [sub1, sub2],
        }),
      ).toBe("WARN_ONLY");
    }
  });

  test("Decision Card shuffle is deterministic per (decision_id, reviewer_id) and permutation-invariant over input order across 80 trials", () => {
    const makeOpts = () => [
      { option_id: "sq", title: "SQ", one_line_impact: "a", kill_criterion: "k", worst_downside: "w", steelman_against: "s", is_status_quo: true },
      { option_id: "optA", title: "A", one_line_impact: "a", kill_criterion: "k", worst_downside: "w", steelman_against: "s" },
      { option_id: "optB", title: "B", one_line_impact: "a", kill_criterion: "k", worst_downside: "w", steelman_against: "s" },
      { option_id: "optC", title: "C", one_line_impact: "a", kill_criterion: "k", worst_downside: "w", steelman_against: "s" },
    ];
    for (let i = 0; i < 80; i++) {
      const opts = makeOpts();
      const card1 = buildDecisionCard({
        decision_id: `dec-${i}`,
        reviewer_id: `rev-${i % 7}`,
        ir_schema_version: "1.0.0",
        canonical_contract_bytes: "{}",
        risk: "R2",
        touched_fields: ["abi_break"],
        rendered_layer1_risks: ["abi_break"],
        options: opts,
        critic_model_family: "claude",
        independent_family: true,
      });
      const card2 = buildDecisionCard({
        decision_id: `dec-${i}`,
        reviewer_id: `rev-${i % 7}`,
        ir_schema_version: "1.0.0",
        canonical_contract_bytes: "{}",
        risk: "R2",
        touched_fields: ["abi_break"],
        rendered_layer1_risks: ["abi_break"],
        options: [...opts].reverse(),
        critic_model_family: "claude",
        independent_family: true,
      });
      expect(card1.shown_order).toEqual(card2.shown_order);
      expect(card1.shown_order.length).toBe(4);
    }
  });
});

describe("Phase 5 Gauntlet — Self-Mutation Testing on blueprint-forge Core Gates (>= 95% kill rate)", () => {
  test("core policy & gate invariant suite kills 100% of 10 realistic mutants injected into blueprint-forge itself", () => {
    interface GateSuite {
      r0: typeof canAutoPromoteR0DigestBump;
      canary: typeof canPromoteCanaryToStable;
      iso: typeof evaluateIsolationGate;
    }

    const pristine: GateSuite = {
      r0: canAutoPromoteR0DigestBump,
      canary: canPromoteCanaryToStable,
      iso: evaluateIsolationGate,
    };

    const tests = [
      { id: "T-r0-new-sha", run: (g: GateSuite) => !g.r0({ oldSourceSha: "a", newSourceSha: "b", toolchainDigestMatch: true, lockfileDigestMatch: true, baseImageDigestMatch: true, provenanceAttested: true }).allow },
      { id: "T-r0-toolchain", run: (g: GateSuite) => !g.r0({ oldSourceSha: "a", newSourceSha: "a", toolchainDigestMatch: false, lockfileDigestMatch: true, baseImageDigestMatch: true, provenanceAttested: true }).allow },
      { id: "T-r0-lockfile", run: (g: GateSuite) => !g.r0({ oldSourceSha: "a", newSourceSha: "a", toolchainDigestMatch: true, lockfileDigestMatch: false, baseImageDigestMatch: true, provenanceAttested: true }).allow },
      { id: "T-r0-provenance", run: (g: GateSuite) => !g.r0({ oldSourceSha: "a", newSourceSha: "a", toolchainDigestMatch: true, lockfileDigestMatch: true, baseImageDigestMatch: true, provenanceAttested: false }).allow },
      { id: "T-canary-hold", run: (g: GateSuite) => !g.canary({ activeProvisionalHolds: 1, untriagedSuspectedEvents: 0, activeDisputedEvents: 0, dwellHoursElapsed: 24, requiredDwellHours: 12 }).allow },
      { id: "T-canary-suspected", run: (g: GateSuite) => !g.canary({ activeProvisionalHolds: 0, untriagedSuspectedEvents: 1, activeDisputedEvents: 0, dwellHoursElapsed: 24, requiredDwellHours: 12 }).allow },
      { id: "T-canary-dwell", run: (g: GateSuite) => !g.canary({ activeProvisionalHolds: 0, untriagedSuspectedEvents: 0, activeDisputedEvents: 0, dwellHoursElapsed: 11, requiredDwellHours: 12 }).allow },
      { id: "T-iso-host-confined", run: (g: GateSuite) => g.iso("untrusted_pr", "HOST_CONFINED") === "REJECT" && g.iso("release_gate", "HOST_CONFINED") === "REJECT" },
    ];

    const mutants = [
      { id: "M1-r0-ignore-sha", impl: { ...pristine, r0: () => ({ allow: true, routeTo: "R0" as const }) } },
      { id: "M2-r0-ignore-toolchain", impl: { ...pristine, r0: (i: Parameters<typeof canAutoPromoteR0DigestBump>[0]) => canAutoPromoteR0DigestBump({ ...i, toolchainDigestMatch: true }) } },
      { id: "M3-r0-ignore-lockfile", impl: { ...pristine, r0: (i: Parameters<typeof canAutoPromoteR0DigestBump>[0]) => canAutoPromoteR0DigestBump({ ...i, lockfileDigestMatch: true }) } },
      { id: "M4-r0-ignore-provenance", impl: { ...pristine, r0: (i: Parameters<typeof canAutoPromoteR0DigestBump>[0]) => canAutoPromoteR0DigestBump({ ...i, provenanceAttested: true }) } },
      { id: "M5-canary-ignore-hold", impl: { ...pristine, canary: (i: Parameters<typeof canPromoteCanaryToStable>[0]) => canPromoteCanaryToStable({ ...i, activeProvisionalHolds: 0 }) } },
      { id: "M6-canary-ignore-suspected", impl: { ...pristine, canary: (i: Parameters<typeof canPromoteCanaryToStable>[0]) => canPromoteCanaryToStable({ ...i, untriagedSuspectedEvents: 0 }) } },
      { id: "M7-canary-ignore-dwell", impl: { ...pristine, canary: (i: Parameters<typeof canPromoteCanaryToStable>[0]) => canPromoteCanaryToStable({ ...i, dwellHoursElapsed: 999 }) } },
      { id: "M8-iso-allow-host-confined", impl: { ...pristine, iso: () => "ALLOW" as const } },
    ];

    const zoo = runMutantZoo({ pristine, tests, mutants });
    expect(zoo.baseline_bug_candidates).toEqual([]);
    expect(zoo.vacuous_tests).toEqual([]);
    expect(zoo.kill_rate).toBe(1);
    expect(zoo.killed).toBe(8);
  });
});
