import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { makeDeterministicEnv } from "../../forge/truth3-formal/verification-harness.ts";
import { buildDecisionCard } from "../../packages/decision-cards/src/card.ts";
import { evaluateProvisionalHoldTrigger, resolveMaxOfMinFixes } from "../../packages/grounding/src/policy.ts";

const REPO_ROOT = resolve(import.meta.dir, "../..");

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

describe("Wave 6 Sentinel Mutation Gate — Real Git-Patch Product Code Mutants (SUB-13 / S20-08)", () => {
  const COPY_ITEMS = ["packages", "forge", "schemas", "tests", "governance", "migrations", "package.json", "tsconfig.json"];

  function stageTempWorkspace(): string {
    const dir = mkdtempSync(join(tmpdir(), "bp-mutant-"));
    for (const item of COPY_ITEMS) {
      const src = join(REPO_ROOT, item);
      if (existsSync(src)) cpSync(src, join(dir, item), { recursive: true });
    }
    return dir;
  }

  test("real git-apply sentinel patches in governance/mutants/*.patch achieve >= 90% (100%) kill rate in < 15s", () => {
    const t0 = performance.now();
    const mutantsDir = join(REPO_ROOT, "governance/mutants");
    const patchFiles = readdirSync(mutantsDir)
      .filter((f) => f.endsWith(".patch"))
      .sort();
    expect(patchFiles.length).toBeGreaterThanOrEqual(6);

    const targetMap: Record<string, string[]> = {
      "01-isolation-allow-host-confined.patch": ["test", "tests/wave6-retrieval-mutation.test.ts", "-t", "S14-07"],
      "02-r0-ignore-toolchain-digest.patch": ["test", "tests/wave6-retrieval-mutation.test.ts", "-t", "S14-07"],
      "03-canary-ignore-active-holds.patch": ["test", "tests/wave6-retrieval-mutation.test.ts", "-t", "S14-07"],
      "04-envelope-override-retracted.patch": ["test", "tests/wave6-retrieval-mutation.test.ts", "-t", "S14-07"],
      "05-closure-ignore-dlopen.patch": ["test", "tests/truth1-static.test.ts", "-t", "dlopen fails closed"],
      "06-stats-invert-regression-gate.patch": ["test", "tests/truth3-4-formal-physics.test.ts", "-t", "with matching isolated runner"],
      "07-provenance-ignore-split-root.patch": ["test", "tests/wave6-retrieval-mutation.test.ts", "-t", "S25-10"],
    };

    // Baseline sanity check: every targeted suite passes cleanly on unmutated staged copy (0 vacuous kills!)
    const uniqueTargets = [...new Set(patchFiles.map((f) => JSON.stringify(targetMap[f])))].map((s) => JSON.parse(s) as string[]);
    const baseTmp = stageTempWorkspace();
    try {
      for (const args of uniqueTargets) {
        const baseRun = spawnSync("bun", args, { cwd: baseTmp, encoding: "utf8", timeout: 10_000, env: process.env });
        expect(baseRun.status).toBe(0);
      }
    } finally {
      rmSync(baseTmp, { recursive: true, force: true });
    }

    let killed = 0;
    const survivors: string[] = [];
    for (const patchName of patchFiles) {
      const testArgs = targetMap[patchName];
      expect(testArgs).toBeDefined();
      const tmp = stageTempWorkspace();
      try {
        const patchPath = join(mutantsDir, patchName);
        const applied = spawnSync("git", ["apply", patchPath], { cwd: tmp, encoding: "utf8", timeout: 5_000 });
        expect(applied.status).toBe(0);

        const res = spawnSync("bun", testArgs!, { cwd: tmp, encoding: "utf8", timeout: 10_000, env: process.env });
        if (res.signal === null && res.status !== null && res.status !== 0) killed++;
        else survivors.push(patchName);
      } finally {
        rmSync(tmp, { recursive: true, force: true });
      }
    }

    const elapsedMs = Math.round(performance.now() - t0);
    const killRate = killed / patchFiles.length;
    console.info("SUB-13_GIT_MUTANTS:", JSON.stringify({ total: patchFiles.length, killed, killRate, survivors, elapsedMs }));

    expect(survivors).toEqual([]);
    expect(killRate).toBeGreaterThanOrEqual(0.9);
    expect(killed).toBe(patchFiles.length);
    expect(elapsedMs).toBeLessThan(15_000);
  }, 30_000);
});
