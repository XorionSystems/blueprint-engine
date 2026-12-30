import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { SQL } from "bun";
import { checkArchitectureDag } from "../governance/gate.ts";
import { PgFactIndex, type FactSnapshotInput } from "../packages/fact-index/src/pg-fact-index.ts";
import {
  canAutoPromoteR0DigestBump,
  canPromoteCanaryToStable,
  evaluateProvisionalHoldTrigger,
} from "../packages/grounding/src/policy.ts";
import { PgOverlayStore } from "../packages/overlay/src/pg-store.ts";
import {
  FAIL_CLOSED_STATES,
  type GateContext,
  type IngestNodeInput,
  type IsolationTier,
  type NodeVerdict,
  type OverlayCursor,
  type RiskTier,
  type SourceTier,
  type TrustState,
} from "../packages/overlay/src/types.ts";
import {
  evaluateReadContract,
  serializePrefixSafeEnvelope,
  validateEnvelopeJson,
  type OverrideAuthorization,
} from "../packages/query-plane/src/envelope.ts";
import * as retrieverMod from "../packages/query-plane/src/retriever.ts";
import { PgQueryRetriever, tokenize } from "../packages/query-plane/src/retriever.ts";
import { canonicalizeEvidenceRoot, verifyDisjointEvidenceRoots } from "../packages/shared/src/provenance.ts";
import {
  RECEIPT_TRUTH_TABLE,
  evaluateIsolationGate,
  evaluateNonPassReceipt,
} from "../packages/shared/src/receipt-policy.ts";
import { evaluatePairedRegressionGate, mannWhitneyGreater, seededPrng } from "../packages/shared/src/stats.ts";

const OVERLAY_URL = process.env.BP_TEST_OVERLAY_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_overlay";
const FACT_URL = process.env.BP_TEST_FACT_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_fact_index";
const REPO_ROOT = resolve(import.meta.dir, "..");

const sha = (tag: string) => `sha256:${tag.replace(/[^0-9a-f]/g, "a").padEnd(64, "0").slice(0, 64)}`;

// Test-local copy of deleted FNV-1a 128-dim hashed BoW embedder (preserved solely for SUB-22 ablation proof).
function fnv1a32(s: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 0x01000193) >>> 0;
  return h >>> 0;
}
function fnv1aBowEmbed(text: string): number[] {
  const v = new Array<number>(128).fill(0);
  for (const tok of tokenize(text)) {
    const h = fnv1a32(tok);
    v[h % 128] = (v[h % 128] ?? 0) + ((h >>> 16) & 1 ? 1 : -1);
  }
  return v;
}

// ============================================================================
// 1. S14-07 — Exhaustive Finite-Domain Cartesian Truth Tables (Pure Unit, 0 DB)
// ============================================================================
describe("S14-07 — Exhaustive Finite-Domain Cartesian Truth Tables", () => {
  const ALL_TRUST_STATES: readonly TrustState[] = [
    "FRESH",
    "SUSPECTED",
    "PENDING_SUPERSESSION",
    "DISPUTED",
    "PROVISIONAL_HOLD",
    "STALE",
    "TAINTED_PENDING_REVERIFY",
    "CLOSURE_INCOMPLETE_UNVERIFIED",
    "LEASE_EXPIRED_UNVERIFIED",
    "RETRACTED_NO_REPLACEMENT",
  ];

  test("TrustState (10) x override shape (5) = 50 exact Cartesian evaluations match receipt-truth-table.json", () => {
    const now = 1_700_000_000_000;
    const overrides: Array<{ name: string; ov?: OverrideAuthorization; valid: boolean }> = [
      { name: "none", ov: undefined, valid: false },
      { name: "valid", ov: { actor_id: "carter", reason_code: "INCIDENT_42", expires_at_ms: now + 60_000 }, valid: true },
      { name: "expired", ov: { actor_id: "carter", reason_code: "INCIDENT_42", expires_at_ms: now - 1 }, valid: false },
      { name: "emptyActor", ov: { actor_id: "   ", reason_code: "INCIDENT_42", expires_at_ms: now + 60_000 }, valid: false },
      { name: "emptyReason", ov: { actor_id: "carter", reason_code: "", expires_at_ms: now + 60_000 }, valid: false },
    ];

    let checked = 0;
    for (const state of ALL_TRUST_STATES) {
      const schemaBase = RECEIPT_TRUTH_TABLE.non_fresh_read_contract[state]!;
      expect(schemaBase).toBeDefined();
      for (const { ov, valid } of overrides) {
        const res = evaluateReadContract(state, ov, now);
        checked++;
        if (schemaBase !== "FAIL_CLOSED") {
          expect(res.action).toBe(schemaBase);
        } else if (valid && state !== "RETRACTED_NO_REPLACEMENT") {
          expect(res.action).toBe("SERVE_WITH_WARN_HEADER");
          expect(res.header).toContain("X-Blueprint-Override:");
        } else {
          expect(res.action).toBe("FAIL_CLOSED");
          expect(res.header).toBe(`X-Blueprint-Blocked: ${state}`);
        }
      }
    }
    expect(checked).toBe(50);
  });

  test("IsolationTier x GateContext (16) and NonPassReceiptState (9) Cartesian tables match schema & fail closed", () => {
    const contexts: readonly (GateContext | "unknown_context")[] = [
      "untrusted_pr",
      "release_gate",
      "local_dev_preflight",
      "unknown_context",
    ];
    const tiers: readonly (IsolationTier | "UNKNOWN_TIER")[] = [
      "MICROVM_ISOLATED",
      "TARGET_VM_ISOLATED",
      "HOST_CONFINED",
      "UNKNOWN_TIER",
    ];
    let checked = 0;
    for (const ctx of contexts) {
      for (const tier of tiers) {
        const expected = RECEIPT_TRUTH_TABLE.isolation_tier_gate_matrix[ctx]?.[tier] ?? "REJECT";
        expect(evaluateIsolationGate(ctx, tier)).toBe(expected);
        checked++;
      }
    }
    expect(checked).toBe(16);

    const receiptStates = [...Object.keys(RECEIPT_TRUTH_TABLE.non_pass_receipt_truth_table), "UNLISTED_FUTURE_STATE"];
    for (const st of receiptStates) {
      const expected =
        RECEIPT_TRUTH_TABLE.non_pass_receipt_truth_table[st] ??
        RECEIPT_TRUTH_TABLE.non_pass_receipt_truth_table.UNKNOWN_STATE!;
      expect(evaluateNonPassReceipt(st)).toEqual(expected);
    }
  });

  test("SourceTier x authenticatedHuman x distinct eTLD+1 counts (20), R0 (32), and Canary (16) Cartesian tables", () => {
    const sourceTiers: readonly SourceTier[] = ["S1_AUTHORITATIVE", "S2_WEB_DISCOVERY"];
    const domainCases: Array<{ domains: string[]; distinctEtld1: number }> = [
      { domains: [], distinctEtld1: 0 },
      { domains: ["advisory.vendor-a.com"], distinctEtld1: 1 },
      { domains: ["sub1.sybil.example", "sub2.sybil.example"], distinctEtld1: 1 },
      { domains: ["sec.vendor-a.co.uk", "cve.vendor-b.org"], distinctEtld1: 2 },
      { domains: ["a.one.dev", "b.two.org", "c.three.io"], distinctEtld1: 3 },
    ];
    let holdChecked = 0;
    for (const tier of sourceTiers) {
      for (const authenticatedHuman of [false, true]) {
        for (const dc of domainCases) {
          const got = evaluateProvisionalHoldTrigger({
            tier,
            authenticatedHuman,
            independentOriginDomains: dc.domains,
          });
          const expected =
            authenticatedHuman ||
            (tier === "S1_AUTHORITATIVE" && dc.distinctEtld1 >= 1) ||
            dc.distinctEtld1 >= 2
              ? "PAUSE_CONSUMERS"
              : "WARN_ONLY";
          expect(got).toBe(expected);
          holdChecked++;
        }
      }
    }
    expect(holdChecked).toBe(20);

    // Exhaustive 2^5 = 32 R0 digest bump Cartesian table
    let r0Checked = 0;
    for (const sameSha of [false, true]) {
      for (const toolchainDigestMatch of [false, true]) {
        for (const lockfileDigestMatch of [false, true]) {
          for (const baseImageDigestMatch of [false, true]) {
            for (const provenanceAttested of [false, true]) {
              const allOk = sameSha && toolchainDigestMatch && lockfileDigestMatch && baseImageDigestMatch && provenanceAttested;
              const res = canAutoPromoteR0DigestBump({
                oldSourceSha: "abc123",
                newSourceSha: sameSha ? "abc123" : "def456",
                toolchainDigestMatch,
                lockfileDigestMatch,
                baseImageDigestMatch,
                provenanceAttested,
              });
              expect(res).toEqual({ allow: allOk, routeTo: allOk ? "R0" : "R1+" });
              r0Checked++;
            }
          }
        }
      }
    }
    expect(r0Checked).toBe(32);

    // Exhaustive 2^4 = 16 Canary promotion Cartesian table
    let canaryChecked = 0;
    for (const activeProvisionalHolds of [0, 1]) {
      for (const activeDisputedEvents of [0, 1]) {
        for (const untriagedSuspectedEvents of [0, 1]) {
          for (const dwellMet of [false, true]) {
            const allow = activeProvisionalHolds === 0 && activeDisputedEvents === 0 && untriagedSuspectedEvents === 0 && dwellMet;
            const res = canPromoteCanaryToStable({
              activeProvisionalHolds,
              activeDisputedEvents,
              untriagedSuspectedEvents,
              dwellHoursElapsed: dwellMet ? 12 : 11,
              requiredDwellHours: 12,
            });
            expect(res.allow).toBe(allow);
            canaryChecked++;
          }
        }
      }
    }
    expect(canaryChecked).toBe(16);
  });
});

// ============================================================================
// 2. S25-10 — Disjoint Evidence-Root Provenance across Truths 1-4 (Pure Unit)
// ============================================================================
describe("S25-10 — Disjoint Evidence-Root Provenance across Truths 1-4", () => {
  test("accepts genuinely disjoint 4-plane roots and rejects synthetic splits, shared hashes & unified generator families", () => {
    expect(canonicalizeEvidenceRoot("clang-ast#1")).toBe("clang-ast");
    expect(canonicalizeEvidenceRoot("clang-ast#2")).toBe("clang-ast");
    expect(canonicalizeEvidenceRoot("LLVM_IR:part3")).toBe("llvm-ir");
    expect(canonicalizeEvidenceRoot("  llvm-ir@shard-a?v=2  ")).toBe("llvm-ir");
    // Critic B Round 3 & 4: URL schemes, any SCP user, ports, www., %E2%80%8B / \p{Cf}, double-encoded .., refs/commits/pulls, and NFKC collapse identically
    const urlAliases = [
      "https://github.com/org/repo",
      "https://www.github.com:443/org/repo",
      "ssh://git@github.com:22/org/repo",
      "git@github.com:org/repo.git",
      "deploy@github.com:org/repo.git",
      "my+user@github.com:org/repo",
      "ssh://my+u@github.com:org/repo",
      "u!x@github.com:org/repo",
      "https://u:p@ss@github.com/org/repo",
      "https://u%2F@github.com/org/repo",
      "//u%2F@github.com/org/repo",
      "https://u%23@github.com/org/repo",
      "https://u%3F@github.com/org/repo",
      "https://a:b%2Fc@github.com/org/repo",
      "github.com/org/repo-test-test-test-test-test",
      "github.com/org/repo.git/",
      "github.com/org/repo/../repo",
      "https://github.com/org/a/%252e%252e/repo",
      "https://github.com/org/re%E2%80%8Bpo",
      "https://github.com/org/re\u00ADp\u2060o",
      "github.com/org/repo/tree/main",
      "https://github.com/org/repo/commit/deadbeef",
      "https://github.com/org/repo/pull/42/files",
      "https://github.com/org/repo/refs/pull/1/head",
      "https://github.com/org/repo@main",
      "https://github.com/org/rep%2525256f",
      "git+https://github.com/org/repo.git",
      "git+ssh://git@github.com/org/repo",
      "git:github.com/org/repo",
      "ssh:git@github.com:org/repo",
      "ftp://github.com/org/repo",
      "github.com\\org\\repo",
      "https://github.com/org/repo/\uFF052e\uFF052e/repo",
      "https://github.com/org/repo/%\u200B2e%\u200B2e/repo",
      "ｇｉｔｈｕｂ．ｃｏｍ／ｏｒｇ／ｒｅｐｏ",
    ];
    for (const alias of urlAliases) expect(canonicalizeEvidenceRoot(alias)).toBe("github-com-org-repo");
    // Critic B Round 6 P1 #1: 65-layer over-encoded root fails closed (empty canonical root -> EMPTY_CANONICAL_ROOT violation)
    const overEncoded = `https://github.com/org/repo/%${"25".repeat(65)}2e`;
    expect(canonicalizeEvidenceRoot(overEncoded)).toBe("");
    expect(verifyDisjointEvidenceRoots([{ truth: "TRUTH_1_STATIC", root_id: overEncoded, generator_family: "clang", artifact_sha256: sha("ee") }]).ok).toBe(false);

    const good = verifyDisjointEvidenceRoots([
      { truth: "TRUTH_1_STATIC", root_id: "clang-scip-ast", generator_family: "llvm-clang-19", artifact_sha256: sha("11") },
      { truth: "TRUTH_2_TRACE", root_id: "ebpf-otel-span", generator_family: "linux-ebpf-collector", artifact_sha256: sha("22") },
      { truth: "TRUTH_3_FORMAL", root_id: "z3-smt-witness", generator_family: "z3-solver", artifact_sha256: sha("33") },
      { truth: "TRUTH_4_PHYSICS", root_id: "hw-perf-pmu", generator_family: "arm64-pmu-counter", artifact_sha256: sha("44") },
    ]);
    expect(good.ok).toBe(true);
    expect(good.violations).toEqual([]);
    expect(good.canonical_roots).toEqual({
      TRUTH_1_STATIC: "clang-scip-ast",
      TRUTH_2_TRACE: "ebpf-otel-span",
      TRUTH_3_FORMAL: "z3-smt-witness",
      TRUTH_4_PHYSICS: "hw-perf-pmu",
    });

    // Synthetic root split (#1 vs #2) MUST fail closed
    const splitRoot = verifyDisjointEvidenceRoots([
      { truth: "TRUTH_1_STATIC", root_id: "clang-ast#1", generator_family: "clang-a", artifact_sha256: sha("a1") },
      { truth: "TRUTH_3_FORMAL", root_id: "clang-ast#2", generator_family: "z3-b", artifact_sha256: sha("a2") },
    ]);
    expect(splitRoot.ok).toBe(false);
    expect(splitRoot.violations.some((v) => v.startsWith("SHARED_CANONICAL_ROOT:"))).toBe(true);

    // Case/separator/part alias ("llvm_ir" vs "LLVM-IR:part2") MUST fail closed
    const aliasRoot = verifyDisjointEvidenceRoots([
      { truth: "TRUTH_1_STATIC", root_id: "llvm_ir", generator_family: "fam-1", artifact_sha256: sha("b1") },
      { truth: "TRUTH_2_TRACE", root_id: "LLVM-IR:part2", generator_family: "fam-2", artifact_sha256: sha("b2") },
    ]);
    expect(aliasRoot.ok).toBe(false);
    expect(aliasRoot.violations.some((v) => v.includes("SHARED_CANONICAL_ROOT:") && v.endsWith(":llvm-ir"))).toBe(true);

    // Shared artifact_sha256 (mixed sha256: prefix, repeated sha256:sha256:, ZWSP, & case) MUST fail closed
    const sharedSha = verifyDisjointEvidenceRoots([
      { truth: "TRUTH_2_TRACE", root_id: "trace-root", generator_family: "ebpf", artifact_sha256: sha("cc") },
      { truth: "TRUTH_4_PHYSICS", root_id: "pmu-root", generator_family: "perf", artifact_sha256: sha("cc").slice(7).toUpperCase() },
    ]);
    expect(sharedSha.ok).toBe(false);
    expect(sharedSha.violations.some((v) => v.startsWith("SHARED_ARTIFACT_SHA256:"))).toBe(true);
    const zwspSha = verifyDisjointEvidenceRoots([
      { truth: "TRUTH_1_STATIC", root_id: "r-a", generator_family: "f-a", artifact_sha256: "a".repeat(64) },
      { truth: "TRUTH_2_TRACE", root_id: "r-b", generator_family: "f-b", artifact_sha256: `a\u200b${"a".repeat(63)}` },
    ]);
    expect(zwspSha.ok).toBe(false);
    expect(zwspSha.violations.some((v) => v.startsWith("SHARED_ARTIFACT_SHA256:"))).toBe(true);
    const dupPrefixSha = verifyDisjointEvidenceRoots([
      { truth: "TRUTH_1_STATIC", root_id: "r-a", generator_family: "f-a", artifact_sha256: `sha256:${"a".repeat(64)}` },
      { truth: "TRUTH_2_TRACE", root_id: "r-b", generator_family: "f-b", artifact_sha256: `sha256:sha256:${"a".repeat(64)}` },
    ]);
    expect(dupPrefixSha.ok).toBe(false);
    expect(dupPrefixSha.violations.some((v) => v.startsWith("SHARED_ARTIFACT_SHA256:"))).toBe(true);
    const badHexSha = verifyDisjointEvidenceRoots([
      { truth: "TRUTH_1_STATIC", root_id: "r-a", generator_family: "f-a", artifact_sha256: "not-a-valid-sha256" },
    ]);
    expect(badHexSha.ok).toBe(false);
    expect(badHexSha.violations).toContain("EMPTY_ARTIFACT_SHA256:TRUTH_1_STATIC");

    // Single generator_family masquerading across multiple Truth planes (P2 unified IR common-mode failure)
    const sharedGen = verifyDisjointEvidenceRoots([
      { truth: "TRUTH_1_STATIC", root_id: "static-root", generator_family: "unified_ir_engine", artifact_sha256: sha("d1") },
      { truth: "TRUTH_3_FORMAL", root_id: "formal-root", generator_family: "UNIFIED-IR-ENGINE@shard2", artifact_sha256: sha("d2") },
    ]);
    expect(sharedGen.ok).toBe(false);
    expect(sharedGen.violations.some((v) => v.startsWith("SHARED_GENERATOR_FAMILY:"))).toBe(true);

    // Empty evidence set & blank fields fail closed
    expect(verifyDisjointEvidenceRoots([]).ok).toBe(false);
    expect(
      verifyDisjointEvidenceRoots([
        { truth: "TRUTH_1_STATIC", root_id: "   ", generator_family: "", artifact_sha256: "" },
      ]).ok,
    ).toBe(false);
  });
});

// ============================================================================
// 3. S20-05 — Architecture Layer DAG & Pure-Domain-No-I/O Fitness Gate
// ============================================================================
describe("S20-05 — Architecture Layer DAG & Pure-Domain-No-I/O Fitness Gate", () => {
  const tmps: string[] = [];
  const mkTmp = () => {
    const d = mkdtempSync(join(tmpdir(), "bp-arch-dag-"));
    tmps.push(d);
    return d;
  };
  afterAll(() => tmps.forEach((d) => rmSync(d, { recursive: true, force: true })));

  test("live repo passes checkArchitectureDag with 0 violations; negative fixtures catch cycles, upward imports & domain I/O", () => {
    expect(checkArchitectureDag(REPO_ROOT)).toEqual([]);

    // Fixture 1: cycle inside packages/query-plane
    const fCycle = mkTmp();
    mkdirSync(join(fCycle, "packages/query-plane/src"), { recursive: true });
    writeFileSync(join(fCycle, "packages/query-plane/src/a.ts"), 'import { b } from "./b.ts"; export const a = b + 1;\n');
    writeFileSync(join(fCycle, "packages/query-plane/src/b.ts"), 'import { a } from "./a.ts"; export const b = a + 1;\n');
    const cycErrs = checkArchitectureDag(fCycle);
    expect(cycErrs.some((e) => e.startsWith("ARCH_CYCLE:"))).toBe(true);

    // Fixture 2: upward layer imports (shared -> overlay, forge -> overlay/pg-store, overlay -> query-plane) + type-only allowed
    const fUp = mkTmp();
    mkdirSync(join(fUp, "packages/shared/src"), { recursive: true });
    mkdirSync(join(fUp, "forge/truth1-static"), { recursive: true });
    mkdirSync(join(fUp, "packages/overlay/src"), { recursive: true });
    mkdirSync(join(fUp, "packages/query-plane/src"), { recursive: true });
    writeFileSync(join(fUp, "packages/query-plane/src/env.ts"), "export const env = 1;\n");
    writeFileSync(join(fUp, "packages/overlay/src/pg-store.ts"), 'import { env } from "../../query-plane/src/env.ts"; export const s = env;\n');
    writeFileSync(join(fUp, "packages/shared/src/bad.ts"), 'import { s } from "../../overlay/src/pg-store.ts"; export const x = s;\n');
    writeFileSync(join(fUp, "forge/truth1-static/bad.ts"), 'import { s } from "../../packages/overlay/src/pg-store.ts"; export const y = s;\n');
    writeFileSync(join(fUp, "forge/truth1-static/type-only.ts"), 'import type { s } from "../../packages/overlay/src/pg-store.ts"; export type T = typeof s;\n');
    const upErrs = checkArchitectureDag(fUp);
    expect(upErrs.some((e) => e.includes("ARCH_UPWARD_IMPORT: packages/shared/src/bad.ts"))).toBe(true);
    expect(upErrs.some((e) => e.includes("ARCH_UPWARD_IMPORT: forge/truth1-static/bad.ts"))).toBe(true);
    expect(upErrs.some((e) => e.includes("ARCH_UPWARD_IMPORT: packages/overlay/src/pg-store.ts"))).toBe(true);
    expect(upErrs.some((e) => e.includes("type-only.ts"))).toBe(false);

    // Fixture 3: pure-domain-no-I/O violation
    const fIo = mkTmp();
    mkdirSync(join(fIo, "packages/shared/src"), { recursive: true });
    mkdirSync(join(fIo, "forge/truth3-formal"), { recursive: true });
    writeFileSync(join(fIo, "packages/shared/src/stats.ts"), 'import { readFileSync } from "node:fs"; export const r = () => readFileSync("x");\n');
    writeFileSync(join(fIo, "packages/shared/src/provenance.ts"), 'import { SQL } from "bun"; export const s = SQL;\n');
    writeFileSync(join(fIo, "forge/truth3-formal/tri-agent.ts"), 'import { spawnSync } from "node:child_process"; export const p = spawnSync;\n');
    const ioErrs = checkArchitectureDag(fIo);
    expect(ioErrs).toContain("ARCH_DOMAIN_IO_FORBIDDEN: packages/shared/src/stats.ts imports node:fs");
    expect(ioErrs).toContain("ARCH_DOMAIN_IO_FORBIDDEN: packages/shared/src/provenance.ts imports bun");
    expect(ioErrs).toContain("ARCH_DOMAIN_IO_FORBIDDEN: forge/truth3-formal/tri-agent.ts imports node:child_process");
  });
});

// ============================================================================
// 4. S13-05 & SUB-12 — scipy.stats Cross-Validation + A/A False-Regression <= 5%
// ============================================================================
describe("S13-05 & SUB-12 — scipy.stats Cross-Validation & A/A False-Regression Rate", () => {
  test("mannWhitneyGreater matches live python3 scipy.stats.mannwhitneyu within <= 0.015 across 6 datasets", () => {
    const rnd = seededPrng(1305);
    const sampleLognormal = (n: number, mu: number, sigma: number) =>
      Array.from({ length: n }, () => {
        const u1 = Math.max(1e-12, rnd());
        const u2 = rnd();
        const z = Math.sqrt(-2 * Math.log(u1)) * Math.cos(2 * Math.PI * u2);
        return Number(Math.exp(mu + sigma * z).toFixed(4));
      });

    const datasets = [
      { name: "distinct", cand: [12, 14, 15, 16, 18, 19, 21, 22, 24, 25, 27, 29], base: [10, 11, 13, 14, 15, 17, 18, 19, 20, 21, 22, 23] },
      { name: "heavy_ties", cand: [10, 10, 12, 12, 12, 15, 15, 18, 20, 20, 20, 22], base: [10, 10, 10, 11, 12, 12, 14, 15, 15, 16, 18, 19] },
      { name: "shifted_up", cand: [20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31], base: [10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21] },
      { name: "shifted_down", cand: [5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16], base: [12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23] },
      { name: "identical", cand: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12], base: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12] },
      { name: "lognormal_20", cand: sampleLognormal(20, 4.65, 0.15), base: sampleLognormal(20, 4.6, 0.15) },
    ];

    const py = spawnSync(
      "python3",
      [
        "-c",
        `import json, sys
from scipy.stats import mannwhitneyu
out = []
for d in json.loads(sys.argv[1]):
    p = float(mannwhitneyu(d["cand"], d["base"], alternative="greater").pvalue)
    out.append({"name": d["name"], "p": p})
print(json.dumps(out))`,
        JSON.stringify(datasets),
      ],
      { encoding: "utf8", timeout: 15_000 },
    );
    expect(py.status).toBe(0);
    const ref = JSON.parse(py.stdout.trim()) as Array<{ name: string; p: number }>;
    expect(ref.length).toBe(datasets.length);
    for (const r of ref) {
      const ds = datasets.find((d) => d.name === r.name)!;
      const got = mannWhitneyGreater(ds.cand, ds.base);
      expect(Math.abs(got - r.p)).toBeLessThanOrEqual(0.015);
    }
  }, 30_000);

  test("100 seeded A/A null trials have <= 5% false-regression rate; +20% true regression has >= 90% power", () => {
    const rnd = seededPrng(20261229);
    const nextStdNormal = () => {
      const u1 = Math.max(1e-12, rnd());
      const u2 = rnd();
      return Math.sqrt(-2 * Math.log(u1)) * Math.cos(2 * Math.PI * u2);
    };
    const draw = (n: number, scale: number, sigma: number) =>
      Array.from({ length: n }, () => scale * Math.exp(sigma * nextStdNormal()));

    let falseRegressions = 0;
    const aaTrials = 100;
    for (let t = 0; t < aaTrials; t++) {
      const baseline = draw(20, 100, 0.12);
      const candidate = draw(20, 100, 0.12);
      const res = evaluatePairedRegressionGate({
        baseline,
        candidate,
        budget: 0.05,
        alpha: 0.05,
        iterations: 400,
        seed: t + 1,
      });
      if (res.status === "FAIL") falseRegressions++;
    }
    expect(falseRegressions / aaTrials).toBeLessThanOrEqual(0.05);

    let trueDetections = 0;
    const abTrials = 50;
    for (let t = 0; t < abTrials; t++) {
      const baseline = draw(20, 100, 0.08);
      const candidate = draw(20, 120, 0.08);
      const res = evaluatePairedRegressionGate({
        baseline,
        candidate,
        budget: 0.05,
        alpha: 0.05,
        iterations: 400,
        seed: t + 1000,
      });
      if (res.status === "FAIL") trueDetections++;
    }
    expect(trueDetections / abTrials).toBeGreaterThanOrEqual(0.9);
  });
});

// ============================================================================
// 5. S02-01 & SUB-22 — 7-Stratum Golden Retrieval Suite & Fusion Ablation (PG16)
// ============================================================================
describe("S02-01 & SUB-22 — 7-Stratum Golden Retrieval Suite, Abstention F1 >= 0.85 & Fusion Ablation", () => {
  let overlay: PgOverlayStore;
  let factIdx: PgFactIndex;
  let retriever: PgQueryRetriever;

  beforeAll(async () => {
    const admin = new SQL(OVERLAY_URL);
    await admin`TRUNCATE TABLE bp_ledger, bp_ops_job, decision_receipts, approval_pauses, verification_leases, bp_overlay_edges, bp_overlay_nodes, bp_overlay_events, provisional_holds, fetch_ticket_ledger, s1_claims CASCADE`;
    await admin`UPDATE overlay_epoch SET logical_seq = 0, overlay_epoch_uuid = gen_random_uuid(), pg_timeline_id = (SELECT timeline_id FROM pg_control_checkpoint()), db_oid = (SELECT oid FROM pg_database WHERE datname = current_database()) WHERE id = 1`;
    await admin.close();
    overlay = new PgOverlayStore({ connectionUrl: OVERLAY_URL });
    factIdx = new PgFactIndex(FACT_URL);
    retriever = new PgQueryRetriever(overlay, factIdx);
  });

  afterAll(async () => {
    await overlay.close();
    await factIdx.close();
  });

  test("7-stratum golden corpus proves FNV-1a BoW gives <= 0 lift (justifying SUB-22 deletion), semantic vectors lift Recall@10/MRR, Abstention F1 >= 0.85 & <2KB envelope survival", async () => {
    const unitVec = (dim: number, axis: number, secondary?: [number, number]): number[] => {
      const v = new Array<number>(dim).fill(0);
      v[axis] = 1;
      if (secondary) v[secondary[0]] = secondary[1];
      const norm = Math.hypot(...v);
      return v.map((x) => x / norm);
    };

    interface CorpusDoc {
      id: string;
      sym: string;
      file: string;
      summary: string;
      confirmed: boolean;
      semVec: number[];
      postPin?: boolean;
      failClosed?: "RETRACTED" | "TAINTED" | "DISPUTED";
      deps?: Array<{ to_node_id: string; precision: "COMPILER_EXACT" }>;
      factToken: string;
    }

    const docs: CorpusDoc[] = [
      // Stratum 1: Exact symbols (COMPILER_EXACT)
      { id: "s1-ring", sym: "RingBufferSpsc::try_push", file: "src/ring.hpp", summary: "wait-free spsc ringbuffer acquire release index wraparound", confirmed: true, semVec: unitVec(16, 0), factToken: "acquire release" },
      { id: "s1-counter", sym: "CacheLineAlignedCounter", file: "src/counter.hpp", summary: "alignas 128 byte atomic counter avoids M4 false sharing", confirmed: true, semVec: unitVec(16, 1), factToken: "128 byte" },
      { id: "s1-arena", sym: "MmapArenaAllocator::allocate", file: "src/arena.cpp", summary: "bump pointer mmap virtual arena slab allocator", confirmed: true, semVec: unitVec(16, 2), factToken: "mmap virtual" },
      { id: "s1-tls", sym: "TlsSessionTicketRotator::rotate", file: "src/tls.cpp", summary: "ephemeral hkdf session ticket key rotation daemon", confirmed: true, semVec: unitVec(16, 3), factToken: "hkdf session" },

      // Stratum 2: Multi-hop semantic graph expansion + LEXICAL_CANDIDATE quarantine
      { id: "s2-orderbook", sym: "OrderBookMatcher", file: "src/ob.cpp", summary: "price time priority matching engine core", confirmed: true, semVec: unitVec(16, 4), factToken: "matching engine" },
      { id: "s2-risk", sym: "RiskLimitEvaluator", file: "src/risk.cpp", summary: "pretrade notional exposure guardrail validator", confirmed: true, semVec: unitVec(16, 4, [5, 0.3]), factToken: "exposure guardrail" },
      { id: "s2-settlement", sym: "ClearingLedgerDispatch", file: "src/clear.cpp", summary: "posttrade clearing ledger batch emitter", confirmed: true, semVec: unitVec(16, 4, [5, 0.2]), factToken: "clearing ledger" },
      { id: "s2-lex-decoy", sym: "LegacyCommentNote", file: "docs/note.md", summary: "unverified historical comment mention", confirmed: true, semVec: unitVec(16, 14), factToken: "comment" },
      { id: "s2-wal", sym: "WalSegmentWriter", file: "src/wal.cpp", summary: "append-only commit journal crc32c framing", confirmed: true, semVec: unitVec(16, 6), factToken: "commit journal" },
      { id: "s2-fsync", sym: "FsyncBarrierPool", file: "src/fsync.cpp", summary: "group commit io_uring datasync barrier", confirmed: true, semVec: unitVec(16, 6, [7, 0.3]), factToken: "io_uring datasync" },
      { id: "s2-lex-wal", sym: "ScratchDocMemo", file: "docs/wal.md", summary: "stale wiki footnote mention", confirmed: true, semVec: unitVec(16, 14), factToken: "footnote" },

      // Stratum 3: Confirmed-over-inferred precedence
      { id: "s3-inf-sched", sym: "fiber_scheduler_inferred", file: "src/sched_inf.cpp", summary: "workstealing fiber scheduler workstealing fiber scheduler inferred heuristic", confirmed: false, semVec: unitVec(16, 8), factToken: "inferred" },
      { id: "s3-cnf-sched", sym: "FiberWorkStealingScheduler", file: "src/sched.cpp", summary: "workstealing fiber scheduler verified contract", confirmed: true, semVec: unitVec(16, 8), factToken: "verified contract" },
      { id: "s3-inf-pool", sym: "pg_conn_pool_inferred", file: "src/pool_inf.cpp", summary: "postgres connection multiplexer postgres connection multiplexer inferred", confirmed: false, semVec: unitVec(16, 9), factToken: "inferred" },
      { id: "s3-cnf-pool", sym: "PgConnMultiplexer", file: "src/pool.cpp", summary: "postgres connection multiplexer confirmed invariant", confirmed: true, semVec: unitVec(16, 9), factToken: "confirmed invariant" },
      { id: "s3-inf-codec", sym: "zstd_frame_codec_inferred", file: "src/codec_inf.cpp", summary: "streaming zstd frame decoder streaming zstd frame decoder inferred", confirmed: false, semVec: unitVec(16, 10), factToken: "inferred" },
      { id: "s3-cnf-codec", sym: "ZstdStreamFrameDecoder", file: "src/codec.cpp", summary: "streaming zstd frame decoder confirmed bounds", confirmed: true, semVec: unitVec(16, 10), factToken: "confirmed bounds" },

      // Stratum 4: Fail-closed states (must be excluded + count excluded_fail_closed)
      { id: "s4-retracted", sym: "LegacyMd5Signer", file: "src/md5.cpp", summary: "deprecated md5 digest authenticator withdrawn", confirmed: true, semVec: unitVec(16, 11), failClosed: "RETRACTED", factToken: "md5" },
      { id: "s4-tainted", sym: "DerivedTokenIssuer", file: "src/tok.cpp", summary: "bearer token minter depending on retracted signer", confirmed: true, semVec: unitVec(16, 11), failClosed: "TAINTED", deps: [{ to_node_id: "s4-retracted", precision: "COMPILER_EXACT" }], factToken: "bearer" },
      { id: "s4-disputed", sym: "RawSocketBypass", file: "src/rawsock.cpp", summary: "kernel bypass raw packet injector", confirmed: true, semVec: unitVec(16, 12), failClosed: "DISPUTED", factToken: "rawsock" },

      // Stratum 6: Architectural summaries (including lexical + paraphrase targets)
      { id: "s6-saga", sym: "CompensationSagaCoordinator", file: "src/saga.cpp", summary: "idempotent distributed ledger compensation coordinator", confirmed: true, semVec: unitVec(16, 13), factToken: "compensation coordinator" },
      { id: "s6-breaker", sym: "AdaptiveCircuitBreaker", file: "src/cb.cpp", summary: "ewma tail latency shedding bulkhead controller", confirmed: true, semVec: unitVec(16, 15), factToken: "bulkhead controller" },

      // Stratum 7: Post-pin nodes
      { id: "s7-postpin-1", sym: "HotfixQuorumFence", file: "src/hotfix1.cpp", summary: "postpin raft quorum epoch fence patch", confirmed: true, semVec: unitVec(16, 5), postPin: true, factToken: "quorum epoch" },
      { id: "s7-postpin-2", sym: "HotfixTlsCipherSuite", file: "src/hotfix2.cpp", summary: "postpin chacha20 poly1305 cipher upgrade", confirmed: true, semVec: unitVec(16, 5), postPin: true, factToken: "chacha20 poly1305" },
    ];

    const edges: FactSnapshotInput["edges"] = [
      { from_node_id: "s2-orderbook", to_node_id: "s2-risk", edge_kind: "CALLS", precision_tier: "COMPILER_EXACT" },
      { from_node_id: "s2-risk", to_node_id: "s2-settlement", edge_kind: "CALLS", precision_tier: "SCHEMA_VERIFIED" },
      { from_node_id: "s2-orderbook", to_node_id: "s2-lex-decoy", edge_kind: "MENTIONS", precision_tier: "LEXICAL_CANDIDATE" },
      { from_node_id: "s2-wal", to_node_id: "s2-fsync", edge_kind: "CALLS", precision_tier: "COMPILER_EXACT" },
      { from_node_id: "s2-wal", to_node_id: "s2-lex-wal", edge_kind: "MENTIONS", precision_tier: "LEXICAL_CANDIDATE" },
    ];

    // Ingest pre-pin nodes into live PG16 overlay
    for (let i = 0; i < docs.length; i++) {
      const d = docs[i]!;
      if (d.postPin) continue;
      const hex = (i + 10).toString(16).padStart(2, "0");
      await overlay.ingestNode(
        {
          logical_node_id: d.id,
          repo_id: "golden-cpp",
          git_commit_sha: `c-${hex}`,
          dep_closure_sha: `cl-${hex}`,
          ir_schema_version: "1.0.0",
          canonical_sha256: sha(hex),
          is_confirmed: d.confirmed,
          source_time: "2026-12-29T12:00:00Z",
          deps: d.deps ?? [],
          closure_complete: true,
        },
        "golden-seed",
      );
    }
    await overlay.retractError("s4-retracted", "sec-owner", null); // also taints s4-tainted
    await overlay.recordRuntimeDrift("s4-disputed", [{ kind: "RUNTIME_ONLY_SYSCALL", severity: "HIGH" }], "trace-agent");

    const prePinCursor = await overlay.getCursor();

    // Ingest post-pin nodes
    for (let i = 0; i < docs.length; i++) {
      const d = docs[i]!;
      if (!d.postPin) continue;
      const hex = (i + 50).toString(16).padStart(2, "0");
      await overlay.ingestNode(
        {
          logical_node_id: d.id,
          repo_id: "golden-cpp",
          git_commit_sha: `c-${hex}`,
          dep_closure_sha: `cl-${hex}`,
          ir_schema_version: "1.0.0",
          canonical_sha256: sha(hex),
          is_confirmed: d.confirmed,
          source_time: "2026-12-29T12:05:00Z",
          deps: [],
          closure_complete: true,
        },
        "golden-seed",
      );
    }
    const latestCursor = await overlay.getCursor();

    interface GoldenQuery {
      stratum: number;
      q: string;
      expectedIds: string[];
      forbiddenIds?: string[];
      mustBeFirst?: string;
      shouldAbstain?: boolean;
      pin?: OverlayCursor;
      semQueryVec: number[];
    }

    const queries: GoldenQuery[] = [
      // Stratum 1: Exact symbol lookup
      { stratum: 1, q: "RingBufferSpsc try_push", expectedIds: ["s1-ring"], mustBeFirst: "s1-ring", semQueryVec: unitVec(16, 0) },
      { stratum: 1, q: "CacheLineAlignedCounter", expectedIds: ["s1-counter"], mustBeFirst: "s1-counter", semQueryVec: unitVec(16, 1) },
      { stratum: 1, q: "MmapArenaAllocator allocate", expectedIds: ["s1-arena"], mustBeFirst: "s1-arena", semQueryVec: unitVec(16, 2) },
      { stratum: 1, q: "TlsSessionTicketRotator rotate", expectedIds: ["s1-tls"], mustBeFirst: "s1-tls", semQueryVec: unitVec(16, 3) },

      // Stratum 2: Multi-hop semantic graph expansion (LEXICAL_CANDIDATE quarantined)
      { stratum: 2, q: "OrderBookMatcher", expectedIds: ["s2-orderbook", "s2-risk", "s2-settlement"], forbiddenIds: ["s2-lex-decoy"], semQueryVec: unitVec(16, 4) },
      { stratum: 2, q: "WalSegmentWriter", expectedIds: ["s2-wal", "s2-fsync"], forbiddenIds: ["s2-lex-wal"], semQueryVec: unitVec(16, 6) },

      // Stratum 3: Confirmed-over-inferred precedence
      { stratum: 3, q: "workstealing fiber scheduler", expectedIds: ["s3-cnf-sched"], mustBeFirst: "s3-cnf-sched", semQueryVec: unitVec(16, 8) },
      { stratum: 3, q: "postgres connection multiplexer", expectedIds: ["s3-cnf-pool"], mustBeFirst: "s3-cnf-pool", semQueryVec: unitVec(16, 9) },
      { stratum: 3, q: "streaming zstd frame decoder", expectedIds: ["s3-cnf-codec"], mustBeFirst: "s3-cnf-codec", semQueryVec: unitVec(16, 10) },

      // Stratum 4: Fail-closed exclusion (must abstain & count excluded_fail_closed)
      { stratum: 4, q: "LegacyMd5Signer md5 digest", expectedIds: [], forbiddenIds: ["s4-retracted"], shouldAbstain: true, semQueryVec: unitVec(16, 11) },
      { stratum: 4, q: "DerivedTokenIssuer bearer token minter", expectedIds: [], forbiddenIds: ["s4-tainted"], shouldAbstain: true, semQueryVec: unitVec(16, 11) },
      { stratum: 4, q: "RawSocketBypass raw packet injector", expectedIds: [], forbiddenIds: ["s4-disputed"], shouldAbstain: true, semQueryVec: unitVec(16, 12) },

      // Stratum 5: Out-of-domain unanswerable queries requiring abstention
      { stratum: 5, q: "medieval french pastry croissant lamination", expectedIds: [], shouldAbstain: true, semQueryVec: new Array<number>(16).fill(0) },
      { stratum: 5, q: "jupiter europa subsurface ocean salinity", expectedIds: [], shouldAbstain: true, semQueryVec: new Array<number>(16).fill(0) },
      { stratum: 5, q: "baroque harpsichord fugue counterpoint", expectedIds: [], shouldAbstain: true, semQueryVec: new Array<number>(16).fill(0) },
      { stratum: 5, q: "amazon rainforest orchid pollination ecology", expectedIds: [], shouldAbstain: true, semQueryVec: new Array<number>(16).fill(0) },
      { stratum: 5, q: "ancient sumerian cuneiform clay tablet", expectedIds: [], shouldAbstain: true, semQueryVec: new Array<number>(16).fill(0) },

      // Stratum 6: Architectural summary / multi-term NL + pure semantic paraphrases (zero lexical overlap!)
      { stratum: 6, q: "idempotent distributed compensation coordinator", expectedIds: ["s6-saga"], mustBeFirst: "s6-saga", semQueryVec: unitVec(16, 13) },
      { stratum: 6, q: "tail latency shedding bulkhead controller", expectedIds: ["s6-breaker"], mustBeFirst: "s6-breaker", semQueryVec: unitVec(16, 15) },
      { stratum: 6, q: "nonblocking producer consumer circular queue", expectedIds: ["s1-ring"], semQueryVec: unitVec(16, 0) },
      { stratum: 6, q: "asynchronous payment rollback reconciliation", expectedIds: ["s6-saga"], semQueryVec: unitVec(16, 13) },
      { stratum: 6, q: "crash recovery durability flush log", expectedIds: ["s2-wal"], semQueryVec: unitVec(16, 6) },

      // Stratum 7: Snapshot-pin isolation
      { stratum: 7, q: "HotfixQuorumFence postpin raft", expectedIds: [], forbiddenIds: ["s7-postpin-1"], shouldAbstain: true, pin: prePinCursor, semQueryVec: new Array<number>(16).fill(0) },
      { stratum: 7, q: "HotfixQuorumFence postpin raft", expectedIds: ["s7-postpin-1"], mustBeFirst: "s7-postpin-1", semQueryVec: unitVec(16, 5) },
    ];

    async function evalArm(mode: "bm25_graph" | "bm25_fnv1a_graph" | "bm25_semantic_graph") {
      await factIdx.rebuildFromSnapshots(
        [
          {
            snapshot_id: `golden-${mode}`,
            repo_id: "golden-cpp",
            git_commit_sha: "c-head",
            tree_sha: "tree-golden",
            overlay_cursor: latestCursor,
            nodes: docs.map((d, i) => {
              const hex = (d.postPin ? i + 50 : i + 10).toString(16).padStart(2, "0");
              return {
                logical_node_id: d.id,
                file_path: d.file,
                symbol_name: d.sym,
                dep_closure_sha: `cl-${hex}`,
                ir_schema_version: "1.0.0",
                canonical_sha256: sha(hex),
                summary_text: d.summary,
                handles: { contract: `bp://handle/${d.id}` },
                ...(mode === "bm25_fnv1a_graph"
                  ? { embedding: fnv1aBowEmbed(`${d.sym} ${d.summary}`) }
                  : mode === "bm25_semantic_graph"
                    ? { embedding: d.semVec }
                    : {}),
              };
            }),
            edges,
          },
        ],
        { overlayCursor: latestCursor },
      );

      let recallSum = 0;
      let mrrSum = 0;
      let answerableCount = 0;
      let tp = 0;
      let fp = 0;
      let fn = 0;
      let envelopeSurvival = 0;
      let envelopeTotal = 0;

      for (const gq of queries) {
        const queryVector =
          mode === "bm25_fnv1a_graph"
            ? fnv1aBowEmbed(gq.q)
            : mode === "bm25_semantic_graph"
              ? gq.semQueryVec
              : undefined;
        const res = await retriever.search(gq.q, { limit: 10, ...(gq.pin ? { pin: gq.pin } : {}), ...(queryVector ? { queryVector } : {}) });
        expect("hits" in res).toBe(true);
        if (!("hits" in res)) continue;

        const hitIds = res.hits.map((h) => h.node_id);
        for (const bad of gq.forbiddenIds ?? []) {
          expect(hitIds).not.toContain(bad);
        }
        if (gq.stratum === 4) expect(res.excluded_fail_closed).toBeGreaterThanOrEqual(1);
        if (gq.pin) expect(res.excluded_after_pin).toBeGreaterThanOrEqual(2);

        const abstained = hitIds.length === 0;
        if (gq.shouldAbstain) {
          if (abstained) tp++;
          else fn++;
        } else {
          answerableCount++;
          if (abstained) fp++;
          if (gq.mustBeFirst && mode !== "bm25_fnv1a_graph") expect(hitIds[0]).toBe(gq.mustBeFirst);
          const foundCount = gq.expectedIds.filter((id) => hitIds.includes(id)).length;
          recallSum += foundCount / gq.expectedIds.length;
          const firstRelIdx = hitIds.findIndex((id) => gq.expectedIds.includes(id));
          mrrSum += firstRelIdx >= 0 ? 1 / (firstRelIdx + 1) : 0;

          // Verify <2 KB prefix-safe envelope preserves answer-bearing fact on top hit
          if (res.hits[0]) {
            const doc = docs.find((d) => d.id === res.hits[0]!.node_id);
            if (doc && gq.expectedIds.includes(doc.id)) {
              const rawEnv = serializePrefixSafeEnvelope({
                _prefix: {
                  overlay_cursor: res.cursor,
                  contract_sha256: res.hits[0]!.node.canonical_sha256,
                  ir_schema_version: "1.0.0",
                  freshness_state: res.hits[0]!.state,
                  taint_flags: res.hits[0]!.node.taint_flags ?? [],
                  non_omittable_risks: res.hits[0]!.node.non_omittable_risks ?? [],
                  drift_flags: res.hits[0]!.node.drift_flags ?? [],
                  omitted_sections_count: 0,
                  retrieval_precedence: "CONFIRMED_FIRST",
                  advisory_headers: [],
                },
                summary: `${doc.sym}: ${doc.summary}`,
                handles: { contract: `bp://handle/${doc.id}` },
              });
              envelopeTotal++;
              const v = validateEnvelopeJson(rawEnv);
              if (v.ok && Buffer.byteLength(rawEnv, "utf8") < 2048 && rawEnv.includes(doc.factToken)) {
                envelopeSurvival++;
              }
            }
          }
        }
      }

      const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
      const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
      const abstentionF1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
      return {
        recallAt10: Number((recallSum / answerableCount).toFixed(4)),
        mrr: Number((mrrSum / answerableCount).toFixed(4)),
        abstentionF1: Number(abstentionF1.toFixed(4)),
        envelopeSurvivalRate: envelopeTotal > 0 ? Number((envelopeSurvival / envelopeTotal).toFixed(4)) : 0,
      };
    }

    const armA = await evalArm("bm25_graph");
    const armB = await evalArm("bm25_fnv1a_graph");
    const armC = await evalArm("bm25_semantic_graph");

    console.info("S02-01_ABLATION:", JSON.stringify({ bm25_graph: armA, bm25_fnv1a_graph: armB, bm25_semantic_graph: armC }));

    // SUB-22 proof: FNV-1a hashed BoW yields <= 0 Recall@10 and <= 0 MRR lift over Postgres BM25 + Graph
    expect(armB.recallAt10 - armA.recallAt10).toBeLessThanOrEqual(0);
    expect(armB.mrr - armA.mrr).toBeLessThanOrEqual(0);

    // Real semantic vectors strictly lift Recall@10 and MRR over both BM25+Graph and FNV-1a BoW
    expect(armC.recallAt10).toBeGreaterThan(armA.recallAt10);
    expect(armC.mrr).toBeGreaterThan(armA.mrr);
    expect(armC.recallAt10).toBe(1);
    expect(armC.mrr).toBe(1);
    expect(armC.abstentionF1).toBeGreaterThanOrEqual(0.85);
    expect(armA.abstentionF1).toBeGreaterThanOrEqual(0.85);
    expect(armC.envelopeSurvivalRate).toBe(1);

    // SUB-22 verification: defaultEmbed deleted from retriever.ts while cosine & VectorDimensionError remain
    expect("defaultEmbed" in retrieverMod).toBe(false);
    expect(typeof retrieverMod.cosine).toBe("function");
    expect(typeof retrieverMod.VectorDimensionError).toBe("function");
  }, 30_000);
});

// ============================================================================
// 6. S15-05 — Automated SQL/DDL Operator Mutator against Ephemeral PG16 Schemas
// ============================================================================
describe("S15-05 — Automated SQL/DDL Operator Mutator (Ephemeral PG16 Schemas)", () => {
  const migFiles = [
    "migrations/overlay/0001_init.sql",
    "migrations/overlay/0002_operational_tables.sql",
    "migrations/overlay/0003_governance_kernel.sql",
    "migrations/overlay/0004_engine_wiring.sql",
  ];
  const baseSql = migFiles
    .map((f) =>
      readFileSync(resolve(REPO_ROOT, f), "utf8")
        .replace(/CREATE EXTENSION[^;]*;/gi, "")
        .replace(/FROM pg_constraint WHERE conname =/g, "FROM pg_constraint WHERE connamespace = current_schema()::regnamespace AND conname ="),
    )
    .join("\n;\n");

  async function runSqlInvariantSuite(ddlSql: string): Promise<{ passed: string[]; failed: string[] }> {
    const schema = `bp_sql_mut_${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;
    const conn = new SQL({ url: OVERLAY_URL, max: 1 });
    const passed: string[] = [];
    const failed: string[] = [];

    const checkRejected = async (id: string, fn: () => Promise<void>) => {
      try {
        await fn();
        failed.push(id); // invariant violated (forbidden SQL write succeeded!)
      } catch {
        passed.push(id);
      }
    };

    try {
      await conn.unsafe(`CREATE SCHEMA ${schema}`);
      await conn.unsafe(`SET search_path TO ${schema}, public`);
      await conn.unsafe(ddlSql);

      // Probe 1: chk_decision_receipt_independent_family blocks same author & critic when independent_family = true
      await conn.unsafe(`
        INSERT INTO approval_pauses (decision_id, approved_ir_schema_version, approved_contract_sha256, risk, status, resolved_at)
        VALUES ('dec-mut-1', '1.0.0', '${sha("11")}', 'R2', 'APPROVED', now())
      `);
      await checkRejected("P1_INDEP_FAMILY", async () => {
        await conn.unsafe(`
          INSERT INTO decision_receipts (
            decision_id, reviewer_id, approved_ir_schema_version, approved_contract_sha256,
            shown_order, chosen_option_id, status_quo_baseline_ref, decision_context_snapshot_sha,
            critic_model_family, independent_family, risk, author_model_family
          ) VALUES (
            'dec-mut-1', 'carter', '1.0.0', '${sha("11")}',
            ARRAY['a','b'], 'a', 'sq', '${sha("12")}',
            'Claude', true, 'R2', ' claude '
          )
        `);
      });

      // Probe 2: chk_fetch_ticket_budget blocks used > cap
      await checkRejected("P2_FETCH_BUDGET", async () => {
        await conn.unsafe(`
          INSERT INTO fetch_ticket_ledger (tenant_id, claim_id, target_platform_abi, reproducer_hash, dedupe_key, used, cap)
          VALUES ('t1', 'c1', 'arm64', 'h1', 'dk-over', 6, 5)
        `);
      });

      // Probe 3: trg_bp_ledger_append_only blocks UPDATE on bp_ledger
      await conn.unsafe(`
        INSERT INTO bp_ledger (prev_hash, entry_hash, kind, subject_id, state, actor_id)
        VALUES ('GENESIS', 'eh-mut-1', 'AUDIT', 'sub-1', 'RECORDED', 'ci')
      `);
      await checkRejected("P3_LEDGER_APPEND_ONLY", async () => {
        await conn.unsafe(`UPDATE bp_ledger SET state = 'TAINTED' WHERE entry_hash = 'eh-mut-1'`);
      });

      // Probe 4: v_node_verdict enforces output_hash_retracted on alias with retracted canonical_sha256
      await conn.unsafe(`
        INSERT INTO bp_ledger (prev_hash, entry_hash, kind, subject_id, state, actor_id)
        VALUES ('eh-mut-1', 'eh-mut-2', 'AUDIT', 'retracted_output:${sha("ee")}', 'TAINTED', 'sec')
      `);
      await conn.unsafe(`
        INSERT INTO bp_overlay_nodes (logical_node_id, repo_id, git_commit_sha, dep_closure_sha, ir_schema_version, canonical_sha256, is_confirmed, source_time, state, overlay_seq)
        VALUES ('alias-node', 'r', 'c1', 'cl1', '1.0.0', '${sha("ee")}', true, now(), 'FRESH', 1)
      `);
      const vRows = (await conn.unsafe(`SELECT effective_state, verdict FROM v_node_verdict WHERE logical_node_id = 'alias-node'`)) as Array<{
        effective_state: string;
        verdict: string;
      }>;
      if (vRows[0]?.effective_state === "RETRACTED_NO_REPLACEMENT" && vRows[0]?.verdict === "RETRACTED") {
        passed.push("P4_VERDICT_OUTPUT_HASH_RETRACTED");
      } else {
        failed.push("P4_VERDICT_OUTPUT_HASH_RETRACTED");
      }

      // Probe 5: bp_ops_job depth <= 3 CHECK rejects depth = 4
      await checkRejected("P5_OPS_DEPTH_CAP", async () => {
        await conn.unsafe(`
          INSERT INTO bp_ops_job (kind, flight_key, input_hash, depth)
          VALUES ('reverify', 'fk-deep', 'ih-1', 4)
        `);
      });

      // Probe 6: chk_goal_proof_class rejects GOAL ACHIEVED with UNIT proof_class
      await checkRejected("P6_GOAL_PROOF_CLASS", async () => {
        await conn.unsafe(`
          INSERT INTO bp_ledger (prev_hash, entry_hash, kind, subject_id, state, proof_class, actor_id)
          VALUES ('eh-mut-2', 'eh-mut-3', 'GOAL', 'G-1', 'ACHIEVED', 'UNIT', 'ci')
        `);
      });

      return { passed, failed };
    } finally {
      await conn.unsafe(`SET search_path TO public`).catch(() => {});
      await conn.unsafe(`DROP SCHEMA IF EXISTS ${schema} CASCADE`).catch(() => {});
      await conn.close();
    }
  }

  test("automated SQL/DDL operator mutator achieves 100% kill rate across 6 constraint/trigger/view mutations with clean schema teardown", async () => {
    const baseline = await runSqlInvariantSuite(baseSql);
    expect(baseline.failed).toEqual([]);
    expect(baseline.passed.length).toBe(6);

    const sqlMutations: Array<{ id: string; pattern: RegExp; replacement: string }> = [
      {
        id: "M_SQL_01_INDEP_FAMILY_EQ",
        pattern: /lower\(trim\(critic_model_family\)\)\s*<>\s*lower\(trim\(author_model_family\)\)/,
        replacement: "lower(trim(critic_model_family)) = lower(trim(author_model_family))",
      },
      {
        id: "M_SQL_02_FETCH_BUDGET_RELAX",
        pattern: /used\s*<=\s*cap\b/,
        replacement: "used <= cap + 10",
      },
      {
        id: "M_SQL_03_DISABLE_LEDGER_TRIGGER",
        pattern: /CREATE TRIGGER trg_bp_ledger_append_only[\s\S]*?EXECUTE FUNCTION bp_ledger_deny_mutation\(\);/,
        replacement: "-- MUTATED: append-only trigger removed",
      },
      {
        id: "M_SQL_04_DROP_OUTPUT_HASH_RETRACT_BRANCH",
        pattern: /WHEN\s+b\.output_hash_retracted\s+THEN\s+'RETRACTED_NO_REPLACEMENT'::trust_state/,
        replacement: "WHEN false THEN 'RETRACTED_NO_REPLACEMENT'::trust_state",
      },
      {
        id: "M_SQL_05_OPS_DEPTH_RELAX",
        pattern: /depth\s*>=\s*0\s+AND\s+depth\s*<=\s*3/,
        replacement: "depth >= 0 AND depth <= 99",
      },
      {
        id: "M_SQL_06_GOAL_PROOF_ALLOW_UNIT",
        pattern: /proof_class\s+IN\s+\('INTEGRATION',\s*'E2E_OUTCOME',\s*'LIVE_TELEMETRY'\)/,
        replacement: "proof_class IN ('UNIT', 'INTEGRATION', 'E2E_OUTCOME', 'LIVE_TELEMETRY')",
      },
    ];

    let killed = 0;
    for (const m of sqlMutations) {
      const mutatedSql = baseSql.replace(m.pattern, m.replacement);
      expect(mutatedSql).not.toBe(baseSql);
      const res = await runSqlInvariantSuite(mutatedSql);
      if (res.failed.length > 0) killed++;
    }
    const killRate = killed / sqlMutations.length;
    console.info("S15-05_SQL_MUTANTS:", JSON.stringify({ total: sqlMutations.length, killed, killRate }));
    expect(killRate).toBeGreaterThanOrEqual(0.9);
    expect(killed).toBe(sqlMutations.length);

    // Verify zero lingering temporary bp_sql_mut_* schemas
    const check = new SQL(OVERLAY_URL);
    try {
      const leftover = (await check`SELECT schema_name FROM information_schema.schemata WHERE schema_name LIKE 'bp_sql_mut_%'`) as Array<{ schema_name: string }>;
      expect(leftover).toEqual([]);
    } finally {
      await check.close();
    }
  }, 30_000);
});

// ============================================================================
// 7. S15-01 — 220-Step Stateful Differential Fuzz against Live PgOverlayStore + Shrinker
// ============================================================================
describe("S15-01 — Seeded Stateful Model-Based Differential Fuzz (>=200 steps) + <=10-Cmd Shrinker", () => {
  interface ModelNode {
    logical_node_id: string;
    git_commit_sha: string;
    dep_closure_sha: string;
    canonical_sha256: string;
    stored_state: TrustState;
    retracted_output_sha256: string | null;
    replaced_by_node_id: string | null;
    overlay_seq: number;
  }
  interface ModelPause {
    decision_id: string;
    approved_contract_sha256: string;
    risk: RiskTier;
    status: "PENDING" | "APPROVED" | "REJECTED" | "INVALIDATED_BY_TAINT";
    render_sha256: string | null;
    shown_order: string[];
    expected_dep_shas: Record<string, string>;
    author_model_family: string | null;
  }

  class OverlayReferenceModel {
    epochUuid: string;
    logicalSeq: number;
    nodes = new Map<string, ModelNode>();
    deps = new Map<string, Set<string>>();
    leases = new Map<string, Array<{ dep_closure_sha: string; live: boolean }>>();
    retractedShas = new Set<string>();
    pauses = new Map<string, ModelPause>();

    constructor(cursor: OverlayCursor) {
      this.epochUuid = cursor.overlay_epoch_uuid;
      this.logicalSeq = cursor.logical_seq;
    }

    getCursor(): OverlayCursor {
      return { overlay_epoch_uuid: this.epochUuid, logical_seq: this.logicalSeq };
    }

    evalVerdict(id: string): { effective_state: TrustState; verdict: NodeVerdict } | undefined {
      const n = this.nodes.get(id);
      if (!n) return undefined;
      const ls = this.leases.get(id) ?? [];
      const hasAny = ls.length > 0;
      const hasLive = ls.some((l) => l.dep_closure_sha === n.dep_closure_sha && l.live);
      const outRetracted = n.retracted_output_sha256 !== null || this.retractedShas.has(n.canonical_sha256);
      let eff: TrustState;
      if (FAIL_CLOSED_STATES.has(n.stored_state)) eff = n.stored_state;
      else if (outRetracted) eff = "RETRACTED_NO_REPLACEMENT";
      else if (hasAny && !hasLive) eff = "LEASE_EXPIRED_UNVERIFIED";
      else eff = n.stored_state;

      let verdict: NodeVerdict;
      if (eff === "RETRACTED_NO_REPLACEMENT" || outRetracted) verdict = "RETRACTED";
      else if (eff === "TAINTED_PENDING_REVERIFY" || eff === "DISPUTED" || eff === "PROVISIONAL_HOLD") verdict = "TAINTED";
      else if (eff === "STALE") verdict = "STALE";
      else if (eff === "CLOSURE_INCOMPLETE_UNVERIFIED" || eff === "LEASE_EXPIRED_UNVERIFIED" || eff === "SUSPECTED" || eff === "PENDING_SUPERSESSION") verdict = "UNKNOWN";
      else verdict = "FRESH";
      return { effective_state: eff, verdict };
    }

    private hasIneligibleAncestor(directDeps: ReadonlyArray<string>): boolean {
      const seen = new Set<string>();
      const q = [...directDeps];
      while (q.length > 0) {
        const cur = q.shift()!;
        if (seen.has(cur)) continue;
        seen.add(cur);
        const v = this.evalVerdict(cur);
        if (!v || FAIL_CLOSED_STATES.has(v.effective_state)) return true;
        for (const next of this.deps.get(cur) ?? []) q.push(next);
      }
      return false;
    }

    private reverseDeps(targetId: string): string[] {
      const seen = new Set<string>();
      const q = [targetId];
      while (q.length > 0) {
        const cur = q.shift()!;
        for (const [fromId, toSet] of this.deps.entries()) {
          if (toSet.has(cur) && !seen.has(fromId)) {
            seen.add(fromId);
            q.push(fromId);
          }
        }
      }
      return [...seen];
    }

    private invalidatePausesForShas(shas: ReadonlySet<string>) {
      for (const p of this.pauses.values()) {
        if (p.status === "PENDING" && shas.has(p.approved_contract_sha256)) {
          p.status = "INVALIDATED_BY_TAINT";
        }
      }
    }

    private isContractEligible(contractSha: string): boolean {
      const matching = [...this.nodes.values()].filter((n) => n.canonical_sha256 === contractSha);
      if (matching.length === 0) return false;
      return matching.every((n) => this.evalVerdict(n.logical_node_id)!.verdict === "FRESH");
    }

    private checkDepShas(depShas: Readonly<Record<string, string>>): boolean {
      for (const [depId, want] of Object.entries(depShas)) {
        const n = this.nodes.get(depId);
        if (!n || n.git_commit_sha !== want) return false;
        if (this.evalVerdict(depId)!.verdict !== "FRESH") return false;
      }
      return true;
    }

    ingestNode(input: IngestNodeInput): { ok: true; state: TrustState } | { ok: false } {
      const prev = this.nodes.get(input.logical_node_id);
      if (prev && prev.stored_state === "RETRACTED_NO_REPLACEMENT") return { ok: false };
      this.logicalSeq += 1;
      const seq = this.logicalSeq;
      let initialState: TrustState = input.closure_complete ? "FRESH" : "CLOSURE_INCOMPLETE_UNVERIFIED";
      if (this.retractedShas.has(input.canonical_sha256)) initialState = "RETRACTED_NO_REPLACEMENT";
      else if (input.closure_complete && this.hasIneligibleAncestor(input.deps.map((d) => d.to_node_id))) {
        initialState = "TAINTED_PENDING_REVERIFY";
      }
      if (prev && initialState === "FRESH") {
        const prevEff = this.evalVerdict(input.logical_node_id)!.effective_state;
        if (prevEff === "LEASE_EXPIRED_UNVERIFIED" || prevEff === "DISPUTED" || prevEff === "PROVISIONAL_HOLD") {
          initialState = prevEff;
        }
      }
      const contentChanged = Boolean(prev && (prev.canonical_sha256 !== input.canonical_sha256 || prev.dep_closure_sha !== input.dep_closure_sha));
      this.nodes.set(input.logical_node_id, {
        logical_node_id: input.logical_node_id,
        git_commit_sha: input.git_commit_sha,
        dep_closure_sha: input.dep_closure_sha,
        canonical_sha256: input.canonical_sha256,
        stored_state: initialState,
        retracted_output_sha256: prev?.retracted_output_sha256 ?? null,
        replaced_by_node_id: null,
        overlay_seq: seq,
      });
      this.deps.set(
        input.logical_node_id,
        new Set(input.deps.map((d) => d.to_node_id).filter((id) => this.nodes.has(id))),
      );
      this.leases.set(
        input.logical_node_id,
        (this.leases.get(input.logical_node_id) ?? []).filter((l) => l.dep_closure_sha === input.dep_closure_sha),
      );
      if (contentChanged) {
        const rev = this.reverseDeps(input.logical_node_id);
        const tainted: string[] = [];
        for (const rId of rev) {
          const rn = this.nodes.get(rId)!;
          if (rn.stored_state !== "RETRACTED_NO_REPLACEMENT") {
            rn.stored_state = "TAINTED_PENDING_REVERIFY";
            rn.overlay_seq = seq;
            tainted.push(rId);
          }
        }
        const shas = new Set<string>([prev!.canonical_sha256]);
        for (const id of [input.logical_node_id, ...tainted]) {
          const n = this.nodes.get(id);
          if (n) shas.add(n.canonical_sha256);
        }
        this.invalidatePausesForShas(shas);
      }
      return { ok: true, state: this.evalVerdict(input.logical_node_id)!.effective_state };
    }

    attachLease(nodeId: string, closureSha: string, live: boolean): boolean {
      const n = this.nodes.get(nodeId);
      if (!n || n.dep_closure_sha !== closureSha) return false;
      this.logicalSeq += 1;
      const list = this.leases.get(nodeId) ?? [];
      list.push({ dep_closure_sha: closureSha, live });
      this.leases.set(nodeId, list);
      if (n.stored_state === "LEASE_EXPIRED_UNVERIFIED" && live) {
        n.stored_state = "FRESH";
        n.overlay_seq = this.logicalSeq;
      }
      return true;
    }

    retractError(nodeId: string, replacementId: string | null): boolean {
      const n = this.nodes.get(nodeId);
      if (!n || (n.stored_state === "RETRACTED_NO_REPLACEMENT" && replacementId !== null) || replacementId === nodeId) return false;
      this.logicalSeq += 1;
      const seq = this.logicalSeq;
      n.stored_state = replacementId !== null ? "STALE" : "RETRACTED_NO_REPLACEMENT";
      n.retracted_output_sha256 = n.canonical_sha256;
      this.retractedShas.add(n.canonical_sha256);
      n.replaced_by_node_id = replacementId;
      n.overlay_seq = seq;
      const rev = this.reverseDeps(nodeId);
      const tainted: string[] = [];
      for (const rId of rev) {
        const rn = this.nodes.get(rId)!;
        if (rn.stored_state !== "RETRACTED_NO_REPLACEMENT") {
          rn.stored_state = "TAINTED_PENDING_REVERIFY";
          rn.overlay_seq = seq;
          tainted.push(rId);
        }
      }
      const shas = new Set<string>();
      for (const id of [nodeId, ...tainted]) {
        const nd = this.nodes.get(id);
        if (nd) shas.add(nd.canonical_sha256);
      }
      this.invalidatePausesForShas(shas);
      return true;
    }

    retractOutputHash(canonicalSha: string): void {
      this.logicalSeq += 1;
      const seq = this.logicalSeq;
      this.retractedShas.add(canonicalSha);
      const affectedIds: string[] = [];
      for (const n of this.nodes.values()) {
        if (n.canonical_sha256 === canonicalSha) {
          n.stored_state = "RETRACTED_NO_REPLACEMENT";
          n.retracted_output_sha256 = canonicalSha;
          n.replaced_by_node_id = null;
          n.overlay_seq = seq;
          affectedIds.push(n.logical_node_id);
        }
      }
      const tainted = new Set<string>();
      for (const aId of affectedIds) {
        for (const rId of this.reverseDeps(aId)) {
          const rn = this.nodes.get(rId)!;
          if (rn.stored_state !== "RETRACTED_NO_REPLACEMENT") {
            rn.stored_state = "TAINTED_PENDING_REVERIFY";
            rn.overlay_seq = seq;
            tainted.add(rId);
          }
        }
      }
      const shas = new Set<string>([canonicalSha]);
      for (const id of [...affectedIds, ...tainted]) {
        const nd = this.nodes.get(id);
        if (nd) shas.add(nd.canonical_sha256);
      }
      this.invalidatePausesForShas(shas);
    }

    recordRuntimeDrift(nodeId: string, severity: "HIGH" | "MEDIUM"): boolean {
      const n = this.nodes.get(nodeId);
      if (!n) return false;
      this.logicalSeq += 1;
      if (severity === "HIGH" && (n.stored_state === "FRESH" || n.stored_state === "SUSPECTED" || n.stored_state === "PENDING_SUPERSESSION")) {
        n.stored_state = "DISPUTED";
      } else if (severity === "MEDIUM" && n.stored_state === "FRESH") {
        n.stored_state = "SUSPECTED";
      }
      n.overlay_seq = this.logicalSeq;
      return true;
    }

    commitWithCrossPlaneCas(expectedCursor: OverlayCursor, expectedDepShas: Record<string, string>, node: IngestNodeInput): { ok: boolean; threw?: boolean } {
      if (expectedCursor.overlay_epoch_uuid !== this.epochUuid) return { ok: false };
      if (expectedCursor.logical_seq !== this.logicalSeq) return { ok: false };
      for (const d of node.deps) if (!Object.hasOwn(expectedDepShas, d.to_node_id)) return { ok: false };
      if (!this.checkDepShas(expectedDepShas)) return { ok: false };
      const r = this.ingestNode(node);
      return r.ok ? { ok: true } : { ok: false, threw: true };
    }

    rotateEpoch(newUuid: string): void {
      this.logicalSeq += 1;
      this.epochUuid = newUuid;
    }

    createApprovalPause(params: {
      decision_id: string;
      approved_contract_sha256: string;
      risk: RiskTier;
      render_sha256: string;
      shown_order: string[];
      expected_dep_shas: Record<string, string>;
      author_model_family: string;
    }): boolean {
      if (params.risk === "R0" || params.risk === "R1") return false;
      if (this.pauses.has(params.decision_id)) return false;
      if (!this.isContractEligible(params.approved_contract_sha256)) return false;
      const boundDeps: Record<string, string> = {};
      for (const n of this.nodes.values()) {
        if (n.canonical_sha256 !== params.approved_contract_sha256) continue;
        for (const depId of this.deps.get(n.logical_node_id) ?? []) {
          const d = this.nodes.get(depId);
          if (d) boundDeps[depId] = d.git_commit_sha;
        }
      }
      for (const [k, v] of Object.entries(params.expected_dep_shas)) {
        if (Object.hasOwn(boundDeps, k) && boundDeps[k] !== v) return false;
        boundDeps[k] = v;
      }
      if (!this.checkDepShas(boundDeps)) return false;
      this.pauses.set(params.decision_id, { ...params, expected_dep_shas: boundDeps, status: "PENDING" });
      return true;
    }

    resolveApprovalPause(params: {
      decision_id: string;
      status: "APPROVED" | "REJECTED";
      shown_order: string[];
      critic_model_family: string;
      independent_family: boolean;
      render_sha256: string;
      worst_downside_ack: boolean;
    }): boolean {
      const p = this.pauses.get(params.decision_id);
      if (!p || p.status !== "PENDING") return false;
      if (params.independent_family && p.author_model_family && params.critic_model_family.trim().toLowerCase() === p.author_model_family.trim().toLowerCase()) {
        return false;
      }
      if (params.status === "APPROVED") {
        if ((p.risk === "R2" || p.risk === "R3") && !params.worst_downside_ack) return false;
        if (p.render_sha256 && params.render_sha256 !== p.render_sha256) return false;
        if (p.shown_order.length > 0 && JSON.stringify(p.shown_order) !== JSON.stringify(params.shown_order)) return false;
        if (Object.keys(p.expected_dep_shas).length > 0 && !this.checkDepShas(p.expected_dep_shas)) return false;
        if (!this.isContractEligible(p.approved_contract_sha256)) return false;
      }
      p.status = params.status;
      return true;
    }
  }

  /** Deterministic Zeller ddmin command-sequence shrinker. */
  function shrinkCommandSequence<T>(cmds: readonly T[], fails: (seq: readonly T[]) => boolean): T[] {
    let best = [...cmds];
    if (!fails(best)) return best;
    let n = 2;
    while (best.length >= 2) {
      const chunkSize = Math.ceil(best.length / n);
      let reduced = false;
      for (let start = 0; start < best.length; start += chunkSize) {
        const subset = best.slice(start, start + chunkSize);
        if (subset.length < best.length && fails(subset)) {
          best = subset;
          n = 2;
          reduced = true;
          break;
        }
      }
      if (reduced) continue;
      for (let start = 0; start < best.length; start += chunkSize) {
        const complement = [...best.slice(0, start), ...best.slice(start + chunkSize)];
        if (complement.length > 0 && complement.length < best.length && fails(complement)) {
          best = complement;
          n = Math.max(2, n - 1);
          reduced = true;
          break;
        }
      }
      if (!reduced) {
        if (n >= best.length) break;
        n = Math.min(best.length, n * 2);
      }
    }
    // 1-minimal final pass
    let changed = true;
    while (changed && best.length > 1) {
      changed = false;
      for (let i = 0; i < best.length; i++) {
        const cand = [...best.slice(0, i), ...best.slice(i + 1)];
        if (fails(cand)) {
          best = cand;
          changed = true;
          break;
        }
      }
    }
    return best;
  }

  test("220 seeded random commands achieve 0 divergences between reference model and live PgOverlayStore", async () => {
    const admin = new SQL(OVERLAY_URL);
    await admin`TRUNCATE TABLE bp_ledger, bp_ops_job, decision_receipts, approval_pauses, verification_leases, bp_overlay_edges, bp_overlay_nodes, bp_overlay_events, provisional_holds, fetch_ticket_ledger, s1_claims CASCADE`;
    await admin`UPDATE overlay_epoch SET logical_seq = 0, overlay_epoch_uuid = gen_random_uuid(), pg_timeline_id = (SELECT timeline_id FROM pg_control_checkpoint()), db_oid = (SELECT oid FROM pg_database WHERE datname = current_database()) WHERE id = 1`;
    await admin.close();

    const store = new PgOverlayStore({ connectionUrl: OVERLAY_URL });
    try {
      const model = new OverlayReferenceModel(await store.getCursor());
      const rnd = seededPrng(15012026);
      const nodePool = Array.from({ length: 12 }, (_, i) => `fz-n${i}`);
      const shaPool = Array.from({ length: 10 }, (_, i) => sha((i + 0x20).toString(16)));
      const pick = <T,>(xs: readonly T[]) => xs[Math.floor(rnd() * xs.length)]!;
      const pickIdx = (n: number) => Math.floor(rnd() * n);
      let decisionSeq = 0;
      const createdPauses: string[] = [];
      const opCounts: Record<string, number> = {};
      const inc = (k: string) => {
        opCounts[k] = (opCounts[k] ?? 0) + 1;
      };

      const STEPS = 220;
      let divergences = 0;

      for (let step = 0; step < STEPS; step++) {
        const roll = rnd();
        const idIdx = pickIdx(nodePool.length);
        const nodeId = nodePool[idIdx]!;
        const cSha = pick(shaPool);
        const gitSha = `git-${pickIdx(8)}`;
        const clSha = `cl-${pickIdx(6)}`;

        if (roll < 0.28 || model.nodes.size < 3) {
          inc("ingestNode");
          // Strictly lower-index deps keep dependency graph acyclic while exercising deep transitive chains
          const deps =
            idIdx > 0 && rnd() < 0.55
              ? [{ to_node_id: nodePool[pickIdx(idIdx)]!, precision: "COMPILER_EXACT" as const }]
              : [];
          const input: IngestNodeInput = {
            logical_node_id: nodeId,
            repo_id: "fuzz-repo",
            git_commit_sha: gitSha,
            dep_closure_sha: clSha,
            ir_schema_version: "1.0.0",
            canonical_sha256: cSha,
            is_confirmed: rnd() < 0.7,
            source_time: "2026-12-29T12:00:00Z",
            deps,
            closure_complete: rnd() < 0.85,
          };
          const mRes = model.ingestNode(input);
          let pgOk = true;
          try {
            await store.ingestNode(input, "fuzz");
          } catch {
            pgOk = false;
          }
          expect(pgOk).toBe(mRes.ok);
        } else if (roll < 0.42) {
          inc("attachLease");
          const existing = model.nodes.get(nodeId);
          const useMatchingClosure = existing && rnd() < 0.8;
          const leaseClosure = useMatchingClosure ? existing.dep_closure_sha : "cl-mismatch";
          const live = rnd() < 0.55;
          const mOk = model.attachLease(nodeId, leaseClosure, live);
          let pgOk = true;
          try {
            await store.attachLease(nodeId, {
              level: "ORACLE_VERIFIED",
              isolation: "MICROVM_ISOLATED",
              toolchain_sha: "tc-1",
              env_hw_profile_sha: "hw-1",
              dep_closure_sha: leaseClosure,
              expires_at_iso: new Date(Date.now() + (live ? 3_600_000 : -3_600_000)).toISOString(),
            });
          } catch {
            pgOk = false;
          }
          expect(pgOk).toBe(mOk);
        } else if (roll < 0.52) {
          inc("retractError");
          const repl = rnd() < 0.35 ? "repl-node" : null;
          const mOk = model.retractError(nodeId, repl);
          let pgOk = true;
          try {
            await store.retractError(nodeId, "fuzz-sec", repl);
          } catch {
            pgOk = false;
          }
          expect(pgOk).toBe(mOk);
        } else if (roll < 0.58) {
          inc("retractOutputHash");
          model.retractOutputHash(cSha);
          await store.retractOutputHash(cSha, "fuzz-sec", "bad-output");
        } else if (roll < 0.68) {
          inc("recordRuntimeDrift");
          const sev: "HIGH" | "MEDIUM" = rnd() < 0.5 ? "HIGH" : "MEDIUM";
          const mOk = model.recordRuntimeDrift(nodeId, sev);
          let pgOk = true;
          try {
            await store.recordRuntimeDrift(nodeId, [{ kind: `DRIFT_${sev}`, severity: sev }], "fuzz-trace");
          } catch {
            pgOk = false;
          }
          expect(pgOk).toBe(mOk);
        } else if (roll < 0.80) {
          inc("commitWithCrossPlaneCas");
          const useValidCursor = rnd() < 0.65;
          const cur = model.getCursor();
          const expectedCursor: OverlayCursor = useValidCursor
            ? cur
            : { overlay_epoch_uuid: cur.overlay_epoch_uuid, logical_seq: Math.max(0, cur.logical_seq - 1) };
          const depTarget = idIdx > 0 && rnd() < 0.5 ? nodePool[pickIdx(idIdx)]! : null;
          const depNode = depTarget ? model.nodes.get(depTarget) : undefined;
          const deps = depTarget ? [{ to_node_id: depTarget, precision: "COMPILER_EXACT" as const }] : [];
          const expectedDepShas: Record<string, string> =
            depTarget && depNode && rnd() < 0.8 ? { [depTarget]: depNode.git_commit_sha } : {};
          const nodeInput: IngestNodeInput = {
            logical_node_id: nodeId,
            repo_id: "fuzz-repo",
            git_commit_sha: gitSha,
            dep_closure_sha: clSha,
            ir_schema_version: "1.0.0",
            canonical_sha256: cSha,
            is_confirmed: true,
            source_time: "2026-12-29T12:00:00Z",
            deps,
            closure_complete: true,
          };
          const mRes = model.commitWithCrossPlaneCas(expectedCursor, expectedDepShas, nodeInput);
          let pgOk = false;
          let pgThrew = false;
          try {
            const r = await store.commitWithCrossPlaneCas({
              expected_cursor: expectedCursor,
              expected_dep_shas: expectedDepShas,
              node: nodeInput,
              actor_id: "fuzz-cas",
            });
            pgOk = r.ok;
          } catch {
            pgThrew = true;
          }
          expect(pgOk).toBe(mRes.ok);
          expect(pgThrew).toBe(Boolean(mRes.threw));
        } else if (roll < 0.86) {
          inc("rotateEpoch");
          const oldUuid = model.epochUuid;
          const nextCur = await store.rotateEpoch("fuzz-pitr");
          expect(nextCur.overlay_epoch_uuid).not.toBe(oldUuid);
          model.rotateEpoch(nextCur.overlay_epoch_uuid);
        } else if (roll < 0.93) {
          inc("createApprovalPause");
          const decId = `fz-dec-${++decisionSeq}`;
          const target = model.nodes.get(nodeId);
          const contractSha = target ? target.canonical_sha256 : cSha;
          const risk: RiskTier = pick(["R1", "R2", "R3"] as const);
          const pauseParams = {
            decision_id: decId,
            approved_ir_schema_version: "1.0.0",
            approved_contract_sha256: contractSha,
            risk,
            non_omittable_risks: ["abi_break" as const],
            render_sha256: sha("99"),
            shown_order: ["sq", "opt1"],
            expected_dep_shas: {},
            author_model_family: "gemini",
          };
          const mOk = model.createApprovalPause(pauseParams);
          let pgOk = true;
          try {
            await store.createApprovalPause(pauseParams);
          } catch {
            pgOk = false;
          }
          expect(pgOk).toBe(mOk);
          if (mOk) createdPauses.push(decId);
        } else {
          inc("resolveApprovalPause");
          const decId = createdPauses.length > 0 ? pick(createdPauses) : "fz-dec-missing";
          const status: "APPROVED" | "REJECTED" = rnd() < 0.7 ? "APPROVED" : "REJECTED";
          const resParams = {
            decision_id: decId,
            reviewer_id: "carter",
            status,
            shown_order: rnd() < 0.85 ? ["sq", "opt1"] : ["opt1", "sq"],
            chosen_option_id: "opt1",
            status_quo_baseline_ref: "sq",
            decision_context_snapshot_sha: sha("77"),
            critic_model_family: rnd() < 0.85 ? "claude" : "gemini",
            independent_family: true,
            render_sha256: sha("99"),
            worst_downside_ack: rnd() < 0.85,
          };
          const mOk = model.resolveApprovalPause(resParams);
          let pgOk = true;
          try {
            await store.resolveApprovalPause(resParams);
          } catch {
            pgOk = false;
          }
          expect(pgOk).toBe(mOk);
        }

        // Step-level parity assertion: cursor + every node's effective_state & verdict
        const liveCur = await store.getCursor();
        if (liveCur.overlay_epoch_uuid !== model.epochUuid || liveCur.logical_seq !== model.logicalSeq) divergences++;
        expect(liveCur).toEqual(model.getCursor());

        const liveNodes = await store.getNodesBatch([...model.nodes.keys()]);
        for (const id of model.nodes.keys()) {
          const mv = model.evalVerdict(id)!;
          const pv = liveNodes.get(id);
          if (!pv || pv.state !== mv.effective_state || pv.verdict !== mv.verdict) divergences++;
          expect(pv?.state).toBe(mv.effective_state);
          expect(pv?.verdict).toBe(mv.verdict);
        }
      }

      console.info("S15-01_STATEFUL_FUZZ:", JSON.stringify({ steps: STEPS, divergences, opCounts }));
      expect(divergences).toBe(0);
      expect(Object.keys(opCounts).length).toBe(9);
    } finally {
      await store.close();
    }
  }, 30_000);

  test("deterministic delta-debugging shrinker reduces 40-step seeded failure trace to <= 10 commands", () => {
    type SyntheticCmd =
      | { op: "ingest"; id: string; sha: string }
      | { op: "retract_sha"; sha: string }
      | { op: "drift"; id: string }
      | { op: "rotate" };

    // Synthetic buggy store that forgets to reject alias resurrection of a retracted sha!
    const triggersSyntheticBug = (seq: readonly SyntheticCmd[]): boolean => {
      const nodes = new Map<string, { sha: string; state: "FRESH" | "RETRACTED" }>();
      const retractedShas = new Set<string>();
      for (const cmd of seq) {
        if (cmd.op === "ingest") {
          // BUG: only checks node ID, ignores retractedShas on a new alias!
          if (nodes.get(cmd.id)?.state === "RETRACTED") continue;
          nodes.set(cmd.id, { sha: cmd.sha, state: "FRESH" });
          if (retractedShas.has(cmd.sha)) return true; // invariant violation: FRESH alias with retracted sha!
        } else if (cmd.op === "retract_sha") {
          retractedShas.add(cmd.sha);
          for (const v of nodes.values()) if (v.sha === cmd.sha) v.state = "RETRACTED";
        }
      }
      return false;
    };

    const rnd = seededPrng(991501);
    const cmds: SyntheticCmd[] = [];
    for (let i = 0; i < 40; i++) {
      if (i === 7) cmds.push({ op: "ingest", id: "orig-node", sha: "sha-poison" });
      else if (i === 19) cmds.push({ op: "retract_sha", sha: "sha-poison" });
      else if (i === 33) cmds.push({ op: "ingest", id: "alias-node", sha: "sha-poison" });
      else {
        const r = rnd();
        if (r < 0.4) cmds.push({ op: "ingest", id: `noise-${i}`, sha: `sha-clean-${i % 5}` });
        else if (r < 0.7) cmds.push({ op: "drift", id: `noise-${i}` });
        else cmds.push({ op: "rotate" });
      }
    }
    expect(cmds.length).toBe(40);
    expect(triggersSyntheticBug(cmds)).toBe(true);

    const shrunk1 = shrinkCommandSequence(cmds, triggersSyntheticBug);
    const shrunk2 = shrinkCommandSequence(cmds, triggersSyntheticBug);
    expect(shrunk1).toEqual(shrunk2); // deterministic
    expect(triggersSyntheticBug(shrunk1)).toBe(true);
    expect(shrunk1.length).toBeLessThanOrEqual(10);
    expect(shrunk1.length).toBe(2); // exact minimal repro: retract_sha + ingest alias!
  });
});
