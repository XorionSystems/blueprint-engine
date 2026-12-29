import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { SQL } from "bun";
import { buildDecisionCard } from "../packages/decision-cards/src/card.ts";
import {
  PgFetchTicketLimiter,
  canAutoPromoteR0DigestBump,
  canPromoteCanaryToStable,
  canSourceTierSetFresh,
  evaluateProvisionalHoldTrigger,
  handleAdvisoryScanResult,
  resolveMaxOfMinFixes,
} from "../packages/grounding/src/policy.ts";
import { PgOverlayStore } from "../packages/overlay/src/pg-store.ts";
import {
  evaluateReadContract,
  rankEligibleCandidates,
  serializePrefixSafeEnvelope,
} from "../packages/query-plane/src/envelope.ts";
import { evaluateIsolationGate, evaluateNonPassReceipt } from "../packages/shared/src/receipt-policy.ts";

const OVERLAY_URL = process.env.BP_TEST_OVERLAY_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_overlay";

const uniq = (prefix: string) => `${prefix}-${crypto.randomUUID().slice(0, 8)}`;
const hex64 = (seed: string) => `sha256:${seed.replace(/[^0-9a-f]/g, "a").padEnd(64, "0").slice(0, 64)}`;

const baseNode = (id: string, sha = "1111", deps: Array<{ to_node_id: string; precision: "COMPILER_EXACT" }> = []) => ({
  logical_node_id: id,
  repo_id: "demo-repo",
  git_commit_sha: sha,
  dep_closure_sha: `closure-${sha}`,
  ir_schema_version: "1.0.0",
  canonical_sha256: hex64(`${id.replace(/[^0-9a-f]/g, "")}${sha}`),
  is_confirmed: true,
  source_time: "2026-12-29T12:00:00Z",
  deps,
  closure_complete: true,
});

describe("OverlayStore live PG16 invariants", () => {
  let store: PgOverlayStore;
  let limiterSql: SQL;

  beforeAll(async () => {
    store = new PgOverlayStore({ connectionUrl: OVERLAY_URL });
    limiterSql = new SQL(OVERLAY_URL);
    await store.rotateEpoch("invariants-init");
  });

  afterAll(async () => {
    await store.close();
    await limiterSql.close();
  });

  test("cross-plane CAS rejects stale overlay_epoch_uuid after PITR rotation", async () => {
    const oldCursor = await store.getCursor();
    await store.rotateEpoch("test-pitr");

    const res = await store.commitWithCrossPlaneCas({
      expected_cursor: oldCursor,
      expected_dep_shas: {},
      node: baseNode(uniq("inv-n1")),
      actor_id: "agent-1",
    });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.code).toBe("STALE_EPOCH");
  });

  test("cross-plane CAS rejects logical_seq mismatch within same epoch", async () => {
    const staleCursor = await store.getCursor();
    await store.ingestNode(baseNode(uniq("inv-n1")), "ingester");

    const res = await store.commitWithCrossPlaneCas({
      expected_cursor: staleCursor,
      expected_dep_shas: {},
      node: baseNode(uniq("inv-n2")),
      actor_id: "agent-1",
    });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.code).toBe("CAS_CONFLICT");
  });

  test("RETRACTS_ERROR reverse-transitively taints dependents AND blocks new ingest referencing tainted ancestor", async () => {
    const r = uniq("inv-root");
    const m = uniq("inv-mid");
    const l = uniq("inv-leaf");
    const late = uniq("inv-late");
    await store.ingestNode(baseNode(r, "aa01"), "ingester");
    await store.ingestNode(baseNode(m, "aa02", [{ to_node_id: r, precision: "COMPILER_EXACT" }]), "ingester");
    await store.ingestNode(baseNode(l, "aa03", [{ to_node_id: m, precision: "COMPILER_EXACT" }]), "ingester");

    const tainted = await store.retractError(r, "owner");
    expect(tainted.sort()).toEqual([l, m].sort());
    expect(await store.getEffectiveState(r)).toBe("RETRACTED_NO_REPLACEMENT");
    expect(await store.getEffectiveState(m)).toBe("TAINTED_PENDING_REVERIFY");
    expect(await store.getEffectiveState(l)).toBe("TAINTED_PENDING_REVERIFY");

    const lateNode = await store.ingestNode(
      baseNode(late, "aa04", [{ to_node_id: r, precision: "COMPILER_EXACT" }]),
      "ingester",
    );
    expect(lateNode.state).toBe("TAINTED_PENDING_REVERIFY");
  });

  test("incomplete closure fails closed to CLOSURE_INCOMPLETE_UNVERIFIED", async () => {
    const n = await store.ingestNode({ ...baseNode(uniq("inv-inc")), closure_complete: false }, "ingester");
    expect(n.state).toBe("CLOSURE_INCOMPLETE_UNVERIFIED");
  });

  test("inline authoritative Postgres UTC clock lease expiry demotes node without async sweeper", async () => {
    const id = uniq("inv-lease");
    await store.ingestNode(baseNode(id, "bb01"), "ingester");
    await store.attachLease(id, {
      level: "ORACLE_VERIFIED",
      isolation: "MICROVM_ISOLATED",
      toolchain_sha: "tc-1",
      env_hw_profile_sha: "hw-1",
      dep_closure_sha: "closure-bb01",
      expires_at_iso: new Date(Date.now() + 60_000).toISOString(),
    });
    expect(await store.getEffectiveState(id)).toBe("FRESH");

    await limiterSql`UPDATE verification_leases SET expires_at = clock_timestamp() - interval '2 seconds' WHERE logical_node_id = ${id}`;
    expect(await store.getEffectiveState(id)).toBe("LEASE_EXPIRED_UNVERIFIED");
  });

  test("isolation gate rejects HOST_CONFINED for untrusted PR and release gates", () => {
    expect(evaluateIsolationGate("untrusted_pr", "HOST_CONFINED")).toBe("REJECT");
    expect(evaluateIsolationGate("release_gate", "HOST_CONFINED")).toBe("REJECT");
    expect(evaluateIsolationGate("local_dev_preflight", "HOST_CONFINED")).toBe("ALLOW");
    expect(evaluateIsolationGate("release_gate", "MICROVM_ISOLATED")).toBe("ALLOW");
    expect(evaluateIsolationGate("release_gate", "TARGET_VM_ISOLATED")).toBe("ALLOW");
  });

  test("non-pass receipt truth table fails closed on unknown future state", () => {
    expect(evaluateNonPassReceipt("BUDGET_PENDING_RUNNER").action).toBe("ESCALATE_WITH_OWNER");
    expect(evaluateNonPassReceipt("SEAM_COVERAGE_INCOMPLETE").action).toBe("BLOCK");
    expect(evaluateNonPassReceipt("SOME_FUTURE_STATE_V99").action).toBe("BLOCK");
  });
});

describe("Query Plane prefix-safe envelope & precedence", () => {
  test("_prefix stays strictly at head and survives 70% tail truncation", () => {
    const raw = serializePrefixSafeEnvelope({
      _prefix: {
        overlay_cursor: { overlay_epoch_uuid: "ep-1", logical_seq: 42 },
        contract_sha256: `sha256:${"b".repeat(64)}`,
        ir_schema_version: "1.0.0",
        freshness_state: "TAINTED_PENDING_REVERIFY",
        taint_flags: ["ANCESTOR_RETRACTED"],
        non_omittable_risks: ["abi_break"],
        drift_flags: ["RUNTIME_ONLY_SQL"],
        omitted_sections_count: 3,
        retrieval_precedence: "CONFIRMED_FIRST",
        advisory_headers: ["X-Blueprint-Trust: TAINTED"],
      },
      summary: "x".repeat(1200),
      handles: { z: "bp://handle/z", a: "bp://handle/a" },
    });

    expect(raw.startsWith('{"_prefix":')).toBe(true);
    const truncated = raw.slice(0, Math.floor(raw.length * 0.3));
    expect(truncated).toContain("TAINTED_PENDING_REVERIFY");
    expect(truncated).toContain("abi_break");
    expect(truncated).toContain("ANCESTOR_RETRACTED");
  });

  test("confirmed engineering knowledge beats inferred evidence ONLY among eligible records", () => {
    const ranked = rankEligibleCandidates([
      { id: "confirmed-tainted", is_confirmed: true, state: "TAINTED_PENDING_REVERIFY", score: 0.99 },
      { id: "inferred-fresh", is_confirmed: false, state: "FRESH", score: 0.95 },
      { id: "confirmed-fresh", is_confirmed: true, state: "FRESH", score: 0.6 },
    ]);
    expect(ranked.map((r) => r.id)).toEqual(["confirmed-fresh", "inferred-fresh"]);
  });

  test("non-FRESH read contract fails closed on high-risk states", () => {
    expect(evaluateReadContract("FRESH").action).toBe("SERVE_NORMAL");
    expect(evaluateReadContract("SUSPECTED").action).toBe("SERVE_WITH_WARN_HEADER");
    expect(evaluateReadContract("PENDING_SUPERSESSION").action).toBe("SERVE_WITH_CHALLENGE_HEADER");
    expect(evaluateReadContract("DISPUTED").action).toBe("FAIL_CLOSED");
    expect(evaluateReadContract("PROVISIONAL_HOLD").action).toBe("FAIL_CLOSED");
    expect(evaluateReadContract("CLOSURE_INCOMPLETE_UNVERIFIED").action).toBe("FAIL_CLOSED");
  });
});

describe("Grounding, R0, canary, and PG-backed Fetch Ticket defenses", () => {
  test("advisory scanner fails closed with 503 on upstream error (never clean [])", () => {
    const res = handleAdvisoryScanResult(false, null, "OSV_TIMEOUT");
    expect(res.ok).toBe(false);
    expect(res.httpStatus).toBe(503);
    expect(res.data).toBeNull();
  });

  test("max-of-min-fixes CVE solver flags major breaking upgrade", () => {
    expect(resolveMaxOfMinFixes("5.2.0", ["5.4.0", "6.0.1", "6.0.0"])).toEqual({
      targetVersion: "6.0.1",
      breakingUpgrade: true,
    });
  });

  test("R0 digest bump rejects new source SHA even if ABI looks unchanged", () => {
    expect(
      canAutoPromoteR0DigestBump({
        oldSourceSha: "abc",
        newSourceSha: "def",
        toolchainDigestMatch: true,
        lockfileDigestMatch: true,
        baseImageDigestMatch: true,
        provenanceAttested: true,
      }),
    ).toEqual({ allow: false, routeTo: "R1+" });

    expect(
      canAutoPromoteR0DigestBump({
        oldSourceSha: "abc",
        newSourceSha: "abc",
        toolchainDigestMatch: true,
        lockfileDigestMatch: true,
        baseImageDigestMatch: true,
        provenanceAttested: true,
      }),
    ).toEqual({ allow: true, routeTo: "R0" });
  });

  test("PROVISIONAL_HOLD ignores single S2 hit for consumer pause", () => {
    expect(
      evaluateProvisionalHoldTrigger({
        tier: "S2_WEB_DISCOVERY",
        authenticatedHuman: false,
        independentOriginDomains: ["blog.example.com"],
      }),
    ).toBe("WARN_ONLY");
    expect(
      evaluateProvisionalHoldTrigger({
        tier: "S2_WEB_DISCOVERY",
        authenticatedHuman: false,
        independentOriginDomains: ["vendor-a.example", "cert-b.example"],
      }),
    ).toBe("PAUSE_CONSUMERS");
  });

  test("canary -> stable blocked by SUSPECTED or PROVISIONAL_HOLD", () => {
    expect(
      canPromoteCanaryToStable({
        activeProvisionalHolds: 1,
        untriagedSuspectedEvents: 0,
        activeDisputedEvents: 0,
        dwellHoursElapsed: 24,
        requiredDwellHours: 12,
      }).allow,
    ).toBe(false);
    expect(
      canPromoteCanaryToStable({
        activeProvisionalHolds: 0,
        untriagedSuspectedEvents: 1,
        activeDisputedEvents: 0,
        dwellHoursElapsed: 24,
        requiredDwellHours: 12,
      }).allow,
    ).toBe(false);
    expect(
      canPromoteCanaryToStable({
        activeProvisionalHolds: 0,
        untriagedSuspectedEvents: 0,
        activeDisputedEvents: 0,
        dwellHoursElapsed: 24,
        requiredDwellHours: 12,
      }).allow,
    ).toBe(true);
  });

  test("PgFetchTicketLimiter blocks 1-byte reproducer mutation storm while preserving emergency lane", async () => {
    const limiter = new PgFetchTicketLimiter(OVERLAY_URL, 2, 10);
    const win = uniq("win");
    try {
      expect(await limiter.request({ tenantId: "t1", claimId: "c1", abi: "arm64", reproducerHash: "h1", windowBucket: win })).toBe("ALLOW");
      expect(await limiter.request({ tenantId: "t1", claimId: "c1", abi: "arm64", reproducerHash: "h1", windowBucket: win })).toBe("DEDUPED");
      expect(await limiter.request({ tenantId: "t1", claimId: "c1", abi: "arm64", reproducerHash: "h2", windowBucket: win })).toBe("ALLOW");
      expect(await limiter.request({ tenantId: "t1", claimId: "c1", abi: "arm64", reproducerHash: "h3", windowBucket: win })).toBe("RATE_LIMITED_CLAIM");
      expect(
        await limiter.request({ tenantId: "t1", claimId: "c1", abi: "arm64", reproducerHash: "h9", windowBucket: win, isEmergencyOperatorOrS1: true }),
      ).toBe("ALLOW");
    } finally {
      await limiter.close();
    }
  });

  test("S2_WEB_DISCOVERY cannot set FRESH state", () => {
    expect(canSourceTierSetFresh("S2_WEB_DISCOVERY", "FRESH")).toBe(false);
    expect(canSourceTierSetFresh("S1_AUTHORITATIVE", "FRESH")).toBe(true);
  });
});

describe("Decision Card informed-consent & bias controls", () => {
  const opts = [
    {
      option_id: "sq",
      title: "Status Quo",
      one_line_impact: "Keep current behavior",
      kill_criterion: "Breaks if SLA < 99%",
      worst_downside: "Retains latency overhead",
      steelman_against: "Delayed optimization",
      is_status_quo: true,
    },
    {
      option_id: "opt1",
      title: "Pad atomics to 128B",
      one_line_impact: "Eliminates M4 false sharing",
      kill_criterion: "Memory exceeds ceiling",
      worst_downside: "2x padding per hot counter",
      steelman_against: "Marginal gain on 64B CPUs",
    },
  ];

  test("fails closed when non-omittable risk is missing from Layer 1", () => {
    expect(() =>
      buildDecisionCard({
        decision_id: "d1",
        reviewer_id: "carter",
        ir_schema_version: "1.0.0",
        canonical_contract_bytes: "{\"k\":1}",
        risk: "R3",
        touched_fields: ["abi_break", "comment"],
        rendered_layer1_risks: [],
        options: opts,
        critic_model_family: "claude",
        independent_family: true,
      }),
    ).toThrow("NON_OMITTABLE_RISK_MISSING_FROM_LAYER1");
  });

  test("renders deterministic omitted_fields_manifest, hash lock, and stable shuffle", () => {
    const a = buildDecisionCard({
      decision_id: "d1",
      reviewer_id: "carter",
      ir_schema_version: "1.0.0",
      canonical_contract_bytes: "{\"k\":1}",
      risk: "R2",
      touched_fields: ["abi_break", "doc_note", "comment"],
      rendered_layer1_risks: ["abi_break"],
      options: opts,
      critic_model_family: "claude",
      independent_family: true,
    });
    const b = buildDecisionCard({
      decision_id: "d1",
      reviewer_id: "carter",
      ir_schema_version: "1.0.0",
      canonical_contract_bytes: "{\"k\":1}",
      risk: "R2",
      touched_fields: ["abi_break", "doc_note", "comment"],
      rendered_layer1_risks: ["abi_break"],
      options: opts,
      critic_model_family: "claude",
      independent_family: true,
    });
    expect(a.shown_order).toEqual(b.shown_order);
    expect(a.omitted_fields_manifest).toEqual(["comment", "doc_note"]);
    expect(a.requires_worst_downside_ack).toBe(true);
    expect(a.approved_contract_sha256.startsWith("sha256:")).toBe(true);
  });

  test("rejects duplicate option_id", () => {
    expect(() =>
      buildDecisionCard({
        decision_id: "d-dup",
        reviewer_id: "carter",
        ir_schema_version: "1.0.0",
        canonical_contract_bytes: "{\"k\":1}",
        risk: "R2",
        touched_fields: [],
        rendered_layer1_risks: [],
        options: [opts[0]!, opts[0]!],
        critic_model_family: "claude",
        independent_family: true,
      }),
    ).toThrow("DUPLICATE_OPTION_ID");
  });
});

describe("Blind critic regression tests (P1/P2 fixes — live PG16)", () => {
  let store: PgOverlayStore;

  beforeAll(() => {
    store = new PgOverlayStore({ connectionUrl: OVERLAY_URL });
  });
  afterAll(async () => {
    await store.close();
  });

  test("commitWithCrossPlaneCas rejects omitted dependency from expected_dep_shas", async () => {
    const dep = uniq("dep-a");
    await store.ingestNode(baseNode(dep, "cc01"), "ingester");
    const res = await store.commitWithCrossPlaneCas({
      expected_cursor: await store.getCursor(),
      expected_dep_shas: {},
      node: baseNode(uniq("child"), "cc02", [{ to_node_id: dep, precision: "COMPILER_EXACT" }]),
      actor_id: "agent-1",
    });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.code).toBe("MISSING_EXPECTED_DEP_SHA");
  });

  test("ingestNode taints new node if ancestor is missing", async () => {
    const withMissing = await store.ingestNode(
      baseNode(uniq("n-missing"), "dd01", [{ to_node_id: uniq("does-not-exist"), precision: "COMPILER_EXACT" }]),
      "ingester",
    );
    expect(withMissing.state).toBe("TAINTED_PENDING_REVERIFY");
  });

  test("retractError with replacement transitions to STALE (matches SQL CHECK)", async () => {
    const oldId = uniq("old");
    await store.ingestNode(baseNode(oldId, "ee01"), "ingester");
    await store.retractError(oldId, "owner", "new-id");
    const old = (await store.getNode(oldId))!;
    expect(old.state).toBe("STALE");
    expect(old.replaced_by_node_id).toBe("new-id");
  });

  test("re-ingest cleans stale reverse edges and invalidates leases for old dep_closure_sha", async () => {
    const a = uniq("reing-a");
    const b = uniq("reing-b");
    await store.ingestNode(baseNode(a, "f101"), "ingester");
    await store.ingestNode(baseNode(b, "f102", [{ to_node_id: a, precision: "COMPILER_EXACT" }]), "ingester");
    await store.attachLease(b, {
      level: "ORACLE_VERIFIED",
      isolation: "MICROVM_ISOLATED",
      toolchain_sha: "tc-1",
      env_hw_profile_sha: "hw-1",
      dep_closure_sha: "closure-f102",
      expires_at_iso: new Date(Date.now() + 60_000).toISOString(),
    });
    await store.ingestNode(baseNode(b, "f103", []), "ingester");
    const tainted = await store.retractError(a, "owner");
    expect(tainted).toEqual([]);
    expect(await store.getEffectiveState(b)).toBe("FRESH");
  });

  test("resolveMaxOfMinFixes handles v-prefix, prerelease ordering, and throws on invalid semver", () => {
    expect(resolveMaxOfMinFixes("1.0.0", ["v2.0.0", "1.5.0"])).toEqual({ targetVersion: "v2.0.0", breakingUpgrade: true });
    expect(resolveMaxOfMinFixes("1.2.3", ["1.2.4-rc.1", "1.2.4"])).toEqual({ targetVersion: "1.2.4", breakingUpgrade: false });
    expect(() => resolveMaxOfMinFixes("bad", ["1.0.0"])).toThrow("INVALID_SEMVER");
  });

  test("evaluateProvisionalHoldTrigger blocks subdomain Sybil bypass", () => {
    expect(
      evaluateProvisionalHoldTrigger({
        tier: "S2_WEB_DISCOVERY",
        authenticatedHuman: false,
        independentOriginDomains: ["a.example.com", "b.example.com"],
      }),
    ).toBe("WARN_ONLY");
    expect(
      evaluateProvisionalHoldTrigger({
        tier: "S1_AUTHORITATIVE",
        authenticatedHuman: false,
        independentOriginDomains: ["osv.dev"],
      }),
    ).toBe("PAUSE_CONSUMERS");
  });

  test("evaluateReadContract refuses override on RETRACTED_NO_REPLACEMENT and requires valid override auth", () => {
    expect(
      evaluateReadContract("RETRACTED_NO_REPLACEMENT", { actor_id: "carter", reason_code: "HOTFIX", expires_at_ms: Date.now() + 10_000 }, Date.now()).action,
    ).toBe("FAIL_CLOSED");
    expect(
      evaluateReadContract("STALE", { actor_id: "carter", reason_code: "HOTFIX", expires_at_ms: Date.now() + 10_000 }, Date.now()).action,
    ).toBe("SERVE_WITH_WARN_HEADER");
  });

  test("serializePrefixSafeEnvelope enforces UTF-8 byte length limit", () => {
    expect(() =>
      serializePrefixSafeEnvelope({
        _prefix: {
          overlay_cursor: { overlay_epoch_uuid: "ep-1", logical_seq: 1 },
          contract_sha256: `sha256:${"c".repeat(64)}`,
          ir_schema_version: "1.0.0",
          freshness_state: "FRESH",
          taint_flags: [],
          non_omittable_risks: [],
          drift_flags: [],
          omitted_sections_count: 0,
          retrieval_precedence: "CONFIRMED_FIRST",
          advisory_headers: [],
        },
        summary: "é".repeat(1200),
        handles: {},
      }),
    ).toThrow("SUMMARY_TOO_LARGE");
  });

  test("PgFetchTicketLimiter isolates tenants and avoids '|' delimiter collision", async () => {
    const limiter = new PgFetchTicketLimiter(OVERLAY_URL, 5, 10);
    const win = uniq("win-delim");
    try {
      expect(await limiter.request({ tenantId: "t1", claimId: "a|b", abi: "c", reproducerHash: "h1", windowBucket: win })).toBe("ALLOW");
      expect(await limiter.request({ tenantId: "t1", claimId: "a", abi: "b|c", reproducerHash: "h1", windowBucket: win })).toBe("ALLOW");
      expect(await limiter.request({ tenantId: "t2", claimId: "a|b", abi: "c", reproducerHash: "h1", windowBucket: win })).toBe("ALLOW");
    } finally {
      await limiter.close();
    }
  });
});
