import { describe, expect, test } from "bun:test";
import { buildDecisionCard } from "../packages/decision-cards/src/card.ts";
import {
  FetchTicketLimiter,
  canAutoPromoteR0DigestBump,
  canPromoteCanaryToStable,
  canSourceTierSetFresh,
  evaluateProvisionalHoldTrigger,
  handleAdvisoryScanResult,
  resolveMaxOfMinFixes,
} from "../packages/grounding/src/policy.ts";
import {
  OverlayStore,
  evaluateIsolationGate,
  evaluateNonPassReceipt,
} from "../packages/overlay/src/store.ts";
import {
  evaluateReadContract,
  rankEligibleCandidates,
  serializePrefixSafeEnvelope,
} from "../packages/query-plane/src/envelope.ts";

const baseNode = (id: string, sha = "sha-1", deps: Array<{ to_node_id: string; precision: "COMPILER_EXACT" }> = []) => ({
  logical_node_id: id,
  repo_id: "demo-repo",
  git_commit_sha: sha,
  dep_closure_sha: `closure-${sha}`,
  ir_schema_version: "1.0.0",
  canonical_sha256: `sha256:${"a".repeat(64)}`,
  is_confirmed: true,
  source_time: "2026-12-29T12:00:00Z",
  deps,
  closure_complete: true,
});

describe("OverlayStore invariants (Wave 4)", () => {
  test("cross-plane CAS rejects stale overlay_epoch_uuid after PITR rotation", () => {
    const store = new OverlayStore();
    const oldCursor = store.getCursor();
    store.rotateEpoch();

    const res = store.commitWithCrossPlaneCas({
      expected_cursor: oldCursor,
      expected_dep_shas: {},
      node: baseNode("n1"),
      actor_id: "agent-1",
    });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.code).toBe("STALE_EPOCH");
  });

  test("cross-plane CAS rejects logical_seq mismatch within same epoch", () => {
    const store = new OverlayStore();
    const staleCursor = store.getCursor();
    store.ingestNode(baseNode("n1"), "ingester");

    const res = store.commitWithCrossPlaneCas({
      expected_cursor: staleCursor,
      expected_dep_shas: {},
      node: baseNode("n2"),
      actor_id: "agent-1",
    });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.code).toBe("CAS_CONFLICT");
  });

  test("RETRACTS_ERROR reverse-transitively taints dependents AND blocks new ingest referencing tainted ancestor", () => {
    const store = new OverlayStore();
    store.ingestNode(baseNode("root"), "ingester");
    store.ingestNode(baseNode("mid", "sha-2", [{ to_node_id: "root", precision: "COMPILER_EXACT" }]), "ingester");
    store.ingestNode(baseNode("leaf", "sha-3", [{ to_node_id: "mid", precision: "COMPILER_EXACT" }]), "ingester");

    const tainted = store.retractError("root", "owner");
    expect(tainted.sort()).toEqual(["leaf", "mid"]);
    expect(store.getEffectiveState("root")).toBe("RETRACTED_NO_REPLACEMENT");
    expect(store.getEffectiveState("mid")).toBe("TAINTED_PENDING_REVERIFY");
    expect(store.getEffectiveState("leaf")).toBe("TAINTED_PENDING_REVERIFY");

    const late = store.ingestNode(
      baseNode("late", "sha-4", [{ to_node_id: "root", precision: "COMPILER_EXACT" }]),
      "ingester",
    );
    expect(late.state).toBe("TAINTED_PENDING_REVERIFY");
  });

  test("incomplete closure fails closed to CLOSURE_INCOMPLETE_UNVERIFIED", () => {
    const store = new OverlayStore();
    const n = store.ingestNode({ ...baseNode("incomplete"), closure_complete: false }, "ingester");
    expect(n.state).toBe("CLOSURE_INCOMPLETE_UNVERIFIED");
  });

  test("inline authoritative UTC lease expiry demotes node without async sweeper", () => {
    let nowMs = 1_000_000;
    const store = new OverlayStore(() => nowMs);
    store.ingestNode(baseNode("n1"), "ingester");
    store.attachLease("n1", {
      level: "ORACLE_VERIFIED",
      isolation: "MICROVM_ISOLATED",
      toolchain_sha: "tc-1",
      env_hw_profile_sha: "hw-1",
      dep_closure_sha: "closure-sha-1",
      expires_at_ms: nowMs + 5_000,
    });

    expect(store.getEffectiveState("n1")).toBe("FRESH");
    nowMs += 5_000;
    expect(store.getEffectiveState("n1")).toBe("LEASE_EXPIRED_UNVERIFIED");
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

describe("Grounding, R0, canary, and Fetch Ticket defenses", () => {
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

  test("Fetch Ticket limiter blocks 1-byte reproducer mutation storm while preserving emergency lane", () => {
    const limiter = new FetchTicketLimiter(2, 10);
    expect(limiter.request({ tenantId: "t1", claimId: "c1", abi: "arm64", reproducerHash: "h1" })).toBe("ALLOW");
    expect(limiter.request({ tenantId: "t1", claimId: "c1", abi: "arm64", reproducerHash: "h1" })).toBe("DEDUPED");
    expect(limiter.request({ tenantId: "t1", claimId: "c1", abi: "arm64", reproducerHash: "h2" })).toBe("ALLOW");
    expect(limiter.request({ tenantId: "t1", claimId: "c1", abi: "arm64", reproducerHash: "h3" })).toBe("RATE_LIMITED_CLAIM");
    expect(
      limiter.request({ tenantId: "t1", claimId: "c1", abi: "arm64", reproducerHash: "h9", isEmergencyOperatorOrS1: true }),
    ).toBe("ALLOW");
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

describe("Blind critic regression tests (P1/P2 fixes)", () => {
  test("commitWithCrossPlaneCas rejects omitted dependency from expected_dep_shas", () => {
    const store = new OverlayStore();
    store.ingestNode(baseNode("dep-a"), "ingester");
    const res = store.commitWithCrossPlaneCas({
      expected_cursor: store.getCursor(),
      expected_dep_shas: {},
      node: baseNode("child", "sha-2", [{ to_node_id: "dep-a", precision: "COMPILER_EXACT" }]),
      actor_id: "agent-1",
    });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.code).toBe("MISSING_EXPECTED_DEP_SHA");
  });

  test("ingestNode taints new node if ancestor is missing", () => {
    const store = new OverlayStore();
    const withMissing = store.ingestNode(
      baseNode("n-missing", "sha-1", [{ to_node_id: "does-not-exist", precision: "COMPILER_EXACT" }]),
      "ingester",
    );
    expect(withMissing.state).toBe("TAINTED_PENDING_REVERIFY");
  });

  test("retractError with replacement transitions to STALE (matches SQL CHECK)", () => {
    const store = new OverlayStore();
    store.ingestNode(baseNode("old"), "ingester");
    store.retractError("old", "owner", "new-id");
    const old = store.getNode("old")!;
    expect(old.state).toBe("STALE");
    expect(old.replaced_by_node_id).toBe("new-id");
  });

  test("re-ingest cleans stale reverse edges and invalidates leases for old dep_closure_sha", () => {
    const store = new OverlayStore();
    store.ingestNode(baseNode("a"), "ingester");
    store.ingestNode(baseNode("b", "sha-2", [{ to_node_id: "a", precision: "COMPILER_EXACT" }]), "ingester");
    store.attachLease("b", {
      level: "ORACLE_VERIFIED",
      isolation: "MICROVM_ISOLATED",
      toolchain_sha: "tc-1",
      env_hw_profile_sha: "hw-1",
      dep_closure_sha: "closure-sha-2",
      expires_at_ms: Date.now() + 60_000,
    });
    store.ingestNode(baseNode("b", "sha-3", []), "ingester");
    const tainted = store.retractError("a", "owner");
    expect(tainted).toEqual([]);
    expect(store.getEffectiveState("b")).toBe("FRESH");
  });

  test("resolveMaxOfMinFixes handles v-prefix, prerelease ordering, and throws on invalid semver", () => {
    expect(resolveMaxOfMinFixes("1.0.0", ["v2.0.0", "1.5.0"])).toEqual({
      targetVersion: "v2.0.0",
      breakingUpgrade: true,
    });
    expect(resolveMaxOfMinFixes("1.2.3", ["1.2.4-rc.1", "1.2.4"])).toEqual({
      targetVersion: "1.2.4",
      breakingUpgrade: false,
    });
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
      evaluateReadContract(
        "RETRACTED_NO_REPLACEMENT",
        { actor_id: "carter", reason_code: "HOTFIX", expires_at_ms: Date.now() + 10_000 },
        Date.now(),
      ).action,
    ).toBe("FAIL_CLOSED");
    expect(
      evaluateReadContract(
        "STALE",
        { actor_id: "carter", reason_code: "HOTFIX", expires_at_ms: Date.now() + 10_000 },
        Date.now(),
      ).action,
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

  test("FetchTicketLimiter isolates tenants and avoids '|' delimiter collision", () => {
    const limiter = new FetchTicketLimiter(5, 10);
    expect(limiter.request({ tenantId: "t1", claimId: "a|b", abi: "c", reproducerHash: "h1" })).toBe("ALLOW");
    expect(limiter.request({ tenantId: "t1", claimId: "a", abi: "b|c", reproducerHash: "h1" })).toBe("ALLOW");
    expect(limiter.request({ tenantId: "t2", claimId: "a|b", abi: "c", reproducerHash: "h1" })).toBe("ALLOW");
  });
});
