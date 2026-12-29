import { describe, expect, test } from "bun:test";
import { ingestExplainPlan, ingestOtelSpans, ingestSanitizerLog, ingestStraceLog } from "../forge/truth2-traces/adapters.ts";
import { detectContractDrift } from "../forge/truth2-traces/drift-detector.ts";
import { normalizeSqlShape, sanitizeRawTraceRecord } from "../forge/truth2-traces/sanitizer.ts";
import { evaluateWitnessCheck, filterOracleFeedback, sha256Hex, validateFormalizedClauses } from "../forge/truth3-formal/tri-agent.ts";
import { runDeterministicDifferential, sealHoldoutSuite, verifyCleanCloneReproducibility, verifyHoldoutSeal } from "../forge/truth3-formal/verification-harness.ts";
import { evaluateHardwareBudget, evaluateTier1Invariants, parsePerfStat } from "../forge/truth4-physics/physics-runner.ts";
import { buildDecisionCard } from "../packages/decision-cards/src/card.ts";
import { DECISION_CARD_CSP, renderDecisionCardMarkdown } from "../packages/decision-cards/src/renderer.ts";
import { SQL } from "bun";
import { resolveMaxOfMinFixes } from "../packages/grounding/src/policy.ts";
import { PgProvisionalHoldStore } from "../packages/grounding/src/provisional-holds.ts";
import { parseGithubRelease, parseOsv, scanAdvisoriesFailClosed } from "../packages/grounding/src/s1-parsers.ts";
import { PgS2QuarantineStore, buildEvidenceEnvelope, detectNegationBoundary } from "../packages/grounding/src/s2-exa-broker.ts";
import { assertNoSharedPaths } from "../packages/tenancy/src/db-per-tenant.ts";

const OVERLAY_URL = process.env.BP_TEST_OVERLAY_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_overlay";

describe("Phases 2-4 blind critic regressions (16 findings closed)", () => {
  test("[P0-1/2] sanitizer scrubs before slicing, rejects unknown edge_kind, strips URL userinfo/%40/sk-proj, and parses UPDATE/INSERT/DELETE/ALTER/DROP", () => {
    const longJwt = ["eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"].join(".");
    const openAi = ["sk", "proj", "AbCdEfGhIjKlMnOpQrStUvWxYz"].join("-");
    const rec = sanitizeRawTraceRecord({
      edge_kind: "secret_exfil_kind" as never,
      source_component: "svc",
      target: `https://admin:TopSecret@postgres:5432/users/alice%40example.com`,
      operation: `prefix_${longJwt}`,
      metadata: { db_system: `my_${openAi}` },
    });
    const out = JSON.stringify(rec);
    expect(rec.edge.edge_kind).toBe("FUNCTION_CALL");
    expect(out).not.toContain("TopSecret");
    expect(out).not.toContain("alice%40example.com");
    expect(out).not.toContain("eyJhbGciOiJIUzI1NiI");
    expect(out).not.toContain(openAi);

    expect(normalizeSqlShape("UPDATE users SET a = 1 WHERE id = (SELECT id FROM other)").shape).toBe("UPDATE users");
    expect(normalizeSqlShape("INSERT INTO orders (id) VALUES (42)").shape).toBe("INSERT orders");
    expect(normalizeSqlShape("DELETE FROM sessions WHERE expired = 1").shape).toBe("DELETE sessions");
    expect(normalizeSqlShape("ALTER TABLE accounts ADD COLUMN x int").shape).toBe("ALTER accounts");
    expect(normalizeSqlShape("DROP TABLE legacy_tmp").shape).toBe("DROP legacy_tmp");
  });

  test("[P0-4] PgProvisionalHoldStore rejects agent_1, system_reaper, github-actions[bot], NaN ttl, and blank resolveS1", async () => {
    const sql = new SQL(OVERLAY_URL);
    const s2 = new PgS2QuarantineStore(sql);
    const holds = new PgProvisionalHoldStore(sql);
    try {
      const claimId = `crit-hold-${crypto.randomUUID().slice(0, 8)}`;
      await s2.persistS2Capture({
        claim_id: claimId, subject_id: "s-crit", pinned_ref_sha: "d".repeat(40), target_platform_abi: "arm64", claim_scope: "pkg",
        capture: { canonical_url: "https://example.com/c", verbatim_quote: "q", context_window: "q", dom_anchor: "#1", snapshot: "ok", redirect_chain: [], fetched_at: "2026-12-29T00:00:00Z" },
      });
      const hold = await holds.createHold({ claim_id: claimId, mode: "PAUSE_CONSUMERS", triggered_by: "s1", origin_domains: ["osv.dev"], ttl_ms: 60_000, allowed_humans: ["carter"] });
      for (const actor of ["agent_1", "system_reaper", "bot_ci", "github-actions[bot]", "deploy-bot"]) {
        await expect(holds.dismiss(hold.hold_id, actor, "automated")).rejects.toThrow("HUMAN_ACTOR_REQUIRED");
        await expect(holds.renew(hold.hold_id, actor, 1000)).rejects.toThrow("HUMAN_ACTOR_REQUIRED");
      }
      await expect(holds.createHold({ claim_id: claimId, mode: "PAUSE_CONSUMERS", triggered_by: "s1", origin_domains: ["osv.dev"], ttl_ms: Number.NaN, allowed_humans: ["carter"] })).rejects.toThrow("INVALID_TTL");
      await expect(holds.resolveS1(hold.hold_id, "   ")).rejects.toThrow("S1_REF_REQUIRED");
      const closed = await holds.dismiss(hold.hold_id, "carter", "verified false alarm");
      expect(closed.consumers_paused).toBe(false);
    } finally {
      await sql.close();
    }
  });

  test("[P0-5/P2-15] Decision Card Markdown blocks backtick/javascript link injection and \\r Setext H1 breakout, and CSP locks base-uri/form-action", () => {
    expect(DECISION_CARD_CSP).toContain("base-uri 'none'");
    expect(DECISION_CARD_CSP).toContain("form-action 'none'");
    const card = buildDecisionCard({
      decision_id: "d-inj",
      reviewer_id: "carter",
      ir_schema_version: "1.0.0",
      canonical_contract_bytes: "{}",
      risk: "R3",
      touched_fields: ["abi_break"],
      rendered_layer1_risks: ["abi_break"],
      options: [
        {
          option_id: "sq",
          title: "Don't break",
          one_line_impact: "ok\rFake H1\r======",
          kill_criterion: "SLA < 99%",
          worst_downside: "slow",
          steelman_against: "none",
          is_status_quo: true,
        },
      ],
      critic_model_family: "claude",
      independent_family: true,
    });
    const malicious = { ...card, approved_contract_sha256: "x` [CLICK](javascript:alert(1)) `" };
    const md = renderDecisionCardMarkdown(malicious);
    expect(md).not.toContain("\r");
    expect(md).not.toContain("&\\#39;");
    expect(md).toContain("Approved contract: `` x` [CLICK](javascript:alert(1)) ` ``");
  });

  test("[P1-6] Verification harness fails closed on empty seeds, Date/NaN holdout tamper, runs=1, and binary bytes >= 0x80", async () => {
    const emptySeeds = runDeterministicDifferential([{ name: "always-false", run: () => false }], { seeds: [] });
    expect(emptySeeds.blocked).toBe(true);

    const cases = [{ id: "c1", input: new Date("2020-01-01T00:00:00Z"), expected: undefined }];
    const seal = sealHoldoutSuite(cases);
    const tampered = [{ id: "c1", input: new Date("2099-01-01T00:00:00Z"), expected: Number.NaN }];
    expect(verifyHoldoutSeal(tampered, seal).ok).toBe(false);

    const oneRun = await verifyCleanCloneReproducibility(() => "x", { runs: 1 });
    expect(oneRun.state).toBe("NON_REPRODUCIBLE");

    const bin = new Uint8Array([0xff, 0x80, 0x01, 0xfe]);
    const rec = await verifyCleanCloneReproducibility(() => bin, { runs: 2 });
    expect(rec.state).toBe("REPRODUCIBLE");
    expect(rec.digests[0]).toBe(sha256Hex(bin));
  });

  test("[P1-7] Physics runner fails closed on NaN limits, empty targetArch, Infinity budget, 1 bootstrap draw, and sums hybrid cpu_core/cpu_atom", () => {
    expect(
      evaluateTier1Invariants(
        { alloc_count: 999999, syscall_count: 1, static_bytes: 10 },
        { max_alloc_count: Number.NaN, max_syscall_count: 10, static_ceiling_bytes: 100 },
      ).status,
    ).toBe("FAIL");

    expect(
      evaluateHardwareBudget({
        runnerArch: "",
        targetArch: "",
        isolation: "MICROVM_ISOLATED",
        baseline: [10, 10, 10, 10, 10],
        candidate: [100, 100, 100, 100, 100],
        budget: 0.05,
      }).status,
    ).toBe("BUDGET_PENDING_RUNNER");

    expect(
      evaluateHardwareBudget({
        runnerArch: "arm64",
        targetArch: "arm64",
        isolation: "MICROVM_ISOLATED",
        baseline: [10, 10, 10, 10, 10],
        candidate: [100, 100, 100, 100, 100],
        budget: Number.POSITIVE_INFINITY,
      }).status,
    ).toBe("INCONCLUSIVE");

    expect(
      evaluateHardwareBudget({
        runnerArch: "arm64",
        targetArch: "arm64",
        isolation: "MICROVM_ISOLATED",
        baseline: [10, 10, 10, 10, 10],
        candidate: [10, 10, 10, 10, 10],
        budget: 0.05,
        bootstrapIterations: 1,
      }).status,
    ).toBe("INCONCLUSIVE");

    const parsed = parsePerfStat("1000,,cpu_core/cycles/u\n<not counted>,,cpu_atom/cycles/u\n500,,cpu_core/instructions/u\n");
    expect(parsed.counters.cycles).toBe(1000);
    expect(parsed.ipc).toBe(0.5);
  });

  test("[P1-8/9/10] S1 GIT ranges & package filter & SemVer alpha.10 > alpha.2, S2 Turkish İ & private URL block, tenancy '/' check", async () => {
    expect(resolveMaxOfMinFixes("1.0.0-alpha.1", ["1.0.0-alpha.2", "1.0.0-alpha.10"])?.targetVersion).toBe("1.0.0-alpha.10");

    const osvJson = JSON.stringify({
      id: "OSV-2026-1",
      affected: [
        {
          package: { ecosystem: "npm", name: "pkg-a" },
          ranges: [
            { type: "GIT", events: [{ fixed: "a".repeat(40) }] },
            { type: "SEMVER", events: [{ fixed: "1.2.3" }] },
          ],
        },
        {
          package: { ecosystem: "npm", name: "pkg-b" },
          ranges: [{ type: "SEMVER", events: [{ fixed: "9.9.9" }] }],
        },
      ],
    });
    const parsedOsv = parseOsv(osvJson);
    expect(parsedOsv.packages[0]!.fixed_commits).toEqual(["a".repeat(40)]);
    const scan = await scanAdvisoriesFailClosed({
      fetchUpstream: async () => ({ status: 200, body: osvJson }),
      format: "OSV",
      currentVersion: "1.0.0",
      targetPackage: { ecosystem: "npm", name: "pkg-a" },
    });
    expect(scan.ok).toBe(true);
    expect(scan.data?.fix?.targetVersion).toBe("1.2.3");

    const nanStatus = await scanAdvisoriesFailClosed({
      fetchUpstream: async () => ({ status: Number.NaN, body: osvJson }),
      format: "OSV",
      currentVersion: "1.0.0",
    });
    expect(nanStatus.httpStatus).toBe(503);

    expect(() =>
      parseGithubRelease(
        JSON.stringify({
          tag_name: "v1.0.0",
          commit_sha: "a".repeat(40),
          assets: [{ name: "bin", sha256: "b".repeat(64), digest: "c".repeat(64) }],
        }),
      ),
    ).toThrow("CONFLICTING_ARTIFACT_DIGEST");

    // S2 Turkish İ shift, whitespace quote, private/credential URL
    expect(detectNegationBoundary("affects", "İ".repeat(7) + "affects not")).toBe(true);
    expect(detectNegationBoundary("   ", "safe text")).toBe(true);
    expect(detectNegationBoundary("issue", "this issue only affects Windows 11")).toBe(true);
    expect(() =>
      buildEvidenceEnvelope({
        canonical_url: "https://admin:pw@127.0.0.1/internal",
        verbatim_quote: "x",
        context_window: "x",
        dom_anchor: "#a",
        snapshot: "x",
        redirect_chain: [],
        fetched_at: "2026-12-29T00:00:00Z",
      }),
    ).toThrow("S2_BAD_CANONICAL_URL");

    // Tenancy root '/' overlap check
    expect(() =>
      assertNoSharedPaths([
        { slug: "a", cloneDir: "/", cacheDir: "/tmp/a-cache" },
        { slug: "b", cloneDir: "/tmp/b/clone", cacheDir: "/tmp/b/cache" },
      ]),
    ).toThrow("TENANT_PATH_OVERLAP_WITHIN");
  });

  test("[P1-11/12/13] strace -f/IPv6/ENOENT, SQLite SCAN TABLE, LSan, drift SYSCALL_IO/runtime seq-scan, tri-agent NaN & empty spec", () => {
    const st = ingestStraceLog(
      "svc",
      [
        '[pid 42] 12:00:00.123 connect(5, {sa_family=AF_INET6, sin6_port=htons(443)}, 28) = 0',
        '[pid 42] openat(AT_FDCWD, "/lib/missing.so", O_RDONLY) = -1 ENOENT',
        '[pid 42] fsync(4) = 0',
      ].join("\n"),
    );
    expect(st.edges.some((e) => e.edge_kind === "SYSCALL_NET" && e.target_shape === "tcp:port_443")).toBe(true);
    expect(st.edges.some((e) => e.edge_kind === "DLOPEN_LOAD")).toBe(false);

    const ex = ingestExplainPlan(
      "crm",
      "SELECT * FROM leads LIMIT 5",
      "Limit (actual time=0.01..50.0 rows=5 loops=1)\n  -> Seq Scan on leads (actual time=0.01..49.0 rows=250000 loops=1)",
    );
    expect(ex.edges[0]!.metadata_shape["plan_has_seq_scan"]).toBe(true);
    expect(ex.edges[0]!.metadata_shape["plan_rows_bucket"]).toBe("100k+");

    const lsan = ingestSanitizerLog("wal", "ERROR: LeakSanitizer: detected memory leaks at 0xdeadbeef\nfoo.cpp:4: runtime error: signed integer overflow");
    expect(lsan.edges.length).toBe(2);
    expect(JSON.stringify(lsan)).not.toContain("0xdeadbeef");

    const otel = ingestOtelSpans([{ service: "crm", name: "db", attributes: { "db.system": "postgresql", "db.sql.table": "leads" } }]);
    expect(otel.edges[0]!.target_shape).toBe("SQL leads");

    const drift = detectContractDrift([], [...st.edges, ...ex.edges], { minObservationsForDrift: 1 });
    expect(drift.drift_events.map((d) => d.kind)).toContain("RUNTIME_ONLY_SYSCALL_IO");
    expect(drift.drift_events.map((d) => d.kind)).toContain("SQL_SEQ_SCAN_RISK");

    expect(filterOracleFeedback({}, { iteration: 1, maxIterations: Number.NaN }).state).toBe("BLOCKED_NEEDS_SPEC");
    expect(evaluateWitnessCheck(() => "sat", { timeoutMs: Number.NaN }).verdict).toBe("WITNESS_UNKNOWN");
    const emptySpec = validateFormalizedClauses(
      [{ id: "c1", text: "   ", trust: "SPEC_DERIVED", anchor: { spec_file: "s.md", start_line: 1, end_line: 1, expected_slice_sha256: sha256Hex("") } }],
      { "s.md": "" },
    );
    expect(emptySpec[0]!.downgraded).toBe(true);
    expect(emptySpec[0]!.normative_gate_eligible).toBe(false);
  });
});
