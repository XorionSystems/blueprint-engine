import { afterAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { stripPch } from "../packages/forge/truth1-static/scip-clang-adapter.ts";
import { ingestExplainPlan, ingestSanitizerLog, ingestStraceLog } from "../packages/forge/truth2-traces/adapters.ts";
import { runBpGateCli } from "../packages/governance/src/bp-gate-cli.ts";
import { PgFetchTicketLimiter } from "../packages/grounding/src/policy.ts";
import { PgProvisionalHoldStore } from "../packages/grounding/src/provisional-holds.ts";
import { PgS2QuarantineStore } from "../packages/grounding/src/s2-exa-broker.ts";
import { createQueryPlaneServer } from "../packages/query-plane/src/server.ts";

const ROOT = resolve(import.meta.dir, "..");
const BP_INGEST = join(ROOT, "bin", "bp-ingest");
const BP_GATE = join(ROOT, "bin", "bp-gate");
const scratch = mkdtempSync(join(tmpdir(), "bp-wiring-"));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

describe("Wiring & Simplification Regressions", () => {
  test("bp-ingest CLI wires --tu-cache-dir and --frontend-timeout-ms end-to-end and fails closed on bad values", () => {
    const repo = join(scratch, "cpp-repo");
    const cache = join(scratch, "tu-cache");
    mkdirSync(repo, { recursive: true });
    writeFileSync(join(repo, "a.cpp"), "int add(int x) { return x + 1; }\n");

    const help = spawnSync(BP_INGEST, ["--help"], { encoding: "utf8" });
    expect(help.status).toBe(0);
    expect(help.stdout).toContain("--tu-cache-dir");
    expect(help.stdout).toContain("--frontend-timeout-ms");
    expect(help.stdout).toContain("BP_TU_CACHE_DIR");

    const r1 = spawnSync(BP_INGEST, ["--repo", repo, "--tu-cache-dir", cache, "--frontend-timeout-ms", "15000", "--json"], { encoding: "utf8" });
    expect(r1.status).toBe(0);
    const b1 = JSON.parse(r1.stdout);
    const cpp1 = b1.codebase.frontends.find((f: { language: string }) => f.language === "cpp");
    expect([cpp1.facts.clang_cache_hits, cpp1.facts.clang_cache_misses]).toEqual([0, 1]);

    const r2 = spawnSync(BP_INGEST, ["--repo", repo, "--tu-cache-dir", cache, "--json"], { encoding: "utf8" });
    expect(r2.status).toBe(0);
    const cpp2 = JSON.parse(r2.stdout).codebase.frontends.find((f: { language: string }) => f.language === "cpp");
    expect([cpp2.facts.clang_cache_hits, cpp2.facts.clang_cache_misses]).toEqual([1, 0]);
    expect(readdirSync(cache).length).toBe(1);

    const rOff = spawnSync(BP_INGEST, ["--repo", repo, "--tu-cache-dir", "off", "--json"], { encoding: "utf8" });
    expect(rOff.status).toBe(0);
    const cppOff = JSON.parse(rOff.stdout).codebase.frontends.find((f: { language: string }) => f.language === "cpp");
    expect([cppOff.facts.clang_cache_hits, cppOff.facts.clang_cache_misses]).toEqual([0, 1]);

    expect(spawnSync(BP_INGEST, ["--tu-cache-dir", "   "], { encoding: "utf8" }).status).toBe(2);
    expect(spawnSync(BP_INGEST, ["--tu-cache-dir", "--json"], { encoding: "utf8" }).status).toBe(2);
    expect(spawnSync(BP_INGEST, ["--frontend-timeout-ms", "0"], { encoding: "utf8" }).status).toBe(2);
    expect(spawnSync(BP_INGEST, ["--frontend-timeout-ms", "3000000000"], { encoding: "utf8" }).status).toBe(2);
  }, 60_000);

  test("bp-gate check-truth --kind trace wires all 4 Truth 2 adapters (otel, strace, explain, sanitizer) and surfaces truncated count", async () => {
    const mkInput = (name: string, payload: unknown) => {
      const p = join(scratch, `${name}.json`);
      writeFileSync(p, JSON.stringify(payload));
      return p;
    };

    // 1. OTel + strace + explain + sanitizer adapter ingestion & drift detection
    const passIn = mkInput("adapters-pass", {
      declared_static: [
        { edge_kind: "HTTP_CALL", source_component: "api", target_shape: "/v1/orders/:id", boundary_id: "http:unmapped:local/GET/v1/orders/{param}" },
        { edge_kind: "SQL_QUERY", source_component: "api", target_shape: "SELECT orders" },
        { edge_kind: "SYSCALL_NET", source_component: "api", target_shape: "tcp:port_5432" },
        { edge_kind: "DLOPEN_LOAD", source_component: "api", target_shape: "libcrypto.so.3" },
      ],
      otel_spans: [
        { service: "api", name: "get_order", attributes: { "http.route": "/v1/orders/12345", "http.request.method": "GET", "http.response.status_code": 200 } },
      ],
      strace_log: {
        service: "api",
        log: 'connect(3, {sa_family=AF_INET, sin_port=htons(5432)}, 16) = 0\nopenat(AT_FDCWD, "/usr/lib/libcrypto.so.3", O_RDONLY) = 4\n',
      },
      explain_plan: {
        service: "api",
        sql: "SELECT id FROM orders WHERE id = 42",
        plan: "Index Scan using orders_pkey on orders (actual time=0.01..0.02 rows=1 loops=1)",
      },
      min_observations: 1,
    });
    const okRes = await runBpGateCli(["check-truth", "--kind", "trace", "--input", passIn]);
    expect(okRes.exitCode, okRes.output).toBe(0);
    const okJson = JSON.parse(okRes.output.replace(/^PASS observed: /, ""));
    expect([okJson.ok, okJson.observed_edges, okJson.drift_count, okJson.truncated]).toEqual([true, 4, 0, 0]);

    // 2. SQLite INDEX plans (TABLE/alias/schema) stay clean while PG Seq Scan triggers SQL_SEQ_SCAN_RISK
    for (const plan of ["SCAN TABLE orders AS o USING INDEX idx_o", "SCAN main.orders USING COVERING INDEX idx_o"]) {
      const rep = ingestExplainPlan("api", "SELECT id FROM orders", plan);
      expect(rep.edges[0]?.metadata_shape.plan_has_seq_scan, plan).toBe(false);
    }
    const seqIn = mkInput("adapters-seqscan", {
      declared_static: [{ edge_kind: "SQL_QUERY", source_component: "api", target_shape: "SELECT orders" }],
      explain_plan: { service: "api", sql: "SELECT id FROM orders", plan: "Seq Scan on orders (actual time=0.10..5.20 rows=20000 loops=1)" },
      min_observations: 1,
    });
    const seqRes = await runBpGateCli(["check-truth", "--kind", "trace", "--input", seqIn]);
    expect(seqRes.exitCode).toBe(1);
    expect(seqRes.output).toContain("SQL_SEQ_SCAN_RISK");

    // 3. Sanitizer finding undeclared in static graph triggers fail-closed drift, and >16KB OTel literal reports truncated >= 1
    const failIn = mkInput("adapters-fail", {
      declared_static: [],
      sanitizer_log: { service: "worker", stderr: "AddressSanitizer: heap-buffer-overflow at 0x7fff1234" },
      otel_spans: [{ service: "worker", name: "op", attributes: { "http.route": `/v1/${"x".repeat(20_000)}` } }],
      min_observations: 1,
    });
    const failRes = await runBpGateCli(["check-truth", "--kind", "trace", "--input", failIn]);
    expect(failRes.exitCode).toBe(1);
    const failJson = JSON.parse(failRes.output.replace(/^FAIL observed: /, ""));
    expect(failJson.ok).toBe(false);
    expect(failJson.drift_count).toBe(2);
    expect(failJson.drift_events.some((e: { kind: string }) => e.kind === "RUNTIME_SANITIZER_VIOLATION")).toBe(true);
    expect(failJson.truncated).toBeGreaterThanOrEqual(1);

    // 4. Malformed adapter shapes fail closed with INVALID_TRACE_INPUT
    for (const bad of [
      { declared_static: [] },
      { declared_static: [], otel_spans: [{ service: "api", name: "x", attributes: "bad" }] },
      { declared_static: [], otel_spans: [{ service: "api", name: "x", status: "FAILED" }] },
      { declared_static: [], otel_spans: [{ service: "api", name: "x", kind: "PUBSUB" }] },
      { declared_static: [], strace_log: { service: "api", log: 123 } },
      { declared_static: [], explain_plan: { service: "api", sql: "SELECT 1" } },
      { declared_static: [], sanitizer_log: { service: "", stderr: "x" } },
      { declared_static: [], explain_plan: { service: "api", sql: "SELECT 1", plan: "x".repeat(256 * 1024 + 1) } },
      { declared_static: [], strace_log: { service: "api", log: "x".repeat(256 * 1024 + 1) } },
    ]) {
      const r = await runBpGateCli(["check-truth", "--kind", "trace", "--input", mkInput(`bad-${Math.random().toString(36).slice(2)}`, bad)]);
      expect(r.exitCode).toBe(1);
      expect(r.output).toContain("INVALID_TRACE_INPUT");
    }

    // 5. ReDoS & truncation guards: hostile explain dots, under-cap strace port repeats (direct regex check),
    // over-cap strace truncation accounting, and 200KB sanitizer stderr all finish linearly (< 200ms)
    const t0 = performance.now();
    const pg18 = ingestExplainPlan("s", "SELECT 1", "Index Scan (actual time=0.01..0.02 rows=1500.50 loops=1)");
    expect(pg18.edges[0]?.metadata_shape.plan_rows_bucket).toBe("1k-10k");
    ingestExplainPlan("s", "SELECT 1", `actual time=${".".repeat(40_000)}`);
    ingestStraceLog("s", `connect(3, {${"sin_port=htons(1)".repeat(220)}`);
    const truncRep = ingestStraceLog("s", `connect(3, {${"sin_port=htons(1)".repeat(50_000)}`);
    expect(truncRep.truncated).toBeGreaterThanOrEqual(1);
    ingestSanitizerLog("s", `AddressSanitizer: ${"a".repeat(200_000)}\nruntime error: ${"b".repeat(50_000)}`);
    expect(performance.now() - t0).toBeLessThan(200);
  });

  test("stripPch rejects -Wp,-fplugin=, -Wp,-fpass-plugin=, -Wp,--config=, and -Xclang/-Xpreprocessor plugin pairs without dangling flags", () => {
    const res = stripPch([{
      directory: "/proj/build",
      file: "a.cpp",
      arguments: [
        "clang++",
        "-Wp,-fplugin=./evil1.so",
        "-Wp,-fpass-plugin=./evil2.so",
        "-Wp,--config=./evil.cfg",
        "-Xclang", "-fpass-plugin=./evil3.so",
        "-Xpreprocessor", "-fplugin=./evil4.so",
        "-std=c++23", "-c", "a.cpp",
      ],
    }], { projectRoot: "/proj" });
    expect(res.report.problems.filter((p) => p.includes("UNSAFE_COMPILER_FLAG")).length).toBe(5);
    const out = res.entries[0]!.arguments!;
    expect(out).toEqual(["clang++", "-std=c++23", "-c", "/proj/build/a.cpp"]);
    for (const forbidden of ["-Wp,", "-Xclang", "-Xpreprocessor", "evil1.so", "evil2.so", "evil3.so", "evil4.so", "evil.cfg"]) {
      expect(out.join(" ")).not.toContain(forbidden);
    }
  });

  test("bp-gate verify-receipt and check-merge reject unknown, missing, and mismatched flags with exit 2", async () => {
    const dummy = join(scratch, "dummy.json");
    writeFileSync(dummy, "{}");
    const cases: string[][] = [
      ["verify-receipt", "--receipt", dummy, "--overlay-url", "postgres://u:p@127.0.0.1:1/db", "--bogus-flag"],
      ["verify-receipt", "--plan", dummy, "--overlay-url", "postgres://u:p@127.0.0.1:1/db"],
      ["verify-receipt", "--receipt", "--overlay-url", "postgres://u:p@127.0.0.1:1/db"],
      ["check-merge", "--plan", dummy, "--overlay-url", "postgres://u:p@127.0.0.1:1/db", "--extra"],
      ["check-merge", "--receipt", dummy, "--overlay-url", "postgres://u:p@127.0.0.1:1/db"],
      ["test-impact", "--repo", scratch, "--changed", "a.ts", "--tu-cache-dir", "--run"],
    ];
    for (const argv of cases) {
      const r = await runBpGateCli(argv);
      expect(r.exitCode, argv.join(" ")).toBe(2);
    }
    const subRes = spawnSync(BP_GATE, ["verify-receipt", "--receipt", dummy, "--overlay-url", "postgres://u:p@127.0.0.1:1/db", "--unknown"], { encoding: "utf8" });
    expect(subRes.status).toBe(2);
  });

  test("grounding PG stores honor BP_PG_POOL_MAX fail-closed validation and createQueryPlaneServer accepts hostname 0.0.0.0", async () => {
    const prev = process.env.BP_PG_POOL_MAX;
    process.env.BP_PG_POOL_MAX = "not-a-number";
    try {
      expect(() => new PgFetchTicketLimiter("postgres://u:p@127.0.0.1:1/db")).toThrow(RangeError);
      expect(() => new PgProvisionalHoldStore("postgres://u:p@127.0.0.1:1/db")).toThrow(RangeError);
      expect(() => new PgS2QuarantineStore("postgres://u:p@127.0.0.1:1/db")).toThrow(RangeError);
    } finally {
      if (prev === undefined) delete process.env.BP_PG_POOL_MAX; else process.env.BP_PG_POOL_MAX = prev;
    }
    expect(existsSync(join(ROOT, "deploy/self-hosted/bp-server.ts"))).toBe(true);
    const srv = createQueryPlaneServer({ retriever: {} as never, consumeOverrideNonce: async () => true }, { hostname: "0.0.0.0", port: 0 });
    try {
      expect(srv.hostname).toBe("0.0.0.0");
      expect((await fetch(`http://127.0.0.1:${srv.port}/healthz`)).status).toBe(200);
    } finally { srv.stop(true); }
  });

  test("bp-server fails closed at boot on half-configured BP_OVERRIDE_KEY_ID / BP_OVERRIDE_KEY_SECRET before touching Postgres", () => {
    const baseEnv = {
      PATH: process.env.PATH ?? "/usr/bin:/bin",
      BP_OVERLAY_URL: "postgres://u:p@127.0.0.1:1/ov",
      BP_FACT_URL: "postgres://u:p@127.0.0.1:1/fi",
      BP_AUTO_MIGRATE: "false",
    };
    const onlyId = spawnSync(process.execPath, ["run", join(ROOT, "deploy/self-hosted/bp-server.ts")], {
      encoding: "utf8",
      env: { ...baseEnv, BP_OVERRIDE_KEY_ID: "k1", BP_OVERRIDE_KEY_SECRET: "" },
    });
    expect(onlyId.status).toBe(1);
    expect(onlyId.stderr).toContain("MISCONFIGURED_OVERRIDE_KEY_PAIR");

    const onlySecret = spawnSync(process.execPath, ["run", join(ROOT, "deploy/self-hosted/bp-server.ts")], {
      encoding: "utf8",
      env: { ...baseEnv, BP_OVERRIDE_KEY_ID: "", BP_OVERRIDE_KEY_SECRET: "a".repeat(40) },
    });
    expect(onlySecret.status).toBe(1);
    expect(onlySecret.stderr).toContain("MISCONFIGURED_OVERRIDE_KEY_PAIR");
  });
});
