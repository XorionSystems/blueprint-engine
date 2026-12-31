import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { checkExternalApiDrift, detectSemanticPrDrift, evaluateRolloutChoreography, formatCheckRolloutMcpResult, isCompatible, makeDeployPointerNode, readDeployPointer, rolloutFromSpecs, upsertDeployPointer, type BoundarySpec, type CompatResult, type ConsumerContract, type Field } from "../packages/forge/truth1-static/boundary-compat.ts";
import { graduateBugfixContract, inferShadowContracts } from "../packages/ingest/src/shadow-contracts.ts";
import { evaluateContractPacks, formatCheckPacksMcpResult, formatPrContractDiff, listContractPacks, selectSpeedGear } from "../packages/governance/src/contract-packs.ts";
import { runBpGateCli } from "../packages/governance/src/bp-gate-cli.ts";

const spec = (kind: BoundarySpec["kind"], fields: Record<string, Field>, migration?: string[]): BoundarySpec => ({ id: kind === "sql" ? "db:core/public.invoices" : kind === "event" ? "event:bus/orders.created" : kind === "env" ? "env:api/DB_URL" : "http:api/GET/x", kind, fields, ...(migration ? { migration } : {}) });
const reader = (reads: ConsumerContract["reads"], extra: Partial<ConsumerContract> = {}): ConsumerContract => ({ reader: "repo-b:billing-worker", reads, ...extra });
const ok = (): CompatResult => ({ ok: true, direction: "x", warnings: [], destroys_live_data: false });
const bad = (destroys = false): CompatResult => ({ ok: false, code: "BREAKING", direction: "x", witness: "w", warnings: [], destroys_live_data: destroys });

describe("license", () => {
  test("Apache-2.0 everywhere", () => {
    expect(JSON.parse(readFileSync("package.json", "utf8")).license).toBe("Apache-2.0");
    expect(readFileSync("LICENSE", "utf8")).toContain("Apache License");
    expect(readFileSync("LICENSE", "utf8")).toContain("Copyright 2026 Carter Schaefer / Xorion Systems LLC");
    expect(readFileSync("README.md", "utf8")).toContain("Apache-2.0");
    expect(readFileSync("README.md", "utf8")).not.toContain("AGPL");
  });
});

describe("SQL expand-and-contract", () => {
  const o = spec("sql", { status: { type: "text", nullable: true }, id: { type: "bigint" } });
  const c = reader({ status: { type: "string", nullable: true }, id: {} });
  test("expand-safe: nullable col, defaulted col, concurrent index", () => {
    const n = spec("sql", { ...o.fields, a: { type: "text", nullable: true }, b: { type: "int", default: 0 } }, ["CREATE INDEX CONCURRENTLY i ON invoices(id)", "CREATE TABLE t(x int)"]);
    expect(isCompatible(o, n, c).ok).toBe(true);
  });
  test("breaking: drop, narrowing, NOT NULL w/o default, unvalidated CHECK, FK cascade", () => {
    const drop = isCompatible(o, spec("sql", { id: o.fields.id! }), c);
    expect(drop.ok).toBe(false);
    expect(drop.destroys_live_data).toBe(true);
    expect(drop.witness).toContain("repo-b:billing-worker reads db:core/public.invoices.status");
    expect(isCompatible(o, spec("sql", { ...o.fields, id: { type: "int" } }), c).witness).toContain("bigint -> int");
    expect(isCompatible(spec("sql", { s: { type: "text", nullable: true } }), spec("sql", { s: { type: "text" } }), reader({ s: { nullable: true } })).code).toBe("BREAKING");
    expect(isCompatible(o, spec("sql", o.fields, ["ALTER TABLE t ADD CONSTRAINT c CHECK (x>0)"]), c).code).toBe("UNSAFE_MIGRATION");
    expect(isCompatible(o, spec("sql", o.fields, ["ALTER TABLE t ADD CONSTRAINT c CHECK (x>0) NOT VALID"]), c).ok).toBe(true);
    expect(isCompatible(o, spec("sql", o.fields, ["ALTER TABLE t ADD FOREIGN KEY (a) REFERENCES b(id) ON DELETE CASCADE"]), c).ok).toBe(false);
    expect(isCompatible(o, spec("sql", o.fields, ["DROP TABLE invoices"]), c).destroys_live_data).toBe(true);
    expect(isCompatible(o, spec("sql", { ...o.fields, req: { type: "text" } }), c).ok).toBe(false);
  });
  test("nullability drop witness", () => {
    const r = isCompatible(spec("sql", { status: { type: "text" } }), spec("sql", { status: { type: "text", nullable: true } }), reader({ status: { type: "string" } }));
    expect(r.ok).toBe(false);
  });
});

describe("HTTP / schema kinds", () => {
  const o = spec("http", { name: { type: "string" }, kind: { type: "string", enum: ["a", "b"] } });
  test("breaking vs compatible + exhaustive-enum advisory", () => {
    const c = reader({ name: {}, kind: { exhaustive_enum: true } });
    expect(isCompatible(o, spec("http", { kind: o.fields.kind! }), c).ok).toBe(false);
    expect(isCompatible(o, spec("http", { ...o.fields, name: { type: "number" } }), c).ok).toBe(false);
    expect(isCompatible(o, spec("http", { ...o.fields, req: { type: "string" } }), c).ok).toBe(false);
    expect(isCompatible(o, spec("http", { name: o.fields.name!, kind: { type: "string", enum: ["a"] } }), c).ok).toBe(false);
    const add = isCompatible(o, spec("http", { name: o.fields.name!, kind: { type: "string", enum: ["a", "b", "c"] }, opt: { type: "string", nullable: true } }), c);
    expect(add.ok).toBe(true);
    expect(add.warnings.length).toBe(1);
    expect(isCompatible(o, spec("http", { name: o.fields.name!, kind: { type: "string", enum: ["a", "b", "c"] } }), reader({ name: {}, kind: {} })).warnings).toEqual([]);
  });
});

describe("env + async events", () => {
  test("ENV_MISSING and BREAKING_CUTOVER", () => {
    const o = spec("env", { DB_URL: { type: "string" } });
    expect(isCompatible(o, spec("env", {}), reader({ DB_URL: {} })).code).toBe("ENV_MISSING");
    const ren = spec("env", { DATABASE_URL: { type: "string", renamed_from: "DB_URL" } });
    expect(isCompatible(o, ren, reader({ DB_URL: {} })).code).toBe("BREAKING_CUTOVER");
    expect(isCompatible(o, ren, reader({ DB_URL: { dual_read: "DATABASE_URL" } })).ok).toBe(true);
  });
  test("queues evaluate BOTH directions", () => {
    const old = spec("event", { id: { type: "string" } });
    const c = reader({ id: {} }, { new_reads: { id: {}, tenant: { type: "string" } } });
    const r = isCompatible(old, spec("event", { id: { type: "string" }, tenant: { type: "string", nullable: true } }), c);
    expect(r.ok).toBe(false);
    expect(r.direction).toBe("oldQueuedMessage->newConsumer");
    const r2 = isCompatible(old, spec("event", { id: { type: "number" } }), reader({ id: {} }, { new_reads: { id: {} } }));
    expect(r2.direction).toBe("newProducer->oldConsumer");
    expect(r2.ok).toBe(false);
    expect(isCompatible(old, old, reader({ id: {} }, { new_reads: { id: {} } })).ok).toBe(true);
  });
});

describe("RD-6 semantic drift", () => {
  const f = (sem: Field["sem"]): BoundarySpec => spec("http", { amount: { type: "number", sem } });
  const cases: [Field["sem"], Field["sem"]][] = [[{ unit: "cents" }, { unit: "usd" }], [{ tz: "UTC" }, { tz: "local" }], [{ tenant_isolation: true }, { tenant_isolation: false }], [{ idempotency_key: true }, {}]];
  test.each(cases)("%j -> %j", (a, b) => {
    const r = isCompatible(f(a), f(b), reader({ amount: {} }));
    expect(r.ok).toBe(false);
    expect(r.code).toBe("SEMANTIC_DRIFT");
  });
  test("diff hazards", () => {
    expect(detectSemanticPrDrift("-  WHERE tenant_id = $1\n+  WHERE true")).toContain("tenant_id filter removed");
    expect(detectSemanticPrDrift("-  INSERT ... ON CONFLICT DO NOTHING")).toContain("ON CONFLICT/FOR UPDATE dropped");
    expect(detectSemanticPrDrift("-price_cents * 100\n+price_cents * 10")).toContain("currency/cents multiplier altered");
    expect(detectSemanticPrDrift("-x = toUTC(t)\n+x = localtime(t)")).toContain("UTC -> local conversion");
    expect(detectSemanticPrDrift("+ const y = 1")).toEqual([]);
  });
});

describe("External API drift radar", () => {
  const calls = { "ext:stripe/2024-06-20/charges": ["amount"] };
  test("0 alerts on unused endpoint; targeted on active shape", () => {
    expect(checkExternalApiDrift([{ id: "ext:stripe/2024-06-20/refunds", detail: "removed" }], calls)).toEqual([]);
    expect(checkExternalApiDrift([{ id: "ext:stripe/2024-06-20/charges", field: "currency", detail: "x" }], calls)).toEqual([]);
    expect(checkExternalApiDrift([{ id: "ext:stripe/2024-06-20/charges", field: "amount", detail: "type changed" }], calls)).toHaveLength(1);
  });
});

describe("rollout choreography", () => {
  const v = (i: Parameters<typeof evaluateRolloutChoreography>[0]) => evaluateRolloutChoreography(i).verdict;
  test("all verdicts", () => {
    expect(v({})).toBe("SAFE_ANY_ORDER");
    expect(v({ dbNew_appLive: bad() })).toBe("DEPLOY_APP_FIRST_THEN_MIGRATE");
    expect(v({ dbLive_appNew: bad() })).toBe("MIGRATE_EXPAND_FIRST_THEN_DEPLOY_APP");
    expect(v({ dbNew_appLive: bad(), dbLive_appNew: bad() })).toBe("EXPAND_CONTRACT_REQUIRED");
    expect(v({ dbNew_appLive: bad(true), dbLive_appNew: ok() })).toBe("ROLLBACK_UNSAFE");
    expect(v({ dbNew_appLive: bad(true), dbLive_appNew: bad(), pNew_cLive: bad() })).toBe("ROLLBACK_UNSAFE");
    expect(v({ pNew_cLive: bad() })).toBe("DEPLOY_CONSUMER_FIRST");
    expect(v({ pLive_cNew: bad() })).toBe("DEPLOY_PRODUCER_FIRST");
    expect(v({ pNew_cLive: bad(), pLive_cNew: bad() })).toBe("EXPAND_CONTRACT_REQUIRED");
  });
  test("pointer round-trip via duck-typed store, zero tables", async () => {
    const seen: any[] = [];
    const store = { async ingestNode(n: any) { seen.push(n); return { ...n, overlay_seq: 7 }; } };
    const p = await upsertDeployPointer(store, "prod", "api", { git_commit_sha: "abc", boundary_contract_shas: ["b", "a"] });
    expect(seen[0].logical_node_id).toBe("deploy:prod:api");
    expect(p.overlay_seq).toBe(7);
    expect(readDeployPointer({ ...makeDeployPointerNode("prod", "api", p), overlay_seq: 7 })).toEqual({ git_commit_sha: "abc", boundary_contract_shas: ["a", "b"], overlay_seq: 7 });
  });
  test("MCP result <2KB, _prefix first, 4 booleans", () => {
    const r = evaluateRolloutChoreography({ dbNew_appLive: { ...bad(true), witness: "x".repeat(900) } });
    const m = formatCheckRolloutMcpResult({ ...r, witnesses: Array(10).fill("y".repeat(900)) });
    expect(Object.keys(m.structuredContent)[0]).toBe("_prefix");
    expect(m.content[0]!.text.length).toBeLessThan(2048);
    expect(m.structuredContent.verdict).toBe("ROLLBACK_UNSAFE");
    expect(typeof m.structuredContent.dbLive_appNew).toBe("boolean");
  });
  test("bp-gate check-rollout end-to-end", async () => {
    const o = spec("sql", { s: { type: "text" } }), n = spec("sql", {});
    const path = `/tmp/eng5-rollout-${process.pid}.json`;
    await Bun.write(path, JSON.stringify({ dbNew_appLive: { old: o, new: n, consumer: reader({ s: {} }) } }));
    const r = await runBpGateCli(["check-rollout", "--input", path]);
    expect(r.exitCode).toBe(1);
    expect(r.output).toContain("ROLLBACK_UNSAFE");
    expect(rolloutFromSpecs({}).verdict).toBe("SAFE_ANY_ORDER");
    expect((await runBpGateCli(["check-rollout"])).exitCode).toBe(2);
  });
});

describe("shadow contracts", () => {
  test("ranking + confirm only on risky", () => {
    const c = inferShadowContracts([{ path: "a.ts", text: "refund(amount_cents)\nassert(x)" }, { path: "b.sql", text: "DROP COLUMN x" }]);
    expect(c[0]!.evidence_score).toBeGreaterThanOrEqual(c[1]!.evidence_score);
    for (const x of c) expect(x.human_confirm_required).toBe(x.risk_boundary !== "none");
    expect(c.find((x) => x.risk_boundary === "none")!.human_confirm_required).toBe(false);
  });
  test("single-line JSONL", () => {
    const l = graduateBugfixContract({ id: "c1", rule: "a\nb c", source: "s", risk_boundary: "none" });
    expect(l.includes("\n")).toBe(false);
    expect(l.includes(" ")).toBe(false);
    expect(JSON.parse(l).schema).toBe("bp-shadow-contract/1");
    expect(JSON.parse(l).human_confirm_required).toBe(false);
    expect(JSON.parse(graduateBugfixContract({ id: "c", rule: "r", source: "s", risk_boundary: "money" })).human_confirm_required).toBe(true);
  });
});

describe("contract packs", () => {
  const bad6 = [
    { path: "a.sql", text: "SET search_path = x;" }, { path: "db.ts", text: "new Database('x.db')" },
    { path: "wh.ts", text: "import stripe; // webhook handler\nreq.body" }, { path: "p.json", text: '{"Action": "*"}' },
    { path: "c.tsx", text: '"use client"\nimport "server-only"' }, { path: "q.hpp", text: 'extern "C" std::string f(); // SPSC' },
  ];
  test("6 packs pinned, each catches its footgun, clean passes", () => {
    expect(listContractPacks().map((p) => p.id)).toEqual(["pg-pgbouncer-tx@1.0.0", "sqlite-wal-fk@1.0.0", "stripe-webhook-idempotency@1.0.0", "aws-iam-ddb-eb@1.0.0", "react-next-boundary@1.0.0", "cpp23-abi-spsc@1.0.0"]);
    const hit = new Set(evaluateContractPacks(bad6).map((f) => f.pack));
    expect(hit.size).toBe(6);
    const clean = [{ path: "a.sql", text: "SET LOCAL x = 1; select pg_advisory_xact_lock(1)" }, { path: "db.ts", text: "new Database(); PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL" },
      { path: "wh.ts", text: "stripe webhook constructEvent(); event.id" }, { path: "c.tsx", text: '"use client"\nexport const A = 1' }, { path: "q.hpp", text: "SPSC alignas(64) std::atomic<int> h;" }];
    expect(evaluateContractPacks(clean)).toEqual([]);
    expect(formatCheckPacksMcpResult(evaluateContractPacks(bad6)).content[0]!.text.length).toBeLessThan(2048);
    expect(Object.keys(formatCheckPacksMcpResult([]).structuredContent)[0]).toBe("_prefix");
  });
  test("bp-gate packs", async () => {
    expect((await runBpGateCli(["packs", "--list"])).output).toContain("cpp23-abi-spsc@1.0.0");
    expect((await runBpGateCli(["packs", "--check", "package.json"])).exitCode).toBe(0);
  });
});

describe("PR contract diff + gears", () => {
  const F = { status: "BREAKING", authority: "SCHEMA_VERIFIED", confidence: 0.99 };
  test("<=10 lines, suppression, honest repro, sanitize", () => {
    const many = Array.from({ length: 30 }, (_, i) => ({ ...F, id: `id${i}`, witness: `w${i}` }));
    expect(formatPrContractDiff(many).length).toBeLessThanOrEqual(10);
    expect(formatPrContractDiff([{ ...F, id: "a", authority: "LEXICAL_CANDIDATE" }])).toEqual([]);
    expect(formatPrContractDiff([{ ...F, id: "a", confidence: 0.5, witness: "w" }])).toEqual([]);
    expect(formatPrContractDiff([{ ...F, id: "a", status: "PWNED", witness: "w" }])).toEqual([]);
    expect(formatPrContractDiff([{ ...F, id: "a", witness: "w" }]).join("\n")).not.toContain("repro");
    const withRepro = formatPrContractDiff([{ ...F, id: "a\n[x](y)", confidence: 1, witness: "w‮<b>", repro: "r1" }]).join("\n");
    expect(withRepro).toContain("repro: r1");
    expect(withRepro).not.toMatch(/[<>\[\]‮]/);
  });
  test("3 gears", () => {
    expect(selectSpeedGear(["README.md"])).toBe("gear1_inner");
    expect(selectSpeedGear(["src/a.ts"])).toBe("gear2_pr");
    expect(selectSpeedGear(["migrations/001.sql"])).toBe("gear3_risk");
  });
});
