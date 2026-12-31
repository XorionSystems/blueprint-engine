import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { checkExternalApiDrift, deployPointerId, detectSemanticPrDrift, evaluateRolloutChoreography, formatCheckRolloutMcpResult, isCompatible, makeDeployPointerNode, readDeployPointer, rolloutFromSpecs, upsertDeployPointer, type BoundarySpec, type CompatResult, type ConsumerContract, type Field } from "../packages/forge/truth1-static/boundary-compat.ts";
import { graduateBugfixContract, inferShadowContracts } from "../packages/ingest/src/shadow-contracts.ts";
import { evaluateContractPacks, hasLeadingUseClient, formatCheckPacksMcpResult, formatPrContractDiff, listContractPacks, selectSpeedGear } from "../packages/governance/src/contract-packs.ts";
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
    expect(readFileSync("README.md", "utf8")).not.toContain("non-copyleft");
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

const C1 = "c".repeat(40), A = "a".repeat(64), B = "b".repeat(64);
describe("rollout choreography", () => {
  const v = (i: Parameters<typeof evaluateRolloutChoreography>[0]) => evaluateRolloutChoreography(i).verdict;
  const D = (a: CompatResult, b: CompatResult = ok()) => ({ dbNew_appLive: a, dbLive_appNew: b });
  const P = (a: CompatResult, b: CompatResult = ok()) => ({ pNew_cLive: a, pLive_cNew: b });
  test("all verdicts", () => {
    expect(v({})).toBe("UNKNOWN");
    expect(v({ ...P(ok()), ...D(ok()) })).toBe("SAFE_ANY_ORDER");
    expect(v(D(bad()))).toBe("DEPLOY_APP_FIRST_THEN_MIGRATE");
    expect(v(D(ok(), bad()))).toBe("MIGRATE_EXPAND_FIRST_THEN_DEPLOY_APP");
    expect(v(D(bad(), bad()))).toBe("EXPAND_CONTRACT_REQUIRED");
    expect(v(D(bad(true), ok()))).toBe("ROLLBACK_UNSAFE");
    expect(v({ ...D(bad(true), bad()), ...P(bad()) })).toBe("ROLLBACK_UNSAFE");
    expect(v(P(bad()))).toBe("DEPLOY_CONSUMER_FIRST");
    expect(v(P(ok(), bad()))).toBe("DEPLOY_PRODUCER_FIRST");
    expect(v(P(bad(), bad()))).toBe("EXPAND_CONTRACT_REQUIRED");
  });
  test("P1-A: half-axis fails closed; PROTOBUF_TAG_CHANGED is non-orderable", () => {
    expect(v({ dbNew_appLive: bad() })).toBe("UNKNOWN");
    expect(v({ dbLive_appNew: ok() })).toBe("UNKNOWN");
    expect(v({ pNew_cLive: bad() })).toBe("UNKNOWN");
    expect(v({ ...D(ok()), pLive_cNew: ok() })).toBe("UNKNOWN");
    const tag: CompatResult = { ...bad(), code: "PROTOBUF_TAG_CHANGED" };
    expect(v(P(tag))).toBe("EXPAND_CONTRACT_REQUIRED");
  });
  test("P1-1/3/4: destroys on ANY pair, service conflicts, unsafe migrations never exit 0", () => {
    expect(v(D(ok(), bad(true)))).toBe("ROLLBACK_UNSAFE");
    expect(v(P(bad(true)))).toBe("ROLLBACK_UNSAFE");
    expect(v({ ...D(bad()), ...P(bad(), bad()) })).toBe("EXPAND_CONTRACT_REQUIRED");
    expect(v({ ...D(bad()), ...P(bad()) })).toBe("EXPAND_CONTRACT_REQUIRED");
    const unsafe: CompatResult = { ...bad(), code: "UNSAFE_MIGRATION" };
    expect(v(D(unsafe))).toBe("EXPAND_CONTRACT_REQUIRED");
  });
  test("P1-5: empty / typo / unknown kind fail closed", async () => {
    expect(rolloutFromSpecs({}).verdict).toBe("UNKNOWN");
    expect(rolloutFromSpecs([]).verdict).toBe("UNKNOWN");
    const pair = { old: spec("sql", {}), new: spec("sql", {}), consumer: reader({}) };
    expect(rolloutFromSpecs({ dbNew_appLlive: pair }).verdict).toBe("UNKNOWN");
    expect(rolloutFromSpecs({ dbNew_appLive: { ...pair, new: { ...pair.new, kind: "nope" } } }).verdict).toBe("UNKNOWN");
    expect(rolloutFromSpecs({ dbNew_appLive: pair, dbLive_appNew: pair }).verdict).toBe("SAFE_ANY_ORDER");
    const bm = (m: unknown, f: Record<string, unknown> = {}) => rolloutFromSpecs({ dbNew_appLive: { ...pair, new: { ...pair.new, migration: m, fields: f } }, dbLive_appNew: pair }).verdict;
    expect(bm("ALTER TABLE t DROP x")).toBe("UNKNOWN");
    expect(bm(["ok;"], { a: { type: "text", direction: "Request" } })).toBe("UNKNOWN");
    const path = `/tmp/eng5-typo-${process.pid}.json`;
    await Bun.write(path, JSON.stringify({ dbNew_appLlive: pair }));
    expect((await runBpGateCli(["check-rollout", "--input", path])).exitCode).toBe(1);
  });
  test("P1-1: destroys_live_data via dbLive_appNew and pNew_cLive specs", () => {
    const o = spec("sql", { s: { type: "text" } }), n = spec("sql", {});
    expect(rolloutFromSpecs({ dbLive_appNew: { old: o, new: n, consumer: reader({ s: {} }) }, dbNew_appLive: { old: o, new: o, consumer: reader({}) } }).verdict).toBe("ROLLBACK_UNSAFE");
    expect(rolloutFromSpecs({ pNew_cLive: { old: o, new: n, consumer: reader({}) }, pLive_cNew: { old: o, new: o, consumer: reader({}) } }).verdict).toBe("ROLLBACK_UNSAFE");
  });
  test("pointer round-trip via duck-typed store, zero tables", async () => {
    const seen: any[] = [];
    const store = { async ingestNode(n: any) { seen.push(n); return { ...n, overlay_seq: 7 }; } };
    const p = await upsertDeployPointer(store, "prod", "api", { git_commit_sha: C1, boundary_contract_shas: [B, A] });
    expect(seen[0].logical_node_id).toBe("deploy:prod:api");
    expect(p.overlay_seq).toBe(7);
    expect(readDeployPointer({ ...makeDeployPointerNode("prod", "api", p), overlay_seq: 7 })).toEqual({ git_commit_sha: C1, boundary_contract_shas: [A, B], overlay_seq: 7 });
    expect(deployPointerId("prod:api", "x")).not.toBe(deployPointerId("prod", "api:x"));
    expect(() => makeDeployPointerNode("prod", "api", { git_commit_sha: "abc", boundary_contract_shas: [] })).toThrow();
  });
  test("MCP result <2KB, _prefix first, 4 booleans", () => {
    const r = evaluateRolloutChoreography({ dbNew_appLive: { ...bad(true), witness: "x".repeat(900) }, dbLive_appNew: ok() });
    const m = formatCheckRolloutMcpResult({ ...r, witnesses: Array(10).fill("y".repeat(900)) });
    expect(Object.keys(m.structuredContent)[0]).toBe("_prefix");
    expect(Buffer.byteLength(m.content[0]!.text, "utf8")).toBeLessThanOrEqual(2048);
    const cjk = formatCheckRolloutMcpResult({ ...r, witnesses: Array(4).fill("漢".repeat(200)) });
    expect(Buffer.byteLength(cjk.content[0]!.text, "utf8")).toBeLessThanOrEqual(2048);
    expect(m.structuredContent.verdict).toBe("ROLLBACK_UNSAFE");
    expect(typeof m.structuredContent.dbLive_appNew).toBe("boolean");
  });
  test("bp-gate check-rollout end-to-end", async () => {
    const o = spec("sql", { s: { type: "text" } }), n = spec("sql", {});
    const path = `/tmp/eng5-rollout-${process.pid}.json`;
    await Bun.write(path, JSON.stringify({ dbNew_appLive: { old: o, new: n, consumer: reader({ s: {} }) }, dbLive_appNew: { old: o, new: o, consumer: reader({}) } }));
    const r = await runBpGateCli(["check-rollout", "--input", path]);
    expect(r.exitCode).toBe(1);
    expect(r.output).toContain("ROLLBACK_UNSAFE");
    expect((await runBpGateCli(["check-rollout"])).exitCode).toBe(2);
  });
});

describe("P1-2 migration scan + P1-6 variance", () => {
  const o = spec("sql", { status: { type: "text", nullable: true } });
  const run = (m: string[], reads: ConsumerContract["reads"] = {}) => isCompatible(o, spec("sql", o.fields, m), reader(reads));
  test("destructive forms are caught regardless of consumers", () => {
    const stmts = ["ALTER TABLE t DROP COLUMN status;", 'ALTER TABLE t DROP COLUMN "status"', "ALTER TABLE t DROP status", "ALTER TABLE t DROP COLUMN a, DROP COLUMN b", "DROP SCHEMA s CASCADE", "TRUNCATE TABLE t", "DROP TABLE IF EXISTS t;", "DELETE FROM t"];
    for (const m of stmts) expect(run([m]).destroys_live_data).toBe(true);
    expect(run(["ALTER TABLE t DROP COLUMN x, DROP COLUMN status;"], { status: {} }).code).toBe("UNSAFE_MIGRATION");
    expect(run(["ALTER TABLE t DROP CONSTRAINT c"]).destroys_live_data).toBe(false);
    expect(isCompatible(o, spec("sql", {}), reader({})).destroys_live_data).toBe(true);
  });
  test("numeric narrowing, null default, safe widening", () => {
    const t = (a: string, b: string) => isCompatible(spec("sql", { n: { type: a } }), spec("sql", { n: { type: b } }), reader({ n: {} }));
    expect(t("numeric(10,2)", "numeric(8,2)").ok).toBe(false);
    expect(t("numeric(10,2)", "numeric(12,2)").ok).toBe(true);
    expect(t("int", "bigint").ok).toBe(true);
    const nn = isCompatible(spec("sql", { n: { type: "text", nullable: true } }), spec("sql", { n: { type: "text", default: null } }), reader({ n: { nullable: true } }));
    expect(nn.ok).toBe(false);
  });
  test("HTTP request/response variance", () => {
    const f = (direction: "request" | "response", nullable: boolean, extra: Record<string, Field> = {}) => spec("http", { q: { type: "string", nullable, direction }, ...extra });
    expect(isCompatible(f("request", true), f("request", false), reader({})).ok).toBe(false);
    expect(isCompatible(f("request", true), f("request", true, { r: { type: "string", nullable: false, direction: "request" } }), reader({})).ok).toBe(false);
    expect(isCompatible(f("response", false), f("response", false, { r: { type: "string", nullable: false, direction: "response" } }), reader({})).ok).toBe(true);
    expect(isCompatible(f("response", false), f("response", true), reader({ q: {} })).ok).toBe(false);
  });
  test("protobuf tags + graphql input", () => {
    const pb = (tag: number, extra: Record<string, Field> = {}) => spec("protobuf", { id: { type: "int32", tag }, ...extra });
    expect(isCompatible(pb(1), pb(2), reader({})).code).toBe("PROTOBUF_TAG_CHANGED");
    expect(isCompatible(pb(1), pb(1, { x: { type: "string", tag: 2 } }), reader({})).ok).toBe(true);
    expect(isCompatible(pb(1, { gone: { type: "int32", tag: 5 } }), pb(1, { other: { type: "string", tag: 5 } }), reader({})).code).toBe("PROTOBUF_TAG_CHANGED");
    const gq = (extra: Record<string, Field> = {}) => spec("graphql", { a: { type: "String", nullable: true, role: "input" }, ...extra });
    expect(isCompatible(gq(), gq({ b: { type: "Int", nullable: false, role: "input" } }), reader({})).ok).toBe(false);
    expect(isCompatible(gq(), gq({ b: { type: "Int", nullable: true, role: "input" } }), reader({})).ok).toBe(true);
  });
});

describe("shadow contracts", () => {
  test("ranking + confirm only on risky", () => {
    const c = inferShadowContracts([{ path: "a.ts", text: "refund(amount_cents)\nassert(x)" }, { path: "b.sql", text: "DROP COLUMN x" }]);
    expect(c[0]!.evidence_score).toBeGreaterThanOrEqual(c[1]!.evidence_score);
    for (const x of c) expect(x.human_confirm_required).toBe(x.risk_boundary !== "none");
    expect(c.find((x) => x.risk_boundary === "none")!.human_confirm_required).toBe(false);
  });
  test("unknown risk_boundary fails closed; NEL escaped", () => {
    expect(JSON.parse(graduateBugfixContract({ id: "c", rule: "r", source: "s", risk_boundary: "Money" as never })).human_confirm_required).toBe(true);
    expect(graduateBugfixContract({ id: "c", rule: "a\u0085b\u2028c", source: "s", risk_boundary: "none" })).not.toMatch(/[\u0085\u2028\u2029]/);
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
    { path: "wh.ts", text: "import stripe; const webhook = 1;\nreq.body" }, { path: "p.json", text: '{"Action": "*"}' },
    { path: "c.tsx", text: '"use client"\nimport "server-only"' }, { path: "q.hpp", text: 'extern "C" std::string f(); // SPSC' },
  ];
  test("6 packs pinned, each catches its footgun, clean passes", () => {
    expect(listContractPacks().map((p) => p.id)).toEqual(["pg-pgbouncer-tx@1.0.0", "sqlite-wal-fk@1.0.0", "stripe-webhook-idempotency@1.0.0", "aws-iam-ddb-eb@1.0.0", "react-next-boundary@1.0.0", "cpp23-abi-spsc@1.0.0"]);
    const hit = new Set(evaluateContractPacks(bad6).map((f) => f.pack));
    expect(hit.size).toBe(6);
    const clean = [{ path: "a.sql", text: "SET LOCAL x = 1; select pg_advisory_xact_lock(1)" }, { path: "db.ts", text: "new Database(); PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL" },
      { path: "wh.ts", text: "stripe webhook constructEvent(); if (seen.has(event.id)) return;" }, { path: "c.tsx", text: '"use client"\nexport const A = 1' }, { path: "q.hpp", text: "SPSC alignas(64) std::atomic<int> h;" }];
    expect(evaluateContractPacks(clean)).toEqual([]);
    expect(Buffer.byteLength(formatCheckPacksMcpResult(evaluateContractPacks(bad6)).content[0]!.text, "utf8")).toBeLessThanOrEqual(2048);
    const quoted = Array.from({ length: 8 }, (_, i) => ({ pack: "p", rule: "r", path: "x", witness: '"\\'.repeat(100) + i }));
    expect(Buffer.byteLength(formatCheckPacksMcpResult(quoted).content[0]!.text, "utf8")).toBeLessThanOrEqual(2048);
    expect(Object.keys(formatCheckPacksMcpResult([]).structuredContent)[0]).toBe("_prefix");
  });
  test("pack footguns: SET anchoring, SESSION, extern C block, comments before use client, NODE_ENV, unknown only", () => {
    const hit = (text: string) => evaluateContractPacks([{ path: "f", text }], ["pg-pgbouncer-tx"]).length;
    expect(hit("UPDATE t SET col = 1 WHERE id = 2")).toBe(0);
    expect(evaluateContractPacks([{ path: "f.sql", text: "set search_path to x" }], ["pg-pgbouncer-tx"]).length).toBe(1); // lowercase SQL only in .sql (R2 P1-B)
    expect(hit("BEGIN; SET SESSION statement_timeout = 5")).toBe(1);
    expect(hit("select pg_try_advisory_lock(1)")).toBe(1);
    const react = (text: string) => evaluateContractPacks([{ path: "c.tsx", text }], ["react-next-boundary"]).length;
    expect(react('// header\n/* c */\n"use client"\nimport "server-only"')).toBe(1);
    expect(react('"use client"\nconst d = process.env.NODE_ENV')).toBe(0);
    expect(evaluateContractPacks([{ path: "a.h", text: 'extern "C" {\n int a();\n void f(std::string s);\n}' }], ["cpp23-abi-spsc"]).length).toBe(1);
    expect(() => evaluateContractPacks([], ["no-such-pack"])).toThrow();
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
  test("UNSAFE_MIGRATION shown, exit code, case-insensitive lexical, mentions/urls neutralized", async () => {
    const um = { ...F, status: "UNSAFE_MIGRATION", id: "db:x", witness: "ping @team https://evil.example/x" };
    const out = formatPrContractDiff([um]).join("\n");
    expect(out).toContain("UNSAFE_MIGRATION");
    expect(out).toContain("SCHEMA_VERIFIED");
    expect(out).not.toMatch(/@|https?:/);
    expect(formatPrContractDiff([{ ...F, id: "a", authority: "lexical_candidate" }])).toEqual([]);
    const path = `/tmp/eng5-pr-${process.pid}.json`;
    await Bun.write(path, JSON.stringify([um]));
    expect((await runBpGateCli(["pr-diff", "--input", path])).exitCode).toBe(1);
    await Bun.write(path, JSON.stringify([{ ...F, id: "a", authority: "LEXICAL_CANDIDATE" }]));
    const sup = await runBpGateCli(["pr-diff", "--input", path]);
    expect(sup.exitCode).toBe(0);
    expect(sup.output).toContain("suppressed");
  });
  test("3 gears", () => {
    expect(selectSpeedGear(["README.md"])).toBe("gear1_inner");
    expect(selectSpeedGear(["src/a.ts"])).toBe("gear2_pr");
    expect(selectSpeedGear(["migrations/001.sql"])).toBe("gear3_risk");
  });
});

describe("ENG-5-c R2 P1-B/D/E", () => {
  const o = spec("sql", { status: { type: "text", nullable: true } });
  const run = (m: string[]) => isCompatible(o, spec("sql", o.fields, m), reader({}));
  test("P1-B: comments stripped, broad destructive DDL", () => {
    for (const m of ["-- migrate:up\nDROP TABLE invoices;", "/* hdr */ ALTER TABLE t DROP COLUMN [x];", "DROP TYPE status_enum CASCADE;"]) expect(run([m]).destroys_live_data).toBe(true);
  });
  test("P1-D: required transitions on existing fields", () => {
    const f = (dir: "request" | "response", a: boolean, b: boolean) => isCompatible(spec("http", { x: { type: "text", direction: dir, required: a } }), spec("http", { x: { type: "text", direction: dir, required: b } }), reader({ x: {} }));
    expect(f("request", false, true).code).toBe("BREAKING_CUTOVER");
    expect(f("response", true, false).code).toBe("BREAKING_CUTOVER");
    expect(f("request", true, false).ok).toBe(true);
  });
  test("P1-E: linear use-client scanner", () => {
    const t = performance.now();
    expect(hasLeadingUseClient("/".repeat(1000) + "\nconst x = 1;")).toBe(false);
    expect(hasLeadingUseClient("/**/".repeat(500) + "const x = 1;")).toBe(false);
    expect(performance.now() - t).toBeLessThan(20);
    expect(hasLeadingUseClient("// c\n/* d */ 'use client'")).toBe(true);
  });
});

describe("ENG-5-d residual P1s", () => {
  const h = (f: Field, g: Field, dir: "request" | "response") => isCompatible(spec("http", { x: { ...f, direction: dir } }), spec("http", { x: { ...g, direction: dir } }), reader({ x: {} }));
  test("P1-D': undefined->required (request) and required->undefined (response) are breaking", () => {
    expect(h({ type: "string" }, { type: "string", required: true }, "request").ok).toBe(false);
    expect(h({ type: "string", required: true }, { type: "string" }, "response").ok).toBe(false);
  });
  test("P1-F: typo keys / wrong types fail closed", () => {
    const pair = { old: spec("sql", {}), new: spec("sql", {}), consumer: reader({}) };
    const v = (p: unknown) => rolloutFromSpecs({ dbNew_appLive: p }).verdict;
    expect(v({ ...pair, new: { ...pair.new, migrations: ["DROP TABLE x"] } })).toBe("UNKNOWN");
    expect(v({ ...pair, new: spec("sql", { a: { type: "text", nulable: true } as unknown as Field }) })).toBe("UNKNOWN");
    expect(v({ ...pair, new: spec("sql", { a: { nullable: true } as unknown as Field }) })).toBe("UNKNOWN");
    expect(v({ ...pair, consumer: reader({ x: { nullable: "false" } as never }) })).toBe("UNKNOWN");
    expect(v({ ...pair, consumer: reader({ x: { nulable: true } as never }) })).toBe("UNKNOWN");
  });
});
