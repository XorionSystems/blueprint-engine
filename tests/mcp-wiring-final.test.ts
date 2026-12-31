import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkArchitectureDag } from "../governance/gate.ts";
import { computeCompoundingMemoryReport } from "../packages/governance/src/kernel.ts";
import { MCP_TOOLS, TOOL_NAMES, runTool, toolCallResult, verifyMcpToolsPin, type QueryPlaneDeps } from "../packages/query-plane/src/mcp.ts";

const base = { retriever: { overlay: { getCursor: async () => ({ overlay_epoch_uuid: "e", logical_seq: 1 }) } } } as unknown as QueryPlaneDeps;
const run = async (deps: QueryPlaneDeps, name: string, args: unknown) => { const r = await runTool(deps, name, args); return { r, j: JSON.parse(r.body) as Record<string, any> }; };
const spec = (fields: Record<string, unknown>) => ({ id: "orders", kind: "http", fields });
const consumer = { reader: "web", reads: { a: { type: "string" } } };
const NEW_TOOLS = ["bp_check_rollout", "bp_check_packs", "bp_start_run", "bp_check_run", "bp_get_run", "bp_brief"];

const RECEIPT_KEY = ["test", "receipt", "key", "0123456789"].join("-");
const savedKey = process.env.BP_RECEIPT_KEY;
beforeAll(() => { process.env.BP_RECEIPT_KEY = RECEIPT_KEY; });
afterAll(() => { if (savedKey === undefined) delete process.env.BP_RECEIPT_KEY; else process.env.BP_RECEIPT_KEY = savedKey; });
describe("final thin MCP wiring", () => {
  test("tools registered, strict schemas, pin verifies", () => {
    for (const n of NEW_TOOLS) { expect(TOOL_NAMES).toContain(n); const t = MCP_TOOLS.find((x) => x.name === n)!; expect(t.inputSchema.additionalProperties).toBe(false); expect(t.outputSchema).toBeDefined(); }
    expect(verifyMcpToolsPin()).toBe(true);
  });
  test("bp_check_rollout: breaking vs safe, <2KB, malformed 400", async () => {
    const breaking = await run(base, "bp_check_rollout", { specs: { pNew_cLive: { old: spec({ a: { type: "string" } }), new: spec({}), consumer } } });
    expect(breaking.r.status).toBe(200); expect(breaking.j._prefix.startsWith("bp_check_rollout")).toBe(true); expect(breaking.j.verdict).not.toBe("SAFE_ANY_ORDER"); expect(Buffer.byteLength(breaking.r.body)).toBeLessThan(2048);
    const same = { old: spec({ a: { type: "string" } }), new: spec({ a: { type: "string" } }), consumer };
    const safe = await run(base, "bp_check_rollout", { specs: { pNew_cLive: same, pLive_cNew: same, dbNew_appLive: same, dbLive_appNew: same } });
    expect(safe.j.verdict).toBe("SAFE_ANY_ORDER");
    for (const bad of [{}, { specs: [] }, { specs: {} }, { specs: "x" }, { specs: { a: 1, b: 2, c: 3, d: 4, e: 5 } }, { specs: { pNew_cLive: {} }, extra: 1 }]) expect((await run(base, "bp_check_rollout", bad)).r.status).toBe(400);
    expect((await run(base, "bp_check_rollout", { specs: { nope: {} } })).j.verdict).toBe("UNKNOWN");
  });
  test("bp_check_packs: finds a real violation, rejects malformed/oversized", async () => {
    const hit = await run(base, "bp_check_packs", { files: [{ path: "c.tsx", text: '"use client"\nexport const k = process.env.SECRET_KEY;' }] });
    expect(hit.r.status).toBe(200); expect(hit.j.ok).toBe(false); expect(hit.j.findings[0].pack).toContain("react-next-boundary"); expect(hit.j._prefix.startsWith("bp_check_packs FAIL")).toBe(true);
    expect((await run(base, "bp_check_packs", { files: [{ path: "w.ts", text: "import Stripe from 'stripe'; export function webhook() {}" }], packs: ["stripe-webhook-idempotency"] })).j.ok).toBe(false);
    expect((await run(base, "bp_check_packs", { files: [{ path: "ok.ts", text: "export const x = 1;" }] })).j.ok).toBe(true);
    const big = { path: "b.ts", text: "x".repeat(300 * 1024) };
    for (const bad of [{}, { files: [] }, { files: [{ path: "a" }] }, { files: [{ path: "a", text: "t", x: 1 }] }, { files: [big] }, { files: Array.from({ length: 65 }, (_, i) => ({ path: `${i}`, text: "" })) }, { files: [{ path: "a", text: "t" }], packs: ["nope"] }, { files: [{ path: "a", text: "t" }], packs: [1] }])
      expect((await run(base, "bp_check_packs", bad)).r.status).toBe(400);
  });
  test("run tools fail closed without repoRoot and reject repoRoot args", async () => {
    for (const [n, a] of [["bp_start_run", { goal: "g" }], ["bp_check_run", { id: "r1" }], ["bp_get_run", { id: "r1" }], ["bp_brief", { goal: "g" }]] as const) {
      expect((await run(base, n, a)).r.status).toBe(503);
      expect((await run({ ...base, repoRoot: tmpdir() }, n, { ...a, repoRoot: "/etc" })).r.status).toBe(400);
    }
  });
  test("run start without server receipt key fails closed 503", async () => {
    delete process.env.BP_RECEIPT_KEY;
    try { expect((await run({ ...base, repoRoot: tmpdir() }, "bp_start_run", { goal: "g" })).r.status).toBe(503); } finally { process.env.BP_RECEIPT_KEY = RECEIPT_KEY; }
  });
  test("run tools execute end-to-end against a temp git repo", async () => {
    const root = mkdtempSync(join(tmpdir(), "bp-mcp-run-"));
    const git = (...a: string[]) => spawnSync("git", ["-C", root, ...a], { encoding: "utf8" });
    git("init", "-q"); git("config", "user.email", "t@t.t"); git("config", "user.name", "t"); writeFileSync(join(root, "README.md"), "hi\n"); git("add", "."); git("commit", "-qm", "init");
    const deps = { ...base, repoRoot: root };
    const s = await run(deps, "bp_start_run", { goal: "docs tweak", files: ["README.md"], id: "run-1" });
    expect(s.r.status).toBe(200); expect(s.j.id).toBe("run-1");
    expect((await run(deps, "bp_get_run", { id: "run-1" })).j.goal).toBe("docs tweak");
    expect((await run(deps, "bp_get_run", { id: "missing" })).r.status).toBe(404);
    expect((await run(deps, "bp_get_run", { id: "../x" })).r.status).toBe(400);
    expect((await run(deps, "bp_start_run", { goal: "" })).r.status).toBe(400);
    const c = await run(deps, "bp_check_run", { id: "run-1", stage: "PROVE" });
    expect(c.r.status).toBe(c.j.ok ? 200 : 409); // contract: !ok => 409 + structured failures, isError true
    if (!c.j.ok) { expect(Array.isArray(c.j.failures) && c.j.failures.length > 0).toBe(true); expect(toolCallResult(c.r).isError).toBe(true); }
    expect((await run(deps, "bp_check_run", { id: "run-1", stage: "NOPE" })).r.status).toBe(400);
    const b = await run(deps, "bp_brief", { goal: "add billing migration", files: ["db/migrations/1.sql"] });
    expect(b.r.status).toBe(200); expect(b.j.risk_tier).toBeDefined();
  });
  test("kernel re-exports memory report; architecture DAG clean", () => {
    expect(computeCompoundingMemoryReport([]).runs).toBe(0);
    expect(checkArchitectureDag(process.cwd())).toEqual([]);
  });
});

describe("R1 linear-time packs (ReDoS sabotage-red)", () => {
  for (const [label, text] of [["stripe", "stripe".repeat(33000)], ["extern", 'extern "C"{'.repeat(18000)], ["ws", `"Action":${" ".repeat(200000)}`]] as const)
    test(`bp_check_packs linear <500ms on ~200KiB ${label}`, async () => {
      const t0 = performance.now(); const { r } = await run(base, "bp_check_packs", { files: [{ path: "a.txt", text }] });
      const ms = performance.now() - t0; const j = JSON.parse(r.body);
      expect(Buffer.byteLength(text)).toBeLessThan(256 * 1024); expect(r.status).toBe(200); expect(typeof j.ok).toBe("boolean"); expect(Array.isArray(j.findings)).toBe(true); expect(ms).toBeLessThan(500);
    });
  test("extern scanner semantics preserved", async () => {
    const hit = async (text: string) => (await run(base, "bp_check_packs", { files: [{ path: "a.cpp", text }] })).j.ok === false;
    expect(await hit('extern "C" { void f(std::string s); }')).toBe(true);
    expect(await hit('extern "C" void f(std::vector<int> v);')).toBe(true);
    expect(await hit('extern "C" { void f(int); } std::string ok;')).toBe(false);
  });
});

