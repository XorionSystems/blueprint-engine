import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { OverlayCursor, OverlayNode } from "../packages/overlay/src/types.ts";
import { handleMcpRequest, MCP_MAX_BODY_BYTES, type QueryPlaneDeps } from "../packages/query-plane/src/mcp.ts";
import type { QueryRetrieverPort } from "../packages/query-plane/src/retriever.ts";
import { createQueryPlaneServer } from "../packages/query-plane/src/server.ts";

const ROOT = join(import.meta.dir, ".."), BP_INGEST = join(ROOT, "bin", "bp-ingest"), BP_GATE = join(ROOT, "bin", "bp-gate");
const SELF_HOSTED_DOCKERFILE = join(ROOT, "deploy", "self-hosted", "Dockerfile");
// Canary secret assembled dynamically (zero literal secrets in source) to verify no error leaks it.
const CANARY_SECRET = ["sk", "live", "seamchaoscanary9988776655443322"].join("_");
const STACK_LEAK_RE = /\bat\s+(?:(?:async|new)\s+)?[A-Za-z0-9_$.<>]+\s*\(|node_modules|packages\/query-plane\/src|\/app\/|\/Users\/|\/home\/|\.(?:ts|js):\d+:\d+/;
const N = "node-alpha", CURSOR: OverlayCursor = { overlay_epoch_uuid: "00000000-0000-4000-8000-000000000001", logical_seq: 7 };
const EMPTY_FLAGS = { non_omittable_risks: [], drift_flags: [], taint_flags: [] };
const FRESH_NODE: OverlayNode = {
  logical_node_id: N, repo_id: "seam-repo", git_commit_sha: "abc1234", dep_closure_sha: "cl-alpha", ir_schema_version: "1.0.0",
  canonical_sha256: `sha256:${"1".repeat(64)}`, is_confirmed: true, state: "FRESH", verdict: "PASS", source_time: "2026-12-30T00:00:00Z",
  updated_seq: 7, closure_complete: true, replaced_by_node_id: null, ...EMPTY_FLAGS,
};

function makeChaosDeps(): QueryPlaneDeps {
  return {
    retriever: {
      overlay: {
        getCursor: async () => CURSOR,
        getNode: async (id: string) => { if (id === "boom-throw") throw new Error(`db failure token=${CANARY_SECRET}`); return id === N ? FRESH_NODE : undefined; },
        getNodesBatch: async (ids: ReadonlyArray<string>) => new Map(ids.filter((id) => id === N).map((id) => [id, FRESH_NODE] as const)),
      },
      getDocument: async (id) => (id === N ? { node_id: N, text: "verified alpha contract", summary: "verified alpha contract", handles: {}, ...EMPTY_FLAGS } : undefined),
      search: async () => ({ cursor: CURSOR, hits: [], excluded_fail_closed: 0, excluded_after_pin: 0 }),
      blastRadius: async () => ({ cursor: CURSOR, dependents: [], ignored_lexical_edges: 0, excluded_after_pin: 0 }),
    } satisfies QueryRetrieverPort,
    overrideKeys: { k1: CANARY_SECRET }, sessionSecret: CANARY_SECRET, nowMs: () => 1_767_100_000_000,
  };
}
const assertNoLeak = (text: string) => { expect(text).not.toContain(CANARY_SECRET); expect(STACK_LEAK_RE.test(text)).toBe(false); };
const rpc = (id: unknown, method: unknown, params?: unknown) => JSON.stringify({ jsonrpc: "2.0", id, method, ...(params !== undefined ? { params } : {}) });

describe("Backend & Engine Seam Chaos", () => {
  describe("1. Self-hosted Dockerfile Git >= 2.50.1 floor (CVE-2025-48384 / GIT-G1)", () => {
    test("pins SHA-256-verified upstream Git >= 2.50.1, bans Debian apt git, and locks git hooks/protocol", () => {
      const df = readFileSync(SELF_HOSTED_DOCKERFILE, "utf8").split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");
      const ver = /^ARG\s+GIT_VERSION=(\d+)\.(\d+)\.(\d+)\s*$/m.exec(df);
      expect(ver).not.toBeNull();
      const [maj, min, pat] = ver!.slice(1, 4).map(Number) as [number, number, number];
      expect(maj > 2 || (maj === 2 && (min > 50 || (min === 50 && pat >= 1)))).toBe(true);
      expect(df).toMatch(/^ARG\s+GIT_TARBALL_SHA256=[0-9a-f]{64}\s*$/m);
      for (const req of [
        "sha256sum -c -", "sysconfdir=/etc", "FROM oven/bun:1-debian@sha256:", "COPY --from=git-builder /usr/local/bin/git* /usr/local/bin/",
        "git --version | grep -E", "git config --system core.hooksPath /dev/null", "git config --system protocol.file.allow never",
        "GIT_CONFIG_KEY_0=core.hooksPath", "GIT_CONFIG_KEY_1=protocol.file.allow", 'PATH="/app/bin:${PATH}"', "USER bpforge",
      ]) expect(df).toContain(req);
      const aptBlocks = df.match(/apt-get\b[^&;]*\binstall\b[\s\S]*?(?:&&|$)/g) ?? [];
      expect(aptBlocks.length).toBeGreaterThanOrEqual(2);
      for (const blk of aptBlocks) for (const tok of blk.replace(/\\\n/g, " ").split(/\s+/)) expect(/^git(?:=.*|-all|-core)?$/.test(tok)).toBe(false);
    });
  });

  describe("2. Hostile MCP JSON-RPC & HTTP query-plane seam chaos", () => {
    const deps = makeChaosDeps();
    let server: ReturnType<typeof createQueryPlaneServer>, baseUrl = "";
    beforeAll(() => { server = createQueryPlaneServer(deps, { port: 0 }); baseUrl = `http://127.0.0.1:${server.port}`; });
    afterAll(() => server.stop(true));

    test("malformed JSON-RPC frames, oversized payloads, invalid UTF-8, and unknown methods fail closed with 0 leaks", async () => {
      const ping = '{"jsonrpc":"2.0","id":1,"method":"ping"}', jsonCt = { "content-type": "application/json" };
      for (const [body, status, code] of [
        ["", 400, -32700], ["{not json", 400, -32700], ['{"jsonrpc":"2.0","id":1,"method":"ping"', 400, -32700],
        ["null", 400, -32600], ["[]", 400, -32600], [`[${ping}]`, 400, -32600], ['{"jsonrpc":"1.0","id":1,"method":"ping"}', 400, -32600],
        ['{"jsonrpc":"2.0","id":1,"method":123}', 400, -32600], [rpc("x".repeat(200), "ping"), 400, -32600],
        [rpc(2, "evil/../../etc/passwd\u0000"), 200, -32601], [rpc(3, "tools/call", "not-an-object"), 200, -32602], [rpc(4, "tools/call", { name: 999 }), 200, -32602],
      ] as Array<[string, number, number]>) {
        const res = await handleMcpRequest(deps, body);
        expect(res.status).toBe(status);
        assertNoLeak(res.body);
        expect(JSON.parse(res.body).error.code).toBe(code);
      }
      const huge = `{"jsonrpc":"2.0","id":9,"method":"ping","pad":"${"A".repeat(MCP_MAX_BODY_BYTES + 32)}"}`;
      const hugeRes = await handleMcpRequest(deps, huge);
      expect(hugeRes.status).toBe(413);
      assertNoLeak(hugeRes.body);
      const badUtf8 = Buffer.concat([Buffer.from('{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"', "utf8"), Buffer.from([0xff, 0xfe]), Buffer.from('"}}', "utf8")]);
      for (const [headers, body, status] of [
        [jsonCt, huge, 413], [jsonCt, badUtf8, 400], [{ "content-type": "text/plain" }, ping, 415], [{ ...jsonCt, origin: "https://evil.example" }, ping, 403],
      ] as Array<[Record<string, string>, string | Buffer, number]>) {
        const r = await fetch(`${baseUrl}/mcp`, { method: "POST", headers, body });
        expect(r.status).toBe(status);
        assertNoLeak(await r.text());
      }
    });

    test("unexpected arg types, unknown tools, path traversal/NUL bytes, duplicate/extra fields, and internal throws fail closed with 0 secret/stack leaks", async () => {
      const byTool: Array<[string, Array<[unknown, number]>]> = [
        ["unknown_tool_xyz", [[{}, 400]]],
        ["bp_get_contract", [
          ["not-an-object", 400], [["array"], 400], [{ node_id: 12345 }, 400], [{ node_id: "" }, 400], [{ node_id: "../../etc/passwd\u0000" }, 404],
          [{ node_id: N, session_id: 42 }, 400], [{ node_id: N, session_id: "../bad\u0000sid" }, 400], [{ node_id: N, snapshot: "invalid" }, 400],
          [{ node_id: N, override: [] }, 400], [{ node_id: "boom-throw" }, 500],
        ]],
        ["bp_search_contracts", [[{ query: 999 }, 400], [{ query: "ok", limit: "10" }, 400], [{ query: "ok", limit: 99999 }, 400], [{ query: "ok", query_vector: ["nan"] }, 400]]],
        ["bp_blast_radius", [[{ node_id: null }, 400], [{ node_id: N, max_depth: "deep" }, 400], [{ node_id: N, max_depth: 999 }, 400]]],
        ["bp_get_handle", [[{ handle: "file:///etc/passwd" }, 400], [{ handle: "bp://handle/contract/%E0%A4%A" }, 400]]],
      ];
      for (const [name, entries] of byTool) for (const [args, status] of entries) {
        const res = await handleMcpRequest(deps, rpc(10, "tools/call", { name, arguments: args }));
        expect(res.status).toBe(200);
        assertNoLeak(res.body);
        const parsed = JSON.parse(res.body);
        expect(parsed.result.isError).toBe(true);
        expect(parsed.result._meta.http_status).toBe(status);
      }
      const dupRes = await handleMcpRequest(deps, '{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"bp_get_contract","arguments":{"node_id":"node-alpha","node_id":"../../etc/passwd","__proto__":{"polluted":true},"extra_bogus":123}}}');
      expect(dupRes.status).toBe(200);
      assertNoLeak(dupRes.body);
      expect(({} as Record<string, unknown>).polluted).toBeUndefined();
      expect(JSON.parse(dupRes.body).result.isError).toBe(true);
      for (const p of ["/v1/contracts/%E0%A4%A", "/v1/contracts/..%2F..%2Fetc%2Fpasswd%00", "/v1/blast-radius/%ZZ", "/v1/handles?handle=../../etc/passwd"]) {
        const r = await fetch(`${baseUrl}${p}`);
        expect(r.status).toBeGreaterThanOrEqual(400);
        expect(r.status).toBeLessThan(500);
        assertNoLeak(await r.text());
      }
    });
  });

  describe("3. Hostile CLI input seam chaos (bin/bp-ingest & bin/bp-gate)", () => {
    test("unknown flags, missing values, path traversal/nonexistent dirs, and malformed JSON fail closed with exact non-zero exits and 0 hangs/leaks", () => {
      const tmp = mkdtempSync(join(tmpdir(), "bp-seam-cli-"));
      try {
        const wf = (name: string, val: unknown) => { const p = join(tmp, name); writeFileSync(p, typeof val === "string" ? val : JSON.stringify(val)); return p; };
        const rec = { edge_kind: "HTTP_CALL", source_component: "a", target_shape: "/x" }, safeRepo = join(tmp, "repo");
        const badJson = wf("corrupt.json", '{"declared_static": [broken'), validPass = wf("valid-pass.json", { declared_static: [rec], raw_records: [{ ...rec, observation_count: 1 }] }), wrongTypes = wf("wrong-types.json", { declared_static: "not-an-array", raw_records: 12345 });
        mkdirSync(safeRepo, { recursive: true });
        writeFileSync(join(safeRepo, "a.ts"), "export const v = 1;\n");
        const ingestEnv = (extra: Record<string, string> = {}) => ({ ...process.env, BP_OVERLAY_URL: "", BP_FACT_URL: "", ...extra });
        const runCli = (bin: string, args: string[], env?: Record<string, string>) => spawnSync(bin, args, { encoding: "utf8", timeout: 15_000, ...(env ? { env } : {}) });
        const ir = (...a: string[]) => ["--repo", safeRepo, ...a], ct = (...a: string[]) => ["check-truth", "--kind", "trace", "--input", ...a];
        for (const r of [runCli(BP_INGEST, ir("--json"), ingestEnv()), runCli(BP_GATE, ct(validPass))]) {
          expect(r.error).toBeUndefined();
          expect(r.status).toBe(0);
        }
        for (const [bin, useEnv, cases] of [
          [BP_INGEST, true, [
            [["--unknown-chaos-flag"], 2], [["--repo"], 2], [["--repo", `${tmp}/sub/../../../nonexistent-seam-chaos-9999`], 1],
            [ir("--max-graph-nodes", "NaN"), 2], [ir("--max-graph-edges", "-999999"), 2], [ir("--max-clang-files", "1.5"), 2],
            [ir("--json"), 1, { BP_OVERLAY_URL: `postgres://bpforge:${CANARY_SECRET}@127.0.0.1:1/bp_overlay`, BP_FACT_URL: "" }],
          ]],
          [BP_GATE, false, [
            [["--unknown-chaos-flag"], 2], [["unknown-subcommand"], 2], [["check-truth"], 2], [["check-truth", "--kind", "bogus", "--input", validPass], 2],
            [ct(badJson), 1], [ct(join(tmp, "missing-file.json")), 1], [ct(wrongTypes), 1], [ct(validPass, "--mode", "invalid-mode"), 2],
          ]],
        ] as Array<[string, boolean, Array<[string[], number, Record<string, string>?]>]>) for (const [args, code, env] of cases) {
          const r = runCli(bin, args, useEnv ? ingestEnv(env) : env);
          expect(r.error).toBeUndefined();
          expect(r.signal).toBeNull();
          expect(r.status).toBe(code);
          assertNoLeak(`${r.stdout}\n${r.stderr}`);
        }
      } finally { rmSync(tmp, { recursive: true, force: true }); }
    }, 30_000);
  });
});
