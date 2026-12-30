import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { OverlayCursor, OverlayNode } from "../packages/overlay/src/types.ts";
import { handleMcpRequest, MCP_MAX_BODY_BYTES, type QueryPlaneDeps } from "../packages/query-plane/src/mcp.ts";
import type { ContractDocument, QueryRetrieverPort } from "../packages/query-plane/src/retriever.ts";
import { createQueryPlaneServer } from "../packages/query-plane/src/server.ts";

const ROOT = join(import.meta.dir, "..");
const BP_INGEST = join(ROOT, "bin", "bp-ingest");
const BP_GATE = join(ROOT, "bin", "bp-gate");
const SELF_HOSTED_DOCKERFILE = join(ROOT, "deploy", "self-hosted", "Dockerfile");

// Canary secret assembled dynamically (zero literal secrets in source) to verify no error leaks it.
const CANARY_SECRET = ["sk", "live", "seamchaoscanary9988776655443322"].join("_");
const STACK_LEAK_RE = /\bat\s+[A-Za-z0-9_$.<>]+\s*\(|node_modules|packages\/query-plane\/src|\/Users\/|\/home\//;

const CURSOR: OverlayCursor = {
  overlay_epoch_uuid: "00000000-0000-4000-8000-000000000001",
  logical_seq: 7,
};

const FRESH_NODE: OverlayNode = {
  logical_node_id: "node-alpha",
  repo_id: "seam-repo",
  git_commit_sha: "abc1234",
  dep_closure_sha: "cl-alpha",
  ir_schema_version: "1.0.0",
  canonical_sha256: `sha256:${"1".repeat(64)}`,
  is_confirmed: true,
  state: "FRESH",
  verdict: "PASS",
  source_time: "2026-12-30T00:00:00Z",
  updated_seq: 7,
  closure_complete: true,
  non_omittable_risks: [],
  drift_flags: [],
  taint_flags: [],
  replaced_by_node_id: null,
};

const FRESH_DOC: ContractDocument = {
  node_id: "node-alpha",
  text: "verified alpha contract",
  summary: "verified alpha contract",
  handles: {},
  non_omittable_risks: [],
  drift_flags: [],
  taint_flags: [],
};

function makeChaosDeps(): QueryPlaneDeps {
  const overlay = {
    getCursor: async () => CURSOR,
    getNode: async (id: string) => {
      if (id === "boom-throw") throw new Error(`db failure token=${CANARY_SECRET}`);
      return id === "node-alpha" ? FRESH_NODE : undefined;
    },
    getNodesBatch: async (ids: ReadonlyArray<string>) => {
      const m = new Map<string, OverlayNode>();
      for (const id of ids) {
        if (id === "node-alpha") m.set(id, FRESH_NODE);
      }
      return m;
    },
  };
  const retriever: QueryRetrieverPort = {
    overlay,
    getDocument: async (id) => (id === "node-alpha" ? FRESH_DOC : undefined),
    search: async () => ({ cursor: CURSOR, hits: [], excluded_fail_closed: 0, excluded_after_pin: 0 }),
    blastRadius: async () => ({
      cursor: CURSOR,
      dependents: [],
      ignored_lexical_edges: 0,
      excluded_after_pin: 0,
    }),
  };
  return {
    retriever,
    overrideKeys: { k1: CANARY_SECRET },
    sessionSecret: CANARY_SECRET,
    nowMs: () => 1_767_100_000_000,
  };
}

function assertNoLeak(text: string): void {
  expect(text).not.toContain(CANARY_SECRET);
  expect(STACK_LEAK_RE.test(text)).toBe(false);
}

describe("Backend & Engine Seam Chaos", () => {
  describe("1. Self-hosted Dockerfile Git >= 2.50.1 floor (CVE-2025-48384 / GIT-G1)", () => {
    test("pins SHA-256-verified upstream Git >= 2.50.1, bans Debian apt git, and locks system git hooks", () => {
      const df = readFileSync(SELF_HOSTED_DOCKERFILE, "utf8");
      const verMatch = /^ARG\s+GIT_VERSION=(\d+)\.(\d+)\.(\d+)\s*$/m.exec(df);
      expect(verMatch).not.toBeNull();
      const [major, minor, patch] = [Number(verMatch![1]), Number(verMatch![2]), Number(verMatch![3])];
      const geFloor = major > 2 || (major === 2 && (minor > 50 || (minor === 50 && patch >= 1)));
      expect(geFloor).toBe(true);

      expect(df).toMatch(/^ARG\s+GIT_TARBALL_SHA256=[0-9a-f]{64}\s*$/m);
      expect(df).toContain("sha256sum -c -");
      expect(df).toContain("FROM oven/bun:1-debian@sha256:");
      expect(df).toContain("COPY --from=git-builder /usr/local/bin/git* /usr/local/bin/");
      expect(df).toContain("git --version | grep -E");
      expect(df).toContain("git config --system core.hooksPath /dev/null");
      expect(df).toContain("git config --system protocol.file.allow never");
      expect(df).toContain('git config --system credential.helper ""');
      expect(df).toContain("USER bpforge");

      // Must NEVER install Debian apt `git` package in any apt-get install command
      const aptBlocks = df.match(/apt-get install[\s\S]*?(?:&&|$)/g) ?? [];
      expect(aptBlocks.length).toBeGreaterThanOrEqual(2);
      for (const blk of aptBlocks) {
        expect(/(?:^|\s)git(?:\s|\\|$)/.test(blk)).toBe(false);
      }
    });
  });

  describe("2. Hostile MCP JSON-RPC & HTTP query-plane seam chaos", () => {
    const deps = makeChaosDeps();
    let server: ReturnType<typeof createQueryPlaneServer>;
    let baseUrl = "";

    beforeAll(() => {
      server = createQueryPlaneServer(deps, { port: 0 });
      baseUrl = `http://127.0.0.1:${server.port}`;
    });

    afterAll(() => {
      server.stop(true);
    });

    test("malformed JSON-RPC frames, oversized payloads, invalid UTF-8, and unknown methods fail closed with 0 leaks", async () => {
      const malformed: Array<{ body: string; expectedStatus: number; expectedCode: number }> = [
        { body: "", expectedStatus: 400, expectedCode: -32700 },
        { body: "{not json", expectedStatus: 400, expectedCode: -32700 },
        { body: '{"jsonrpc":"2.0","id":1,"method":"ping"', expectedStatus: 400, expectedCode: -32700 },
        { body: "null", expectedStatus: 400, expectedCode: -32600 },
        { body: "[]", expectedStatus: 400, expectedCode: -32600 },
        { body: '[{"jsonrpc":"2.0","id":1,"method":"ping"}]', expectedStatus: 400, expectedCode: -32600 },
        { body: '{"jsonrpc":"1.0","id":1,"method":"ping"}', expectedStatus: 400, expectedCode: -32600 },
        { body: '{"jsonrpc":"2.0","id":1,"method":123}', expectedStatus: 400, expectedCode: -32600 },
        { body: JSON.stringify({ jsonrpc: "2.0", id: "x".repeat(200), method: "ping" }), expectedStatus: 400, expectedCode: -32600 },
        { body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "evil/../../etc/passwd\u0000" }), expectedStatus: 200, expectedCode: -32601 },
        { body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: "not-an-object" }), expectedStatus: 200, expectedCode: -32602 },
        { body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: 999 } }), expectedStatus: 200, expectedCode: -32602 },
      ];

      for (const c of malformed) {
        const res = await handleMcpRequest(deps, c.body);
        expect(res.status).toBe(c.expectedStatus);
        assertNoLeak(res.body);
        const parsed = JSON.parse(res.body);
        expect(parsed.error.code).toBe(c.expectedCode);
      }

      // Oversized direct handleMcpRequest payload (> MCP_MAX_BODY_BYTES)
      const huge = `{"jsonrpc":"2.0","id":9,"method":"ping","pad":"${"A".repeat(MCP_MAX_BODY_BYTES + 32)}"}`;
      const hugeRes = await handleMcpRequest(deps, huge);
      expect(hugeRes.status).toBe(413);
      assertNoLeak(hugeRes.body);

      // Oversized live HTTP payload + invalid UTF-8 + wrong Content-Type + hostile Host/Origin
      const httpTooBig = await fetch(`${baseUrl}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: huge,
      });
      expect(httpTooBig.status).toBe(413);
      assertNoLeak(await httpTooBig.text());

      const badUtf8 = await fetch(`${baseUrl}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: new Uint8Array([0xff, 0xfe, 0x80, 0x00]),
      });
      expect(badUtf8.status).toBe(400);
      assertNoLeak(await badUtf8.text());

      const wrongCt = await fetch(`${baseUrl}/mcp`, {
        method: "POST",
        headers: { "content-type": "text/plain" },
        body: '{"jsonrpc":"2.0","id":1,"method":"ping"}',
      });
      expect(wrongCt.status).toBe(415);
      assertNoLeak(await wrongCt.text());

      const evilOrigin = await fetch(`${baseUrl}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", origin: "https://evil.example" },
        body: '{"jsonrpc":"2.0","id":1,"method":"ping"}',
      });
      expect(evilOrigin.status).toBe(403);
      assertNoLeak(await evilOrigin.text());
    });

    test("unexpected arg types, unknown tools, path traversal/NUL bytes, duplicate/extra fields, and internal throws fail closed with 0 secret/stack leaks", async () => {
      const hostileCalls: Array<{ name: string; args: unknown; expectStatus: number }> = [
        { name: "unknown_tool_xyz", args: {}, expectStatus: 400 },
        { name: "bp_get_contract", args: "not-an-object", expectStatus: 400 },
        { name: "bp_get_contract", args: ["array"], expectStatus: 400 },
        { name: "bp_get_contract", args: { node_id: 12345 }, expectStatus: 400 },
        { name: "bp_get_contract", args: { node_id: "" }, expectStatus: 400 },
        { name: "bp_get_contract", args: { node_id: "../../etc/passwd\u0000" }, expectStatus: 404 },
        { name: "bp_get_contract", args: { node_id: "node-alpha", session_id: 42 }, expectStatus: 400 },
        { name: "bp_get_contract", args: { node_id: "node-alpha", session_id: "../bad\u0000sid" }, expectStatus: 400 },
        { name: "bp_get_contract", args: { node_id: "node-alpha", snapshot: "invalid" }, expectStatus: 400 },
        { name: "bp_get_contract", args: { node_id: "node-alpha", override: [] }, expectStatus: 400 },
        { name: "bp_search_contracts", args: { query: 999 }, expectStatus: 400 },
        { name: "bp_search_contracts", args: { query: "ok", limit: "10" }, expectStatus: 400 },
        { name: "bp_search_contracts", args: { query: "ok", limit: 99999 }, expectStatus: 400 },
        { name: "bp_search_contracts", args: { query: "ok", query_vector: ["nan"] }, expectStatus: 400 },
        { name: "bp_blast_radius", args: { node_id: null }, expectStatus: 400 },
        { name: "bp_blast_radius", args: { node_id: "node-alpha", max_depth: "deep" }, expectStatus: 400 },
        { name: "bp_blast_radius", args: { node_id: "node-alpha", max_depth: 999 }, expectStatus: 400 },
        { name: "bp_get_handle", args: { handle: "file:///etc/passwd" }, expectStatus: 400 },
        { name: "bp_get_handle", args: { handle: "bp://handle/contract/%E0%A4%A" }, expectStatus: 400 },
        // Internal retriever exception carrying CANARY_SECRET must fail closed 500 with zero leak
        { name: "bp_get_contract", args: { node_id: "boom-throw" }, expectStatus: 500 },
      ];

      for (const c of hostileCalls) {
        const res = await handleMcpRequest(
          deps,
          JSON.stringify({ jsonrpc: "2.0", id: 10, method: "tools/call", params: { name: c.name, arguments: c.args } }),
        );
        expect(res.status).toBe(200);
        assertNoLeak(res.body);
        const parsed = JSON.parse(res.body);
        expect(parsed.result.isError).toBe(true);
        expect(parsed.result._meta.http_status).toBe(c.expectStatus);
      }

      // Duplicate JSON keys + extra/prototype-pollution keys must never crash or corrupt Object.prototype
      const dupRaw =
        '{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"bp_get_contract","arguments":{"node_id":"node-alpha","node_id":"../../etc/passwd","__proto__":{"polluted":true},"extra_bogus":123}}}';
      const dupRes = await handleMcpRequest(deps, dupRaw);
      expect(dupRes.status).toBe(200);
      assertNoLeak(dupRes.body);
      expect(({} as Record<string, unknown>).polluted).toBeUndefined();
      expect(JSON.parse(dupRes.body).result.isError).toBe(true);

      // HTTP path traversal, malformed percent-encoding, and NUL segment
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
        const badJson = join(tmp, "corrupt.json");
        writeFileSync(badJson, '{"declared_static": [broken');
        const hugeWrongTypes = join(tmp, "wrong-types.json");
        writeFileSync(hugeWrongTypes, JSON.stringify({ declared_static: "not-an-array", raw_records: 12345 }));
        const safeRepo = join(tmp, "repo");
        mkdirSync(safeRepo, { recursive: true });
        writeFileSync(join(safeRepo, "a.ts"), "export const v = 1;\n");

        const ingestCases: Array<{ args: string[]; env?: Record<string, string> }> = [
          { args: ["--unknown-chaos-flag"] },
          { args: ["--repo"] },
          { args: ["--repo", join(tmp, "does-not-exist", "..", "..", "missing-9999")] },
          { args: ["--repo", safeRepo, "--max-graph-nodes", "NaN"] },
          { args: ["--repo", safeRepo, "--max-graph-edges", "-999999"] },
          { args: ["--repo", safeRepo, "--max-clang-files", "1.5"] },
        ];
        for (const c of ingestCases) {
          const r = spawnSync(BP_INGEST, c.args, {
            encoding: "utf8",
            timeout: 15_000,
            env: { ...process.env, BP_OVERLAY_URL: "", BP_FACT_URL: "", ...(c.env ?? {}) },
          });
          expect(r.signal).toBeNull();
          expect(r.status).not.toBe(0);
          assertNoLeak(`${r.stdout}\n${r.stderr}`);
        }

        const gateCases: string[][] = [
          ["--unknown-chaos-flag"],
          ["unknown-subcommand"],
          ["check-truth"],
          ["check-truth", "--kind", "bogus", "--input", badJson],
          ["check-truth", "--kind", "trace", "--input", badJson],
          ["check-truth", "--kind", "trace", "--input", join(tmp, "missing-file.json")],
          ["check-truth", "--kind", "trace", "--input", hugeWrongTypes],
          ["check-truth", "--kind", "trace", "--input", badJson, "--mode", "invalid-mode"],
        ];
        for (const args of gateCases) {
          const r = spawnSync(BP_GATE, args, { encoding: "utf8", timeout: 15_000 });
          expect(r.signal).toBeNull();
          expect(r.status).not.toBe(0);
          assertNoLeak(`${r.stdout}\n${r.stderr}`);
        }
      } finally {
        rmSync(tmp, { recursive: true, force: true });
      }
    });
  });
});
