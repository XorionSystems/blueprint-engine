import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { OverlayStore } from "../packages/overlay/src/store.ts";
import type { OverlayCursor, OverlayNode, PrecisionTier, TrustState } from "../packages/overlay/src/types.ts";
import { handleMcpRequest, type OverrideAuditEvent, type QueryPlaneDeps } from "../packages/query-plane/src/mcp.ts";
import { cosine, HybridRetriever, type OverlayReader } from "../packages/query-plane/src/retriever.ts";
import { createQueryPlaneServer, handleQueryPlaneRequest } from "../packages/query-plane/src/server.ts";

/* ------------------------------ fixture ------------------------------ */

/** OverlayStore has no mutator for SUSPECTED / PENDING_SUPERSESSION / DISPUTED, so the test view forces them. */
class OverlayView implements OverlayReader {
  readonly forced = new Map<string, TrustState>();
  constructor(readonly store: OverlayStore) {}
  getCursor(): OverlayCursor {
    return this.store.getCursor();
  }
  getNode(id: string): OverlayNode | undefined {
    const n = this.store.getNode(id);
    if (!n) return undefined;
    const f = this.forced.get(id);
    return f ? { ...n, state: f } : n;
  }
}

const SECRET = "test-override-secret-0123456789";
const SHA = (c: string) => `sha256:${c.repeat(64)}`;
const longSummary = (label: string) => `${label}: ` + "Deterministic contract body text for prefix-safety. ".repeat(38);

interface Env {
  clock: { now: number };
  store: OverlayStore;
  view: OverlayView;
  retriever: HybridRetriever;
  audit: OverrideAuditEvent[];
  deps: QueryPlaneDeps;
  server: ReturnType<typeof createQueryPlaneServer>;
  base: string;
}

function makeEnv(): Env {
  const clock = { now: 1_800_000_000_000 };
  const store = new OverlayStore(() => clock.now, "epoch-test-0001");
  const view = new OverlayView(store);
  const retriever = new HybridRetriever(view);
  const audit: OverrideAuditEvent[] = [];

  let shaN = 0;
  const ingest = (
    id: string,
    o: { confirmed?: boolean; deps?: Array<{ to_node_id: string; precision: PrecisionTier }>; closure?: boolean; text?: string; risks?: string[]; summary?: string } = {},
  ) => {
    shaN += 1;
    const hex = (shaN % 10).toString();
    store.ingestNode(
      {
        logical_node_id: id,
        repo_id: "demo-repo",
        git_commit_sha: `commit-${id}`,
        dep_closure_sha: `closure-${id}`,
        ir_schema_version: "1.0.0",
        canonical_sha256: SHA(hex),
        is_confirmed: o.confirmed ?? true,
        source_time: "2026-12-29T12:00:00Z",
        deps: o.deps ?? [],
        closure_complete: o.closure ?? true,
      },
      "test",
    );
    retriever.upsertDocument({
      node_id: id,
      text: o.text ?? `${id} generic contract`,
      summary: o.summary ?? longSummary(id),
      non_omittable_risks: o.risks ?? [],
    });
  };

  // One node per trust state.
  ingest("n-fresh");
  ingest("n-suspected", { risks: ["money"] });
  ingest("n-pending");
  ingest("n-disputed");
  view.forced.set("n-suspected", "SUSPECTED");
  view.forced.set("n-pending", "PENDING_SUPERSESSION");
  view.forced.set("n-disputed", "DISPUTED");
  ingest("n-closure", { closure: false });
  ingest("n-lease");
  store.attachLease("n-lease", {
    level: "STATIC_VERIFIED",
    isolation: "MICROVM_ISOLATED",
    toolchain_sha: "tc",
    env_hw_profile_sha: "hw",
    dep_closure_sha: "closure-n-lease",
    expires_at_ms: clock.now + 1000,
  });
  ingest("n-stale", { risks: ["schema_drop"] });
  store.retractError("n-stale", "test", "n-fresh");
  ingest("n-retracted", { risks: ["external_send"] });
  ingest("n-tainted", { deps: [{ to_node_id: "n-retracted", precision: "COMPILER_EXACT" }], risks: ["auth"] });
  store.retractError("n-retracted", "test", null);

  // Search corpus ("ledgerx" is unique to it).
  ingest("s-conf-weak", { confirmed: true, text: "ledgerx " + "filler ".repeat(30) });
  ingest("s-inf-strong", { confirmed: false, text: "ledgerx ledgerx ledgerx ledgerx" });
  ingest("s-conf-taint", { confirmed: true, text: "ledgerx ledgerx ledgerx ledgerx ledgerx", deps: [{ to_node_id: "n-retracted", precision: "COMPILER_EXACT" }] });
  ingest("g-seed", { confirmed: true, text: "ledgerx seedterm ledgerx" });
  ingest("g-neighbor", { confirmed: true, text: "zzneighbor payload" });
  ingest("g-lex", { confirmed: true, text: "zzlexical payload" });
  retriever.addEdge({ from: "g-seed", to: "g-neighbor", precision: "COMPILER_EXACT" });
  retriever.addEdge({ from: "g-seed", to: "g-lex", precision: "LEXICAL_CANDIDATE" });

  // Blast-radius graph.
  ingest("b-root", { text: "blastroot" });
  ingest("b-d1", { text: "blastone" });
  ingest("b-d2", { text: "blasttwo" });
  ingest("b-d3", { text: "blastthree", risks: ["money"] });
  retriever.addEdge({ from: "b-d1", to: "b-root", precision: "SCHEMA_VERIFIED" });
  retriever.addEdge({ from: "b-d2", to: "b-root", precision: "LEXICAL_CANDIDATE" });
  retriever.addEdge({ from: "b-d3", to: "b-d1", precision: "COMPILER_EXACT" });

  clock.now += 10_000; // n-lease expires

  const deps: QueryPlaneDeps = {
    retriever,
    nowMs: () => clock.now,
    overrideSecret: SECRET,
    verifyOverride: (o) => o.actor_id === "ops-1",
    audit: (e) => audit.push(e),
  };
  const server = createQueryPlaneServer(deps, { port: 0 });
  return { clock, store, view, retriever, audit, deps, server, base: `http://127.0.0.1:${server.port}` };
}

/* ------------------------------ transport helpers ------------------------------ */

interface Http {
  status: number;
  body: string;
  headers: Record<string, string>;
}

const blueprintHeaders = (h: Headers): Record<string, string> => {
  const out: Record<string, string> = {};
  h.forEach((v, k) => {
    if (k.startsWith("x-blueprint-")) out[k] = v;
  });
  return out;
};

async function http(env: Env, method: string, path: string, init: { body?: unknown; headers?: Record<string, string> } = {}): Promise<Http> {
  const res = await fetch(env.base + path, {
    method,
    headers: { "content-type": "application/json", ...(init.headers ?? {}) },
    ...(init.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
  });
  return { status: res.status, body: await res.text(), headers: blueprintHeaders(res.headers) };
}

interface Mcp {
  status: number;
  raw: string;
  text: string;
  isError: boolean;
  httpStatus: number;
  headers: Record<string, string>;
}

async function mcp(env: Env, name: string, args: unknown): Promise<Mcp> {
  const res = await fetch(env.base + "/mcp", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 7, method: "tools/call", params: { name, arguments: args } }),
  });
  const raw = await res.text();
  const rpc = JSON.parse(raw);
  const r = rpc.result;
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(r._meta.headers as Record<string, string>)) headers[k.toLowerCase()] = v;
  return { status: res.status, raw, text: r.content[0].text, isError: r.isError, httpStatus: r._meta.http_status, headers };
}

const PREFIX_KEYS = [
  "overlay_cursor",
  "contract_sha256",
  "ir_schema_version",
  "freshness_state",
  "taint_flags",
  "non_omittable_risks",
  "drift_flags",
  "omitted_sections_count",
  "retrieval_precedence",
  "advisory_headers",
];

function expectEnvelope(body: string) {
  expect(body.startsWith('{"_prefix":{"overlay_cursor":{')).toBe(true); // prefix at byte offset 0
  const env = JSON.parse(body);
  expect(Object.keys(env)).toEqual(["_prefix", "summary", "handles"]);
  expect(Object.keys(env._prefix)).toEqual(PREFIX_KEYS);
  expect(env._prefix.contract_sha256).toMatch(/^sha256:[0-9a-f]{64}$/);
  expect(env._prefix.ir_schema_version).toMatch(/^\d+\.\d+\.\d+$/);
  expect(env._prefix.retrieval_precedence).toBe("CONFIRMED_FIRST");
  expect(Buffer.byteLength(env.summary, "utf8")).toBeLessThanOrEqual(2048);
  for (const v of Object.values(env.handles as Record<string, string>)) expect(v.startsWith("bp://handle/")).toBe(true);
  return env;
}

/** Strict HTTP/MCP parity: status, X-Blueprint-* headers, warnings, errors and the exact body bytes. */
function expectParity(h: Http, m: Mcp) {
  expect(m.status).toBe(200); // JSON-RPC transport status
  expect(m.httpStatus).toBe(h.status);
  expect(m.isError).toBe(h.status >= 400);
  expect(m.headers).toEqual(h.headers);
  expect(m.text).toBe(h.body);
  expect(m.text.startsWith('{"_prefix":')).toBe(true);
  const env = expectEnvelope(h.body);
  for (const [k, v] of Object.entries(h.headers)) {
    const canonical = k.replace(/(^|-)([a-z])/g, (_, a, c) => a + c.toUpperCase());
    expect(env._prefix.advisory_headers).toContain(`${canonical}: ${v}`);
  }
  return env;
}

/** Extract the `_prefix` object from a (possibly truncated) body by string-aware brace matching. */
function extractPrefix(truncated: string): unknown {
  const key = '"_prefix":';
  const start = truncated.indexOf(key);
  expect(start).toBeGreaterThanOrEqual(0);
  let i = start + key.length;
  const begin = i;
  let depth = 0;
  let inStr = false;
  for (; i < truncated.length; i++) {
    const c = truncated[i]!;
    if (inStr) {
      if (c === "\\") i += 1;
      else if (c === '"') inStr = false;
    } else if (c === '"') inStr = true;
    else if (c === "{") depth += 1;
    else if (c === "}") {
      depth -= 1;
      if (depth === 0) return JSON.parse(truncated.slice(begin, i + 1));
    }
  }
  throw new Error("prefix did not survive truncation");
}

/** Decode the (truncated) JSON-string `text` of an MCP tool result. */
function mcpTextFromTruncated(truncated: string): string {
  const marker = '"text":"';
  let s = truncated.slice(truncated.indexOf(marker) + marker.length);
  for (let n = 0; n < 8; n++) {
    try {
      return JSON.parse(`"${s}"`) as string;
    } catch {
      s = s.slice(0, -1);
    }
  }
  throw new Error("cannot decode truncated MCP text");
}

const keep30 = (s: string) => s.slice(0, Math.floor(s.length * 0.3));

/* ------------------------------ tests ------------------------------ */

let env: Env;
beforeAll(() => {
  env = makeEnv();
});
afterAll(() => {
  env.server.stop(true);
});

describe("server basics", () => {
  test("binds loopback on an ephemeral port and serves /healthz", async () => {
    expect(env.server.hostname).toBe("127.0.0.1");
    expect(env.server.port).toBeGreaterThan(0);
    const res = await fetch(env.base + "/healthz");
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ status: "ok" });
  });

  test("unknown routes and wrong methods fail closed with prefix-first envelopes", async () => {
    const nf = await http(env, "GET", "/v1/nope");
    expect(nf.status).toBe(404);
    expectEnvelope(nf.body);
    const mna = await http(env, "POST", "/v1/contracts/n-fresh", { body: {} });
    expect(mna.status).toBe(405);
    expectEnvelope(mna.body);
    const missing = await http(env, "GET", "/v1/contracts/does-not-exist");
    expect(missing.status).toBe(404);
    expect(expectEnvelope(missing.body)._prefix.freshness_state).toBe("STALE");
  });
});

describe("HTTP vs MCP parity per freshness state", () => {
  const cases: Array<{ id: string; state: TrustState; status: number; header: string | null; taint?: string[]; risks?: string[] }> = [
    { id: "n-fresh", state: "FRESH", status: 200, header: null },
    { id: "n-suspected", state: "SUSPECTED", status: 200, header: "X-Blueprint-Trust: SUSPECTED", risks: ["money"] },
    { id: "n-pending", state: "PENDING_SUPERSESSION", status: 200, header: "X-Blueprint-Trust: PENDING_SUPERSESSION" },
    { id: "n-disputed", state: "DISPUTED", status: 409, header: "X-Blueprint-Blocked: DISPUTED" },
    { id: "n-tainted", state: "TAINTED_PENDING_REVERIFY", status: 409, header: "X-Blueprint-Blocked: TAINTED_PENDING_REVERIFY", taint: ["TAINTED_PENDING_REVERIFY"], risks: ["auth"] },
    { id: "n-closure", state: "CLOSURE_INCOMPLETE_UNVERIFIED", status: 409, header: "X-Blueprint-Blocked: CLOSURE_INCOMPLETE_UNVERIFIED" },
    { id: "n-lease", state: "LEASE_EXPIRED_UNVERIFIED", status: 409, header: "X-Blueprint-Blocked: LEASE_EXPIRED_UNVERIFIED" },
    { id: "n-retracted", state: "RETRACTED_NO_REPLACEMENT", status: 409, header: "X-Blueprint-Blocked: RETRACTED_NO_REPLACEMENT", risks: ["external_send"] },
    { id: "n-stale", state: "STALE", status: 409, header: "X-Blueprint-Blocked: STALE", risks: ["schema_drop"] },
  ];

  for (const c of cases) {
    test(`${c.state}: status, header, warnings and body identical across /v1 and /mcp`, async () => {
      const h = await http(env, "GET", `/v1/contracts/${c.id}`);
      const m = await mcp(env, "bp_get_contract", { node_id: c.id });
      const e = expectParity(h, m);
      expect(h.status).toBe(c.status);
      expect(e._prefix.freshness_state).toBe(c.state);
      if (c.header === null) {
        expect(h.headers).toEqual({});
        expect(e._prefix.advisory_headers).toEqual([]);
      } else {
        const [name, value] = c.header.split(": ") as [string, string];
        expect(h.headers[name.toLowerCase()]).toBe(value);
        expect(e._prefix.advisory_headers).toEqual([c.header]);
      }
      expect(e._prefix.taint_flags).toEqual(c.taint ?? []);
      expect(e._prefix.non_omittable_risks).toEqual(c.risks ?? []);
      if (c.status === 409) {
        expect(e.summary.startsWith(`BLOCKED ${c.state}`)).toBe(true);
        expect(e.handles).toEqual({}); // content withheld
        expect(e._prefix.omitted_sections_count).toBeGreaterThanOrEqual(1);
      } else {
        expect(e.handles.self).toBe(`bp://handle/contract/${c.id}`);
      }
    });
  }

  test("bp_get_handle and GET /v1/handles resolve to the same contract answer", async () => {
    const handle = "bp://handle/contract/n-suspected";
    const h = await http(env, "GET", `/v1/handles?handle=${encodeURIComponent(handle)}`);
    const m = await mcp(env, "bp_get_handle", { handle });
    const viaContract = await http(env, "GET", "/v1/contracts/n-suspected");
    expectParity(h, m);
    expect(h.body).toBe(viaContract.body);
    const bad = await mcp(env, "bp_get_handle", { handle: "http://evil" });
    expect(bad.httpStatus).toBe(400);
    expect(bad.isError).toBe(true);
    expectEnvelope(bad.text);
  });

  test("validation errors have parity (search body, blast depth)", async () => {
    const hs = await http(env, "POST", "/v1/search", { body: { query: "ledgerx", limit: 0 } });
    const ms = await mcp(env, "bp_search_contracts", { query: "ledgerx", limit: 0 });
    expect(hs.status).toBe(400);
    expectParity(hs, ms);
    const hb = await http(env, "GET", "/v1/blast-radius/b-root?max_depth=99");
    const mb = await mcp(env, "bp_blast_radius", { node_id: "b-root", max_depth: 99 });
    expect(hb.status).toBe(400);
    expectParity(hb, mb);
    const bad = await http(env, "POST", "/v1/search", { body: undefined });
    expect(bad.status).toBe(400);
    expectEnvelope(bad.body);
  });
});

describe("tail truncation (keep first 30%, strip last 70%)", () => {
  const prefixSurvives = (fullBody: string, truncatedBody: string) => {
    const full = JSON.parse(fullBody)._prefix;
    const prefixBytes = JSON.stringify(full).length;
    expect(prefixBytes).toBeLessThanOrEqual(truncatedBody.length); // precondition: test is not vacuous
    const got = extractPrefix(truncatedBody) as typeof full;
    expect(got).toEqual(full);
    expect(got.freshness_state).toBe(full.freshness_state);
    expect(got.non_omittable_risks).toEqual(full.non_omittable_risks);
    expect(got.taint_flags).toEqual(full.taint_flags);
  };

  const override = (now: number) => ({ "x-override-actor": "ops-1", "x-override-reason": "INC-42", "x-override-expires-ms": String(now + 60_000), "x-override-token": SECRET });

  const targets: Array<{ id: string; headers?: () => Record<string, string>; args?: () => unknown }> = [
    { id: "n-fresh" },
    { id: "n-suspected" },
    {
      id: "n-tainted", // served under audited override so the taint flag rides in a long 200 body
      headers: () => override(env.clock.now),
      args: () => ({ node_id: "n-tainted", override: { actor_id: "ops-1", reason_code: "INC-42", expires_at_ms: env.clock.now + 60_000, token: SECRET } }),
    },
  ];

  for (const t of targets) {
    test(`${t.id}: _prefix, freshness_state, non_omittable_risks, taint_flags survive in HTTP and MCP`, async () => {
      const h = await http(env, "GET", `/v1/contracts/${t.id}`, t.headers ? { headers: t.headers() } : {});
      const m = await mcp(env, "bp_get_contract", t.args ? t.args() : { node_id: t.id });
      expect(h.status).toBe(200);
      expectParity(h, m);
      prefixSurvives(h.body, keep30(h.body));
      const mcpText = mcpTextFromTruncated(keep30(m.raw));
      expect(mcpText.startsWith('{"_prefix":')).toBe(true);
      prefixSurvives(h.body, mcpText);
    });
  }

  test("fail-closed bodies are short: the whole prefix is the contiguous head (recoverable once its own bytes arrive)", async () => {
    for (const id of ["n-tainted", "n-retracted"]) {
      const h = await http(env, "GET", `/v1/contracts/${id}`);
      expect(h.status).toBe(409);
      const full = JSON.parse(h.body)._prefix;
      const head = h.body.slice(0, JSON.stringify(full).length + '{"_prefix":'.length + 1);
      expect(extractPrefix(head)).toEqual(full);
    }
  });
});

describe("hybrid RRF retrieval", () => {
  test("confirmed outranks inferred even when inferred is lexically strongest; tainted confirmed is excluded", async () => {
    const direct = env.retriever.search("ledgerx", { limit: 20 });
    if (!("hits" in direct)) throw new Error("search failed");
    const ids = direct.hits.map((x) => x.node_id);
    expect(ids).not.toContain("s-conf-taint");
    expect(ids).toContain("s-inf-strong");
    const inferred = direct.hits.find((x) => x.node_id === "s-inf-strong")!;
    expect(inferred.lexical_rank).toBe(1); // strongest raw lexical match among eligible docs
    const firstInferred = direct.hits.findIndex((x) => !x.is_confirmed);
    const lastConfirmed = direct.hits.map((x) => x.is_confirmed).lastIndexOf(true);
    expect(lastConfirmed).toBeLessThan(firstInferred); // every confirmed precedes every inferred
    expect(direct.hits.every((x) => x.state === "FRESH")).toBe(true);
    expect(direct.excluded_fail_closed).toBeGreaterThanOrEqual(1);

    const h = await http(env, "POST", "/v1/search", { body: { query: "ledgerx", limit: 20 } });
    const m = await mcp(env, "bp_search_contracts", { query: "ledgerx", limit: 20 });
    const e = expectParity(h, m);
    expect(h.status).toBe(200);
    const handleOrder = Object.keys(e.handles).sort().map((k) => decodeURIComponent((e.handles[k] as string).replace("bp://handle/contract/", "")));
    expect(handleOrder).toEqual(ids);
    expect(handleOrder).not.toContain("s-conf-taint");
    expect(e._prefix.drift_flags).toContain("FAIL_CLOSED_EXCLUDED");
    expect(e._prefix.omitted_sections_count).toBeGreaterThanOrEqual(1);
  });

  test("RRF uses k=60 and fuses lexical + vector + graph ranks", () => {
    const direct = env.retriever.search("ledgerx", { limit: 20 });
    if (!("hits" in direct)) throw new Error("search failed");
    const seed = direct.hits.find((x) => x.node_id === "g-seed")!;
    const expected = [seed.lexical_rank, seed.vector_rank, seed.graph_rank].filter((r): r is number => r !== null).reduce((s, r) => s + 1 / (60 + r), 0);
    expect(seed.score).toBeCloseTo(expected, 12);
    expect(seed.lexical_rank).not.toBeNull();
  });

  test("semantic graph expansion follows COMPILER_EXACT edges but never LEXICAL_CANDIDATE", () => {
    const direct = env.retriever.search("ledgerx", { limit: 20 });
    if (!("hits" in direct)) throw new Error("search failed");
    const neighbor = direct.hits.find((x) => x.node_id === "g-neighbor");
    expect(neighbor).toBeDefined();
    expect(neighbor!.lexical_rank).toBeNull();
    expect(neighbor!.graph_rank).not.toBeNull();
    expect(direct.hits.map((x) => x.node_id)).not.toContain("g-lex");
  });

  test("snapshot pinning to (overlay_epoch_uuid, logical_seq)", async () => {
    const cur = env.store.getCursor();
    const q = (c: OverlayCursor) => `?snapshot_epoch=${encodeURIComponent(c.overlay_epoch_uuid)}&snapshot_seq=${c.logical_seq}`;
    const pinnedOk = await http(env, "GET", `/v1/contracts/n-fresh${q(cur)}`);
    expect(pinnedOk.status).toBe(200);
    const okEnv = expectEnvelope(pinnedOk.body);
    expect(okEnv._prefix.overlay_cursor).toEqual(cur);
    expect(okEnv._prefix.drift_flags).toContain("SNAPSHOT_PINNED");
    expectParity(pinnedOk, await mcp(env, "bp_get_contract", { node_id: "n-fresh", snapshot: cur }));

    const wrongEpoch = { overlay_epoch_uuid: "epoch-other", logical_seq: cur.logical_seq };
    const he = await http(env, "GET", `/v1/contracts/n-fresh${q(wrongEpoch)}`);
    expect(he.status).toBe(412);
    expect(expectParity(he, await mcp(env, "bp_get_contract", { node_id: "n-fresh", snapshot: wrongEpoch }))._prefix.drift_flags).toContain("STALE_EPOCH");

    const future = { ...cur, logical_seq: cur.logical_seq + 100 };
    expect((await http(env, "GET", `/v1/contracts/n-fresh${q(future)}`)).status).toBe(412);

    const old = { ...cur, logical_seq: 0 };
    const ho = await http(env, "GET", `/v1/contracts/n-fresh${q(old)}`);
    expect(ho.status).toBe(412); // node advanced past the pin: cannot serve faithfully
    expectParity(ho, await mcp(env, "bp_get_contract", { node_id: "n-fresh", snapshot: old }));

    const hs = await http(env, "POST", "/v1/search", { body: { query: "ledgerx", snapshot: old } });
    const es = expectParity(hs, await mcp(env, "bp_search_contracts", { query: "ledgerx", snapshot: old }));
    expect(hs.status).toBe(200);
    expect(es.handles).toEqual({});
    expect(es._prefix.drift_flags).toContain("SNAPSHOT_EXCLUDED");
  });

  test("epoch rotation invalidates old pins", async () => {
    const e2 = makeEnv();
    try {
      const old = e2.store.getCursor();
      e2.store.rotateEpoch();
      const h = await http(e2, "GET", `/v1/contracts/n-fresh?snapshot_epoch=${old.overlay_epoch_uuid}&snapshot_seq=${old.logical_seq}`);
      expect(h.status).toBe(412);
      expect(expectEnvelope(h.body)._prefix.drift_flags).toContain("STALE_EPOCH");
    } finally {
      e2.server.stop(true);
    }
  });
});

describe("semantic blast radius", () => {
  test("excludes LEXICAL_CANDIDATE edges (no lexical fallback) with HTTP/MCP parity", async () => {
    const h = await http(env, "GET", "/v1/blast-radius/b-root");
    const m = await mcp(env, "bp_blast_radius", { node_id: "b-root" });
    const e = expectParity(h, m);
    expect(h.status).toBe(200);
    expect(Object.keys(e.handles).sort()).toEqual(["b-d1", "b-d3"]); // b-d2 is lexical-only
    expect(e.summary).toContain("hop1 b-d1");
    expect(e.summary).toContain("hop2 b-d3");
    expect(e.summary).not.toContain("b-d2");
    expect(e._prefix.drift_flags).toContain("LEXICAL_EDGES_IGNORED");
    expect(e._prefix.non_omittable_risks).toContain("money"); // dependent b-d3 risk surfaces in the prefix

    const direct = env.retriever.blastRadius("b-root");
    if (!("dependents" in direct)) throw new Error("blast failed");
    expect(direct.dependents.map((d) => d.node_id)).toEqual(["b-d1", "b-d3"]);
    expect(direct.ignored_lexical_edges).toBe(1);
  });

  test("a node with only lexical dependents has an empty blast radius", async () => {
    env.retriever.addEdge({ from: "b-d2", to: "g-lex", precision: "LEXICAL_CANDIDATE" });
    const h = await http(env, "GET", "/v1/blast-radius/g-lex");
    expect(h.status).toBe(200);
    // g-lex also has the g-seed lexical edge; neither may appear.
    expect(expectEnvelope(h.body).handles).toEqual({});
  });

  test("fail-closed root blocks the blast radius with parity", async () => {
    const h = await http(env, "GET", "/v1/blast-radius/n-retracted");
    const e = expectParity(h, await mcp(env, "bp_blast_radius", { node_id: "n-retracted" }));
    expect(h.status).toBe(409);
    expect(e._prefix.freshness_state).toBe("RETRACTED_NO_REPLACEMENT");
  });
});

describe("audited overrides", () => {
  const ov = (actor = "ops-1", ms?: number) => ({
    headers: { "x-override-actor": actor, "x-override-reason": "INC-42", "x-override-expires-ms": String(ms ?? env.clock.now + 60_000), "x-override-token": SECRET },
    args: { actor_id: actor, reason_code: "INC-42", expires_at_ms: ms ?? env.clock.now + 60_000, token: SECRET },
  });

  test("unexpired authorized override serves STALE with an audited override header", async () => {
    env.audit.length = 0;
    const o = ov();
    const h = await http(env, "GET", "/v1/contracts/n-stale", { headers: o.headers });
    const m = await mcp(env, "bp_get_contract", { node_id: "n-stale", override: o.args });
    const e = expectParity(h, m);
    expect(h.status).toBe(200);
    expect(h.headers["x-blueprint-override"]).toBe("STALE; actor=ops-1; reason=INC-42");
    expect(e._prefix.freshness_state).toBe("STALE"); // true state is never hidden
    expect(e._prefix.drift_flags).toContain("OVERRIDE_APPLIED");
    expect(e._prefix.non_omittable_risks).toEqual(["schema_drop"]);
    expect(env.audit.filter((a) => a.kind === "GRANTED" && a.node_id === "n-stale").length).toBe(2);
  });

  test("expired override fails closed", async () => {
    env.audit.length = 0;
    const o = ov("ops-1", env.clock.now - 1);
    const h = await http(env, "GET", "/v1/contracts/n-stale", { headers: o.headers });
    const e = expectParity(h, await mcp(env, "bp_get_contract", { node_id: "n-stale", override: o.args }));
    expect(h.status).toBe(409);
    expect(h.headers["x-blueprint-blocked"]).toBe("STALE");
    expect(e._prefix.drift_flags).toContain("OVERRIDE_REJECTED");
    expect(env.audit.every((a) => a.kind === "REJECTED")).toBe(true);
    expect(env.audit.length).toBe(2);
  });

  test("override by an actor outside the allowlist fails closed", async () => {
    const o = ov("mallory");
    const h = await http(env, "GET", "/v1/contracts/n-stale", { headers: o.headers });
    expectParity(h, await mcp(env, "bp_get_contract", { node_id: "n-stale", override: o.args }));
    expect(h.status).toBe(409);
  });

  test("RETRACTED_NO_REPLACEMENT can never be overridden", async () => {
    const o = ov();
    const h = await http(env, "GET", "/v1/contracts/n-retracted", { headers: o.headers });
    const e = expectParity(h, await mcp(env, "bp_get_contract", { node_id: "n-retracted", override: o.args }));
    expect(h.status).toBe(409);
    expect(h.headers["x-blueprint-blocked"]).toBe("RETRACTED_NO_REPLACEMENT");
    expect(h.headers["x-blueprint-override"]).toBeUndefined();
    expect(e._prefix.freshness_state).toBe("RETRACTED_NO_REPLACEMENT");
    // also via handle
    const hh = await http(env, "GET", `/v1/handles?handle=${encodeURIComponent("bp://handle/contract/n-retracted")}`, { headers: o.headers });
    expect(hh.status).toBe(409);
  });

  test("incomplete override headers are a 400, FRESH ignores overrides", async () => {
    const partial = await http(env, "GET", "/v1/contracts/n-stale", { headers: { "x-override-actor": "ops-1" } });
    expect(partial.status).toBe(400);
    expectEnvelope(partial.body);
    env.audit.length = 0;
    const o = ov();
    const fresh = await http(env, "GET", "/v1/contracts/n-fresh", { headers: o.headers });
    expect(fresh.status).toBe(200);
    expect(fresh.headers).toEqual({});
    expect(env.audit.length).toBe(0);
  });

  test("overrides are disabled without an allowlist", async () => {
    const e2 = makeEnv();
    try {
      const noList = createQueryPlaneServer({ retriever: e2.retriever, nowMs: () => e2.clock.now }, { port: 0 });
      try {
        const o = { "x-override-actor": "ops-1", "x-override-reason": "r", "x-override-expires-ms": String(e2.clock.now + 5000), "x-override-token": SECRET };
        const res = await fetch(`http://127.0.0.1:${noList.port}/v1/contracts/n-stale`, { headers: o });
        expect(res.status).toBe(409);
      } finally {
        noList.stop(true);
      }
    } finally {
      e2.server.stop(true);
    }
  });
});

describe("MCP JSON-RPC 2.0 surface", () => {
  const rpc = async (body: unknown) => {
    const res = await fetch(env.base + "/mcp", { method: "POST", headers: { "content-type": "application/json" }, body: typeof body === "string" ? body : JSON.stringify(body) });
    return { status: res.status, text: await res.text() };
  };

  test("initialize and tools/list expose exactly the four bp_ tools", async () => {
    const init = await rpc({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18" } });
    expect(JSON.parse(init.text).result.capabilities.tools).toBeDefined();
    const list = JSON.parse((await rpc({ jsonrpc: "2.0", id: 2, method: "tools/list" })).text);
    expect(list.result.tools.map((t: { name: string }) => t.name)).toEqual(["bp_get_contract", "bp_search_contracts", "bp_blast_radius", "bp_get_handle"]);
  });

  test("tool results carry the prefix at offset 0 of the content text; unknown tools fail closed", async () => {
    const unknown = await mcp(env, "bp_nope", {});
    expect(unknown.isError).toBe(true);
    expect(unknown.httpStatus).toBe(400);
    expectEnvelope(unknown.text);
    const badArgs = await mcp(env, "bp_get_contract", "not-an-object");
    expect(badArgs.httpStatus).toBe(400);
    expectEnvelope(badArgs.text);
  });

  test("protocol errors, notifications and oversized bodies", async () => {
    expect(JSON.parse((await rpc("{nope")).text).error.code).toBe(-32700);
    expect(JSON.parse((await rpc({ jsonrpc: "1.0", id: 1, method: "x" })).text).error.code).toBe(-32600);
    expect(JSON.parse((await rpc({ jsonrpc: "2.0", id: 3, method: "nope/nope" })).text).error.code).toBe(-32601);
    const note = await rpc({ jsonrpc: "2.0", method: "notifications/initialized" });
    expect(note.status).toBe(202);
    expect(handleMcpRequest(env.deps, "x".repeat(1_000_001)).status).toBe(413);
  });
});

describe("shutdown", () => {
  test("server.stop(true) closes the listener cleanly", async () => {
    const e2 = makeEnv();
    expect((await fetch(e2.base + "/healthz")).status).toBe(200);
    e2.server.stop(true);
    let failed = false;
    try {
      await fetch(e2.base + "/healthz");
    } catch {
      failed = true;
    }
    expect(failed).toBe(true);
  });
});

describe("critic regressions: override auth, prefix escalation, parity, edge hardening", () => {
  const goodHeaders = (e: Env, extra: Record<string, string> = {}) => ({
    "x-override-actor": "ops-1",
    "x-override-reason": "INC-42",
    "x-override-expires-ms": String(e.clock.now + 60_000),
    "x-override-token": SECRET,
    ...extra,
  });
  const goodArgs = (e: Env, extra: Record<string, unknown> = {}) => ({ actor_id: "ops-1", reason_code: "INC-42", expires_at_ms: e.clock.now + 60_000, token: SECRET, ...extra });

  test("self-asserted actor without a valid token/verifier is rejected, with audit", async () => {
    env.audit.length = 0;
    const h = await http(env, "GET", "/v1/contracts/n-stale", { headers: goodHeaders(env, { "x-override-token": "wrong-secret" }) });
    expect(h.status).toBe(409);
    const noTok = await mcp(env, "bp_get_contract", { node_id: "n-stale", override: { ...goodArgs(env), token: undefined } });
    expect(noTok.httpStatus).toBe(409);
    expect(env.audit.every((a) => a.kind === "REJECTED")).toBe(true);
    expect(env.audit.length).toBe(2);
    const verifierDenies = await mcp(env, "bp_get_contract", { node_id: "n-stale", override: goodArgs(env, { actor_id: "mallory" }) });
    expect(verifierDenies.httpStatus).toBe(409);
  });

  test("overrides fail closed when no audit sink is configured", async () => {
    const e2 = makeEnv();
    const d = { retriever: e2.retriever, nowMs: () => e2.clock.now, overrideSecret: SECRET };
    const s2 = createQueryPlaneServer(d, { port: 0 });
    try {
      const res = await fetch(`http://127.0.0.1:${s2.port}/v1/contracts/n-stale`, { headers: goodHeaders(e2) });
      expect(res.status).toBe(409);
    } finally {
      s2.stop(true);
      e2.server.stop(true);
    }
  });

  test("expires_at_ms beyond the TTL cap is rejected; within it is granted", async () => {
    const over = await http(env, "GET", "/v1/contracts/n-stale", { headers: goodHeaders(env, { "x-override-expires-ms": String(env.clock.now + 24 * 3600 * 1000 + 1) }) });
    expect(over.status).toBe(409);
    const ok = await http(env, "GET", "/v1/contracts/n-stale", { headers: goodHeaders(env, { "x-override-expires-ms": String(env.clock.now + 24 * 3600 * 1000) }) });
    expect(ok.status).toBe(200);
  });

  test("override field validation is identical over HTTP and MCP (INVALID_OVERRIDE / 400)", async () => {
    const cases: Array<[Record<string, string>, Record<string, unknown>]> = [
      [{ "x-override-reason": "a;b" }, { reason_code: "a;b" }],
      [{ "x-override-actor": "ops 1" }, { actor_id: "ops 1" }],
      [{ "x-override-actor": "a".repeat(65) }, { actor_id: "a".repeat(65) }],
      [{ "x-override-expires-ms": "0" }, { expires_at_ms: 0 }],
      [{ "x-override-expires-ms": "9007199254740993" }, { expires_at_ms: 9007199254740993 }],
      [{ "x-override-expires-ms": "-5" }, { expires_at_ms: -5 }],
      [{ "x-override-expires-ms": "1.5" }, { expires_at_ms: 1.5 }],
    ];
    for (const [hh, aa] of cases) {
      const h = await http(env, "GET", "/v1/contracts/n-stale", { headers: goodHeaders(env, hh) });
      const m = await mcp(env, "bp_get_contract", { node_id: "n-stale", override: goodArgs(env, aa) });
      expect(h.status).toBe(400);
      expect(m.httpStatus).toBe(400);
      expect(expectEnvelope(h.body)._prefix.drift_flags).toEqual(["INVALID_OVERRIDE"]);
      expect(expectEnvelope(m.text)._prefix.drift_flags).toEqual(["INVALID_OVERRIDE"]);
    }
    // large-but-safe values are accepted by the shared validators (then rejected by the TTL cap, not as malformed)
    const big = await mcp(env, "bp_get_contract", { node_id: "n-stale", override: goodArgs(env, { expires_at_ms: Number.MAX_SAFE_INTEGER }) });
    expect(big.httpStatus).toBe(409);
    const pin = await mcp(env, "bp_get_contract", { node_id: "n-fresh", snapshot: { overlay_epoch_uuid: "epoch-test-0001", logical_seq: -1 } });
    expect(pin.httpStatus).toBe(400);
  });

  test("POST /mcp and /v1/search require application/json; non-loopback Host is refused", async () => {
    const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" });
    const bad = await fetch(env.base + "/mcp", { method: "POST", headers: { "content-type": "text/plain" }, body });
    expect(bad.status).toBe(415);
    const bad2 = await fetch(env.base + "/v1/search", { method: "POST", headers: { "content-type": "text/plain" }, body: JSON.stringify({ query: "ledgerx" }) });
    expect(bad2.status).toBe(415);
    expectEnvelope(await bad2.text());
    const ok = await fetch(env.base + "/mcp", { method: "POST", headers: { "content-type": "application/json; charset=utf-8" }, body });
    expect(ok.status).toBe(200);
    for (const host of ["evil.example", "127.0.0.1.evil.example", ""]) {
      const r = await handleQueryPlaneRequest(env.deps, new Request("http://x/healthz", { headers: host ? { host } : {} }));
      expect(r.status).toBe(403);
    }
    for (const host of ["127.0.0.1:4000", "localhost", "[::1]:80"]) {
      const r = await handleQueryPlaneRequest(env.deps, new Request("http://x/healthz", { headers: { host } }));
      expect(r.status).toBe(200);
    }
  });

  test("oversized MCP JSON-RPC id is rejected as INVALID_REQUEST", async () => {
    const r = handleMcpRequest(env.deps, JSON.stringify({ jsonrpc: "2.0", id: "x".repeat(129), method: "ping" }));
    expect(r.status).toBe(400);
    expect(JSON.parse(r.body).error.code).toBe(-32600);
    expect(handleMcpRequest(env.deps, JSON.stringify({ jsonrpc: "2.0", id: "x".repeat(128), method: "ping" })).status).toBe(200);
  });

  test("request body is capped while streaming (no unbounded buffering)", async () => {
    const chunk = new Uint8Array(600_000).fill(32);
    let pulled = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(c) {
        pulled += 1;
        if (pulled > 50) return c.close();
        c.enqueue(chunk);
      },
    });
    const req = new Request("http://127.0.0.1/mcp", { method: "POST", headers: { host: "127.0.0.1", "content-type": "application/json" }, body: stream, duplex: "half" } as RequestInit);
    const res = await handleQueryPlaneRequest(env.deps, req);
    expect(res.status).toBe(413);
    expect(pulled).toBeLessThan(10);
  });

  test("blast radius: fail-closed dependents escalate the prefix and never get handles; HTTP/MCP parity", async () => {
    const e2 = makeEnv();
    try {
      e2.retriever.addEdge({ from: "n-closure", to: "n-fresh", precision: "COMPILER_EXACT" });
      e2.retriever.addEdge({ from: "n-retracted", to: "n-fresh", precision: "COMPILER_EXACT" });
      e2.retriever.addEdge({ from: "b-d1", to: "n-fresh", precision: "COMPILER_EXACT" });
      const h = await http(e2, "GET", "/v1/blast-radius/n-fresh");
      const m = await mcp(e2, "bp_blast_radius", { node_id: "n-fresh" });
      const e = expectParity(h, m);
      expect(h.status).toBe(200);
      expect(e._prefix.freshness_state).toBe("TAINTED_PENDING_REVERIFY");
      expect(e._prefix.taint_flags).toContain("DEPENDENT_FAIL_CLOSED");
      expect(e._prefix.drift_flags).toContain("DEPENDENT_FAIL_CLOSED");
      expect(e._prefix.drift_flags).toContain("DEPENDENT_CLOSURE_INCOMPLETE");
      expect(Object.keys(e.handles).sort()).toEqual(["b-d1", "b-d3"]);
      expect(e.summary).toContain("n-closure");
      expect(e._prefix.omitted_sections_count).toBeGreaterThanOrEqual(2);
    } finally {
      e2.server.stop(true);
    }
  });

  test("blast radius: a dependent that advanced past the pin fails closed with SNAPSHOT_NODE_ADVANCED", async () => {
    const e2 = makeEnv();
    try {
      const pin = e2.store.getCursor();
      e2.store.retractError("b-d1", "test", "n-fresh"); // advances b-d1 past the pin
      const q = `?snapshot_epoch=${pin.overlay_epoch_uuid}&snapshot_seq=${pin.logical_seq}`;
      const h = await http(e2, "GET", `/v1/blast-radius/b-root${q}`);
      const m = await mcp(e2, "bp_blast_radius", { node_id: "b-root", snapshot: pin });
      const e = expectParity(h, m);
      expect(h.status).toBe(412);
      expect(e._prefix.drift_flags).toEqual(["SNAPSHOT_NODE_ADVANCED"]);
    } finally {
      e2.server.stop(true);
    }
  });

  test("handles map is prototype-safe for __proto__ node ids", async () => {
    const e2 = makeEnv();
    try {
      e2.store.ingestNode(
        { logical_node_id: "__proto__", repo_id: "r", git_commit_sha: "c", dep_closure_sha: "d", ir_schema_version: "1.0.0", canonical_sha256: SHA("1"), is_confirmed: true, source_time: "2026-12-29T12:00:00Z", deps: [], closure_complete: true },
        "test",
      );
      e2.retriever.upsertDocument({ node_id: "__proto__", text: "protoz", summary: "s" });
      e2.retriever.addEdge({ from: "__proto__", to: "n-fresh", precision: "COMPILER_EXACT" });
      const h = await http(e2, "GET", "/v1/blast-radius/n-fresh");
      expect(h.status).toBe(200);
      expect(Object.keys(JSON.parse(h.body).handles)).toContain("__proto__");
    } finally {
      e2.server.stop(true);
    }
  });
});

describe("retriever hardening", () => {
  test("cosine rejects dimension mismatch and survives 1e200 magnitudes", () => {
    expect(() => cosine([1, 2], [1, 2, 3])).toThrow(/VECTOR_DIM_MISMATCH/);
    const c = cosine([1e200, 1e200], [1e200, 1e200]);
    expect(Number.isFinite(c)).toBe(true);
    expect(c).toBeCloseTo(1, 9);
    expect(cosine([0, 0], [1, 1])).toBe(0);
  });

  test("a pure vector match on a fail-closed doc counts as excluded_fail_closed; dim mismatch is a typed error", () => {
    const nodes: Record<string, { state: TrustState; overlay_seq: number; is_confirmed: boolean; canonical_sha256: string }> = {
      ok: { state: "FRESH", overlay_seq: 1, is_confirmed: true, canonical_sha256: SHA("1") },
      bad: { state: "RETRACTED_NO_REPLACEMENT", overlay_seq: 2, is_confirmed: true, canonical_sha256: SHA("2") },
    };
    const reader: OverlayReader = {
      getCursor: () => ({ overlay_epoch_uuid: "e", logical_seq: 5 }),
      getNode: (id) => nodes[id] as unknown as OverlayNode | undefined,
    };
    const r = new HybridRetriever(reader, () => [1, 0, 0]);
    r.upsertDocument({ node_id: "ok", text: "alpha", summary: "s", vector: [0, 1, 0] });
    r.upsertDocument({ node_id: "bad", text: "bravo", summary: "s", vector: [1, 0, 0] });
    const res = r.search("unrelatedquery", { queryVector: [1, 0, 0] });
    if (!("hits" in res)) throw new Error("search failed");
    expect(res.hits).toEqual([]);
    expect(res.excluded_fail_closed).toBe(1);
    const mism = r.search("x", { queryVector: [1, 0] });
    expect("hits" in mism).toBe(false);
    expect((mism as { code: string }).code).toBe("VECTOR_DIM_MISMATCH");
  });
});
