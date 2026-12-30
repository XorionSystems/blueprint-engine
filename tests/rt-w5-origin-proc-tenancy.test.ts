import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { SQL } from "bun";
import { existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import type { QueryPlaneDeps } from "../packages/query-plane/src/mcp.ts";
import { handleQueryPlaneRequest } from "../packages/query-plane/src/server.ts";
import { spawnIsolatedGroup } from "../packages/shared/src/proc.ts";
import { auditNoPublicDatabaseGrants, provisionTenant, quoteIdent, teardownTenant } from "../packages/tenancy/src/db-per-tenant.ts";

// ---- Defect 1: Query Plane Host / Origin / Sec-Fetch-Site (no DB: /healthz never touches the retriever). ----
const deps = {
  retriever: { overlay: { getCursor: async () => ({ overlay_epoch_uuid: "00000000-0000-0000-0000-000000000000", logical_seq: 0 }) } },
} as unknown as QueryPlaneDeps;
const healthz = async (headers: Record<string, string>, url = "http://127.0.0.1/healthz") => {
  const res = await handleQueryPlaneRequest(deps, new Request(url, { headers }));
  return { status: res.status, body: await res.text() };
};

describe("RT-W5-BP-01 query-plane Host/Origin CSRF + DNS-rebinding hardening", () => {
  const HOST = "127.0.0.1:4319";
  const expectBlocked = async (headers: Record<string, string>, label: Record<string, string>, code: string) => {
    const r = await healthz(headers);
    expect({ ...label, status: r.status }).toEqual({ ...label, status: 403 });
    expect(r.body).toContain(code);
  };
  test("same-origin exact loopback requests pass (with/without Sec-Fetch-Site same-origin|none)", async () => {
    for (const [host, origin] of [
      [HOST, "http://127.0.0.1:4319"], ["localhost:4319", "http://localhost:4319"], ["LOCALHOST:4319", "http://localhost:4319"],
      ["[::1]:4319", "http://[::1]:4319"], ["127.0.0.1", "http://127.0.0.1"], ["127.0.0.1:65535", "http://127.0.0.1:65535"], ["127.0.0.1:1", "http://127.0.0.1:1"],
    ] as const) {
      expect((await healthz({ host, origin })).status).toBe(200);
      expect((await healthz({ host, origin, "sec-fetch-site": "same-origin" })).status).toBe(200);
    }
    for (const [h, u] of [
      [{ host: "127.0.0.1:65535", origin: "https://127.0.0.1:65535" }, "https://127.0.0.1:65535/healthz"],
      [{ host: HOST }], [{ host: HOST, "sec-fetch-site": "none" }], [{ host: HOST, "sec-fetch-site": "same-origin" }],
    ] as Array<[Record<string, string>, string?]>) expect((await healthz(h, u)).status).toBe(200);
  });
  for (const [name, origins] of [
    ["cross-port / cross-host loopback Origin is rejected with FORBIDDEN_ORIGIN",
      ["http://127.0.0.1:9999", "http://localhost:3000", "http://localhost:4319", "http://[::1]:4319", "http://127.0.0.1", "https://127.0.0.1:4320"]],
    ["Origin with userinfo / path / query / fragment / trailing slash / non-canonical port is rejected",
      ["http://user:pass@127.0.0.1:4319", "http://user@127.0.0.1:4319", "http://127.0.0.1:4319/evil", "http://127.0.0.1:4319/",
        "http://127.0.0.1:4319?x=1", "http://127.0.0.1:4319#frag", "http://127.0.0.1:04319", "null", "", "file:///", "ws://127.0.0.1:4319"]],
  ] as const) {
    test(name, async () => { for (const origin of origins) await expectBlocked({ host: HOST, origin }, { origin }, "FORBIDDEN_ORIGIN"); });
  }
  test("Sec-Fetch-Site cross-site / same-site (or any other value) is rejected even without Origin", async () => {
    for (const site of ["cross-site", "same-site", "CROSS-SITE", "bogus", ""]) for (const extra of [{}, { origin: "http://127.0.0.1:4319" }]) {
      await expectBlocked({ host: HOST, "sec-fetch-site": site, ...extra }, { site }, "FORBIDDEN_ORIGIN");
    }
  });
  test("RT-W5-BP-01 R2: default ports :80/:443 are the same origin as no port, bound to the request scheme", async () => {
    const H = (p: string) => `http://${p}/healthz`, S = (p: string) => `https://${p}/healthz`;
    for (const [url, host, origin, status] of [
      [H("localhost"), "localhost:80", "http://localhost", 200], [H("localhost"), "localhost:80", "http://localhost:80", 200], [H("localhost"), "localhost", "http://localhost:80", 200],
      [S("localhost"), "localhost:443", "https://localhost", 200], [S("localhost"), "localhost:443", "https://localhost:443", 200], [S("localhost"), "localhost", "https://localhost:443", 200],
      [H("[::1]"), "[::1]:80", "http://[::1]", 200], [H("127.0.0.1:80"), "127.0.0.1:80", "https://127.0.0.1:80", 403], [S("127.0.0.1:443"), "127.0.0.1:443", "http://127.0.0.1:443", 403],
      [H("127.0.0.1:4319"), "127.0.0.1:4319", "https://127.0.0.1:4319", 403], [H("localhost"), "localhost", "https://localhost", 403], [S("localhost"), "localhost", "http://localhost", 403],
      [H("localhost"), "localhost:80", "http://localhost:443", 403], [S("localhost"), "localhost:443", "https://localhost:80", 403], [H("localhost"), "localhost:80", "http://localhost:080", 403],
      [H("127.0.0.1"), "127.0.0.1", "http://127.1", 403], [H("127.0.0.1"), "127.0.0.1", "http://0x7f000001", 403], [H("127.0.0.1"), "127.0.0.1", "http:// 127.0.0.1", 403], [H("127.0.0.1"), "127.0.0.1", "http://127.0.0.1:65536", 403],
    ] as Array<[string, string, string, number]>) {
      const r = await healthz({ host, origin }, url);
      expect({ url, host, origin, status: r.status }).toEqual({ url, host, origin, status });
      if (status === 403) expect(r.body).toContain("FORBIDDEN_ORIGIN");
    }
  });
  test("Host with an out-of-range or malformed port is rejected with FORBIDDEN_HOST", async () => {
    for (const host of ["127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:99999", "localhost:00", "127.0.0.1:04319", "[::1]:0", "127.0.0.1:", "evil.test:4319", "127.0.0.1.evil.test"]) await expectBlocked({ host }, { host }, "FORBIDDEN_HOST");
    expect((await healthz({ host: "127.0.0.1:99999", origin: "http://127.0.0.1:99999" })).status).toBe(403);
  });
});

// ---- Defect 3: proc.ts signals -pgid at most once, never for pid <= 1. ----
async function withKillSpy<T>(fn: () => Promise<T>): Promise<{ res: T; groupKills: number[] }> {
  const orig = process.kill, groupKills: number[] = [];
  process.kill = ((pid: number, sig?: NodeJS.Signals | number) => { if (pid < 0) groupKills.push(pid); return orig.call(process, pid, sig); }) as typeof process.kill;
  try { return { res: await fn(), groupKills }; } finally { process.kill = orig; }
}

describe("RT-W5-BP-01 proc.ts killGroup idempotency", () => {
  test("timeout path: -pgid is signalled exactly once (timer kill is not repeated on close/grace settle)", async () => {
    const { res, groupKills } = await withKillSpy(() => spawnIsolatedGroup("sh", ["-c", "sleep 30 & echo $!; wait"], { timeoutMs: 250 }));
    expect(res.timedOut).toBe(true);
    expect(groupKills).toHaveLength(1);
    await Bun.sleep(300);
    expect(groupKills).toHaveLength(1);
  });
  test("normal and non-zero exit: exactly one group reap", async () => {
    for (const [script, code] of [["exit 0", 0], ["exit 7", 7]] as const) {
      const { res, groupKills } = await withKillSpy(() => spawnIsolatedGroup("sh", ["-c", script], { timeoutMs: 10_000 }));
      expect(res.exitCode).toBe(code);
      expect(res.timedOut).toBe(false);
      expect(groupKills).toHaveLength(1);
      expect(groupKills[0]).toBeLessThan(-1);
    }
  });
  test("spawn error (ENOENT): no signal at all", async () => {
    const { res, groupKills } = await withKillSpy(() => spawnIsolatedGroup("no-such-rt-w5-cmd-xyz", [], { timeoutMs: 2_000 }));
    expect(res.errorCode).toBe("ENOENT");
    expect(groupKills).toEqual([]);
  });
  test("pid <= 1 never reaches process.kill (kill(0) hits the caller's group, kill(-1) every process of this UID)", () => {
    const dir = mkdtempSync(join(tmpdir(), "bp-rtw5-pid-"));
    try {
      const fixture = join(dir, "pid-guard.test.ts");
      writeFileSync(fixture, [
        'import { mock, test } from "bun:test"; import { EventEmitter } from "node:events";',
        'mock.module("node:child_process", () => ({ spawn: () => {',
        "  const c: any = Object.assign(new EventEmitter(), { pid: Number(process.env.FAKE_PID), exitCode: null, signalCode: null, stdout: new EventEmitter(), stderr: new EventEmitter(), kill: () => true });",
        '  setTimeout(() => c.emit("close", 0), 5); return c; } }));',
        'test("pid guard", async () => { const kills: number[] = [], orig = process.kill; (process as any).kill = (pid: number) => (kills.push(pid), true);',
        '  try { const { spawnIsolatedGroup } = await import(process.env.PROC_PATH!); const r = await spawnIsolatedGroup("x", [], { timeoutMs: 1000 }); console.log("RESULT " + JSON.stringify({ kills, exitCode: r.exitCode })); } finally { process.kill = orig; } });\n',
      ].join("\n"));
      for (const FAKE_PID of ["0", "-5", "1"]) {
        const p = Bun.spawnSync([process.execPath, "test", fixture], { cwd: dir, env: { ...process.env, FAKE_PID, PROC_PATH: resolve(import.meta.dir, "../packages/shared/src/proc.ts") }, stdout: "pipe", stderr: "pipe" });
        const line = (p.stdout.toString() + p.stderr.toString()).split("\n").find((l) => l.startsWith("RESULT "));
        expect(line).toBeDefined();
        expect(JSON.parse(line!.slice(7))).toEqual({ kills: [], exitCode: 0 });
      }
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});

// ---- Defect 4: shared-DB REVOKE quoting, live on a throwaway PG16 cluster (127.0.0.1 random port, SCRAM). ----
describe("RT-W5-BP-01 quoteIdent", () => {
  test("quotes and doubles embedded quotes; rejects NUL / empty", () => {
    for (const [inp, out] of [["my-shared-db", '"my-shared-db"'], ["MixedCaseDb", '"MixedCaseDb"'], ['we"ird', '"we""ird"']] as const) expect(quoteIdent(inp)).toBe(out);
    for (const bad of ["a\0b", ""]) expect(() => quoteIdent(bad)).toThrow("INVALID_IDENTIFIER");
  });
});

const PG_BIN = (() => {
  let vers: string[] = [];
  try { vers = readdirSync("/usr/lib/postgresql"); } catch { /* no system PG */ }
  return ["/usr/lib/postgresql/16/bin", ...vers.map((v) => `/usr/lib/postgresql/${v}/bin`)].find((d) => existsSync(join(d, "initdb")) && existsSync(join(d, "pg_ctl"))) ?? null;
})();

describe("RT-W5-BP-01 live ephemeral PG16: provisionTenant revokes PUBLIC on every shared DB", () => {
  let dir: string, adminUrl: string, workspaceRoot: string, dockerCid: string | null = null;
  const port = String(40000 + Math.floor(Math.random() * 20000)), pw = `ephemeral_${crypto.randomUUID().replaceAll("-", "")}`;
  const SHARED = ["my-shared-db", "MixedCaseDb", "bpxtxapp", 'we"ird db'];
  const sh = (argv: string[]) => { const p = Bun.spawnSync(argv, { stdout: "pipe", stderr: "pipe" }); return { code: p.exitCode, stdout: p.stdout.toString(), stderr: p.stderr.toString() }; };
  const ok = (argv: string[]) => { const r = sh(argv); expect(r.code).toBe(0); return r.stdout.trim(); };
  const withAdmin = async (fn: (a: SQL) => Promise<void>) => { const a = new SQL({ url: adminUrl, max: 1 }); try { await fn(a); } finally { await a.close(); } };

  beforeAll(async () => {
    workspaceRoot = join((dir = mkdtempSync(join("/tmp", "bp-rtw5-tenancy-"))), "ws");
    if (PG_BIN !== null) {
      writeFileSync(join(dir, "pw"), pw);
      ok([join(PG_BIN, "initdb"), "-D", join(dir, "data"), "-U", "bpadmin", "--auth-local=scram-sha-256", "--auth-host=scram-sha-256", `--pwfile=${join(dir, "pw")}`]);
      ok([join(PG_BIN, "pg_ctl"), "-D", join(dir, "data"), "-o", `-c listen_addresses=127.0.0.1 -k ${dir} -c port=${port}`, "-l", join(dir, "log"), "-w", "start"]);
      adminUrl = `postgres://bpadmin:${pw}@127.0.0.1:${port}/postgres`;
    } else {
      dockerCid = ok(["docker", "run", "-d", "--rm", "--name", `bp-rtw5-tenancy-${crypto.randomUUID().slice(0, 8)}`, "-e", "POSTGRES_USER=bpadmin", "-e", `POSTGRES_PASSWORD=${pw}`, "-e", "POSTGRES_DB=postgres", "-p", "127.0.0.1:0:5432", "postgres:16-alpine"]);
      const match = /:(\d+)/.exec(sh(["docker", "port", dockerCid, "5432"]).stdout.trim());
      expect(match).not.toBeNull();
      let ready = false;
      for (let i = 0; i < 60 && !ready; i++) { if (sh(["docker", "exec", dockerCid, "pg_isready", "-h", "127.0.0.1", "-U", "bpadmin", "-d", "postgres"]).code === 0) ready = true; else Bun.sleepSync(250); }
      expect(ready).toBe(true);
      adminUrl = `postgres://bpadmin:${pw}@127.0.0.1:${match![1]}/postgres`;
    }
    await withAdmin(async (a) => { for (const db of SHARED) await a.unsafe(`CREATE DATABASE ${quoteIdent(db)}`); await a.unsafe("CREATE ROLE rtw5_probe LOGIN"); });
  }, 120_000);
  afterAll(() => {
    if (dockerCid) sh(["docker", "rm", "-f", dockerCid]);
    else if (dir && PG_BIN !== null) sh([join(PG_BIN, "pg_ctl"), "-D", join(dir, "data"), "-m", "immediate", "-w", "stop"]);
    if (dir) rmSync(dir, { recursive: true, force: true });
  });

  test("hyphenated, mixed-case, LIKE-wildcard-lookalike and quote-bearing shared DBs all lose PUBLIC CONNECT", async () => {
    const opts = { workspaceRoot };
    await withAdmin(async (a) => {
      const before = (await a`SELECT datname FROM pg_database WHERE has_database_privilege('rtw5_probe', datname, 'CONNECT') ORDER BY datname`) as Array<{ datname: string }>;
      for (const db of SHARED) expect(before.map((r) => r.datname)).toContain(db);
      await provisionTenant(adminUrl, "rtw5", opts);
      try {
        expect(await auditNoPublicDatabaseGrants(adminUrl)).toEqual([]);
        const rows = (await a`SELECT datname, has_database_privilege('rtw5_probe', datname, 'CONNECT') AS can_connect FROM pg_database WHERE datname = ANY(${SHARED}::text[]) ORDER BY datname`) as Array<{ datname: string; can_connect: boolean }>;
        expect(rows).toHaveLength(SHARED.length);
        for (const r of rows) expect({ db: r.datname, can_connect: r.can_connect }).toEqual({ db: r.datname, can_connect: false });
        const acl = (await a`SELECT datacl IS NOT NULL AS has_acl FROM pg_database WHERE datname = 'MixedCaseDb'`) as Array<{ has_acl: boolean }>;
        expect(acl[0]!.has_acl).toBe(true);
      } finally { await teardownTenant(adminUrl, "rtw5", opts); }
    });
  }, 120_000);
});
