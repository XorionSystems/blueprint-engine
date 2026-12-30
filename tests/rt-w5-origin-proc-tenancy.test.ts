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

async function healthz(headers: Record<string, string>, url = "http://127.0.0.1/healthz") {
  const res = await handleQueryPlaneRequest(deps, new Request(url, { headers }));
  return { status: res.status, body: await res.text() };
}

describe("RT-W5-BP-01 query-plane Host/Origin CSRF + DNS-rebinding hardening", () => {
  const HOST = "127.0.0.1:4319";

  test("same-origin exact loopback requests pass (with/without Sec-Fetch-Site same-origin|none)", async () => {
    for (const [host, origin] of [
      [HOST, "http://127.0.0.1:4319"],
      ["localhost:4319", "http://localhost:4319"],
      ["LOCALHOST:4319", "http://localhost:4319"],
      ["[::1]:4319", "http://[::1]:4319"],
      ["127.0.0.1", "http://127.0.0.1"],
      ["127.0.0.1:65535", "http://127.0.0.1:65535"],
      ["127.0.0.1:1", "http://127.0.0.1:1"],
    ]) {
      expect((await healthz({ host: host!, origin: origin! })).status).toBe(200);
      expect((await healthz({ host: host!, origin: origin!, "sec-fetch-site": "same-origin" })).status).toBe(200);
    }
    expect((await healthz({ host: "127.0.0.1:65535", origin: "https://127.0.0.1:65535" }, "https://127.0.0.1:65535/healthz")).status).toBe(200);
    expect((await healthz({ host: HOST })).status).toBe(200); // no Origin (curl / MCP bridge)
    expect((await healthz({ host: HOST, "sec-fetch-site": "none" })).status).toBe(200); // user-typed navigation
    expect((await healthz({ host: HOST, "sec-fetch-site": "same-origin" })).status).toBe(200);
  });

  test("cross-port / cross-host loopback Origin is rejected with FORBIDDEN_ORIGIN", async () => {
    for (const origin of [
      "http://127.0.0.1:9999",
      "http://localhost:3000",
      "http://localhost:4319", // same port, different host name than Host
      "http://[::1]:4319",
      "http://127.0.0.1", // port 80 vs 4319
      "https://127.0.0.1:4320",
    ]) {
      const r = await healthz({ host: HOST, origin });
      expect({ origin, status: r.status }).toEqual({ origin, status: 403 });
      expect(r.body).toContain("FORBIDDEN_ORIGIN");
    }
  });

  test("Origin with userinfo / path / query / fragment / trailing slash / non-canonical port is rejected", async () => {
    for (const origin of [
      "http://user:pass@127.0.0.1:4319",
      "http://user@127.0.0.1:4319",
      "http://127.0.0.1:4319/evil",
      "http://127.0.0.1:4319/",
      "http://127.0.0.1:4319?x=1",
      "http://127.0.0.1:4319#frag",
      "http://127.0.0.1:04319",
      "null",
      "",
      "file:///",
      "ws://127.0.0.1:4319",
    ]) {
      const r = await healthz({ host: HOST, origin });
      expect({ origin, status: r.status }).toEqual({ origin, status: 403 });
      expect(r.body).toContain("FORBIDDEN_ORIGIN");
    }
  });

  test("Sec-Fetch-Site cross-site / same-site (or any other value) is rejected even without Origin", async () => {
    for (const site of ["cross-site", "same-site", "CROSS-SITE", "bogus", ""]) {
      for (const extra of [{}, { origin: "http://127.0.0.1:4319" }]) {
        const r = await healthz({ host: HOST, "sec-fetch-site": site, ...extra });
        expect({ site, status: r.status }).toEqual({ site, status: 403 });
        expect(r.body).toContain("FORBIDDEN_ORIGIN");
      }
    }
  });

  test("RT-W5-BP-01 R2: default ports :80/:443 are the same origin as no port, bound to the request scheme", async () => {
    const cases: Array<[url: string, host: string, origin: string, status: number]> = [
      ["http://localhost/healthz", "localhost:80", "http://localhost", 200],
      ["http://localhost/healthz", "localhost:80", "http://localhost:80", 200],
      ["http://localhost/healthz", "localhost", "http://localhost:80", 200],
      ["https://localhost/healthz", "localhost:443", "https://localhost", 200],
      ["https://localhost/healthz", "localhost:443", "https://localhost:443", 200],
      ["https://localhost/healthz", "localhost", "https://localhost:443", 200],
      ["http://[::1]/healthz", "[::1]:80", "http://[::1]", 200],
      // Scheme inversion: the Host port alone must never make an other-scheme Origin same-origin.
      ["http://127.0.0.1:80/healthz", "127.0.0.1:80", "https://127.0.0.1:80", 403],
      ["https://127.0.0.1:443/healthz", "127.0.0.1:443", "http://127.0.0.1:443", 403],
      ["http://127.0.0.1:4319/healthz", "127.0.0.1:4319", "https://127.0.0.1:4319", 403],
      // 80 <-> 443 conflation: a portless Host takes the request scheme's default port.
      ["http://localhost/healthz", "localhost", "https://localhost", 403],
      ["https://localhost/healthz", "localhost", "http://localhost", 403],
      ["http://localhost/healthz", "localhost:80", "http://localhost:443", 403],
      ["https://localhost/healthz", "localhost:443", "https://localhost:80", 403],
      // Textual parse: non-canonical loopback spellings and padded values stay rejected.
      ["http://localhost/healthz", "localhost:80", "http://localhost:080", 403],
      ["http://127.0.0.1/healthz", "127.0.0.1", "http://127.1", 403],
      ["http://127.0.0.1/healthz", "127.0.0.1", "http://0x7f000001", 403],
      ["http://127.0.0.1/healthz", "127.0.0.1", "http:// 127.0.0.1", 403],
      ["http://127.0.0.1/healthz", "127.0.0.1", "http://127.0.0.1:65536", 403],
    ];
    for (const [url, host, origin, status] of cases) {
      const r = await healthz({ host, origin }, url);
      expect({ url, host, origin, status: r.status }).toEqual({ url, host, origin, status });
      if (status === 403) expect(r.body).toContain("FORBIDDEN_ORIGIN");
    }
  });

  test("Host with an out-of-range or malformed port is rejected with FORBIDDEN_HOST", async () => {
    for (const host of ["127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:99999", "localhost:00", "127.0.0.1:04319", "[::1]:0", "127.0.0.1:", "evil.test:4319", "127.0.0.1.evil.test"]) {
      const r = await healthz({ host });
      expect({ host, status: r.status }).toEqual({ host, status: 403 });
      expect(r.body).toContain("FORBIDDEN_HOST");
    }
    // And a matching Origin cannot launder an invalid port either.
    expect((await healthz({ host: "127.0.0.1:99999", origin: "http://127.0.0.1:99999" })).status).toBe(403);
  });
});

// ---- Defect 3: proc.ts signals -pgid at most once, never for pid <= 1. ----
async function withKillSpy<T>(fn: () => Promise<T>): Promise<{ res: T; groupKills: number[] }> {
  const orig = process.kill;
  const groupKills: number[] = [];
  process.kill = ((pid: number, sig?: NodeJS.Signals | number) => {
    if (pid < 0) groupKills.push(pid);
    return orig.call(process, pid, sig);
  }) as typeof process.kill;
  try {
    return { res: await fn(), groupKills };
  } finally {
    process.kill = orig;
  }
}

describe("RT-W5-BP-01 proc.ts killGroup idempotency", () => {
  test("timeout path: -pgid is signalled exactly once (timer kill is not repeated on close/grace settle)", async () => {
    const { res, groupKills } = await withKillSpy(() => spawnIsolatedGroup("sh", ["-c", "sleep 30 & echo $!; wait"], { timeoutMs: 250 }));
    expect(res.timedOut).toBe(true);
    expect(groupKills).toHaveLength(1);
    await Bun.sleep(300); // a stray graceTimer would fire a second kill here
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
    // Isolated `bun test` process: mock.module(node:child_process) to hand back a fake child with pid 0 / -5,
    // spy process.kill (no real signal is sent), and report what spawnIsolatedGroup tried to signal.
    const dir = mkdtempSync(join(tmpdir(), "bp-rtw5-pid-"));
    try {
      const fixture = join(dir, "pid-guard.test.ts");
      writeFileSync(
        fixture,
        [
          'import { mock, test } from "bun:test";',
          'import { EventEmitter } from "node:events";',
          'mock.module("node:child_process", () => ({ spawn: () => {',
          "  const c: any = new EventEmitter();",
          "  c.pid = Number(process.env.FAKE_PID); c.exitCode = null; c.signalCode = null;",
          "  c.stdout = new EventEmitter(); c.stderr = new EventEmitter(); c.kill = () => true;",
          '  setTimeout(() => c.emit("close", 0), 5); return c;',
          "} }));",
          'test("pid guard", async () => {',
          "  const kills: number[] = []; const orig = process.kill;",
          "  (process as any).kill = (pid: number) => { kills.push(pid); return true; };",
          "  try {",
          "    const { spawnIsolatedGroup } = await import(process.env.PROC_PATH!);",
          '    const r = await spawnIsolatedGroup("x", [], { timeoutMs: 1000 });',
          '    console.log("RESULT " + JSON.stringify({ kills, exitCode: r.exitCode }));',
          "  } finally { process.kill = orig; }",
          "});",
          "",
        ].join("\n"),
      );
      for (const fakePid of ["0", "-5", "1"]) {
        const p = Bun.spawnSync([process.execPath, "test", fixture], {
          cwd: dir,
          env: { ...process.env, FAKE_PID: fakePid, PROC_PATH: resolve(import.meta.dir, "../packages/shared/src/proc.ts") },
          stdout: "pipe",
          stderr: "pipe",
        });
        const out = p.stdout.toString() + p.stderr.toString();
        const line = out.split("\n").find((l) => l.startsWith("RESULT "));
        expect(line).toBeDefined();
        expect(JSON.parse(line!.slice(7))).toEqual({ kills: [], exitCode: 0 });
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// ---- Defect 4: shared-DB REVOKE quoting, live on a throwaway PG16 cluster (127.0.0.1 random port, SCRAM). ----
describe("RT-W5-BP-01 quoteIdent", () => {
  test("quotes and doubles embedded quotes; rejects NUL / empty", () => {
    expect(quoteIdent("my-shared-db")).toBe('"my-shared-db"');
    expect(quoteIdent("MixedCaseDb")).toBe('"MixedCaseDb"');
    expect(quoteIdent('we"ird')).toBe('"we""ird"');
    expect(() => quoteIdent("a\0b")).toThrow("INVALID_IDENTIFIER");
    expect(() => quoteIdent("")).toThrow("INVALID_IDENTIFIER");
  });
});

function findPgBin(): string | null {
  const dirs = ["/usr/lib/postgresql/16/bin"];
  try {
    for (const v of readdirSync("/usr/lib/postgresql")) dirs.push(`/usr/lib/postgresql/${v}/bin`);
  } catch {
    // no system PG
  }
  for (const d of dirs) if (existsSync(join(d, "initdb")) && existsSync(join(d, "pg_ctl"))) return d;
  return null;
}
const PG_BIN = findPgBin();

describe("RT-W5-BP-01 live ephemeral PG16: provisionTenant revokes PUBLIC on every shared DB", () => {
  let dir: string;
  let dockerCid: string | null = null;
  let adminUrl: string;
  let workspaceRoot: string;
  const port = String(40000 + Math.floor(Math.random() * 20000));
  const pw = `ephemeral_${crypto.randomUUID().replaceAll("-", "")}`;
  const SHARED = ["my-shared-db", "MixedCaseDb", "bpxtxapp", 'we"ird db'];
  const sh = (argv: string[]) => {
    const p = Bun.spawnSync(argv, { stdout: "pipe", stderr: "pipe" });
    return { code: p.exitCode, stdout: p.stdout.toString(), stderr: p.stderr.toString() };
  };

  beforeAll(async () => {
    dir = mkdtempSync(join("/tmp", "bp-rtw5-tenancy-"));
    workspaceRoot = join(dir, "ws");
    if (PG_BIN !== null) {
      writeFileSync(join(dir, "pw"), pw);
      const init = sh([join(PG_BIN, "initdb"), "-D", join(dir, "data"), "-U", "bpadmin", "--auth-local=scram-sha-256", "--auth-host=scram-sha-256", `--pwfile=${join(dir, "pw")}`]);
      expect(init.code).toBe(0);
      const start = sh([join(PG_BIN, "pg_ctl"), "-D", join(dir, "data"), "-o", `-c listen_addresses=127.0.0.1 -k ${dir} -c port=${port}`, "-l", join(dir, "log"), "-w", "start"]);
      expect(start.code).toBe(0);
      adminUrl = `postgres://bpadmin:${pw}@127.0.0.1:${port}/postgres`;
    } else {
      const name = `bp-rtw5-tenancy-${crypto.randomUUID().slice(0, 8)}`;
      const run = sh(["docker", "run", "-d", "--rm", "--name", name, "-e", "POSTGRES_USER=bpadmin", "-e", `POSTGRES_PASSWORD=${pw}`, "-e", "POSTGRES_DB=postgres", "-p", "127.0.0.1:0:5432", "postgres:16-alpine"]);
      expect(run.code).toBe(0);
      dockerCid = run.stdout.trim();
      const portRes = sh(["docker", "port", dockerCid, "5432"]);
      const match = /:(\d+)/.exec(portRes.stdout.trim());
      expect(match).not.toBeNull();
      let ready = false;
      for (let i = 0; i < 60; i++) {
        if (sh(["docker", "exec", dockerCid, "pg_isready", "-h", "127.0.0.1", "-U", "bpadmin", "-d", "postgres"]).code === 0) {
          ready = true;
          break;
        }
        Bun.sleepSync(250);
      }
      expect(ready).toBe(true);
      adminUrl = `postgres://bpadmin:${pw}@127.0.0.1:${match![1]}/postgres`;
    }
    const a = new SQL({ url: adminUrl, max: 1 });
    try {
      for (const db of SHARED) await a.unsafe(`CREATE DATABASE ${quoteIdent(db)}`);
      await a.unsafe("CREATE ROLE rtw5_probe LOGIN");
    } finally {
      await a.close();
    }
  }, 120_000);

  afterAll(() => {
    if (dockerCid) sh(["docker", "rm", "-f", dockerCid]);
    else if (dir && PG_BIN !== null) sh([join(PG_BIN, "pg_ctl"), "-D", join(dir, "data"), "-m", "immediate", "-w", "stop"]);
    if (dir) rmSync(dir, { recursive: true, force: true });
  });

  test("hyphenated, mixed-case, LIKE-wildcard-lookalike and quote-bearing shared DBs all lose PUBLIC CONNECT", async () => {
    const opts = { workspaceRoot };
    const a = new SQL({ url: adminUrl, max: 1 });
    try {
      const before = (await a`SELECT datname FROM pg_database WHERE has_database_privilege('rtw5_probe', datname, 'CONNECT') ORDER BY datname`) as Array<{ datname: string }>;
      for (const db of SHARED) expect(before.map((r) => r.datname)).toContain(db);

      await provisionTenant(adminUrl, "rtw5", opts);
      try {
        expect(await auditNoPublicDatabaseGrants(adminUrl)).toEqual([]);
        const rows = (await a`
          SELECT datname, has_database_privilege('rtw5_probe', datname, 'CONNECT') AS can_connect
          FROM pg_database WHERE datname = ANY(${SHARED}::text[]) ORDER BY datname
        `) as Array<{ datname: string; can_connect: boolean }>;
        expect(rows).toHaveLength(SHARED.length);
        for (const r of rows) expect({ db: r.datname, can_connect: r.can_connect }).toEqual({ db: r.datname, can_connect: false });
        // Names were not case-folded into a different (non-existent) DB: the exact mixed-case DB's ACL is set.
        const acl = (await a`SELECT datacl IS NOT NULL AS has_acl FROM pg_database WHERE datname = 'MixedCaseDb'`) as Array<{ has_acl: boolean }>;
        expect(acl[0]!.has_acl).toBe(true);
      } finally {
        await teardownTenant(adminUrl, "rtw5", opts);
      }
    } finally {
      await a.close();
    }
  }, 120_000);
});
