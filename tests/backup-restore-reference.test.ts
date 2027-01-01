import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { spawn } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const SCRIPT = resolve(import.meta.dir, "../deploy/self-hosted/backup-restore-reference.sh");
const MIGRATIONS = resolve(import.meta.dir, "../migrations/overlay");
const PASSPHRASE = "test-only-passphrase", STUB_URL = "postgres://stub@127.0.0.1:1/bp_overlay_stub", DBNAME = `--dbname=${STUB_URL}`;
const LOG_FILES = ["psql.args", "psql.stdin", "psql.precheck.args", "psql.precheck.stdin", "pg_restore.called", "pg_dump.args", "calls"];
const writeExe = (p: string, body: string) => { writeFileSync(p, `#!/usr/bin/env bash\n${body}\n`); chmodSync(p, 0o755); };
const psqlArgs = (grant: string, role: string, pre = false) =>
  ["-X", "-w", "-v", "ON_ERROR_STOP=1", "-v", `grant_tenant=${grant}`, "-v", `tenant_role=${role}`, ...(pre ? ["-tA"] : []), DBNAME];

let work: string, stubBin: string, archive: string;
const stubEnv = (extra: Record<string, string> = {}) =>
  ({ PATH: `${stubBin}:${process.env.PATH ?? "/usr/bin:/bin"}`, BP_OVERLAY_URL: STUB_URL, BP_BACKUP_PASSPHRASE: PASSPHRASE, STUB_LOG: work, ...extra });
const clearLogs = () => LOG_FILES.forEach((f) => rmSync(join(work, f), { force: true }));
function run(extraEnv: Record<string, string>, cmd: "restore" | "backup" = "restore", target?: string) {
  clearLogs();
  const p = Bun.spawnSync(["bash", SCRIPT, cmd, target ?? archive], { env: stubEnv(extraEnv), stdout: "pipe", stderr: "pipe" });
  return { code: p.exitCode, stdout: p.stdout.toString(), stderr: p.stderr.toString() };
}
const readLines = (f: string) => readFileSync(join(work, f), "utf8").replace(/\n$/, "").split("\n");
const calls = () => (existsSync(join(work, "calls")) ? readLines("calls") : []);
const txStream = () => readFileSync(join(work, "psql.stdin"), "utf8");
function expectRejectedBeforeDb(r: ReturnType<typeof run>, v: string, msg: string) {
  expect(r.code).toBe(1);
  expect(r.stderr).toContain(msg);
  expect(r.stderr + r.stdout).not.toContain(v);
  for (const f of ["pg_restore.called", "psql.args", "psql.precheck.args"]) expect(existsSync(join(work, f))).toBe(false);
}

beforeAll(() => {
  work = mkdtempSync(join(tmpdir(), "bp-restore-ref-"));
  mkdirSync((stubBin = join(work, "bin")), { recursive: true });
  const stub = (name: string, lines: string[]) => writeExe(join(stubBin, name), lines.join("\n"));
  stub("pg_restore", [
    'for a in "$@"; do [ "$a" = "-l" ] && { cat >/dev/null; echo pg_restore_list >> "$STUB_LOG/calls"; echo "; Archive created at 2026-12-30"; echo "215; 1259 16723 TABLE public overlay_epoch bpadmin"; [ "${STUB_LO:-0}" = "1" ] && echo "3518; 2613 16726 BLOB - 16726 bpadmin"; exit 0; }; done',
    'cat >/dev/null; touch "$STUB_LOG/pg_restore.called"; echo pg_restore >> "$STUB_LOG/calls"; echo "\\\\restrict stubkey"; echo "-- STUB RESTORE BODY"',
    '[ "${STUB_PG_RESTORE_FAIL:-0}" = "1" ] && { echo "pg_restore: error: stub mid-stream failure" >&2; exit 1; }; echo "\\\\unrestrict stubkey"',
  ]);
  stub("psql", [
    'for a in "$@"; do [ "$a" = "-tA" ] && { printf "%s\\n" "$@" > "$STUB_LOG/psql.precheck.args"; cat > "$STUB_LOG/psql.precheck.stdin"; echo psql_precheck >> "$STUB_LOG/calls"; [ "${STUB_PSQL_CONNECT_FAIL:-0}" = "1" ] && { echo "psql: error: bad URI: \\"$BP_OVERLAY_URL\\"" >&2; exit 2; }; [ "${STUB_ROLE_EXISTS:-1}" = "0" ] && echo 0 || echo 1; exit 0; }; done',
    'printf "%s\\n" "$@" > "$STUB_LOG/psql.args"; cat > "$STUB_LOG/psql.stdin"; echo psql_tx >> "$STUB_LOG/calls"; [ "${STUB_PSQL_TX_FAIL:-0}" = "1" ] && exit 3; exit 0',
  ]);
  stub("pg_dump", [
    'printf "%s\\n" "$@" > "$STUB_LOG/pg_dump.args"; echo pg_dump >> "$STUB_LOG/calls"',
    '[ "${STUB_PG_DUMP_FAIL:-0}" = "1" ] && { echo "pg_dump: error: bad URI: \\"$BP_OVERLAY_URL\\"" >&2; exit 1; }',
    'echo STUB-DUMP-BYTES; [ "${STUB_PG_DUMP_HANG:-0}" = "1" ] && sleep 30; exit 0',
  ]);
  archive = join(work, "overlay.dump.enc");
  writeFileSync(join(work, "plain.dump"), "not-a-real-dump");
  expect(Bun.spawnSync(["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", "600000", "-salt", "-pass", "env:BP_BACKUP_PASSPHRASE", "-in", join(work, "plain.dump"), "-out", archive], { env: { ...process.env, BP_BACKUP_PASSPHRASE: PASSPHRASE } }).exitCode).toBe(0);
  writeFileSync(`${archive}.sha256`, Bun.spawnSync(["sha256sum", archive]).stdout);
});
afterAll(() => rmSync(work, { recursive: true, force: true }));

describe("RT-W3-BP-01b / RT-W4-BP-01 backup-restore-reference.sh", () => {
  test("bash -n passes", () => {
    const p = Bun.spawnSync(["bash", "-n", SCRIPT], { stderr: "pipe" });
    expect(p.stderr.toString()).toBe("");
    expect(p.exitCode).toBe(0);
  });
  test("restore is ONE psql session: BEGIN -> pg_restore script -> privileges/invariants/re-fence -> COMMIT", () => {
    const needles = [
      "\\unrestrict stubkey", "IF current_setting('bp.atomic_restore', true) IS DISTINCT FROM 'on' THEN", "RESET ALL;", "REVOKE ALL ON FUNCTION public.bp_timeline_id() FROM PUBLIC;",
      '\\if :grant_tenant\nGRANT EXECUTE ON FUNCTION public.bp_timeline_id() TO :"tenant_role";\n\\endif', "IF has_function_privilege('public', 'public.bp_timeline_id()', 'EXECUTE') THEN",
      "RAISE EXCEPTION 'post-restore invariant failed: PUBLIC retains EXECUTE on public.bp_timeline_id()';", "UPDATE public.overlay_epoch", "WHERE id = 1",
      "INSERT INTO public.bp_overlay_events", "GET DIAGNOSTICS rotated = ROW_COUNT;", "IF rotated <> 1 THEN", "COMMIT;",
    ];
    for (const role of ["", "bp_role_acme_01"]) {
      expect(run(role ? { BP_TENANT_ROLE: role } : {}).code).toBe(0);
      expect(calls()).toEqual(["psql_precheck", "pg_restore_list", "pg_restore", "psql_tx"]);
      const s = txStream(), order = needles.map((n) => s.indexOf(n));
      expect(s.startsWith("BEGIN;\nSET LOCAL bp.atomic_restore = 'on';\n\\restrict stubkey\n-- STUB RESTORE BODY\n\\unrestrict stubkey\n")).toBe(true);
      expect(s.endsWith("COMMIT;\n")).toBe(true);
      expect(s.match(/^BEGIN;$/gm)).toHaveLength(1);
      expect(s.match(/^COMMIT;$/gm)).toHaveLength(1);
      expect(order.every((i) => i >= 0)).toBe(true);
      expect([...order].sort((a, b) => a - b)).toEqual(order);
      expect(s).not.toContain("bp_role_acme_01");
    }
    const src = readFileSync(SCRIPT, "utf8");
    expect(src).not.toMatch(/<<SQL|<<"SQL"/);
    expect(src).not.toContain("--single-transaction --no-owner");
  });
  type FailSpec = {
    env: Record<string, string>; err: string; cmd?: "restore" | "backup"; target?: string;
    notOut?: string; notErr?: string[]; notAny?: string[]; expCalls?: string[]; noFiles?: string[]; emptyDir?: string; check?: () => void;
  };
  const expectFail = (spec: FailSpec) => {
    const r = run(spec.env, spec.cmd ?? "restore", spec.target ? join(work, spec.target) : undefined);
    expect(r.code).toBe(1);
    expect(r.stderr).toContain(spec.err);
    if (spec.notOut) expect(r.stdout).not.toContain(spec.notOut);
    for (const s of spec.notErr ?? []) expect(r.stderr).not.toContain(s);
    for (const s of spec.notAny ?? []) expect(r.stderr + r.stdout).not.toContain(s);
    if (spec.expCalls) expect(calls()).toEqual(spec.expCalls);
    for (const f of spec.noFiles ?? []) expect(existsSync(join(work, f))).toBe(false);
    if (spec.emptyDir) expect(readdirSync(join(work, spec.emptyDir))).toEqual([]);
    spec.check?.();
  };
  const failCases: Array<[string, FailSpec]> = [
    ["pg_restore failing mid-stream: COMMIT never reaches psql, exit 1", {
      env: { STUB_PG_RESTORE_FAIL: "1" }, err: "ERROR: restore failed; the restore transaction was not committed and was rolled back (fail closed)",
      check: () => { const s = txStream(); expect(s.startsWith("BEGIN;\n")).toBe(true); expect(s).toContain("-- STUB RESTORE BODY"); for (const absent of ["COMMIT;", "REVOKE ALL"]) expect(s).not.toContain(absent); },
    }],
    ["post-restore SQL failure (psql exits non-zero) fails the restore", { env: { STUB_PSQL_TX_FAIL: "1" }, err: "restore transaction was not committed", notOut: "PASS restore complete" }],
    ["wrong passphrase fails at the archive preflight, before any restore session", { env: { BP_BACKUP_PASSPHRASE: "wrong-passphrase" }, err: "ERROR: archive decrypt/TOC read failed", notErr: ["wrong-passphrase"], expCalls: ["psql_precheck", "pg_restore_list"], noFiles: ["psql.args"] }],
    ["archives with large objects are refused before any restore session", { env: { STUB_LO: "1" }, err: "ERROR: archive contains large objects", expCalls: ["psql_precheck", "pg_restore_list"], noFiles: ["psql.args"] }],
    ["non-existent / superuser role fails closed BEFORE pg_restore, never echoed", { env: { BP_TENANT_ROLE: "bp_role_acem", STUB_ROLE_EXISTS: "0" }, err: "ERROR: BP_TENANT_ROLE does not exist as a non-superuser role in pg_roles (fail closed)", notErr: ["psql failed"], notAny: ["bp_role_acem"], expCalls: ["psql_precheck"], noFiles: ["pg_restore.called", "psql.args"] }],
    ["RT-W5-BP-01 backup: malformed URL fails the preflight closed, password never echoed, pg_dump never runs", { cmd: "backup", target: "bk/bad.dump.enc", env: { BP_OVERLAY_URL: "postgresql://bpadmin:SecretPass@[::1", STUB_PSQL_CONNECT_FAIL: "1" }, err: "ERROR: psql failed to connect/run DB preflight via BP_OVERLAY_URL (psql exit 2;", notAny: ["SecretPass"], expCalls: ["psql_precheck"], noFiles: ["bk/bad.dump.enc"] }],
    ["RT-W5-BP-01 backup: pg_dump failure reports exit codes only, its stderr (URL/password) is suppressed, no archive", { cmd: "backup", target: "bk-fail/fail.dump.enc", env: { BP_OVERLAY_URL: "postgres://bp:SuperSecret123@127.0.0.1:1/bp_overlay_stub", STUB_PG_DUMP_FAIL: "1" }, err: "ERROR: backup failed (pg_dump exit 1, openssl exit 0;", notAny: ["SuperSecret123"], notOut: "PASS backup written", expCalls: ["psql_precheck", "pg_dump"], emptyDir: "bk-fail" }],
  ];
  for (const [name, spec] of failCases) test(name, () => expectFail(spec));
  const roleRows = (vs: string[], extra: Record<string, string> = {}) => vs.map((v) => [{ BP_TENANT_ROLE: v, ...extra }, v] as const);
  for (const [name, msg, rows] of [
    ["reserved/predefined roles (public, none, pg_*) fail closed before any DB tool runs", "BP_TENANT_ROLE names a reserved or predefined role", roleRows(["public", "none", "pg_monitor", "pg_read_all_data", "pg_write_server_files", "pg_"])],
    ["regex is ASCII-only even under a UTF-8 caller locale (LC_ALL=C scoping)", "BP_TENANT_ROLE must match", ["en_US.UTF-8", "C.UTF-8"].flatMap((loc) => roleRows(["bpé_role", "àdmin", "bp_rôle"], { LC_ALL: loc, LANG: loc }))],
    ["invalid BP_TENANT_ROLE fails closed before any DB tool runs and is never echoed", "BP_TENANT_ROLE must match", roleRows(['x"; DROP ROLE postgres; --', "Bp_Role", "1role", "role-name", "role name", "a".repeat(64), "bp_role\nGRANT", "postgres://user:SuperSecret123@db/x"])],
  ] as const) {
    test(name, () => { for (const [env, v] of rows) expectRejectedBeforeDb(run(env), v, msg); });
  }
  test("psql connection/auth failure is reported distinctly from a missing role, URL/password never echoed", () => {
    const url = "postgres://bp:SuperSecret123@127.0.0.1:1/bp_overlay_stub";
    for (const [extra, what, extraNotErr] of [[{ BP_TENANT_ROLE: "bp_role_acme_01" }, "query pg_roles", []], [{}, "run DB preflight", ["pg_roles"]]] as const) {
      expectFail({ env: { ...extra, BP_OVERLAY_URL: url, STUB_PSQL_CONNECT_FAIL: "1" }, err: `ERROR: psql failed to connect/${what} via BP_OVERLAY_URL (psql exit 2;`, notErr: ["does not exist as a non-superuser", ...extraNotErr], notAny: ["SuperSecret123", url], expCalls: ["psql_precheck"], noFiles: ["pg_restore.called"] });
    }
  });
  test("DB preflight sends psql variables via stdin (never -c), all options before --dbname", () => {
    for (const [role, grant] of [["bp_role_acme_01", "true"], ["", "false"]] as const) {
      expect(run(role ? { BP_TENANT_ROLE: role } : {}).code).toBe(0);
      expect(readLines("psql.precheck.args")).toEqual(psqlArgs(grant, role, true));
      expect(readFileSync(join(work, "psql.precheck.stdin"), "utf8")).toBe("\\if :grant_tenant\nSELECT count(*) FROM pg_roles WHERE rolname = :'tenant_role' AND NOT rolsuper;\n\\else\nSELECT 1;\n\\endif\n");
    }
  });
  test("restore psql puts every option before --dbname (POSIXLY_CORRECT-safe)", () => {
    for (const extra of [{}, { POSIXLY_CORRECT: "1" }]) {
      expect(run({ BP_TENANT_ROLE: "bp_role_acme_01", ...extra }).code).toBe(0);
      expect(readLines("psql.args")).toEqual(psqlArgs("true", "bp_role_acme_01"));
    }
    expect(run({}).code).toBe(0);
    for (const arg of ["grant_tenant=false", "tenant_role="]) expect(readLines("psql.args")).toContain(arg);
  });
  test("no positional DB URL on any pg tool (all use --dbname=)", () => {
    const code = readFileSync(SCRIPT, "utf8").split("\n").filter((l) => !l.trimStart().startsWith("#")).join("\n");
    expect(code).not.toMatch(/(pg_dump|pg_restore|psql)[^\n]*\s"\$BP_OVERLAY_URL"/);
    expect(code).toContain('pg_dump -w --format=custom --no-owner --no-privileges --dbname="$BP_OVERLAY_URL" 2>/dev/null');
    const inv = code.match(/^\s*(?:\S+="\$\()?(?:\}\s*\|\s*)?(psql|pg_dump)\s[^\n]*/gm) ?? [];
    expect(inv.length).toBe(3);
    for (const line of inv) expect(line).toMatch(/(psql -X -w|pg_dump -w) /);
  });
  test("RT-W5-BP-01 backup: password-safe -w preflight, then pg_dump -w with every option before --dbname", () => {
    const out = join(work, "bk", "ok.dump.enc");
    expect(run({}, "backup", out).code).toBe(0);
    expect(calls()).toEqual(["psql_precheck", "pg_dump"]);
    expect(readLines("psql.precheck.args")).toEqual(psqlArgs("false", "", true));
    expect(readLines("pg_dump.args")).toEqual(["-w", "--format=custom", "--no-owner", "--no-privileges", DBNAME]);
    expect(existsSync(out) && existsSync(`${out}.sha256`)).toBe(true);
    expect(run({ BP_TENANT_ROLE: "bp_role_acme_01" }, "backup", out).code).toBe(0);
    expect(readLines("psql.precheck.args")).toContain("tenant_role=");
  });
  for (const [sig, code] of [["SIGTERM", 143], ["SIGINT", 130]] as const) {
    test(`RT-W5-BP-01 R2 backup: ${sig} mid-dump removes the .tmp.$$ file and exits ${code}`, async () => {
      const dir = join(work, `bk-${sig}`);
      clearLogs();
      const child = spawn("bash", [SCRIPT, "backup", join(dir, "killed.dump.enc")], { detached: true, stdio: "ignore", env: stubEnv({ STUB_PG_DUMP_HANG: "1" }) });
      const exited = new Promise<number | null>((res) => child.on("exit", (c) => res(c)));
      const deadline = Date.now() + 10_000;
      while (!(existsSync(dir) && readdirSync(dir).some((f) => f.includes(".tmp."))) && Date.now() < deadline) await Bun.sleep(25);
      expect(readdirSync(dir).filter((f) => f.includes(".tmp.")).length).toBe(1);
      process.kill(-child.pid!, sig);
      expect(await exited).toBe(code);
      expect(readdirSync(dir)).toEqual([]);
    });
  }
  test("RT-W5-BP-01 restore requires awk and schema-qualifies every relation it touches after RESET ALL", () => {
    const src = readFileSync(SCRIPT, "utf8");
    expect(src.slice(src.indexOf("  restore)"), src.indexOf("  *)"))).toContain("require_tool awk");
    expect(src.slice(src.indexOf("  backup)"), src.indexOf("  restore)"))).toContain("require_tool psql");
    expect(run({}).code).toBe(0);
    const s = txStream();
    for (const needle of ["UPDATE public.overlay_epoch\n", "INSERT INTO public.bp_overlay_events ("]) expect(s).toContain(needle);
    expect(s).not.toMatch(/(UPDATE|INSERT INTO|FROM)\s+(overlay_epoch|bp_overlay_events)\b/);
  });
});

// ---- Live drill on a throwaway PG16 cluster (initdb + pg_ctl in a tmp dir, Unix socket only, no TCP). ----
const PG_BIN = (() => {
  let vers: string[] = [];
  try { vers = readdirSync("/usr/lib/postgresql"); } catch {}
  const found = ["/usr/lib/postgresql/16/bin", ...vers.map((v) => `/usr/lib/postgresql/${v}/bin`)].find((d) => existsSync(join(d, "initdb")) && existsSync(join(d, "pg_ctl")));
  return found ?? (Bun.which("initdb") ? resolve(Bun.which("initdb")!, "..") : null);
})();

describe("RT-W4-BP-01 live ephemeral PG16 restore drill", () => {
  let dir: string, pgBin: string, url: string, badHostUrl: string, liveArchive: string, noRowArchive: string, shimDir: string, dockerCid: string | null = null;
  const port = String(40000 + Math.floor(Math.random() * 20000));
  const sh = (argv: string[], extra: Record<string, string> = {}, stdin?: Buffer) => {
    const p = Bun.spawnSync(argv, { env: { ...process.env, PATH: `${pgBin}:${process.env.PATH ?? "/usr/bin:/bin"}`, BP_OVERLAY_URL: url, BP_BACKUP_PASSPHRASE: PASSPHRASE, ...extra }, stdin, stdout: "pipe", stderr: "pipe" });
    return { code: p.exitCode, stdout: p.stdout.toString(), stderr: p.stderr.toString() };
  };
  const ok = (argv: string[], extra?: Record<string, string>, stdin?: Buffer) => expect(sh(argv, extra, stdin).code).toBe(0);
  const docker = (...a: string[]) => Bun.spawnSync(["docker", ...a], { stdout: "pipe", stderr: "pipe" });
  const q = (sql: string) => {
    const r = sh([join(pgBin, "psql"), "-X", "-tA", "-v", "ON_ERROR_STOP=1", `--dbname=${url}`, "-c", sql]);
    expect(r.stderr.replace(/^(NOTICE|WARNING):.*\n?/gm, "")).toBe("");
    return r.stdout.trim();
  };
  const restore = (a: string, extra: Record<string, string> = {}) => sh(["bash", SCRIPT, "restore", a], extra);
  const hasExec = (role: string) => q(`SELECT has_function_privilege('${role}','public.bp_timeline_id()','EXECUTE')`);
  const logicalSeq = () => q("SELECT logical_seq FROM overlay_epoch WHERE id = 1");
  const fingerprint = () => q("SELECT md5(string_agg(x, ',' ORDER BY x)) FROM (SELECT 'e:'||logical_seq||':'||overlay_epoch_uuid AS x FROM overlay_epoch UNION ALL SELECT 'v:'||event_seq||':'||event_kind FROM bp_overlay_events UNION ALL SELECT 'pub:'||has_function_privilege('public','public.bp_timeline_id()','EXECUTE') UNION ALL SELECT 't:'||count(*) FROM pg_tables WHERE schemaname='public') s");
  const expectRestored = () => { expect(logicalSeq()).toBe("42"); expect(hasExec("public")).toBe("f"); };
  const expectOkRestore = (extra: Record<string, string> = {}, checkBanner = false) => {
    const r = restore(liveArchive, extra);
    expect(r.code).toBe(0);
    if (checkBanner) expect(r.stdout).toContain("PASS restore complete (single atomic transaction)");
    expectRestored();
    return r;
  };
  const expectRollback = (arch: string, err: string, extra: Record<string, string> = {}) => {
    q("UPDATE overlay_epoch SET logical_seq = 777 WHERE id = 1; INSERT INTO bp_overlay_events (event_seq, overlay_epoch_uuid, event_kind, logical_node_id, actor_id, payload_json) VALUES (9999, gen_random_uuid(), 'DRILL_MARKER', 'x', 'drill', '{}') ON CONFLICT DO NOTHING; GRANT EXECUTE ON FUNCTION public.bp_timeline_id() TO PUBLIC;");
    const before = fingerprint(), r = restore(arch, extra);
    expect(r.code).toBe(1);
    expect(r.stderr).toContain(err);
    expect(fingerprint()).toBe(before);
  };
  const expectBadUrl = (fn: (u: string) => ReturnType<typeof sh>, err: string, after?: () => void) => {
    for (const bad of [badHostUrl, "postgresql://bpadmin:LiveSecretPw@[::1"]) {
      const r = fn(bad);
      expect(r.code).toBe(1);
      expect(r.stderr).toContain(err);
      expect(r.stderr + r.stdout).not.toContain("LiveSecretPw");
      after?.();
    }
  };

  beforeAll(() => {
    dir = mkdtempSync(join("/tmp", "bp-restore-live-"));
    if (PG_BIN !== null) {
      pgBin = PG_BIN;
      ok([join(pgBin, "initdb"), "-D", join(dir, "data"), "-U", "bpadmin", "--auth=trust"]);
      ok([join(pgBin, "pg_ctl"), "-D", join(dir, "data"), "-o", `-c listen_addresses='' -k ${dir} -c port=${port}`, "-l", join(dir, "log"), "-w", "start"]);
      ok([join(pgBin, "createdb"), "-h", dir, "-p", port, "-U", "bpadmin", "bp_overlay"]);
      url = `postgresql://bpadmin@/bp_overlay?host=${encodeURIComponent(dir)}&port=${port}`;
      badHostUrl = `postgresql://bpadmin:LiveSecretPw@/bp_overlay?host=${encodeURIComponent(dir)}&port=1`;
    } else {
      const up = docker("run", "-d", "--rm", "--name", `bp-rtw4-drill-${crypto.randomUUID().slice(0, 8)}`, "-e", "POSTGRES_USER=bpadmin", "-e", "POSTGRES_PASSWORD=bpforge_test_only", "-e", "POSTGRES_DB=bp_overlay", "-p", "127.0.0.1:0:5432", "postgres:16-alpine");
      expect(up.exitCode).toBe(0);
      dockerCid = up.stdout.toString().trim();
      let ready = false;
      for (let i = 0; i < 60 && !ready; i++) { if (docker("exec", dockerCid, "pg_isready", "-h", "127.0.0.1", "-U", "bpadmin", "-d", "bp_overlay").exitCode === 0) ready = true; else Bun.sleepSync(250); }
      expect(ready).toBe(true);
      mkdirSync((pgBin = join(dir, "pg-bin")));
      for (const tool of ["psql", "pg_dump", "pg_restore"]) writeExe(join(pgBin, tool), `exec docker exec -i ${dockerCid} ${tool} "$@"`);
      url = "postgresql://bpadmin:bpforge_test_only@127.0.0.1:5432/bp_overlay";
      badHostUrl = "postgresql://bpadmin:LiveSecretPw@127.0.0.1:1/bp_overlay";
    }
    for (const f of readdirSync(MIGRATIONS).filter((n) => n.endsWith(".sql")).sort()) ok([join(pgBin, "psql"), "-X", "-q", "-v", "ON_ERROR_STOP=1", `--dbname=${url}`], {}, readFileSync(join(MIGRATIONS, f)));
    q("CREATE ROLE bp_role_drill NOSUPERUSER; UPDATE overlay_epoch SET logical_seq = 41 WHERE id = 1;");
    const backupTo = (name: string) => { const p = join(dir, "arch", name); ok(["bash", SCRIPT, "backup", p]); return p; };
    liveArchive = backupTo("overlay.dump.enc");
    q("CREATE TABLE drill_keep AS SELECT * FROM overlay_epoch; DELETE FROM overlay_epoch WHERE id = 1;");
    noRowArchive = backupTo("norow.dump.enc");
    q("INSERT INTO overlay_epoch SELECT * FROM drill_keep; DROP TABLE drill_keep;");
    mkdirSync((shimDir = join(dir, "shim")));
    writeExe(join(shimDir, "pg_restore"), `for x in "$@"; do [ "$x" = -l ] && exec ${pgBin}/pg_restore "$@"; done\n${pgBin}/pg_restore "$@" | head -c 30000; exit 1`);
  }, 120_000);
  afterAll(() => {
    if (dockerCid) docker("rm", "-f", dockerCid);
    else if (dir && PG_BIN !== null) sh([join(PG_BIN, "pg_ctl"), "-D", join(dir, "data"), "-m", "immediate", "-w", "stop"]);
    if (dir) rmSync(dir, { recursive: true, force: true });
  });

  test("round-trip without BP_TENANT_ROLE: PUBLIC revoked, epoch rotated + bound + logged", () => {
    const uuidBefore = q("SELECT overlay_epoch_uuid FROM overlay_epoch WHERE id = 1");
    q("GRANT EXECUTE ON FUNCTION public.bp_timeline_id() TO PUBLIC");
    expectOkRestore({}, true);
    expect(q("SELECT overlay_epoch_uuid FROM overlay_epoch WHERE id = 1")).not.toBe(uuidBefore);
    expect(q("SELECT count(*) FROM bp_overlay_events WHERE event_kind = 'EPOCH_ROTATED' AND event_seq = 42")).toBe("1");
    expect(q("SELECT pg_timeline_id = public.bp_timeline_id() AND db_oid = (SELECT oid FROM pg_database WHERE datname = current_database()) FROM overlay_epoch WHERE id = 1")).toBe("t");
  }, 60_000);
  test("round-trip with BP_TENANT_ROLE grants EXECUTE to that role only", () => {
    expectOkRestore({ BP_TENANT_ROLE: "bp_role_drill" });
    expect(hasExec("bp_role_drill")).toBe("t");
  }, 60_000);
  test("missing role vs unreachable DB give distinct errors; password never echoed", () => {
    const missing = restore(liveArchive, { BP_TENANT_ROLE: "bp_role_nope" });
    expect(missing.code).toBe(1);
    expect(missing.stderr).toContain("does not exist as a non-superuser role");
    expectBadUrl((bad) => restore(liveArchive, { BP_OVERLAY_URL: bad, BP_TENANT_ROLE: "bp_role_drill" }), "psql failed to connect/query pg_roles");
  }, 60_000);
  test("post-restore failure (no overlay_epoch id = 1 row) rolls back the restore, privileges and epoch together", () => {
    expectRollback(noRowArchive, "overlay_epoch id = 1 re-fence rotated 0 rows (expected 1)");
    expect(logicalSeq()).toBe("777");
    expect(hasExec("public")).toBe("t");
  }, 60_000);
  test("pg_restore failing mid-stream rolls back everything already executed", () =>
    expectRollback(liveArchive, "restore transaction was not committed", { PATH: `${shimDir}:${pgBin}:${process.env.PATH ?? "/usr/bin:/bin"}` }), 60_000);
  test("RT-W5-BP-01 live backup: malformed URL with a password fails closed and never echoes it; no archive", () => {
    const out = join(dir, "arch-bad", "x.dump.enc");
    expectBadUrl((bad) => sh(["bash", SCRIPT, "backup", out], { BP_OVERLAY_URL: bad }), "psql failed to connect/run DB preflight", () => expect(existsSync(out)).toBe(false));
  }, 60_000);
  test("RT-W5-BP-01 live restore succeeds when the admin role defaults to search_path = ''", () => {
    q("ALTER ROLE bpadmin SET search_path = ''");
    try {
      const r = restore(liveArchive, { BP_TENANT_ROLE: "bp_role_drill" });
      expect(r.stderr).not.toContain("does not exist");
      expect(r.code).toBe(0);
      expect(r.stdout).toContain("PASS restore complete (single atomic transaction)");
    } finally { q("ALTER ROLE bpadmin RESET search_path"); }
    expectRestored();
    expect(q("SELECT count(*) FROM bp_overlay_events WHERE event_kind = 'EPOCH_ROTATED' AND event_seq = 42")).not.toBe("0");
  }, 60_000);
  test("after injected failures, a clean restore still succeeds", () => { expectOkRestore({ BP_TENANT_ROLE: "bp_role_drill" }); }, 60_000);
});
