import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { spawn } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const SCRIPT = resolve(import.meta.dir, "../deploy/self-hosted/backup-restore-reference.sh");
const MIGRATIONS = resolve(import.meta.dir, "../migrations/overlay");
const PASSPHRASE = "test-only-passphrase";

let work: string;
let stubBin: string;
let archive: string;

const LOG_FILES = ["psql.args", "psql.stdin", "psql.precheck.args", "psql.precheck.stdin", "pg_restore.called", "pg_dump.args", "calls"];

function run(extraEnv: Record<string, string>, cmd: "restore" | "backup" = "restore", target?: string) {
  const env: Record<string, string> = {
    PATH: `${stubBin}:${process.env.PATH ?? "/usr/bin:/bin"}`,
    BP_OVERLAY_URL: "postgres://stub@127.0.0.1:1/bp_overlay_stub",
    BP_BACKUP_PASSPHRASE: PASSPHRASE,
    STUB_LOG: work,
    ...extraEnv,
  };
  for (const f of LOG_FILES) rmSync(join(work, f), { force: true });
  const p = Bun.spawnSync(["bash", SCRIPT, cmd, target ?? archive], { env, stdout: "pipe", stderr: "pipe" });
  return { code: p.exitCode, stdout: p.stdout.toString(), stderr: p.stderr.toString() };
}

beforeAll(() => {
  work = mkdtempSync(join(tmpdir(), "bp-restore-ref-"));
  stubBin = join(work, "bin");
  mkdirSync(stubBin, { recursive: true });
  // Stub DB tools (no database needed); real openssl + sha256sum are used.
  // pg_restore -l: TOC listing (STUB_LO=1 adds a large-object entry). pg_restore -f -: emits a restore script
  // bracketed like PG16.14 (\restrict ... \unrestrict); STUB_PG_RESTORE_FAIL=1 fails mid-stream.
  writeFileSync(
    join(stubBin, "pg_restore"),
    [
      "#!/usr/bin/env bash",
      'for a in "$@"; do',
      '  if [ "$a" = "-l" ]; then',
      "    cat >/dev/null",
      '    echo pg_restore_list >> "$STUB_LOG/calls"',
      '    echo "; Archive created at 2026-12-30"',
      '    echo "215; 1259 16723 TABLE public overlay_epoch bpadmin"',
      '    [ "${STUB_LO:-0}" = "1" ] && echo "3518; 2613 16726 BLOB - 16726 bpadmin"',
      "    exit 0",
      "  fi",
      "done",
      "cat >/dev/null",
      'touch "$STUB_LOG/pg_restore.called"',
      'echo pg_restore >> "$STUB_LOG/calls"',
      'echo "\\\\restrict stubkey"',
      'echo "-- STUB RESTORE BODY"',
      'if [ "${STUB_PG_RESTORE_FAIL:-0}" = "1" ]; then echo "pg_restore: error: stub mid-stream failure" >&2; exit 1; fi',
      'echo "\\\\unrestrict stubkey"',
      "",
    ].join("\n"),
  );
  // psql stub: `-tA` = stdin DB preflight. Prints 1 (or 0 if STUB_ROLE_EXISTS=0); STUB_PSQL_CONNECT_FAIL=1 makes it
  // fail like libpq does on a malformed URI (echoing the URL, password included, to stderr).
  // Otherwise = the single restore session: args + full stdin stream captured; STUB_PSQL_TX_FAIL=1 exits 3.
  writeFileSync(
    join(stubBin, "psql"),
    [
      "#!/usr/bin/env bash",
      'for a in "$@"; do',
      '  if [ "$a" = "-tA" ]; then',
      '    printf "%s\\n" "$@" > "$STUB_LOG/psql.precheck.args"',
      '    cat > "$STUB_LOG/psql.precheck.stdin"',
      '    echo psql_precheck >> "$STUB_LOG/calls"',
      '    if [ "${STUB_PSQL_CONNECT_FAIL:-0}" = "1" ]; then echo "psql: error: bad URI: \\"$BP_OVERLAY_URL\\"" >&2; exit 2; fi',
      '    if [ "${STUB_ROLE_EXISTS:-1}" = "0" ]; then echo 0; else echo 1; fi',
      "    exit 0",
      "  fi",
      "done",
      'printf "%s\\n" "$@" > "$STUB_LOG/psql.args"',
      'cat > "$STUB_LOG/psql.stdin"',
      'echo psql_tx >> "$STUB_LOG/calls"',
      '[ "${STUB_PSQL_TX_FAIL:-0}" = "1" ] && exit 3',
      "exit 0",
      "",
    ].join("\n"),
  );
  // pg_dump stub: logs argv, emits a fake dump; STUB_PG_DUMP_FAIL=1 fails like libpq on a malformed URI
  // (echoing the URL, password included, to stderr).
  writeFileSync(
    join(stubBin, "pg_dump"),
    [
      "#!/usr/bin/env bash",
      'printf "%s\\n" "$@" > "$STUB_LOG/pg_dump.args"',
      'echo pg_dump >> "$STUB_LOG/calls"',
      'if [ "${STUB_PG_DUMP_FAIL:-0}" = "1" ]; then echo "pg_dump: error: bad URI: \\"$BP_OVERLAY_URL\\"" >&2; exit 1; fi',
      "echo STUB-DUMP-BYTES",
      'if [ "${STUB_PG_DUMP_HANG:-0}" = "1" ]; then sleep 30; fi',
      "",
    ].join("\n"),
  );
  chmodSync(join(stubBin, "pg_dump"), 0o755);
  chmodSync(join(stubBin, "pg_restore"), 0o755);
  chmodSync(join(stubBin, "psql"), 0o755);
  archive = join(work, "overlay.dump.enc");
  const plain = join(work, "plain.dump");
  writeFileSync(plain, "not-a-real-dump");
  const enc = Bun.spawnSync(
    ["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", "600000", "-salt", "-pass", "env:BP_BACKUP_PASSPHRASE", "-in", plain, "-out", archive],
    { env: { ...process.env, BP_BACKUP_PASSPHRASE: PASSPHRASE } },
  );
  expect(enc.exitCode).toBe(0);
  const sum = Bun.spawnSync(["sha256sum", archive]);
  writeFileSync(`${archive}.sha256`, sum.stdout);
});

afterAll(() => rmSync(work, { recursive: true, force: true }));

const DBNAME = "--dbname=postgres://stub@127.0.0.1:1/bp_overlay_stub";
const readLines = (f: string) => readFileSync(join(work, f), "utf8").replace(/\n$/, "").split("\n");
const calls = () => (existsSync(join(work, "calls")) ? readLines("calls") : []);
const txStream = () => readFileSync(join(work, "psql.stdin"), "utf8");

function expectRejectedBeforeDb(r: ReturnType<typeof run>, v: string, msg: string) {
  expect(r.code).toBe(1);
  expect(r.stderr).toContain(msg);
  expect(r.stderr + r.stdout).not.toContain(v);
  expect(existsSync(join(work, "pg_restore.called"))).toBe(false);
  expect(existsSync(join(work, "psql.args"))).toBe(false);
  expect(existsSync(join(work, "psql.precheck.args"))).toBe(false);
}

describe("RT-W3-BP-01b / RT-W4-BP-01 backup-restore-reference.sh", () => {
  test("bash -n passes", () => {
    const p = Bun.spawnSync(["bash", "-n", SCRIPT], { stderr: "pipe" });
    expect(p.stderr.toString()).toBe("");
    expect(p.exitCode).toBe(0);
  });

  test("restore is ONE psql session: BEGIN -> pg_restore script -> privileges/invariants/re-fence -> COMMIT", () => {
    for (const role of ["", "bp_role_acme_01"]) {
      const r = run(role ? { BP_TENANT_ROLE: role } : {});
      expect(r.code).toBe(0);
      expect(calls()).toEqual(["psql_precheck", "pg_restore_list", "pg_restore", "psql_tx"]);
      const s = txStream();
      expect(s.startsWith("BEGIN;\nSET LOCAL bp.atomic_restore = 'on';\n\\restrict stubkey\n-- STUB RESTORE BODY\n\\unrestrict stubkey\n")).toBe(true);
      expect(s.endsWith("COMMIT;\n")).toBe(true);
      expect(s.match(/^BEGIN;$/gm)).toHaveLength(1);
      expect(s.match(/^COMMIT;$/gm)).toHaveLength(1);
      const order = [
        "\\unrestrict stubkey",
        "IF current_setting('bp.atomic_restore', true) IS DISTINCT FROM 'on' THEN",
        "RESET ALL;",
        "REVOKE ALL ON FUNCTION public.bp_timeline_id() FROM PUBLIC;",
        '\\if :grant_tenant\nGRANT EXECUTE ON FUNCTION public.bp_timeline_id() TO :"tenant_role";\n\\endif',
        "IF has_function_privilege('public', 'public.bp_timeline_id()', 'EXECUTE') THEN",
        "RAISE EXCEPTION 'post-restore invariant failed: PUBLIC retains EXECUTE on public.bp_timeline_id()';",
        "UPDATE public.overlay_epoch",
        "WHERE id = 1",
        "INSERT INTO public.bp_overlay_events",
        "GET DIAGNOSTICS rotated = ROW_COUNT;",
        "IF rotated <> 1 THEN",
        "COMMIT;",
      ].map((needle) => s.indexOf(needle));
      expect(order.every((i) => i >= 0)).toBe(true);
      expect([...order].sort((a, b) => a - b)).toEqual(order);
      expect(s).not.toContain("bp_role_acme_01"); // role travels only as a psql variable
    }
    // Heredocs stay quoted so the shell never splices values into SQL; no separate post-restore psql session.
    const src = readFileSync(SCRIPT, "utf8");
    expect(src).not.toMatch(/<<SQL|<<"SQL"/);
    expect(src).not.toContain("--single-transaction --no-owner"); // pg_restore never commits on its own
  });

  test("pg_restore failing mid-stream: COMMIT never reaches psql, exit 1", () => {
    const r = run({ STUB_PG_RESTORE_FAIL: "1" });
    expect(r.code).toBe(1);
    expect(r.stderr).toContain("ERROR: restore failed; the restore transaction was not committed and was rolled back (fail closed)");
    const s = txStream();
    expect(s.startsWith("BEGIN;\n")).toBe(true);
    expect(s).toContain("-- STUB RESTORE BODY");
    expect(s).not.toContain("COMMIT;");
    expect(s).not.toContain("REVOKE ALL");
  });

  test("post-restore SQL failure (psql exits non-zero) fails the restore", () => {
    const r = run({ STUB_PSQL_TX_FAIL: "1" });
    expect(r.code).toBe(1);
    expect(r.stderr).toContain("restore transaction was not committed");
    expect(r.stdout).not.toContain("PASS restore complete");
  });

  test("wrong passphrase fails at the archive preflight, before any restore session", () => {
    const r = run({ BP_BACKUP_PASSPHRASE: "wrong-passphrase" });
    expect(r.code).toBe(1);
    expect(r.stderr).toContain("ERROR: archive decrypt/TOC read failed");
    expect(r.stderr).not.toContain("wrong-passphrase");
    expect(calls()).toEqual(["psql_precheck", "pg_restore_list"]); // openssl's bad-decrypt exit fails the preflight
    expect(existsSync(join(work, "psql.args"))).toBe(false);
  });

  test("archives with large objects are refused before any restore session", () => {
    const r = run({ STUB_LO: "1" });
    expect(r.code).toBe(1);
    expect(r.stderr).toContain("ERROR: archive contains large objects");
    expect(calls()).toEqual(["psql_precheck", "pg_restore_list"]);
    expect(existsSync(join(work, "psql.args"))).toBe(false);
  });

  test("reserved/predefined roles (public, none, pg_*) fail closed before any DB tool runs", () => {
    for (const v of ["public", "none", "pg_monitor", "pg_read_all_data", "pg_write_server_files", "pg_"]) {
      expectRejectedBeforeDb(run({ BP_TENANT_ROLE: v }), v, "BP_TENANT_ROLE names a reserved or predefined role");
    }
  });

  test("regex is ASCII-only even under a UTF-8 caller locale (LC_ALL=C scoping)", () => {
    for (const loc of ["en_US.UTF-8", "C.UTF-8"]) {
      for (const v of ["bpé_role", "àdmin", "bp_rôle"]) {
        expectRejectedBeforeDb(run({ BP_TENANT_ROLE: v, LC_ALL: loc, LANG: loc }), v, "BP_TENANT_ROLE must match");
      }
    }
  });

  test("non-existent / superuser role fails closed BEFORE pg_restore, never echoed", () => {
    const v = "bp_role_acem";
    const r = run({ BP_TENANT_ROLE: v, STUB_ROLE_EXISTS: "0" });
    expect(r.code).toBe(1);
    expect(r.stderr).toContain("ERROR: BP_TENANT_ROLE does not exist as a non-superuser role in pg_roles (fail closed)");
    expect(r.stderr).not.toContain("psql failed");
    expect(r.stderr + r.stdout).not.toContain(v);
    expect(calls()).toEqual(["psql_precheck"]);
    expect(existsSync(join(work, "pg_restore.called"))).toBe(false);
    expect(existsSync(join(work, "psql.args"))).toBe(false);
  });

  test("psql connection/auth failure is reported distinctly from a missing role, URL/password never echoed", () => {
    const url = "postgres://bp:SuperSecret123@127.0.0.1:1/bp_overlay_stub";
    for (const [extra, what] of [[{ BP_TENANT_ROLE: "bp_role_acme_01" }, "query pg_roles"], [{}, "run DB preflight"]] as const) {
      const r = run({ ...extra, BP_OVERLAY_URL: url, STUB_PSQL_CONNECT_FAIL: "1" });
      expect(r.code).toBe(1);
      expect(r.stderr).toContain(`ERROR: psql failed to connect/${what} via BP_OVERLAY_URL (psql exit 2;`);
      if (what === "run DB preflight") expect(r.stderr).not.toContain("pg_roles");
      expect(r.stderr).not.toContain("does not exist as a non-superuser");
      expect(r.stderr + r.stdout).not.toContain("SuperSecret123");
      expect(r.stderr + r.stdout).not.toContain(url);
      expect(calls()).toEqual(["psql_precheck"]);
      expect(existsSync(join(work, "pg_restore.called"))).toBe(false);
    }
  });

  test("DB preflight sends psql variables via stdin (never -c), all options before --dbname", () => {
    for (const [role, grant] of [["bp_role_acme_01", "true"], ["", "false"]] as const) {
      const r = run(role ? { BP_TENANT_ROLE: role } : {});
      expect(r.code).toBe(0);
      expect(readLines("psql.precheck.args")).toEqual([
        "-X",
        "-w",
        "-v",
        "ON_ERROR_STOP=1",
        "-v",
        `grant_tenant=${grant}`,
        "-v",
        `tenant_role=${role}`,
        "-tA",
        DBNAME,
      ]);
      expect(readFileSync(join(work, "psql.precheck.stdin"), "utf8")).toBe(
        "\\if :grant_tenant\nSELECT count(*) FROM pg_roles WHERE rolname = :'tenant_role' AND NOT rolsuper;\n\\else\nSELECT 1;\n\\endif\n",
      );
    }
  });

  test("restore psql puts every option before --dbname (POSIXLY_CORRECT-safe)", () => {
    for (const extra of [{}, { POSIXLY_CORRECT: "1" }]) {
      const r = run({ BP_TENANT_ROLE: "bp_role_acme_01", ...extra });
      expect(r.code).toBe(0);
      expect(readLines("psql.args")).toEqual([
        "-X",
        "-w",
        "-v",
        "ON_ERROR_STOP=1",
        "-v",
        "grant_tenant=true",
        "-v",
        "tenant_role=bp_role_acme_01",
        DBNAME,
      ]);
    }
    const r = run({});
    expect(r.code).toBe(0);
    expect(readLines("psql.args")).toContain("grant_tenant=false");
    expect(readLines("psql.args")).toContain("tenant_role=");
  });

  test("no positional DB URL on any pg tool (all use --dbname=)", () => {
    const src = readFileSync(SCRIPT, "utf8");
    const code = src.split("\n").filter((l) => !l.trimStart().startsWith("#")).join("\n");
    expect(code).not.toMatch(/(pg_dump|pg_restore|psql)[^\n]*\s"\$BP_OVERLAY_URL"/);
    expect(code).toContain('pg_dump -w --format=custom --no-owner --no-privileges --dbname="$BP_OVERLAY_URL" 2>/dev/null');
    // Every psql / pg_dump invocation carries -w (--no-password) so a silenced-stderr call can never block on /dev/tty.
    const invocations = code.match(/^\s*(?:\S+="\$\()?(?:\}\s*\|\s*)?(psql|pg_dump)\s[^\n]*/gm) ?? [];
    expect(invocations.length).toBe(3);
    for (const line of invocations) expect(line).toMatch(/(psql -X -w|pg_dump -w) /);
  });

  test("RT-W5-BP-01 backup: password-safe -w preflight, then pg_dump -w with every option before --dbname", () => {
    const out = join(work, "bk", "ok.dump.enc");
    const r = run({}, "backup", out);
    expect(r.code).toBe(0);
    expect(calls()).toEqual(["psql_precheck", "pg_dump"]);
    expect(readLines("psql.precheck.args")).toEqual(["-X", "-w", "-v", "ON_ERROR_STOP=1", "-v", "grant_tenant=false", "-v", "tenant_role=", "-tA", DBNAME]);
    expect(readLines("pg_dump.args")).toEqual(["-w", "--format=custom", "--no-owner", "--no-privileges", DBNAME]);
    expect(existsSync(out) && existsSync(`${out}.sha256`)).toBe(true);
    // BP_TENANT_ROLE is restore-only: backup never sends it anywhere.
    const r2 = run({ BP_TENANT_ROLE: "bp_role_acme_01" }, "backup", out);
    expect(r2.code).toBe(0);
    expect(readLines("psql.precheck.args")).toContain("tenant_role=");
  });

  test("RT-W5-BP-01 backup: malformed URL fails the preflight closed, password never echoed, pg_dump never runs", () => {
    const url = "postgresql://bpadmin:SecretPass@[::1";
    const out = join(work, "bk", "bad.dump.enc");
    const r = run({ BP_OVERLAY_URL: url, STUB_PSQL_CONNECT_FAIL: "1" }, "backup", out);
    expect(r.code).toBe(1);
    expect(r.stderr).toContain("ERROR: psql failed to connect/run DB preflight via BP_OVERLAY_URL (psql exit 2;");
    expect(r.stderr + r.stdout).not.toContain("SecretPass");
    expect(calls()).toEqual(["psql_precheck"]);
    expect(existsSync(out)).toBe(false);
  });

  test("RT-W5-BP-01 backup: pg_dump failure reports exit codes only, its stderr (URL/password) is suppressed, no archive", () => {
    const url = "postgres://bp:SuperSecret123@127.0.0.1:1/bp_overlay_stub";
    const dir = join(work, "bk-fail");
    const out = join(dir, "fail.dump.enc");
    const r = run({ BP_OVERLAY_URL: url, STUB_PG_DUMP_FAIL: "1" }, "backup", out);
    expect(r.code).toBe(1);
    expect(r.stderr).toContain("ERROR: backup failed (pg_dump exit 1, openssl exit 0;");
    expect(r.stderr + r.stdout).not.toContain("SuperSecret123");
    expect(r.stdout).not.toContain("PASS backup written");
    expect(calls()).toEqual(["psql_precheck", "pg_dump"]);
    expect(readdirSync(dir)).toEqual([]); // no archive, no manifest, temp file removed by the EXIT trap
  });

  for (const [sig, code] of [["SIGTERM", 143], ["SIGINT", 130]] as const) {
    test(`RT-W5-BP-01 R2 backup: ${sig} mid-dump removes the .tmp.$$ file and exits ${code}`, async () => {
      const dir = join(work, `bk-${sig}`);
      const out = join(dir, "killed.dump.enc");
      for (const f of LOG_FILES) rmSync(join(work, f), { force: true });
      // Own process group (like a TTY job or a systemd unit) so the signal reaches bash and the pipeline together.
      const child = spawn("bash", [SCRIPT, "backup", out], {
        detached: true,
        stdio: "ignore",
        env: {
          PATH: `${stubBin}:${process.env.PATH ?? "/usr/bin:/bin"}`,
          BP_OVERLAY_URL: "postgres://stub@127.0.0.1:1/bp_overlay_stub",
          BP_BACKUP_PASSPHRASE: PASSPHRASE,
          STUB_LOG: work,
          STUB_PG_DUMP_HANG: "1",
        },
      });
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
    const restoreBlock = src.slice(src.indexOf("  restore)"), src.indexOf("  *)"));
    expect(restoreBlock).toContain("require_tool awk");
    expect(src.slice(src.indexOf("  backup)"), src.indexOf("  restore)"))).toContain("require_tool psql");
    const r = run({});
    expect(r.code).toBe(0);
    const s = txStream();
    expect(s).toContain("UPDATE public.overlay_epoch\n");
    expect(s).toContain("INSERT INTO public.bp_overlay_events (");
    expect(s).not.toMatch(/(UPDATE|INSERT INTO|FROM)\s+(overlay_epoch|bp_overlay_events)\b/);
  });

  test("invalid BP_TENANT_ROLE fails closed before any DB tool runs and is never echoed", () => {
    const bad = [
      'x"; DROP ROLE postgres; --',
      "Bp_Role",
      "1role",
      "role-name",
      "role name",
      "a".repeat(64),
      "bp_role\nGRANT",
      "postgres://user:SuperSecret123@db/x",
    ];
    for (const v of bad) {
      const r = run({ BP_TENANT_ROLE: v });
      expect(r.code).toBe(1);
      expect(r.stderr).toContain("BP_TENANT_ROLE must match");
      expect(r.stderr + r.stdout).not.toContain(v);
      expect(existsSync(join(work, "pg_restore.called"))).toBe(false);
      expect(existsSync(join(work, "psql.args"))).toBe(false);
    }
  });
});

// ---- Live drill on a throwaway PG16 cluster (initdb + pg_ctl in a tmp dir, Unix socket only, no TCP). ----
function findPgBin(): string | null {
  const dirs = ["/usr/lib/postgresql/16/bin", ...readdirSafe("/usr/lib/postgresql").map((v) => `/usr/lib/postgresql/${v}/bin`)];
  for (const d of dirs) if (existsSync(join(d, "initdb")) && existsSync(join(d, "pg_ctl"))) return d;
  const which = Bun.which("initdb");
  return which ? resolve(which, "..") : null;
}
function readdirSafe(d: string): string[] {
  try {
    return readdirSync(d);
  } catch {
    return [];
  }
}
const PG_BIN = findPgBin();

describe("RT-W4-BP-01 live ephemeral PG16 restore drill", () => {
  let dir: string;
  let pgBin: string;
  let dockerCid: string | null = null;
  let url: string;
  let badHostUrl: string;
  let liveArchive: string;
  let noRowArchive: string;
  let shimDir: string;
  const port = String(40000 + Math.floor(Math.random() * 20000));
  const env = () => ({ ...process.env, PATH: `${pgBin}:${process.env.PATH ?? "/usr/bin:/bin"}`, BP_OVERLAY_URL: url, BP_BACKUP_PASSPHRASE: PASSPHRASE });
  const sh = (argv: string[], extra: Record<string, string> = {}, stdin?: Buffer) => {
    const p = Bun.spawnSync(argv, { env: { ...env(), ...extra }, stdin, stdout: "pipe", stderr: "pipe" });
    return { code: p.exitCode, stdout: p.stdout.toString(), stderr: p.stderr.toString() };
  };
  const q = (sql: string) => {
    const r = sh([join(pgBin, "psql"), "-X", "-tA", "-v", "ON_ERROR_STOP=1", `--dbname=${url}`, "-c", sql]);
    expect(r.stderr.replace(/^(NOTICE|WARNING):.*\n?/gm, "")).toBe("");
    return r.stdout.trim();
  };
  const restore = (a: string, extra: Record<string, string> = {}) => sh(["bash", SCRIPT, "restore", a], extra);
  const fingerprint = () =>
    q(
      "SELECT md5(string_agg(x, ',' ORDER BY x)) FROM (" +
        "SELECT 'e:'||logical_seq||':'||overlay_epoch_uuid AS x FROM overlay_epoch " +
        "UNION ALL SELECT 'v:'||event_seq||':'||event_kind FROM bp_overlay_events " +
        "UNION ALL SELECT 'pub:'||has_function_privilege('public','public.bp_timeline_id()','EXECUTE') " +
        "UNION ALL SELECT 't:'||count(*) FROM pg_tables WHERE schemaname='public') s",
    );
  const markLiveState = () =>
    q(
      "UPDATE overlay_epoch SET logical_seq = 777 WHERE id = 1; " +
        "INSERT INTO bp_overlay_events (event_seq, overlay_epoch_uuid, event_kind, logical_node_id, actor_id, payload_json) " +
        "VALUES (9999, gen_random_uuid(), 'DRILL_MARKER', 'x', 'drill', '{}') ON CONFLICT DO NOTHING; " +
        "GRANT EXECUTE ON FUNCTION public.bp_timeline_id() TO PUBLIC;",
    );

  beforeAll(() => {
    dir = mkdtempSync(join("/tmp", "bp-restore-live-"));
    if (PG_BIN !== null) {
      pgBin = PG_BIN;
      expect(sh([join(pgBin, "initdb"), "-D", join(dir, "data"), "-U", "bpadmin", "--auth=trust"]).code).toBe(0);
      const start = sh([join(pgBin, "pg_ctl"), "-D", join(dir, "data"), "-o", `-c listen_addresses='' -k ${dir} -c port=${port}`, "-l", join(dir, "log"), "-w", "start"]);
      expect(start.code).toBe(0);
      expect(sh([join(pgBin, "createdb"), "-h", dir, "-p", port, "-U", "bpadmin", "bp_overlay"]).code).toBe(0);
      url = `postgresql://bpadmin@/bp_overlay?host=${encodeURIComponent(dir)}&port=${port}`;
      badHostUrl = `postgresql://bpadmin:LiveSecretPw@/bp_overlay?host=${encodeURIComponent(dir)}&port=1`;
    } else {
      const name = `bp-rtw4-drill-${crypto.randomUUID().slice(0, 8)}`;
      const run = Bun.spawnSync(["docker", "run", "-d", "--rm", "--name", name, "-e", "POSTGRES_USER=bpadmin", "-e", "POSTGRES_PASSWORD=bpforge_test_only", "-e", "POSTGRES_DB=bp_overlay", "-p", "127.0.0.1:0:5432", "postgres:16-alpine"], { stdout: "pipe", stderr: "pipe" });
      expect(run.exitCode).toBe(0);
      dockerCid = run.stdout.toString().trim();
      let ready = false;
      for (let i = 0; i < 60; i++) {
        if (Bun.spawnSync(["docker", "exec", dockerCid, "pg_isready", "-h", "127.0.0.1", "-U", "bpadmin", "-d", "bp_overlay"], { stdout: "pipe", stderr: "pipe" }).exitCode === 0) {
          ready = true;
          break;
        }
        Bun.sleepSync(250);
      }
      expect(ready).toBe(true);
      pgBin = join(dir, "pg-bin");
      mkdirSync(pgBin);
      for (const tool of ["psql", "pg_dump", "pg_restore"]) {
        const p = join(pgBin, tool);
        writeFileSync(p, `#!/usr/bin/env bash\nexec docker exec -i ${dockerCid} ${tool} "$@"\n`);
        chmodSync(p, 0o755);
      }
      url = "postgresql://bpadmin:bpforge_test_only@127.0.0.1:5432/bp_overlay";
      badHostUrl = "postgresql://bpadmin:LiveSecretPw@127.0.0.1:1/bp_overlay";
    }
    for (const f of readdirSync(MIGRATIONS).filter((n) => n.endsWith(".sql")).sort()) {
      const r = sh([join(pgBin, "psql"), "-X", "-q", "-v", "ON_ERROR_STOP=1", `--dbname=${url}`], {}, readFileSync(join(MIGRATIONS, f)));
      expect(r.code).toBe(0);
    }
    q("CREATE ROLE bp_role_drill NOSUPERUSER; UPDATE overlay_epoch SET logical_seq = 41 WHERE id = 1;");
    liveArchive = join(dir, "arch", "overlay.dump.enc");
    expect(sh(["bash", SCRIPT, "backup", liveArchive]).code).toBe(0);
    // Archive whose overlay_epoch has no id = 1 row: the post-restore re-fence must fail and roll everything back.
    q("CREATE TABLE drill_keep AS SELECT * FROM overlay_epoch; DELETE FROM overlay_epoch WHERE id = 1;");
    noRowArchive = join(dir, "arch", "norow.dump.enc");
    expect(sh(["bash", SCRIPT, "backup", noRowArchive]).code).toBe(0);
    q("INSERT INTO overlay_epoch SELECT * FROM drill_keep; DROP TABLE drill_keep;");
    // pg_restore shim that truncates the restore script mid-stream and fails (TOC listing passes through).
    shimDir = join(dir, "shim");
    mkdirSync(shimDir);
    writeFileSync(
      join(shimDir, "pg_restore"),
      `#!/usr/bin/env bash\nfor x in "$@"; do [ "$x" = -l ] && exec ${pgBin}/pg_restore "$@"; done\n${pgBin}/pg_restore "$@" | head -c 30000; exit 1\n`,
    );
    chmodSync(join(shimDir, "pg_restore"), 0o755);
  }, 120_000);

  afterAll(() => {
    if (dockerCid) Bun.spawnSync(["docker", "rm", "-f", dockerCid], { stdout: "pipe", stderr: "pipe" });
    else if (dir && PG_BIN !== null) sh([join(PG_BIN, "pg_ctl"), "-D", join(dir, "data"), "-m", "immediate", "-w", "stop"]);
    if (dir) rmSync(dir, { recursive: true, force: true });
  });

  test("round-trip without BP_TENANT_ROLE: PUBLIC revoked, epoch rotated + bound + logged", () => {
    const uuidBefore = q("SELECT overlay_epoch_uuid FROM overlay_epoch WHERE id = 1");
    q("GRANT EXECUTE ON FUNCTION public.bp_timeline_id() TO PUBLIC");
    const r = restore(liveArchive);
    expect(r.code).toBe(0);
    expect(r.stdout).toContain("PASS restore complete (single atomic transaction)");
    expect(q("SELECT has_function_privilege('public','public.bp_timeline_id()','EXECUTE')")).toBe("f");
    expect(q("SELECT logical_seq FROM overlay_epoch WHERE id = 1")).toBe("42");
    expect(q("SELECT overlay_epoch_uuid FROM overlay_epoch WHERE id = 1")).not.toBe(uuidBefore);
    expect(q("SELECT count(*) FROM bp_overlay_events WHERE event_kind = 'EPOCH_ROTATED' AND event_seq = 42")).toBe("1");
    expect(
      q("SELECT pg_timeline_id = public.bp_timeline_id() AND db_oid = (SELECT oid FROM pg_database WHERE datname = current_database()) FROM overlay_epoch WHERE id = 1"),
    ).toBe("t");
  }, 60_000);

  test("round-trip with BP_TENANT_ROLE grants EXECUTE to that role only", () => {
    const r = restore(liveArchive, { BP_TENANT_ROLE: "bp_role_drill" });
    expect(r.code).toBe(0);
    expect(q("SELECT has_function_privilege('bp_role_drill','public.bp_timeline_id()','EXECUTE')")).toBe("t");
    expect(q("SELECT has_function_privilege('public','public.bp_timeline_id()','EXECUTE')")).toBe("f");
  }, 60_000);

  test("missing role vs unreachable DB give distinct errors; password never echoed", () => {
    const missing = restore(liveArchive, { BP_TENANT_ROLE: "bp_role_nope" });
    expect(missing.code).toBe(1);
    expect(missing.stderr).toContain("does not exist as a non-superuser role");
    for (const bad of [badHostUrl, "postgresql://bpadmin:LiveSecretPw@[::1"]) {
      const r = restore(liveArchive, { BP_OVERLAY_URL: bad, BP_TENANT_ROLE: "bp_role_drill" });
      expect(r.code).toBe(1);
      expect(r.stderr).toContain("psql failed to connect/query pg_roles");
      expect(r.stderr + r.stdout).not.toContain("LiveSecretPw");
    }
  }, 60_000);

  test("post-restore failure (no overlay_epoch id = 1 row) rolls back the restore, privileges and epoch together", () => {
    markLiveState();
    const before = fingerprint();
    const r = restore(noRowArchive);
    expect(r.code).toBe(1);
    expect(r.stderr).toContain("overlay_epoch id = 1 re-fence rotated 0 rows (expected 1)");
    expect(fingerprint()).toBe(before);
    expect(q("SELECT logical_seq FROM overlay_epoch WHERE id = 1")).toBe("777");
    expect(q("SELECT has_function_privilege('public','public.bp_timeline_id()','EXECUTE')")).toBe("t"); // untouched, not half-applied
  }, 60_000);

  test("pg_restore failing mid-stream rolls back everything already executed", () => {
    markLiveState();
    const before = fingerprint();
    const r = restore(liveArchive, { PATH: `${shimDir}:${pgBin}:${process.env.PATH ?? "/usr/bin:/bin"}` });
    expect(r.code).toBe(1);
    expect(r.stderr).toContain("restore transaction was not committed");
    expect(fingerprint()).toBe(before);
  }, 60_000);

  test("RT-W5-BP-01 live backup: malformed URL with a password fails closed and never echoes it; no archive", () => {
    for (const bad of ["postgresql://bpadmin:LiveSecretPw@[::1", badHostUrl]) {
      const out = join(dir, "arch-bad", "x.dump.enc");
      const r = sh(["bash", SCRIPT, "backup", out], { BP_OVERLAY_URL: bad });
      expect(r.code).toBe(1);
      expect(r.stderr).toContain("psql failed to connect/run DB preflight");
      expect(r.stderr + r.stdout).not.toContain("LiveSecretPw");
      expect(existsSync(out)).toBe(false);
    }
  }, 60_000);

  test("RT-W5-BP-01 live restore succeeds when the admin role defaults to search_path = ''", () => {
    q("ALTER ROLE bpadmin SET search_path = ''");
    try {
      const r = restore(liveArchive, { BP_TENANT_ROLE: "bp_role_drill" });
      expect(r.stderr).not.toContain("does not exist");
      expect(r.code).toBe(0);
      expect(r.stdout).toContain("PASS restore complete (single atomic transaction)");
    } finally {
      q("ALTER ROLE bpadmin RESET search_path");
    }
    expect(q("SELECT logical_seq FROM overlay_epoch WHERE id = 1")).toBe("42");
    expect(q("SELECT count(*) FROM bp_overlay_events WHERE event_kind = 'EPOCH_ROTATED' AND event_seq = 42")).not.toBe("0");
    expect(q("SELECT has_function_privilege('public','public.bp_timeline_id()','EXECUTE')")).toBe("f");
  }, 60_000);

  test("after injected failures, a clean restore still succeeds", () => {
    const r = restore(liveArchive, { BP_TENANT_ROLE: "bp_role_drill" });
    expect(r.code).toBe(0);
    expect(q("SELECT logical_seq FROM overlay_epoch WHERE id = 1")).toBe("42");
    expect(q("SELECT has_function_privilege('public','public.bp_timeline_id()','EXECUTE')")).toBe("f");
  }, 60_000);
});
