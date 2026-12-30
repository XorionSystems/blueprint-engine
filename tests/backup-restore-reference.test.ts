import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const SCRIPT = resolve(import.meta.dir, "../deploy/self-hosted/backup-restore-reference.sh");
const PASSPHRASE = "test-only-passphrase";

let work: string;
let stubBin: string;
let archive: string;

function run(extraEnv: Record<string, string>) {
  const env: Record<string, string> = {
    PATH: `${stubBin}:${process.env.PATH ?? "/usr/bin:/bin"}`,
    BP_OVERLAY_URL: "postgres://stub@127.0.0.1:1/bp_overlay_stub",
    BP_BACKUP_PASSPHRASE: PASSPHRASE,
    STUB_LOG: work,
    ...extraEnv,
  };
  for (const f of ["psql.args", "psql.stdin", "psql.precheck.args", "psql.precheck.stdin", "pg_restore.called", "calls"]) {
    rmSync(join(work, f), { force: true });
  }
  const p = Bun.spawnSync(["bash", SCRIPT, "restore", archive], { env, stdout: "pipe", stderr: "pipe" });
  return { code: p.exitCode, stdout: p.stdout.toString(), stderr: p.stderr.toString() };
}

beforeAll(() => {
  work = mkdtempSync(join(tmpdir(), "bp-restore-ref-"));
  stubBin = join(work, "bin");
  Bun.spawnSync(["mkdir", "-p", stubBin]);
  // Stub DB tools (no database needed); real openssl + sha256sum are used.
  writeFileSync(
    join(stubBin, "pg_restore"),
    '#!/usr/bin/env bash\ncat >/dev/null\ntouch "$STUB_LOG/pg_restore.called"\necho pg_restore >> "$STUB_LOG/calls"\n',
  );
  // psql stub: `-tA` = stdin role precheck (prints 1 unless STUB_ROLE_EXISTS=0, i.e. no row);
  // otherwise = stdin post-restore transaction (args + SQL captured).
  writeFileSync(
    join(stubBin, "psql"),
    [
      "#!/usr/bin/env bash",
      'for a in "$@"; do',
      '  if [ "$a" = "-tA" ]; then',
      '    printf "%s\\n" "$@" > "$STUB_LOG/psql.precheck.args"',
      '    cat > "$STUB_LOG/psql.precheck.stdin"',
      '    echo psql_precheck >> "$STUB_LOG/calls"',
      '    [ "${STUB_ROLE_EXISTS:-1}" = "0" ] || echo 1',
      "    exit 0",
      "  fi",
      "done",
      'printf "%s\\n" "$@" > "$STUB_LOG/psql.args"',
      'cat > "$STUB_LOG/psql.stdin"',
      'echo psql_tx >> "$STUB_LOG/calls"',
      "",
    ].join("\n"),
  );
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

function expectRejectedBeforeDb(r: ReturnType<typeof run>, v: string, msg: string) {
  expect(r.code).toBe(1);
  expect(r.stderr).toContain(msg);
  expect(r.stderr + r.stdout).not.toContain(v);
  expect(existsSync(join(work, "pg_restore.called"))).toBe(false);
  expect(existsSync(join(work, "psql.args"))).toBe(false);
  expect(existsSync(join(work, "psql.precheck.args"))).toBe(false);
}

describe("RT-W3-BP-01b backup-restore-reference.sh privilege restoration", () => {
  test("bash -n passes", () => {
    const p = Bun.spawnSync(["bash", "-n", SCRIPT], { stderr: "pipe" });
    expect(p.stderr.toString()).toBe("");
    expect(p.exitCode).toBe(0);
  });

  test("post-restore BEGIN..COMMIT block re-applies REVOKE and guards the tenant GRANT", () => {
    const src = readFileSync(SCRIPT, "utf8");
    const block = src.match(/<<'SQL'\n(BEGIN;[\s\S]*?)\nSQL\n/);
    expect(block).not.toBeNull();
    const sql = block![1];
    const begin = sql.indexOf("BEGIN;");
    const commit = sql.lastIndexOf("COMMIT;");
    const revoke = sql.indexOf("REVOKE ALL ON FUNCTION public.bp_timeline_id() FROM PUBLIC;");
    expect(begin).toBeGreaterThanOrEqual(0);
    expect(revoke).toBeGreaterThan(begin);
    expect(commit).toBeGreaterThan(revoke);
    expect(sql).toContain('\\if :grant_tenant\nGRANT EXECUTE ON FUNCTION public.bp_timeline_id() TO :"tenant_role";\n\\endif');
    // Heredoc must stay quoted so the shell never splices values into SQL.
    expect(src).not.toMatch(/<<SQL|<<"SQL"/);
  });

  test("in-SQL assertion fails the transaction if PUBLIC still has EXECUTE, before COMMIT", () => {
    const sql = readFileSync(SCRIPT, "utf8").match(/<<'SQL'\n(BEGIN;[\s\S]*?)\nSQL\n/)![1];
    const grantEnd = sql.indexOf("\\endif");
    const assertAt = sql.indexOf("IF has_function_privilege('public', 'public.bp_timeline_id()', 'EXECUTE') THEN");
    const raise = sql.indexOf(
      "RAISE EXCEPTION 'post-restore invariant failed: PUBLIC retains EXECUTE on public.bp_timeline_id()';",
    );
    const commit = sql.lastIndexOf("COMMIT;");
    expect(assertAt).toBeGreaterThan(grantEnd);
    expect(raise).toBeGreaterThan(assertAt);
    expect(commit).toBeGreaterThan(raise);
    expect(sql.slice(assertAt, commit)).toContain("END $$;");
  });

  test("reserved/predefined roles (public, none, pg_*) fail closed before any DB tool runs", () => {
    for (const v of ["public", "none", "pg_monitor", "pg_read_all_data", "pg_write_server_files", "pg_"]) {
      expectRejectedBeforeDb(run({ BP_TENANT_ROLE: v }), v, "BP_TENANT_ROLE names a reserved or predefined role");
    }
  });

  test("regex is ASCII-only even under a UTF-8 caller locale (LC_ALL=C scoping)", () => {
    for (const loc of ["en_US.UTF-8", "C.UTF-8"]) {
      for (const v of ["bp\u00e9_role", "\u00e0dmin", "bp_r\u00f4le"]) {
        expectRejectedBeforeDb(run({ BP_TENANT_ROLE: v, LC_ALL: loc, LANG: loc }), v, "BP_TENANT_ROLE must match");
      }
    }
  });

  test("non-existent / superuser role fails closed BEFORE pg_restore, never echoed", () => {
    const v = "bp_role_acem";
    const r = run({ BP_TENANT_ROLE: v, STUB_ROLE_EXISTS: "0" });
    expect(r.code).toBe(1);
    expect(r.stderr).toContain(
      "ERROR: BP_TENANT_ROLE does not exist as a non-superuser role in pg_roles (fail closed)",
    );
    expect(r.stderr + r.stdout).not.toContain(v);
    expect(calls()).toEqual(["psql_precheck"]);
    expect(existsSync(join(work, "pg_restore.called"))).toBe(false);
    expect(existsSync(join(work, "psql.args"))).toBe(false);
  });

  test("role precheck sends a psql literal variable via stdin (never -c), all options before --dbname", () => {
    const r = run({ BP_TENANT_ROLE: "bp_role_acme_01" });
    expect(r.code).toBe(0);
    const args = readLines("psql.precheck.args");
    expect(args).toEqual([
      "-X",
      "-v",
      "ON_ERROR_STOP=1",
      "-v",
      "tenant_role=bp_role_acme_01",
      "-tA",
      DBNAME,
    ]);
    // psql never interpolates :'var' inside -c, so the query must arrive on stdin.
    expect(readFileSync(join(work, "psql.precheck.stdin"), "utf8")).toBe(
      "SELECT 1 FROM pg_roles WHERE rolname = :'tenant_role' AND NOT rolsuper;\n",
    );
  });

  test("valid role: precheck -> pg_restore -> post-restore tx, in that order", () => {
    const r = run({ BP_TENANT_ROLE: "bp_role_acme_01" });
    expect(r.code).toBe(0);
    expect(calls()).toEqual(["psql_precheck", "pg_restore", "psql_tx"]);
  });

  test("unset role skips the precheck", () => {
    const r = run({});
    expect(r.code).toBe(0);
    expect(calls()).toEqual(["pg_restore", "psql_tx"]);
  });

  test("post-restore psql puts every option before --dbname (POSIXLY_CORRECT-safe)", () => {
    for (const extra of [{}, { POSIXLY_CORRECT: "1" }]) {
      const r = run({ BP_TENANT_ROLE: "bp_role_acme_01", ...extra });
      expect(r.code).toBe(0);
      expect(readLines("psql.args")).toEqual([
        "-X",
        "-v",
        "ON_ERROR_STOP=1",
        "-v",
        "grant_tenant=true",
        "-v",
        "tenant_role=bp_role_acme_01",
        DBNAME,
      ]);
    }
  });

  test("no positional DB URL on any pg tool (all use --dbname=)", () => {
    const src = readFileSync(SCRIPT, "utf8");
    const code = src.split("\n").filter((l) => !l.trimStart().startsWith("#")).join("\n");
    expect(code).not.toMatch(/(pg_dump|pg_restore|psql)[^\n]*\s"\$BP_OVERLAY_URL"/);
    expect(code).toContain('pg_dump --format=custom --no-owner --no-privileges --dbname="$BP_OVERLAY_URL"');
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

  test("unset BP_TENANT_ROLE restores with REVOKE and grant disabled", () => {
    const r = run({});
    expect(r.code).toBe(0);
    expect(existsSync(join(work, "pg_restore.called"))).toBe(true);
    const args = readFileSync(join(work, "psql.args"), "utf8").split("\n");
    expect(args).toContain("ON_ERROR_STOP=1");
    expect(args).toContain("grant_tenant=false");
    expect(args).toContain("tenant_role=");
    expect(readFileSync(join(work, "psql.stdin"), "utf8")).toContain(
      "REVOKE ALL ON FUNCTION public.bp_timeline_id() FROM PUBLIC;",
    );
  });

  test("valid BP_TENANT_ROLE is passed as a psql variable with grant enabled", () => {
    const r = run({ BP_TENANT_ROLE: "bp_role_acme_01" });
    expect(r.code).toBe(0);
    const args = readFileSync(join(work, "psql.args"), "utf8").split("\n");
    expect(args).toContain("grant_tenant=true");
    expect(args).toContain("tenant_role=bp_role_acme_01");
    const stdin = readFileSync(join(work, "psql.stdin"), "utf8");
    expect(stdin).not.toContain("bp_role_acme_01");
    expect(stdin).toContain('TO :"tenant_role";');
  });
});
