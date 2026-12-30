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
  for (const f of ["psql.args", "psql.stdin", "pg_restore.called"]) rmSync(join(work, f), { force: true });
  const p = Bun.spawnSync(["bash", SCRIPT, "restore", archive], { env, stdout: "pipe", stderr: "pipe" });
  return { code: p.exitCode, stdout: p.stdout.toString(), stderr: p.stderr.toString() };
}

beforeAll(() => {
  work = mkdtempSync(join(tmpdir(), "bp-restore-ref-"));
  stubBin = join(work, "bin");
  Bun.spawnSync(["mkdir", "-p", stubBin]);
  // Stub DB tools (no database needed); real openssl + sha256sum are used.
  writeFileSync(join(stubBin, "pg_restore"), '#!/usr/bin/env bash\ncat >/dev/null\ntouch "$STUB_LOG/pg_restore.called"\n');
  writeFileSync(
    join(stubBin, "psql"),
    '#!/usr/bin/env bash\nprintf "%s\\n" "$@" > "$STUB_LOG/psql.args"\ncat > "$STUB_LOG/psql.stdin"\n',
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

describe("RT-W3-BP-01b backup-restore-reference.sh privilege restoration", () => {
  test("bash -n passes", () => {
    const p = Bun.spawnSync(["bash", "-n", SCRIPT], { stderr: "pipe" });
    expect(p.stderr.toString()).toBe("");
    expect(p.exitCode).toBe(0);
  });

  test("post-restore BEGIN..COMMIT block re-applies REVOKE and guards the tenant GRANT", () => {
    const src = readFileSync(SCRIPT, "utf8");
    const block = src.match(/<<'SQL'\n([\s\S]*?)\nSQL\n/);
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
