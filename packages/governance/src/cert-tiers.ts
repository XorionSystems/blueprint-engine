/**
 * Scope-honest verification cert tiers, TOCTOU-free disposable workspace copy and declarative plugin contract v1
 * (Wave A2 / Idea #7). Network-free and deterministic; a tier is never stronger than what actually executed.
 */
import { randomBytes } from "node:crypto";
import { chmodSync, closeSync, constants, fchmodSync, fstatSync, lstatSync, mkdirSync, mkdtempSync, openSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, sep } from "node:path";
import { sha256Hex } from "../../shared/src/canonical.ts";
import { TEST_RUNNER_ALLOWLIST } from "../../shared/src/profile.ts";

export const BUILDER_ID = "blueprint-engine/bp-gate-cli@v1";
export type CertTier = "FULL_VERIFIED" | "CONTRACT_CHECKED" | "SYNTAX_TYPE_ONLY" | "NO_APPLICABLE_TESTS" | "BLOCKED:TOOLCHAIN_MISSING" | "UNSUPPORTED_CHECK";
export interface TierInput {
  runnerSource: string; // must be "base_ref": the PR head never picks its own runner
  baseRefPaths: string[]; // changed paths from `git diff` against the merge-base, never head declarations
  requiredToolchains: string[];
  presentToolchains: string[];
  executionSuccessful: boolean;
  junit?: { tests: number; skipped: number; deselected?: number; failed: number; errors?: number };
  symlinkPaths?: string[]; // paths whose git mode is 120000 (old or new): never doc-only
  staticGatesPassed?: boolean;
  syntaxOnly?: boolean;
  claimedTier?: CertTier;
  builderId?: string;
  sourcePreSha256?: string;
  sourcePostSha256?: string;
}
export interface TierReceipt {
  capability_tier: CertTier;
  reason?: string;
  execution_successful: boolean;
  tool_execution_notifications: string[];
  builder_id: string;
  tests_executed: number;
  tests_skipped: number;
  source_pre_sha256: string;
  source_post_sha256: string;
  source_changed: boolean;
}

const HEX64 = /^[0-9a-f]{64}$/;
const DOC_EXT = /\.(?:md|rst|txt)$/;
const NOT_DOC = /(?:^|\/)(?:tests?|__tests__|testdata|fixtures|\.github)\/|(?:^|\/)(?:CMakeLists|[^/]*requirements[^/]*|constraints[^/]*|runtime)\.txt$|(?:^|\/)(?:AGENTS|CLAUDE)\.md$/;
const validPath = (p: unknown): p is string => typeof p === "string" && p.length > 0 && !/[\0\\]/.test(p) && !p.startsWith("/") && p.split("/").every((s) => s !== "" && s !== "." && s !== "..");
export const isDocOnlyPath = (p: string) => DOC_EXT.test(p) && !NOT_DOC.test(p);
/** Doc-only iff non-empty, every path is documentation and none is a symlink-mode change. */
export const isDocOnlyDiff = (paths: readonly string[], symlinks: readonly string[] = []) => paths.length > 0 && paths.every((p) => isDocOnlyPath(p) && !symlinks.includes(p));
export const TIER_ORDER: CertTier[] = ["UNSUPPORTED_CHECK", "BLOCKED:TOOLCHAIN_MISSING", "NO_APPLICABLE_TESTS", "SYNTAX_TYPE_ONLY", "CONTRACT_CHECKED", "FULL_VERIFIED"];
const cnt = (n: unknown): n is number => typeof n === "number" && Number.isSafeInteger(n) && n >= 0;
const junitOk = (j: unknown): j is NonNullable<TierInput["junit"]> => {
  if (!j || typeof j !== "object") return false;
  const { tests, skipped, deselected = 0, failed, errors = 0 } = j as Record<string, unknown>;
  return cnt(tests) && cnt(skipped) && cnt(deselected) && cnt(failed) && cnt(errors) && skipped + deselected <= tests;
};

/** Sums the `tests/skipped/failures/errors` attributes of the XML root (`<testsuites>` if it carries counts, else every `<testsuite>`); undefined when unparseable. */
export function parseJunit(xml: string): NonNullable<TierInput["junit"]> | undefined {
  const root = xml.match(/<testsuites\b[^>]*>/)?.[0], tags = root && /\stests="\d+"/.test(root) ? [root] : xml.match(/<testsuite\b[^>]*>/g) ?? [];
  const sum = (k: string) => tags.reduce((n, t) => n + Number(t.match(new RegExp(`\\s${k}="(\\d+)"`))?.[1] ?? 0), 0);
  return tags.length && tags.every((t) => /\stests="\d+"/.test(t)) ? { tests: sum("tests"), skipped: sum("skipped"), deselected: sum("deselected"), failed: sum("failures"), errors: sum("errors") } : undefined;
}

export function classifyVerificationTier(i: TierInput): TierReceipt {
  const jv = i.junit !== undefined && junitOk(i.junit) ? i.junit : undefined;
  const tests_skipped = jv?.skipped ?? 0, testsExecuted = jv ? jv.tests - jv.skipped - (jv.deselected ?? 0) : 0;
  const pre = i.sourcePreSha256 ?? "", post = i.sourcePostSha256 ?? "", notes: string[] = [], exec = i.executionSuccessful === true;
  const out = (tier: CertTier, reason?: string): TierReceipt => ({
    capability_tier: tier, ...(reason ? { reason } : {}), execution_successful: exec && !reason,
    tool_execution_notifications: reason ? [...notes, reason] : notes, builder_id: i.builderId ?? BUILDER_ID, tests_executed: testsExecuted,
    tests_skipped, source_pre_sha256: pre, source_post_sha256: post, source_changed: pre !== post,
  });
  const upper = (t: CertTier) => (HEX64.test(pre) && HEX64.test(post) ? out(t) : out("UNSUPPORTED_CHECK", "MISSING_SOURCE_HASH"));
  if (i.runnerSource !== "base_ref") return out("UNSUPPORTED_CHECK", "RUNNER_NOT_BASE_REF");
  if (i.junit !== undefined && !jv) return out("UNSUPPORTED_CHECK", "INVALID_JUNIT");
  if (pre !== post) return out("UNSUPPORTED_CHECK", "SOURCE_CHANGED");
  const missing = i.requiredToolchains.filter((t) => !i.presentToolchains.includes(t));
  if (missing.length) { notes.push(`toolchain missing: ${missing.join(",")}`); return out("BLOCKED:TOOLCHAIN_MISSING", "TOOLCHAIN_MISSING"); }
  const paths = i.baseRefPaths;
  if (!Array.isArray(paths) || !paths.every(validPath)) return out("UNSUPPORTED_CHECK", "INVALID_PATH");
  const docOnly = isDocOnlyDiff(paths, i.symlinkPaths);
  if (i.claimedTier === "NO_APPLICABLE_TESTS" && !docOnly) return out("UNSUPPORTED_CHECK", "NO_APPLICABLE_TESTS_REJECTED_PROD_CHANGED");
  if (docOnly && exec && testsExecuted <= 0) return out("NO_APPLICABLE_TESTS");
  if (jv) {
    if (!exec || jv.failed > 0 || (jv.errors ?? 0) > 0) return out("UNSUPPORTED_CHECK", "EXECUTION_FAILED");
    if (!(testsExecuted > 0)) return out("UNSUPPORTED_CHECK", "VACUOUS_ZERO_TESTS_EXECUTED");
    return upper("FULL_VERIFIED");
  }
  if (i.syntaxOnly && exec) return upper("SYNTAX_TYPE_ONLY");
  if (i.staticGatesPassed && exec) return upper("CONTRACT_CHECKED");
  return out("UNSUPPORTED_CHECK", "INCOMPLETE_EXECUTION");
}

/** SARIF 2.1.0 envelope carrying the SLSA-aligned receipt fields (empty results only when the tier is a clean pass). */
export function receiptToSarif(r: TierReceipt) {
  const clean = r.capability_tier === "FULL_VERIFIED" || r.capability_tier === "CONTRACT_CHECKED" || r.capability_tier === "NO_APPLICABLE_TESTS" || r.capability_tier === "SYNTAX_TYPE_ONLY";
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json", version: "2.1.0",
    runs: [{
      tool: { driver: { name: "bp-gate", version: "1.0.0" } },
      invocations: [{ executionSuccessful: r.execution_successful, toolExecutionNotifications: r.tool_execution_notifications.map((text) => ({ level: "error", message: { text } })) }],
      results: clean ? [] : [{ ruleId: r.reason ?? r.capability_tier, level: "error", message: { text: r.capability_tier } }],
      properties: r,
    }],
  };
}

const MARKER = ".bp-disposable-workspace.marker";
const entry = (type: "f" | "d", mode: number, rel: string, sha: string) => `${type}\0${mode}\0${Buffer.byteLength(rel)}\0${rel}\0${sha}\n`;
const symlinkErr = (r: string) => new Error(`SYMLINK_ESCAPE: UNSUPPORTED_FILE_TYPE symlink ${r}`);

/** Deterministic, unambiguous (byte-length-prefixed) digest over type, mode bits, empty dirs and content; fails closed on links/FIFOs/devices. */
export function hashTree(rootDir: string): string {
  const rs = lstatSync(rootDir);
  if (rs.isSymbolicLink()) throw symlinkErr(".");
  if (!rs.isDirectory()) throw new Error("UNSUPPORTED_FILE_TYPE: root is not a directory");
  const parts: string[] = [];
  const walk = (dir: string, rel: string) => {
    for (const name of readdirSync(dir).sort()) {
      if (!rel && name === MARKER) continue;
      const abs = join(dir, name), r = rel ? `${rel}/${name}` : name, st = lstatSync(abs), mode = st.mode & 0o777;
      if (st.isSymbolicLink()) throw symlinkErr(r);
      if (st.isDirectory()) { parts.push(entry("d", mode, r, "-")); walk(abs, r); }
      else if (st.isFile()) parts.push(entry("f", mode, r, sha256Hex(readFileSync(abs))));
      else throw new Error(`UNSUPPORTED_FILE_TYPE: ${r}`);
    }
  };
  walk(rootDir, "");
  return sha256Hex(parts.join(""));
}

/**
 * Copy `src` into a FRESH 0700 dir under the real os tmpdir. Every source file is opened O_NOFOLLOW, fstat-verified and read
 * from that fd; the digest covers the exact copied bytes (no lstat->copy window). Residual: a parent directory swapped mid-walk
 * is only narrowed by a per-directory realpath check. Returns the dir, its provenance marker token and the pre-copy digest.
 */
export function copyDisposableWorkspace(src: string, opts: { dest?: string; beforeOpenHook?: (srcPath: string) => void } = {}): { destDir: string; markerToken: string; preSha256: string } {
  const tmp = realpathSync(tmpdir()), realSrc = realpathSync(src);
  let destDir: string;
  if (opts.dest !== undefined) {
    let exists = true;
    try { lstatSync(opts.dest); } catch { exists = false; }
    if (exists) throw new Error("DEST_EXISTS: refusing pre-existing destination");
    const parent = realpathSync(join(opts.dest, ".."));
    if (parent !== tmp && !parent.startsWith(tmp + sep)) throw new Error("DEST_OUTSIDE_TMPDIR");
    mkdirSync(opts.dest, { mode: 0o700 }); destDir = realpathSync(opts.dest);
  } else destDir = mkdtempSync(join(tmp, "bp-disp-"));
  if (!destDir.startsWith(tmp + sep)) throw new Error("DEST_OUTSIDE_TMPDIR");
  const markerToken = randomBytes(32).toString("hex"), parts: string[] = [];
  const walk = (s: string, d: string, rel: string) => {
    if (realpathSync(s) !== join(realSrc, rel)) throw symlinkErr(rel || ".");
    for (const name of readdirSync(s).sort()) {
      if (!rel && name === MARKER) throw new Error("MARKER_NAME_RESERVED");
      const sp = join(s, name), dp = join(d, name), r = rel ? `${rel}/${name}` : name, st = lstatSync(sp);
      if (st.isSymbolicLink()) throw symlinkErr(r);
      if (st.isDirectory()) {
        const mode = st.mode & 0o777;
        mkdirSync(dp, { mode: 0o700 }); parts.push(entry("d", mode, r, "-")); walk(sp, dp, r); chmodSync(dp, mode);
      } else if (st.isFile()) {
        opts.beforeOpenHook?.(sp);
        let fd: number;
        try { fd = openSync(sp, constants.O_RDONLY | constants.O_NOFOLLOW); } catch (e) { if ((e as NodeJS.ErrnoException).code === "ELOOP") throw symlinkErr(r); throw e; }
        try {
          const fs = fstatSync(fd);
          if (!fs.isFile()) throw new Error(`UNSUPPORTED_FILE_TYPE: ${r}`);
          if (fs.nlink > 1) throw new Error(`HARDLINK_REJECTED: ${r}`);
          const buf = readFileSync(fd), mode = fs.mode & 0o777, dfd = openSync(dp, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY, 0o600);
          try { writeFileSync(dfd, buf); fchmodSync(dfd, mode); } finally { closeSync(dfd); }
          parts.push(entry("f", mode, r, sha256Hex(buf)));
        } finally { closeSync(fd); }
      } else throw new Error(`UNSUPPORTED_FILE_TYPE: ${r}`);
    }
  };
  try {
    writeFileSync(join(destDir, MARKER), markerToken, { flag: "wx", mode: 0o600 });
    walk(src, destDir, "");
  } catch (e) { rmSync(destDir, { recursive: true, force: true }); throw e; }
  return { destDir, markerToken, preSha256: sha256Hex(parts.join("")) };
}

/** Removes only a tmpdir-resident directory carrying our provenance marker; rmSync unlinks nested symlinks without following them. */
export function cleanupDisposableWorkspace(destDir: string, markerToken: string): void {
  const untrusted = () => new Error("CLEANUP_UNTRUSTED_TARGET");
  let real: string, tmp: string;
  try { if (lstatSync(destDir).isSymbolicLink()) throw untrusted(); real = realpathSync(destDir); tmp = realpathSync(tmpdir()); } catch { throw untrusted(); }
  if (!real.startsWith(tmp + sep) || !HEX64.test(markerToken)) throw untrusted();
  try {
    const m = join(real, MARKER);
    if (!lstatSync(m).isFile() || readFileSync(m, "utf8") !== markerToken) throw untrusted();
  } catch { throw untrusted(); }
  rmSync(real, { recursive: true, force: true });
}

/** Frozen-lockfile / offline flags per toolchain so a check can never mutate dependencies or fetch toolchains. Pinned env overrides caller env. */
export function frozenLockfileInvocation(bin: string, callerEnv: Record<string, string> = {}): { args: string[]; env: Record<string, string> } | null {
  if (bin === "bun") return { args: ["install", "--frozen-lockfile", "--ignore-scripts"], env: { ...callerEnv } };
  if (bin === "cargo") return { args: ["test", "--locked", "--offline"], env: { ...callerEnv } };
  if (bin === "go") return { args: ["test", "-mod=readonly"], env: { ...callerEnv, GOPROXY: "off", GOTOOLCHAIN: "local", GOFLAGS: "-mod=readonly" } };
  return null;
}

const SHELLISH = new Set(["sh", "bash", "zsh", "ksh", "dash", "fish", "busybox", "perl", "cmd", "cmd.exe", "powershell", "pwsh", "env", "node", "python", "python3", "ruby"]);
const RUNNER_DIRS = new Set(["/usr/bin", "/usr/local/bin", "/opt/homebrew/bin"]);
const SAFE_PATH = /^(?:\.\/)?[A-Za-z0-9_][A-Za-z0-9_.\/@-]*$|^\.\/\.\.\.$/;
const safePath = (a: string) => SAFE_PATH.test(a) && a.split("/").every((s) => s !== "..");
interface RunnerSpec { sub: string[]; flag: RegExp; value?: RegExp; pos: (a: string) => boolean }
const RUNNERS: Record<string, RunnerSpec> = {
  bun: { sub: ["test"], flag: /^(?:--randomize|--bail(?:=\d+)?|--timeout=\d+|--only-failures|--dots)$/, pos: safePath },
  pytest: { sub: [], flag: /^(?:-q|-x|--junitxml=[A-Za-z0-9_\/.-]+)$/, value: /^-[km]$/, pos: safePath },
  go: { sub: ["test"], flag: /^(?:-v|-race|-short|-failfast|-count=\d+|-timeout=\d+[smh]|-run=[A-Za-z0-9_|^$]+)$/, pos: safePath },
  cargo: { sub: ["test", "--locked"], flag: /^(?:--release|-q|--quiet|--offline|--no-fail-fast|--lib|--workspace)$/, pos: (a) => /^[A-Za-z0-9_:]+$/.test(a) },
  ctest: { sub: [], flag: /^(?:--output-on-failure|--stop-on-failure|--no-tests=error|-j\d+)$/, pos: () => false },
  vitest: { sub: ["run"], flag: /^(?:--reporter=(?:default|dot|verbose)|--bail=\d+)$/, pos: safePath },
  jest: { sub: [], flag: /^(?:--ci|--bail|--runInBand|-i)$/, pos: safePath },
};
const MANIFEST_KEYS = new Set(["schema_version", "id", "argv", "trust"]), TRUST_KEYS = new Set(["repo_path", "manifest_sha256"]);

/**
 * Declarative plugin v1: an argv/manifest allowlist only (pinned binary, subcommand, flag and path shapes; no shells, no env).
 * It is NOT a sandbox: repo-local `bunfig.toml`, `conftest.py`, `build.rs` or `go.mod` replace directives in an untrusted head
 * tree still execute inside the disposable workspace, so run it only there (see `copyDisposableWorkspace`), never on the real checkout.
 */
export function validateDeclarativePluginV1(manifestText: string, trust: { repoPath: string; manifestSha256: string }, actual: { repoPath: string }): { ok: true } | { ok: false; code: string } {
  const no = (code: string) => ({ ok: false as const, code });
  try {
    if (!HEX64.test(trust.manifestSha256) || sha256Hex(manifestText) !== trust.manifestSha256 || realpathSync(actual.repoPath) !== realpathSync(trust.repoPath)) return no("WORKSPACE_NOT_TRUSTED");
  } catch { return no("WORKSPACE_NOT_TRUSTED"); }
  let m: unknown;
  try { m = JSON.parse(manifestText); } catch { return no("INVALID_MANIFEST"); }
  if (!m || typeof m !== "object" || Array.isArray(m)) return no("INVALID_MANIFEST");
  const o = m as Record<string, unknown>;
  if (Object.keys(o).some((k) => !MANIFEST_KEYS.has(k))) return no("UNKNOWN_MANIFEST_KEY");
  if (o.schema_version !== 1) return no("BAD_SCHEMA_VERSION");
  if ((o.id !== undefined && typeof o.id !== "string") || (o.trust !== undefined && (!o.trust || typeof o.trust !== "object" || Array.isArray(o.trust)))) return no("INVALID_MANIFEST");
  if (o.trust && Object.keys(o.trust).some((k) => !TRUST_KEYS.has(k))) return no("UNKNOWN_MANIFEST_KEY");
  const argv = o.argv;
  if (!Array.isArray(argv) || argv.length === 0 || argv.some((a) => typeof a !== "string")) return no("INVALID_MANIFEST");
  const a = argv as string[];
  for (const x of a) {
    const b = (x.split("/").pop() ?? x).toLowerCase();
    if (SHELLISH.has(b) || b.endsWith(".exe") || x.includes("\\") || x === "-c" || x === "-e" || x === "--eval" || x.includes("exec(")) return no("SHELL_DISALLOWED");
  }
  const slash = a[0]!.lastIndexOf("/"), name = a[0]!.slice(slash + 1);
  if (!TEST_RUNNER_ALLOWLIST.includes(name) || (slash >= 0 && !RUNNER_DIRS.has(a[0]!.slice(0, slash)))) return no("BINARY_NOT_ALLOWLISTED");
  const spec = RUNNERS[name];
  if (!spec || !spec.sub.every((s, k) => a[1 + k] === s)) return no("ARGV_NOT_ALLOWED");
  const rest = a.slice(1 + spec.sub.length);
  for (let k = 0; k < rest.length; k++) {
    const x = rest[k]!;
    if (spec.value?.test(x)) { const v = rest[++k]; if (v === undefined || !/^[A-Za-z0-9_ ]+$/.test(v)) return no("ARGV_NOT_ALLOWED"); }
    else if (x.startsWith("-") ? !spec.flag.test(x) : !spec.pos(x)) return no("ARGV_NOT_ALLOWED");
  }
  return { ok: true };
}
