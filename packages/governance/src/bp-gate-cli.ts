/**
 * bp-gate CLI: executable Verification-to-Execution TOCTOU receipt gate (`verify-receipt`, W3E-08)
 * and Cross-Branch Semantic OCC merge gate (`check-merge`, W3E-12).
 * Uses env `BP_OVERLAY_URL` (or `--overlay-url`) to keep credentials out of process argv where possible.
 */
import { lstatSync, readFileSync, realpathSync } from "node:fs";
import { dirname, isAbsolute, relative, resolve } from "node:path";
import { ingestCodebase } from "../../ingest/src/codebase-intake.ts";
import { ingestGitRepo } from "../../ingest/src/repo-intake.ts";
import { planImpactedTests } from "../../ingest/src/test-impact.ts";
import { PgOverlayStore } from "../../overlay/src/pg-store.ts";
import { stripControlAndBidi } from "../../shared/src/canonical.ts";
import { spawnIsolatedGroup } from "../../shared/src/proc.ts";
import { GovernanceLedger, type ActuationReceipt } from "./kernel.ts";

function readJsonArg(pathOrDash: string): unknown {
  const raw = pathOrDash === "-" ? readFileSync(0, "utf8") : readFileSync(pathOrDash, "utf8");
  return JSON.parse(raw);
}

const BUN_TEST_RE = /\.(ts|tsx|mts|cts|js|jsx|mjs|cjs)$/i;
const inRoot = (root: string, target: string) => { const r = relative(root, target); return Boolean(r) && !r.startsWith("..") && !isAbsolute(r); };
const cleanDetail = (s: string) => stripControlAndBidi(s).slice(0, 160);

function confinePaths(repoRoot: string, rawPaths: readonly string[], requireFile = false): { ok: true; paths: string[] } | { ok: false; detail: string } {
  const paths: string[] = [];
  for (const p of rawPaths) {
    if (!p || isAbsolute(p) || p.includes("\0") || p.includes("\\") || p.split("/").some((s) => !s || s === "." || s === "..")) return { ok: false, detail: cleanDetail(`unsafe path: ${p}`) };
    const abs = resolve(repoRoot, p);
    if (!inRoot(repoRoot, abs)) return { ok: false, detail: cleanDetail(`path escapes repo: ${p}`) };
    let cur = abs;
    while (cur !== repoRoot) {
      try {
        const st = lstatSync(cur);
        if (st.isSymbolicLink() || (requireFile && cur === abs && !st.isFile())) return { ok: false, detail: cleanDetail(`symlink or non-file rejected: ${p}`) };
        if (!inRoot(repoRoot, realpathSync(cur))) return { ok: false, detail: cleanDetail(`symlink escapes repo: ${p}`) };
        break;
      } catch (e) {
        if (requireFile || (e as NodeJS.ErrnoException)?.code !== "ENOENT") return { ok: false, detail: cleanDetail(`unreadable path: ${p}`) };
        cur = dirname(cur);
      }
    }
    paths.push(p);
  }
  return { ok: true, paths };
}

async function runTestImpact(argv: string[]): Promise<{ exitCode: number; output: string }> {
  let repoArg = "", runFlag = false;
  const rawChanged: string[] = [];
  for (let i = 1; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === "--repo") { const v = argv[++i]; if (!v || v.startsWith("-")) return { exitCode: 2, output: "FAIL observed: --repo requires a directory" }; repoArg = v; }
    else if (a === "--changed") {
      const v = argv[++i], parts = v && !v.startsWith("-") ? v.split(",") : [];
      if (parts.length === 0 || parts.some((s) => !s)) return { exitCode: 2, output: "FAIL observed: --changed requires non-empty comma-separated paths" };
      rawChanged.push(...parts);
    } else if (a === "--run") runFlag = true;
    else return { exitCode: 2, output: `FAIL observed: unknown flag: ${cleanDetail(a)}` };
  }
  if (!repoArg || rawChanged.length === 0) return { exitCode: 2, output: "FAIL observed: usage: bp-gate test-impact --repo DIR --changed f1,f2 [--run]" };
  let repoRoot: string;
  try { repoRoot = realpathSync(resolve(repoArg)); } catch { return { exitCode: 1, output: `FAIL observed: ${JSON.stringify({ ok: false, code: "INVALID_REPO_DIR", detail: cleanDetail(repoArg) })}` }; }
  const confined = confinePaths(repoRoot, rawChanged);
  if (!confined.ok) return { exitCode: 1, output: `FAIL observed: ${JSON.stringify({ ok: false, code: "PATH_CONFINEMENT_VIOLATION", detail: confined.detail })}` };
  try {
    const st = await spawnIsolatedGroup("git", ["-c", "core.fsmonitor=false", "status", "--porcelain=v1", "-z"], { cwd: repoRoot, timeoutMs: 10_000, maxOutputBytes: 1024 * 1024, env: { PATH: process.env.PATH ?? "/usr/bin:/bin", GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", GIT_TERMINAL_PROMPT: "0", LC_ALL: "C" } });
    const dirty = st.exitCode !== 0 || st.timedOut || Boolean(st.errorCode) || st.stdout.length > 0;
    const repo = await ingestGitRepo(repoRoot), codebase = await ingestCodebase(repoRoot, repo);
    const plan = planImpactedTests(confined.paths, codebase.graph, { repo, blocks: dirty ? [...codebase.blocks, { code: "WORKTREE_DIRTY" }] : codebase.blocks });
    const base = { selected_tests: plan.selected_tests, uncovered_files: plan.uncovered_files, full_suite_required: plan.full_suite_required, fallback_reasons: plan.fallback_reasons, plan_sha256: plan.plan_sha256 };
    if (!runFlag) { const ok = !plan.full_suite_required; return { exitCode: ok ? 0 : 1, output: `${ok ? "PASS" : "FAIL"} observed: ${JSON.stringify({ ok, ...base, exit_code: ok ? 0 : 1 })}` }; }
    if (plan.full_suite_required || plan.selected_tests.length === 0) return { exitCode: 1, output: `FAIL observed: ${JSON.stringify({ ok: false, code: "FULL_SUITE_REQUIRED", ...base, exit_code: 1 })}` };
    if (plan.selected_tests.some((t) => !BUN_TEST_RE.test(t))) return { exitCode: 1, output: `FAIL observed: ${JSON.stringify({ ok: false, code: "UNSUPPORTED_TEST_RUNNER", ...base, exit_code: 1 })}` };
    const confinedTests = confinePaths(repoRoot, plan.selected_tests, true);
    if (!confinedTests.ok) return { exitCode: 1, output: `FAIL observed: ${JSON.stringify({ ok: false, code: "PATH_CONFINEMENT_VIOLATION", detail: confinedTests.detail, ...base, exit_code: 1 })}` };
    const testEnv: Record<string, string> = {};
    for (const k of ["PATH", "HOME", "TMPDIR", "TERM", "CI", "NO_COLOR", "TZ", "LC_ALL"]) if (process.env[k]) testEnv[k] = process.env[k]!;
    const r = await spawnIsolatedGroup("bun", ["test", "--", ...confinedTests.paths.map((t) => `./${t}`)], { cwd: repoRoot, timeoutMs: 120_000, maxOutputBytes: 4 * 1024 * 1024, env: testEnv });
    const exit_code = r.timedOut || r.errorCode ? 1 : (r.exitCode ?? 1), ok = exit_code === 0 && !r.timedOut && !r.errorCode;
    return { exitCode: ok ? 0 : 1, output: `${ok ? "PASS" : "FAIL"} observed: ${JSON.stringify({ ok, ...base, exit_code, timed_out: r.timedOut })}` };
  } catch (e) {
    return { exitCode: 1, output: `FAIL observed: ${JSON.stringify({ ok: false, code: "TEST_IMPACT_ERROR", detail: cleanDetail((e as Error).message) })}` };
  }
}

export async function runBpGateCli(argv: string[]): Promise<{ exitCode: number; output: string }> {
  const cmd = argv[0];
  if (cmd === "test-impact") return runTestImpact(argv);
  let overlayUrl = process.env.BP_OVERLAY_URL ?? "";
  let fileArg = "";
  for (let i = 1; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === "--overlay-url") overlayUrl = argv[++i] ?? "";
    else if (a === "--receipt" || a === "--plan") fileArg = argv[++i] ?? "";
  }
  if (!overlayUrl || !fileArg || (cmd !== "verify-receipt" && cmd !== "check-merge")) {
    return {
      exitCode: 2,
      output: "FAIL observed: usage: bp-gate <verify-receipt --receipt FILE|- | check-merge --plan FILE|- | test-impact --repo DIR --changed f1,f2 [--run]> [--overlay-url URL]",
    };
  }

  if (cmd === "verify-receipt") {
    let receipt: ActuationReceipt;
    try {
      receipt = readJsonArg(fileArg) as ActuationReceipt;
      const badItem = !Array.isArray(receipt?.read_set) || receipt.read_set.some((it) => !it || typeof it !== "object" || Array.isArray(it) || typeof it.logical_node_id !== "string" || !it.logical_node_id || typeof it.canonical_sha256 !== "string" || !it.canonical_sha256 || typeof it.dep_closure_sha !== "string" || !it.dep_closure_sha);
      if (!receipt || typeof receipt !== "object" || Array.isArray(receipt) || typeof receipt.overlay_epoch_uuid !== "string" || typeof receipt.read_seq !== "number" || badItem) {
        return { exitCode: 1, output: 'FAIL observed: {"ok":false,"code":"INVALID_RECEIPT_JSON","detail":"malformed actuation receipt"}' };
      }
    } catch (e) {
      return { exitCode: 1, output: `FAIL observed: ${JSON.stringify({ ok: false, code: "INVALID_RECEIPT_JSON", detail: String((e as Error).message).slice(0, 160) })}` };
    }
    const ledger = new GovernanceLedger(overlayUrl);
    try {
      const res = await ledger.verifyActuationReceipt(receipt);
      return { exitCode: res.ok ? 0 : 1, output: `${res.ok ? "PASS" : "FAIL"} observed: ${JSON.stringify(res)}` };
    } catch (e) {
      return { exitCode: 1, output: `FAIL observed: ${JSON.stringify({ ok: false, code: "GATE_BACKEND_ERROR", detail: String((e as Error).message).slice(0, 160) })}` };
    } finally {
      await ledger.close().catch(() => {});
    }
  }

  let plan: Parameters<PgOverlayStore["checkBranchMergeOcc"]>[0];
  try {
    plan = readJsonArg(fileArg) as Parameters<PgOverlayStore["checkBranchMergeOcc"]>[0];
    if (!plan || typeof plan !== "object" || !plan.base_cursor || !plan.branch_a || !plan.branch_b) {
      return { exitCode: 1, output: 'FAIL observed: {"ok":false,"code":"INVALID_MERGE_PLAN_JSON","detail":"malformed merge plan"}' };
    }
  } catch (e) {
    return { exitCode: 1, output: `FAIL observed: ${JSON.stringify({ ok: false, code: "INVALID_MERGE_PLAN_JSON", detail: String((e as Error).message).slice(0, 160) })}` };
  }
  const overlay = new PgOverlayStore({ connectionUrl: overlayUrl });
  try {
    const res = await overlay.checkBranchMergeOcc(plan);
    return { exitCode: res.ok ? 0 : 1, output: `${res.ok ? "PASS" : "FAIL"} observed: ${JSON.stringify(res)}` };
  } catch (e) {
    return { exitCode: 1, output: `FAIL observed: ${JSON.stringify({ ok: false, code: "GATE_BACKEND_ERROR", detail: String((e as Error).message).slice(0, 160) })}` };
  } finally {
    await overlay.close().catch(() => {});
  }
}

if (import.meta.main) {
  const r = await runBpGateCli(process.argv.slice(2));
  console.log(r.output);
  process.exit(r.exitCode);
}
