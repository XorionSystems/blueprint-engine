/**
 * Minimal, fully-guarded `merge-risk` entry point. Its local import closure is exactly RUNNER_FILES (asserted by tests), all of which
 * match IMMUTABLE_GUARD_RE, so bin/check-merge-risk can run it from a BASE worktree and nothing head-controlled is ever imported.
 */
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { appendFileSync, closeSync, constants as fsConstants, existsSync, fstatSync, lstatSync, openSync, readFileSync, readSync, realpathSync, statSync, unlinkSync, writeSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";
import { sha256Hex, stripControlAndBidi } from "../../shared/src/canonical.ts";
import { detectSinks, evaluateAutoClearFastLane, MAX_POLICY_BYTES, maxGear, normActor, parseBasePinnedWorkflowPolicy, scoreMergeRisk, selectSpeedGear, type AutoClearOpts, type AutoClearRecord, type MergeRiskInput, type SemanticSink } from "../../forge/truth1-static/merge-risk.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
export const RUNNER_FILES = ["packages/governance/src/merge-risk-cli.ts", "packages/forge/truth1-static/merge-risk.ts", "packages/shared/src/canonical.ts", "packages/shared/src/redact.ts", "bin/check-merge-risk"];
export const PACKS_REL = "packages/forge/truth1-static/contract-packs.ts", MAX_MERGE_RISK_INPUT_BYTES = 256 * 1024;

/** Bounded read: regular files only (fstat size checked before reading), stdin capped at the same limit; never slurps /dev/zero or a FIFO. */
export function readBoundedJson(pathOrDash: string, maxBytes: number): unknown {
  const fd = pathOrDash === "-" ? 0 : openSync(pathOrDash, fsConstants.O_RDONLY | fsConstants.O_NONBLOCK);
  try {
    if (fd !== 0) { const st = fstatSync(fd); if (!st.isFile()) throw new Error("INPUT_NOT_REGULAR_FILE"); if (st.size > maxBytes) throw new Error("INPUT_TOO_LARGE"); }
    const chunks: Buffer[] = []; let total = 0;
    for (;;) {
      const buf = Buffer.allocUnsafe(Math.min(64 * 1024, maxBytes + 1 - total)); let n = 0;
      try { n = readSync(fd, buf, 0, buf.length, null); } catch (e) { if ((e as NodeJS.ErrnoException).code === "EOF") break; throw e; }
      if (n === 0) break;
      total += n; if (total > maxBytes) throw new Error("INPUT_TOO_LARGE");
      chunks.push(buf.subarray(0, n));
    }
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } finally { if (fd !== 0) closeSync(fd); }
}

export const inRoot = (root: string, target: string) => { const r = relative(root, target); return Boolean(r) && !r.startsWith("..") && !isAbsolute(r); };
export const cleanDetail = (s: string) => stripControlAndBidi(s).slice(0, 160);
export const isPlainObj = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === "object" && !Array.isArray(v);
export class GateError extends Error { constructor(readonly code: string, msg: string, readonly status?: number | null) { super(msg); } }
export const cleanPath = () => (process.env.PATH ?? "").split(":").filter(isAbsolute);
export const gitRun = <E extends "utf8" | "buffer">(enc: E, cwd: string, args: string[], code = "GIT_ERROR"): E extends "utf8" ? string : Buffer => {
  try { return execFileSync("git", ["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "color.ui=false", "-C", cwd, ...args], { encoding: enc, stdio: ["ignore", "pipe", "pipe"], timeout: 30_000, maxBuffer: 16 * 1024 * 1024, env: { PATH: cleanPath().join(":"), GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", GIT_TERMINAL_PROMPT: "0", LC_ALL: "C" } }) as never; }
  catch (e) { const x = e as { stderr?: string; status?: number | null; message: string }; throw new GateError(code, String(x.stderr || x.message).trim().split("\n")[0]!, x.status); }
};
export const gitOut = (cwd: string, args: string[], code = "GIT_ERROR") => gitRun("utf8", cwd, args, code);
export const fail = (code: string, e: unknown) => ({ exitCode: 1, output: `FAIL observed: ${JSON.stringify({ ok: false, code: e instanceof GateError ? e.code : code, detail: cleanDetail((e as Error)?.message ?? String(e)) })}` });

const MR_ALLOWED = new Set(["fanOut", "fanout", "crossPackageEdges", "coChangeExpected", "cochangeExpected", "coChangeMissing", "cochangeMissing", "branchDelta", "concurrencyPrimitives", "concurrencyDelta", "actorId", "sinks", "parseError", "unsupportedLanguage", "truncatedFiles", "ignoredFiles"]);
/** Every trust anchor is derived from git/clock inside the CLI; a caller naming any of these (at any depth) is rejected outright. */
const MR_FORBIDDEN = new Set(["policySource", "headSha", "policySha256", "nowMs", "history", "calibration", "currentContractTilesSha256", "approvalsMatchHeadSha", "prodLines", "elapsedMs", "prodLinesAdded", "prodLinesRemoved", "changedPaths", "filesChanged", "policy", "modulePrefix", "modulePrefixes", "maxMs", "testLinesChurn", "resolutionTier", "__proto__", "constructor", "prototype"]);
const hasForbiddenKey = (v: unknown): boolean => Array.isArray(v) ? v.some(hasForbiddenKey) : isPlainObj(v) ? Object.entries(v).some(([k, x]) => MR_FORBIDDEN.has(k) || hasForbiddenKey(x)) : false;
const MR_TEST_RE = /(^|\/)(tests?|__tests__)\/|\.(test|spec)\.[a-z]+$/i, MR_POLICY_DEFAULT = ".blueprint/workflows/auto-clear.json", MR_CAL_REL = ".blueprint/merge-risk-calibration.json";
const mrDir = (p: string) => p.toLowerCase().split("/").slice(0, -1).slice(0, 2).join("/") || ".";

/** Atomic O_EXCL lockfile next to the ledger: bounded 2s retry at 50ms, a lock older than 30s is never stolen (LEDGER_LOCK_STALE: operator intervenes); fails closed on contention. Release only removes a lock still holding our token. */
function acquireLedgerLock(ledger: string): () => void {
  const lock = `${ledger}.lock`, deadline = Date.now() + 2000, token = `${process.pid}:${randomUUID()}`;
  for (;;) {
    try {
      const fd = openSync(lock, "wx", 0o600);
      try { writeSync(fd, token); } finally { closeSync(fd); }
      return () => { try { if (readFileSync(lock, "utf8") === token) unlinkSync(lock); } catch { /* already gone */ } };
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw new GateError("LEDGER_LOCK_ERROR", cleanDetail((e as Error).message));
    }
    try { if (Date.now() - statSync(lock).mtimeMs > 30_000) throw new GateError("LEDGER_LOCK_STALE", "ledger lock is stale (>30s); operator intervention required"); } catch (e) { if (e instanceof GateError) throw e; continue; } // vanished: retry at once
    if (Date.now() >= deadline) throw new GateError("LEDGER_LOCK_CONTENTION", "ledger lock held by another run");
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50);
  }
}

/**
 * `merge-risk --repo DIR [--base REF=main] [--head SHA] [--input FILE|-] [--policy-path REL] [--ledger FILE] [--actor ID] [--approved-head-sha SHA] [--require-auto-clear]`.
 * Git-backed trust boundary: head, base, policy, calibration, tiles, diff, paths, sinks, prod lines, clock and history are all derived here;
 * `--input` may only add supplemental metrics, extra sinks and fail-closed flags.
 */
export function runMergeRisk(args: string[]): { exitCode: number; output: string } {
  const f: Record<string, string> = {}; let require = false;
  const usage2 = (m: string) => ({ exitCode: 2, output: `FAIL observed: ${m}` });
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (["--input", "--repo", "--base", "--head", "--policy-path", "--ledger", "--actor", "--approved-head-sha"].includes(a)) { const v = args[++i]; if (!v || (v !== "-" && v.startsWith("-"))) return usage2(`${a} requires a value`); f[a] = v; }
    else if (a === "--require-auto-clear") require = true;
    else return usage2(`unknown flag: ${cleanDetail(a)}`);
  }
  if (!f["--repo"]) return usage2("merge-risk requires --repo DIR");
  const baseRef = f["--base"] ?? "main", polRel = (f["--policy-path"] ?? MR_POLICY_DEFAULT).replace(/\\/g, "/");
  if (!/^(?:[0-9a-f]{40}|[\w.\/+@-]+)$/i.test(baseRef) || baseRef.startsWith("-") || baseRef.includes("..")) return usage2("invalid --base");
  if (f["--actor"] !== undefined && (f["--actor"].length > 200 || /[\0\r\n]/.test(f["--actor"]))) return usage2("invalid --actor");
  if (!polRel.startsWith(".blueprint/workflows/") || polRel.split("/").some((s) => s === "" || s === "." || s === "..") || polRel.includes("\0")) return usage2("POLICY_PATH_OUTSIDE_WORKFLOWS");
  if (f["--approved-head-sha"] && !/^[0-9a-f]{40}$/i.test(f["--approved-head-sha"])) return usage2("--approved-head-sha must be 40 hex");
  let sup: Record<string, unknown> = {};
  try {
    if (f["--input"]) {
      const j = readBoundedJson(f["--input"], MAX_MERGE_RISK_INPUT_BYTES);
      if (!isPlainObj(j)) return usage2("merge-risk input must be a JSON object of supplemental metrics");
      if (hasForbiddenKey(j)) return usage2("CALLER_ANCHOR_OVERRIDE_FORBIDDEN");
      const bad = Object.keys(j).filter((k) => !MR_ALLOWED.has(k));
      if (bad.length) return usage2(`UNKNOWN_INPUT_KEY ${cleanDetail(bad[0]!)}`);
      if (j.actorId !== undefined && typeof j.actorId !== "string") return usage2("actorId must be a string");
      sup = j;
    }
  } catch (e) { return usage2(cleanDetail((e as Error)?.message ?? String(e))); }
  try {
    const repo = realpathSync(gitOut(resolve(f["--repo"]), ["rev-parse", "--show-toplevel"]).trim()); // normalized to the git toplevel so subdir/alias spellings cannot dodge the ledger/runner-in-repo checks
    const rv = (r: string) => gitOut(repo, ["rev-parse", "--verify", "--end-of-options", `${r}^{commit}`]).trim();
    // bare branch names resolve under refs/heads then refs/remotes/origin only: a spoofed tag (refs/tags/main) can never shadow the branch
    const resolveBase = (): string => {
      if (/^[0-9a-f]{40}$/i.test(baseRef) || baseRef.startsWith("refs/")) return rv(baseRef);
      for (const r of [`refs/heads/${baseRef}`, `refs/remotes/origin/${baseRef}`]) { try { return rv(r); } catch { /* try next */ } }
      throw new GateError("BASE_UNRESOLVABLE", `cannot resolve --base ${baseRef} as a branch`);
    };
    const headSha = rv("HEAD"), baseSha = resolveBase();
    if (f["--head"] && f["--head"].toLowerCase() !== headSha) throw new GateError("HEAD_MISMATCH", "--head does not match repo HEAD");
    if (baseSha === headSha) throw new GateError("BASE_EQUALS_HEAD", "base and head are the same commit");
    try { gitOut(repo, ["merge-base", "--is-ancestor", baseSha, headSha]); } catch { throw new GateError("BASE_NOT_ANCESTOR", "base is not an ancestor of head"); }
    const blob = (rel: string, max: number) => {
      let size = NaN; try { size = Number(gitOut(repo, ["cat-file", "-s", `${baseSha}:${rel}`]).trim()); } catch { return { buf: null, big: false }; }
      if (!Number.isInteger(size) || size > max) return { buf: null, big: true };
      return { buf: gitRun("buffer", repo, ["show", `${baseSha}:${rel}`]), big: false };
    };
    const extra: string[] = [];
    // ledger must live outside --repo (a head commit could otherwise rewrite the rolling-cap history)
    const ledger = f["--ledger"] ? resolve(f["--ledger"]) : "";
    if (ledger) {
      let cur = ledger; const tail: string[] = [];
      for (;;) { try { cur = realpathSync(cur); break; } catch { const up = dirname(cur); if (up === cur) break; tail.unshift(basename(cur)); cur = up; } }
      const real = join(cur, ...tail);
      if (real === repo || inRoot(repo, real)) throw new GateError("LEDGER_INSIDE_REPO_FORBIDDEN", "--ledger must resolve outside --repo");
    }
    // runner provenance: every file this process is running must equal its base blob (when the base has it); otherwise the head could have rewritten the gate
    const RUNNER_ROOT = resolve(HERE, "../../..");
    // the gate must run from a base checkout (bin/check-merge-risk), never from inside the PR checkout whose modules it would import
    if (require) { const realRunner = realpathSync(RUNNER_ROOT); if (realRunner === repo || inRoot(repo, realRunner)) extra.push("RUNNER_IN_HEAD_CHECKOUT"); }
    for (const rel of RUNNER_FILES) {
      let inBase = true; try { gitOut(repo, ["cat-file", "-e", `${baseSha}:${rel}`]); } catch { inBase = false; }
      if (!inBase) continue;
      let same = false; try { same = readFileSync(join(RUNNER_ROOT, rel)).equals(gitRun("buffer", repo, ["show", `${baseSha}:${rel}`])); } catch { /* unreadable or oversized: untrusted */ }
      if (!same) { extra.push("RUNNER_HEAD_UNTRUSTED"); break; }
    }
    // policy: strictly the base-ref blob
    const pb = blob(polRel, MAX_POLICY_BYTES);
    const parsed = pb.buf ? parseBasePinnedWorkflowPolicy(pb.buf.toString("utf8")) : null;
    if (pb.big) extra.push("POLICY_TOO_LARGE"); if (parsed && !parsed.ok) extra.push(parsed.code);
    const nowMs = Date.now();
    // calibration + tiles: strictly base-ref blobs
    let calibration: AutoClearOpts["calibration"] = null;
    const cb = blob(MR_CAL_REL, MAX_POLICY_BYTES);
    if (cb.buf) {
      try {
        const c = JSON.parse(cb.buf.toString("utf8")) as Record<string, unknown>, t = typeof c?.generatedAt === "string" ? Date.parse(c.generatedAt) : NaN;
        if (isPlainObj(c) && c.schema === "bp-merge-risk-calibration/1.0" && typeof c.p5Cutoff === "number" && Number.isFinite(t) && typeof c.contractTilesSha256 === "string") calibration = { p5Cutoff: c.p5Cutoff, ageDays: (nowMs - t) / 86_400_000, contractTilesSha256: c.contractTilesSha256 };
      } catch { /* malformed -> CALIBRATION_MISSING */ }
    }
    const tb = blob(PACKS_REL, 8 * 1024 * 1024), tiles = tb.buf ? sha256Hex(tb.buf) : "";
    if (!tb.buf) extra.push("CONTRACT_TILES_UNREADABLE");
    // diff: strictly base...head
    const range = `${baseSha}...${headSha}`, paths: string[] = [];
    let added = 0, removed = 0, testChurn = 0, binary = 0;
    for (const rec of gitOut(repo, ["diff", "--numstat", "--no-color", "-z", "--no-renames", "--no-ext-diff", "--no-textconv", range]).split("\0")) {
      if (!rec) continue;
      const m = /^(\d+|-)\t(\d+|-)\t([\s\S]+)$/.exec(rec);
      if (!m || m[3]!.includes("\0")) throw new GateError("DIFF_PARSE_ERROR", "unparseable numstat record");
      paths.push(m[3]!);
      if (m[1] === "-") binary++;
      const a = Number(m[1]) || 0, r = Number(m[2]) || 0;
      if (MR_TEST_RE.test(m[3]!)) testChurn += a + r; else { added += a; removed += r; }
    }
    // symlink (120000) and gitlink/submodule (160000) on either side: content is not reviewable as text -> fail closed
    const rawRec = gitOut(repo, ["diff", "--raw", "--no-color", "--ignore-submodules=none", "-z", "--no-renames", "--no-ext-diff", "--no-textconv", range]).split("\0").filter(Boolean);
    for (let k = 0; k + 1 < rawRec.length; k += 2) if (rawRec[k]!.slice(1).split(" ").slice(0, 2).some((m) => m === "120000" || m === "160000")) { extra.push("SPECIAL_MODE_CHANGE"); break; }
    const lines: string[] = []; let inHeader = false;
    for (const l of gitOut(repo, ["diff", "--unified=0", "--no-color", "--no-renames", "--no-ext-diff", "--no-textconv", range]).split("\n")) {
      if (l.startsWith("diff --git ")) inHeader = true; else if (l.startsWith("@@")) { inHeader = false; lines.push(l.replace(/^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@/, "")); } // hunk header carries the enclosing function name
      else if (!inHeader && (l[0] === "+" || l[0] === "-")) lines.push(l.slice(1));
    }
    const t0 = performance.now();
    const sinks = [...new Set([...detectSinks(paths, lines), ...(Array.isArray(sup.sinks) ? sup.sinks as SemanticSink[] : sup.sinks === undefined ? [] : ["INVALID" as SemanticSink])])];
    const pick = (a: string, b: string) => sup[a] ?? sup[b] ?? 0, addN = (v: unknown, k: number) => v === undefined ? k : typeof v === "number" ? v + k : v;
    const risk = {
      fanOut: pick("fanOut", "fanout"), crossPackageEdges: pick("crossPackageEdges", "crossPackageEdges"), resolutionTier: "L0_LEXICAL", coChangeExpected: pick("coChangeExpected", "cochangeExpected"), coChangeMissing: pick("coChangeMissing", "cochangeMissing"),
      branchDelta: pick("branchDelta", "branchDelta"), controlFlowDelta: 0, concurrencyPrimitives: pick("concurrencyPrimitives", "concurrencyDelta"), filesChanged: paths.length, prodLinesAdded: added, prodLinesRemoved: removed, testLinesChurn: testChurn,
      sinks, changedPaths: paths, parseError: sup.parseError, unsupportedLanguage: sup.unsupportedLanguage, truncatedFiles: sup.truncatedFiles, ignoredFiles: addN(sup.ignoredFiles, binary), elapsedMs: 0,
    } as unknown as MergeRiskInput;
    risk.elapsedMs = performance.now() - t0;
    const score = scoreMergeRisk(risk), prodLines = added + removed;
    // ledger: flat append-only JSONL; unreadable lines fail closed. Read -> evaluate -> append is one critical section under an O_EXCL lockfile (only when recording)
    const release = require && ledger ? acquireLedgerLock(ledger) : null;
    let decision: ReturnType<typeof evaluateAutoClearFastLane>, actorIds: string[];
    try {
    let history: (AutoClearRecord | null)[] = [];
    if (!ledger) extra.push("LEDGER_REQUIRED");
    else if (existsSync(ledger)) {
      const st = lstatSync(ledger);
      if (st.isSymbolicLink() || !st.isFile() || st.size > 4 * 1024 * 1024) history = [null];
      else history = readFileSync(ledger, "utf8").split("\n").filter(Boolean).map((l) => { try { const v = JSON.parse(l); return isPlainObj(v) ? v as unknown as AutoClearRecord : null; } catch { return null; } });
    }
    const seen = history.some((h) => h?.headSha === headSha);
    history = history.filter((h) => h?.headSha !== headSha);
    // every author AND committer identity across base..head, plus caller-supplied ids (caller may add, never remove)
    const idents = gitOut(repo, ["log", "--format=%ae%n%ce", `${baseSha}..${headSha}`]).split("\n").map(normActor).filter(Boolean);
    actorIds = [...new Set([...idents, ...(typeof sup.actorId === "string" && sup.actorId.trim() ? [normActor(sup.actorId)] : []), ...(f["--actor"]?.trim() ? [normActor(f["--actor"])] : [])])];
    if (!actorIds.length) actorIds = ["unknown-author"];
    if (actorIds.length > 16) { extra.push("ACTOR_SET_TOO_LARGE"); actorIds = actorIds.slice(0, 16); }
    decision = evaluateAutoClearFastLane({
      score, changedPaths: paths, policySource: "base_ref", policy: parsed?.ok ? parsed.policy : null, policySha256: pb.buf ? sha256Hex(pb.buf) : "", headSha,
      approvalsMatchHeadSha: f["--approved-head-sha"]?.toLowerCase() === headSha, calibration, currentContractTilesSha256: tiles,
      actorIds, modulePrefixes: [...new Set(paths.map(mrDir))], prodLines, nowMs, history,
    });
    if (extra.length) Object.assign(decision, { autoClearEligible: false, records: [], reasons: [...new Set([...decision.reasons, ...extra])] });
    if (decision.autoClearEligible && !seen && require) {
      try { appendFileSync(ledger, decision.records.map((r) => JSON.stringify(r)).join("\n") + "\n", { flag: "a" }); }
      catch { Object.assign(decision, { autoClearEligible: false, records: [], reasons: ["LEDGER_WRITE_FAILED"] }); }
    }
    } finally { release?.(); }
    const gear = maxGear(selectSpeedGear(paths), score.gear), closed = score.verdict !== "SCORED" || (require && !decision.autoClearEligible);
    return { exitCode: closed ? 1 : 0, output: JSON.stringify({ verdict: closed ? "FAIL_CLOSED_INELIGIBLE" : "SCORED", gear, score, decision, anchors: { baseSha, headSha, policySource: "base_ref", policyPath: polRel, policySha256: pb.buf ? sha256Hex(pb.buf) : "", currentContractTilesSha256: tiles, actorIds, modulePrefixes: [...new Set(paths.map(mrDir))], prodLines } }) };
  } catch (e) { return fail("MERGE_RISK_ERROR", e); }
}

if (import.meta.main) {
  const r = runMergeRisk(process.argv.slice(2));
  console.log(r.output);
  process.exit(r.exitCode);
}
