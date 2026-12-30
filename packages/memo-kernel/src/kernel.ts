/**
 * S25 Verifying-Trace Memo Kernel + 3-Valued SQL Verdict View (S25-01..06, zero external deps).
 */
import { Database } from "bun:sqlite";
import { createHash } from "node:crypto";
import { canonicalJson, cmpCodeUnit } from "../../shared/src/canonical.ts";
import { spawnIsolatedGroup } from "../../shared/src/proc.ts";

const sha256 = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");

export type DepRecord =
  | readonly ["file", string, string]
  | readonly ["probe_absent", string, string]
  | readonly ["rule", string, string, string]
  | readonly ["env", string, string];

export type MemoVerdictState = "FRESH" | "STALE" | "UNKNOWN" | "RETRACTED";

export interface MemoResult {
  node: string;
  state: MemoVerdictState;
  value: string | null;
  output_hash: string | null;
  cache_hit: boolean;
  recomputed_rules: string[];
  reason: string;
}

export interface MemoRule {
  code_digest: string;
  fn: (key: string, ctx: MemoContext) => string | null;
}

export interface MemoContext {
  readFile(path: string): string | null;
  resolveInclude(header: string, includeDirs: readonly string[]): { resolvedPath: string; content: string } | null;
  readEnv(name: string): string;
  evalRule(ruleName: string, key: string): { state: MemoVerdictState; value: string | null; output_hash: string | null };
}

export class VerifyingMemoKernel {
  private readonly db: Database;
  private readonly rules = new Map<string, MemoRule>();
  private readonly files = new Map<string, string>();
  private readonly env = new Map<string, string>();
  readonly dbPath: string;

  constructor(dbPath = ":memory:") {
    this.dbPath = dbPath;
    this.db = new Database(dbPath);
    this.db.run(`
      CREATE TABLE IF NOT EXISTS trace (
        node TEXT NOT NULL, deps_json TEXT NOT NULL, out_hash TEXT, out_val TEXT,
        state TEXT NOT NULL CHECK (state IN ('FRESH','UNKNOWN')), PRIMARY KEY (node, deps_json)
      );
      CREATE TABLE IF NOT EXISTS retracted_outputs (out_hash TEXT PRIMARY KEY, reason TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS rel_edge (src TEXT NOT NULL, dst TEXT NOT NULL, pinned TEXT NOT NULL, PRIMARY KEY (src, dst));
      CREATE TABLE IF NOT EXISTS rel_current (id TEXT PRIMARY KEY, hash TEXT);
      CREATE TABLE IF NOT EXISTS rel_retracted (id TEXT PRIMARY KEY);
      CREATE VIEW IF NOT EXISTS rel_verdict AS
      WITH RECURSIVE taint(id, why, root) AS (
        SELECT id, 'RETRACTED', id FROM rel_retracted
        UNION
        SELECT e.src, CASE WHEN c.hash IS NULL THEN 'UNKNOWN' ELSE 'STALE' END, e.dst
          FROM rel_edge e LEFT JOIN rel_current c ON c.id = e.dst WHERE c.hash IS NOT e.pinned
        UNION
        SELECT e.src, t.why, t.root FROM rel_edge e JOIN taint t ON e.dst = t.id
      )
      SELECT id, why, root FROM taint;
    `);
  }

  close(): void { this.db.close(); }
  registerRule(name: string, rule: MemoRule): void { this.rules.set(name, rule); }
  setFile(path: string, content: string | null): void { if (content === null) this.files.delete(path); else this.files.set(path, content); }
  setEnv(name: string, value: string): void { this.env.set(name, value); }
  retractOutputHash(outHash: string, reason: string): void { this.db.run("INSERT OR REPLACE INTO retracted_outputs VALUES (?, ?)", [outHash, reason]); }

  exportTraceEdges(): Array<{ src: string; dst: string; pinned: string }> {
    const rows = this.db.query("SELECT node, deps_json FROM trace ORDER BY node").all() as Array<{ node: string; deps_json: string }>;
    const seen = new Map<string, { src: string; dst: string; pinned: string }>();
    for (const r of rows) {
      for (const d of JSON.parse(r.deps_json) as DepRecord[]) {
        if (d[0] === "file" || d[0] === "probe_absent") seen.set(`${r.node}\0file:${d[1]}`, { src: r.node, dst: `file:${d[1]}`, pinned: d[2] });
        else if (d[0] === "rule") seen.set(`${r.node}\0rule:${d[1]}:${d[2]}`, { src: r.node, dst: `rule:${d[1]}:${d[2]}`, pinned: d[3] });
      }
    }
    return [...seen.values()];
  }

  evaluateRelationalVerdict(
    edges: ReadonlyArray<{ src: string; dst: string; pinned: string }>,
    current: Readonly<Record<string, string | null>>,
    retractedIds: ReadonlyArray<string>,
  ): Array<{ id: string; why: string; root: string }> {
    this.db.run("DELETE FROM rel_edge; DELETE FROM rel_current; DELETE FROM rel_retracted;");
    for (const e of edges) this.db.run("INSERT OR REPLACE INTO rel_edge VALUES (?, ?, ?)", [e.src, e.dst, e.pinned]);
    for (const [id, h] of Object.entries(current)) if (h !== null) this.db.run("INSERT OR REPLACE INTO rel_current VALUES (?, ?)", [id, h]);
    for (const id of retractedIds) this.db.run("INSERT OR IGNORE INTO rel_retracted VALUES (?)", [id]);
    return this.db.query("SELECT id, why, root FROM rel_verdict ORDER BY id, why, root").all() as Array<{ id: string; why: string; root: string }>;
  }

  private fileDigest(path: string): string { const c = this.files.get(path); return c === undefined ? "ABSENT" : sha256("F\0" + c); }
  private envDigest(name: string): string { return sha256("E\0" + (this.env.get(name) ?? "")); }
  private globalEnvClosureHash(): string {
    const obj: Record<string, string> = {};
    for (const k of [...this.env.keys()].sort(cmpCodeUnit)) obj[k] = this.env.get(k)!;
    return sha256(canonicalJson(obj)).slice(0, 16);
  }
  private isRetracted(outHash: string | null): boolean { return Boolean(outHash) && this.db.query("SELECT 1 FROM retracted_outputs WHERE out_hash = ?").get(outHash!) !== null; }

  evaluate(ruleName: string, key: string): MemoResult {
    const recomputed: string[] = [], stack = new Set<string>(), memo = new Map<string, MemoResult>(), envHash = this.globalEnvClosureHash();
    const mk = (node: string, state: MemoVerdictState, value: string | null, output_hash: string | null, cache_hit: boolean, reason: string): MemoResult => ({
      node, state, value, output_hash, cache_hit, recomputed_rules: recomputed, reason,
    });

    const run = (rName: string, k: string): MemoResult => {
      const rule = this.rules.get(rName);
      if (!rule) return mk(`${rName}:${k}`, "UNKNOWN", null, null, false, "RULE_MISSING");
      const node = `${rName}@${rule.code_digest}@env:${envHash}:${k}`;
      const hit = memo.get(node);
      if (hit) return hit;
      if (stack.has(node)) return mk(node, "UNKNOWN", null, null, false, `MEMO_CYCLE:${node}`);
      stack.add(node);

      const rows = this.db.query("SELECT deps_json, out_hash, out_val, state FROM trace WHERE node = ?").all(node) as Array<{
        deps_json: string; out_hash: string | null; out_val: string | null; state: "FRESH" | "UNKNOWN";
      }>;

      let resolved: MemoResult | undefined;
      outer: for (const row of rows) {
        for (const dep of JSON.parse(row.deps_json) as DepRecord[]) {
          if (dep[0] === "file" || dep[0] === "probe_absent") { if (this.fileDigest(dep[1]) !== dep[2]) continue outer; }
          else if (dep[0] === "env") { if (this.envDigest(dep[1]) !== dep[2]) continue outer; }
          else {
            const sub = run(dep[1], dep[2]);
            if (sub.state === "RETRACTED") { resolved = mk(node, "RETRACTED", null, null, false, `ANCESTOR_RETRACTED:${dep[1]}`); break outer; }
            if ((sub.state === "UNKNOWN" ? "UNKNOWN" : (sub.output_hash ?? "UNKNOWN")) !== dep[3]) continue outer;
          }
        }
        resolved = this.isRetracted(row.out_hash)
          ? mk(node, "RETRACTED", null, row.out_hash, true, "OUTPUT_HASH_RETRACTED")
          : mk(node, row.state, row.out_val, row.out_hash, true, "TRACE_VERIFIED_HIT");
        break;
      }

      if (!resolved) {
        const recorded: DepRecord[] = [];
        let depState: MemoVerdictState = "FRESH", depReason = "COMPUTED";
        recomputed.push(rName);
        const ctx: MemoContext = {
          readFile: (path) => { recorded.push(["file", path, this.fileDigest(path)]); return this.files.get(path) ?? null; },
          resolveInclude: (header, includeDirs) => {
            for (const dir of includeDirs) {
              const candidate = `${dir}/${header}`, digest = this.fileDigest(candidate);
              if (digest === "ABSENT") { recorded.push(["probe_absent", candidate, "ABSENT"]); continue; }
              recorded.push(["file", candidate, digest]);
              return { resolvedPath: candidate, content: this.files.get(candidate)! };
            }
            return null;
          },
          readEnv: (name) => { recorded.push(["env", name, this.envDigest(name)]); return this.env.get(name) ?? ""; },
          evalRule: (subRule, subKey) => {
            const sub = run(subRule, subKey);
            if (sub.state === "RETRACTED") { depState = "RETRACTED"; depReason = `ANCESTOR_RETRACTED:${subRule}`; }
            else if (sub.state === "UNKNOWN" && depState !== "RETRACTED") { depState = "UNKNOWN"; depReason = sub.reason.startsWith("MEMO_CYCLE:") ? sub.reason : `ANCESTOR_UNKNOWN:${subRule}`; }
            recorded.push(["rule", subRule, subKey, sub.state === "UNKNOWN" ? "UNKNOWN" : (sub.output_hash ?? "UNKNOWN")]);
            return { state: sub.state, value: sub.value, output_hash: sub.output_hash };
          },
        };
        const outVal = rule.fn(key, ctx);
        if (depState === "RETRACTED") resolved = mk(node, "RETRACTED", null, null, false, depReason);
        else if (depState === "UNKNOWN" || outVal === null) {
          this.db.run("INSERT OR REPLACE INTO trace VALUES (?, ?, NULL, NULL, 'UNKNOWN')", [node, JSON.stringify(recorded)]);
          resolved = mk(node, "UNKNOWN", null, null, false, depState === "UNKNOWN" ? depReason : "EXTRACTOR_OUTPUT_ABSENT");
        } else {
          const outHash = sha256(`${node}\0${outVal}`);
          if (this.isRetracted(outHash)) resolved = mk(node, "RETRACTED", null, outHash, false, "OUTPUT_HASH_RETRACTED");
          else {
            this.db.run("INSERT OR REPLACE INTO trace VALUES (?, ?, ?, ?, 'FRESH')", [node, JSON.stringify(recorded), outHash, outVal]);
            resolved = mk(node, "FRESH", outVal, outHash, false, "COMPUTED");
          }
        }
      }
      stack.delete(node);
      memo.set(node, resolved);
      return resolved;
    };
    return run(ruleName, key);
  }

  /** Reverse-include BFS closure + Salsa early-cutoff plan over changed files. */
  planIncrementalClosure(
    changedFiles: ReadonlyArray<string>,
    includeEdges: ReadonlyArray<{ from: string; to: string }>,
    sigRuleName?: string,
  ): { impactedFiles: string[]; recomputed: string[]; earlyCutoff: string[] } {
    const rev = new Map<string, string[]>();
    for (const e of includeEdges) {
      let list = rev.get(e.to);
      if (!list) rev.set(e.to, (list = []));
      list.push(e.from);
    }
    const uniqueChanged = [...new Set(changedFiles)].sort(cmpCodeUnit);
    const propagateSeeds: string[] = [], earlyCutoff: string[] = [], recomputed: string[] = [];
    for (const f of uniqueChanged) {
      if (sigRuleName && this.rules.has(sigRuleName)) {
        const res = this.evaluate(sigRuleName, f);
        if (res.cache_hit && res.state === "FRESH") { earlyCutoff.push(f); continue; }
        recomputed.push(f);
      }
      propagateSeeds.push(f);
    }
    const visited = new Set<string>(uniqueChanged), queue = [...propagateSeeds];
    for (let head = 0; head < queue.length; head++) {
      for (const dep of rev.get(queue[head]!) ?? []) if (!visited.has(dep)) { visited.add(dep); queue.push(dep); }
    }
    return { impactedFiles: [...visited].sort(cmpCodeUnit), recomputed, earlyCutoff };
  }
}

const SAFE_GIT_REF = /^(?!-)[A-Za-z0-9._/^~@{}-]{1,128}$/;

export async function gitDiffChangedFiles(repoRoot: string, baseRef: string, headRef = "HEAD"): Promise<string[]> {
  if (!SAFE_GIT_REF.test(baseRef) || !SAFE_GIT_REF.test(headRef)) throw new Error("UNSAFE_GIT_REF");
  const r = await spawnIsolatedGroup(
    "git",
    ["--no-replace-objects", "-c", `safe.directory=${repoRoot}`, "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "diff.external=", "diff-tree", "--no-commit-id", "--name-only", "-r", "-z", baseRef, headRef, "--"],
    { cwd: repoRoot, timeoutMs: 15_000, maxOutputBytes: 16 * 1024 * 1024, env: { PATH: process.env.PATH ?? "/usr/bin:/bin", GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", GIT_TERMINAL_PROMPT: "0", LC_ALL: "C" } },
  );
  if (r.errorCode || r.timedOut || r.exitCode !== 0 || r.stdoutTruncated) {
    throw new Error(`GIT_DIFF_TREE_FAILED: ${(r.stderr || r.errorCode || "timeout").trim().slice(0, 200)}`);
  }
  return r.stdoutBuf.toString("utf8").split("\0").filter(Boolean).sort(cmpCodeUnit);
}
