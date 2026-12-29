/**
 * S25 Clean-Sheet Verifying-Trace Memo Kernel + 3-Valued SQL Verdict View (P1 + P4).
 *
 * Implements:
 * - S25-01: Content-addressed verifying-trace memoization with early cutoff
 * - S25-02: Negative dependencies (records probed-and-absent paths along include search order)
 * - S25-03: Output-hash retraction table checked on EVERY cache hit (blocks revert resurrection)
 * - S25-04: Rule code + compiler + argv + env closure baked into every node key
 * - S25-06: 3-valued relational verdict view (`FRESH | STALE | UNKNOWN | RETRACTED`)
 *
 * Zero external dependencies (`bun:sqlite` + `node:crypto` stdlib only).
 */
import { Database } from "bun:sqlite";
import { createHash } from "node:crypto";

const sha256 = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");

export type DepRecord =
  | readonly ["file", string, string] // [kind, path, hash | "ABSENT"]
  | readonly ["probe_absent", string, string] // negative dep: earlier search path absent -> "ABSENT"
  | readonly ["rule", string, string, string] // [kind, ruleId, key, outputHash]
  | readonly ["env", string, string]; // [kind, key, hash]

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
  /** Hash of the rule implementation + checker version (S25-04). */
  code_digest: string;
  fn: (key: string, ctx: MemoContext) => string | null;
}

export interface MemoContext {
  readFile(path: string): string | null;
  /** Resolves header across ordered includeDirs, recording ABSENT negative deps for earlier misses (S25-02). */
  resolveInclude(header: string, includeDirs: readonly string[]): { resolvedPath: string; content: string } | null;
  readEnv(name: string): string;
  evalRule(ruleName: string, key: string): { state: MemoVerdictState; value: string | null; output_hash: string | null };
}

export class VerifyingMemoKernel {
  private readonly db: Database;
  private readonly rules = new Map<string, MemoRule>();
  private readonly files = new Map<string, string>();
  private readonly env = new Map<string, string>();

  constructor() {
    this.db = new Database(":memory:");
    this.db.run(`
      CREATE TABLE trace (
        node TEXT NOT NULL,
        deps_json TEXT NOT NULL,
        out_hash TEXT,
        out_val TEXT,
        state TEXT NOT NULL CHECK (state IN ('FRESH','UNKNOWN')),
        PRIMARY KEY (node, deps_json)
      );
      CREATE TABLE retracted_outputs (
        out_hash TEXT PRIMARY KEY,
        reason TEXT NOT NULL
      );
      CREATE TABLE rel_edge (
        src TEXT NOT NULL,
        dst TEXT NOT NULL,
        pinned TEXT NOT NULL,
        PRIMARY KEY (src, dst)
      );
      CREATE TABLE rel_current (
        id TEXT PRIMARY KEY,
        hash TEXT
      );
      CREATE TABLE rel_retracted (
        id TEXT PRIMARY KEY
      );
      CREATE VIEW rel_verdict AS
      WITH RECURSIVE taint(id, why, root) AS (
        SELECT id, 'RETRACTED', id FROM rel_retracted
        UNION
        SELECT e.src, CASE WHEN c.hash IS NULL THEN 'UNKNOWN' ELSE 'STALE' END, e.dst
          FROM rel_edge e LEFT JOIN rel_current c ON c.id = e.dst
         WHERE c.hash IS NOT e.pinned
        UNION
        SELECT e.src, t.why, t.root FROM rel_edge e JOIN taint t ON e.dst = t.id
      )
      SELECT id, why, root FROM taint;
    `);
  }

  close(): void {
    this.db.close();
  }

  registerRule(name: string, rule: MemoRule): void {
    this.rules.set(name, rule);
  }

  setFile(path: string, content: string | null): void {
    if (content === null) this.files.delete(path);
    else this.files.set(path, content);
  }

  setEnv(name: string, value: string): void {
    this.env.set(name, value);
  }

  /** S25-03: Retract an output by content hash so reverting code NEVER silently resurrects a bad claim. */
  retractOutputHash(outHash: string, reason: string): void {
    this.db.run("INSERT OR REPLACE INTO retracted_outputs VALUES (?, ?)", [outHash, reason]);
  }

  /** S25-06: 3-valued relational verdict query over explicit dependency facts. */
  evaluateRelationalVerdict(
    edges: ReadonlyArray<{ src: string; dst: string; pinned: string }>,
    current: Readonly<Record<string, string | null>>,
    retractedIds: ReadonlyArray<string>,
  ): Array<{ id: string; why: string; root: string }> {
    this.db.run("DELETE FROM rel_edge; DELETE FROM rel_current; DELETE FROM rel_retracted;");
    for (const e of edges) this.db.run("INSERT INTO rel_edge VALUES (?, ?, ?)", [e.src, e.dst, e.pinned]);
    for (const [id, h] of Object.entries(current)) {
      if (h !== null) this.db.run("INSERT INTO rel_current VALUES (?, ?)", [id, h]);
    }
    for (const id of retractedIds) this.db.run("INSERT OR IGNORE INTO rel_retracted VALUES (?)", [id]);
    return this.db.query("SELECT id, why, root FROM rel_verdict ORDER BY id, why, root").all() as Array<{
      id: string;
      why: string;
      root: string;
    }>;
  }

  private fileDigest(path: string): string {
    const content = this.files.get(path);
    return content === undefined ? "ABSENT" : sha256("F\0" + content);
  }

  private envDigest(name: string): string {
    return sha256("E\0" + (this.env.get(name) ?? ""));
  }

  private isRetracted(outHash: string | null): boolean {
    if (!outHash) return false;
    return this.db.query("SELECT 1 FROM retracted_outputs WHERE out_hash = ?").get(outHash) !== null;
  }

  evaluate(ruleName: string, key: string): MemoResult {
    const recomputed: string[] = [];
    const stack = new Set<string>();
    const memo = new Map<string, MemoResult>();

    const run = (rName: string, k: string): MemoResult => {
      const rule = this.rules.get(rName);
      if (!rule) {
        return { node: `${rName}:${k}`, state: "UNKNOWN", value: null, output_hash: null, cache_hit: false, recomputed_rules: recomputed, reason: "RULE_MISSING" };
      }
      const node = `${rName}@${rule.code_digest}:${k}`;
      const hit = memo.get(node);
      if (hit) return hit;
      if (stack.has(node)) throw new Error(`MEMO_CYCLE: ${node}`);
      stack.add(node);

      // Try verifying existing trace entries against LIVE inputs (including negative ABSENT deps!).
      const rows = this.db
        .query("SELECT deps_json, out_hash, out_val, state FROM trace WHERE node = ?")
        .all(node) as Array<{ deps_json: string; out_hash: string | null; out_val: string | null; state: "FRESH" | "UNKNOWN" }>;

      let resolved: MemoResult | undefined;
      outer: for (const row of rows) {
        const deps = JSON.parse(row.deps_json) as DepRecord[];
        for (const dep of deps) {
          if (dep[0] === "file" || dep[0] === "probe_absent") {
            if (this.fileDigest(dep[1]) !== dep[2]) continue outer;
          } else if (dep[0] === "env") {
            if (this.envDigest(dep[1]) !== dep[2]) continue outer;
          } else if (dep[0] === "rule") {
            const sub = run(dep[1], dep[2]);
            if (sub.state === "RETRACTED") {
              resolved = { node, state: "RETRACTED", value: null, output_hash: null, cache_hit: false, recomputed_rules: recomputed, reason: `ANCESTOR_RETRACTED:${dep[1]}` };
              break outer;
            }
            if (sub.state === "UNKNOWN") {
              resolved = { node, state: "UNKNOWN", value: null, output_hash: null, cache_hit: false, recomputed_rules: recomputed, reason: `ANCESTOR_UNKNOWN:${dep[1]}` };
              break outer;
            }
            if (sub.output_hash !== dep[3]) continue outer;
          }
        }
        // Trace matched! Check S25-03 retraction table BEFORE returning cached output!
        if (this.isRetracted(row.out_hash)) {
          resolved = { node, state: "RETRACTED", value: null, output_hash: row.out_hash, cache_hit: true, recomputed_rules: recomputed, reason: "OUTPUT_HASH_RETRACTED" };
        } else {
          resolved = { node, state: row.state, value: row.out_val, output_hash: row.out_hash, cache_hit: true, recomputed_rules: recomputed, reason: "TRACE_VERIFIED_HIT" };
        }
        break;
      }

      if (!resolved) {
        const recorded: DepRecord[] = [];
        let depState: MemoVerdictState = "FRESH";
        let depReason = "COMPUTED";
        recomputed.push(rName);

        const ctx: MemoContext = {
          readFile: (path) => {
            recorded.push(["file", path, this.fileDigest(path)]);
            return this.files.get(path) ?? null;
          },
          resolveInclude: (header, includeDirs) => {
            for (const dir of includeDirs) {
              const candidate = `${dir}/${header}`;
              const digest = this.fileDigest(candidate);
              if (digest === "ABSENT") {
                recorded.push(["probe_absent", candidate, "ABSENT"]);
                continue;
              }
              recorded.push(["file", candidate, digest]);
              return { resolvedPath: candidate, content: this.files.get(candidate)! };
            }
            return null;
          },
          readEnv: (name) => {
            recorded.push(["env", name, this.envDigest(name)]);
            return this.env.get(name) ?? "";
          },
          evalRule: (subRule, subKey) => {
            const sub = run(subRule, subKey);
            if (sub.state === "RETRACTED") {
              depState = "RETRACTED";
              depReason = `ANCESTOR_RETRACTED:${subRule}`;
            } else if (sub.state === "UNKNOWN" && depState !== "RETRACTED") {
              depState = "UNKNOWN";
              depReason = `ANCESTOR_UNKNOWN:${subRule}`;
            }
            recorded.push(["rule", subRule, subKey, sub.output_hash ?? "NONE"]);
            return { state: sub.state, value: sub.value, output_hash: sub.output_hash };
          },
        };

        const outVal = rule.fn(key, ctx);
        if (depState === "RETRACTED") {
          resolved = { node, state: "RETRACTED", value: null, output_hash: null, cache_hit: false, recomputed_rules: recomputed, reason: depReason };
        } else if (depState === "UNKNOWN" || outVal === null) {
          this.db.run("INSERT OR REPLACE INTO trace VALUES (?, ?, NULL, NULL, 'UNKNOWN')", [node, JSON.stringify(recorded)]);
          resolved = { node, state: "UNKNOWN", value: null, output_hash: null, cache_hit: false, recomputed_rules: recomputed, reason: outVal === null ? "EXTRACTOR_OUTPUT_ABSENT" : depReason };
        } else {
          const outHash = sha256(`${node}\0${outVal}`);
          if (this.isRetracted(outHash)) {
            resolved = { node, state: "RETRACTED", value: null, output_hash: outHash, cache_hit: false, recomputed_rules: recomputed, reason: "OUTPUT_HASH_RETRACTED" };
          } else {
            this.db.run("INSERT OR REPLACE INTO trace VALUES (?, ?, ?, ?, 'FRESH')", [node, JSON.stringify(recorded), outHash, outVal]);
            resolved = { node, state: "FRESH", value: outVal, output_hash: outHash, cache_hit: false, recomputed_rules: recomputed, reason: "COMPUTED" };
          }
        }
      }

      stack.delete(node);
      memo.set(node, resolved);
      return resolved;
    };

    return run(ruleName, key);
  }
}
