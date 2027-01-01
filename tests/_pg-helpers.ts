import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { SQL } from "bun";
import type { FactNodeInput } from "../packages/fact-index/src/pg-fact-index.ts";
import type { IngestNodeInput } from "../packages/overlay/src/types.ts";

export const OVERLAY_URL = process.env.BP_TEST_OVERLAY_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_overlay";
export const FACT_URL = process.env.BP_TEST_FACT_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_fact_index";
export const ADMIN_URL = process.env.BP_TEST_ADMIN_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/postgres";
export const PG_CONTAINER = process.env.BP_TEST_PG_CONTAINER ?? "bp-forge-pg-test";
export const REPO_ROOT = resolve(import.meta.dir, "..");

export const uid = (p: string) => `${p}-${randomBytes(4).toString("hex")}`;
export const shaTag = (tag: string) => `sha256:${tag.replace(/[^0-9a-f]/g, "a").padEnd(64, "0").slice(0, 64)}`;
export const shaHex = (hex: string) => `sha256:${hex.repeat(64).slice(0, 64)}`;
export const mkSha = (seed: string) => `sha256:${Buffer.from(seed).toString("hex").replace(/[^0-9a-f]/g, "a").padEnd(64, "0").slice(0, 64)}`;

export const mkNode = (id: string, over: Partial<IngestNodeInput> = {}): IngestNodeInput => {
  const gitSha = over.git_commit_sha ?? "c1";
  return {
    logical_node_id: id, repo_id: "test-repo", git_commit_sha: gitSha, dep_closure_sha: `closure-${gitSha}`,
    ir_schema_version: "1.0.0", canonical_sha256: mkSha(`${id}:${gitSha}`), is_confirmed: true,
    source_time: "2026-12-29T12:00:00Z", deps: [], closure_complete: true, ...over,
  };
};

export const mkFactNode = (id: string, over: Partial<FactNodeInput> = {}): FactNodeInput => ({
  logical_node_id: id, file_path: `${id}.ts`, symbol_name: id, dep_closure_sha: "cl-1",
  ir_schema_version: "1.0.0", canonical_sha256: shaHex("a"), summary_text: id, handles: {}, ...over,
});

export async function resetOverlay(opts: { keepLedger?: boolean; applyMigs?: string[] } = {}): Promise<void> {
  const admin = new SQL({ url: OVERLAY_URL, max: 1 });
  try {
    for (const rel of opts.applyMigs ?? []) await admin.unsafe(readFileSync(resolve(REPO_ROOT, rel), "utf8"));
    const tbls = `${opts.keepLedger ? "" : "bp_ledger, "}bp_ops_job, decision_receipts, approval_pauses, verification_leases, bp_overlay_edges, bp_overlay_nodes, bp_overlay_events, provisional_holds, fetch_ticket_ledger, s1_claims`;
    await admin.unsafe(`TRUNCATE TABLE ${tbls} CASCADE`);
    await admin`UPDATE overlay_epoch SET logical_seq = 0, overlay_epoch_uuid = gen_random_uuid(), pg_timeline_id = (SELECT timeline_id FROM pg_control_checkpoint()), db_oid = (SELECT oid FROM pg_database WHERE datname = current_database()), updated_at = clock_timestamp() WHERE id = 1`;
  } finally { await admin.close(); }
}

export function mkTmpTracker(prefix: string) {
  const dirs: string[] = [];
  return {
    mkTmp: () => { const d = mkdtempSync(join(tmpdir(), prefix)); dirs.push(d); return d; },
    cleanup: () => { for (const d of dirs) rmSync(d, { recursive: true, force: true }); },
  };
}

export function gitCommitRepo(dir: string, files: Record<string, string>, msg = "init"): void {
  const sh = (a: string[]) => { const r = spawnSync("git", a, { cwd: dir, encoding: "utf8" }); if (r.status !== 0) throw new Error(`git ${a.join(" ")}: ${r.stderr}`); };
  sh(["init", "-q"]);
  for (const [rel, body] of Object.entries(files)) {
    const abs = join(dir, rel);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, body);
  }
  sh(["add", ...Object.keys(files)]);
  sh(["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", msg]);
}
