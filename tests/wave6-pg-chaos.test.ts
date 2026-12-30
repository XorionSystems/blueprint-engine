import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { SQL } from "bun";
import { PgFactIndex } from "../packages/fact-index/src/pg-fact-index.ts";
import { GovernanceLedger } from "../packages/governance/src/kernel.ts";
import { PgOverlayStore } from "../packages/overlay/src/pg-store.ts";
import { FACT_URL, OVERLAY_URL, PG_CONTAINER, REPO_ROOT, mkFactNode, mkNode as baseMkNode, mkSha, resetOverlay, uid } from "./_pg-helpers.ts";

const OVERLAY_PARSED = new URL(OVERLAY_URL);
const OVERLAY_HOST = (OVERLAY_PARSED.hostname || "127.0.0.1").replace(/^\[|\]$/g, "");
const OVERLAY_PORT = Number(OVERLAY_PARSED.port || 5432);
const OVERLAY_DB = decodeURIComponent(OVERLAY_PARSED.pathname.replace(/^\//, "")) || "bp_overlay";
const mkNode = (id: string, sha = "sha-1", deps: Array<{ to_node_id: string; precision: "COMPILER_EXACT" }> = [], repoId = "chaos-repo") =>
  baseMkNode(id, { repo_id: repoId, git_commit_sha: sha, dep_closure_sha: `closure-${sha}`, canonical_sha256: mkSha(`${id}:${sha}`), deps });

class StepBarrier {
  private readonly gates = new Map<string, { promise: Promise<void>; resolve: () => void }>();
  private gate(name: string) {
    let g = this.gates.get(name);
    if (!g) { let resolve!: () => void; g = { promise: new Promise<void>((r) => { resolve = r; }), resolve }; this.gates.set(name, g); }
    return g;
  }
  signal = (name: string) => this.gate(name).resolve();
  wait = (name: string) => this.gate(name).promise;
}
class PartyBarrier {
  private readonly counts = new Map<string, number>(); private readonly step = new StepBarrier();
  constructor(private readonly parties: number) {}
  async arrive(phase: string) { const n = (this.counts.get(phase) ?? 0) + 1; this.counts.set(phase, n); if (n >= this.parties) this.step.signal(phase); await this.step.wait(phase); }
}

const nextTick = () => new Promise<void>((r) => setImmediate(r));
async function waitForBackendLockWait(monitor: SQL, waiterPid: number, maxTicks = 5000): Promise<void> {
  for (let i = 0; i < maxTicks; i++) {
    const rows = (await monitor`SELECT wait_event_type FROM pg_stat_activity WHERE pid = ${waiterPid}`) as Array<{ wait_event_type: string | null }>;
    if (rows[0]?.wait_event_type === "Lock") return;
    await nextTick();
  }
  throw new Error(`TIMEOUT_WAITING_FOR_LOCK_CONTENTION: pid=${waiterPid}`);
}
const isSerializationErr = (err: unknown) => String(err).includes("40001") || String(err).toLowerCase().includes("could not serialize access");

interface PgWireProxy {
  port: number; url: string; armDropNextCommitAck: () => void; getCommitFaultCount: () => number;
  resetQueryCounts: () => void; getExecutedQueries: () => { total: number; nonTxControl: number; samples: string[] }; close: () => Promise<void>;
}
async function startPgWireProxy(targetHost: string, targetPort: number, dbName: string): Promise<PgWireProxy> {
  let dropNextCommitAck = false, commitFaultCount = 0, totalExec = 0, nonTxExec = 0;
  const querySamples: string[] = [], sockets = new Set<net.Socket>();
  const recordQ = (q: string) => { totalExec++; if (!/^(BEGIN|COMMIT|ROLLBACK|SET\s+TRANSACTION)\b/.test(q.toUpperCase())) { nonTxExec++; querySamples.push(q.slice(0, 120)); } };
  const splitNul = (b: Buffer) => { const i = b.indexOf(0); return i >= 0 ? [b.subarray(0, i), b.subarray(i + 1)] as const : [b, Buffer.alloc(0)] as const; };

  const server = net.createServer((client) => {
    const upstream = net.connect(targetPort, targetHost);
    sockets.add(client); sockets.add(upstream);
    let cBuf = Buffer.alloc(0), sBuf = Buffer.alloc(0), startupDone = false, currentBoundSql = "";
    const preparedSql = new Map<string, string>();

    client.on("data", (chunk: Buffer) => {
      cBuf = Buffer.concat([cBuf, chunk]);
      while (cBuf.length >= 4) {
        if (!startupDone) {
          const len = cBuf.readInt32BE(0); if (cBuf.length < len) break;
          const code = len >= 8 ? cBuf.readInt32BE(4) : 0; cBuf = cBuf.subarray(len);
          if (code !== 80877103) startupDone = true;
        } else {
          if (cBuf.length < 5) break;
          const type = String.fromCharCode(cBuf[0]!), len = cBuf.readInt32BE(1); if (cBuf.length < 1 + len) break;
          const body = cBuf.subarray(5, 1 + len); cBuf = cBuf.subarray(1 + len);
          if (type === "Q") recordQ(body.toString("utf8").replace(/\0+$/, "").trim());
          else if (type === "P") { const [s, r] = splitNul(body), [q] = splitNul(r); preparedSql.set(s.toString("utf8"), q.toString("utf8").trim()); }
          else if (type === "B") { const [, r] = splitNul(body), [s] = splitNul(r), name = s.toString("utf8"); currentBoundSql = preparedSql.get(name) ?? name; }
          else if (type === "E") recordQ(currentBoundSql);
        }
      }
      if (!upstream.destroyed) upstream.write(chunk);
    });

    upstream.on("data", (chunk: Buffer) => {
      sBuf = Buffer.concat([sBuf, chunk]);
      const toForward: Buffer[] = []; let dropped = false;
      while (sBuf.length >= 1) {
        if (!startupDone && sBuf.length === 1 && (sBuf[0] === 78 || sBuf[0] === 83)) { toForward.push(Buffer.from(sBuf.subarray(0, 1))); sBuf = sBuf.subarray(1); continue; }
        if (sBuf.length < 5) break;
        const type = String.fromCharCode(sBuf[0]!), len = sBuf.readInt32BE(1); if (sBuf.length < 1 + len) break;
        const frame = sBuf.subarray(0, 1 + len), body = sBuf.subarray(5, 1 + len); sBuf = sBuf.subarray(1 + len);
        if (dropNextCommitAck && type === "C" && body.toString("utf8").startsWith("COMMIT")) { dropNextCommitAck = false; commitFaultCount++; dropped = true; break; }
        toForward.push(Buffer.from(frame));
      }
      if (toForward.length > 0 && !client.destroyed) client.write(Buffer.concat(toForward));
      if (dropped) { client.destroy(); upstream.end(); }
    });
    const cleanup = () => { sockets.delete(client); sockets.delete(upstream); };
    client.on("error", () => upstream.destroy()); upstream.on("error", () => client.destroy());
    client.on("close", () => { upstream.end(); cleanup(); }); upstream.on("close", () => { client.end(); cleanup(); });
  });
  await new Promise<void>((res) => server.listen(0, "127.0.0.1", res));
  const port = (server.address() as net.AddressInfo).port, proxyUrl = new URL(OVERLAY_URL);
  proxyUrl.hostname = "127.0.0.1"; proxyUrl.port = String(port); proxyUrl.pathname = `/${encodeURIComponent(dbName)}`;
  return {
    port, url: proxyUrl.toString(),
    armDropNextCommitAck: () => { dropNextCommitAck = true; }, getCommitFaultCount: () => commitFaultCount,
    resetQueryCounts: () => { totalExec = 0; nonTxExec = 0; querySamples.length = 0; },
    getExecutedQueries: () => ({ total: totalExec, nonTxControl: nonTxExec, samples: [...querySamples] }),
    close: async () => { for (const s of sockets) s.destroy(); await new Promise<void>((res) => server.close(() => res())); },
  };
}

interface EphemeralPg { cid: string; port: number; urlFor: (db: string) => string; }
async function waitPgReady(cid: string, db: string, url: string, timeoutMs = 25_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (spawnSync("docker", ["exec", cid, "pg_isready", "-U", "bpforge", "-d", db], { encoding: "utf8" }).status === 0) {
      const probe = new SQL({ url, max: 1 });
      try { await probe`SELECT 1 AS ok`; await probe.close(); return; } catch { await probe.close().catch(() => {}); }
    }
    await nextTick();
  }
  throw new Error(`EPHEMERAL_PG_NOT_READY: cid=${cid} db=${db}`);
}
async function withEphemeralPg<T>(opts: { db: string; checksums?: boolean }, fn: (pg: EphemeralPg) => Promise<T>): Promise<T> {
  const args = ["run", "-d", "--rm", "--name", uid("bp-chaos-pg16"), "-e", "POSTGRES_USER=bpforge", "-e", "POSTGRES_PASSWORD=bpforge_test_only", "-e", `POSTGRES_DB=${opts.db}`, ...(opts.checksums ? ["-e", "POSTGRES_INITDB_ARGS=--data-checksums"] : []), "-p", "127.0.0.1:0:5432", "postgres:16-alpine"];
  const run = spawnSync("docker", args, { encoding: "utf8" });
  if (run.status !== 0) throw new Error(`DOCKER_RUN_FAILED: ${run.stderr || run.stdout}`);
  const cid = run.stdout.trim();
  try {
    const match = /:(\d+)/.exec(spawnSync("docker", ["port", cid, "5432"], { encoding: "utf8" }).stdout.trim());
    if (!match) throw new Error("DOCKER_PORT_PARSE_FAILED");
    const port = Number.parseInt(match[1]!, 10), urlFor = (db: string) => `postgres://bpforge:bpforge_test_only@127.0.0.1:${port}/${db}`;
    await waitPgReady(cid, opts.db, urlFor(opts.db));
    return await fn({ cid, port, urlFor });
  } finally { spawnSync("docker", ["rm", "-f", cid], { encoding: "utf8" }); }
}
async function applyMigrations(url: string, dir: "overlay" | "fact-index"): Promise<void> {
  const migDir = resolve(REPO_ROOT, "migrations", dir), sql = new SQL({ url, max: 1 });
  try { for (const f of readdirSync(migDir).filter((x) => x.endsWith(".sql")).sort()) await sql.unsafe(readFileSync(join(migDir, f), "utf8")); }
  finally { await sql.close(); }
}

describe("Wave 6 Lane 1 — Live PG16 Chaos, Barrier Interleaving, Failpoints, Restore Drill, Pool & EXPLAIN Gates", () => {
  let overlay: PgOverlayStore, factIdx: PgFactIndex, ledger: GovernanceLedger;
  beforeAll(async () => {
    await resetOverlay({ keepLedger: true, applyMigs: ["migrations/overlay/0004_engine_wiring.sql", "migrations/overlay/0005_hosted_hardening.sql"] });
    overlay = new PgOverlayStore({ connectionUrl: OVERLAY_URL }); factIdx = new PgFactIndex(FACT_URL); ledger = new GovernanceLedger(OVERLAY_URL);
  });
  afterAll(async () => { await overlay.close(); await factIdx.close(); await ledger.close(); });

  describe("A. Deterministic 2-Session Barrier Interleaving Enumerator (S14-05)", () => {
    for (const iso of ["READ COMMITTED", "REPEATABLE READ"] as const) {
      test(`[${iso}] A1: commitWithCrossPlaneCas vs retractError on shared ancestor produces 0 FRESH leaks across interleavings`, async () => {
        const root1 = uid("a1-r1"), child1 = uid("a1-c1");
        await overlay.ingestNode(mkNode(root1, "r1-sha"), "setup");
        const cur1 = await overlay.getCursor();
        const s1 = new SQL({ url: OVERLAY_URL, max: 1 }), s2 = new SQL({ url: OVERLAY_URL, max: 1 }), monitor = new SQL({ url: OVERLAY_URL, max: 1 });
        const retractSql = async (tx: SQL, id: string) => {
          const ep = (await tx`UPDATE overlay_epoch SET logical_seq = logical_seq + 1, updated_at = clock_timestamp() WHERE id = 1 RETURNING logical_seq`) as Array<{ logical_seq: string | number }>;
          await tx`UPDATE bp_overlay_nodes SET state = 'RETRACTED_NO_REPLACEMENT'::trust_state, retracted_output_sha256 = canonical_sha256, replaced_by_node_id = NULL, valid_to = clock_timestamp(), overlay_seq = ${Number(ep[0]!.logical_seq)} WHERE logical_node_id = ${id}`;
        };
        try {
          const party = new PartyBarrier(2), step = new StepBarrier(); let s2Outcome = "";
          const t1 = s1.begin(async (tx) => { await tx.unsafe(`SET TRANSACTION ISOLATION LEVEL ${iso}`); await tx`SELECT logical_seq FROM overlay_epoch WHERE id = 1`; await party.arrive("o1_snap"); await retractSql(tx, root1); step.signal("o1_s1_ready_commit"); });
          const t2 = (async () => {
            try { await s2.begin(async (tx) => { await tx.unsafe(`SET TRANSACTION ISOLATION LEVEL ${iso}`); await tx`SELECT logical_seq FROM overlay_epoch WHERE id = 1`; await party.arrive("o1_snap"); await step.wait("o1_s1_ready_commit"); const ep = (await tx`SELECT logical_seq FROM overlay_epoch WHERE id = 1 FOR UPDATE`) as Array<{ logical_seq: string | number }>; s2Outcome = Number(ep[0]!.logical_seq) !== cur1.logical_seq ? "CAS_CONFLICT" : "UNEXPECTED_CAS_PASS"; }); }
            catch (err) { if (isSerializationErr(err)) s2Outcome = "SERIALIZATION_40001"; else throw err; }
          })();
          await Promise.all([t1, t2]);
          expect(["CAS_CONFLICT", "SERIALIZATION_40001"]).toContain(s2Outcome);
          expect(await overlay.getEffectiveState(root1)).toBe("RETRACTED_NO_REPLACEMENT");
          expect(await overlay.getNode(child1)).toBeUndefined();

          const root2 = uid("a1-r2"), child2 = uid("a1-c2");
          await overlay.ingestNode(mkNode(root2, "r2-sha"), "setup");
          const cur2 = await overlay.getCursor(), step2 = new StepBarrier(), store2 = new PgOverlayStore({ connectionUrl: OVERLAY_URL });
          try {
            const s2Ded = new SQL({ url: OVERLAY_URL, max: 1 }), s2Pid = Number(((await s2Ded`SELECT pg_backend_pid() AS pid`) as Array<{ pid: number }>)[0]!.pid);
            const holder = s1.begin(async (tx) => { await tx.unsafe(`SET TRANSACTION ISOLATION LEVEL ${iso}`); await retractSql(tx, root2); step2.signal("s1_locks_held"); await waitForBackendLockWait(monitor, s2Pid); });
            const waiter = (async () => {
              await step2.wait("s1_locks_held");
              try { let code = "OK"; await s2Ded.begin(async (tx) => { await tx.unsafe(`SET TRANSACTION ISOLATION LEVEL ${iso}`); const ep = (await tx`SELECT logical_seq FROM overlay_epoch WHERE id = 1 FOR UPDATE`) as Array<{ logical_seq: string | number }>; code = Number(ep[0]!.logical_seq) !== cur2.logical_seq ? "CAS_CONFLICT" : "STALE_PASS"; }); return code; }
              catch (err) { if (isSerializationErr(err)) return "SERIALIZATION_40001"; throw err; }
            })();
            const [, waiterCode] = await Promise.all([holder, waiter]);
            await s2Ded.close();
            expect(["CAS_CONFLICT", "SERIALIZATION_40001"]).toContain(waiterCode);
            const casAfter = await store2.commitWithCrossPlaneCas({ expected_cursor: cur2, expected_dep_shas: { [root2]: "r2-sha" }, node: mkNode(child2, "c2-sha", [{ to_node_id: root2, precision: "COMPILER_EXACT" }]), actor_id: "s2" });
            expect(casAfter.ok).toBe(false); if (!casAfter.ok) expect(["CAS_CONFLICT", "DEP_INELIGIBLE"]).toContain(casAfter.code);

            const root3 = uid("a1-r3"), child3 = uid("a1-c3");
            await overlay.ingestNode(mkNode(root3, "r3-sha"), "setup");
            const cur3 = await overlay.getCursor(), party3 = new PartyBarrier(2), step3 = new StepBarrier();
            const tCasFirst = (async () => { await party3.arrive("o3_start"); expect((await store2.commitWithCrossPlaneCas({ expected_cursor: cur3, expected_dep_shas: { [root3]: "r3-sha" }, node: mkNode(child3, "c3-sha", [{ to_node_id: root3, precision: "COMPILER_EXACT" }]), actor_id: "s2-first" })).ok).toBe(true); step3.signal("o3_cas_committed"); })();
            const tRetractSecond = (async () => {
              let serialized = false;
              try { await s1.begin(async (tx) => { await tx.unsafe(`SET TRANSACTION ISOLATION LEVEL ${iso}`); await tx`SELECT logical_seq FROM overlay_epoch WHERE id = 1`; await party3.arrive("o3_start"); await step3.wait("o3_cas_committed"); await tx`UPDATE overlay_epoch SET logical_seq = logical_seq + 1 WHERE id = 1`; }); }
              catch (err) { if (isSerializationErr(err)) serialized = true; else throw err; }
              if (iso === "REPEATABLE READ") expect(serialized).toBe(true);
              expect(await overlay.retractError(root3, "s1-owner")).toContain(child3);
            })();
            await Promise.all([tCasFirst, tRetractSecond]);
            expect(await overlay.getEffectiveState(root3)).toBe("RETRACTED_NO_REPLACEMENT");
            expect(await overlay.getEffectiveState(child3)).toBe("TAINTED_PENDING_REVERIFY");
          } finally { await store2.close(); }
        } finally { await s1.close(); await s2.close(); await monitor.close(); }
      });

      test(`[${iso}] A2: retractError vs resolveApprovalPause never approves a retracted contract or leaves inconsistent pause`, async () => {
        const nodeId = uid("a2-node"), decId = uid("a2-dec"), n = await overlay.ingestNode(mkNode(nodeId, "ap-sha"), "setup");
        await overlay.createApprovalPause({ decision_id: decId, approved_ir_schema_version: "1.0.0", approved_contract_sha256: n.canonical_sha256, risk: "R2", non_omittable_risks: ["abi_break"], render_sha256: "render-a2", shown_order: ["sq", "opt1"], author_model_family: "gemini" });
        const s1 = new SQL({ url: OVERLAY_URL, max: 1 }), s2 = new SQL({ url: OVERLAY_URL, max: 1 }), monitor = new SQL({ url: OVERLAY_URL, max: 1 });
        try {
          const s2Pid = Number(((await s2`SELECT pg_backend_pid() AS pid`) as Array<{ pid: number }>)[0]!.pid), step = new StepBarrier();
          const tRetract = s1.begin(async (tx) => {
            await tx.unsafe(`SET TRANSACTION ISOLATION LEVEL ${iso}`);
            const ep = (await tx`UPDATE overlay_epoch SET logical_seq = logical_seq + 1, updated_at = clock_timestamp() WHERE id = 1 RETURNING logical_seq`) as Array<{ logical_seq: string | number }>;
            await tx`UPDATE bp_overlay_nodes SET state = 'RETRACTED_NO_REPLACEMENT'::trust_state, retracted_output_sha256 = canonical_sha256, replaced_by_node_id = NULL, valid_to = clock_timestamp(), overlay_seq = ${Number(ep[0]!.logical_seq)} WHERE logical_node_id = ${nodeId}`;
            await tx`UPDATE approval_pauses SET status = 'INVALIDATED_BY_TAINT', resolved_at = clock_timestamp() WHERE decision_id = ${decId} AND status = 'PENDING'`;
            step.signal("retract_locked"); await waitForBackendLockWait(monitor, s2Pid);
          });
          const tResolve = (async (): Promise<string> => {
            await step.wait("retract_locked");
            try { let res = "APPROVED_BUG"; await s2.begin(async (tx) => { await tx.unsafe(`SET TRANSACTION ISOLATION LEVEL ${iso}`); await tx`SELECT logical_seq FROM overlay_epoch WHERE id = 1 FOR UPDATE`; if ((await tx`SELECT decision_id FROM approval_pauses WHERE decision_id = ${decId} AND status = 'PENDING' FOR UPDATE`).length === 0) res = "APPROVAL_PAUSE_NOT_PENDING"; }); return res; }
            catch (err) { if (isSerializationErr(err)) return "SERIALIZATION_40001"; throw err; }
          })();
          const [, resolveOutcome] = await Promise.all([tRetract, tResolve]);
          expect(["APPROVAL_PAUSE_NOT_PENDING", "SERIALIZATION_40001"]).toContain(resolveOutcome);
          await expect(overlay.resolveApprovalPause({ decision_id: decId, reviewer_id: "carter", status: "APPROVED", shown_order: ["sq", "opt1"], chosen_option_id: "opt1", status_quo_baseline_ref: "sq", decision_context_snapshot_sha: "ctx-a2", critic_model_family: "claude", independent_family: true, render_sha256: "render-a2", worst_downside_ack: true })).rejects.toThrow("APPROVAL_PAUSE_NOT_PENDING");
          const pauseRows = (await monitor`SELECT status, resolved_at FROM approval_pauses WHERE decision_id = ${decId}`) as Array<{ status: string; resolved_at: unknown }>;
          expect(pauseRows[0]?.status).toBe("INVALIDATED_BY_TAINT"); expect(pauseRows[0]?.resolved_at).not.toBeNull();
          expect(((await monitor`SELECT count(*)::int AS c FROM decision_receipts WHERE decision_id = ${decId}`) as Array<{ c: number }>)[0]!.c).toBe(0);

          const nodeId2 = uid("a2-rev-node"), decId2 = uid("a2-rev-dec"), n2 = await overlay.ingestNode(mkNode(nodeId2, "ap-sha-2"), "setup");
          await overlay.createApprovalPause({ decision_id: decId2, approved_ir_schema_version: "1.0.0", approved_contract_sha256: n2.canonical_sha256, risk: "R2", non_omittable_risks: ["abi_break"], render_sha256: "render-a2-rev", shown_order: ["sq", "opt1"], author_model_family: "gemini" });
          const revStep = new StepBarrier(), revParty = new PartyBarrier(2);
          const tApp = (async () => { await revParty.arrive("rev_start"); expect((await overlay.resolveApprovalPause({ decision_id: decId2, reviewer_id: "carter", status: "APPROVED", shown_order: ["sq", "opt1"], chosen_option_id: "opt1", status_quo_baseline_ref: "sq", decision_context_snapshot_sha: "ctx-a2-rev", critic_model_family: "claude", independent_family: true, render_sha256: "render-a2-rev", worst_downside_ack: true })).pause_status).toBe("APPROVED"); revStep.signal("approved_first"); })();
          const tRet = (async () => {
            let saw40001 = false;
            try { await s1.begin(async (tx) => { await tx.unsafe(`SET TRANSACTION ISOLATION LEVEL ${iso}`); await tx`SELECT status FROM approval_pauses WHERE decision_id = ${decId2}`; await revParty.arrive("rev_start"); await revStep.wait("approved_first"); await tx`UPDATE approval_pauses SET status = 'INVALIDATED_BY_TAINT', resolved_at = clock_timestamp() WHERE status = 'PENDING' AND decision_id = ${decId2}`; }); }
            catch (err) { if (isSerializationErr(err)) saw40001 = true; else throw err; }
            if (iso === "REPEATABLE READ") expect(saw40001).toBe(true);
            await overlay.retractError(nodeId2, "sec-owner");
          })();
          await Promise.all([tApp, tRet]);
          expect(await overlay.getEffectiveState(nodeId2)).toBe("RETRACTED_NO_REPLACEMENT");
          await expect(overlay.createApprovalPause({ decision_id: uid("a2-post-retract"), approved_ir_schema_version: "1.0.0", approved_contract_sha256: n2.canonical_sha256, risk: "R2", non_omittable_risks: [], render_sha256: "render-post-retract", shown_order: ["sq", "opt1"], author_model_family: "gemini" })).rejects.toThrow("CONTRACT_INELIGIBLE");
        } finally { await s1.close(); await s2.close(); await monitor.close(); }
      });

      test(`[${iso}] A3: bp_ops_job FOR UPDATE SKIP LOCKED claimJob & attachLease concurrency yield 0 double-claims`, async () => {
        const clean = new SQL({ url: OVERLAY_URL, max: 1 });
        await clean`TRUNCATE TABLE bp_ops_job RESTART IDENTITY CASCADE`; await clean.close();
        const j1 = await ledger.enqueueJob({ kind: "verify", flight_key: uid("fk1"), input_hash: "h1", lane: 0 });
        const j2 = await ledger.enqueueJob({ kind: "verify", flight_key: uid("fk2"), input_hash: "h2", lane: 0 });
        const s1 = new SQL({ url: OVERLAY_URL, max: 1 }), s2 = new SQL({ url: OVERLAY_URL, max: 1 });
        const claimOneSql = (tx: SQL) => tx`UPDATE bp_ops_job SET state = 'leased', fence = nextval('bp_ops_fence_seq'), attempts = attempts + 1, lease_until = clock_timestamp() + interval '60 seconds' WHERE job_id = (SELECT c.job_id FROM bp_ops_job c WHERE c.state = 'ready' AND c.run_after <= clock_timestamp() AND NOT EXISTS (SELECT 1 FROM bp_ops_job l WHERE l.flight_key = c.flight_key AND l.state = 'leased') ORDER BY c.lane ASC, c.run_after ASC FOR UPDATE SKIP LOCKED LIMIT 1) RETURNING job_id, fence` as Promise<Array<{ job_id: string | number; fence: string | number }>>;
        try {
          const step = new StepBarrier(); let s1C = -1, s2C = -1, s1F = -1, s2F = -1;
          await Promise.all([
            s1.begin(async (tx) => { await tx.unsafe(`SET TRANSACTION ISOLATION LEVEL ${iso}`); const r = await claimOneSql(tx); s1C = Number(r[0]!.job_id); s1F = Number(r[0]!.fence); step.signal("s1_held"); await step.wait("s2_done"); }),
            s2.begin(async (tx) => { await tx.unsafe(`SET TRANSACTION ISOLATION LEVEL ${iso}`); await step.wait("s1_held"); const r = await claimOneSql(tx); s2C = Number(r[0]!.job_id); s2F = Number(r[0]!.fence); step.signal("s2_done"); }),
          ]);
          expect(new Set([s1C, s2C])).toEqual(new Set([j1, j2])); expect(s1C).not.toBe(s2C); expect(s1F).not.toBe(s2F);

          const j3 = await ledger.enqueueJob({ kind: "verify", flight_key: uid("fk3"), input_hash: "h3", lane: 0 }), stepSingle = new StepBarrier();
          let singleS1 = -1, singleS2Count = -1;
          await Promise.all([
            s1.begin(async (tx) => { await tx.unsafe(`SET TRANSACTION ISOLATION LEVEL ${iso}`); singleS1 = Number((await claimOneSql(tx))[0]!.job_id); stepSingle.signal("locked"); await stepSingle.wait("checked"); }),
            s2.begin(async (tx) => { await tx.unsafe(`SET TRANSACTION ISOLATION LEVEL ${iso}`); await stepSingle.wait("locked"); singleS2Count = (await claimOneSql(tx)).length; stepSingle.signal("checked"); }),
          ]);
          expect(singleS1).toBe(j3); expect(singleS2Count).toBe(0);

          const batchIds = new Set<number>();
          for (let i = 0; i < 4; i++) batchIds.add(await ledger.enqueueJob({ kind: "batch", flight_key: uid(`bfk-${i}`), input_hash: `bh-${i}`, lane: 1 }));
          const ledger2 = new GovernanceLedger(OVERLAY_URL);
          try {
            const p = new PartyBarrier(2);
            const drain = async (lg: GovernanceLedger) => { await p.arrive("drain_go"); const got: Array<{ job_id: number; fence: number }> = []; for (let k = 0; k < 5; k++) { const c = await lg.claimJob([1], 60); if (!c) break; got.push({ job_id: c.job_id, fence: c.fence }); } return got; };
            const allClaimed = [...(await Promise.all([drain(ledger), drain(ledger2)])).flat()];
            expect(allClaimed.length).toBe(4); expect(new Set(allClaimed.map((x) => x.job_id))).toEqual(batchIds); expect(new Set(allClaimed.map((x) => x.fence)).size).toBe(4);
          } finally { await ledger2.close(); }

          const leaseNodeId = uid("a3-lease"), ln = await overlay.ingestNode(mkNode(leaseNodeId, "lsha"), "setup");
          await overlay.attachLease(leaseNodeId, { level: "STATIC_VERIFIED", isolation: "MICROVM_ISOLATED", toolchain_sha: "tc-old", env_hw_profile_sha: "hw-1", dep_closure_sha: ln.dep_closure_sha, expires_at_iso: new Date(Date.now() - 10_000).toISOString() });
          expect(await overlay.getEffectiveState(leaseNodeId)).toBe("LEASE_EXPIRED_UNVERIFIED");
          const storeB = new PgOverlayStore({ connectionUrl: OVERLAY_URL });
          try {
            const lp = new PartyBarrier(2);
            const attach = async (st: PgOverlayStore, tc: string) => { await lp.arrive("attach_go"); return st.attachLease(leaseNodeId, { level: "ORACLE_VERIFIED", isolation: "MICROVM_ISOLATED", toolchain_sha: tc, env_hw_profile_sha: "hw-1", dep_closure_sha: ln.dep_closure_sha, expires_at_iso: new Date(Date.now() + 300_000).toISOString() }); };
            const [lA, lB] = await Promise.all([attach(overlay, "tc-a"), attach(storeB, "tc-b")]);
            expect(lA.lease_id).not.toBe(lB.lease_id); expect(lA.created_seq).not.toBe(lB.created_seq); expect(await overlay.getEffectiveState(leaseNodeId)).toBe("FRESH");
          } finally { await storeB.close(); }
        } finally { await s1.close(); await s2.close(); }
      });
    }
  });

  describe("B. Commit Failpoints, Lost-COMMIT-Ack Proxy, Data Checksums & Real kill -9 (S19-02, W3E-07)", () => {
    test("B1: Deferred CONSTRAINT TRIGGER fires ONLY at COMMIT (fault_fired > 0) and rolls back atomically", async () => {
      const sql = new SQL({ url: OVERLAY_URL, max: 1 }), poisonPrefix = uid("fp-poison"), rootId = uid("fp-root");
      await overlay.ingestNode(mkNode(rootId, "fp-r"), "setup");
      const beforeCursor = await overlay.getCursor(); let faultFired = 0;
      try {
        await sql.unsafe(`CREATE OR REPLACE FUNCTION bp_chaos_commit_failpoint() RETURNS trigger AS $$ BEGIN IF NEW.logical_node_id LIKE '${poisonPrefix}%' THEN RAISE EXCEPTION 'BP_CHAOS_COMMIT_FAILPOINT_FIRED: %', NEW.logical_node_id; END IF; RETURN NEW; END; $$ LANGUAGE plpgsql; DROP TRIGGER IF EXISTS trg_bp_chaos_commit_fp ON bp_overlay_nodes; CREATE CONSTRAINT TRIGGER trg_bp_chaos_commit_fp AFTER INSERT ON bp_overlay_nodes DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION bp_chaos_commit_failpoint();`);
        const directId = `${poisonPrefix}-direct`; let inserted = false;
        try { await sql.begin(async (tx) => { await tx`INSERT INTO bp_overlay_nodes (logical_node_id, repo_id, git_commit_sha, dep_closure_sha, ir_schema_version, canonical_sha256, is_confirmed, source_time, state, overlay_seq) VALUES (${directId}, 'chaos', 's1', 'c1', '1.0.0', ${mkSha(directId)}, true, clock_timestamp(), 'FRESH'::trust_state, 999999)`; inserted = true; }); }
        catch (err) { if (String(err).includes("BP_CHAOS_COMMIT_FAILPOINT_FIRED")) faultFired++; else throw err; }
        expect(inserted).toBe(true); expect(faultFired).toBe(1);

        try { await overlay.commitWithCrossPlaneCas({ expected_cursor: beforeCursor, expected_dep_shas: { [rootId]: "fp-r" }, node: mkNode(`${poisonPrefix}-cas`, "fp-c", [{ to_node_id: rootId, precision: "COMPILER_EXACT" }]), actor_id: "chaos-fp" }); }
        catch (err) { if (String(err).includes("BP_CHAOS_COMMIT_FAILPOINT_FIRED")) faultFired++; else throw err; }
        expect(faultFired).toBe(2); expect(await overlay.getCursor()).toEqual(beforeCursor);
        for (const [tbl, col] of [["bp_overlay_nodes", "logical_node_id"], ["bp_overlay_edges", "from_node_id"], ["bp_overlay_events", "logical_node_id"]] as const) {
          expect(((await sql.unsafe(`SELECT count(*)::int AS c FROM ${tbl} WHERE ${col} LIKE $1`, [`${poisonPrefix}%`])) as Array<{ c: number }>)[0]!.c).toBe(0);
        }
      } finally { await sql.unsafe("DROP TRIGGER IF EXISTS trg_bp_chaos_commit_fp ON bp_overlay_nodes; DROP FUNCTION IF EXISTS bp_chaos_commit_failpoint();"); await sql.close(); }
    });

    test("B2: Live node:net lost-COMMIT-ack proxy destroys client socket before COMMIT ack; retry gets deterministic CAS_CONFLICT", async () => {
      const rootId = uid("proxy-root"), targetId = uid("proxy-node");
      await overlay.ingestNode(mkNode(rootId, "pr-1"), "setup");
      const preCursor = await overlay.getCursor(), proxy = await startPgWireProxy(OVERLAY_HOST, OVERLAY_PORT, OVERLAY_DB), proxyStore = new PgOverlayStore({ connectionUrl: proxy.url });
      try {
        expect((await proxyStore.getCursor()).logical_seq).toBe(preCursor.logical_seq);
        const req = { expected_cursor: preCursor, expected_dep_shas: { [rootId]: "pr-1" }, node: mkNode(targetId, "pn-1", [{ to_node_id: rootId, precision: "COMPILER_EXACT" }]), actor_id: "lost-ack-actor" };
        proxy.armDropNextCommitAck();
        let caught: unknown = null;
        try { await proxyStore.commitWithCrossPlaneCas(req); } catch (err) { caught = err; }
        expect(caught).not.toBeNull(); expect(proxy.getCommitFaultCount()).toBe(1);
        const retry = await overlay.commitWithCrossPlaneCas(req);
        expect(retry.ok).toBe(false); if (!retry.ok) expect(retry.code).toBe("CAS_CONFLICT");
        const committed = await overlay.getNode(targetId);
        expect(committed).toBeDefined(); expect(committed?.state).toBe("FRESH");
        expect(((await overlay.sql`SELECT count(*)::int AS c FROM bp_overlay_events WHERE logical_node_id = ${targetId} AND event_kind = 'NODE_INGESTED'`) as Array<{ c: number }>)[0]!.c).toBe(1);
      } finally { await proxyStore.close().catch(() => {}); await proxy.close(); }
    });

    test("B3: Ephemeral PG16 --data-checksums + real kill -9 crash recovery + 5-point Post-Fault SQL Invariant Pack", async () => {
      expect(await overlay.checkDataChecksums()).toEqual({ ok: false, data_checksums: "off" });
      await withEphemeralPg({ db: "bp_overlay", checksums: true }, async (pg) => {
        const ephemUrl = pg.urlFor("bp_overlay"); await applyMigrations(ephemUrl, "overlay");
        const ephemStore = new PgOverlayStore({ connectionUrl: ephemUrl }), ephemLedger = new GovernanceLedger(ephemUrl);
        let victimSql: SQL | null = new SQL({ url: ephemUrl, max: 1 });
        const durableId = uid("kill-durable"), ghostId = uid("kill-ghost"), badRootId = uid("kill-bad-root"), badChildId = uid("kill-bad-child");
        try {
          expect(await ephemStore.checkDataChecksums()).toEqual({ ok: true, data_checksums: "on" });
          const badRoot = await ephemStore.ingestNode(mkNode(badRootId, "br1"), "seed");
          await ephemStore.ingestNode(mkNode(badChildId, "bc1", [{ to_node_id: badRootId, precision: "COMPILER_EXACT" }]), "seed");
          await ephemStore.createApprovalPause({ decision_id: "dec-kill-1", approved_ir_schema_version: "1.0.0", approved_contract_sha256: badRoot.canonical_sha256, risk: "R2", non_omittable_risks: ["auth"], render_sha256: "render-kill-1", shown_order: ["sq", "opt1"], author_model_family: "gemini" });
          await ephemStore.retractError(badRootId, "sec-owner");
          expect((await ephemStore.ingestNode(mkNode(durableId, "ok1"), "seed")).state).toBe("FRESH");
          await ephemLedger.append({ kind: "AUDIT", subject_id: "kill-ev-1", state: "RECORDED", actor_id: "chaos" });
          await ephemLedger.append({ kind: "AUDIT", subject_id: "kill-ev-2", state: "RECORDED", actor_id: "chaos" });

          const hold = new StepBarrier(); let victimPid = -1;
          const victimTx = victimSql.begin(async (tx) => {
            victimPid = Number(((await tx`SELECT pg_backend_pid() AS pid`) as Array<{ pid: number }>)[0]!.pid);
            await tx`UPDATE overlay_epoch SET logical_seq = logical_seq + 99 WHERE id = 1`;
            await tx`INSERT INTO bp_overlay_nodes (logical_node_id, repo_id, git_commit_sha, dep_closure_sha, ir_schema_version, canonical_sha256, is_confirmed, source_time, state, overlay_seq) VALUES (${ghostId}, 'chaos', 'ghost', 'c-ghost', '1.0.0', ${mkSha(ghostId)}, true, clock_timestamp(), 'FRESH'::trust_state, 99999)`;
            hold.signal("uncommitted_written"); await hold.wait("never_commits");
          }).catch(() => "KILLED_AS_EXPECTED");
          await hold.wait("uncommitted_written"); expect(victimPid).toBeGreaterThan(1);
          expect(spawnSync("docker", ["exec", pg.cid, "sh", "-c", `kill -9 ${victimPid}`], { encoding: "utf8" }).status).toBe(0);
          hold.signal("never_commits"); expect(await victimTx).toBe("KILLED_AS_EXPECTED");
        } finally { await victimSql?.close().catch(() => {}); victimSql = null; await ephemStore.close().catch(() => {}); await ephemLedger.close().catch(() => {}); }

        await waitPgReady(pg.cid, "bp_overlay", ephemUrl);
        const postStore = new PgOverlayStore({ connectionUrl: ephemUrl }), postLedger = new GovernanceLedger(ephemUrl), postSql = new SQL({ url: ephemUrl, max: 1 });
        try {
          expect((await postStore.getNode(durableId))?.state).toBe("FRESH"); expect(await postStore.getNode(ghostId)).toBeUndefined();
          expect(((await postSql`SELECT count(*)::int AS c FROM bp_overlay_edges e LEFT JOIN bp_overlay_nodes nf ON nf.logical_node_id = e.from_node_id LEFT JOIN bp_overlay_nodes nt ON nt.logical_node_id = e.to_node_id WHERE nf.logical_node_id IS NULL OR nt.logical_node_id IS NULL`) as Array<{ c: number }>)[0]!.c).toBe(0);
          expect(((await postSql`WITH RECURSIVE anc(child_id, anc_id) AS (SELECT e.from_node_id, e.to_node_id FROM bp_overlay_edges e WHERE e.kind = 'DEPENDS_ON' UNION SELECT a.child_id, e.to_node_id FROM anc a JOIN bp_overlay_edges e ON e.from_node_id = a.anc_id WHERE e.kind = 'DEPENDS_ON') SELECT count(*)::int AS c FROM anc a JOIN v_node_verdict vc ON vc.logical_node_id = a.child_id JOIN v_node_verdict va ON va.logical_node_id = a.anc_id WHERE vc.effective_state = 'FRESH' AND va.effective_state IN ('RETRACTED_NO_REPLACEMENT', 'TAINTED_PENDING_REVERIFY')`) as Array<{ c: number }>)[0]!.c).toBe(0);
          expect(((await postSql`SELECT count(*)::int AS c FROM approval_pauses ap JOIN v_node_verdict v ON v.canonical_sha256 = ap.approved_contract_sha256 WHERE ap.status = 'APPROVED' AND (v.effective_state = 'RETRACTED_NO_REPLACEMENT' OR v.verdict = 'RETRACTED')`) as Array<{ c: number }>)[0]!.c).toBe(0);
          const chain = await postLedger.verifyChain({ minCount: 2 });
          expect(chain.ok).toBe(true); expect(chain.broken_at_seq).toBeNull(); expect(chain.reason).toBe("OK");
        } finally { await postStore.close(); await postLedger.close(); await postSql.close(); }
      });
    }, 30_000);
  });

  describe("C. Live pg_dump / pg_restore --create Restore-Fence & Epoch Rotation Drill (S23-03)", () => {
    test("C1: pg_dumpall + pg_dump -Fc -> pg_restore --create trips restore fence, blocks stale CAS, rotates epoch, rebuilds fact_index", async () => {
      const drillRootId = uid("restore-root"), drillNode = await overlay.ingestNode(mkNode(drillRootId, "rd-1"), "restore-drill");
      expect(drillNode.state).toBe("FRESH");
      const preRestoreCursor = await overlay.getCursor(), containerDumpPath = `/tmp/bp_drill_${randomBytes(4).toString("hex")}.dump`, hostTmpDir = mkdtempSync(join(tmpdir(), "bp-restore-drill-")), hostDumpPath = join(hostTmpDir, "bp_drill.dump");
      try {
        const globalsRes = spawnSync("docker", ["exec", PG_CONTAINER, "pg_dumpall", "-U", "bpforge", "--globals-only"], { encoding: "utf8" });
        expect(globalsRes.status).toBe(0); expect(globalsRes.stdout).toContain("bpforge");
        expect(spawnSync("docker", ["exec", PG_CONTAINER, "pg_dump", "-U", "bpforge", "-Fc", "-C", "-f", containerDumpPath, "bp_overlay"], { encoding: "utf8" }).status).toBe(0);
        expect(spawnSync("docker", ["cp", `${PG_CONTAINER}:${containerDumpPath}`, hostDumpPath], { encoding: "utf8" }).status).toBe(0);

        await withEphemeralPg({ db: "postgres", checksums: true }, async (pg) => {
          const admin = new SQL({ url: pg.urlFor("postgres"), max: 1 });
          try { await admin.unsafe("CREATE DATABASE bp_oid_bump"); await admin.unsafe("CREATE DATABASE bp_fact_restore"); } finally { await admin.close(); }
          await applyMigrations(pg.urlFor("bp_fact_restore"), "fact-index");
          expect(spawnSync("docker", ["cp", hostDumpPath, `${pg.cid}:/tmp/bp_drill.dump`], { encoding: "utf8" }).status).toBe(0);
          expect(spawnSync("docker", ["exec", pg.cid, "pg_restore", "-U", "bpforge", "--create", "-d", "postgres", "/tmp/bp_drill.dump"], { encoding: "utf8" }).status).toBe(0);

          const restoredOverlay = new PgOverlayStore({ connectionUrl: pg.urlFor("bp_overlay") }), restoredFact = new PgFactIndex(pg.urlFor("bp_fact_restore"));
          try {
            const fenceBefore = await restoredOverlay.checkRestoreFence();
            expect(fenceBefore.ok).toBe(false); expect(fenceBefore.stored_db_oid).not.toBeNull(); expect(fenceBefore.live_db_oid).not.toBe(fenceBefore.stored_db_oid);
            const preRotateCas = await restoredOverlay.commitWithCrossPlaneCas({ expected_cursor: preRestoreCursor, expected_dep_shas: { [drillRootId]: "rd-1" }, node: mkNode(uid("restore-blocked"), "rb-1", [{ to_node_id: drillRootId, precision: "COMPILER_EXACT" }]), actor_id: "stale-client" });
            expect(preRotateCas.ok).toBe(false); if (!preRotateCas.ok) expect(preRotateCas.code).toBe("STALE_EPOCH");

            const postRotateCursor = await restoredOverlay.rotateEpoch("restore-drill");
            expect(postRotateCursor.overlay_epoch_uuid).not.toBe(preRestoreCursor.overlay_epoch_uuid);
            expect(postRotateCursor.logical_seq).toBe(preRestoreCursor.logical_seq + 1);
            expect((await restoredOverlay.checkRestoreFence()).ok).toBe(true);

            expect((await restoredFact.rebuildFromSnapshots([{ snapshot_id: "snap-post-restore", repo_id: "chaos-repo", git_commit_sha: "rd-1", tree_sha: "tree-rd-1", overlay_cursor: postRotateCursor, nodes: [mkFactNode(drillRootId, { file_path: "restore.cpp", dep_closure_sha: drillNode.dep_closure_sha, canonical_sha256: drillNode.canonical_sha256, summary_text: "Restored contract root" })], edges: [] }], { overlayCursor: postRotateCursor })).nodes).toBe(1);
            expect((await restoredFact.verifyWatermark(postRotateCursor, { [drillRootId]: drillNode.dep_closure_sha })).ok).toBe(true);
            const preWm = await restoredFact.verifyWatermark(preRestoreCursor);
            expect(preWm.ok).toBe(false); if (!preWm.ok) expect(preWm.code).toBe("FACT_INDEX_SKEW");

            const stillStale = await restoredOverlay.commitWithCrossPlaneCas({ expected_cursor: preRestoreCursor, expected_dep_shas: { [drillRootId]: "rd-1" }, node: mkNode(uid("restore-still-stale"), "rs-1", [{ to_node_id: drillRootId, precision: "COMPILER_EXACT" }]), actor_id: "stale-client" });
            expect(stillStale.ok).toBe(false); if (!stillStale.ok) expect(stillStale.code).toBe("STALE_EPOCH");

            const freshCas = await restoredOverlay.commitWithCrossPlaneCas({ expected_cursor: postRotateCursor, expected_dep_shas: { [drillRootId]: "rd-1" }, node: mkNode(uid("restore-fresh"), "rf-1", [{ to_node_id: drillRootId, precision: "COMPILER_EXACT" }]), actor_id: "post-restore-client" });
            expect(freshCas.ok).toBe(true); if (freshCas.ok) { expect(freshCas.node.state).toBe("FRESH"); expect(freshCas.cursor.overlay_epoch_uuid).toBe(postRotateCursor.overlay_epoch_uuid); }
          } finally { await restoredOverlay.close(); await restoredFact.close(); }
        });
      } finally { spawnSync("docker", ["exec", PG_CONTAINER, "rm", "-f", containerDumpPath], { encoding: "utf8" }); rmSync(hostTmpDir, { recursive: true, force: true }); }
    }, 30_000);
  });

  describe("D. Pool-Contamination, Additive-DDL 0A000 & Session Advisory-Lock Ban (W3E-05)", () => {
    test("D1: Static source audit across packages/ and forge/ finds 0 session-level pg_advisory_lock calls", () => {
      const banned: string[] = []; let xactLockCount = 0;
      const walk = (dir: string) => {
        for (const e of readdirSync(dir, { withFileTypes: true })) {
          if (e.name === "node_modules" || e.name === ".git") continue;
          const full = join(dir, e.name);
          if (e.isDirectory()) walk(full);
          else if (/\.(ts|js|mjs|cjs|sql)$/.test(e.name)) {
            const text = readFileSync(full, "utf8");
            if (/\bpg_(?:try_)?advisory_lock\s*\(/.test(text)) banned.push(full);
            xactLockCount += text.match(/\bpg_(?:try_)?advisory_xact_lock\s*\(/g)?.length ?? 0;
          }
        }
      };
      walk(resolve(REPO_ROOT, "packages")); walk(resolve(REPO_ROOT, "forge"));
      expect(banned).toEqual([]); expect(xactLockCount).toBeGreaterThanOrEqual(3);
    });

    test("D2: max=2 Bun.SQL pool survives SET LOCAL / REPEATABLE READ / aborted txns + additive DDL with 0 leaked settings & 0 0A000 errors", async () => {
      const pool = new SQL({ url: OVERLAY_URL, max: 2 }), tbl = `bp_chaos_ddl_${randomBytes(4).toString("hex")}`;
      try {
        await pool.unsafe(`CREATE TABLE ${tbl} (id int PRIMARY KEY, label text NOT NULL)`);
        await pool.unsafe(`INSERT INTO ${tbl} (id, label) VALUES (1, 'alpha'), (2, 'beta')`);
        const warm = await Promise.all([pool.unsafe(`SELECT id, label FROM ${tbl} WHERE id = $1`, [1]), pool.unsafe(`SELECT id, label FROM ${tbl} WHERE id = $1`, [2])]);
        expect((warm[0] as Array<{ label: string }>)[0]!.label).toBe("alpha"); expect((warm[1] as Array<{ label: string }>)[0]!.label).toBe("beta");

        for (let round = 0; round < 6; round++) {
          await Promise.all([
            pool.begin(async (tx) => {
              await tx.unsafe("SET LOCAL search_path = ''"); await tx.unsafe("SET LOCAL lock_timeout = '500ms'");
              const sp = (await tx`SELECT pg_catalog.current_setting('search_path') AS sp, pg_catalog.array_length(pg_catalog.current_schemas(false), 1) AS schema_cnt, pg_catalog.current_setting('lock_timeout') AS lt`) as Array<{ sp: string; schema_cnt: number | null; lt: string }>;
              expect(sp[0]!.sp).toBe('""'); expect(sp[0]!.schema_cnt).toBeNull(); expect(sp[0]!.lt).toBe("500ms");
            }),
            pool.begin(async (tx) => {
              await tx.unsafe("SET LOCAL lock_timeout = '500ms'"); await tx.unsafe("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY");
              const iso = (await tx`SELECT current_setting('transaction_isolation') AS iso, current_setting('transaction_read_only') AS ro`) as Array<{ iso: string; ro: string }>;
              expect(iso[0]!.iso).toBe("repeatable read"); expect(iso[0]!.ro).toBe("on");
              if (round % 2 === 0) throw new Error("INTENTIONAL_POOL_ABORT");
            }).catch((err) => { if (!String(err).includes("INTENTIONAL_POOL_ABORT")) throw err; }),
          ]);
        }

        const checkParty = new PartyBarrier(2);
        const inspect = () => pool.begin(async (tx) => {
          await checkParty.arrive("inspect_both_conns");
          return ((await tx`SELECT current_setting('search_path') AS sp, array_length(current_schemas(false), 1) AS schema_cnt, current_setting('lock_timeout') AS lt, current_setting('transaction_isolation') AS iso, current_setting('transaction_read_only') AS ro, (SELECT count(*)::int FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid()) AS adv`) as Array<{ sp: string; schema_cnt: number | null; lt: string; iso: string; ro: string; adv: number }>)[0]!;
        });
        for (const c of await Promise.all([inspect(), inspect()])) {
          expect(c.sp).toContain("public"); expect(c.schema_cnt).toBeGreaterThanOrEqual(1); expect(c.lt).toBe("0"); expect(c.iso).toBe("read committed"); expect(c.ro).toBe("off"); expect(c.adv).toBe(0);
        }

        await pool.unsafe(`ALTER TABLE ${tbl} ADD COLUMN extra_tag text NOT NULL DEFAULT 'v2'`);
        await pool.unsafe(`ALTER TABLE ${tbl} ADD COLUMN extra_num int NOT NULL DEFAULT 7`);
        for (let i = 0; i < 12; i++) {
          const id = (i % 2) + 1, rows = (await pool.unsafe(`SELECT id, label FROM ${tbl} WHERE id = $1`, [id])) as Array<{ id: number; label: string }>;
          expect(rows.length).toBe(1); expect(rows[0]!.label).toBe(id === 1 ? "alpha" : "beta");
        }
      } finally { await pool.unsafe(`DROP TABLE IF EXISTS ${tbl}`).catch(() => {}); await pool.close(); }
    });
  });

  describe("E. TS canonicalJson <-> PG jsonb Round-Trip Hash Guard (W3E-07)", () => {
    test("E1: verifyCanonicalJsonbRoundTrip preserves SHA-256 across key permutations, Unicode BMP + astral emoji, -0, booleans & arrays", async () => {
      const samples: Array<Record<string, unknown>> = [
        { z: 1, a: -0, nested: { y: true, b: false, emptyObj: {}, emptyArr: [] }, unicode: { bmp: "café 日本語 Ω مرحبا", astral: "🚀✨👨‍👩‍👧‍👦𐐷", escaped: 'line1\n"quoted"\\slash' }, arr: [-0, 0, 1, -42, 3.14159, null, true, false, { k2: "v2", k1: "v1" }] },
        { arr: [0, -0, 1, -42, 3.14159, null, true, false, { k1: "v1", k2: "v2" }], unicode: { escaped: 'line1\n"quoted"\\slash', astral: "🚀✨👨‍👩‍👧‍👦𐐷", bmp: "café 日本語 Ω مرحبا" }, nested: { emptyArr: [], emptyObj: {}, b: false, y: true }, a: 0, z: 1 },
        { deep: { l1: { l2: { l3: [{ b: -0, a: [true, false, null] }] } } } },
        { constructor: "safe", toString: "safe", hasOwnProperty: 123, astralKey: "𐐷" },
      ];
      const results = [];
      for (const s of samples) {
        const res = await overlay.verifyCanonicalJsonbRoundTrip(s);
        expect(res.ok).toBe(true); expect(res.before_sha).toBe(res.after_sha); expect(res.before_sha).toMatch(/^[0-9a-f]{64}$/);
        results.push(res);
      }
      expect(results[0]!.before_sha).toBe(results[1]!.before_sha); expect(results[0]!.after_sha).toBe(results[1]!.after_sha);
    });
  });

  describe("F. EXPLAIN (FORMAT JSON, BUFFERS) Seq-Scan & <= 3 SQL Query Budget on 120-Node DAG (S11-01, W3E-15)", () => {
    test("F1: 120-node DAG + ANALYZE has 0 Seq Scans on hot indexed lookups and <= 3 SQL statements for ancestor check + effective state", async () => {
      const prefix = uid("dag120"), padPrefix = uid("pad"), seedSql = new SQL({ url: OVERLAY_URL, max: 1 });
      try {
        await seedSql.begin(async (tx) => {
          await tx`INSERT INTO bp_overlay_nodes (logical_node_id, repo_id, git_commit_sha, dep_closure_sha, ir_schema_version, canonical_sha256, is_confirmed, source_time, state, overlay_seq) SELECT ${prefix} || '-' || g, 'dag-repo', 'sha-' || g, 'cl-' || g, '1.0.0', 'sha256:' || md5(${prefix} || '-' || g) || md5('b:' || ${prefix} || '-' || g), true, clock_timestamp(), 'FRESH'::trust_state, g FROM generate_series(0, 119) AS g`;
          await tx`INSERT INTO bp_overlay_edges (from_node_id, to_node_id, kind, precision_tier, created_seq) SELECT ${prefix} || '-' || g, ${prefix} || '-' || (g - 1), 'DEPENDS_ON'::edge_kind, 'COMPILER_EXACT', g FROM generate_series(1, 119) AS g`;
          await tx`INSERT INTO bp_overlay_nodes (logical_node_id, repo_id, git_commit_sha, dep_closure_sha, ir_schema_version, canonical_sha256, is_confirmed, source_time, state, overlay_seq) SELECT ${padPrefix} || '-' || g, 'pad-repo', 'psha-' || g, 'pcl-' || g, '1.0.0', 'sha256:' || md5(${padPrefix} || '-' || g) || md5('p:' || ${padPrefix} || '-' || g), true, clock_timestamp(), 'FRESH'::trust_state, 1000 + g FROM generate_series(0, 399) AS g`;
          await tx`INSERT INTO bp_overlay_edges (from_node_id, to_node_id, kind, precision_tier, created_seq) SELECT ${padPrefix} || '-' || g, ${padPrefix} || '-' || (g - 1), 'DEPENDS_ON'::edge_kind, 'COMPILER_EXACT', 1000 + g FROM generate_series(1, 399) AS g`;
        });
        await seedSql.unsafe("ANALYZE bp_overlay_nodes, bp_overlay_edges, verification_leases, bp_ledger");
      } finally { await seedSql.close(); }

      const pkExplain = await overlay.explainPlan("SELECT * FROM bp_overlay_nodes WHERE logical_node_id = $1", [`${prefix}-119`]);
      expect(pkExplain.plan).toBeTruthy(); expect(pkExplain.seq_scan_tables).toEqual([]);
      expect(pkExplain.shared_hit_blocks).toBeGreaterThanOrEqual(0); expect(pkExplain.shared_read_blocks).toBeGreaterThanOrEqual(0);
      expect((await overlay.explainPlan("SELECT from_node_id FROM bp_overlay_edges WHERE to_node_id = $1 AND kind = 'DEPENDS_ON'::edge_kind", [`${prefix}-0`])).seq_scan_tables).toEqual([]);
      expect((await overlay.explainPlan("SELECT logical_node_id FROM bp_overlay_nodes WHERE repo_id = $1", ["dag-repo"])).seq_scan_tables).toContain("bp_overlay_nodes");

      const proxy = await startPgWireProxy(OVERLAY_HOST, OVERLAY_PORT, OVERLAY_DB), counted = new PgOverlayStore({ connectionUrl: proxy.url });
      try {
        expect(await counted.getEffectiveState(`${prefix}-0`)).toBe("FRESH");
        proxy.resetQueryCounts();
        expect(await counted.getEffectiveState(`${prefix}-119`)).toBe("FRESH");
        expect(await counted.sql.begin((tx) => (counted as unknown as { hasIneligibleAncestorTx: (t: SQL, deps: ReadonlyArray<string>) => Promise<boolean> }).hasIneligibleAncestorTx(tx, [`${prefix}-119`]))).toBe(false);
        const budget = proxy.getExecutedQueries();
        expect(budget.nonTxControl).toBeLessThanOrEqual(3); expect(budget.nonTxControl).toBe(2);

        proxy.resetQueryCounts();
        expect((await counted.ingestNode(mkNode(uid("dag-shallow"), "sh-1", [{ to_node_id: `${prefix}-0`, precision: "COMPILER_EXACT" }]), "budget-test")).state).toBe("FRESH");
        const shallowCount = proxy.getExecutedQueries().nonTxControl;

        proxy.resetQueryCounts();
        const deepNode = await counted.ingestNode(mkNode(uid("dag-deep"), "dp-1", [{ to_node_id: `${prefix}-119`, precision: "COMPILER_EXACT" }]), "budget-test");
        expect(deepNode.state).toBe("FRESH"); expect(proxy.getExecutedQueries().nonTxControl).toBe(shallowCount);

        expect((await counted.retractError(`${prefix}-0`, "sec-owner")).length).toBeGreaterThanOrEqual(120);
        proxy.resetQueryCounts();
        const afterRet = await counted.ingestNode(mkNode(uid("dag-after-retract"), "dp-2", [{ to_node_id: deepNode.logical_node_id, precision: "COMPILER_EXACT" }]), "budget-test");
        expect(afterRet.state).toBe("TAINTED_PENDING_REVERIFY"); expect(afterRet.taint_flags).toContain("ANCESTOR_INELIGIBLE");
        expect(proxy.getExecutedQueries().nonTxControl).toBe(shallowCount);
      } finally { await counted.close(); await proxy.close(); }
    });
  });
});
