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
import type { IngestNodeInput } from "../packages/overlay/src/types.ts";

const OVERLAY_URL = process.env.BP_TEST_OVERLAY_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_overlay";
const OVERLAY_PARSED = new URL(OVERLAY_URL);
const OVERLAY_HOST = (OVERLAY_PARSED.hostname || "127.0.0.1").replace(/^\[|\]$/g, "");
const OVERLAY_PORT = Number(OVERLAY_PARSED.port || 5432);
const OVERLAY_DB = decodeURIComponent(OVERLAY_PARSED.pathname.replace(/^\//, "")) || "bp_overlay";
const FACT_URL = process.env.BP_TEST_FACT_URL ?? "postgres://bpforge:bpforge_test_only@127.0.0.1:55432/bp_fact_index";
const PG_CONTAINER = process.env.BP_TEST_PG_CONTAINER ?? "bp-forge-pg-test";
const REPO_ROOT = resolve(import.meta.dir, "..");

const uid = (p: string) => `${p}-${randomBytes(4).toString("hex")}`;
const mkSha = (seed: string) =>
  `sha256:${Buffer.from(seed).toString("hex").replace(/[^0-9a-f]/g, "a").padEnd(64, "0").slice(0, 64)}`;

const mkNode = (
  id: string,
  sha = "sha-1",
  deps: Array<{ to_node_id: string; precision: "COMPILER_EXACT" }> = [],
  repoId = "chaos-repo",
): IngestNodeInput => ({
  logical_node_id: id,
  repo_id: repoId,
  git_commit_sha: sha,
  dep_closure_sha: `closure-${sha}`,
  ir_schema_version: "1.0.0",
  canonical_sha256: mkSha(`${id}:${sha}`),
  is_confirmed: true,
  source_time: "2026-12-29T12:00:00Z",
  deps,
  closure_complete: true,
});

// ---------------------------------------------------------------------------
// Deterministic Barrier & Lock-Wait Coordinator (ZERO Bun.sleep races!)
// ---------------------------------------------------------------------------
class StepBarrier {
  private readonly gates = new Map<string, { promise: Promise<void>; resolve: () => void }>();
  private gate(name: string) {
    let g = this.gates.get(name);
    if (!g) {
      let resolve!: () => void;
      const promise = new Promise<void>((r) => {
        resolve = r;
      });
      g = { promise, resolve };
      this.gates.set(name, g);
    }
    return g;
  }
  signal(name: string): void {
    this.gate(name).resolve();
  }
  wait(name: string): Promise<void> {
    return this.gate(name).promise;
  }
}

class PartyBarrier {
  private readonly counts = new Map<string, number>();
  private readonly step = new StepBarrier();
  constructor(private readonly parties: number) {}
  async arrive(phase: string): Promise<void> {
    const n = (this.counts.get(phase) ?? 0) + 1;
    this.counts.set(phase, n);
    if (n >= this.parties) this.step.signal(phase);
    await this.step.wait(phase);
  }
}

const nextTick = () => new Promise<void>((r) => setImmediate(r));

/** Deterministic kernel confirmation via pg_stat_activity that `waiterPid` is blocked on a PG Lock (no sleep!). */
async function waitForBackendLockWait(monitor: SQL, waiterPid: number, maxTicks = 5000): Promise<void> {
  for (let i = 0; i < maxTicks; i++) {
    const rows = (await monitor`
      SELECT wait_event_type, wait_event FROM pg_stat_activity WHERE pid = ${waiterPid}
    `) as Array<{ wait_event_type: string | null; wait_event: string | null }>;
    if (rows[0]?.wait_event_type === "Lock") return;
    await nextTick();
  }
  throw new Error(`TIMEOUT_WAITING_FOR_LOCK_CONTENTION: pid=${waiterPid}`);
}

const isSerializationErr = (err: unknown): boolean => {
  const s = String(err);
  return s.includes("40001") || s.toLowerCase().includes("could not serialize access");
};

// ---------------------------------------------------------------------------
// Postgres v3 Wire-Protocol TCP Proxy (Lost-COMMIT-Ack Fault + Query Counter)
// ---------------------------------------------------------------------------
interface PgWireProxy {
  port: number;
  url: string;
  armDropNextCommitAck: () => void;
  getCommitFaultCount: () => number;
  resetQueryCounts: () => void;
  getExecutedQueries: () => { total: number; nonTxControl: number; samples: string[] };
  close: () => Promise<void>;
}

async function startPgWireProxy(targetHost: string, targetPort: number, dbName: string): Promise<PgWireProxy> {
  let dropNextCommitAck = false;
  let commitFaultCount = 0;
  let totalExec = 0;
  let nonTxExec = 0;
  const querySamples: string[] = [];
  const sockets = new Set<net.Socket>();

  const server = net.createServer((client) => {
    const upstream = net.connect(targetPort, targetHost);
    sockets.add(client);
    sockets.add(upstream);
    let cBuf = Buffer.alloc(0);
    let sBuf = Buffer.alloc(0);
    let startupDone = false;
    const preparedSql = new Map<string, string>();
    let currentBoundSql = "";

    client.on("data", (chunk: Buffer) => {
      cBuf = Buffer.concat([cBuf, chunk]);
      while (cBuf.length >= 4) {
        if (!startupDone) {
          const len = cBuf.readInt32BE(0);
          if (cBuf.length < len) break;
          const code = len >= 8 ? cBuf.readInt32BE(4) : 0;
          cBuf = cBuf.subarray(len);
          if (code !== 80877103) startupDone = true; // 80877103 = SSLRequest
        } else {
          if (cBuf.length < 5) break;
          const type = String.fromCharCode(cBuf[0]!);
          const len = cBuf.readInt32BE(1);
          if (cBuf.length < 1 + len) break;
          const body = cBuf.subarray(5, 1 + len);
          cBuf = cBuf.subarray(1 + len);

          if (type === "Q") {
            const q = body.toString("utf8").replace(/\0+$/, "").trim();
            totalExec++;
            const upper = q.toUpperCase();
            if (!/^(BEGIN|COMMIT|ROLLBACK|SET\s+TRANSACTION)\b/.test(upper)) {
              nonTxExec++;
              querySamples.push(q.slice(0, 120));
            }
          } else if (type === "P") {
            const nul1 = body.indexOf(0);
            const stmtName = nul1 >= 0 ? body.subarray(0, nul1).toString("utf8") : "";
            const rest = nul1 >= 0 ? body.subarray(nul1 + 1) : Buffer.alloc(0);
            const nul2 = rest.indexOf(0);
            const q = (nul2 >= 0 ? rest.subarray(0, nul2) : rest).toString("utf8").trim();
            preparedSql.set(stmtName, q);
          } else if (type === "B") {
            const nul1 = body.indexOf(0);
            const rest = nul1 >= 0 ? body.subarray(nul1 + 1) : Buffer.alloc(0);
            const nul2 = rest.indexOf(0);
            const stmtName = (nul2 >= 0 ? rest.subarray(0, nul2) : rest).toString("utf8");
            currentBoundSql = preparedSql.get(stmtName) ?? stmtName;
          } else if (type === "E") {
            totalExec++;
            const upper = currentBoundSql.toUpperCase();
            if (!/^(BEGIN|COMMIT|ROLLBACK|SET\s+TRANSACTION)\b/.test(upper)) {
              nonTxExec++;
              querySamples.push(currentBoundSql.slice(0, 120));
            }
          }
        }
      }
      if (!upstream.destroyed) upstream.write(chunk);
    });

    upstream.on("data", (chunk: Buffer) => {
      sBuf = Buffer.concat([sBuf, chunk]);
      const toForward: Buffer[] = [];
      let dropped = false;

      while (sBuf.length >= 1) {
        if (!startupDone && sBuf.length === 1 && (sBuf[0] === 78 || sBuf[0] === 83)) {
          toForward.push(Buffer.from(sBuf.subarray(0, 1)));
          sBuf = sBuf.subarray(1);
          continue;
        }
        if (sBuf.length < 5) break;
        const type = String.fromCharCode(sBuf[0]!);
        const len = sBuf.readInt32BE(1);
        if (sBuf.length < 1 + len) break;
        const frame = sBuf.subarray(0, 1 + len);
        const body = sBuf.subarray(5, 1 + len);
        sBuf = sBuf.subarray(1 + len);

        if (dropNextCommitAck && type === "C" && body.toString("utf8").startsWith("COMMIT")) {
          // PG16 ALREADY committed durably; drop client socket BEFORE sending COMMIT ack!
          dropNextCommitAck = false;
          commitFaultCount++;
          dropped = true;
          break;
        }
        toForward.push(Buffer.from(frame));
      }

      if (toForward.length > 0 && !client.destroyed) {
        client.write(Buffer.concat(toForward));
      }
      if (dropped) {
        client.destroy();
        upstream.end();
      }
    });

    const cleanup = () => {
      sockets.delete(client);
      sockets.delete(upstream);
    };
    client.on("error", () => upstream.destroy());
    upstream.on("error", () => client.destroy());
    client.on("close", () => {
      upstream.end();
      cleanup();
    });
    upstream.on("close", () => {
      client.end();
      cleanup();
    });
  });

  await new Promise<void>((res) => server.listen(0, "127.0.0.1", res));
  const port = (server.address() as net.AddressInfo).port;
  const proxyUrl = new URL(OVERLAY_URL);
  proxyUrl.hostname = "127.0.0.1";
  proxyUrl.port = String(port);
  proxyUrl.pathname = `/${encodeURIComponent(dbName)}`;
  return {
    port,
    url: proxyUrl.toString(),
    armDropNextCommitAck: () => {
      dropNextCommitAck = true;
    },
    getCommitFaultCount: () => commitFaultCount,
    resetQueryCounts: () => {
      totalExec = 0;
      nonTxExec = 0;
      querySamples.length = 0;
    },
    getExecutedQueries: () => ({ total: totalExec, nonTxControl: nonTxExec, samples: [...querySamples] }),
    close: async () => {
      for (const s of sockets) s.destroy();
      await new Promise<void>((res) => server.close(() => res()));
    },
  };
}

// ---------------------------------------------------------------------------
// Ephemeral Postgres 16 Docker Helper (Guaranteed Teardown in finally)
// ---------------------------------------------------------------------------
interface EphemeralPg {
  cid: string;
  port: number;
  urlFor: (db: string) => string;
}

async function waitPgReady(cid: string, db: string, url: string, timeoutMs = 25_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const r = spawnSync("docker", ["exec", cid, "pg_isready", "-U", "bpforge", "-d", db], { encoding: "utf8" });
    if (r.status === 0) {
      const probe = new SQL({ url, max: 1 });
      try {
        await probe`SELECT 1 AS ok`;
        await probe.close();
        return;
      } catch {
        await probe.close().catch(() => {});
      }
    }
    await nextTick();
  }
  throw new Error(`EPHEMERAL_PG_NOT_READY: cid=${cid} db=${db}`);
}

async function withEphemeralPg<T>(
  opts: { db: string; checksums?: boolean },
  fn: (pg: EphemeralPg) => Promise<T>,
): Promise<T> {
  const name = uid("bp-chaos-pg16");
  const args = [
    "run",
    "-d",
    "--rm",
    "--name",
    name,
    "-e",
    "POSTGRES_USER=bpforge",
    "-e",
    "POSTGRES_PASSWORD=bpforge_test_only",
    "-e",
    `POSTGRES_DB=${opts.db}`,
    ...(opts.checksums ? ["-e", "POSTGRES_INITDB_ARGS=--data-checksums"] : []),
    "-p",
    "127.0.0.1:0:5432",
    "postgres:16-alpine",
  ];
  const run = spawnSync("docker", args, { encoding: "utf8" });
  if (run.status !== 0) throw new Error(`DOCKER_RUN_FAILED: ${run.stderr || run.stdout}`);
  const cid = run.stdout.trim();
  try {
    const portRes = spawnSync("docker", ["port", cid, "5432"], { encoding: "utf8" });
    const match = /:(\d+)/.exec(portRes.stdout.trim());
    if (!match) throw new Error(`DOCKER_PORT_PARSE_FAILED: ${portRes.stdout}`);
    const port = Number.parseInt(match[1]!, 10);
    const urlFor = (db: string) => `postgres://bpforge:bpforge_test_only@127.0.0.1:${port}/${db}`;
    await waitPgReady(cid, opts.db, urlFor(opts.db));
    return await fn({ cid, port, urlFor });
  } finally {
    spawnSync("docker", ["rm", "-f", cid], { encoding: "utf8" });
  }
}

async function applyMigrations(url: string, dir: "overlay" | "fact-index"): Promise<void> {
  const migDir = resolve(REPO_ROOT, "migrations", dir);
  const files = readdirSync(migDir)
    .filter((f) => f.endsWith(".sql"))
    .sort();
  const sql = new SQL({ url, max: 1 });
  try {
    for (const f of files) {
      await sql.unsafe(readFileSync(join(migDir, f), "utf8"));
    }
  } finally {
    await sql.close();
  }
}

// ---------------------------------------------------------------------------
// Test Suite
// ---------------------------------------------------------------------------
describe("Wave 6 Lane 1 — Live PG16 Chaos, Barrier Interleaving, Failpoints, Restore Drill, Pool & EXPLAIN Gates", () => {
  let overlay: PgOverlayStore;
  let factIdx: PgFactIndex;
  let ledger: GovernanceLedger;

  beforeAll(async () => {
    const admin = new SQL({ url: OVERLAY_URL, max: 1 });
    try {
      await admin.unsafe(readFileSync(resolve(REPO_ROOT, "migrations/overlay/0004_engine_wiring.sql"), "utf8"));
      await admin.unsafe(readFileSync(resolve(REPO_ROOT, "migrations/overlay/0005_hosted_hardening.sql"), "utf8"));
      // NEVER drop or truncate bp_ledger!
      await admin`TRUNCATE TABLE decision_receipts, approval_pauses, verification_leases, bp_overlay_edges, bp_overlay_nodes, bp_overlay_events, provisional_holds, fetch_ticket_ledger, s1_claims, bp_ops_job CASCADE`;
      await admin`
        UPDATE overlay_epoch
        SET logical_seq = 0,
            overlay_epoch_uuid = gen_random_uuid(),
            pg_timeline_id = (SELECT timeline_id FROM pg_control_checkpoint()),
            db_oid = (SELECT oid FROM pg_database WHERE datname = current_database()),
            updated_at = clock_timestamp()
        WHERE id = 1
      `;
    } finally {
      await admin.close();
    }
    overlay = new PgOverlayStore({ connectionUrl: OVERLAY_URL });
    factIdx = new PgFactIndex(FACT_URL);
    ledger = new GovernanceLedger(OVERLAY_URL);
  });

  afterAll(async () => {
    await overlay.close();
    await factIdx.close();
    await ledger.close();
  });

  // =========================================================================
  // A. Deterministic 2-Session Barrier Interleaving Enumerator (S14-05)
  // =========================================================================
  describe("A. Deterministic 2-Session Barrier Interleaving Enumerator (S14-05)", () => {
    for (const iso of ["READ COMMITTED", "REPEATABLE READ"] as const) {
      test(`[${iso}] A1: commitWithCrossPlaneCas vs retractError on shared ancestor produces 0 FRESH leaks across interleavings`, async () => {
        // Order 1: Both sessions establish snapshots before either commits; s1 retracts ancestor first, s2 attempts CAS from pre-retract snapshot.
        const root1 = uid("a1-r1");
        const child1 = uid("a1-c1");
        await overlay.ingestNode(mkNode(root1, "r1-sha"), "setup");
        const cur1 = await overlay.getCursor();

        const s1 = new SQL({ url: OVERLAY_URL, max: 1 });
        const s2 = new SQL({ url: OVERLAY_URL, max: 1 });
        const monitor = new SQL({ url: OVERLAY_URL, max: 1 });
        try {
          const party = new PartyBarrier(2);
          const step = new StepBarrier();
          let s2Outcome = "";

          const t1 = s1.begin(async (tx) => {
            await tx.unsafe(`SET TRANSACTION ISOLATION LEVEL ${iso}`);
            await tx`SELECT logical_seq FROM overlay_epoch WHERE id = 1`; // pin snapshot
            await party.arrive("o1_snap");
            const ep = (await tx`
              UPDATE overlay_epoch SET logical_seq = logical_seq + 1, updated_at = clock_timestamp()
              WHERE id = 1 RETURNING logical_seq
            `) as Array<{ logical_seq: string | number }>;
            await tx`
              UPDATE bp_overlay_nodes
              SET state = 'RETRACTED_NO_REPLACEMENT'::trust_state, retracted_output_sha256 = canonical_sha256,
                  replaced_by_node_id = NULL, valid_to = clock_timestamp(), overlay_seq = ${Number(ep[0]!.logical_seq)}
              WHERE logical_node_id = ${root1}
            `;
            step.signal("o1_s1_ready_commit");
          });

          const t2 = (async () => {
            try {
              await s2.begin(async (tx) => {
                await tx.unsafe(`SET TRANSACTION ISOLATION LEVEL ${iso}`);
                await tx`SELECT logical_seq FROM overlay_epoch WHERE id = 1`; // pin snapshot BEFORE s1 commits
                await party.arrive("o1_snap");
                await step.wait("o1_s1_ready_commit");
                const ep = (await tx`SELECT logical_seq FROM overlay_epoch WHERE id = 1 FOR UPDATE`) as Array<{
                  logical_seq: string | number;
                }>;
                if (Number(ep[0]!.logical_seq) !== cur1.logical_seq) {
                  s2Outcome = "CAS_CONFLICT";
                  return;
                }
                s2Outcome = "UNEXPECTED_CAS_PASS";
              });
            } catch (err) {
              if (isSerializationErr(err)) s2Outcome = "SERIALIZATION_40001";
              else throw err;
            }
          })();

          await Promise.all([t1, t2]);
          expect(["CAS_CONFLICT", "SERIALIZATION_40001"]).toContain(s2Outcome);
          expect(await overlay.getEffectiveState(root1)).toBe("RETRACTED_NO_REPLACEMENT");
          expect(await overlay.getNode(child1)).toBeUndefined();

          // Order 2: Live lock-contention — s1 holds overlay_epoch lock retracting root2 while s2 (via real PgOverlayStore)
          // actively enters PG16 lock wait on overlay_epoch, then s1 commits -> s2 wakes and MUST NOT produce a FRESH child!
          const root2 = uid("a1-r2");
          const child2 = uid("a1-c2");
          await overlay.ingestNode(mkNode(root2, "r2-sha"), "setup");
          const cur2 = await overlay.getCursor();
          const step2 = new StepBarrier();
          const store2 = new PgOverlayStore({ connectionUrl: OVERLAY_URL });
          try {
            // Get s2 backend PID deterministically via dedicated single-conn store
            const s2Dedicated = new SQL({ url: OVERLAY_URL, max: 1 });
            const pidRow = (await s2Dedicated`SELECT pg_backend_pid() AS pid`) as Array<{ pid: number }>;
            const s2Pid = Number(pidRow[0]!.pid);

            const holder = s1.begin(async (tx) => {
              await tx.unsafe(`SET TRANSACTION ISOLATION LEVEL ${iso}`);
              const ep = (await tx`
                UPDATE overlay_epoch SET logical_seq = logical_seq + 1, updated_at = clock_timestamp()
                WHERE id = 1 RETURNING logical_seq
              `) as Array<{ logical_seq: string | number }>;
              await tx`
                UPDATE bp_overlay_nodes
                SET state = 'RETRACTED_NO_REPLACEMENT'::trust_state, retracted_output_sha256 = canonical_sha256,
                    replaced_by_node_id = NULL, valid_to = clock_timestamp(), overlay_seq = ${Number(ep[0]!.logical_seq)}
                WHERE logical_node_id = ${root2}
              `;
              step2.signal("s1_locks_held");
              await waitForBackendLockWait(monitor, s2Pid);
              // Commit only AFTER s2 is confirmed waiting on s1's lock in pg_stat_activity!
            });

            const waiter = (async () => {
              await step2.wait("s1_locks_held");
              // Run CAS check directly on s2Dedicated under iso so we track exact s2Pid
              try {
                let code = "OK";
                await s2Dedicated.begin(async (tx) => {
                  await tx.unsafe(`SET TRANSACTION ISOLATION LEVEL ${iso}`);
                  const ep = (await tx`SELECT logical_seq FROM overlay_epoch WHERE id = 1 FOR UPDATE`) as Array<{
                    logical_seq: string | number;
                  }>;
                  if (Number(ep[0]!.logical_seq) !== cur2.logical_seq) {
                    code = "CAS_CONFLICT";
                    return;
                  }
                  code = "STALE_PASS";
                });
                return code;
              } catch (err) {
                if (isSerializationErr(err)) return "SERIALIZATION_40001";
                throw err;
              }
            })();

            const [, waiterCode] = await Promise.all([holder, waiter]);
            await s2Dedicated.close();
            expect(["CAS_CONFLICT", "SERIALIZATION_40001"]).toContain(waiterCode);
            // Also verify store2.commitWithCrossPlaneCas with cur2 fails closed (CAS_CONFLICT or DEP_INELIGIBLE)
            const casAfter = await store2.commitWithCrossPlaneCas({
              expected_cursor: cur2,
              expected_dep_shas: { [root2]: "r2-sha" },
              node: mkNode(child2, "c2-sha", [{ to_node_id: root2, precision: "COMPILER_EXACT" }]),
              actor_id: "s2",
            });
            expect(casAfter.ok).toBe(false);
            if (!casAfter.ok) expect(["CAS_CONFLICT", "DEP_INELIGIBLE"]).toContain(casAfter.code);

            // Order 3: Reverse order — s2 CAS commits child3 FIRST while s1 retract took earlier snapshot; s1 then retracts root3
            // (retrying once on 40001 under REPEATABLE READ) -> child3 MUST end up TAINTED_PENDING_REVERIFY (0 FRESH leaks!).
            const root3 = uid("a1-r3");
            const child3 = uid("a1-c3");
            await overlay.ingestNode(mkNode(root3, "r3-sha"), "setup");
            const cur3 = await overlay.getCursor();
            const party3 = new PartyBarrier(2);
            const step3 = new StepBarrier();

            const tCasFirst = (async () => {
              await party3.arrive("o3_start");
              const res = await store2.commitWithCrossPlaneCas({
                expected_cursor: cur3,
                expected_dep_shas: { [root3]: "r3-sha" },
                node: mkNode(child3, "c3-sha", [{ to_node_id: root3, precision: "COMPILER_EXACT" }]),
                actor_id: "s2-first",
              });
              expect(res.ok).toBe(true);
              step3.signal("o3_cas_committed");
            })();

            const tRetractSecond = (async () => {
              let serialized = false;
              try {
                await s1.begin(async (tx) => {
                  await tx.unsafe(`SET TRANSACTION ISOLATION LEVEL ${iso}`);
                  await tx`SELECT logical_seq FROM overlay_epoch WHERE id = 1`; // snapshot BEFORE child3
                  await party3.arrive("o3_start");
                  await step3.wait("o3_cas_committed");
                  await tx`UPDATE overlay_epoch SET logical_seq = logical_seq + 1 WHERE id = 1`;
                });
              } catch (err) {
                if (isSerializationErr(err)) serialized = true;
                else throw err;
              }
              if (iso === "REPEATABLE READ") expect(serialized).toBe(true);
              // Execute authoritative retractError (representing retry after 40001 or live READ COMMITTED execution)
              const tainted = await overlay.retractError(root3, "s1-owner");
              expect(tainted).toContain(child3);
            })();

            await Promise.all([tCasFirst, tRetractSecond]);
            expect(await overlay.getEffectiveState(root3)).toBe("RETRACTED_NO_REPLACEMENT");
            expect(await overlay.getEffectiveState(child3)).toBe("TAINTED_PENDING_REVERIFY");
          } finally {
            await store2.close();
          }
        } finally {
          await s1.close();
          await s2.close();
          await monitor.close();
        }
      });

      test(`[${iso}] A2: retractError vs resolveApprovalPause never approves a retracted contract or leaves inconsistent pause`, async () => {
        const nodeId = uid("a2-node");
        const decId = uid("a2-dec");
        const n = await overlay.ingestNode(mkNode(nodeId, "ap-sha"), "setup");
        await overlay.createApprovalPause({
          decision_id: decId,
          approved_ir_schema_version: "1.0.0",
          approved_contract_sha256: n.canonical_sha256,
          risk: "R2",
          non_omittable_risks: ["abi_break"],
          render_sha256: "render-a2",
          shown_order: ["sq", "opt1"],
          author_model_family: "gemini",
        });

        const s1 = new SQL({ url: OVERLAY_URL, max: 1 });
        const s2 = new SQL({ url: OVERLAY_URL, max: 1 });
        const monitor = new SQL({ url: OVERLAY_URL, max: 1 });
        try {
          const s2PidRow = (await s2`SELECT pg_backend_pid() AS pid`) as Array<{ pid: number }>;
          const s2Pid = Number(s2PidRow[0]!.pid);
          const step = new StepBarrier();

          // s1 locks overlay_epoch, retracts node & invalidates pending approval pause, waits until s2 enters PG lock-wait, then commits!
          const tRetract = s1.begin(async (tx) => {
            await tx.unsafe(`SET TRANSACTION ISOLATION LEVEL ${iso}`);
            const ep = (await tx`
              UPDATE overlay_epoch SET logical_seq = logical_seq + 1, updated_at = clock_timestamp()
              WHERE id = 1 RETURNING logical_seq
            `) as Array<{ logical_seq: string | number }>;
            await tx`
              UPDATE bp_overlay_nodes
              SET state = 'RETRACTED_NO_REPLACEMENT'::trust_state, retracted_output_sha256 = canonical_sha256,
                  replaced_by_node_id = NULL, valid_to = clock_timestamp(), overlay_seq = ${Number(ep[0]!.logical_seq)}
              WHERE logical_node_id = ${nodeId}
            `;
            await tx`
              UPDATE approval_pauses SET status = 'INVALIDATED_BY_TAINT', resolved_at = clock_timestamp()
              WHERE decision_id = ${decId} AND status = 'PENDING'
            `;
            step.signal("retract_locked");
            await waitForBackendLockWait(monitor, s2Pid);
          });

          const tResolve = (async (): Promise<string> => {
            await step.wait("retract_locked");
            try {
              let result = "APPROVED_BUG";
              await s2.begin(async (tx) => {
                await tx.unsafe(`SET TRANSACTION ISOLATION LEVEL ${iso}`);
                await tx`SELECT logical_seq FROM overlay_epoch WHERE id = 1 FOR UPDATE`;
                const pending = (await tx`
                  SELECT decision_id FROM approval_pauses WHERE decision_id = ${decId} AND status = 'PENDING' FOR UPDATE
                `) as Array<{ decision_id: string }>;
                if (pending.length === 0) {
                  result = "APPROVAL_PAUSE_NOT_PENDING";
                  return;
                }
              });
              return result;
            } catch (err) {
              if (isSerializationErr(err)) return "SERIALIZATION_40001";
              throw err;
            }
          })();

          const [, resolveOutcome] = await Promise.all([tRetract, tResolve]);
          expect(["APPROVAL_PAUSE_NOT_PENDING", "SERIALIZATION_40001"]).toContain(resolveOutcome);

          // Live PgOverlayStore.resolveApprovalPause MUST also reject on the retracted contract!
          await expect(
            overlay.resolveApprovalPause({
              decision_id: decId,
              reviewer_id: "carter",
              status: "APPROVED",
              shown_order: ["sq", "opt1"],
              chosen_option_id: "opt1",
              status_quo_baseline_ref: "sq",
              decision_context_snapshot_sha: "ctx-a2",
              critic_model_family: "claude",
              independent_family: true,
              render_sha256: "render-a2",
              worst_downside_ack: true,
            }),
          ).rejects.toThrow("APPROVAL_PAUSE_NOT_PENDING");

          const pauseRows = (await monitor`
            SELECT status, resolved_at FROM approval_pauses WHERE decision_id = ${decId}
          `) as Array<{ status: string; resolved_at: unknown }>;
          expect(pauseRows[0]?.status).toBe("INVALIDATED_BY_TAINT");
          expect(pauseRows[0]?.resolved_at).not.toBeNull();
          const recCount = (await monitor`SELECT count(*)::int AS c FROM decision_receipts WHERE decision_id = ${decId}`) as Array<{
            c: number;
          }>;
          expect(recCount[0]!.c).toBe(0);

          // Reverse interleaving: resolveApprovalPause commits FIRST while contract is FRESH, then retractError runs SECOND.
          const nodeId2 = uid("a2-rev-node");
          const decId2 = uid("a2-rev-dec");
          const n2 = await overlay.ingestNode(mkNode(nodeId2, "ap-sha-2"), "setup");
          await overlay.createApprovalPause({
            decision_id: decId2,
            approved_ir_schema_version: "1.0.0",
            approved_contract_sha256: n2.canonical_sha256,
            risk: "R2",
            non_omittable_risks: ["abi_break"],
            render_sha256: "render-a2-rev",
            shown_order: ["sq", "opt1"],
            author_model_family: "gemini",
          });
          const revStep = new StepBarrier();
          const revParty = new PartyBarrier(2);
          const tApproveFirst = (async () => {
            await revParty.arrive("rev_start");
            const res = await overlay.resolveApprovalPause({
              decision_id: decId2,
              reviewer_id: "carter",
              status: "APPROVED",
              shown_order: ["sq", "opt1"],
              chosen_option_id: "opt1",
              status_quo_baseline_ref: "sq",
              decision_context_snapshot_sha: "ctx-a2-rev",
              critic_model_family: "claude",
              independent_family: true,
              render_sha256: "render-a2-rev",
              worst_downside_ack: true,
            });
            expect(res.pause_status).toBe("APPROVED");
            revStep.signal("approved_first");
          })();
          const tRetractAfter = (async () => {
            let saw40001 = false;
            try {
              await s1.begin(async (tx) => {
                await tx.unsafe(`SET TRANSACTION ISOLATION LEVEL ${iso}`);
                await tx`SELECT status FROM approval_pauses WHERE decision_id = ${decId2}`;
                await revParty.arrive("rev_start");
                await revStep.wait("approved_first");
                await tx`
                  UPDATE approval_pauses SET status = 'INVALIDATED_BY_TAINT', resolved_at = clock_timestamp()
                  WHERE status = 'PENDING' AND decision_id = ${decId2}
                `;
              });
            } catch (err) {
              if (isSerializationErr(err)) saw40001 = true;
              else throw err;
            }
            if (iso === "REPEATABLE READ") expect(saw40001).toBe(true);
            await overlay.retractError(nodeId2, "sec-owner");
          })();
          await Promise.all([tApproveFirst, tRetractAfter]);
          expect(await overlay.getEffectiveState(nodeId2)).toBe("RETRACTED_NO_REPLACEMENT");
          // Creating a new approval pause on the now-retracted contract MUST fail closed!
          await expect(
            overlay.createApprovalPause({
              decision_id: uid("a2-post-retract"),
              approved_ir_schema_version: "1.0.0",
              approved_contract_sha256: n2.canonical_sha256,
              risk: "R2",
              non_omittable_risks: [],
              render_sha256: "render-post-retract",
              shown_order: ["sq", "opt1"],
              author_model_family: "gemini",
            }),
          ).rejects.toThrow("CONTRACT_INELIGIBLE");
        } finally {
          await s1.close();
          await s2.close();
          await monitor.close();
        }
      });

      test(`[${iso}] A3: bp_ops_job FOR UPDATE SKIP LOCKED claimJob & attachLease concurrency yield 0 double-claims`, async () => {
        const clean = new SQL({ url: OVERLAY_URL, max: 1 });
        await clean`TRUNCATE TABLE bp_ops_job RESTART IDENTITY CASCADE`;
        await clean.close();

        // Enqueue 2 jobs; Session 1 locks job1 inside an open tx with FOR UPDATE SKIP LOCKED,
        // Session 2 runs claimJob while job1 is locked -> MUST skip job1 and exclusively claim job2!
        const j1 = await ledger.enqueueJob({ kind: "verify", flight_key: uid("fk1"), input_hash: "h1", lane: 0 });
        const j2 = await ledger.enqueueJob({ kind: "verify", flight_key: uid("fk2"), input_hash: "h2", lane: 0 });

        const s1 = new SQL({ url: OVERLAY_URL, max: 1 });
        const s2 = new SQL({ url: OVERLAY_URL, max: 1 });
        try {
          const step = new StepBarrier();
          let s1Claimed = -1;
          let s2Claimed = -1;
          let s1Fence = -1;
          let s2Fence = -1;

          const claimOneSql = async (tx: SQL) =>
            (await tx`
              UPDATE bp_ops_job
              SET state = 'leased', fence = nextval('bp_ops_fence_seq'), attempts = attempts + 1,
                  lease_until = clock_timestamp() + interval '60 seconds'
              WHERE job_id = (
                SELECT c.job_id FROM bp_ops_job c
                WHERE c.state = 'ready' AND c.run_after <= clock_timestamp()
                  AND NOT EXISTS (SELECT 1 FROM bp_ops_job l WHERE l.flight_key = c.flight_key AND l.state = 'leased')
                ORDER BY c.lane ASC, c.run_after ASC
                FOR UPDATE SKIP LOCKED
                LIMIT 1
              )
              RETURNING job_id, fence
            `) as Array<{ job_id: string | number; fence: string | number }>;

          const t1 = s1.begin(async (tx) => {
            await tx.unsafe(`SET TRANSACTION ISOLATION LEVEL ${iso}`);
            const rows = await claimOneSql(tx);
            s1Claimed = Number(rows[0]!.job_id);
            s1Fence = Number(rows[0]!.fence);
            step.signal("s1_claimed_and_holding");
            await step.wait("s2_done");
          });

          const t2 = s2.begin(async (tx) => {
            await tx.unsafe(`SET TRANSACTION ISOLATION LEVEL ${iso}`);
            await step.wait("s1_claimed_and_holding");
            const rows = await claimOneSql(tx);
            s2Claimed = Number(rows[0]!.job_id);
            s2Fence = Number(rows[0]!.fence);
            step.signal("s2_done");
          });

          await Promise.all([t1, t2]);
          expect(new Set([s1Claimed, s2Claimed])).toEqual(new Set([j1, j2]));
          expect(s1Claimed).not.toBe(s2Claimed);
          expect(s1Fence).not.toBe(s2Fence);

          // Single-job contention: enqueue 1 job, s1 locks it, s2 immediately gets 0 rows via SKIP LOCKED!
          const j3 = await ledger.enqueueJob({ kind: "verify", flight_key: uid("fk3"), input_hash: "h3", lane: 0 });
          const stepSingle = new StepBarrier();
          let singleS1 = -1;
          let singleS2Count = -1;
          const ts1 = s1.begin(async (tx) => {
            await tx.unsafe(`SET TRANSACTION ISOLATION LEVEL ${iso}`);
            const rows = await claimOneSql(tx);
            singleS1 = Number(rows[0]!.job_id);
            stepSingle.signal("single_locked");
            await stepSingle.wait("single_s2_checked");
          });
          const ts2 = s2.begin(async (tx) => {
            await tx.unsafe(`SET TRANSACTION ISOLATION LEVEL ${iso}`);
            await stepSingle.wait("single_locked");
            const rows = await claimOneSql(tx);
            singleS2Count = rows.length;
            stepSingle.signal("single_s2_checked");
          });
          await Promise.all([ts1, ts2]);
          expect(singleS1).toBe(j3);
          expect(singleS2Count).toBe(0);

          // Concurrent GovernanceLedger.claimJob() across 2 independent instances + PartyBarrier over 4 ready jobs
          const batchIds = new Set<number>();
          for (let i = 0; i < 4; i++) {
            batchIds.add(await ledger.enqueueJob({ kind: "batch", flight_key: uid(`bfk-${i}`), input_hash: `bh-${i}`, lane: 1 }));
          }
          const ledger2 = new GovernanceLedger(OVERLAY_URL);
          try {
            const p = new PartyBarrier(2);
            const drain = async (lg: GovernanceLedger) => {
              await p.arrive("drain_go");
              const got: Array<{ job_id: number; fence: number }> = [];
              for (let k = 0; k < 5; k++) {
                const c = await lg.claimJob([1], 60);
                if (!c) break;
                got.push({ job_id: c.job_id, fence: c.fence });
              }
              return got;
            };
            const [g1, g2] = await Promise.all([drain(ledger), drain(ledger2)]);
            const allClaimed = [...g1, ...g2];
            expect(allClaimed.length).toBe(4);
            expect(new Set(allClaimed.map((x) => x.job_id))).toEqual(batchIds);
            expect(new Set(allClaimed.map((x) => x.fence)).size).toBe(4);
          } finally {
            await ledger2.close();
          }

          // Concurrent attachLease across 2 PgOverlayStore instances on LEASE_EXPIRED_UNVERIFIED node
          const leaseNodeId = uid("a3-lease");
          const ln = await overlay.ingestNode(mkNode(leaseNodeId, "lsha"), "setup");
          await overlay.attachLease(leaseNodeId, {
            level: "STATIC_VERIFIED",
            isolation: "MICROVM_ISOLATED",
            toolchain_sha: "tc-old",
            env_hw_profile_sha: "hw-1",
            dep_closure_sha: ln.dep_closure_sha,
            expires_at_iso: new Date(Date.now() - 10_000).toISOString(),
          });
          expect(await overlay.getEffectiveState(leaseNodeId)).toBe("LEASE_EXPIRED_UNVERIFIED");

          const storeB = new PgOverlayStore({ connectionUrl: OVERLAY_URL });
          try {
            const leaseParty = new PartyBarrier(2);
            const attachFresh = async (st: PgOverlayStore, tc: string) => {
              await leaseParty.arrive("attach_go");
              return st.attachLease(leaseNodeId, {
                level: "ORACLE_VERIFIED",
                isolation: "MICROVM_ISOLATED",
                toolchain_sha: tc,
                env_hw_profile_sha: "hw-1",
                dep_closure_sha: ln.dep_closure_sha,
                expires_at_iso: new Date(Date.now() + 300_000).toISOString(),
              });
            };
            const [lA, lB] = await Promise.all([attachFresh(overlay, "tc-a"), attachFresh(storeB, "tc-b")]);
            expect(lA.lease_id).not.toBe(lB.lease_id);
            expect(lA.created_seq).not.toBe(lB.created_seq);
            expect(await overlay.getEffectiveState(leaseNodeId)).toBe("FRESH");
          } finally {
            await storeB.close();
          }
        } finally {
          await s1.close();
          await s2.close();
        }
      });
    }
  });

  // =========================================================================
  // B. Deferred Constraint-Trigger Commit Failpoints + Lost-COMMIT-Ack Proxy
  //    + Real kill -9 & Post-Fault SQL Invariant Pack (S19-02, W3E-07)
  // =========================================================================
  describe("B. Commit Failpoints, Lost-COMMIT-Ack Proxy, Data Checksums & Real kill -9 (S19-02, W3E-07)", () => {
    test("B1: Deferred CONSTRAINT TRIGGER fires ONLY at COMMIT (fault_fired > 0) and rolls back atomically", async () => {
      const sql = new SQL({ url: OVERLAY_URL, max: 1 });
      const poisonPrefix = uid("fp-poison");
      const rootId = uid("fp-root");
      await overlay.ingestNode(mkNode(rootId, "fp-r"), "setup");
      const beforeCursor = await overlay.getCursor();
      let faultFired = 0;

      try {
        await sql.unsafe(`
          CREATE OR REPLACE FUNCTION bp_chaos_commit_failpoint() RETURNS trigger AS $$
          BEGIN
            IF NEW.logical_node_id LIKE '${poisonPrefix}%' THEN
              RAISE EXCEPTION 'BP_CHAOS_COMMIT_FAILPOINT_FIRED: %', NEW.logical_node_id;
            END IF;
            RETURN NEW;
          END;
          $$ LANGUAGE plpgsql;

          DROP TRIGGER IF EXISTS trg_bp_chaos_commit_fp ON bp_overlay_nodes;
          CREATE CONSTRAINT TRIGGER trg_bp_chaos_commit_fp
            AFTER INSERT ON bp_overlay_nodes
            DEFERRABLE INITIALLY DEFERRED
            FOR EACH ROW EXECUTE FUNCTION bp_chaos_commit_failpoint();
        `);

        // Proof 1: Inside a raw transaction, INSERT succeeds cleanly and exception fires ONLY AT COMMIT!
        const directPoisonId = `${poisonPrefix}-direct`;
        let insertSucceededBeforeCommit = false;
        try {
          await sql.begin(async (tx) => {
            await tx`
              INSERT INTO bp_overlay_nodes (
                logical_node_id, repo_id, git_commit_sha, dep_closure_sha, ir_schema_version,
                canonical_sha256, is_confirmed, source_time, state, overlay_seq
              ) VALUES (
                ${directPoisonId}, 'chaos', 's1', 'c1', '1.0.0', ${mkSha(directPoisonId)},
                true, clock_timestamp(), 'FRESH'::trust_state, 999999
              )
            `;
            insertSucceededBeforeCommit = true; // Deferred trigger has NOT fired yet!
          });
        } catch (err) {
          if (String(err).includes("BP_CHAOS_COMMIT_FAILPOINT_FIRED")) faultFired++;
          else throw err;
        }
        expect(insertSucceededBeforeCommit).toBe(true);
        expect(faultFired).toBe(1);

        // Proof 2: Full PgOverlayStore.commitWithCrossPlaneCas rolls back nodes, edges, events, and overlay_epoch!
        const casPoisonId = `${poisonPrefix}-cas`;
        try {
          await overlay.commitWithCrossPlaneCas({
            expected_cursor: beforeCursor,
            expected_dep_shas: { [rootId]: "fp-r" },
            node: mkNode(casPoisonId, "fp-c", [{ to_node_id: rootId, precision: "COMPILER_EXACT" }]),
            actor_id: "chaos-fp",
          });
        } catch (err) {
          if (String(err).includes("BP_CHAOS_COMMIT_FAILPOINT_FIRED")) faultFired++;
          else throw err;
        }
        expect(faultFired).toBe(2);

        // Atomic rollback assertions: 0 partial rows and unchanged logical_seq!
        const afterCursor = await overlay.getCursor();
        expect(afterCursor).toEqual(beforeCursor);
        const nodeCnt = (await sql`SELECT count(*)::int AS c FROM bp_overlay_nodes WHERE logical_node_id LIKE ${`${poisonPrefix}%`}`) as Array<{ c: number }>;
        const edgeCnt = (await sql`SELECT count(*)::int AS c FROM bp_overlay_edges WHERE from_node_id LIKE ${`${poisonPrefix}%`}`) as Array<{ c: number }>;
        const evCnt = (await sql`SELECT count(*)::int AS c FROM bp_overlay_events WHERE logical_node_id LIKE ${`${poisonPrefix}%`}`) as Array<{ c: number }>;
        expect(nodeCnt[0]!.c).toBe(0);
        expect(edgeCnt[0]!.c).toBe(0);
        expect(evCnt[0]!.c).toBe(0);
      } finally {
        await sql.unsafe(`
          DROP TRIGGER IF EXISTS trg_bp_chaos_commit_fp ON bp_overlay_nodes;
          DROP FUNCTION IF EXISTS bp_chaos_commit_failpoint();
        `);
        await sql.close();
      }
    });

    test("B2: Live node:net lost-COMMIT-ack proxy destroys client socket before COMMIT ack; retry gets deterministic CAS_CONFLICT", async () => {
      const rootId = uid("proxy-root");
      const targetId = uid("proxy-node");
      await overlay.ingestNode(mkNode(rootId, "pr-1"), "setup");
      const preCursor = await overlay.getCursor();

      const proxy = await startPgWireProxy(OVERLAY_HOST, OVERLAY_PORT, OVERLAY_DB);
      const proxyStore = new PgOverlayStore({ connectionUrl: proxy.url });
      try {
        // Warm connection before arming fault
        expect((await proxyStore.getCursor()).logical_seq).toBe(preCursor.logical_seq);

        const req = {
          expected_cursor: preCursor,
          expected_dep_shas: { [rootId]: "pr-1" },
          node: mkNode(targetId, "pn-1", [{ to_node_id: rootId, precision: "COMPILER_EXACT" }]),
          actor_id: "lost-ack-actor",
        };

        proxy.armDropNextCommitAck();
        let caughtErr: unknown = null;
        try {
          await proxyStore.commitWithCrossPlaneCas(req);
        } catch (err) {
          caughtErr = err;
        }
        expect(caughtErr).not.toBeNull();
        expect(proxy.getCommitFaultCount()).toBe(1);

        // Retry EXACT same CAS request with same expected_cursor -> deterministic CAS_CONFLICT (0 duplicate mutation!)
        const retryRes = await overlay.commitWithCrossPlaneCas(req);
        expect(retryRes.ok).toBe(false);
        if (!retryRes.ok) expect(retryRes.code).toBe("CAS_CONFLICT");

        // Verify node was durably committed on PG16 despite lost COMMIT ack, with exactly 1 NODE_INGESTED event!
        const committed = await overlay.getNode(targetId);
        expect(committed).toBeDefined();
        expect(committed?.state).toBe("FRESH");
        const evRows = (await overlay.sql`
          SELECT count(*)::int AS c FROM bp_overlay_events WHERE logical_node_id = ${targetId} AND event_kind = 'NODE_INGESTED'
        `) as Array<{ c: number }>;
        expect(evRows[0]!.c).toBe(1);
      } finally {
        await proxyStore.close().catch(() => {});
        await proxy.close();
      }
    });

    test("B3: Ephemeral PG16 --data-checksums + real kill -9 crash recovery + 5-point Post-Fault SQL Invariant Pack", async () => {
      // Confirm bp-forge-pg-test has data_checksums = off (fail-closed ok: false)
      const localCheck = await overlay.checkDataChecksums();
      expect(localCheck).toEqual({ ok: false, data_checksums: "off" });

      await withEphemeralPg({ db: "bp_overlay", checksums: true }, async (pg) => {
        const ephemUrl = pg.urlFor("bp_overlay");
        await applyMigrations(ephemUrl, "overlay");

        const ephemStore = new PgOverlayStore({ connectionUrl: ephemUrl });
        const ephemLedger = new GovernanceLedger(ephemUrl);
        let victimSql: SQL | null = new SQL({ url: ephemUrl, max: 1 });
        const durableId = uid("kill-durable");
        const ghostId = uid("kill-ghost");
        const badRootId = uid("kill-bad-root");
        const badChildId = uid("kill-bad-child");

        try {
          // 1. Checksums enabled on ephemeral PG16!
          const cs = await ephemStore.checkDataChecksums();
          expect(cs).toEqual({ ok: true, data_checksums: "on" });

          // 2. Seed committed graph, retracted ancestor + dependent, invalidated pause, and hash-chained ledger rows
          const badRoot = await ephemStore.ingestNode(mkNode(badRootId, "br1"), "seed");
          await ephemStore.ingestNode(
            mkNode(badChildId, "bc1", [{ to_node_id: badRootId, precision: "COMPILER_EXACT" }]),
            "seed",
          );
          await ephemStore.createApprovalPause({
            decision_id: "dec-kill-1",
            approved_ir_schema_version: "1.0.0",
            approved_contract_sha256: badRoot.canonical_sha256,
            risk: "R2",
            non_omittable_risks: ["auth"],
            render_sha256: "render-kill-1",
            shown_order: ["sq", "opt1"],
            author_model_family: "gemini",
          });
          await ephemStore.retractError(badRootId, "sec-owner");
          const durNode = await ephemStore.ingestNode(mkNode(durableId, "ok1"), "seed");
          expect(durNode.state).toBe("FRESH");

          await ephemLedger.append({ kind: "AUDIT", subject_id: "kill-ev-1", state: "RECORDED", actor_id: "chaos" });
          await ephemLedger.append({ kind: "AUDIT", subject_id: "kill-ev-2", state: "RECORDED", actor_id: "chaos" });

          // 3. Open uncommitted tx on dedicated backend PID, insert ghost node, then REAL kill -9 that backend PID!
          const hold = new StepBarrier();
          let victimPid = -1;
          const victimTx = victimSql
            .begin(async (tx) => {
              const p = (await tx`SELECT pg_backend_pid() AS pid`) as Array<{ pid: number }>;
              victimPid = Number(p[0]!.pid);
              await tx`UPDATE overlay_epoch SET logical_seq = logical_seq + 99 WHERE id = 1`;
              await tx`
                INSERT INTO bp_overlay_nodes (
                  logical_node_id, repo_id, git_commit_sha, dep_closure_sha, ir_schema_version,
                  canonical_sha256, is_confirmed, source_time, state, overlay_seq
                ) VALUES (
                  ${ghostId}, 'chaos', 'ghost', 'c-ghost', '1.0.0', ${mkSha(ghostId)},
                  true, clock_timestamp(), 'FRESH'::trust_state, 99999
                )
              `;
              hold.signal("uncommitted_written");
              await hold.wait("never_commits");
            })
            .catch(() => "KILLED_AS_EXPECTED");

          await hold.wait("uncommitted_written");
          expect(victimPid).toBeGreaterThan(1);

          const killRes = spawnSync("docker", ["exec", pg.cid, "sh", "-c", `kill -9 ${victimPid}`], { encoding: "utf8" });
          expect(killRes.status).toBe(0);
          hold.signal("never_commits");
          const victimOutcome = await victimTx;
          expect(victimOutcome).toBe("KILLED_AS_EXPECTED");
        } finally {
          await victimSql?.close().catch(() => {});
          victimSql = null;
          await ephemStore.close().catch(() => {});
          await ephemLedger.close().catch(() => {});
        }

        // 4. Wait for PG16 crash recovery to complete and run 5-point Post-Fault SQL Invariant Pack
        await waitPgReady(pg.cid, "bp_overlay", ephemUrl);
        const postStore = new PgOverlayStore({ connectionUrl: ephemUrl });
        const postLedger = new GovernanceLedger(ephemUrl);
        const postSql = new SQL({ url: ephemUrl, max: 1 });
        try {
          // Invariant 1: Committed node survived; uncommitted ghost rolled back
          expect((await postStore.getNode(durableId))?.state).toBe("FRESH");
          expect(await postStore.getNode(ghostId)).toBeUndefined();

          // Invariant 2: 0 orphaned edges
          const orphans = (await postSql`
            SELECT count(*)::int AS c
            FROM bp_overlay_edges e
            LEFT JOIN bp_overlay_nodes nf ON nf.logical_node_id = e.from_node_id
            LEFT JOIN bp_overlay_nodes nt ON nt.logical_node_id = e.to_node_id
            WHERE nf.logical_node_id IS NULL OR nt.logical_node_id IS NULL
          `) as Array<{ c: number }>;
          expect(orphans[0]!.c).toBe(0);

          // Invariant 3: 0 FRESH nodes whose ancestor is RETRACTED_NO_REPLACEMENT or TAINTED_PENDING_REVERIFY
          const freshLeaks = (await postSql`
            WITH RECURSIVE anc(child_id, anc_id) AS (
              SELECT e.from_node_id, e.to_node_id FROM bp_overlay_edges e WHERE e.kind = 'DEPENDS_ON'
              UNION
              SELECT a.child_id, e.to_node_id FROM anc a JOIN bp_overlay_edges e ON e.from_node_id = a.anc_id WHERE e.kind = 'DEPENDS_ON'
            )
            SELECT count(*)::int AS c
            FROM anc a
            JOIN v_node_verdict vc ON vc.logical_node_id = a.child_id
            JOIN v_node_verdict va ON va.logical_node_id = a.anc_id
            WHERE vc.effective_state = 'FRESH'
              AND va.effective_state IN ('RETRACTED_NO_REPLACEMENT', 'TAINTED_PENDING_REVERIFY')
          `) as Array<{ c: number }>;
          expect(freshLeaks[0]!.c).toBe(0);

          // Invariant 4: 0 APPROVED pauses pointing to retracted contracts
          const badApprovals = (await postSql`
            SELECT count(*)::int AS c
            FROM approval_pauses ap
            JOIN v_node_verdict v ON v.canonical_sha256 = ap.approved_contract_sha256
            WHERE ap.status = 'APPROVED'
              AND (v.effective_state = 'RETRACTED_NO_REPLACEMENT' OR v.verdict = 'RETRACTED')
          `) as Array<{ c: number }>;
          expect(badApprovals[0]!.c).toBe(0);

          // Invariant 5: Tamper-evident hash-chained GovernanceLedger intact
          const chain = await postLedger.verifyChain({ minCount: 2 });
          expect(chain.ok).toBe(true);
          expect(chain.broken_at_seq).toBeNull();
          expect(chain.reason).toBe("OK");
        } finally {
          await postStore.close();
          await postLedger.close();
          await postSql.close();
        }
      });
    }, 30_000);
  });

  // =========================================================================
  // C. Live pg_dump -Fc + pg_dumpall --globals-only -> pg_restore --create
  //    -> Restore-Fence Check -> Mandatory rotateEpoch() -> fact_index Rebuild
  //    -> Stale CAS Rejection Drill (S23-03)
  // =========================================================================
  describe("C. Live pg_dump / pg_restore --create Restore-Fence & Epoch Rotation Drill (S23-03)", () => {
    test("C1: pg_dumpall + pg_dump -Fc -> pg_restore --create trips restore fence, blocks stale CAS, rotates epoch, rebuilds fact_index", async () => {
      const drillRootId = uid("restore-root");
      const drillNode = await overlay.ingestNode(mkNode(drillRootId, "rd-1"), "restore-drill");
      expect(drillNode.state).toBe("FRESH");
      const preRestoreCursor = await overlay.getCursor();

      const tag = randomBytes(4).toString("hex");
      const containerDumpPath = `/tmp/bp_drill_${tag}.dump`;
      const hostTmpDir = mkdtempSync(join(tmpdir(), "bp-restore-drill-"));
      const hostDumpPath = join(hostTmpDir, "bp_drill.dump");

      try {
        // 1. pg_dumpall --globals-only from bp-forge-pg-test
        const globalsRes = spawnSync("docker", ["exec", PG_CONTAINER, "pg_dumpall", "-U", "bpforge", "--globals-only"], {
          encoding: "utf8",
        });
        expect(globalsRes.status).toBe(0);
        expect(globalsRes.stdout).toContain("bpforge");

        // 2. pg_dump -Fc -C from bp-forge-pg-test
        const dumpRes = spawnSync(
          "docker",
          ["exec", PG_CONTAINER, "pg_dump", "-U", "bpforge", "-Fc", "-C", "-f", containerDumpPath, "bp_overlay"],
          { encoding: "utf8" },
        );
        expect(dumpRes.status).toBe(0);

        const cpOut = spawnSync("docker", ["cp", `${PG_CONTAINER}:${containerDumpPath}`, hostDumpPath], { encoding: "utf8" });
        expect(cpOut.status).toBe(0);

        // 3. Restore via literal `pg_restore --create` into an ephemeral PG16 container with a guaranteed distinct db_oid!
        await withEphemeralPg({ db: "postgres", checksums: true }, async (pg) => {
          const admin = new SQL({ url: pg.urlFor("postgres"), max: 1 });
          try {
            // Bump OIDs so restored `bp_overlay` gets a genuinely different db_oid than bp-forge-pg-test's 16384!
            await admin.unsafe("CREATE DATABASE bp_oid_bump");
            await admin.unsafe("CREATE DATABASE bp_fact_restore");
          } finally {
            await admin.close();
          }
          await applyMigrations(pg.urlFor("bp_fact_restore"), "fact-index");

          const cpIn = spawnSync("docker", ["cp", hostDumpPath, `${pg.cid}:/tmp/bp_drill.dump`], { encoding: "utf8" });
          expect(cpIn.status).toBe(0);

          const restoreRes = spawnSync(
            "docker",
            ["exec", pg.cid, "pg_restore", "-U", "bpforge", "--create", "-d", "postgres", "/tmp/bp_drill.dump"],
            { encoding: "utf8" },
          );
          expect(restoreRes.status).toBe(0);

          const restoredOverlay = new PgOverlayStore({ connectionUrl: pg.urlFor("bp_overlay") });
          const restoredFact = new PgFactIndex(pg.urlFor("bp_fact_restore"));
          try {
            // 4. Restore fence MUST fail closed because db_oid changed!
            const fenceBefore = await restoredOverlay.checkRestoreFence();
            expect(fenceBefore.ok).toBe(false);
            expect(fenceBefore.stored_db_oid).not.toBeNull();
            expect(fenceBefore.live_db_oid).not.toBe(fenceBefore.stored_db_oid);

            // Pre-restore CAS MUST fail closed with STALE_EPOCH!
            const preRotateCas = await restoredOverlay.commitWithCrossPlaneCas({
              expected_cursor: preRestoreCursor,
              expected_dep_shas: { [drillRootId]: "rd-1" },
              node: mkNode(uid("restore-blocked"), "rb-1", [{ to_node_id: drillRootId, precision: "COMPILER_EXACT" }]),
              actor_id: "stale-client",
            });
            expect(preRotateCas.ok).toBe(false);
            if (!preRotateCas.ok) expect(preRotateCas.code).toBe("STALE_EPOCH");

            // 5. Mandatory rotateEpoch() clears restore fence with new overlay_epoch_uuid!
            const postRotateCursor = await restoredOverlay.rotateEpoch("restore-drill");
            expect(postRotateCursor.overlay_epoch_uuid).not.toBe(preRestoreCursor.overlay_epoch_uuid);
            expect(postRotateCursor.logical_seq).toBe(preRestoreCursor.logical_seq + 1);
            expect((await restoredOverlay.checkRestoreFence()).ok).toBe(true);

            // 6. Rebuild fact_index anchored to rotated cursor watermark
            const rebuildStats = await restoredFact.rebuildFromSnapshots(
              [
                {
                  snapshot_id: "snap-post-restore",
                  repo_id: "chaos-repo",
                  git_commit_sha: "rd-1",
                  tree_sha: "tree-rd-1",
                  overlay_cursor: postRotateCursor,
                  nodes: [
                    {
                      logical_node_id: drillRootId,
                      file_path: "restore.cpp",
                      symbol_name: drillRootId,
                      dep_closure_sha: drillNode.dep_closure_sha,
                      ir_schema_version: "1.0.0",
                      canonical_sha256: drillNode.canonical_sha256,
                      summary_text: "Restored contract root",
                      handles: {},
                    },
                  ],
                  edges: [],
                },
              ],
              { overlayCursor: postRotateCursor },
            );
            expect(rebuildStats.nodes).toBe(1);
            expect((await restoredFact.verifyWatermark(postRotateCursor, { [drillRootId]: drillNode.dep_closure_sha })).ok).toBe(true);
            const preWmCheck = await restoredFact.verifyWatermark(preRestoreCursor);
            expect(preWmCheck.ok).toBe(false);
            if (!preWmCheck.ok) expect(preWmCheck.code).toBe("FACT_INDEX_SKEW");

            // 7. Pre-restore stale CAS STILL rejects with STALE_EPOCH after rotation!
            const stillStaleCas = await restoredOverlay.commitWithCrossPlaneCas({
              expected_cursor: preRestoreCursor,
              expected_dep_shas: { [drillRootId]: "rd-1" },
              node: mkNode(uid("restore-still-stale"), "rs-1", [{ to_node_id: drillRootId, precision: "COMPILER_EXACT" }]),
              actor_id: "stale-client",
            });
            expect(stillStaleCas.ok).toBe(false);
            if (!stillStaleCas.ok) expect(stillStaleCas.code).toBe("STALE_EPOCH");

            // 8. Fresh CAS with post-rotate cursor SUCCEEDS!
            const freshId = uid("restore-fresh");
            const freshCas = await restoredOverlay.commitWithCrossPlaneCas({
              expected_cursor: postRotateCursor,
              expected_dep_shas: { [drillRootId]: "rd-1" },
              node: mkNode(freshId, "rf-1", [{ to_node_id: drillRootId, precision: "COMPILER_EXACT" }]),
              actor_id: "post-restore-client",
            });
            expect(freshCas.ok).toBe(true);
            if (freshCas.ok) {
              expect(freshCas.node.state).toBe("FRESH");
              expect(freshCas.cursor.overlay_epoch_uuid).toBe(postRotateCursor.overlay_epoch_uuid);
            }
          } finally {
            await restoredOverlay.close();
            await restoredFact.close();
          }
        });
      } finally {
        spawnSync("docker", ["exec", PG_CONTAINER, "rm", "-f", containerDumpPath], { encoding: "utf8" });
        rmSync(hostTmpDir, { recursive: true, force: true });
      }
    }, 30_000);
  });

  // =========================================================================
  // D. Bun.SQL Pool-Contamination & Additive-DDL 0A000 / Advisory-Lock Ban (W3E-05)
  // =========================================================================
  describe("D. Pool-Contamination, Additive-DDL 0A000 & Session Advisory-Lock Ban (W3E-05)", () => {
    test("D1: Static source audit across packages/ and forge/ finds 0 session-level pg_advisory_lock calls", () => {
      const banned: string[] = [];
      let xactLockCount = 0;
      const walk = (dir: string) => {
        for (const entry of readdirSync(dir, { withFileTypes: true })) {
          if (entry.name === "node_modules" || entry.name === ".git") continue;
          const full = join(dir, entry.name);
          if (entry.isDirectory()) walk(full);
          else if (/\.(ts|js|mjs|cjs|sql)$/.test(entry.name)) {
            const text = readFileSync(full, "utf8");
            if (/\bpg_(?:try_)?advisory_lock\s*\(/.test(text)) banned.push(full);
            const xactMatches = text.match(/\bpg_(?:try_)?advisory_xact_lock\s*\(/g);
            if (xactMatches) xactLockCount += xactMatches.length;
          }
        }
      };
      walk(resolve(REPO_ROOT, "packages"));
      walk(resolve(REPO_ROOT, "forge"));
      expect(banned).toEqual([]);
      expect(xactLockCount).toBeGreaterThanOrEqual(3); // non-vacuous proof walker scanned live SQL
    });

    test("D2: max=2 Bun.SQL pool survives SET LOCAL / REPEATABLE READ / aborted txns + additive DDL with 0 leaked settings & 0 0A000 errors", async () => {
      const pool = new SQL({ url: OVERLAY_URL, max: 2 });
      const tbl = `bp_chaos_ddl_${randomBytes(4).toString("hex")}`;
      try {
        await pool.unsafe(`CREATE TABLE ${tbl} (id int PRIMARY KEY, label text NOT NULL)`);
        await pool.unsafe(`INSERT INTO ${tbl} (id, label) VALUES (1, 'alpha'), (2, 'beta')`);

        // Warm prepared explicit-column SELECT across BOTH pooled connections before additive DDL
        const warmBefore = await Promise.all([
          pool.unsafe(`SELECT id, label FROM ${tbl} WHERE id = $1`, [1]),
          pool.unsafe(`SELECT id, label FROM ${tbl} WHERE id = $1`, [2]),
        ]);
        expect((warmBefore[0] as Array<{ label: string }>)[0]!.label).toBe("alpha");
        expect((warmBefore[1] as Array<{ label: string }>)[0]!.label).toBe("beta");

        // Interleave SET LOCAL search_path, SET LOCAL lock_timeout, REPEATABLE READ READ ONLY, and aborted txns
        for (let round = 0; round < 6; round++) {
          await Promise.all([
            pool.begin(async (tx) => {
              await tx.unsafe("SET LOCAL search_path = ''");
              await tx.unsafe("SET LOCAL lock_timeout = '500ms'");
              const sp = (await tx`
                SELECT pg_catalog.current_setting('search_path') AS sp,
                       pg_catalog.array_length(pg_catalog.current_schemas(false), 1) AS schema_cnt,
                       pg_catalog.current_setting('lock_timeout') AS lt
              `) as Array<{ sp: string; schema_cnt: number | null; lt: string }>;
              expect(sp[0]!.sp).toBe('""'); // PG16 renders empty search_path as quoted empty identifier
              expect(sp[0]!.schema_cnt).toBeNull();
              expect(sp[0]!.lt).toBe("500ms");
            }),
            pool
              .begin(async (tx) => {
                await tx.unsafe("SET LOCAL lock_timeout = '500ms'");
                await tx.unsafe("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY");
                const iso = (await tx`SELECT current_setting('transaction_isolation') AS iso, current_setting('transaction_read_only') AS ro`) as Array<{
                  iso: string;
                  ro: string;
                }>;
                expect(iso[0]!.iso).toBe("repeatable read");
                expect(iso[0]!.ro).toBe("on");
                if (round % 2 === 0) throw new Error("INTENTIONAL_POOL_ABORT");
              })
              .catch((err) => {
                if (!String(err).includes("INTENTIONAL_POOL_ABORT")) throw err;
              }),
          ]);
        }

        // Verify ZERO leaked session state across BOTH pooled connections!
        const checkParty = new PartyBarrier(2);
        const inspectConn = async () =>
          pool.begin(async (tx) => {
            await checkParty.arrive("inspect_both_conns");
            const r = (await tx`
              SELECT current_setting('search_path') AS sp,
                     array_length(current_schemas(false), 1) AS schema_cnt,
                     current_setting('lock_timeout') AS lt,
                     current_setting('transaction_isolation') AS iso,
                     current_setting('transaction_read_only') AS ro,
                     (SELECT count(*)::int FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid()) AS adv
            `) as Array<{ sp: string; schema_cnt: number | null; lt: string; iso: string; ro: string; adv: number }>;
            return r[0]!;
          });
        const [c1, c2] = await Promise.all([inspectConn(), inspectConn()]);
        for (const c of [c1, c2]) {
          expect(c.sp).toContain("public");
          expect(c.schema_cnt).toBeGreaterThanOrEqual(1);
          expect(c.lt).toBe("0");
          expect(c.iso).toBe("read committed");
          expect(c.ro).toBe("off");
          expect(c.adv).toBe(0);
        }

        // Additive DDL followed by repeated explicit-column parameterized SELECTs across pooled connections (0 0A000 errors!)
        await pool.unsafe(`ALTER TABLE ${tbl} ADD COLUMN extra_tag text NOT NULL DEFAULT 'v2'`);
        await pool.unsafe(`ALTER TABLE ${tbl} ADD COLUMN extra_num int NOT NULL DEFAULT 7`);

        for (let i = 0; i < 12; i++) {
          const id = (i % 2) + 1;
          const rows = (await pool.unsafe(`SELECT id, label FROM ${tbl} WHERE id = $1`, [id])) as Array<{
            id: number;
            label: string;
          }>;
          expect(rows.length).toBe(1);
          expect(rows[0]!.label).toBe(id === 1 ? "alpha" : "beta");
        }
      } finally {
        await pool.unsafe(`DROP TABLE IF EXISTS ${tbl}`).catch(() => {});
        await pool.close();
      }
    });
  });

  // =========================================================================
  // E. TS canonicalJson <-> PG jsonb Round-Trip Hash Guard (W3E-07)
  // =========================================================================
  describe("E. TS canonicalJson <-> PG jsonb Round-Trip Hash Guard (W3E-07)", () => {
    test("E1: verifyCanonicalJsonbRoundTrip preserves SHA-256 across key permutations, Unicode BMP + astral emoji, -0, booleans & arrays", async () => {
      const permA = {
        z: 1,
        a: -0,
        nested: { y: true, b: false, emptyObj: {}, emptyArr: [] },
        unicode: { bmp: "café 日本語 Ω مرحبا", astral: "🚀✨👨‍👩‍👧‍👦𐐷", escaped: 'line1\n"quoted"\\slash' },
        arr: [-0, 0, 1, -42, 3.14159, null, true, false, { k2: "v2", k1: "v1" }],
      };
      const permB = {
        arr: [0, -0, 1, -42, 3.14159, null, true, false, { k1: "v1", k2: "v2" }],
        unicode: { escaped: 'line1\n"quoted"\\slash', astral: "🚀✨👨‍👩‍👧‍👦𐐷", bmp: "café 日本語 Ω مرحبا" },
        nested: { emptyArr: [], emptyObj: {}, b: false, y: true },
        a: 0,
        z: 1,
      };
      const samples: Array<Record<string, unknown>> = [
        permA,
        permB,
        { deep: { l1: { l2: { l3: [{ b: -0, a: [true, false, null] }] } } } },
        { constructor: "safe", toString: "safe", hasOwnProperty: 123, astralKey: "𐐷" },
      ];

      const results = [];
      for (const s of samples) {
        const res = await overlay.verifyCanonicalJsonbRoundTrip(s);
        expect(res.ok).toBe(true);
        expect(res.before_sha).toBe(res.after_sha);
        expect(res.before_sha).toMatch(/^[0-9a-f]{64}$/);
        results.push(res);
      }
      // Key-permuted + (-0 vs 0) equivalents MUST produce identical canonical hashes!
      expect(results[0]!.before_sha).toBe(results[1]!.before_sha);
      expect(results[0]!.after_sha).toBe(results[1]!.after_sha);
    });
  });

  // =========================================================================
  // F. EXPLAIN (FORMAT JSON, BUFFERS) Seq-Scan + <= 3 SQL Query Budget Gate
  //    on 120-Node Deep Ancestor DAG (S11-01, W3E-15)
  // =========================================================================
  describe("F. EXPLAIN (FORMAT JSON, BUFFERS) Seq-Scan & <= 3 SQL Query Budget on 120-Node DAG (S11-01, W3E-15)", () => {
    test("F1: 120-node DAG + ANALYZE has 0 Seq Scans on hot indexed lookups and <= 3 SQL statements for ancestor check + effective state", async () => {
      const prefix = uid("dag120");
      const padPrefix = uid("pad");
      const seedSql = new SQL({ url: OVERLAY_URL, max: 1 });
      try {
        // Seed 120-node linear ancestor DAG + 380 padding nodes/edges in ONE fast ACID batch so PG16 uses Index Scans!
        await seedSql.begin(async (tx) => {
          await tx`
            INSERT INTO bp_overlay_nodes (
              logical_node_id, repo_id, git_commit_sha, dep_closure_sha, ir_schema_version,
              canonical_sha256, is_confirmed, source_time, state, overlay_seq
            )
            SELECT ${prefix} || '-' || g, 'dag-repo', 'sha-' || g, 'cl-' || g, '1.0.0',
                   'sha256:' || md5(${prefix} || '-' || g) || md5('b:' || ${prefix} || '-' || g),
                   true, clock_timestamp(), 'FRESH'::trust_state, g
            FROM generate_series(0, 119) AS g
          `;
          await tx`
            INSERT INTO bp_overlay_edges (from_node_id, to_node_id, kind, precision_tier, created_seq)
            SELECT ${prefix} || '-' || g, ${prefix} || '-' || (g - 1), 'DEPENDS_ON'::edge_kind, 'COMPILER_EXACT', g
            FROM generate_series(1, 119) AS g
          `;
          await tx`
            INSERT INTO bp_overlay_nodes (
              logical_node_id, repo_id, git_commit_sha, dep_closure_sha, ir_schema_version,
              canonical_sha256, is_confirmed, source_time, state, overlay_seq
            )
            SELECT ${padPrefix} || '-' || g, 'pad-repo', 'psha-' || g, 'pcl-' || g, '1.0.0',
                   'sha256:' || md5(${padPrefix} || '-' || g) || md5('p:' || ${padPrefix} || '-' || g),
                   true, clock_timestamp(), 'FRESH'::trust_state, 1000 + g
            FROM generate_series(0, 399) AS g
          `;
          await tx`
            INSERT INTO bp_overlay_edges (from_node_id, to_node_id, kind, precision_tier, created_seq)
            SELECT ${padPrefix} || '-' || g, ${padPrefix} || '-' || (g - 1), 'DEPENDS_ON'::edge_kind, 'COMPILER_EXACT', 1000 + g
            FROM generate_series(1, 399) AS g
          `;
        });
        await seedSql.unsafe("ANALYZE bp_overlay_nodes, bp_overlay_edges, verification_leases, bp_ledger");
      } finally {
        await seedSql.close();
      }

      // 1. EXPLAIN (FORMAT JSON, BUFFERS) on indexed PK lookup -> 0 Seq Scans on bp_overlay_nodes!
      const pkExplain = await overlay.explainPlan("SELECT * FROM bp_overlay_nodes WHERE logical_node_id = $1", [`${prefix}-119`]);
      expect(pkExplain.plan).toBeTruthy();
      expect(pkExplain.seq_scan_tables).not.toContain("bp_overlay_nodes");
      expect(pkExplain.seq_scan_tables).toEqual([]);
      expect(pkExplain.shared_hit_blocks).toBeGreaterThanOrEqual(0);
      expect(pkExplain.shared_read_blocks).toBeGreaterThanOrEqual(0);

      // 2. EXPLAIN (FORMAT JSON, BUFFERS) on reverse edge index lookup -> 0 Seq Scans on bp_overlay_edges!
      const revEdgeExplain = await overlay.explainPlan(
        "SELECT from_node_id FROM bp_overlay_edges WHERE to_node_id = $1 AND kind = 'DEPENDS_ON'::edge_kind",
        [`${prefix}-0`],
      );
      expect(revEdgeExplain.seq_scan_tables).not.toContain("bp_overlay_edges");
      expect(revEdgeExplain.seq_scan_tables).toEqual([]);

      // 3. Non-vacuous canary: unindexed column filter DOES report bp_overlay_nodes in seq_scan_tables!
      const unindexedExplain = await overlay.explainPlan("SELECT logical_node_id FROM bp_overlay_nodes WHERE repo_id = $1", ["dag-repo"]);
      expect(unindexedExplain.seq_scan_tables).toContain("bp_overlay_nodes");

      // 4. Wire-protocol SQL query counter proving <= 3 SQL statements for hasIneligibleAncestorTx + getEffectiveState
      //    on a 120-ancestor DAG AND exact O(1) query count on full ingestNode (zero N+1 loop)!
      const proxy = await startPgWireProxy(OVERLAY_HOST, OVERLAY_PORT, OVERLAY_DB);
      const countedStore = new PgOverlayStore({ connectionUrl: proxy.url });
      try {
        // Warm connection
        expect(await countedStore.getEffectiveState(`${prefix}-0`)).toBe("FRESH");

        // Measure getEffectiveState + single-CTE hasIneligibleAncestorTx on 120-ancestor DAG
        proxy.resetQueryCounts();
        const leafState = await countedStore.getEffectiveState(`${prefix}-119`);
        expect(leafState).toBe("FRESH");
        const hasBad = await countedStore.sql.begin(async (tx) =>
          (
            countedStore as unknown as {
              hasIneligibleAncestorTx: (t: SQL, deps: ReadonlyArray<string>) => Promise<boolean>;
            }
          ).hasIneligibleAncestorTx(tx, [`${prefix}-119`]),
        );
        expect(hasBad).toBe(false);
        const budgetStats = proxy.getExecutedQueries();
        expect(budgetStats.nonTxControl).toBeLessThanOrEqual(3);
        expect(budgetStats.nonTxControl).toBe(2); // 1 for getEffectiveState + 1 for single-CTE hasIneligibleAncestorTx!

        // Compare full ingestNode SQL query count on depth-1 vs depth-120 ancestor chain -> IDENTICAL O(1) count (0 N+1)!
        proxy.resetQueryCounts();
        const shallowNode = await countedStore.ingestNode(
          mkNode(uid("dag-shallow"), "sh-1", [{ to_node_id: `${prefix}-0`, precision: "COMPILER_EXACT" }]),
          "budget-test",
        );
        const shallowCount = proxy.getExecutedQueries().nonTxControl;
        expect(shallowNode.state).toBe("FRESH");

        proxy.resetQueryCounts();
        const deepNode = await countedStore.ingestNode(
          mkNode(uid("dag-deep"), "dp-1", [{ to_node_id: `${prefix}-119`, precision: "COMPILER_EXACT" }]),
          "budget-test",
        );
        const deepCount = proxy.getExecutedQueries().nonTxControl;
        expect(deepNode.state).toBe("FRESH");
        expect(deepCount).toBe(shallowCount); // Exact O(1) independent of 120-hop DAG depth!

        // Retract root dag-0 -> ingesting a new child depending on deepNode MUST taint in the same O(1) query count!
        const taintedDeps = await countedStore.retractError(`${prefix}-0`, "sec-owner");
        expect(taintedDeps.length).toBeGreaterThanOrEqual(120);

        proxy.resetQueryCounts();
        const afterRetractLeaf = await countedStore.ingestNode(
          mkNode(uid("dag-after-retract"), "dp-2", [{ to_node_id: deepNode.logical_node_id, precision: "COMPILER_EXACT" }]),
          "budget-test",
        );
        const afterRetractCount = proxy.getExecutedQueries().nonTxControl;
        expect(afterRetractLeaf.state).toBe("TAINTED_PENDING_REVERIFY");
        expect(afterRetractLeaf.taint_flags).toContain("ANCESTOR_INELIGIBLE");
        expect(afterRetractCount).toBe(shallowCount);
      } finally {
        await countedStore.close();
        await proxy.close();
      }
    });
  });
});
