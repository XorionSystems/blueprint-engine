/**
 * bp-ingest — Track 1 pipeline: repo + databases + migrations + codebase => deterministic IngestBundle.
 * Binds live `PgOverlayStore` cursor (and optional Fact Index write) when `--overlay-url` is supplied;
 * otherwise emits explicit `UNBOUND_LOCAL_SNAPSHOT` cursor rejected by actuation gates (W3E-08).
 */
import { existsSync } from "node:fs";
import { isAbsolute, resolve } from "node:path";
import { PgFactIndex } from "../../fact-index/src/pg-fact-index.ts";
import { PgOverlayStore } from "../../overlay/src/pg-store.ts";
import type { OverlayCursor } from "../../overlay/src/types.ts";
import { serializePrefixSafeEnvelope, validateEnvelopeJson, type CanonicalEnvelope } from "../../query-plane/src/envelope.ts";
import { clipUtf8 } from "../../query-plane/src/mcp.ts";
import { canonicalJson, cmpCodeUnit, sha256Hex } from "../../shared/src/canonical.ts";
import { CPP_RE, SEAM_CODE_RE, ingestCodebase, mkBlock, type CodebaseIntake, type IngestBlock, type IngestCodebaseOptions } from "./codebase-intake.ts";
import { SQLITE_VERSION_FLOOR, SqliteVersionFloorError, auditSqliteSafety, ingestMigrationDir, ingestPostgresSchema, ingestSqliteSchema, type MigrationDirResult, type PgSchema, type SqliteSchema } from "./db-intake.ts";
import { ingestGitRepo, type IngestedRepo } from "./repo-intake.ts";

export interface RunBpIngestOptions {
  repoRoot: string;
  postgresUrls?: string[];
  sqlitePaths?: string[];
  sqliteSafetyOpts?: { maxFkOrphans?: number; maxWalBytes?: number; maxFkScanBytes?: number; filesystemType?: string };
  migrationDirs?: string[];
  /** Optional live Postgres Overlay DB URL to bind cursor & ingest repo contract node. */
  overlayUrl?: string;
  /** Optional live Postgres Fact Index DB URL to index the ingested repo node with watermark. */
  factUrl?: string;
  /** Optional codebase frontend limits (maxClangFiles, frontendTimeoutMs). */
  codebaseOpts?: IngestCodebaseOptions;
}

export type DatabaseResult = PgSchema | SqliteSchema | { kind: "postgres" | "sqlite"; target: string; error: string; schema_sha256: null };

export interface IngestBundle {
  bundle_sha256: string;
  repo: IngestedRepo;
  databases: DatabaseResult[];
  migrations: MigrationDirResult[];
  codebase: CodebaseIntake;
  blocks: IngestBlock[];
  cursor: OverlayCursor;
  /** Serialized CanonicalEnvelope (`_prefix` first), validated against `schemas/envelope.schema.json`. */
  envelope: string;
}

const dbName = (url: string): string => { try { return decodeURIComponent(new URL(url).pathname.replace(/^\//, "")) || "(unknown)"; } catch { return "(unparseable-url)"; } };

const MIGRATION_HINTS: Record<string, [string, string]> = {
  MIGRATION_DUPLICATE_PREFIX: ["two or more migrations share a numeric prefix", "Rename the later file(s) to the next free numeric prefix (e.g. 004_b.sql -> 005_b.sql) so every prefix is unique."],
  MIGRATION_NON_NUMERIC_PREFIX: ["a migration has no numeric prefix", "Rename the file to `NNN_name.sql` with the next free number so it has a defined apply order."],
  MIGRATION_LEXICAL_ORDER_MISMATCH: ["numeric and lexical order differ", "Zero-pad all migration prefixes to equal width (e.g. 9_x.sql -> 009_x.sql)."],
  MIGRATION_GAP_OVERFLOW: ["migration numbering gap exceeds safe enumeration cap", "Use compact sequential prefixes (0001, 0002, ...) without massive numeric jumps."],
  MIGRATION_SYMLINK_REJECTED: ["symlinked .sql migration file rejected", "Replace symlinked migration files with regular files committed inside the migrations directory."],
};

const SQLITE_SAFETY_HINTS: Record<string, [string, string]> = {
  SQLITE_FK_ORPHANS_FOUND: ["foreign-key orphan rows detected by PRAGMA foreign_key_check", "Repair or remove orphaned child rows and enable PRAGMA foreign_keys = ON before re-running `bp-ingest`."],
  SQLITE_FK_CHECK_SKIPPED_OVERSIZED: ["database exceeds safe synchronous foreign-key scan size", "Run `PRAGMA foreign_key_check` offline or pass a bounded copy to `bp-ingest`."],
  WAL_CHECKPOINT_STARVATION: ["SQLite WAL file exceeds safe checkpoint threshold", "Run `PRAGMA wal_checkpoint(TRUNCATE)` after closing long-lived readers, then re-run `bp-ingest`."],
  UNSAFE_SQLITE_WAL_FILESYSTEM: ["SQLite WAL mode detected on an unsafe network/shared filesystem", "Move the SQLite database to a local POSIX filesystem or switch `PRAGMA journal_mode = DELETE`."],
};

export async function runBpIngest(opts: RunBpIngestOptions): Promise<IngestBundle> {
  const repoRoot = resolve(opts.repoRoot);
  const blocks: IngestBlock[] = [];
  const repo = await ingestGitRepo(repoRoot);
  for (const ex of repo.excluded) {
    if (ex.reason === "UNSAFE_PATH") {
      blocks.push(mkBlock("UNSAFE_REPO_PATH", `repo:${ex.path}`, `Rejected unsafe repository tree path "${ex.path}".`, "Remove path traversal or absolute path entries from the git tree before re-running `bp-ingest`."));
    } else if (ex.reason === "SUBMODULE" || SEAM_CODE_RE.test(ex.path)) {
      blocks.push(mkBlock("SEAM_COVERAGE_INCOMPLETE", `repo:${ex.path}`, `Excluded seam/source target "${ex.path}" (${ex.reason}) skipped scan.`, `Split, normalize, or inline "${ex.path}" (${ex.reason}) so it can be scanned completely.`));
      if (ex.reason === "SUBMODULE" || CPP_RE.test(ex.path)) {
        blocks.push(mkBlock("CLOSURE_INCOMPLETE_UNVERIFIED", `repo:${ex.path}`, `Excluded C/C++ source "${ex.path}" (${ex.reason}) leaves closure unverified.`, `Split, normalize, or remove "${ex.path}" (${ex.reason}) so C/C++ closure can be hashed.`));
      }
    }
  }

  const databases: DatabaseResult[] = [];
  for (const url of opts.postgresUrls ?? []) {
    const name = dbName(url);
    try {
      databases.push(await ingestPostgresSchema(url));
    } catch (e) {
      databases.push({ kind: "postgres", target: name, error: (e as Error).name, schema_sha256: null });
      blocks.push(mkBlock("PG_INTROSPECTION_FAILED", `postgres:${name}`, `Could not introspect Postgres database "${name}".`, `Verify the database "${name}" accepts connections for the supplied role (psql -c 'select 1') and re-run with a reachable --pg URL.`));
    }
  }
  for (const p of opts.sqlitePaths ?? []) {
    const abs = resolve(p);
    const label = abs.split("/").pop()!;
    let opened = true;
    try {
      databases.push(ingestSqliteSchema(abs));
    } catch (e) {
      const floor = e instanceof SqliteVersionFloorError;
      opened = floor;
      databases.push({ kind: "sqlite", target: label, error: floor ? "SQLITE_VERSION_FLOOR" : (e as Error).message.split(":")[0]!, schema_sha256: null });
      blocks.push(
        floor
          ? mkBlock("SQLITE_VERSION_FLOOR", `sqlite:${label}`, (e as Error).message, `Upgrade the linked SQLite to >= ${SQLITE_VERSION_FLOOR} (and not the withdrawn 3.52.0), then re-run.`)
          : mkBlock("SQLITE_INTROSPECTION_FAILED", `sqlite:${label}`, `Could not open SQLite file "${label}" read-only.`, `Confirm the path exists and is a readable SQLite database, then pass it again via --sqlite.`),
      );
    }
    if (opened && existsSync(abs)) {
      try {
        const audit = auditSqliteSafety(abs, opts.sqliteSafetyOpts);
        for (const flag of audit.flags) {
          const [why, hint] = SQLITE_SAFETY_HINTS[flag]!;
          blocks.push(mkBlock(flag, `sqlite:${label}`, `${label}: ${why} (fs=${audit.filesystem_type}, wal=${audit.wal_bytes}B, fk_orphans=${audit.fk_orphans_found}).`, hint));
        }
      } catch {
        blocks.push(mkBlock("SQLITE_SAFETY_AUDIT_FAILED", `sqlite:${label}`, `Could not run W3E-06 safety audit on "${label}".`, `Verify read access to "${label}" and its -wal/-shm sidecars, then re-run.`));
      }
    }
  }

  const migrations: MigrationDirResult[] = [];
  for (const d of opts.migrationDirs ?? []) {
    const abs = isAbsolute(d) ? d : existsSync(resolve(repoRoot, d)) ? resolve(repoRoot, d) : resolve(d);
    if (!existsSync(abs)) {
      blocks.push(mkBlock("MIGRATION_DIR_MISSING", `migrations:${d}`, `Migration directory "${d}" does not exist.`, `Pass an existing directory (absolute, or relative to the repo root) via --migrations.`));
      continue;
    }
    const m = ingestMigrationDir(abs);
    migrations.push(m);
    for (const flag of m.flags) {
      const [why, hint] = MIGRATION_HINTS[flag]!;
      blocks.push(mkBlock(flag, `migrations:${m.dir_name}`, `${m.dir_name}: ${why}.`, hint));
    }
  }

  const codebase = await ingestCodebase(repoRoot, repo, opts.codebaseOpts);
  blocks.push(...codebase.blocks);
  blocks.sort((a, b) => cmpCodeUnit(a.code + "\0" + a.scope, b.code + "\0" + b.scope));

  const bundle_sha256 = sha256Hex(canonicalJson({ v: "bp-ingest-bundle/1", repo_sha256: repo.repo_sha256, databases: databases.map((d) => ({ kind: d.kind, sha: d.schema_sha256, error: "error" in d ? d.error : null })), migrations: migrations.map((m) => m.migrations_sha256), codebase_sha256: codebase.codebase_sha256, blocks }));

  const codes = [...new Set(blocks.map((b) => b.code))].sort();
  const HIGH_SEVERITY_BLOCKS = new Set(["UNSAFE_REPO_PATH", "SEAM_COVERAGE_INCOMPLETE", "MIGRATION_DUPLICATE_PREFIX", "MIGRATION_SYMLINK_REJECTED", "SQLITE_FK_ORPHANS_FOUND", "UNSAFE_SQLITE_WAL_FILESYSTEM"]);

  // W3E-08: Bind real PgOverlayStore cursor when --overlay-url is supplied; never fabricate "bp-ingest".
  let cursor: OverlayCursor = { overlay_epoch_uuid: "UNBOUND_LOCAL_SNAPSHOT", logical_seq: 0 };
  if (opts.overlayUrl) {
    const overlay = new PgOverlayStore({ connectionUrl: opts.overlayUrl });
    try {
      const closureComplete = !codes.includes("CLOSURE_INCOMPLETE_UNVERIFIED"), nodeId = `repo:${repo.repo_id}`, depClosureSha = codebase.closure.closure_hash ?? `sha256:${bundle_sha256}`, srcTime = new Date().toISOString();
      const nonOmit = codes.includes("MIGRATION_DUPLICATE_PREFIX") ? (["schema_drop"] as const) : [];
      const driftFlags = codes.slice(0, 8), taintFlags = blocks.length > 0 ? ["INGEST_BLOCKS_PRESENT"] : [];
      const verified = codebase.graph.nodes.filter((n) => n.precision_tier === "COMPILER_EXACT" || n.precision_tier === "SCHEMA_VERIFIED");
      const verifiedIds = new Set(verified.map((n) => n.logical_node_id)), verifiedById = new Map(verified.map((n) => [n.logical_node_id, n]));
      const depsByFrom = new Map<string, Array<{ to_node_id: string; precision: "COMPILER_EXACT" | "SCHEMA_VERIFIED" }>>();
      const addDep = (from: string, to: string, precision: "COMPILER_EXACT" | "SCHEMA_VERIFIED") => {
        const list = depsByFrom.get(from) ?? depsByFrom.set(from, []).get(from)!;
        if (!list.some((d) => d.to_node_id === to)) list.push({ to_node_id: to, precision });
      };
      for (const e of codebase.graph.edges) {
        if ((e.edge_kind === "INCLUDES" || e.edge_kind === "EXPOSES_SEAM" || e.edge_kind === "CALLS") && (e.precision_tier === "COMPILER_EXACT" || e.precision_tier === "SCHEMA_VERIFIED") && verifiedIds.has(e.to_node_id)) {
          addDep(e.from_node_id, e.to_node_id, e.precision_tier);
        }
      }
      for (const n of verified) if (n.kind === "cpp_header" || n.kind === "cpp_function" || n.kind === "cpp_record") addDep(nodeId, n.logical_node_id, n.precision_tier as "COMPILER_EXACT" | "SCHEMA_VERIFIED");
      // Topological order (headers/seams & callees before dependents, repo root last) in ONE transaction.
      const orderedVerified: typeof verified = [], seenV = new Set<string>();
      const visitV = (id: string) => { if (seenV.has(id)) return; seenV.add(id); for (const d of depsByFrom.get(id) ?? []) visitV(d.to_node_id); const n = verifiedById.get(id); if (n) orderedVerified.push(n); };
      for (const n of verified) if (n.kind === "cpp_header" || n.kind === "seam") visitV(n.logical_node_id);
      for (const n of verified) visitV(n.logical_node_id);
      const batchNodes = [
        ...orderedVerified.map((n) => ({ logical_node_id: n.logical_node_id, repo_id: repo.repo_id, git_commit_sha: repo.commit_sha, dep_closure_sha: depClosureSha, ir_schema_version: "1.0.0", canonical_sha256: `sha256:${sha256Hex(canonicalJson(n))}`, is_confirmed: blocks.length === 0, source_time: srcTime, deps: depsByFrom.get(n.logical_node_id) ?? [], closure_complete: closureComplete, non_omittable_risks: nonOmit, drift_flags: driftFlags, taint_flags: taintFlags })),
        { logical_node_id: nodeId, repo_id: repo.repo_id, git_commit_sha: repo.commit_sha, dep_closure_sha: depClosureSha, ir_schema_version: "1.0.0", canonical_sha256: `sha256:${bundle_sha256}`, is_confirmed: blocks.length === 0, source_time: srcTime, deps: depsByFrom.get(nodeId) ?? [], closure_complete: closureComplete, non_omittable_risks: nonOmit, drift_flags: driftFlags, taint_flags: taintFlags },
      ];
      const driftEvents = closureComplete && blocks.length > 0 ? [{ kind: "INGEST_BLOCK", severity: (codes.some((c) => HIGH_SEVERITY_BLOCKS.has(c)) ? "HIGH" : "MEDIUM") as "HIGH" | "MEDIUM" }] : [];
      cursor = await overlay.ingestBatchWithDrift(batchNodes, driftEvents, "bp-ingest");
      if (opts.factUrl) {
        const fact = new PgFactIndex(opts.factUrl);
        try {
          const rootFactNode = { logical_node_id: nodeId, file_path: ".", symbol_name: repo.repo_id, dep_closure_sha: depClosureSha, ir_schema_version: "1.0.0", canonical_sha256: `sha256:${bundle_sha256}`, summary_text: clipUtf8(`bp-ingest ${repo.commit_sha.slice(0, 12)}: ${repo.files.length} files, ${codebase.graph.nodes.length} symbols, ${codebase.graph.edges.length} edges, ${blocks.length} block(s)`, 900).text, handles: { bundle: `bp://handle/ingest/${bundle_sha256.slice(0, 16)}` } };
          const symbolFactNodes = codebase.graph.nodes.map((n) => ({ logical_node_id: n.logical_node_id, file_path: n.file_path, symbol_name: n.symbol_name, dep_closure_sha: depClosureSha, ir_schema_version: "1.0.0", canonical_sha256: `sha256:${sha256Hex(canonicalJson(n))}`, summary_text: clipUtf8(`[${n.kind}/${n.precision_tier}] ${n.summary_text}`, 900).text, handles: {} }));
          await fact.upsertSnapshotBatch({ snapshot_id: `snap:${repo.repo_id}:${repo.commit_sha}`, repo_id: repo.repo_id, git_commit_sha: repo.commit_sha, tree_sha: repo.tree_sha, overlay_cursor: cursor }, [rootFactNode, ...symbolFactNodes], codebase.graph.edges);
        } finally { await fact.close(); }
      }
    } finally { await overlay.close(); }
  }

  const envelope = serializePrefixSafeEnvelope(buildEnvelope(bundle_sha256, repo, databases.length, migrations.length, blocks, codes, cursor));
  const check = validateEnvelopeJson(envelope);
  if (!check.ok) throw new Error(`INGEST_ENVELOPE_INVALID: ${check.errors.join(",")}`);
  return { bundle_sha256, repo, databases, migrations, codebase, blocks, cursor, envelope };
}

function buildEnvelope(
  sha: string, repo: IngestedRepo, nDb: number, nMig: number, blocks: IngestBlock[], codes: string[], cursor: OverlayCursor,
): CanonicalEnvelope {
  const dupMig = codes.includes("MIGRATION_DUPLICATE_PREFIX");
  const summary = `bp-ingest ${repo.commit_sha.slice(0, 12)}: ${repo.files.length} files, ${repo.excluded.length} excluded, ${nDb} db, ${nMig} migration dir(s), ${blocks.length} block(s): ${codes.join(",")}`;
  return {
    _prefix: {
      overlay_cursor: cursor, contract_sha256: `sha256:${sha}`, ir_schema_version: "1.0.0",
      freshness_state: codes.includes("CLOSURE_INCOMPLETE_UNVERIFIED") ? "CLOSURE_INCOMPLETE_UNVERIFIED" : blocks.length ? "SUSPECTED" : "FRESH",
      taint_flags: [], non_omittable_risks: dupMig ? ["schema_drop"] : [], drift_flags: codes.slice(0, 8),
      omitted_sections_count: Math.max(0, codes.length - 8), retrieval_precedence: "CONFIRMED_FIRST",
      advisory_headers: [`X-Blueprint-Ingest: blocks=${blocks.length}`],
    },
    summary: clipUtf8(summary, 900).text, handles: { bundle: `bp://handle/ingest/${sha.slice(0, 16)}` },
  };
}

const INGEST_USAGE =
  "usage: bp-ingest [--repo DIR] [--pg URL]... [--sqlite FILE]... [--migrations DIR]... [--overlay-url URL] [--fact-url URL] [--max-clang-files N] [--frontend-timeout-ms N] [--tu-cache-dir DIR|off] [--max-graph-nodes N] [--max-graph-edges N] [--json] [--help]\n" +
  "  env: BP_OVERLAY_URL, BP_FACT_URL, BP_TU_CACHE_DIR (used when corresponding CLI flags are omitted)";

function parseIntFlag(flag: string, raw: string, min: number): number {
  if (!/^\d+$/.test(raw)) throw new Error(`${flag} must be an integer >= ${min}`);
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < min) throw new Error(`${flag} must be an integer >= ${min}`);
  return n;
}

function parseArgs(argv: string[]) {
  const o = {
    repo: process.cwd(), pg: [] as string[], sqlite: [] as string[], migrations: [] as string[],
    overlayUrl: process.env.BP_OVERLAY_URL?.trim() || undefined,
    factUrl: process.env.BP_FACT_URL?.trim() || undefined,
    maxClangFiles: undefined as number | undefined,
    frontendTimeoutMs: undefined as number | undefined,
    tuCacheDir: undefined as string | undefined,
    maxGraphNodes: undefined as number | undefined,
    maxGraphEdges: undefined as number | undefined,
    json: false, help: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    const val = () => { const v = argv[++i]; if (v === undefined) throw new Error(`${a} requires a value`); return v; };
    if (a === "--help" || a === "-h") o.help = true;
    else if (a === "--repo") o.repo = val();
    else if (a === "--pg") o.pg.push(val());
    else if (a === "--sqlite") o.sqlite.push(val());
    else if (a === "--migrations") o.migrations.push(val());
    else if (a === "--overlay-url") o.overlayUrl = val() || undefined;
    else if (a === "--fact-url") o.factUrl = val() || undefined;
    else if (a === "--max-clang-files") o.maxClangFiles = parseIntFlag(a, val(), 0);
    else if (a === "--frontend-timeout-ms") o.frontendTimeoutMs = parseIntFlag(a, val(), 1);
    else if (a === "--tu-cache-dir") { const v = val().trim(); if (!v || v.startsWith("-")) throw new Error(`${a} requires a non-empty path or 'off'`); o.tuCacheDir = v; }
    else if (a === "--max-graph-nodes") o.maxGraphNodes = parseIntFlag(a, val(), 1);
    else if (a === "--max-graph-edges") o.maxGraphEdges = parseIntFlag(a, val(), 1);
    else if (a === "--json") o.json = true;
    else throw new Error(`unknown argument: ${a}`);
  }
  return o;
}

export async function main(argv: string[]): Promise<number> {
  let args: ReturnType<typeof parseArgs>;
  try { args = parseArgs(argv); } catch (e) {
    console.error(`bp-ingest: ${(e as Error).message}\n${INGEST_USAGE}`);
    return 2;
  }
  if (args.help) { console.log(INGEST_USAGE); return 0; }
  const codebaseOpts: IngestCodebaseOptions | undefined =
    args.maxClangFiles !== undefined || args.frontendTimeoutMs !== undefined || args.tuCacheDir !== undefined || args.maxGraphNodes !== undefined || args.maxGraphEdges !== undefined
      ? { maxClangFiles: args.maxClangFiles, frontendTimeoutMs: args.frontendTimeoutMs, tuCacheDir: args.tuCacheDir, maxGraphNodes: args.maxGraphNodes, maxGraphEdges: args.maxGraphEdges }
      : undefined;
  let bundle: IngestBundle;
  try {
    bundle = await runBpIngest({ repoRoot: args.repo, postgresUrls: args.pg, sqlitePaths: args.sqlite, migrationDirs: args.migrations, overlayUrl: args.overlayUrl, factUrl: args.factUrl, codebaseOpts });
  } catch (e) { console.error(`bp-ingest failed: ${(e as Error).message}`); return 1; }
  if (args.json) {
    const { files, ...repoRest } = bundle.repo;
    console.log(JSON.stringify({ ...bundle, repo: { ...repoRest, files_count: files.length } }));
  } else {
    console.log(`bundle_sha256 ${bundle.bundle_sha256}\n${bundle.blocks.length} block(s)`);
    for (const b of bundle.blocks) console.log(`- [${b.code}] ${b.scope}: ${b.message}\n    hint: ${b.resolution_hint}`);
  }
  return 0;
}

if (import.meta.main) process.exit(await main(process.argv.slice(2)));
