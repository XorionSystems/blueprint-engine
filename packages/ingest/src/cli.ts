/**
 * bp-ingest — Track 1 pipeline: repo + databases + migrations + codebase => deterministic IngestBundle.
 * Binds live `PgOverlayStore` cursor (and optional Fact Index write) when `--overlay-url` is supplied;
 * otherwise emits `UNBOUND_LOCAL_SNAPSHOT` rejected by actuation gates (W3E-08).
 */
import { existsSync } from "node:fs";
import { isAbsolute, resolve } from "node:path";
import { withDeterministicEmbeddings } from "../../fact-index/src/embedding.ts";
import { PgFactIndex } from "../../fact-index/src/pg-fact-index.ts";
import { PgOverlayStore } from "../../overlay/src/pg-store.ts";
import type { OverlayCursor } from "../../overlay/src/types.ts";
import { serializePrefixSafeEnvelope, validateEnvelopeJson, type CanonicalEnvelope } from "../../query-plane/src/envelope.ts";
import { clipUtf8 } from "../../query-plane/src/mcp.ts";
import { loadRepoBoundaryMap, type RepoBoundaryMap } from "../../shared/src/boundary-id.ts";
import { canonicalJson, cmpCodeUnit, sha256Hex } from "../../shared/src/canonical.ts";
import { loadProjectProfile } from "../../shared/src/profile.ts";
import { CPP_RE, SEAM_CODE_RE, ingestCodebase, mkBlock, type CodebaseIntake, type IngestBlock, type IngestCodebaseOptions } from "./codebase-intake.ts";
import { buildDbSchemaGraph, SQLITE_VERSION_FLOOR, SqliteVersionFloorError, auditSqliteSafety, ingestMigrationDir, ingestPostgresSchema, ingestSqliteSchema, type MigrationDirResult, type PgSchema, type SqliteSchema } from "./db-intake.ts";
import { ingestGitRepo, type IngestedRepo } from "./repo-intake.ts";
import type { DbGraph } from "./db-intake.ts";

export interface RunBpIngestOptions {
  repoRoot: string; postgresUrls?: string[]; sqlitePaths?: string[];
  sqliteSafetyOpts?: { maxFkOrphans?: number; maxWalBytes?: number; maxFkScanBytes?: number; filesystemType?: string };
  migrationDirs?: string[]; repoId?: string; maxFileBytes?: number; overlayUrl?: string; factUrl?: string; codebaseOpts?: IngestCodebaseOptions; logicalDb?: string;
}
export type DatabaseResult = PgSchema | SqliteSchema | { kind: "postgres" | "sqlite"; target: string; error: string; schema_sha256: null };
export interface IngestBundle {
  bundle_sha256: string; repo: IngestedRepo; databases: DatabaseResult[]; migrations: MigrationDirResult[];
  codebase: CodebaseIntake; db_graph: DbGraph; profile_sha256: string | null; boundary_warnings: string[]; blocks: IngestBlock[]; cursor: OverlayCursor; envelope: string;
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
/** Block code families whose scope is a single language/frontend, not the whole repo. */
const SCOPED_NON_REPO_WIDE = new Set(["FRONTEND_MISSING", "FRONTEND_FAILED", "FRONTEND_TIMEOUT", "SCIP_DECODE_FAILED", "CASE_COLLISION_PORTABILITY", "MULTIPLE_ROOT_COMMITS"]);
const HIGH_SEVERITY_BLOCKS = new Set(["UNSAFE_REPO_PATH", "SEAM_COVERAGE_INCOMPLETE", "MIGRATION_DUPLICATE_PREFIX", "MIGRATION_SYMLINK_REJECTED", "SQLITE_FK_ORPHANS_FOUND", "UNSAFE_SQLITE_WAL_FILESYSTEM"]);

export async function runBpIngest(opts: RunBpIngestOptions): Promise<IngestBundle> {
  const repoRoot = resolve(opts.repoRoot), blocks: IngestBlock[] = [];
  let boundaryMap: RepoBoundaryMap | null = null;
  try { boundaryMap = loadRepoBoundaryMap(repoRoot); } catch (e) { blocks.push(mkBlock("BOUNDARY_MAP_INVALID", "repo:.blueprint/boundary-map.json", (e as Error).message.slice(0, 160), "Fix or remove .blueprint/boundary-map.json (service, optional logical_db/db_aliases/upstream_base_urls/event_bus).")); }
  let profile_sha256: string | null = null;
  try { profile_sha256 = loadProjectProfile(repoRoot).profile_sha256; } catch (e) { blocks.push(mkBlock("PROFILE_INVALID", "repo:.blueprint/profile.json", (e as Error).message.slice(0, 160), "Fix or remove .blueprint/profile.json (bp-profile/1.0).")); }
  const repo = await ingestGitRepo(repoRoot, { ...(opts.repoId ? { repoId: opts.repoId } : {}), ...(opts.maxFileBytes ? { maxFileBytes: opts.maxFileBytes } : {}) });
  for (const w of repo.warnings) blocks.push(mkBlock(w.startsWith("MULTIPLE_ROOT") ? "MULTIPLE_ROOT_COMMITS" : "CASE_COLLISION_PORTABILITY", `repo:${w.split(":")[1] ?? ""}`, w.slice(0, 200), "Pin identity with --repo-id / .blueprint-repo-id, or rename case-colliding paths for portable checkouts."));
  for (const ex of repo.excluded) {
    if (ex.reason === "UNSAFE_PATH") blocks.push(mkBlock("UNSAFE_REPO_PATH", `repo:${ex.path}`, `Rejected unsafe repository tree path "${ex.path}".`, "Remove path traversal or absolute path entries from the git tree before re-running `bp-ingest`."));
    else if (ex.reason === "SUBMODULE" || SEAM_CODE_RE.test(ex.path)) {
      blocks.push(mkBlock("SEAM_COVERAGE_INCOMPLETE", `repo:${ex.path}`, `Excluded seam/source target "${ex.path}" (${ex.reason}) skipped scan.`, `Split, normalize, or inline "${ex.path}" (${ex.reason}) so it can be scanned completely.`));
      if (ex.reason === "SUBMODULE" || CPP_RE.test(ex.path)) blocks.push(mkBlock("CLOSURE_INCOMPLETE_UNVERIFIED", `repo:${ex.path}`, `Excluded C/C++ source "${ex.path}" (${ex.reason}) leaves closure unverified.`, `Split, normalize, or remove "${ex.path}" (${ex.reason}) so C/C++ closure can be hashed.`));
    }
  }

  const databases: DatabaseResult[] = [];
  for (const url of opts.postgresUrls ?? []) {
    const name = dbName(url);
    try { databases.push(await ingestPostgresSchema(url)); }
    catch (e) {
      databases.push({ kind: "postgres", target: name, error: (e as Error).name, schema_sha256: null });
      blocks.push(mkBlock("PG_INTROSPECTION_FAILED", `postgres:${name}`, `Could not introspect Postgres database "${name}".`, `Verify the database "${name}" accepts connections for the supplied role (psql -c 'select 1') and re-run with a reachable --pg URL.`));
    }
  }
  for (const p of opts.sqlitePaths ?? []) {
    const abs = resolve(p), label = abs.split("/").pop()!;
    let opened = true;
    try { databases.push({ ...ingestSqliteSchema(abs), label }); }
    catch (e) {
      const floor = e instanceof SqliteVersionFloorError; opened = floor;
      databases.push({ kind: "sqlite", target: label, error: floor ? "SQLITE_VERSION_FLOOR" : (e as Error).message.split(":")[0]!, schema_sha256: null });
      blocks.push(floor
        ? mkBlock("SQLITE_VERSION_FLOOR", `sqlite:${label}`, (e as Error).message, `Upgrade the linked SQLite to >= ${SQLITE_VERSION_FLOOR} (and not the withdrawn 3.52.0), then re-run.`)
        : mkBlock("SQLITE_INTROSPECTION_FAILED", `sqlite:${label}`, `Could not open SQLite file "${label}" read-only.`, `Confirm the path exists and is a readable SQLite database, then pass it again via --sqlite.`));
    }
    if (opened && existsSync(abs)) {
      try {
        const audit = auditSqliteSafety(abs, opts.sqliteSafetyOpts);
        for (const flag of audit.flags) { const [why, hint] = SQLITE_SAFETY_HINTS[flag]!; blocks.push(mkBlock(flag, `sqlite:${label}`, `${label}: ${why} (fs=${audit.filesystem_type}, wal=${audit.wal_bytes}B, fk_orphans=${audit.fk_orphans_found}).`, hint)); }
      } catch { blocks.push(mkBlock("SQLITE_SAFETY_AUDIT_FAILED", `sqlite:${label}`, `Could not run W3E-06 safety audit on "${label}".`, `Verify read access to "${label}" and its -wal/-shm sidecars, then re-run.`)); }
    }
  }

  const migrations: MigrationDirResult[] = [];
  for (const d of opts.migrationDirs ?? []) {
    const abs = isAbsolute(d) ? d : existsSync(resolve(repoRoot, d)) ? resolve(repoRoot, d) : resolve(d);
    if (!existsSync(abs)) { blocks.push(mkBlock("MIGRATION_DIR_MISSING", `migrations:${d}`, `Migration directory "${d}" does not exist.`, `Pass an existing directory (absolute, or relative to the repo root) via --migrations.`)); continue; }
    const m = ingestMigrationDir(abs); migrations.push(m);
    for (const flag of m.flags) { const [why, hint] = MIGRATION_HINTS[flag]!; blocks.push(mkBlock(flag, `migrations:${m.dir_name}`, `${m.dir_name}: ${why}.`, hint)); }
  }

  const codebase = await ingestCodebase(repoRoot, repo, { ...opts.codebaseOpts, boundaryMap });
  blocks.push(...codebase.blocks);
  let db_graph: DbGraph = { nodes: [], edges: [] };
  try { db_graph = buildDbSchemaGraph(repo.repo_id, { pg: databases.filter((d): d is PgSchema => d.kind === "postgres" && !("error" in d)), sqlite: databases.filter((d): d is SqliteSchema => d.kind === "sqlite" && !("error" in d)), migrations, boundaryMap, ...(opts.logicalDb ? { logicalDb: opts.logicalDb } : {}) }); }
  catch (e) { blocks.push(mkBlock("DB_SCHEMA_INGEST_FAILED", "db:schema", `Could not build the DB schema graph: ${(e as Error).message.slice(0, 120)}`, "Fix the offending table/column identifier or db_aliases entry and re-run `bp-ingest`; the rest of the bundle is unaffected.")); }
  const boundary_warnings = !opts.logicalDb && !boundaryMap?.logical_db && db_graph.nodes.some((n) => n.kind === "db_table") ? [`BOUNDARY_MAP_REQUIRED: db boundaries namespaced unmapped:${repo.repo_id}; add .blueprint/boundary-map.json {service, logical_db} to join across repos`] : [];
  blocks.sort((a, b) => cmpCodeUnit(a.code + "\0" + a.scope, b.code + "\0" + b.scope));
  const bundle_sha256 = sha256Hex(canonicalJson({ v: "bp-ingest-bundle/1", repo_sha256: repo.repo_sha256, databases: databases.map((d) => ({ kind: d.kind, sha: d.schema_sha256, error: "error" in d ? d.error : null })), migrations: migrations.map((m) => m.migrations_sha256), codebase_sha256: codebase.codebase_sha256, profile_sha256, boundary_map: boundaryMap, logical_db: opts.logicalDb ?? null, db_graph_sha256: sha256Hex(canonicalJson(db_graph)), blocks }));
  const codes = [...new Set(blocks.map((b) => b.code))].sort();

  let cursor: OverlayCursor = { overlay_epoch_uuid: "UNBOUND_LOCAL_SNAPSHOT", logical_seq: 0 };
  if (opts.overlayUrl) {
    const overlay = new PgOverlayStore({ connectionUrl: opts.overlayUrl });
    try {
      const closureComplete = !codes.includes("CLOSURE_INCOMPLETE_UNVERIFIED"), nodeId = `repo:${repo.repo_id}`, depClosureSha = codebase.closure.closure_hash ?? `sha256:${bundle_sha256}`, srcTime = new Date().toISOString();
      const nonOmit = codes.includes("MIGRATION_DUPLICATE_PREFIX") ? (["schema_drop"] as const) : [], driftFlags = codes.slice(0, 8), taintFlags = blocks.length > 0 ? ["INGEST_BLOCKS_PRESENT"] : [];
      const dbNodes = db_graph.nodes, dbEdges = db_graph.edges;
      const verified = codebase.graph.nodes.filter((n) => n.kind !== "boundary" && (n.precision_tier === "COMPILER_EXACT" || n.precision_tier === "SCHEMA_VERIFIED"));
      const verifiedIds = new Set(verified.map((n) => n.logical_node_id)), verifiedById = new Map(verified.map((n) => [n.logical_node_id, n]));
      const depsByFrom = new Map<string, Array<{ to_node_id: string; precision: "COMPILER_EXACT" | "SCHEMA_VERIFIED" }>>();
      const addDep = (from: string, to: string, precision: "COMPILER_EXACT" | "SCHEMA_VERIFIED") => {
        const list = depsByFrom.get(from) ?? depsByFrom.set(from, []).get(from)!;
        if (!list.some((d) => d.to_node_id === to)) list.push({ to_node_id: to, precision });
      };
      for (const e of codebase.graph.edges) {
        if ((e.edge_kind === "INCLUDES" || e.edge_kind === "EXPOSES_SEAM" || e.edge_kind === "CALLS") && (e.precision_tier === "COMPILER_EXACT" || e.precision_tier === "SCHEMA_VERIFIED") && verifiedIds.has(e.to_node_id)) addDep(e.from_node_id, e.to_node_id, e.precision_tier);
      }
      for (const n of verified) if (n.kind === "cpp_header" || n.kind === "cpp_function" || n.kind === "cpp_record") addDep(nodeId, n.logical_node_id, n.precision_tier as "COMPILER_EXACT" | "SCHEMA_VERIFIED");
      const orderedVerified: typeof verified = [], seenV = new Set<string>();
      const visitV = (id: string) => { if (seenV.has(id)) return; seenV.add(id); for (const d of depsByFrom.get(id) ?? []) visitV(d.to_node_id); const n = verifiedById.get(id); if (n) orderedVerified.push(n); };
      for (const n of verified) if (n.kind === "cpp_header" || n.kind === "seam") visitV(n.logical_node_id);
      for (const n of verified) visitV(n.logical_node_id);
      // Scope each block to the files/nodes it affects; only repo-wide blocks taint every contract.
      const blockFile = (b: IngestBlock): string | null => b.scope.startsWith("repo:") ? b.scope.slice(5) : null;
      const fileBlocks = new Map<string, string[]>(), famBlocks = new Map<string, string[]>(), repoWide: IngestBlock[] = [];
      const FAM_OF_SCOPE: Record<string, string> = { typescript: "ts", go: "go", cpp: "cpp", rust: "rs", python: "py" };
      const FAM_OF_FILE = (p: string): string => /\.(ts|tsx|mts|cts|js|jsx|mjs|cjs)$/i.test(p) ? "ts" : /\.go$/i.test(p) ? "go" : CPP_RE.test(p) ? "cpp" : /\.rs$/i.test(p) ? "rs" : /\.py$/i.test(p) ? "py" : "";
      for (const b of blocks) {
        const f = blockFile(b); if (f) { (fileBlocks.get(f) ?? fileBlocks.set(f, []).get(f)!).push(b.code); continue; }
        if (!SCOPED_NON_REPO_WIDE.has(b.code)) { repoWide.push(b); continue; }
        const fam = FAM_OF_SCOPE[b.scope.split(":")[0]!];
        if (fam) (famBlocks.get(fam) ?? famBlocks.set(fam, []).get(fam)!).push(b.code);
        else if (b.code === "CASE_COLLISION_PORTABILITY" || b.code === "MULTIPLE_ROOT_COMMITS") continue;
        else repoWide.push(b); // unknown-language frontend/SCIP failure: fail closed, taint everything
      }
      const baseCommon = { repo_id: repo.repo_id, git_commit_sha: repo.commit_sha, dep_closure_sha: depClosureSha, ir_schema_version: "1.0.0", source_time: srcTime, closure_complete: closureComplete, non_omittable_risks: nonOmit };
      const repoWideCodes = [...new Set(repoWide.map((b) => b.code))].sort();
      const commonFor = (filePath: string | null) => { const local = filePath ? [...(fileBlocks.get(filePath) ?? []), ...(famBlocks.get(FAM_OF_FILE(filePath)) ?? [])] : []; const clean = repoWide.length === 0 && local.length === 0 && (filePath !== null || blocks.length === 0); return { ...baseCommon, is_confirmed: clean, drift_flags: [...new Set([...repoWideCodes, ...local])].sort().slice(0, 8), taint_flags: clean ? [] : ["INGEST_BLOCKS_PRESENT"] }; };
      const batchNodes = [
        ...orderedVerified.map((n) => ({ ...commonFor(n.file_path), logical_node_id: n.logical_node_id, canonical_sha256: `sha256:${sha256Hex(canonicalJson(n))}`, deps: depsByFrom.get(n.logical_node_id) ?? [] })),
        ...dbNodes.map((n) => ({ ...commonFor(null), is_confirmed: repoWide.length === 0, logical_node_id: n.logical_node_id, canonical_sha256: `sha256:${sha256Hex(canonicalJson(n))}`, deps: [] })),
        { ...commonFor(null), logical_node_id: nodeId, canonical_sha256: `sha256:${bundle_sha256}`, deps: depsByFrom.get(nodeId) ?? [] },
      ];
      const driftSeverity = (cs: string[]) => (cs.some((c) => HIGH_SEVERITY_BLOCKS.has(c)) ? "HIGH" : "MEDIUM") as "HIGH" | "MEDIUM";
      const driftEvents = closureComplete && repoWide.length > 0 ? [{ kind: "INGEST_BLOCK", severity: driftSeverity(repoWideCodes) }] : [];
      cursor = await overlay.ingestBatchWithDrift(batchNodes, driftEvents, "bp-ingest");
      if (opts.factUrl) {
        const fact = new PgFactIndex(opts.factUrl);
        try {
          const rootFactNode = { logical_node_id: nodeId, file_path: ".", symbol_name: repo.repo_id, dep_closure_sha: depClosureSha, ir_schema_version: "1.0.0", canonical_sha256: `sha256:${bundle_sha256}`, summary_text: clipUtf8(`bp-ingest ${repo.commit_sha.slice(0, 12)}: ${repo.files.length} files, ${codebase.graph.nodes.length} symbols, ${codebase.graph.edges.length} edges, ${blocks.length} block(s)`, 900).text, handles: { bundle: `bp://handle/ingest/${bundle_sha256.slice(0, 16)}` } };
          const symbolFactNodes = codebase.graph.nodes.map((n) => ({ logical_node_id: n.logical_node_id, file_path: n.file_path, symbol_name: n.symbol_name, dep_closure_sha: depClosureSha, ir_schema_version: "1.0.0", canonical_sha256: `sha256:${sha256Hex(canonicalJson(n))}`, summary_text: clipUtf8(`[${n.kind}/${n.precision_tier}] ${n.summary_text}`, 900).text, handles: {} }));
          const dbFactNodes = dbNodes.map((n) => ({ logical_node_id: n.logical_node_id, file_path: n.file_path, symbol_name: n.symbol_name, dep_closure_sha: depClosureSha, ir_schema_version: "1.0.0", canonical_sha256: `sha256:${sha256Hex(canonicalJson(n))}`, summary_text: clipUtf8(`[${n.kind}/${n.precision_tier}] ${n.summary_text}`, 900).text, handles: {} }));
          await fact.upsertSnapshotBatch({ snapshot_id: `snap:${repo.repo_id}:${repo.commit_sha}`, repo_id: repo.repo_id, git_commit_sha: repo.commit_sha, tree_sha: repo.tree_sha, overlay_cursor: cursor }, withDeterministicEmbeddings([rootFactNode, ...symbolFactNodes, ...dbFactNodes]), [...codebase.graph.edges, ...dbEdges]);
        } finally { await fact.close(); }
      }
    } finally { await overlay.close(); }
  }

  const envelope = serializePrefixSafeEnvelope(buildEnvelope(bundle_sha256, repo, databases.length, migrations.length, blocks, codes, cursor));
  const check = validateEnvelopeJson(envelope);
  if (!check.ok) throw new Error(`INGEST_ENVELOPE_INVALID: ${check.errors.join(",")}`);
  return { bundle_sha256, repo, databases, migrations, codebase, db_graph, profile_sha256, boundary_warnings, blocks, cursor, envelope };
}

function buildEnvelope(sha: string, repo: IngestedRepo, nDb: number, nMig: number, blocks: IngestBlock[], codes: string[], cursor: OverlayCursor): CanonicalEnvelope {
  const summary = `bp-ingest ${repo.commit_sha.slice(0, 12)}: ${repo.files.length} files, ${repo.excluded.length} excluded, ${nDb} db, ${nMig} migration dir(s), ${blocks.length} block(s): ${codes.join(",")}`;
  return {
    _prefix: {
      overlay_cursor: cursor, contract_sha256: `sha256:${sha}`, ir_schema_version: "1.0.0",
      freshness_state: codes.includes("CLOSURE_INCOMPLETE_UNVERIFIED") ? "CLOSURE_INCOMPLETE_UNVERIFIED" : blocks.length ? "SUSPECTED" : "FRESH",
      taint_flags: [], non_omittable_risks: codes.includes("MIGRATION_DUPLICATE_PREFIX") ? ["schema_drop"] : [], drift_flags: codes.slice(0, 8),
      omitted_sections_count: Math.max(0, codes.length - 8), retrieval_precedence: "CONFIRMED_FIRST", advisory_headers: [`X-Blueprint-Ingest: blocks=${blocks.length}`],
    },
    summary: clipUtf8(summary, 900).text, handles: { bundle: `bp://handle/ingest/${sha.slice(0, 16)}` },
  };
}

const INGEST_USAGE =
  "usage: bp-ingest [--repo DIR] [--pg URL]... [--sqlite FILE]... [--migrations DIR]... [--overlay-url URL] [--fact-url URL] [--max-clang-files N] [--frontend-timeout-ms N] [--tu-cache-dir DIR|off] [--max-graph-nodes N] [--max-graph-edges N] [--max-file-bytes N] [--repo-id ID] [--logical-db NAME] [--scip FILE[,FILE]]... [--auto] [--json] [--help]\n" +
  "  env: BP_OVERLAY_URL, BP_FACT_URL, BP_TU_CACHE_DIR (used when corresponding CLI flags are omitted)";

function parseIntFlag(flag: string, raw: string, min: number, max = Number.MAX_SAFE_INTEGER): number {
  const n = /^\d+$/.test(raw) ? Number(raw) : NaN;
  if (!Number.isSafeInteger(n) || n < min || n > max) throw new Error(`${flag} must be an integer in ${min}..${max}`);
  return n;
}

function parseArgs(argv: string[]) {
  const o = {
    repo: process.cwd(), pg: [] as string[], sqlite: [] as string[], migrations: [] as string[],
    overlayUrl: process.env.BP_OVERLAY_URL?.trim() || undefined, factUrl: process.env.BP_FACT_URL?.trim() || undefined,
    maxClangFiles: undefined as number | undefined, frontendTimeoutMs: undefined as number | undefined,
    tuCacheDir: undefined as string | undefined, maxGraphNodes: undefined as number | undefined, maxGraphEdges: undefined as number | undefined,
    json: false, help: false, auto: false, scip: [] as string[], repoId: undefined as string | undefined, logicalDb: undefined as string | undefined, maxFileBytes: undefined as number | undefined,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!, val = () => { const v = argv[++i]; if (v === undefined) throw new Error(`${a} requires a value`); return v; };
    if (a === "--help" || a === "-h") o.help = true;
    else if (a === "--repo") o.repo = val();
    else if (a === "--pg") o.pg.push(val());
    else if (a === "--sqlite") o.sqlite.push(val());
    else if (a === "--migrations") o.migrations.push(val());
    else if (a === "--overlay-url") o.overlayUrl = val() || undefined;
    else if (a === "--fact-url") o.factUrl = val() || undefined;
    else if (a === "--max-clang-files") o.maxClangFiles = parseIntFlag(a, val(), 0);
    else if (a === "--frontend-timeout-ms") o.frontendTimeoutMs = parseIntFlag(a, val(), 1, 600_000);
    else if (a === "--tu-cache-dir") { const v = val().trim(); if (!v || v.startsWith("-")) throw new Error(`${a} requires a non-empty path or 'off'`); o.tuCacheDir = v; }
    else if (a === "--max-graph-nodes") o.maxGraphNodes = parseIntFlag(a, val(), 1);
    else if (a === "--max-graph-edges") o.maxGraphEdges = parseIntFlag(a, val(), 1);
    else if (a === "--max-file-bytes") o.maxFileBytes = parseIntFlag(a, val(), 1);
    else if (a === "--repo-id") { const v = val().trim(); if (!v) throw new Error(`${a} requires a value`); o.repoId = v; }
    else if (a === "--logical-db") { const v = val().trim(); if (!v || /^unmapped:/i.test(v)) throw new Error(`${a} requires a non-empty, non-"unmapped:" value`); o.logicalDb = v; }
    else if (a === "--scip") o.scip.push(...val().split(",").map((x) => x.trim()).filter(Boolean));
    else if (a === "--auto") o.auto = true;
    else if (a === "--json") o.json = true;
    else throw new Error(`unknown argument: ${a}`);
  }
  return o;
}

/** `--auto`: zero-config bootstrap — detect languages, SQLite/migration dirs and `.scip` indexes from the git tree. */
async function autoDetect(args: ReturnType<typeof parseArgs>, cb: IngestCodebaseOptions): Promise<void> {
  const repo = await ingestGitRepo(resolve(args.repo)), paths = repo.files.map((f) => f.path);
  const langs = new Set(paths.map((p) => /\.(ts|tsx)$/.test(p) ? "typescript" : /\.go$/.test(p) ? "go" : /\.py$/.test(p) ? "python" : /\.rs$/.test(p) ? "rust" : CPP_RE.test(p) ? "cpp" : "").filter(Boolean));
  const scips = paths.filter((p) => p.endsWith(".scip")), sqlite = paths.filter((p) => /\.(sqlite3?|db)$/.test(p));
  const migDirs = [...new Set(paths.filter((p) => /(^|\/)migrations\/[^/]+\.sql$/.test(p)).map((p) => p.slice(0, p.lastIndexOf("/"))))].sort();
  // tracked *.scip files are untrusted repo content: never ingested as COMPILER_EXACT; only caller-passed --scip paths are.
  if (args.scip.length) cb.scipPaths = args.scip;
  for (const d of migDirs) if (!args.migrations.includes(d)) args.migrations.push(d);
  for (const d of sqlite) if (!args.sqlite.includes(resolve(args.repo, d))) args.sqlite.push(resolve(args.repo, d));
  console.error(`bp-ingest --auto: languages=[${[...langs].sort()}] scip_tracked_ignored=${scips.length} sqlite=${sqlite.length} migration_dirs=${migDirs.length}`);
}

export async function main(argv: string[]): Promise<number> {
  let args: ReturnType<typeof parseArgs>;
  try { args = parseArgs(argv); } catch (e) { console.error(`bp-ingest: ${(e as Error).message}\n${INGEST_USAGE}`); return 2; }
  if (args.help) { console.log(INGEST_USAGE); return 0; }
  const codebaseOptsObj: IngestCodebaseOptions = {
    ...(args.maxClangFiles !== undefined ? { maxClangFiles: args.maxClangFiles } : {}),
    ...(args.frontendTimeoutMs !== undefined ? { frontendTimeoutMs: args.frontendTimeoutMs } : {}),
    ...(args.tuCacheDir !== undefined ? { tuCacheDir: args.tuCacheDir } : {}),
    ...(args.maxGraphNodes !== undefined ? { maxGraphNodes: args.maxGraphNodes } : {}),
    ...(args.maxGraphEdges !== undefined ? { maxGraphEdges: args.maxGraphEdges } : {}),
    ...(args.scip.length ? { scipPaths: args.scip } : {}),
  };
  let profileIngest: Record<string, unknown> = {};
  try { profileIngest = loadProjectProfile(resolve(args.repo)).profile.ingest; } catch (e) { console.error(`bp-ingest: ${(e as Error).message}`); return 2; }
  const pi = (k: string) => profileIngest[k] as number | string | undefined; // CLI flags win over .blueprint/profile.json
  codebaseOptsObj.maxClangFiles ??= pi("max_clang_files") as number | undefined; codebaseOptsObj.frontendTimeoutMs ??= pi("frontend_timeout_ms") as number | undefined;
  codebaseOptsObj.maxGraphNodes ??= pi("max_graph_nodes") as number | undefined; codebaseOptsObj.maxGraphEdges ??= pi("max_graph_edges") as number | undefined; if (!codebaseOptsObj.tuCacheDir && !process.env.BP_TU_CACHE_DIR && pi("tu_cache") === "off") codebaseOptsObj.tuCacheDir = "off"; // cli > env > profile; profile may only disable
  for (const k of Object.keys(codebaseOptsObj) as Array<keyof IngestCodebaseOptions>) if (codebaseOptsObj[k] === undefined) delete codebaseOptsObj[k];
  if (args.auto) await autoDetect(args, codebaseOptsObj);
  let bundle: IngestBundle;
  try {
    bundle = await runBpIngest({ repoRoot: args.repo, postgresUrls: args.pg, sqlitePaths: args.sqlite, migrationDirs: args.migrations, repoId: args.repoId, maxFileBytes: args.maxFileBytes, overlayUrl: args.overlayUrl, factUrl: args.factUrl, codebaseOpts: Object.keys(codebaseOptsObj).length > 0 ? codebaseOptsObj : undefined, ...(args.logicalDb ? { logicalDb: args.logicalDb } : {}) });
  } catch (e) { console.error(`bp-ingest failed: ${(e as Error).message}`); return 1; }
  if (args.json) {
    const { files, ...repoRest } = bundle.repo;
    console.log(JSON.stringify({ ...bundle, repo: { ...repoRest, files_count: files.length } }));
  } else {
    console.log(`bundle_sha256 ${bundle.bundle_sha256}\n${bundle.blocks.length} block(s)${bundle.codebase.cap_hit.length ? ` truncated=true cap_hit=${bundle.codebase.cap_hit.join(",")}` : ""}`);
    for (const b of bundle.blocks) console.log(`- [${b.code}] ${b.scope}: ${b.message}\n    hint: ${b.resolution_hint}`);
  }
  return 0;
}

if (import.meta.main) process.exit(await main(process.argv.slice(2)));
