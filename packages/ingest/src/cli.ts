/**
 * bp-ingest — Track 1 pipeline: repo + databases + migrations + codebase => deterministic IngestBundle.
 * bundle_sha256 depends only on content (commit, schema, migration, frontend facts) — never on wall-clock.
 */
import { existsSync } from "node:fs";
import { isAbsolute, resolve } from "node:path";
import { canonicalJson, sha256Hex } from "../../../forge/truth1-static/closure-hash.ts";
import { serializePrefixSafeEnvelope, type CanonicalEnvelope } from "../../query-plane/src/envelope.ts";
import { ingestCodebase, mkBlock, type CodebaseIntake, type IngestBlock } from "./codebase-intake.ts";
import {
  SQLITE_VERSION_FLOOR,
  SqliteVersionFloorError,
  ingestMigrationDir,
  ingestPostgresSchema,
  ingestSqliteSchema,
  type MigrationDirResult,
  type PgSchema,
  type SqliteSchema,
} from "./db-intake.ts";
import { ingestGitRepo, type IngestedRepo } from "./repo-intake.ts";

export interface RunBpIngestOptions {
  repoRoot: string;
  postgresUrls?: string[];
  sqlitePaths?: string[];
  migrationDirs?: string[];
}

export type DatabaseResult = PgSchema | SqliteSchema | { kind: "postgres" | "sqlite"; target: string; error: string; schema_sha256: null };

export interface IngestBundle {
  bundle_sha256: string;
  repo: IngestedRepo;
  databases: DatabaseResult[];
  migrations: MigrationDirResult[];
  codebase: CodebaseIntake;
  blocks: IngestBlock[];
  /** Serialized CanonicalEnvelope (`_prefix` first), always < 2048 bytes. */
  envelope: string;
}

const dbName = (url: string): string => {
  try {
    return decodeURIComponent(new URL(url).pathname.replace(/^\//, "")) || "(unknown)";
  } catch {
    return "(unparseable-url)";
  }
};

const MIGRATION_HINTS: Record<string, [string, string]> = {
  MIGRATION_DUPLICATE_PREFIX: ["two or more migrations share a numeric prefix", "Rename the later file(s) to the next free numeric prefix (e.g. 004_b.sql -> 005_b.sql) so every prefix is unique."],
  MIGRATION_NON_NUMERIC_PREFIX: ["a migration has no numeric prefix", "Rename the file to `NNN_name.sql` with the next free number so it has a defined apply order."],
  MIGRATION_LEXICAL_ORDER_MISMATCH: ["numeric and lexical order differ", "Zero-pad all migration prefixes to equal width (e.g. 9_x.sql -> 009_x.sql)."],
};

export async function runBpIngest(opts: RunBpIngestOptions): Promise<IngestBundle> {
  const repoRoot = resolve(opts.repoRoot);
  const blocks: IngestBlock[] = [];
  const repo = ingestGitRepo(repoRoot);

  const databases: DatabaseResult[] = [];
  for (const url of opts.postgresUrls ?? []) {
    const name = dbName(url);
    try {
      databases.push(await ingestPostgresSchema(url));
    } catch (e) {
      // Never echo the URL or driver message (may carry credentials).
      databases.push({ kind: "postgres", target: name, error: (e as Error).name, schema_sha256: null });
      blocks.push(mkBlock("PG_INTROSPECTION_FAILED", `postgres:${name}`, `Could not introspect Postgres database "${name}".`, `Verify the database "${name}" accepts connections for the supplied role (psql -c 'select 1') and re-run with a reachable --pg URL.`));
    }
  }
  for (const p of opts.sqlitePaths ?? []) {
    const abs = resolve(p);
    const label = abs.split("/").pop()!;
    try {
      databases.push(ingestSqliteSchema(abs));
    } catch (e) {
      const floor = e instanceof SqliteVersionFloorError;
      databases.push({ kind: "sqlite", target: label, error: floor ? "SQLITE_VERSION_FLOOR" : (e as Error).message.split(":")[0]!, schema_sha256: null });
      blocks.push(
        floor
          ? mkBlock("SQLITE_VERSION_FLOOR", `sqlite:${label}`, (e as Error).message, `Upgrade the linked SQLite to >= ${SQLITE_VERSION_FLOOR} (and not the withdrawn 3.52.0), then re-run.`)
          : mkBlock("SQLITE_INTROSPECTION_FAILED", `sqlite:${label}`, `Could not open SQLite file "${label}" read-only.`, `Confirm the path exists and is a readable SQLite database, then pass it again via --sqlite.`),
      );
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

  const codebase = ingestCodebase(repoRoot, repo);
  blocks.push(...codebase.blocks);
  const cmp = (a: IngestBlock, b: IngestBlock) => ((a.code + a.scope) < (b.code + b.scope) ? -1 : (a.code + a.scope) > (b.code + b.scope) ? 1 : 0);
  blocks.sort(cmp);

  const bundle_sha256 = sha256Hex(
    canonicalJson({
      v: "bp-ingest-bundle/1",
      repo_sha256: repo.repo_sha256,
      databases: databases.map((d) => ({ kind: d.kind, sha: d.schema_sha256, error: "error" in d ? d.error : null })),
      migrations: migrations.map((m) => m.migrations_sha256),
      codebase_sha256: codebase.codebase_sha256,
      blocks,
    }),
  );

  const codes = [...new Set(blocks.map((b) => b.code))].sort();
  const envelope = serializePrefixSafeEnvelope(buildEnvelope(bundle_sha256, repo, databases.length, migrations.length, blocks, codes));
  return { bundle_sha256, repo, databases, migrations, codebase, blocks, envelope };
}

function buildEnvelope(sha: string, repo: IngestedRepo, nDb: number, nMig: number, blocks: IngestBlock[], codes: string[]): CanonicalEnvelope {
  const dupMig = codes.includes("MIGRATION_DUPLICATE_PREFIX");
  const summary = `bp-ingest ${repo.commit_sha.slice(0, 12)}: ${repo.files.length} files, ${repo.excluded.length} excluded, ${nDb} db, ${nMig} migration dir(s), ${blocks.length} block(s): ${codes.join(",")}`;
  return {
    _prefix: {
      overlay_cursor: { overlay_epoch_uuid: "bp-ingest", logical_seq: 0 },
      contract_sha256: `sha256:${sha}`,
      ir_schema_version: "bp-ingest-bundle/1",
      freshness_state: codes.includes("CLOSURE_INCOMPLETE_UNVERIFIED") ? "CLOSURE_INCOMPLETE_UNVERIFIED" : blocks.length ? "SUSPECTED" : "FRESH",
      taint_flags: [],
      non_omittable_risks: dupMig ? ["schema_drop"] : [],
      drift_flags: codes.slice(0, 8),
      omitted_sections_count: Math.max(0, codes.length - 8),
      retrieval_precedence: "CONFIRMED_FIRST",
      advisory_headers: [`X-Blueprint-Ingest: blocks=${blocks.length}`],
    },
    summary: Buffer.from(summary).subarray(0, 900).toString("utf8"),
    handles: { bundle: `bp://ingest/${sha.slice(0, 16)}` },
  };
}

function parseArgs(argv: string[]) {
  const o = { repo: process.cwd(), pg: [] as string[], sqlite: [] as string[], migrations: [] as string[], json: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    const val = () => {
      const v = argv[++i];
      if (v === undefined) throw new Error(`${a} requires a value`);
      return v;
    };
    if (a === "--repo") o.repo = val();
    else if (a === "--pg") o.pg.push(val());
    else if (a === "--sqlite") o.sqlite.push(val());
    else if (a === "--migrations") o.migrations.push(val());
    else if (a === "--json") o.json = true;
    else throw new Error(`unknown argument: ${a}`);
  }
  return o;
}

export async function main(argv: string[]): Promise<number> {
  let args: ReturnType<typeof parseArgs>;
  try {
    args = parseArgs(argv);
  } catch (e) {
    console.error(`bp-ingest: ${(e as Error).message}\nusage: bp-ingest [--repo DIR] [--pg URL]... [--sqlite FILE]... [--migrations DIR]... [--json]`);
    return 2;
  }
  const bundle = await runBpIngest({ repoRoot: args.repo, postgresUrls: args.pg, sqlitePaths: args.sqlite, migrationDirs: args.migrations });
  if (args.json) {
    // File list elided from CLI output (counts + digest retained); full data is available via runBpIngest.
    const { files, ...repoRest } = bundle.repo;
    console.log(JSON.stringify({ ...bundle, repo: { ...repoRest, files_count: files.length } }));
  } else {
    console.log(`bundle_sha256 ${bundle.bundle_sha256}\n${bundle.blocks.length} block(s)`);
    for (const b of bundle.blocks) console.log(`- [${b.code}] ${b.scope}: ${b.message}\n    hint: ${b.resolution_hint}`);
  }
  return 0;
}

if (import.meta.main) process.exit(await main(process.argv.slice(2)));
