/**
 * Track 1 — git repo intake. Immutable (repo_id, commit_sha, tree_sha) + deterministic file/lockfile manifest.
 * Zero execution: only `git` plumbing is spawned; lockfiles are digested, never parsed or run.
 * Stores paths + blob digests only (no file contents leave this module except through getRepoFileContent).
 */
import { spawnSync } from "node:child_process";
import { canonicalJson, cmpCodeUnit, hasBidiOrControl, sha256Hex } from "../../shared/src/canonical.ts";

export const DEFAULT_MAX_FILE_BYTES = 1024 * 1024;

export const LOCKFILE_KINDS: Readonly<Record<string, string>> = {
  "package.json": "npm-manifest",
  "bun.lock": "bun-lock",
  "package-lock.json": "npm-lock",
  "Cargo.lock": "cargo-lock",
  "go.sum": "go-sum",
  "uv.lock": "uv-lock",
  "CMakeLists.txt": "cmake",
};

export interface IngestRepoOptions {
  /** Files larger than this are excluded (default 1 MiB). */
  maxFileBytes?: number;
}

export interface RepoFileEntry {
  path: string;
  blob_sha: string;
  size: number;
}
export interface ExcludedFile {
  path: string;
  reason: "OVERSIZED" | "BINARY" | "SECRET_PATH" | "SUBMODULE" | "SYMLINK" | "LFS_POINTER" | "BIDI_PATH" | "CASE_COLLISION";
  size: number;
}
export interface LockfileEntry {
  path: string;
  kind: string;
  sha256: string;
  size: number;
}
export interface IngestedRepo {
  repo_id: string;
  commit_sha: string;
  tree_sha: string;
  max_file_bytes: number;
  files: RepoFileEntry[];
  excluded: ExcludedFile[];
  lockfiles: LockfileEntry[];
  lockfile_manifest_sha256: string;
  /** Deterministic: same commit + same options => identical digest. */
  repo_sha256: string;
}

const SECRET_PATH = /(^|\/)(\.env(\.(?!example$|sample$|template$)[^/]*)?|id_rsa|id_ed25519|[^/]+\.(pem|key|p12|pfx))$/;
const LFS_POINTER_PREFIX = Buffer.from("version https://git-lfs.github.com/spec/v1\n");

/** Hardened git plumbing invocation: neutralizes repo-controlled hooks, fsmonitor, replace refs, and external diff/textconv. */
function git(repoRoot: string, args: string[], input?: Buffer): Buffer {
  const safeArgs = [
    "--no-replace-objects",
    "-c", "core.fsmonitor=false",
    "-c", "core.hooksPath=/dev/null",
    "-c", "core.pager=cat",
    "-c", "protocol.ext.allow=never",
    "-c", "diff.external=",
    ...args,
  ];
  const r = spawnSync("git", safeArgs, {
    cwd: repoRoot,
    input,
    maxBuffer: 512 * 1024 * 1024,
    timeout: 60_000,
    env: {
      PATH: process.env.PATH ?? "/usr/bin:/bin",
      GIT_CONFIG_NOSYSTEM: "1",
      GIT_CONFIG_GLOBAL: "/dev/null",
      GIT_TERMINAL_PROMPT: "0",
      LC_ALL: "C",
    },
  });
  if (r.error || r.status !== 0) {
    throw new Error(`git ${args[0]} failed in ${repoRoot}: ${(r.stderr?.toString() ?? String(r.error)).trim().slice(0, 300)}`);
  }
  return r.stdout;
}

function readBlobs(repoRoot: string, shas: string[]): Map<string, Buffer> {
  const out = new Map<string, Buffer>();
  const unique = [...new Set(shas)];
  if (unique.length === 0) return out;
  const buf = git(repoRoot, ["cat-file", "--batch"], Buffer.from(unique.join("\n") + "\n"));
  let pos = 0;
  while (pos < buf.length) {
    const nl = buf.indexOf(0x0a, pos);
    if (nl < 0) break;
    const [sha, type, sizeStr] = buf.subarray(pos, nl).toString("utf8").split(" ");
    if (type === "missing") {
      pos = nl + 1;
      continue;
    }
    const size = Number(sizeStr);
    out.set(sha!, buf.subarray(nl + 1, nl + 1 + size));
    pos = nl + 1 + size + 1;
  }
  return out;
}

const contentCache = new WeakMap<IngestedRepo, Map<string, Buffer>>();

/** Content of an included file at the ingested commit (never from the dirty worktree). */
export function getRepoFileContent(repoRoot: string, repo: IngestedRepo, path: string): string | undefined {
  let m = contentCache.get(repo);
  if (!m) {
    m = new Map();
    contentCache.set(repo, m);
  }
  const hit = m.get(path);
  if (hit) return hit.toString("utf8");
  const f = repo.files.find((x) => x.path === path);
  if (!f) return undefined;
  const b = readBlobs(repoRoot, [f.blob_sha]).get(f.blob_sha);
  if (!b) return undefined;
  m.set(path, b);
  return b.toString("utf8");
}

export function ingestGitRepo(repoRoot: string, opts: IngestRepoOptions = {}): IngestedRepo {
  const maxFileBytes = opts.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const commit_sha = git(repoRoot, ["rev-parse", "HEAD"]).toString().trim();
  const tree_sha = git(repoRoot, ["rev-parse", "HEAD^{tree}"]).toString().trim();
  const roots = git(repoRoot, ["rev-list", "--max-parents=0", "HEAD"]).toString().trim().split("\n").filter(Boolean).sort();
  const repo_id = `git:${roots[0] ?? commit_sha}`;

  // Committed tree only (tracked, therefore .gitignore-respecting): deterministic per commit.
  const listing = git(repoRoot, ["ls-tree", "-r", "-l", "-z", "HEAD"]).toString("utf8").split("\0").filter(Boolean);
  type Row = { path: string; blob: string; size: number; mode: string };
  const rows: Row[] = [];
  for (const line of listing) {
    const tab = line.indexOf("\t");
    const [mode, type, blob, sizeStr] = line.slice(0, tab).split(/\s+/);
    rows.push({ path: line.slice(tab + 1), blob: blob!, size: type === "blob" ? Number(sizeStr) : 0, mode: mode! });
  }
  rows.sort((a, b) => cmpCodeUnit(a.path, b.path));

  // Detect case-insensitive path collisions (APFS vs Linux ext4 cross-host determinism hazard).
  const foldCounts = new Map<string, number>();
  for (const r of rows) {
    const folded = r.path.normalize("NFC").toLowerCase();
    foldCounts.set(folded, (foldCounts.get(folded) ?? 0) + 1);
  }

  const excluded: ExcludedFile[] = [];
  const candidates: Row[] = [];
  for (const r of rows) {
    if (r.mode === "160000") excluded.push({ path: r.path, reason: "SUBMODULE", size: 0 });
    else if (r.mode === "120000") excluded.push({ path: r.path, reason: "SYMLINK", size: r.size });
    else if (hasBidiOrControl(r.path)) excluded.push({ path: r.path, reason: "BIDI_PATH", size: r.size });
    else if ((foldCounts.get(r.path.normalize("NFC").toLowerCase()) ?? 0) > 1) excluded.push({ path: r.path, reason: "CASE_COLLISION", size: r.size });
    else if (SECRET_PATH.test(r.path)) excluded.push({ path: r.path, reason: "SECRET_PATH", size: r.size });
    else if (r.size > maxFileBytes) excluded.push({ path: r.path, reason: "OVERSIZED", size: r.size });
    else candidates.push(r);
  }

  const blobs = readBlobs(repoRoot, candidates.map((c) => c.blob));
  const files: RepoFileEntry[] = [];
  const lockfiles: LockfileEntry[] = [];
  const cache = new Map<string, Buffer>();
  for (const c of candidates) {
    const body = blobs.get(c.blob) ?? Buffer.alloc(0);
    if (body.subarray(0, 8000).includes(0)) {
      excluded.push({ path: c.path, reason: "BINARY", size: c.size });
      continue;
    }
    if (body.length <= 1024 && body.subarray(0, LFS_POINTER_PREFIX.length).equals(LFS_POINTER_PREFIX)) {
      excluded.push({ path: c.path, reason: "LFS_POINTER", size: c.size });
      continue;
    }
    files.push({ path: c.path, blob_sha: c.blob, size: c.size });
    cache.set(c.path, body);
    const kind = LOCKFILE_KINDS[c.path.split("/").pop()!];
    if (kind) lockfiles.push({ path: c.path, kind, sha256: sha256Hex(body), size: c.size });
  }
  excluded.sort((a, b) => cmpCodeUnit(a.path, b.path));
  const lockfile_manifest_sha256 = sha256Hex(canonicalJson(lockfiles));
  const repo_sha256 = sha256Hex(
    canonicalJson({ v: "bp-ingest-repo/1", repo_id, commit_sha, tree_sha, max_file_bytes: maxFileBytes, files, excluded, lockfiles }),
  );
  const result: IngestedRepo = {
    repo_id, commit_sha, tree_sha, max_file_bytes: maxFileBytes, files, excluded, lockfiles, lockfile_manifest_sha256, repo_sha256,
  };
  contentCache.set(result, cache);
  return result;
}
