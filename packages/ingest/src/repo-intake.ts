/**
 * Track 1 — git repo intake. Immutable (repo_id, commit_sha, tree_sha) + deterministic file/lockfile manifest.
 * Zero execution: only hardened `git` plumbing is spawned via `spawnIsolatedGroup` (W3E-09).
 */
import { canonicalJson, cmpCodeUnit, hasBidiOrControl, sha256Hex } from "../../shared/src/canonical.ts";
import { spawnIsolatedGroup } from "../../shared/src/proc.ts";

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
  maxFileBytes?: number;
}
export interface RepoFileEntry {
  path: string;
  blob_sha: string;
  size: number;
}
export interface ExcludedFile {
  path: string;
  reason: "OVERSIZED" | "BINARY" | "SECRET_PATH" | "SUBMODULE" | "SYMLINK" | "LFS_POINTER" | "BIDI_PATH" | "CASE_COLLISION" | "UNSAFE_PATH";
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
  repo_sha256: string;
}

const SECRET_PATH = /(^|\/)(\.env(\.(?!example$|sample$|template$)[^/]*)?|\.npmrc|\.netrc|id_rsa|id_ed25519|id_ecdsa|[^/]+\.(pem|key|p12|pfx|jks|p8))$/i;
const LFS_POINTER_PREFIX = Buffer.from("version https://git-lfs.github.com/spec/v1\n");
const isUnsafeTreePath = (p: string): boolean => !p || p.startsWith("/") || p.includes("\\") || p.includes("\0") || p.split("/").some((s) => s === "" || s === "." || s === "..");

async function git(repoRoot: string, args: string[], input?: Buffer): Promise<Buffer> {
  const safeArgs = [
    "--no-replace-objects",
    "-c", "core.fsmonitor=false",
    "-c", "core.hooksPath=/dev/null",
    "-c", "core.pager=cat",
    "-c", "protocol.ext.allow=never",
    "-c", "diff.external=",
    ...args,
  ];
  const r = await spawnIsolatedGroup("git", safeArgs, {
    cwd: repoRoot,
    input,
    timeoutMs: 60_000,
    maxOutputBytes: 512 * 1024 * 1024,
    env: {
      PATH: process.env.PATH ?? "/usr/bin:/bin",
      GIT_CONFIG_NOSYSTEM: "1",
      GIT_CONFIG_GLOBAL: "/dev/null",
      GIT_TERMINAL_PROMPT: "0",
      LC_ALL: "C",
    },
  });
  if (r.errorCode || r.timedOut || r.exitCode !== 0 || r.stdoutTruncated) {
    const why = r.stdoutTruncated ? "output truncated (exceeded cap)" : (r.stderr || r.errorCode || "timeout").trim().slice(0, 300);
    throw new Error(`git ${args[0]} failed in ${repoRoot}: ${why}`);
  }
  return r.stdoutBuf;
}

const CAT_FILE_BATCH_SIZE = 256;

async function readBlobs(repoRoot: string, shas: string[]): Promise<Map<string, Buffer>> {
  const out = new Map<string, Buffer>();
  const unique = [...new Set(shas)];
  for (let start = 0; start < unique.length; start += CAT_FILE_BATCH_SIZE) {
    const chunk = unique.slice(start, start + CAT_FILE_BATCH_SIZE);
    const buf = await git(repoRoot, ["cat-file", "--batch"], Buffer.from(chunk.join("\n") + "\n"));
    let pos = 0;
    while (pos < buf.length) {
      const nl = buf.indexOf(0x0a, pos);
      if (nl < 0) throw new Error("GIT_CAT_FILE_TRUNCATED: missing batch header newline");
      const [sha, type, sizeStr] = buf.subarray(pos, nl).toString("utf8").split(" ");
      if (type === "missing") {
        pos = nl + 1;
        continue;
      }
      const size = Number(sizeStr);
      if (!Number.isSafeInteger(size) || size < 0 || nl + 1 + size > buf.length) {
        throw new Error(`GIT_CAT_FILE_TRUNCATED: blob ${sha ?? "?"} incomplete`);
      }
      out.set(sha!, buf.subarray(nl + 1, nl + 1 + size));
      pos = nl + 1 + size + 1;
    }
  }
  return out;
}

const contentCache = new WeakMap<IngestedRepo, Map<string, Buffer>>();

/** Content of an included file at the ingested commit (pre-populated from immutable git cat-file blobs). */
export function getRepoFileContent(_repoRoot: string, repo: IngestedRepo, path: string): string | undefined {
  return contentCache.get(repo)?.get(path)?.toString("utf8");
}

export async function ingestGitRepo(repoRoot: string, opts: IngestRepoOptions = {}): Promise<IngestedRepo> {
  const maxFileBytes = opts.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const [commitBuf, treeBuf, rootsBuf, listBuf] = await Promise.all([
    git(repoRoot, ["rev-parse", "HEAD"]),
    git(repoRoot, ["rev-parse", "HEAD^{tree}"]),
    git(repoRoot, ["rev-list", "--max-parents=0", "HEAD"]),
    git(repoRoot, ["ls-tree", "-r", "-l", "-z", "HEAD"]),
  ]);
  const commit_sha = commitBuf.toString().trim();
  const tree_sha = treeBuf.toString().trim();
  const roots = rootsBuf.toString().trim().split("\n").filter(Boolean).sort();
  const repo_id = `git:${roots[0] ?? commit_sha}`;

  const listing = listBuf.toString("utf8").split("\0").filter(Boolean);
  type Row = { path: string; blob: string; size: number; mode: string };
  const rows: Row[] = [];
  for (const line of listing) {
    const tab = line.indexOf("\t");
    const [mode, type, blob, sizeStr] = line.slice(0, tab).split(/\s+/);
    rows.push({ path: line.slice(tab + 1), blob: blob!, size: type === "blob" ? Number(sizeStr) : 0, mode: mode! });
  }
  rows.sort((a, b) => cmpCodeUnit(a.path, b.path));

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
    else if (isUnsafeTreePath(r.path)) excluded.push({ path: r.path, reason: "UNSAFE_PATH", size: r.size });
    else if (hasBidiOrControl(r.path)) excluded.push({ path: r.path, reason: "BIDI_PATH", size: r.size });
    else if ((foldCounts.get(r.path.normalize("NFC").toLowerCase()) ?? 0) > 1) excluded.push({ path: r.path, reason: "CASE_COLLISION", size: r.size });
    else if (SECRET_PATH.test(r.path)) excluded.push({ path: r.path, reason: "SECRET_PATH", size: r.size });
    else if (r.size > maxFileBytes) excluded.push({ path: r.path, reason: "OVERSIZED", size: r.size });
    else candidates.push(r);
  }

  const blobs = await readBlobs(repoRoot, candidates.map((c) => c.blob));
  const files: RepoFileEntry[] = [];
  const lockfiles: LockfileEntry[] = [];
  const cache = new Map<string, Buffer>();
  for (const c of candidates) {
    const body = blobs.get(c.blob);
    if (body === undefined) throw new Error(`GIT_BLOB_MISSING: ${c.path} (${c.blob})`);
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
