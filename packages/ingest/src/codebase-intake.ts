/**
 * Track 1 — codebase intake. Thin wrappers over real frontends; NO parsers are reimplemented here.
 *  C/C++  : extractWithClang + detectScipClang + computeClosureHash (forge/truth1-static)
 *  TS     : `tsc --noEmit --listFilesOnly` + scip-typescript presence
 *  Go     : `go list -json ./...`
 *  Rust   : rust-analyzer presence
 *  Seams  : extractSeams (forge/truth1-static/seam-extractor)
 * Every block carries exactly ONE concrete `resolution_hint`. Output is wall-clock independent.
 */
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { computeClosureHash } from "../../../forge/truth1-static/closure-hash.ts";
import { canonicalJson, cmpCodeUnit, sha256Hex } from "../../shared/src/canonical.ts";
import { detectScipClang, extractWithClang } from "../../../forge/truth1-static/scip-clang-adapter.ts";
import { extractSeams, type SourceFile } from "../../../forge/truth1-static/seam-extractor.ts";
import { getRepoFileContent, type IngestedRepo } from "./repo-intake.ts";

export const FRONTEND_TIMEOUT_MS = 15_000;
const MAX_CLANG_FILES = 25;

export interface IngestBlock {
  /** Stable machine code, e.g. CLOSURE_INCOMPLETE_UNVERIFIED. */
  code: string;
  /** What the block applies to (a language, database, or migration dir). */
  scope: string;
  message: string;
  /** Exactly one concrete, actionable remediation. Never empty. */
  resolution_hint: string;
}

export function mkBlock(code: string, scope: string, message: string, resolution_hint: string): IngestBlock {
  if (!resolution_hint.trim()) throw new Error(`block ${code} requires a resolution_hint`);
  return { code, scope, message, resolution_hint };
}

export interface FrontendReport {
  language: "cpp" | "typescript" | "go" | "rust";
  tool: string;
  status: "OK" | "NOT_APPLICABLE" | "MISSING" | "TIMEOUT" | "FAILED";
  /** Stable, repo-relative facts only (counts, digests). */
  facts: Record<string, string | number | boolean | null>;
}

export interface CodebaseIntake {
  frontends: FrontendReport[];
  seams: { count: number; dynamic_count: number; kinds: string[]; receipt_state: string | null; seams_sha256: string };
  closure: { evaluated: boolean; closure_hash: string | null; closure_complete: boolean | null; incomplete_reasons: string[] };
  blocks: IngestBlock[];
  codebase_sha256: string;
}

const CPP_RE = /\.(c|cc|cpp|cxx|h|hh|hpp|hxx|ipp|inl)$/i;
const CPP_SRC_RE = /\.(c|cc|cpp|cxx)$/i;
const SEAM_CODE_RE = /\.(c|cc|cpp|cxx|h|hh|hpp|hxx|ipp|inl|js|jsx|mjs|cjs|ts|tsx|mts|cts|py|java|go|rs|cs|sql|proto|json|ya?ml|toml)$/i;

function which(bin: string): string | null {
  const r = spawnSync("sh", ["-c", `command -v ${bin}`], { encoding: "utf8", timeout: 5000 });
  const p = r.status === 0 ? r.stdout.trim() : "";
  return p || null;
}

function run(cmd: string, args: string[], cwd: string, extraEnv?: Record<string, string>) {
  const r = spawnSync(cmd, args, {
    cwd,
    encoding: "utf8",
    timeout: FRONTEND_TIMEOUT_MS,
    maxBuffer: 256 * 1024 * 1024,
    ...(extraEnv ? { env: { ...process.env, ...extraEnv } } : {}),
  });
  const timedOut = (r.error as NodeJS.ErrnoException | undefined)?.code === "ETIMEDOUT";
  return { ok: r.status === 0, timedOut, stdout: r.stdout ?? "", stderr: r.stderr ?? "", error: r.error };
}

const hasFile = (repo: IngestedRepo, name: string) => repo.files.some((f) => f.path === name);

export function ingestCodebase(repoRoot: string, repo: IngestedRepo): CodebaseIntake {
  const frontends: FrontendReport[] = [];
  const blocks: IngestBlock[] = [];

  // ---- C/C++ ---------------------------------------------------------------
  const cppFiles = repo.files.filter((f) => CPP_RE.test(f.path));
  let closure: CodebaseIntake["closure"] = { evaluated: false, closure_hash: null, closure_complete: null, incomplete_reasons: [] };
  if (cppFiles.length === 0) {
    frontends.push({ language: "cpp", tool: "clang+scip-clang", status: "NOT_APPLICABLE", facts: { cpp_files: 0 } });
  } else {
    const scip = detectScipClang();
    const clang = which("clang++");
    const facts: FrontendReport["facts"] = { cpp_files: cppFiles.length, scip_clang: scip.status, clang_present: clang !== null };
    if (scip.status === "SCIP_CLANG_NOT_INSTALLED") {
      blocks.push(
        mkBlock(
          "SCIP_CLANG_NOT_INSTALLED",
          "cpp",
          "scip-clang is not on PATH; C/C++ edges stay LEXICAL_CANDIDATE.",
          "Install scip-clang from https://github.com/sourcegraph/scip-clang/releases and add it to PATH, then re-run `bp-ingest`.",
        ),
      );
    }
    // Closure over committed C/C++ sources; toolchain digests only where actually measurable.
    const transitiveFiles: Record<string, string> = {};
    for (const f of cppFiles) transitiveFiles[f.path] = getRepoFileContent(repoRoot, repo, f.path) ?? "";
    let compilerDigest = "";
    let targetTriple = "";
    if (clang) {
      const v = run(clang, ["--version"], repoRoot);
      compilerDigest = v.ok ? sha256Hex(v.stdout) : "";
      const t = run(clang, ["-dumpmachine"], repoRoot);
      targetTriple = t.ok ? t.stdout.trim() : "";
      // Real frontend pass (capped), on committed content materialized into a throwaway dir.
      const tmp = mkdtempSync(join(tmpdir(), "bp-ingest-"));
      try {
        let ok = 0;
        const srcs = cppFiles.filter((f) => CPP_SRC_RE.test(f.path)).slice(0, MAX_CLANG_FILES);
        for (const f of cppFiles) {
          mkdirSync(dirname(join(tmp, f.path)), { recursive: true });
          writeFileSync(join(tmp, f.path), transitiveFiles[f.path]!);
        }
        for (const f of srcs) {
          const ex = extractWithClang({ file: f.path, cwd: tmp, projectRoot: tmp, includeDirs: [tmp], timeoutMs: FRONTEND_TIMEOUT_MS });
          if (ex.ok) ok++;
        }
        facts.clang_ok_tus = ok;
        facts.clang_tus = srcs.length;
      } finally {
        rmSync(tmp, { recursive: true, force: true });
      }
    }
    const res = computeClosureHash({
      argv: ["-c"],
      transitiveFiles,
      compilerDigest,
      sysrootDigest: "", // not derivable without a compile database
      targetTriple,
      indexerVersion: scip.status === "SCIP_CLANG_AVAILABLE" ? "scip-clang" : "",
      linkerDigest: "",
      scopedDepClosureDigest: repo.lockfile_manifest_sha256,
      scopedCodegenDigest: "",
      scopedEnvHash: "",
    });
    const reasons = [...new Set(res.incomplete.map((i) => i.reason))].sort();
    closure = { evaluated: true, closure_hash: res.closure_hash, closure_complete: res.closure_complete, incomplete_reasons: reasons };
    if (!res.closure_complete) {
      blocks.push(
        mkBlock(
          "CLOSURE_INCOMPLETE_UNVERIFIED",
          "cpp",
          `C/C++ closure cannot be proven (${reasons.join(",")}).`,
          "Generate compile_commands.json (e.g. `cmake -DCMAKE_EXPORT_COMPILE_COMMANDS=ON`) with pinned sysroot/linker and run scip-clang so every closure field is populated.",
        ),
      );
    }
    frontends.push({ language: "cpp", tool: "clang+scip-clang", status: clang ? "OK" : "MISSING", facts });
    if (!clang) {
      blocks.push(
        mkBlock("FRONTEND_MISSING", "cpp", "clang++ not found; no compiler-exact C/C++ extraction.", "Install LLVM (`brew install llvm` or `apt install clang`) and put clang++ on PATH."),
      );
    }
  }

  // ---- TypeScript ----------------------------------------------------------
  if (!hasFile(repo, "tsconfig.json")) {
    frontends.push({ language: "typescript", tool: "tsc", status: "NOT_APPLICABLE", facts: {} });
  } else {
    const tsc = which("tsc");
    if (!tsc) {
      frontends.push({ language: "typescript", tool: "tsc", status: "MISSING", facts: {} });
      blocks.push(mkBlock("FRONTEND_MISSING", "typescript", "tsc not found though tsconfig.json is present.", "Run `bun add -d typescript` (or `npm i -g typescript`) so `tsc` is on PATH."));
    } else {
      const r = run(tsc, ["--noEmit", "--listFilesOnly"], repoRoot);
      const listed = r.stdout.split("\n").map((l: string) => l.trim()).filter(Boolean);
      const prefix = repoRoot.replace(/\/+$/, "") + "/";
      const rel = listed.filter((l: string) => l.startsWith(prefix) && !l.includes("/node_modules/")).map((l: string) => l.slice(prefix.length)).sort(cmpCodeUnit);
      const status: FrontendReport["status"] = r.timedOut ? "TIMEOUT" : rel.length > 0 ? "OK" : "FAILED";
      frontends.push({ language: "typescript", tool: "tsc", status, facts: { project_files: rel.length, project_files_sha256: sha256Hex(canonicalJson(rel)) } });
      if (status !== "OK") {
        blocks.push(mkBlock(r.timedOut ? "FRONTEND_TIMEOUT" : "FRONTEND_FAILED", "typescript", `tsc --listFilesOnly ${r.timedOut ? "exceeded 15s" : "listed no project files"}.`, "Run `tsc --noEmit --listFilesOnly` in the repo root, fix tsconfig.json include/exclude, and re-run `bp-ingest`."));
      }
    }
    if (!which("scip-typescript")) {
      blocks.push(mkBlock("FRONTEND_MISSING", "typescript:scip", "scip-typescript not found; TS references are not compiler-exact.", "Run `bun add -g @sourcegraph/scip-typescript` (or `npm i -g @sourcegraph/scip-typescript`) and re-run `bp-ingest`."));
    }
  }

  // ---- Go ------------------------------------------------------------------
  if (!hasFile(repo, "go.mod")) {
    frontends.push({ language: "go", tool: "go", status: "NOT_APPLICABLE", facts: {} });
  } else if (!which("go")) {
    frontends.push({ language: "go", tool: "go", status: "MISSING", facts: {} });
    blocks.push(mkBlock("FRONTEND_MISSING", "go", "go toolchain not found though go.mod is present.", "Install Go (`brew install go`) and ensure `go` is on PATH."));
  } else {
    // Execution-safety manifest: forbid network fetches, toolchain downloads, and cgo during indexing.
    const r = run("go", ["list", "-mod=readonly", "-json", "./..."], repoRoot, {
      GOPROXY: "off",
      GOTOOLCHAIN: "local",
      CGO_ENABLED: "0",
    });
    const pkgs = [...r.stdout.matchAll(/"ImportPath":\s*"([^"]+)"/g)].map((m) => m[1]!).sort();
    const status: FrontendReport["status"] = r.timedOut ? "TIMEOUT" : r.ok ? "OK" : "FAILED";
    frontends.push({ language: "go", tool: "go", status, facts: { packages: pkgs.length, packages_sha256: sha256Hex(canonicalJson(pkgs)) } });
    if (status !== "OK") {
      blocks.push(mkBlock(r.timedOut ? "FRONTEND_TIMEOUT" : "FRONTEND_FAILED", "go", "`go list -json ./...` did not complete.", "Run `go mod download && go list ./...` in the repo root, fix the reported module errors, then re-run `bp-ingest`."));
    }
  }

  // ---- Rust ----------------------------------------------------------------
  if (!hasFile(repo, "Cargo.toml")) {
    frontends.push({ language: "rust", tool: "rust-analyzer", status: "NOT_APPLICABLE", facts: {} });
  } else if (!which("rust-analyzer")) {
    frontends.push({ language: "rust", tool: "rust-analyzer", status: "MISSING", facts: {} });
    blocks.push(mkBlock("FRONTEND_MISSING", "rust", "rust-analyzer not found though Cargo.toml is present.", "Run `rustup component add rust-analyzer` and ensure it is on PATH."));
  } else {
    frontends.push({ language: "rust", tool: "rust-analyzer", status: "OK", facts: {} });
  }

  // ---- Cross-boundary seams ------------------------------------------------
  const srcFiles: SourceFile[] = [];
  for (const f of repo.files) {
    if (!SEAM_CODE_RE.test(f.path)) continue;
    const content = getRepoFileContent(repoRoot, repo, f.path);
    if (content !== undefined) srcFiles.push({ path: f.path, content });
  }
  const ex = extractSeams(srcFiles);
  const seams = {
    count: ex.seams.length,
    dynamic_count: ex.dynamic.length,
    kinds: [...ex.kinds_found].sort(),
    receipt_state: ex.receipt_state,
    seams_sha256: sha256Hex(canonicalJson({ seams: ex.seams, dynamic: ex.dynamic })),
  };
  if (ex.receipt_state === "SEAM_COVERAGE_INCOMPLETE") {
    blocks.push(
      mkBlock(
        "SEAM_COVERAGE_INCOMPLETE",
        "seams",
        `${ex.dynamic.length} dynamic/unextractable seam(s) (computed routes, dlopen, env keys or macro-built bindings).`,
        "Replace each dynamic seam listed by extractSeams (dynamic[].file:line) with a static literal route/env key/symbol, or declare it in an explicit seam manifest.",
      ),
    );
  }

  blocks.sort((a, b) => (a.code + a.scope < b.code + b.scope ? -1 : 1));
  const codebase_sha256 = sha256Hex(canonicalJson({ v: "bp-ingest-codebase/1", frontends, seams, closure, blocks }));
  return { frontends, seams, closure, blocks, codebase_sha256 };
}

