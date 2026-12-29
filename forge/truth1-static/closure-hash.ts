/**
 * Truth 1 (static/ABI) transitive-closure hasher.
 *
 * Deterministic per-TU / subgraph closure hash covering every required v4/v5 field,
 * fail-closed detection of unprovable C++ closures, and tiered staleness.
 * Zero dependencies: node:crypto only.
 */
import { createHash } from "node:crypto";

export type StalenessTier =
  | "EXACT_MATCH"
  | "REPO_MOVED_CLOSURE_CLEAN"
  | "CLOSURE_CHANGED_STALE"
  | "SYMBOL_MISSING"
  | "CLOSURE_INCOMPLETE_UNVERIFIED";

export const CLOSURE_HASH_FIELDS = [
  "normalized_argv",
  "expanded_response_files",
  "forced_includes",
  "transitive_file_hashes",
  "compiler_digest",
  "sysroot_digest",
  "target_triple",
  "indexer_version",
  "linker_digest",
  "scoped_dep_closure_digest",
  "scoped_codegen_digest",
  "scoped_env_hash",
] as const;

export type ClosureField = (typeof CLOSURE_HASH_FIELDS)[number];

export interface ClosureInput {
  /** Raw compiler argv (without the compiler executable). May contain `@file` response files. */
  argv: readonly string[];
  /** Response-file contents keyed by the path used in argv (without the leading `@`). */
  responseFiles?: Readonly<Record<string, string>>;
  /** Contents of every file in the transitive include/source closure, keyed by repo-relative path. */
  transitiveFiles: Readonly<Record<string, string | Uint8Array>>;
  compilerDigest: string;
  sysrootDigest: string;
  targetTriple: string;
  indexerVersion: string;
  linkerDigest: string;
  scopedDepClosureDigest: string;
  scopedCodegenDigest: string;
  scopedEnvHash: string;
}

export type IncompleteReason =
  | "MACRO_INCLUDE"
  | "DLOPEN"
  | "DLSYM"
  | "LOADLIBRARY"
  | "MISSING_RESPONSE_FILE"
  | "RESPONSE_FILE_RECURSION"
  | "EMPTY_CLOSURE"
  | "MISSING_FIELD";

export interface IncompleteFinding {
  reason: IncompleteReason;
  file: string;
  line: number;
  evidence: string;
}

export interface ClosureHashResult {
  closure_hash: string;
  closure_complete: boolean;
  /** `CLOSURE_INCOMPLETE_UNVERIFIED` when the closure cannot be proven, else `null`. */
  trust_state: "CLOSURE_INCOMPLETE_UNVERIFIED" | null;
  fields: Record<ClosureField, unknown>;
  field_digests: Record<ClosureField, string>;
  incomplete: IncompleteFinding[];
}

export function sha256Hex(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

/** Canonical JSON: sorted object keys, no whitespace. Arrays keep order. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const obj = value as Record<string, unknown>;
  return `{${Object.keys(obj)
    .sort()
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`)
    .join(",")}}`;
}

// ---------------------------------------------------------------------------
// argv normalization
// ---------------------------------------------------------------------------

/** Tokenize a response file (whitespace separated, honours quotes and backslash escapes). */
export function tokenizeResponseFile(text: string): string[] {
  const out: string[] = [];
  let cur = "";
  let has = false;
  let quote: string | null = null;
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (quote) {
      if (c === quote) quote = null;
      else if (c === "\\" && i + 1 < text.length) cur += text[++i]!;
      else cur += c;
    } else if (c === '"' || c === "'") {
      quote = c;
      has = true;
    } else if (c === "\\" && i + 1 < text.length) {
      cur += text[++i]!;
      has = true;
    } else if (/\s/.test(c)) {
      if (has || cur) out.push(cur);
      cur = "";
      has = false;
    } else {
      cur += c;
      has = true;
    }
  }
  if (has || cur) out.push(cur);
  return out;
}

export interface ExpandedArgv {
  argv: string[];
  responseFileHashes: Array<{ path: string; sha256: string }>;
  problems: IncompleteFinding[];
}

const MAX_RSP_DEPTH = 16;

export function expandResponseFiles(
  argv: readonly string[],
  responseFiles: Readonly<Record<string, string>> = {},
): ExpandedArgv {
  const out: string[] = [];
  const hashes: Array<{ path: string; sha256: string }> = [];
  const problems: IncompleteFinding[] = [];
  const walk = (args: readonly string[], depth: number, stack: readonly string[]): void => {
    for (const a of args) {
      if (!a.startsWith("@") || a.length === 1) {
        out.push(a);
        continue;
      }
      const path = a.slice(1);
      if (depth >= MAX_RSP_DEPTH || stack.includes(path)) {
        problems.push({ reason: "RESPONSE_FILE_RECURSION", file: path, line: 0, evidence: a });
        continue;
      }
      const body = responseFiles[path];
      if (body === undefined) {
        problems.push({ reason: "MISSING_RESPONSE_FILE", file: path, line: 0, evidence: a });
        continue;
      }
      hashes.push({ path, sha256: sha256Hex(body) });
      walk(tokenizeResponseFile(body), depth + 1, [...stack, path]);
    }
  };
  walk(argv, 0, []);
  return { argv: out, responseFileHashes: hashes, problems };
}

const VALUE_FLAGS = new Set(["-D", "-U", "-I", "-isystem", "-iquote", "-idirafter", "-include", "-imacros", "-isysroot", "-target"]);

/** Flags that affect semantics. Everything else (-o, -c, -W*, inputs, ...) is dropped. */
function isRelevantJoined(a: string): boolean {
  if (a.startsWith("-D") || a.startsWith("-U") || a.startsWith("-I")) return true;
  if (a.startsWith("-isystem") || a.startsWith("-iquote") || a.startsWith("-idirafter")) return true;
  if (a.startsWith("-std=") || a.startsWith("-isysroot") || a.startsWith("--target=") || a.startsWith("-march=")) return true;
  if (a.startsWith("-f") && !/^-f(color-diagnostics|no-color-diagnostics|diagnostics-|message-length|caret-diagnostics|no-caret-diagnostics)/.test(a)) return true;
  return false;
}

export interface NormalizedArgv {
  normalized_argv: string[];
  forced_includes: string[];
}

/**
 * Normalize to the semantic flag set: -D/-U (order kept), -I/-isystem/-iquote (search order kept),
 * -std=, -f*, -include (forced includes, order kept). Split forms (`-D X`) are joined (`-DX`).
 */
export function normalizeArgv(expanded: readonly string[]): NormalizedArgv {
  const norm: string[] = [];
  const forced: string[] = [];
  for (let i = 0; i < expanded.length; i++) {
    const a = expanded[i]!;
    if (a === "-include-pch" || a === "-Xclang" || a === "-o" || a === "-MF" || a === "-MT" || a === "-x") {
      i++; // flag + value; handled elsewhere / irrelevant
      continue;
    }
    if (a === "-include") {
      const v = expanded[++i];
      if (v !== undefined) {
        forced.push(v);
        norm.push(`-include${v}`);
      }
      continue;
    }
    if (a.startsWith("-include") && a.length > "-include".length && !a.startsWith("-include-")) {
      forced.push(a.slice("-include".length));
      norm.push(a);
      continue;
    }
    if (VALUE_FLAGS.has(a)) {
      const v = expanded[++i];
      if (v !== undefined) norm.push(`${a}${v}`);
      continue;
    }
    if (isRelevantJoined(a)) norm.push(a);
  }
  return { normalized_argv: norm, forced_includes: forced };
}

// ---------------------------------------------------------------------------
// Incomplete / unprovable closure detection
// ---------------------------------------------------------------------------

/** Replace comments with spaces (keeps line numbers). String literals are blanked unless `keepStrings`. */
export function stripCommentsAndStrings(src: string, keepStrings = false): string {
  let out = "";
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i]!;
    const d = src[i + 1];
    if (c === "/" && d === "/") {
      while (i < n && src[i] !== "\n") (out += " "), i++;
    } else if (c === "/" && d === "*") {
      out += "  ";
      i += 2;
      while (i < n && !(src[i] === "*" && src[i + 1] === "/")) (out += src[i] === "\n" ? "\n" : " "), i++;
      if (i < n) (out += "  "), (i += 2);
    } else if (c === '"' || c === "'") {
      const q = c;
      out += q;
      i++;
      while (i < n && src[i] !== q && src[i] !== "\n") {
        if (src[i] === "\\" && i + 1 < n) {
          out += keepStrings ? src[i]! + src[i + 1]! : "  ";
          i += 2;
          continue;
        }
        out += keepStrings ? src[i]! : " ";
        i++;
      }
      if (i < n && src[i] === q) (out += q), i++;
    } else {
      out += c;
      i++;
    }
  }
  return out;
}

const MACRO_INCLUDE_RE = /^\s*#\s*(?:include|include_next|import)\s+(?![<"])\S/;
const DL_RES: Array<[IncompleteReason, RegExp]> = [
  ["DLOPEN", /\bdlopen\s*\(/],
  ["DLSYM", /\bdlsym\s*\(/],
  ["LOADLIBRARY", /\b(?:LoadLibrary(?:Ex)?[AW]?|GetProcAddress)\s*\(/],
];

export function scanIncompleteClosure(path: string, source: string): IncompleteFinding[] {
  const findings: IncompleteFinding[] = [];
  const withStrings = stripCommentsAndStrings(source, true).split("\n");
  const noStrings = stripCommentsAndStrings(source, false).split("\n");
  for (let i = 0; i < withStrings.length; i++) {
    const line = withStrings[i]!;
    if (MACRO_INCLUDE_RE.test(line)) {
      findings.push({ reason: "MACRO_INCLUDE", file: path, line: i + 1, evidence: line.trim() });
    }
    const code = noStrings[i]!;
    for (const [reason, re] of DL_RES) {
      if (re.test(code)) findings.push({ reason, file: path, line: i + 1, evidence: line.trim() });
    }
  }
  return findings;
}

// ---------------------------------------------------------------------------
// Closure hash
// ---------------------------------------------------------------------------

export function computeClosureHash(input: ClosureInput): ClosureHashResult {
  const expanded = expandResponseFiles(input.argv, input.responseFiles ?? {});
  const { normalized_argv, forced_includes } = normalizeArgv(expanded.argv);

  const transitive_file_hashes: Record<string, string> = {};
  const incomplete: IncompleteFinding[] = [...expanded.problems];
  for (const path of Object.keys(input.transitiveFiles).sort()) {
    const body = input.transitiveFiles[path]!;
    transitive_file_hashes[path] = sha256Hex(body);
    const text = typeof body === "string" ? body : new TextDecoder().decode(body);
    incomplete.push(...scanIncompleteClosure(path, text));
  }
  if (Object.keys(transitive_file_hashes).length === 0) {
    incomplete.push({ reason: "EMPTY_CLOSURE", file: "", line: 0, evidence: "no transitive files" });
  }
  for (const [k, v] of [
    ["compiler_digest", input.compilerDigest],
    ["sysroot_digest", input.sysrootDigest],
    ["target_triple", input.targetTriple],
    ["indexer_version", input.indexerVersion],
    ["linker_digest", input.linkerDigest],
    ["scoped_dep_closure_digest", input.scopedDepClosureDigest],
    ["scoped_codegen_digest", input.scopedCodegenDigest],
    ["scoped_env_hash", input.scopedEnvHash],
  ] as const) {
    if (!v) incomplete.push({ reason: "MISSING_FIELD", file: "", line: 0, evidence: k });
  }

  const fields: Record<ClosureField, unknown> = {
    normalized_argv,
    expanded_response_files: expanded.responseFileHashes.map((r) => r.sha256),
    forced_includes,
    transitive_file_hashes,
    compiler_digest: input.compilerDigest,
    sysroot_digest: input.sysrootDigest,
    target_triple: input.targetTriple,
    indexer_version: input.indexerVersion,
    linker_digest: input.linkerDigest,
    scoped_dep_closure_digest: input.scopedDepClosureDigest,
    scoped_codegen_digest: input.scopedCodegenDigest,
    scoped_env_hash: input.scopedEnvHash,
  };
  const field_digests = {} as Record<ClosureField, string>;
  for (const f of CLOSURE_HASH_FIELDS) field_digests[f] = sha256Hex(canonicalJson(fields[f]));
  const closure_hash = `sha256:${sha256Hex(canonicalJson(field_digests))}`;
  const closure_complete = incomplete.length === 0;
  return {
    closure_hash,
    closure_complete,
    trust_state: closure_complete ? null : "CLOSURE_INCOMPLETE_UNVERIFIED",
    fields,
    field_digests,
    incomplete,
  };
}

// ---------------------------------------------------------------------------
// Tiered staleness
// ---------------------------------------------------------------------------

export interface StoredClosureRef {
  closure_hash: string;
  git_commit_sha: string;
  closure_complete?: boolean;
}

export interface CurrentClosureRef {
  closure_hash: string | null;
  git_commit_sha: string;
  closure_complete: boolean;
  symbol_present: boolean;
}

/**
 * Fail-closed ordering: an unprovable closure (stored or current) always wins, so
 * REPO_MOVED_CLOSURE_CLEAN can never be returned for an incomplete closure.
 */
export function classifyStaleness(stored: StoredClosureRef, current: CurrentClosureRef): StalenessTier {
  if (stored.closure_complete === false || !current.closure_complete || !current.closure_hash || !stored.closure_hash) {
    return "CLOSURE_INCOMPLETE_UNVERIFIED";
  }
  if (!current.symbol_present) return "SYMBOL_MISSING";
  if (stored.closure_hash !== current.closure_hash) return "CLOSURE_CHANGED_STALE";
  return stored.git_commit_sha === current.git_commit_sha ? "EXACT_MATCH" : "REPO_MOVED_CLOSURE_CLEAN";
}
