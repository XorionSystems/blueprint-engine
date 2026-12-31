/** Track 1 — deterministic blast-radius impacted test selection (fail closed). */
import { canonicalJson, cmpCodeUnit, sha256Hex } from "../../shared/src/canonical.ts";
import type { IngestBlock } from "./codebase-intake.ts";
import type { IngestedRepo } from "./repo-intake.ts";
import type { CodeGraphExtraction } from "./symbol-graph.ts";

export interface ImpactedTestPlanOptions { repo?: IngestedRepo; blocks?: ReadonlyArray<Pick<IngestBlock, "code"> & { scope?: string }>; maxDepth?: number; }
export interface ImpactedTestPlan {
  changed_files: string[]; impacted_files: string[]; selected_tests: string[]; uncovered_files: string[];
  full_suite_required: boolean; fallback_reasons: string[]; graph_sha256: string; plan_sha256: string;
}

export const TEST_FILE_RE = /^(?!.*(?:^|\/)(?:helpers?|fixtures?|mocks?|__fixtures__)\/)(?:(?:.*\/)?(?:tests?|__tests__)\/.*\.(?:ts|tsx|mts|cts|js|jsx|mjs|cjs|c|cc|cpp|cxx|go|py)$|(?:.*\/)?test_[^/]+\.(?:py|c|cc|cpp|cxx|ts|tsx|js|jsx|mjs|cjs)$|(?:.*\/)?[^/]+\.(?:test|spec)\.[^/]+$|(?:.*\/)?[^/]+_test\.(?:go|c|cc|cpp|cxx|ts|tsx|js|jsx|py)$)/i;
const CORE_CONFIG_RE = /(?:^|\/)(?:package\.json|tsconfig(?:\.[^/]+)?\.json|bunfig\.toml|bun\.lockb?|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|go\.mod|go\.sum|Cargo\.toml|Cargo\.lock|uv\.lock|pyproject\.toml|CMakeLists\.txt)$|(?:^|\/)(?:migrations|schemas|governance|\.github)\//;
const CODE_EXT_RE = /\.(ts|tsx|mts|cts|js|jsx|mjs|cjs|c|cc|cpp|cxx|h|hh|hpp|hxx|go|py|rs|sql|proto|graphql)$/i;
const GENERATED_RE = /(?:^|\/)(?:[^/]+\.(?:min|generated|gen|pb)\.[^/]+|[^/]+\.pb\.go|[^/]+_pb2\.py|(?:generated|__generated__)\/.*)$/i;
const DEP_EDGE_KINDS = new Set(["INCLUDES", "IMPORTS", "CALLS"]);
const ESCALATE_BLOCKS = new Set(["SEAM_COVERAGE_INCOMPLETE", "UNSAFE_REPO_PATH", "WORKTREE_DIRTY", "CPP_PARTIAL_EXTRACTION", "FRONTEND_FAILED", "FRONTEND_TIMEOUT", "FRONTEND_MISSING", "GRAPH_TRUNCATED"]);
const GENERIC_STEMS = new Set(["index", "main", "utils", "util", "helpers", "helper", "types", "config", "server", "cli", "app", "mod", "lib"]);
const isSafeRelPath = (p: string) => Boolean(p) && !p.startsWith("/") && !p.includes("\\") && !p.includes("\0") && !p.split("/").some((s) => !s || s === "." || s === "..");
const fileStem = (p: string) => (p.split("/").pop() ?? p).toLowerCase().replace(/\.(?:test|spec)\.[^.]+$/, "").replace(/_test\.[^.]+$/, "").replace(/^test_/, "").replace(/\.[^.]+$/, "");
const langFam = (p: string) => /\.(ts|tsx|mts|cts|js|jsx|mjs|cjs)$/i.test(p) ? "js" : /\.(c|cc|cpp|cxx|h|hh|hpp|hxx)$/i.test(p) ? "cpp" : /\.go$/i.test(p) ? "go" : /\.py$/i.test(p) ? "py" : "other";
const stemKey = (p: string) => `${/^(?:packages|apps)\/[^/]+\//.exec(p)?.[0] ?? ""}\0${langFam(p)}\0${fileStem(p)}`;

export function planImpactedTests(changedFiles: readonly string[], graph: CodeGraphExtraction, opts: ImpactedTestPlanOptions = {}): ImpactedTestPlan {
  const maxDepth = Number.isFinite(opts.maxDepth) ? Math.max(1, Math.min(32, Math.floor(opts.maxDepth!))) : 8;
  const reasons = new Set<string>(), repoFiles = opts.repo ? new Set(opts.repo.files.map((f) => f.path)) : null;
  if (graph.truncated) reasons.add("GRAPH_TRUNCATED");
  const changedSet = new Set(changedFiles), fams = new Set(changedFiles.map((f) => (/\.rs$/i.test(f) ? "rust" : langFam(f))));
  const FE_FAM: Record<string, string> = { typescript: "js", go: "go", cpp: "cpp", rust: "rust", python: "py" };
  for (const b of opts.blocks ?? []) {
    if (!ESCALATE_BLOCKS.has(b.code) || (b.code === "FRONTEND_MISSING" && b.scope === "typescript:scip")) continue;
    if (b.code.startsWith("FRONTEND_") && !fams.has(FE_FAM[(b.scope ?? "").split(":")[0]!] ?? "\0")) continue; // unrelated language frontend
    reasons.add(b.code === "UNSAFE_REPO_PATH" ? "SEAM_COVERAGE_INCOMPLETE" : b.code);
  }
  // Any excluded code/test file (oversized, binary, unindexed...) is a coverage hole: its tests/dependents are invisible to the graph, so fall back to the full suite.
  // Only SECRET_PATH and explicitly generated files are ignorable.
  if (opts.repo?.excluded.some((e) => e.reason === "SUBMODULE" || e.reason === "UNSAFE_PATH" || (e.reason !== "SECRET_PATH" && !GENERATED_RE.test(e.path) && (TEST_FILE_RE.test(e.path) || CODE_EXT_RE.test(e.path))))) reasons.add("SEAM_COVERAGE_INCOMPLETE");
  if (changedFiles.length === 0) reasons.add("EMPTY_CHANGED_FILES");

  const validChanged: string[] = [];
  for (const raw of changedFiles) {
    if (!isSafeRelPath(raw)) { reasons.add("INVALID_CHANGED_PATH"); continue; }
    validChanged.push(raw);
    if (CORE_CONFIG_RE.test(raw)) reasons.add("CORE_CONFIG_OR_SCHEMA_CHANGED");
    if (repoFiles && !repoFiles.has(raw)) reasons.add("UNTRACKED_CHANGED_PATH");
  }
  const changed_files = [...new Set(validChanged)].sort(cmpCodeUnit);

  const nodeFile = new Map<string, string>(), knownFiles = new Set<string>(repoFiles ?? []), revDeps = new Map<string, Set<string>>();
  for (const n of graph.nodes) { nodeFile.set(n.logical_node_id, n.file_path); knownFiles.add(n.file_path); }
  for (const e of graph.edges) {
    if (!DEP_EDGE_KINDS.has(e.edge_kind)) continue;
    const f = nodeFile.get(e.from_node_id), t = nodeFile.get(e.to_node_id);
    if (f && t && f !== t) (revDeps.get(t) ?? revDeps.set(t, new Set()).get(t)!).add(f);
  }

  let depthTruncated = false;
  const bfs = (seeds: readonly string[], allow?: ReadonlySet<string>) => {
    const seen = new Set<string>(seeds), q: Array<[string, number]> = seeds.map((f) => [f, 0]);
    for (let i = 0; i < q.length; i++) {
      const [cur, d] = q[i]!;
      for (const nxt of revDeps.get(cur) ?? []) {
        if ((allow && !allow.has(nxt)) || seen.has(nxt)) continue;
        if (d >= maxDepth) { if (!allow) depthTruncated = true; continue; }
        seen.add(nxt); q.push([nxt, d + 1]);
      }
    }
    return seen;
  };

  const impactedSet = bfs(changed_files);
  if (depthTruncated) reasons.add("MAX_DEPTH_EXCEEDED");
  const testsByKey = new Map<string, string[]>();
  for (const f of knownFiles) {
    if (!TEST_FILE_RE.test(f) || GENERIC_STEMS.has(fileStem(f))) continue;
    const k = stemKey(f);
    (testsByKey.get(k) ?? testsByKey.set(k, []).get(k)!).push(f);
  }

  const selectedSet = new Set<string>(), uncoveredSet = new Set<string>();
  for (const f of impactedSet) {
    if (TEST_FILE_RE.test(f)) { selectedSet.add(f); continue; }
    const covering = new Set<string>(GENERIC_STEMS.has(fileStem(f)) ? [] : (testsByKey.get(stemKey(f)) ?? []));
    for (const r of bfs([f], impactedSet)) if (TEST_FILE_RE.test(r)) covering.add(r);
    if (covering.size === 0) uncoveredSet.add(f);
    else for (const t of covering) selectedSet.add(t);
  }
  if (uncoveredSet.size > 0) reasons.add("UNCOVERED_IMPACTED_FILES");

  const impacted_files = [...impactedSet].sort(cmpCodeUnit), selected_tests = [...selectedSet].sort(cmpCodeUnit);
  const uncovered_files = [...uncoveredSet].sort(cmpCodeUnit), fallback_reasons = [...reasons].sort(cmpCodeUnit);
  const full_suite_required = fallback_reasons.length > 0;
  const plan_sha256 = sha256Hex(canonicalJson({ v: "bp-test-impact/1", changed_files, impacted_files, selected_tests, uncovered_files, full_suite_required, fallback_reasons, graph_sha256: graph.graph_sha256 }));
  return { changed_files, impacted_files, selected_tests, uncovered_files, full_suite_required, fallback_reasons, graph_sha256: graph.graph_sha256, plan_sha256 };
}
