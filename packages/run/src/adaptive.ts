/** Adaptive layers: declarative Stack Packs, composable Goal Profiles, project overlay. Kernel stays stack-agnostic. */
import { existsSync, readFileSync } from "node:fs";
import { delimiter, join } from "node:path";
import { safeWriteBlueprintFile } from "./manifest.ts";

export interface StackPack {
  id: string; markers: string[];
  symbols: { bin: string; precision_tier: "SCIP" | "LEXICAL_CANDIDATE" }; boundaries: string[]; test_runner: string; entrypoints: string[]; probes: string[];
}
export const STACK_PACKS: StackPack[] = [
  { id: "ts-node-bun", markers: ["package.json", "bun.lock"], symbols: { bin: "scip-typescript", precision_tier: "SCIP" }, boundaries: ["openapi", "graphql", "sql", "json-schema", "env"], test_runner: "bun test", entrypoints: ["app/**/page.tsx", "src/index.ts", "**/index.ts"], probes: ["otel", "sql-explain"] },
  { id: "cpp-cmake", markers: ["CMakeLists.txt"], symbols: { bin: "clangd", precision_tier: "SCIP" }, boundaries: ["header-abi", "protobuf"], test_runner: "ctest", entrypoints: ["src/main.cpp", "include/**/*.h"], probes: ["asan", "ubsan", "perf"] },
  { id: "python", markers: ["pyproject.toml", "requirements.txt"], symbols: { bin: "scip-python", precision_tier: "SCIP" }, boundaries: ["openapi", "protobuf", "sql", "env"], test_runner: "pytest", entrypoints: ["src/cli.py", "**/routers/*.py", "**/__main__.py"], probes: ["otel", "sql-explain"] },
  { id: "go", markers: ["go.mod"], symbols: { bin: "scip-go", precision_tier: "SCIP" }, boundaries: ["protobuf", "sql"], test_runner: "go test", entrypoints: ["cmd/**/main.go"], probes: ["pprof"] },
  { id: "rust", markers: ["Cargo.toml"], symbols: { bin: "rust-analyzer", precision_tier: "SCIP" }, boundaries: ["protobuf", "sql"], test_runner: "cargo test", entrypoints: ["src/main.rs", "src/lib.rs"], probes: ["perf"] },
];
const onPath = (bin: string): boolean => (process.env.PATH ?? "").split(delimiter).some((d) => d && existsSync(join(d, bin)));
/** Detect packs from manifests; missing indexer degrades to LEXICAL_CANDIDATE (never crashes/taints). */
export function detectStackPacks(root: string, bins?: string[]): StackPack[] {
  return STACK_PACKS.filter((p) => p.markers.some((m) => existsSync(join(root, m)))).map((p) => {
    const have = bins ? bins.includes(p.symbols.bin) : onPath(p.symbols.bin);
    let runner = p.test_runner;
    if (p.id === "ts-node-bun" && existsSync(join(root, "package.json")) && /"vitest"/.test(readFileSync(join(root, "package.json"), "utf8"))) runner = "vitest";
    return { ...p, test_runner: runner, symbols: { ...p.symbols, precision_tier: have ? "SCIP" : "LEXICAL_CANDIDATE" } };
  });
}
export const ALLOWLISTED_PACK_BINS = ["bun", "vitest", "jest", "pytest", "ctest", "go", "cargo", "scip-typescript", "scip-python", "scip-go", "clangd", "rust-analyzer", "otel", "sql-explain", "asan", "ubsan", "perf", "pprof"];
const META = /[^\x21-\x7e ]|[$`;|&><\\'"]/;
const num = /^\d+$/, eq = (...v: string[]) => v;
/** Strict per-bin argv templates: subcommand + exact-match/regex flags only. Anything else is rejected. */
const ARGV: Record<string, { sub?: string; flags: (string | RegExp)[]; val?: Record<string, RegExp> }> = {
  bun: { sub: "test", flags: [...eq("--bail", "--randomize"), /^--timeout=\d+$/] }, pytest: { flags: [...eq("-q", "-x", "-v", "--tb=short"), /^--maxfail=\d+$/] },
  go: { sub: "test", flags: eq("-v", "-race", "-count=1") }, cargo: { sub: "test", flags: eq("--quiet", "--no-fail-fast", "--release") },
  ctest: { flags: [...eq("--output-on-failure", "--stop-on-failure"), /^--parallel=\d+$/] }, vitest: { sub: "run", flags: eq("--bail=1") },
  jest: { flags: eq("--ci", "--bail", "--runInBand") }, perf: { sub: "stat", flags: [], val: { "-e": /^[A-Za-z0-9_:.-]+$/, "-r": num } },
};
function validateCmd(c: unknown, bare = false): string | null {
  if (typeof c !== "string" || !c.trim()) return "empty/non-string command";
  if (META.test(c)) return `metacharacters in ${JSON.stringify(c)}`;
  const [bin, ...a] = c.split(" ");
  if (!ALLOWLISTED_PACK_BINS.includes(bin!) || (bare && a.length)) return `bin/args not allowlisted ${JSON.stringify(c)}`;
  if (!a.length) return null;
  const r = ARGV[bin!]; if (!r) return `args forbidden for ${bin}`;
  if (r.sub && a.shift() !== r.sub) return `only '${bin} ${r.sub}' allowed: ${JSON.stringify(c)}`;
  for (let i = 0; i < a.length; i++) {
    const t = a[i]!, v = Object.hasOwn(r.val ?? {}, t) ? r.val![t] : undefined;
    if (v) { if (!v.test(a[++i] ?? "")) return `bad value for ${t}`; }
    else if (!r.flags.some((f) => (typeof f === "string" ? f === t : f.test(t)))) return `flag not allowed ${JSON.stringify(t)} for ${bin}`;
  }
  return null;
}
const KEYS = ["id", "markers", "symbols", "boundaries", "test_runner", "entrypoints", "probes"], GLOB = /^[\w.*\/{},@:+-]+$/;
/** Third-party packs: closed declarative schema only; zero arbitrary execution. */
export function validateExternalPack(p: unknown): { ok: boolean; errors: string[] } {
  const errors: string[] = [], e = (m: string) => errors.push(`PACK_ARBITRARY_SHELL_FORBIDDEN: ${m}`);
  if (!p || typeof p !== "object" || Array.isArray(p)) return { ok: false, errors: ["PACK_ARBITRARY_SHELL_FORBIDDEN: pack must be an object"] };
  const o = p as Record<string, unknown>;
  for (const k of Object.keys(o)) if (!KEYS.includes(k)) e(`unknown key ${JSON.stringify(k)}`);
  if (typeof o.id !== "string" || !/^[a-z0-9][a-z0-9-]{0,63}$/.test(o.id)) e("invalid id");
  const strs = (v: unknown, name: string, min: number) => { if (v === undefined && !min) return; if (!Array.isArray(v) || v.length < min || v.some((x) => typeof x !== "string" || !GLOB.test(x) || x.includes(".."))) e(`invalid ${name}`); };
  strs(o.markers, "markers", 1); strs(o.entrypoints, "entrypoints", 0); strs(o.boundaries, "boundaries", 0);
  const sym = o.symbols as { bin?: unknown; precision_tier?: unknown } | undefined;
  if (sym !== undefined && (typeof sym !== "object" || sym === null || Object.keys(sym).some((k) => k !== "bin" && k !== "precision_tier"))) e("invalid symbols");
  else if (sym) { const x = validateCmd(sym.bin, true); if (x) e(x); }
  for (const c of [o.test_runner, ...(Array.isArray(o.probes) ? o.probes : o.probes === undefined ? [] : [null])]) { const x = validateCmd(c, c !== o.test_runner); if (x) e(x); }
  return { ok: !errors.length, errors };
}
export const GOAL_PROFILES: Record<string, { cells: string[]; files: RegExp; goal: RegExp; light?: boolean }> = {
  "backend-api": { cells: ["empty", "authz", "retry", "partial_tx", "concurrency", "deploy_skew", "rollback"], files: /(^|\/)(api|routes?|handlers?|server|migrations?)\/|\.sql$/i, goal: /\b(api|endpoint|webhook|backend|database|migration|service)\b/i },
  "ui-frontend": { cells: ["loading", "empty", "error", "offline", "a11y", "theme"], files: /\.(tsx|jsx|vue|svelte|css)$|(^|\/)app\/.*page\./i, goal: /\b(ui|button|page|form|component|screen|frontend|checkout)\b/i },
  "systems-abi": { cells: ["abi_break", "sanitizers", "ownership", "thread_safety", "perf_regression", "rollback"], files: /\.(c|cc|cpp|cxx|h|hpp|rs)$|CMakeLists\.txt$/i, goal: /\b(abi|kernel|driver|native|c\+\+|library|memory)\b/i },
  "data-ml": { cells: ["data_drift", "schema_skew", "determinism", "leakage", "empty", "rollback"], files: /(^|\/)(models?|pipelines?|notebooks?|training)\/|\.ipynb$/i, goal: /\b(ml|model|train|pipeline|dataset|embedding|etl)\b/i },
  "infra-security": { cells: ["least_privilege", "secret_exposure", "blast_radius", "drift", "audit", "rollback"], files: /(^|\/)(infra|terraform|deploy|\.github)\/|Dockerfile|\.tf$|\.ya?ml$/i, goal: /\b(infra|terraform|deploy|iam|secret|security|k8s|ci)\b/i },
  "cli-library": { cells: ["bad_args", "empty_input", "exit_codes", "back_compat", "idempotent", "partial_output"], files: /(^|\/)(cli|bin)[./]|(^|\/)main\.|__main__\.py$/i, goal: /\b(cli|command|library|sdk|tool)\b/i },
  prototype: { cells: ["hypothesis", "isolation"], files: /(^|\/)(spikes?|proto(types?)?|scratch)\//i, goal: /\b(prototype|spike|poc|experiment)\b/i, light: true },
};
/** Composable stacking: every matching profile merges; `prototype` wins alone (hard-stops + one hypothesis + isolation). */
export function inferGoalProfiles(goal: string, files: string[], allowPrototype = true): { profiles: string[]; cells: string[] } {
  let profiles = Object.keys(GOAL_PROFILES).filter((k) => (allowPrototype || k !== "prototype") && (GOAL_PROFILES[k]!.goal.test(goal) || files.some((f) => GOAL_PROFILES[k]!.files.test(f))));
  if (profiles.includes("prototype")) profiles = ["prototype"];
  if (!profiles.length) profiles = ["cli-library"];
  return { profiles, cells: [...new Set(profiles.flatMap((p) => GOAL_PROFILES[p]!.cells))] };
}
export interface ProjectProfile { entrypoints?: string[]; ignore?: string[]; thresholds?: Record<string, number>; packs?: string[] }
export function readProjectProfile(root: string): ProjectProfile {
  const p = join(root, ".blueprint", "profile.json");
  try { return existsSync(p) ? (JSON.parse(readFileSync(p, "utf8")) as ProjectProfile) : {}; } catch { return {}; }
}
export function initProjectProfile(root: string, bins?: string[]): ProjectProfile {
  const packs = detectStackPacks(root, bins), prof: ProjectProfile = { packs: packs.map((p) => p.id), entrypoints: packs.flatMap((p) => p.entrypoints), ignore: ["node_modules/**", "dist/**", "build/**"], thresholds: { max_rework_loops: 2 } };
  safeWriteBlueprintFile(root, ".blueprint/profile.json", JSON.stringify(prof, null, 2));
  return prof;
}
