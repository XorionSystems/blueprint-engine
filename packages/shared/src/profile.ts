/** `.blueprint/profile.json` (bp-profile/1.0) strict loader. Zero-dep. Precedence: floors > cli > env > profile.json > goal preset > stack preset > defaults. */
import schema from "../../../schemas/profile.v1.schema.json";
import { readBlueprintFile } from "./boundary-id.ts";
import { canonicalJson, sha256Hex } from "./canonical.ts";

type J = Record<string, unknown>;
export interface ProjectProfile { schema: "bp-profile/1.0"; mode: "shadow" | "enforce"; stack: string[]; goals: string[]; namespaces: { service?: string; db?: string }; ingest: J; boundaries: J; test_runner: { bin?: string; impacted_args?: string[]; full_args?: string[] }; research: J; planner: { max_retries?: number; max_tokens?: number; max_duration_ms?: number } & J; gates: { fp_ceiling_pct?: number; bypass_alarm_pct?: number } & J; }
export interface LoadedProfile { profile: Readonly<ProjectProfile>; profile_sha256: string; }
export const TEST_RUNNER_ALLOWLIST: readonly string[] = ["bun", "pytest", "go", "cargo", "ctest", "vitest", "jest"];
const SHELL_META = /[\s;&|`$<>(){}\\"'*?!#~]/;
/** Lower value = stricter: strictest-wins on safety fields. `mode` enforce beats shadow. */
const MIN_STRICT = new Set(["max_retries", "max_tokens", "max_duration_ms", "fp_ceiling_pct", "bypass_alarm_pct"]);
const DEFAULTS: J = { schema: "bp-profile/1.0", mode: "shadow", stack: [], goals: [], namespaces: {}, ingest: {}, boundaries: {}, test_runner: {}, research: {}, planner: { max_retries: 2 }, gates: {} };
const GOAL_PRESETS: Record<string, J> = { security: { mode: "enforce", gates: { fp_ceiling_pct: 5, bypass_alarm_pct: 1 }, planner: { max_retries: 1 } }, speed: { gates: { fp_ceiling_pct: 10, bypass_alarm_pct: 5 }, planner: { max_retries: 2 } } };
const STACK_PRESETS: Record<string, J> = { ts: { test_runner: { bin: "bun" } }, python: { test_runner: { bin: "pytest" } }, go: { test_runner: { bin: "go" } }, rust: { test_runner: { bin: "cargo" } }, cpp: { test_runner: { bin: "ctest" } } };

function validate(v: unknown, s: J, path: string): void {
  const bad = (m: string) => { throw new Error(`PROFILE_INVALID: ${path || "$"} ${m}`); };
  if (s.const !== undefined && v !== s.const) bad(`must be ${String(s.const)}`);
  if (Array.isArray(s.enum) && !s.enum.includes(v)) bad(`must be one of ${s.enum.join("|")}`);
  const t = s.type;
  if (t === "integer" && !Number.isInteger(v)) bad("must be an integer");
  if (t === "number" && (typeof v !== "number" || !Number.isFinite(v))) bad("must be a number");
  if (t === "string" && typeof v !== "string") bad("must be a string");
  if (t === "boolean" && typeof v !== "boolean") bad("must be a boolean");
  if ((t === "integer" || t === "number") && typeof v === "number") { if (typeof s.minimum === "number" && v < s.minimum) bad(`< ${s.minimum}`); if (typeof s.maximum === "number" && v > s.maximum) bad(`> ${s.maximum}`); }
  if (typeof v === "string" && typeof s.maxLength === "number" && v.length > s.maxLength) bad("too long");
  if (t === "array") { if (!Array.isArray(v)) return bad("must be an array"); v.forEach((x, i) => validate(x, s.items as J, `${path}[${i}]`)); }
  if (t === "object") {
    if (typeof v !== "object" || v === null || Array.isArray(v)) return bad("must be an object");
    const props = (s.properties ?? {}) as Record<string, J>;
    for (const k of Object.keys(v)) { if (k === "__proto__" || !Object.hasOwn(props, k)) bad(`unknown key "${k}"`); validate((v as J)[k], props[k]!, `${path}.${k}`); }
  }
}
const isObj = (x: unknown): x is J => typeof x === "object" && x !== null && !Array.isArray(x);
function merge(lo: J, hi: J): J {
  const out: J = { ...lo };
  for (const [k, v] of Object.entries(hi)) {
    const l = out[k];
    if (isObj(l) && isObj(v)) out[k] = merge(l, v);
    else if (k === "impacted_args" || k === "full_args") out[k] = v; // argv order is semantic: replace, never sort
    else if (Array.isArray(l) && Array.isArray(v)) out[k] = [...new Set([...l, ...v].map((x) => JSON.stringify(x)))].sort().map((x) => JSON.parse(x));
    else if (MIN_STRICT.has(k) && typeof l === "number" && typeof v === "number") out[k] = Math.min(l, v);
    else if (k === "mode" && l === "enforce") out[k] = "enforce";
    else out[k] = v;
  }
  return out;
}
const freeze = <T>(o: T): T => { if (typeof o === "object" && o !== null) { Object.values(o).forEach(freeze); Object.freeze(o); } return o; };
const readProfile = (repoRoot: string): J => { const raw = readBlueprintFile(repoRoot, "profile.json", "PROFILE"); return raw === null ? {} : (JSON.parse(raw) as J); };
const D = "\\d+";
/** Per-runner safe argv allowlist: no `--version`/`--help`/collect-only/dry-run style flags that turn the gate into a no-op. */
const RUNNER_ARGS: Record<string, RegExp> = {
  bun: new RegExp(`^(?:test|--bail|--randomize|--timeout|--timeout=${D}|--concurrency=${D})$`), pytest: new RegExp(`^(?:-q|-x|-v|--tb=short|--tb=line|--maxfail=${D})$`),
  go: /^(?:test|-v|-race|-count=1|-timeout=\d+(?:ns|us|ms|s|m|h))$/, cargo: /^(?:test|--quiet|--no-fail-fast|--release)$/, ctest: new RegExp(`^(?:--output-on-failure|--stop-on-failure|--parallel=${D})$`),
  vitest: /^(?:run|--bail=1|--reporter=verbose)$/, jest: /^(?:--ci|--bail|--runInBand)$/,
};
function checkRunnerArgs(bin: string | undefined, args: string[]): void {
  args.forEach((a, i) => { if (!bin || !(RUNNER_ARGS[bin]!.test(a) || (bin === "bun" && /^\d+$/.test(a) && args[i - 1] === "--timeout"))) throw new Error(`PROFILE_INVALID_TEST_RUNNER_ARGS: "${a.slice(0, 40)}" not allowed for ${String(bin)}`); });
}

export function loadProjectProfile(repoRoot: string, cliOverrides: J = {}, envOverrides: J = {}): LoadedProfile {
  const file = readProfile(repoRoot);
  for (const [name, layer] of [["profile.json", file], ["cli", cliOverrides], ["env", envOverrides]] as const) { try { validate(layer, schema as unknown as J, ""); } catch (e) { throw new Error(`${(e as Error).message} (${name})`); } }
  const names = (k: string) => [file, envOverrides, cliOverrides].flatMap((l) => (Array.isArray(l[k]) ? (l[k] as string[]) : [])).sort();
  const stackP = names("stack").map((s) => STACK_PRESETS[s] ?? {}).reduce(merge, {}), goalP = names("goals").map((g) => GOAL_PRESETS[g] ?? {}).reduce(merge, {});
  const resolved = [stackP, goalP, file, envOverrides, cliOverrides].reduce(merge, DEFAULTS);
  validate(resolved, schema as unknown as J, ""); // floors: planner.max_retries<=2 etc. enforced by schema bounds; secret scrubbing / S2->PROVEN / RETRACTED_NO_REPLACEMENT are not configurable (unknown keys rejected)
  const bin = (resolved.test_runner as J | undefined)?.bin;
  if (bin !== undefined && (!TEST_RUNNER_ALLOWLIST.includes(bin as string) || SHELL_META.test(bin as string))) throw new Error(`PROFILE_INVALID: test_runner.bin "${String(bin)}" not allowlisted`);
  const tr = (resolved.test_runner as J | undefined) ?? {};
  for (const k of ["impacted_args", "full_args"]) { const args = (tr[k] as string[] | undefined) ?? []; if (args.some((a) => /[;&|`$<>\n]/.test(a))) throw new Error("PROFILE_INVALID: test_runner args contain shell metacharacters"); checkRunnerArgs(bin as string | undefined, args); }
  const tu = (resolved.ingest as J | undefined)?.tu_cache;
  if (tu !== undefined && tu !== "off") throw new Error('PROFILE_INVALID_TU_CACHE: ingest.tu_cache may only be "off"; a repo profile can never choose a cache dir (use --tu-cache-dir / BP_TU_CACHE_DIR)');
  const profile = freeze(JSON.parse(canonicalJson(resolved)) as ProjectProfile);
  // Canonical bp-profile/1.0 digest ignores empty-object defaults so an omitted section and an explicit `{}` hash identically across repos.
  const hashed = Object.fromEntries(Object.entries(profile).filter(([, v]) => !(isObj(v) && Object.keys(v).length === 0)));
  return Object.freeze({ profile, profile_sha256: sha256Hex(canonicalJson(hashed)) });
}
