/** `.blueprint/profile.json` (bp-profile/1.0) strict loader. Zero-dep. Precedence: floors > cli > env > profile.json > goal preset > stack preset > defaults. */
import { existsSync, readFileSync, realpathSync } from "node:fs";
import { join, sep } from "node:path";
import schema from "../../../schemas/profile.v1.schema.json";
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
    else if (Array.isArray(l) && Array.isArray(v)) out[k] = [...new Set([...l, ...v].map((x) => JSON.stringify(x)))].sort().map((x) => JSON.parse(x));
    else if (MIN_STRICT.has(k) && typeof l === "number" && typeof v === "number") out[k] = Math.min(l, v);
    else if (k === "mode" && l === "enforce") out[k] = "enforce";
    else out[k] = v;
  }
  return out;
}
const freeze = <T>(o: T): T => { if (typeof o === "object" && o !== null) { Object.values(o).forEach(freeze); Object.freeze(o); } return o; };
const readProfile = (repoRoot: string): J => {
  const f = join(repoRoot, ".blueprint", "profile.json");
  if (!existsSync(f)) return {};
  const real = realpathSync(f), root = realpathSync(repoRoot);
  if (!real.startsWith(root + sep)) throw new Error("PROFILE_PATH_ESCAPES_REPO");
  return JSON.parse(readFileSync(real, "utf8")) as J;
};

export function loadProjectProfile(repoRoot: string, cliOverrides: J = {}, envOverrides: J = {}): LoadedProfile {
  const file = readProfile(repoRoot);
  for (const [name, layer] of [["profile.json", file], ["cli", cliOverrides], ["env", envOverrides]] as const) { try { validate(layer, schema as unknown as J, ""); } catch (e) { throw new Error(`${(e as Error).message} (${name})`); } }
  const names = (k: string) => [file, envOverrides, cliOverrides].flatMap((l) => (Array.isArray(l[k]) ? (l[k] as string[]) : [])).sort();
  const stackP = names("stack").map((s) => STACK_PRESETS[s] ?? {}).reduce(merge, {}), goalP = names("goals").map((g) => GOAL_PRESETS[g] ?? {}).reduce(merge, {});
  const resolved = [stackP, goalP, file, envOverrides, cliOverrides].reduce(merge, DEFAULTS);
  validate(resolved, schema as unknown as J, ""); // floors: planner.max_retries<=2 etc. enforced by schema bounds; secret scrubbing / S2->PROVEN / RETRACTED_NO_REPLACEMENT are not configurable (unknown keys rejected)
  const bin = (resolved.test_runner as J | undefined)?.bin;
  if (bin !== undefined && (!TEST_RUNNER_ALLOWLIST.includes(bin as string) || SHELL_META.test(bin as string))) throw new Error(`PROFILE_INVALID: test_runner.bin "${String(bin)}" not allowlisted`);
  for (const a of [...(((resolved.test_runner as J | undefined)?.impacted_args as string[]) ?? []), ...(((resolved.test_runner as J | undefined)?.full_args as string[]) ?? [])]) if (/[;&|`$<>\n]/.test(a)) throw new Error("PROFILE_INVALID: test_runner args contain shell metacharacters");
  const profile = freeze(JSON.parse(canonicalJson(resolved)) as ProjectProfile);
  return Object.freeze({ profile, profile_sha256: sha256Hex(canonicalJson(profile)) });
}
