// Truth-3 verification harness: deterministic differential shims, sealed holdouts, mutant zoo, clean-clone reproducibility.
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { sha256Hex } from "./tri-agent.ts";

export interface DeterministicEnv {
  seed: number; now(): number; random(): number; locale: "en-US"; tz: "UTC";
  sort<T>(items: readonly T[], key?: (t: T) => string): T[];
}
export const FROZEN_EPOCH_MS = 1_700_000_000_000;

export function makeDeterministicEnv(seed: number): DeterministicEnv {
  let s = seed >>> 0;
  const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
  return {
    seed, now: () => FROZEN_EPOCH_MS, locale: "en-US", tz: "UTC",
    random: () => {
      s = (s + 0x6d2b79f5) >>> 0;
      let t = Math.imul(s ^ (s >>> 15), s | 1);
      t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    },
    sort: (items, key = (t) => String(t)) => [...items].sort((a, b) => cmp(key(a), key(b))),
  };
}

export interface DifferentialTest { name: string; run: (env: DeterministicEnv) => boolean; }
export interface DifferentialTestResult { name: string; status: "PASS" | "FAIL" | "FLAKY_DEFECT"; per_seed: Record<number, boolean>; flaky_seeds: number[]; }
export interface DifferentialReport { results: DifferentialTestResult[]; quarantined: string[]; blocked: boolean; trust_state: "FLAKY_DEFECT" | null; }

export function runDeterministicDifferential(tests: readonly DifferentialTest[], opts: { seeds?: readonly number[]; repeats?: number } = {}): DifferentialReport {
  const seeds = opts.seeds ?? [1, 2, 3], repeats = Math.max(2, opts.repeats ?? 3);
  if (tests.length === 0 || seeds.length === 0) {
    return { results: tests.map((t) => ({ name: t.name, status: "FAIL", per_seed: {}, flaky_seeds: [] })), quarantined: [], blocked: true, trust_state: null };
  }
  const results: DifferentialTestResult[] = tests.map((t) => {
    const per_seed: Record<number, boolean> = {}, flaky_seeds: number[] = [];
    for (const seed of seeds) {
      const outcomes: boolean[] = [];
      for (let i = 0; i < repeats; i++) { try { outcomes.push(t.run(makeDeterministicEnv(seed)) === true); } catch { outcomes.push(false); } }
      per_seed[seed] = outcomes[0]!;
      if (outcomes.some((o) => o !== outcomes[0])) flaky_seeds.push(seed);
    }
    const status = flaky_seeds.length > 0 ? "FLAKY_DEFECT" : Object.values(per_seed).every(Boolean) ? "PASS" : "FAIL";
    return { name: t.name, status, per_seed, flaky_seeds };
  });
  const quarantined = results.filter((r) => r.status === "FLAKY_DEFECT").map((r) => r.name);
  return { results, quarantined, blocked: results.some((r) => r.status !== "PASS"), trust_state: quarantined.length ? "FLAKY_DEFECT" : null };
}

export interface HoldoutCase { id: string; input: unknown; expected: unknown; }
export interface HoldoutSeal { algorithm: "sha256"; case_count: number; digest: string; }

function canonical(v: unknown): string {
  if (v === undefined) return '{"$t":"undefined"}';
  if (v === null) return "null";
  if (typeof v === "number") {
    if (Number.isNaN(v)) return '{"$t":"NaN"}';
    if (v === Infinity || v === -Infinity) return `{"$t":"${v}"}`;
    return Object.is(v, -0) ? '{"$t":"-0"}' : JSON.stringify(v);
  }
  if (typeof v === "bigint") return `{"$t":"bigint","v":${JSON.stringify(v.toString())}}`;
  if (typeof v !== "object") return JSON.stringify(v);
  if (v instanceof Date) return `{"$t":"Date","v":${JSON.stringify(Number.isNaN(v.getTime()) ? "Invalid" : v.toISOString())}}`;
  if (v instanceof RegExp) return `{"$t":"RegExp","s":${JSON.stringify(v.source)},"f":${JSON.stringify(v.flags)}}`;
  if (v instanceof Set) return `{"$t":"Set","v":[${[...v].map(canonical).sort().join(",")}]}`;
  if (v instanceof Map) return `{"$t":"Map","v":[${[...v.entries()].map(([k, val]) => `[${canonical(k)},${canonical(val)}]`).sort().join(",")}]}`;
  if (v instanceof Uint8Array) return `{"$t":"Bytes","v":${JSON.stringify(Buffer.from(v).toString("base64"))}}`;
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  const o = v as Record<string, unknown>;
  return `{${Object.keys(o).sort().map((k) => `${JSON.stringify(k)}:${canonical(o[k])}`).join(",")}}`;
}

const holdoutDigest = (cases: readonly HoldoutCase[]) => sha256Hex(canonical([...cases].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))));
export const sealHoldoutSuite = (cases: readonly HoldoutCase[]): HoldoutSeal => ({ algorithm: "sha256", case_count: cases.length, digest: holdoutDigest(cases) });

export function verifyHoldoutSeal(cases: readonly HoldoutCase[], seal: HoldoutSeal): { ok: boolean; reason: string | null } {
  if (seal?.algorithm !== "sha256") return { ok: false, reason: "SEAL_ALGORITHM_UNKNOWN" };
  if (cases.length !== seal.case_count) return { ok: false, reason: "CASE_COUNT_MISMATCH" };
  if (holdoutDigest(cases) !== seal.digest) return { ok: false, reason: "SEAL_DIGEST_MISMATCH" };
  return { ok: true, reason: null };
}

export function revealHoldout(cases: readonly HoldoutCase[], seal: HoldoutSeal): readonly HoldoutCase[] {
  const v = verifyHoldoutSeal(cases, seal);
  if (!v.ok) throw new Error(`holdout seal verification failed: ${v.reason}`);
  return cases;
}

export interface CriticTest<I> { id: string; run: (impl: I) => boolean; }
export interface Mutant<I> { id: string; impl: I; ub_dependent?: boolean; equivalent_suspect?: boolean; }
export interface MutantZooReport {
  baseline_bug_candidates: string[]; valid_tests: string[]; excluded_ub_mutants: string[];
  valid_mutants: number; killed: number; kill_rate: number; killed_mutants: string[];
  survivors: string[]; equivalent_mutant_suspects: string[]; vacuous_tests: string[];
  trust_states: ("BASELINE_BUG_CANDIDATE" | "EQUIVALENT_MUTANT_SUSPECT")[];
}

const safeRun = <I>(t: CriticTest<I>, impl: I) => { try { return t.run(impl) === true; } catch { return false; } };

export function runMutantZoo<I>(params: { pristine: I; tests: readonly CriticTest<I>[]; mutants: readonly Mutant<I>[] }): MutantZooReport {
  const baseline_bug_candidates: string[] = [], valid: CriticTest<I>[] = [];
  for (const t of params.tests) (safeRun(t, params.pristine) ? valid.push(t) : baseline_bug_candidates.push(t.id));
  const excluded_ub_mutants = params.mutants.filter((m) => m.ub_dependent).map((m) => m.id);
  const live = params.mutants.filter((m) => !m.ub_dependent);
  const killedBy = new Map<string, string[]>(), killed_mutants: string[] = [], survivors: string[] = [];
  for (const m of live) {
    const killers = valid.filter((t) => !safeRun(t, m.impl)).map((t) => t.id);
    for (const k of killers) killedBy.set(k, [...(killedBy.get(k) ?? []), m.id]);
    (killers.length ? killed_mutants : survivors).push(m.id);
  }
  const equivalent_mutant_suspects = live.filter((m) => survivors.includes(m.id) && m.equivalent_suspect).map((m) => m.id);
  const trust_states: MutantZooReport["trust_states"] = [
    ...(baseline_bug_candidates.length ? (["BASELINE_BUG_CANDIDATE"] as const) : []),
    ...(equivalent_mutant_suspects.length ? (["EQUIVALENT_MUTANT_SUSPECT"] as const) : []),
  ];
  return {
    baseline_bug_candidates, valid_tests: valid.map((t) => t.id), excluded_ub_mutants,
    valid_mutants: live.length, killed: killed_mutants.length, kill_rate: live.length === 0 ? 0 : killed_mutants.length / live.length,
    killed_mutants, survivors, equivalent_mutant_suspects,
    vacuous_tests: valid.filter((t) => !killedBy.has(t.id)).map((t) => t.id), trust_states,
  };
}

export interface CleanCloneContext { run_index: number; workdir: string; env: { SOURCE_DATE_EPOCH: string; TZ: "UTC"; LC_ALL: "C" }; path_prefix_map: { from: string; to: string }; }
export interface ReproducibilityReceipt { state: "REPRODUCIBLE" | "NON_REPRODUCIBLE"; runs: number; digests: string[]; source_date_epoch: string; }

function replaceBytesSeq(buf: Uint8Array, needle: Uint8Array, replacement: Uint8Array): Uint8Array {
  if (needle.length === 0) return buf;
  const out: number[] = [];
  for (let i = 0; i < buf.length; ) {
    let match = i + needle.length <= buf.length;
    for (let j = 0; match && j < needle.length; j++) if (buf[i + j] !== needle[j]) match = false;
    if (match) { for (const b of replacement) out.push(b); i += needle.length; }
    else { out.push(buf[i]!); i++; }
  }
  return Uint8Array.from(out);
}

export async function verifyCleanCloneReproducibility(
  build: (ctx: CleanCloneContext) => Promise<string | Uint8Array> | string | Uint8Array,
  opts: { sourceDateEpoch?: number; runs?: number } = {},
): Promise<ReproducibilityReceipt> {
  const runs = opts.runs ?? 3, epoch = String(opts.sourceDateEpoch ?? 1_700_000_000);
  if (!Number.isInteger(runs) || runs < 2) return { state: "NON_REPRODUCIBLE", runs, digests: [], source_date_epoch: epoch };
  const digests: string[] = [], replBytes = Buffer.from("/build", "utf8");
  for (let i = 0; i < runs; i++) {
    const workdir = mkdtempSync(join(tmpdir(), "bp-clean-clone-"));
    try {
      const artifact = await build({ run_index: i, workdir, env: { SOURCE_DATE_EPOCH: epoch, TZ: "UTC", LC_ALL: "C" }, path_prefix_map: { from: workdir, to: "/build" } });
      digests.push(sha256Hex(typeof artifact === "string" ? artifact.split(workdir).join("/build") : replaceBytesSeq(artifact, Buffer.from(workdir, "utf8"), replBytes)));
    } finally { rmSync(workdir, { recursive: true, force: true }); }
  }
  return { state: digests.length === runs && digests.every((d) => d === digests[0]) ? "REPRODUCIBLE" : "NON_REPRODUCIBLE", runs, digests, source_date_epoch: epoch };
}
