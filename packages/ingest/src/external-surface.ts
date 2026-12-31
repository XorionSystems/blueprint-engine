/** Wall #3: external runtime surface + cross-repo pin contracts as SCHEMA_VERIFIED fact nodes/edges (no new tables). */
import { sha256Hex } from "../../shared/src/canonical.ts";

export interface FactNode { id: string; kind: string; precision_tier: "SCHEMA_VERIFIED"; attrs: Record<string, unknown>; }
export interface FactEdge { from: string; to: string; kind: string; precision_tier: "SCHEMA_VERIFIED"; attrs?: Record<string, unknown>; }
export interface SaasSnapshot { vendor: string; endpoint: string; schema_sha256: string; observed_at_s: number; ttl_seconds: number; }
export interface DriftEvent { kind: "EXTERNAL_SCHEMA_DRIFT"; id: string; reason: "SHA_DIVERGED" | "TTL_EXPIRED"; }

export const saasNodeId = (vendor: string, endpoint: string) => `ext:saas:${vendor}:${endpoint}`;
export const snapshotSaas = (s: SaasSnapshot): FactNode => ({ id: saasNodeId(s.vendor, s.endpoint), kind: "external_saas_contract", precision_tier: "SCHEMA_VERIFIED", attrs: { schema_sha256: s.schema_sha256, observed_at_s: s.observed_at_s, ttl_seconds: s.ttl_seconds } });

/** Compare a stored snapshot to a live probe (probe sha `null` = unprobed): diverged or expired snapshots drift. */
export function probeSaas(snap: SaasSnapshot, probe: { schema_sha256: string | null; now_s: number }): DriftEvent | null {
  const id = saasNodeId(snap.vendor, snap.endpoint);
  if (probe.now_s - snap.observed_at_s > snap.ttl_seconds) return { kind: "EXTERNAL_SCHEMA_DRIFT", id, reason: "TTL_EXPIRED" };
  return probe.schema_sha256 !== null && probe.schema_sha256 !== snap.schema_sha256 ? { kind: "EXTERNAL_SCHEMA_DRIFT", id, reason: "SHA_DIVERGED" } : null;
}

const parseVer = (v: string): number[] | null => /^\d+(\.\d+){0,2}$/.test(v) ? v.split(".").map(Number).concat([0, 0]).slice(0, 3) : null;
const cmpVer = (a: number[], b: number[]) => a[0]! - b[0]! || a[1]! - b[1]! || a[2]! - b[2]!;

export interface CrossRepoPin { consumer: string; producer: string; min_producer_version: string; max_producer_version: string; }
/** `CROSS_REPO_CONSUMES` edge + whether the producer's actual version lies in `[min, max]` (unparseable = incompatible). */
export function crossRepoPin(pin: CrossRepoPin, producerVersion: string): { edge: FactEdge; compatible: boolean } {
  const v = parseVer(producerVersion), lo = parseVer(pin.min_producer_version), hi = parseVer(pin.max_producer_version);
  const compatible = !!v && !!lo && !!hi && cmpVer(v, lo) >= 0 && cmpVer(v, hi) <= 0;
  return { edge: { from: `repo:${pin.consumer}`, to: `repo:${pin.producer}`, kind: "CROSS_REPO_CONSUMES", precision_tier: "SCHEMA_VERIFIED", attrs: { min_producer_version: pin.min_producer_version, max_producer_version: pin.max_producer_version } }, compatible };
}

/** Digest of live env/config key NAMES+value hashes (values never stored); differs from the pinned digest => drift. */
export function runtimeEnvDigest(env: Readonly<Record<string, string | undefined>>, keys: readonly string[]): string {
  return sha256Hex([...keys].sort().map((k) => `${k}=${env[k] === undefined ? "<unset>" : sha256Hex(env[k]!)}`).join("\n"));
}
export const checkRuntimeEnv = (pinned: string, env: Readonly<Record<string, string | undefined>>, keys: readonly string[]): DriftEvent | null =>
  runtimeEnvDigest(env, keys) === pinned ? null : { kind: "EXTERNAL_SCHEMA_DRIFT", id: "ext:runtime_env", reason: "SHA_DIVERGED" };
