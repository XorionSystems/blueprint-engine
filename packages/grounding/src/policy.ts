import type { SQL } from "bun";
import type { SourceTier, TrustState } from "../../overlay/src/types.ts";
import { createPgPool } from "../../shared/src/pg-pool.ts";

export interface ScannerResult<T> { ok: boolean; httpStatus: 200 | 503; data: T | null; error?: string; }

export function handleAdvisoryScanResult<T>(upstreamOk: boolean, items: T | null, reason?: string): ScannerResult<T> {
  return !upstreamOk || items === null ? { ok: false, httpStatus: 503, data: null, error: reason ?? "UPSTREAM_UNAVAILABLE" } : { ok: true, httpStatus: 200, data: items };
}

interface ParsedSemver { major: number; minor: number; patch: number; prerelease: string | null; }
const SEMVER_RE = /^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$/;

function parseSemverStrict(raw: string): ParsedSemver {
  const m = SEMVER_RE.exec(raw.trim());
  if (!m) throw new Error(`INVALID_SEMVER: ${raw}`);
  return { major: Number.parseInt(m[1]!, 10), minor: Number.parseInt(m[2]!, 10), patch: Number.parseInt(m[3]!, 10), prerelease: m[4] ?? null };
}

function cmpPrerelease(a: string, b: string): number {
  const pa = a.split("."), pb = b.split("."), len = Math.min(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const ia = pa[i]!, ib = pb[i]!;
    if (ia === ib) continue;
    const na = /^\d+$/.test(ia), nb = /^\d+$/.test(ib);
    if (na && nb) return Number(ia) - Number(ib);
    if (na || nb) return na ? -1 : 1;
    return ia < ib ? -1 : 1;
  }
  return pa.length - pb.length;
}

function cmpSemver(a: ParsedSemver, b: ParsedSemver): number {
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  if (a.patch !== b.patch) return a.patch - b.patch;
  if (a.prerelease === b.prerelease) return 0;
  return a.prerelease === null ? 1 : b.prerelease === null ? -1 : cmpPrerelease(a.prerelease, b.prerelease);
}

// Non-semver fallback: CalVer (`2026.01.15`), 2-6 part numeric (`1.2`, `1.2.3.4`) and PEP-440 pre/post (`1.2.3rc1`, `1.2.3post1`).
const PEP_RANK: Record<string, number> = { dev: -4, a: -3, alpha: -3, b: -2, beta: -2, c: -1, rc: -1, post: 1 };
const LOOSE_RE = /^v?(\d+(?:\.\d+){0,5})(?:[-.]?(dev|alpha|beta|post|rc|a|b|c)\.?(\d*))?$/i;
interface LooseVersion { nums: number[]; pre: number; preN: number; }
function parseLoose(raw: string): LooseVersion {
  const m = LOOSE_RE.exec(raw.trim()), segs = m?.[1]!.split(".") ?? [];
  const calver = /^(?:19|20)\d\d$/.test(segs[0] ?? "");
  if (!m || segs.some((x) => x.length > 1 && x.startsWith("0") && !(calver && x !== segs[0])) || (segs[0]!.length > 1 && segs[0]!.startsWith("0"))) throw new Error(`INVALID_SEMVER: ${raw}`);
  return { nums: segs.map(Number), pre: m[2] ? PEP_RANK[m[2].toLowerCase()]! : 0, preN: Number(m[3] || 0) };
}
function cmpLoose(a: LooseVersion, b: LooseVersion): number {
  for (let i = 0; i < Math.max(a.nums.length, b.nums.length); i++) { const d = (a.nums[i] ?? 0) - (b.nums[i] ?? 0); if (d) return d; }
  return a.pre - b.pre || a.preN - b.preN;
}

export function resolveMaxOfMinFixes(currentVersion: string, fixedVersions: ReadonlyArray<string>): { targetVersion: string; breakingUpgrade: boolean } | null {
  if (fixedVersions.length === 0) return null;
  try {
    const cur = parseSemverStrict(currentVersion);
    let bestRaw = fixedVersions[0]!.trim(), best = parseSemverStrict(bestRaw);
    for (let i = 1; i < fixedVersions.length; i++) {
      const raw = fixedVersions[i]!.trim(), cand = parseSemverStrict(raw);
      if (cmpSemver(cand, best) > 0) { best = cand; bestRaw = raw; }
    }
    return { targetVersion: bestRaw, breakingUpgrade: best.major > cur.major };
  } catch (e) {
    if (!(e instanceof Error) || !e.message.startsWith("INVALID_SEMVER")) throw e;
    const cur = parseLoose(currentVersion);
    let bestRaw = fixedVersions[0]!.trim(), best = parseLoose(bestRaw);
    for (const f of fixedVersions.slice(1)) { const cand = parseLoose(f); if (cmpLoose(cand, best) > 0) { best = cand; bestRaw = f.trim(); } }
    return { targetVersion: bestRaw, breakingUpgrade: best.nums[0]! > cur.nums[0]! };
  }
}

export interface R0DigestBumpCheck { oldSourceSha: string; newSourceSha: string; toolchainDigestMatch: boolean; lockfileDigestMatch: boolean; baseImageDigestMatch: boolean; provenanceAttested: boolean; }

export function canAutoPromoteR0DigestBump(input: R0DigestBumpCheck): { allow: boolean; routeTo: "R0" | "R1+" } {
  if (
    input.oldSourceSha === input.newSourceSha &&
    input.toolchainDigestMatch &&
    input.lockfileDigestMatch &&
    input.baseImageDigestMatch &&
    input.provenanceAttested
  ) return { allow: true, routeTo: "R0" };
  return { allow: false, routeTo: "R1+" };
}

export interface ProvisionalHoldInput { tier: SourceTier; authenticatedHuman: boolean; independentOriginDomains: ReadonlyArray<string>; }

// ICANN-only multi-level PSL so free-hosting subdomains (github.io/vercel.app/pages.dev) collapse to 1 origin.
const PSL_ICANN_MULTI_LEVEL: ReadonlySet<string> = new Set([
  "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk", "com.au", "net.au", "org.au", "edu.au", "gov.au",
  "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp", "ed.jp", "gr.jp", "lg.jp", "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz",
  "com.br", "net.br", "org.br", "gov.br", "edu.br", "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "co.in", "net.in", "org.in", "gov.in", "ac.in", "res.in",
  "co.za", "org.za", "gov.za", "ac.za", "net.za", "com.mx", "org.mx", "gob.mx", "edu.mx", "co.kr", "or.kr", "go.kr", "ac.kr", "ne.kr",
  "com.tw", "org.tw", "gov.tw", "edu.tw", "net.tw", "com.sg", "org.sg", "gov.sg", "edu.sg", "net.sg", "com.hk", "org.hk", "gov.hk", "edu.hk", "net.hk",
  "co.il", "org.il", "gov.il", "ac.il", "com.tr", "org.tr", "gov.tr", "edu.tr", "com.ar", "org.ar", "gov.ar",
  "com.co", "com.pe", "com.my", "com.ph", "com.vn", "com.ua", "com.pl", "com.es", "com.fr",
]);
const PSL_WILDCARD_TLDS: ReadonlySet<string> = new Set(["ck", "bd", "bn", "er", "fk", "gu", "jm", "kh", "kw", "mm", "np", "pg", "ye"]);
const PSL_EXCEPTIONS: ReadonlySet<string> = new Set(["www.ck", "city.kawasaki.jp"]);

export function registrableDomain(raw: string): string | null {
  const cleaned = raw.trim().toLowerCase().normalize("NFC").replace(/:\d+$/, "").replace(/\.+$/, "");
  if (!cleaned || cleaned.startsWith(".") || !cleaned.includes(".") || cleaned.includes("..")) return null;
  const parts = cleaned.split(".");
  if (parts.length < 2 || parts.some((p) => !p || !/^[a-z0-9-]+$/.test(p))) return null;
  const tld = parts[parts.length - 1]!;
  if (!/^(?:[a-z]{2,}|xn--[a-z0-9-]{2,})$/.test(tld)) return null;
  const tail2 = `${parts[parts.length - 2]!}.${tld}`, tail3 = parts.length >= 3 ? `${parts[parts.length - 3]!}.${tail2}` : null;
  if (PSL_EXCEPTIONS.has(tail2)) return tail2;
  if (tail3 && PSL_EXCEPTIONS.has(tail3)) return tail3;
  return PSL_ICANN_MULTI_LEVEL.has(tail2) || PSL_WILDCARD_TLDS.has(tld) ? tail3 : tail2;
}

export function evaluateProvisionalHoldTrigger(input: ProvisionalHoldInput): "PAUSE_CONSUMERS" | "WARN_ONLY" {
  if (input.authenticatedHuman) return "PAUSE_CONSUMERS";
  const uniqueOrigins = new Set(input.independentOriginDomains.map(registrableDomain).filter((x): x is string => x !== null));
  return (input.tier === "S1_AUTHORITATIVE" && uniqueOrigins.size >= 1) || uniqueOrigins.size >= 2 ? "PAUSE_CONSUMERS" : "WARN_ONLY";
}

export interface CanaryPromotionInput {
  activeProvisionalHolds: number; untriagedSuspectedEvents: number; activeDisputedEvents: number; dwellHoursElapsed: number; requiredDwellHours: number;
}

export function canPromoteCanaryToStable(input: CanaryPromotionInput): { allow: boolean; reason: string } {
  if (input.activeProvisionalHolds > 0) return { allow: false, reason: "ACTIVE_PROVISIONAL_HOLD" };
  if (input.activeDisputedEvents > 0) return { allow: false, reason: "ACTIVE_DISPUTED_EVENT" };
  if (input.untriagedSuspectedEvents > 0) return { allow: false, reason: "UNTRIAGED_SUSPECTED_EVENT" };
  if (input.dwellHoursElapsed < input.requiredDwellHours) return { allow: false, reason: "DWELL_NOT_MET" };
  return { allow: true, reason: "OK" };
}

export type FetchTicketDecision = "ALLOW" | "DEDUPED" | "RATE_LIMITED_CLAIM" | "RATE_LIMITED_TENANT";

export class PgFetchTicketLimiter {
  private readonly sql: SQL;
  private readonly ownsSql: boolean;
  readonly maxPerClaim: number;
  readonly maxPerTenant: number;

  constructor(sqlOrUrl: SQL | string, maxPerClaim = 5, maxPerTenant = 20) {
    this.sql = typeof sqlOrUrl === "string" ? createPgPool(sqlOrUrl) : sqlOrUrl;
    this.ownsSql = typeof sqlOrUrl === "string";
    this.maxPerClaim = maxPerClaim; this.maxPerTenant = maxPerTenant;
  }
  async close(): Promise<void> { if (this.ownsSql) await this.sql.close(); }

  async request(params: { tenantId: string; claimId: string; abi: string; reproducerHash: string; windowBucket?: string; isEmergencyOperatorOrS1?: boolean }): Promise<FetchTicketDecision> {
    const windowBucket = params.windowBucket ?? "default";
    if (params.isEmergencyOperatorOrS1) {
      await this.sql`INSERT INTO fetch_ticket_ledger (tenant_id, claim_id, target_platform_abi, reproducer_hash, dedupe_key, emergency_lane, window_bucket, used, cap) VALUES (${params.tenantId}, ${params.claimId}, ${params.abi}, ${params.reproducerHash}, ${JSON.stringify(["emergency", params.tenantId, params.claimId, params.abi, params.reproducerHash, windowBucket, crypto.randomUUID()])}, true, ${windowBucket}, 0, ${Math.max(1, this.maxPerClaim)})`;
      return "ALLOW";
    }
    const dedupeKey = JSON.stringify([params.tenantId, params.claimId, params.abi, params.reproducerHash, windowBucket]);
    return this.sql.begin(async (tx) => {
      await tx`SELECT pg_advisory_xact_lock(hashtext(${`${params.tenantId}:${windowBucket}`}))`;
      if ((await tx`SELECT 1 FROM fetch_ticket_ledger WHERE dedupe_key = ${dedupeKey}`).length > 0) return "DEDUPED" as const;
      const counts = (await tx`SELECT count(*) FILTER (WHERE claim_id = ${params.claimId})::int AS claim_cnt, count(*)::int AS tenant_cnt FROM fetch_ticket_ledger WHERE tenant_id = ${params.tenantId} AND window_bucket = ${windowBucket} AND NOT emergency_lane`) as Array<{ claim_cnt: number; tenant_cnt: number }>;
      const claimCnt = Number(counts[0]?.claim_cnt ?? 0), tenantCnt = Number(counts[0]?.tenant_cnt ?? 0);
      if (claimCnt >= this.maxPerClaim) return "RATE_LIMITED_CLAIM" as const;
      if (tenantCnt >= this.maxPerTenant) return "RATE_LIMITED_TENANT" as const;
      await tx`INSERT INTO fetch_ticket_ledger (tenant_id, claim_id, target_platform_abi, reproducer_hash, dedupe_key, emergency_lane, window_bucket, used, cap) VALUES (${params.tenantId}, ${params.claimId}, ${params.abi}, ${params.reproducerHash}, ${dedupeKey}, false, ${windowBucket}, ${claimCnt + 1}, ${this.maxPerClaim})`;
      return "ALLOW" as const;
    });
  }
}

export const canSourceTierSetFresh = (tier: SourceTier, state: TrustState): boolean => !(tier === "S2_WEB_DISCOVERY" && state === "FRESH");
