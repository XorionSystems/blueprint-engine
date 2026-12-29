import type { SourceTier, TrustState } from "../../overlay/src/types.ts";

export interface ScannerResult<T> {
  ok: boolean;
  httpStatus: 200 | 503;
  data: T | null;
  error?: string;
}

/** PatchForge fail-closed scanner contract: upstream errors return 503, NEVER empty/clean. */
export function handleAdvisoryScanResult<T>(
  upstreamOk: boolean,
  items: T | null,
  reason?: string,
): ScannerResult<T> {
  if (!upstreamOk || items === null) {
    return { ok: false, httpStatus: 503, data: null, error: reason ?? "UPSTREAM_UNAVAILABLE" };
  }
  return { ok: true, httpStatus: 200, data: items };
}

interface ParsedSemver {
  major: number;
  minor: number;
  patch: number;
  prerelease: string | null;
}

const SEMVER_RE = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;

function parseSemverStrict(raw: string): ParsedSemver {
  const m = SEMVER_RE.exec(raw.trim());
  if (!m) {
    throw new Error(`INVALID_SEMVER: ${raw}`);
  }
  return {
    major: Number.parseInt(m[1]!, 10),
    minor: Number.parseInt(m[2]!, 10),
    patch: Number.parseInt(m[3]!, 10),
    prerelease: m[4] ?? null,
  };
}

/** Strict SemVer 2.0.0 prerelease comparison (Section 11.4: numeric identifiers compare numerically, numeric < alpha). */
function cmpPrerelease(a: string, b: string): number {
  const pa = a.split(".");
  const pb = b.split(".");
  const len = Math.min(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const ia = pa[i]!;
    const ib = pb[i]!;
    if (ia === ib) continue;
    const na = /^\d+$/.test(ia);
    const nb = /^\d+$/.test(ib);
    if (na && nb) return Number(ia) - Number(ib);
    if (na) return -1;
    if (nb) return 1;
    return ia < ib ? -1 : 1;
  }
  return pa.length - pb.length;
}

/** Strict SemVer 2.0.0 comparison (prerelease < release; invalid throws). */
function cmpSemver(a: ParsedSemver, b: ParsedSemver): number {
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  if (a.patch !== b.patch) return a.patch - b.patch;
  if (a.prerelease === b.prerelease) return 0;
  if (a.prerelease === null) return 1;
  if (b.prerelease === null) return -1;
  return cmpPrerelease(a.prerelease, b.prerelease);
}

/**
 * Max-of-min-fixes CVE solver: picks the smallest version that clears ALL advisories,
 * and flags major-version crossings as breaking_upgrade. Fails closed on invalid semver.
 */
export function resolveMaxOfMinFixes(
  currentVersion: string,
  fixedVersions: ReadonlyArray<string>,
): { targetVersion: string; breakingUpgrade: boolean } | null {
  if (fixedVersions.length === 0) return null;
  const cur = parseSemverStrict(currentVersion);
  let bestRaw = fixedVersions[0]!.trim();
  let best = parseSemverStrict(bestRaw);
  for (let i = 1; i < fixedVersions.length; i++) {
    const candidateRaw = fixedVersions[i]!.trim();
    const candidate = parseSemverStrict(candidateRaw);
    if (cmpSemver(candidate, best) > 0) {
      best = candidate;
      bestRaw = candidateRaw;
    }
  }
  return { targetVersion: bestRaw, breakingUpgrade: best.major > cur.major };
}

export interface R0DigestBumpCheck {
  oldSourceSha: string;
  newSourceSha: string;
  toolchainDigestMatch: boolean;
  lockfileDigestMatch: boolean;
  baseImageDigestMatch: boolean;
  provenanceAttested: boolean;
}

/**
 * Closed R0 allowlist: digest bumps stay in R0 ONLY for reproducible rebuilds
 * of the SAME source SHA with matching toolchain, lockfile, base-image, and provenance.
 */
export function canAutoPromoteR0DigestBump(input: R0DigestBumpCheck): { allow: boolean; routeTo: "R0" | "R1+" } {
  if (
    input.oldSourceSha === input.newSourceSha &&
    input.toolchainDigestMatch &&
    input.lockfileDigestMatch &&
    input.baseImageDigestMatch &&
    input.provenanceAttested
  ) {
    return { allow: true, routeTo: "R0" };
  }
  return { allow: false, routeTo: "R1+" };
}

export interface ProvisionalHoldInput {
  tier: SourceTier;
  authenticatedHuman: boolean;
  independentOriginDomains: ReadonlyArray<string>;
}

function registrableDomain(raw: string): string | null {
  const cleaned = raw.trim().toLowerCase().replace(/^\.+|\.+$/g, "");
  if (!cleaned || !cleaned.includes(".")) return null;
  const parts = cleaned.split(".").filter(Boolean);
  if (parts.length < 2) return null;
  // Collapse subdomains (a.example.com, b.example.com -> example.com) to block Sybil bypass.
  const secondLast = parts[parts.length - 2]!;
  const last = parts[parts.length - 1]!;
  const multiPartTlds = new Set(["co.uk", "org.uk", "gov.uk", "com.au", "net.au", "co.jp"]);
  const tail2 = `${secondLast}.${last}`;
  if (parts.length >= 3 && multiPartTlds.has(tail2)) {
    return `${parts[parts.length - 3]!}.${tail2}`;
  }
  return tail2;
}

/**
 * PROVISIONAL_HOLD authority: single S2 web hit is warn-only.
 * Consumer-pausing hold requires authenticated human OR >=2 independent registrable origins
 * (S1 authoritative advisories or corroborated S2 origins).
 */
export function evaluateProvisionalHoldTrigger(input: ProvisionalHoldInput): "PAUSE_CONSUMERS" | "WARN_ONLY" {
  if (input.authenticatedHuman) return "PAUSE_CONSUMERS";
  const uniqueOrigins = new Set<string>();
  for (const d of input.independentOriginDomains) {
    const base = registrableDomain(d);
    if (base) uniqueOrigins.add(base);
  }
  if (input.tier === "S1_AUTHORITATIVE" && uniqueOrigins.size >= 1) return "PAUSE_CONSUMERS";
  if (uniqueOrigins.size >= 2) return "PAUSE_CONSUMERS";
  return "WARN_ONLY";
}

export interface CanaryPromotionInput {
  activeProvisionalHolds: number;
  untriagedSuspectedEvents: number;
  activeDisputedEvents: number;
  dwellHoursElapsed: number;
  requiredDwellHours: number;
}

export function canPromoteCanaryToStable(input: CanaryPromotionInput): { allow: boolean; reason: string } {
  if (input.activeProvisionalHolds > 0) return { allow: false, reason: "ACTIVE_PROVISIONAL_HOLD" };
  if (input.activeDisputedEvents > 0) return { allow: false, reason: "ACTIVE_DISPUTED_EVENT" };
  if (input.untriagedSuspectedEvents > 0) return { allow: false, reason: "UNTRIAGED_SUSPECTED_EVENT" };
  if (input.dwellHoursElapsed < input.requiredDwellHours) return { allow: false, reason: "DWELL_NOT_MET" };
  return { allow: true, reason: "OK" };
}

/**
 * Fetch Ticket storm defense: enforces per-(claim, abi, reproducer) dedupe AND
 * per-claim + per-tenant caps (with reserved operator/S1 emergency bypass lane).
 */
export class FetchTicketLimiter {
  private readonly seenKeys = new Set<string>();
  private readonly claimCounts = new Map<string, number>();
  private readonly tenantCounts = new Map<string, number>();
  private readonly maxPerClaim: number;
  private readonly maxPerTenant: number;

  constructor(maxPerClaim = 5, maxPerTenant = 20) {
    this.maxPerClaim = maxPerClaim;
    this.maxPerTenant = maxPerTenant;
  }

  request(params: {
    tenantId: string;
    claimId: string;
    abi: string;
    reproducerHash: string;
    isEmergencyOperatorOrS1?: boolean;
  }): "ALLOW" | "DEDUPED" | "RATE_LIMITED_CLAIM" | "RATE_LIMITED_TENANT" {
    if (params.isEmergencyOperatorOrS1) return "ALLOW";

    // JSON-encoded tuple avoids '|' delimiter collisions and isolates dedupe per tenant.
    const dedupeKey = JSON.stringify([params.tenantId, params.claimId, params.abi, params.reproducerHash]);
    if (this.seenKeys.has(dedupeKey)) return "DEDUPED";

    const claimCount = this.claimCounts.get(params.claimId) ?? 0;
    if (claimCount >= this.maxPerClaim) return "RATE_LIMITED_CLAIM";

    const tenantCount = this.tenantCounts.get(params.tenantId) ?? 0;
    if (tenantCount >= this.maxPerTenant) return "RATE_LIMITED_TENANT";

    this.seenKeys.add(dedupeKey);
    this.claimCounts.set(params.claimId, claimCount + 1);
    this.tenantCounts.set(params.tenantId, tenantCount + 1);
    return "ALLOW";
  }
}

export function canSourceTierSetFresh(tier: SourceTier, state: TrustState): boolean {
  if (tier === "S2_WEB_DISCOVERY" && state === "FRESH") return false;
  return true;
}
