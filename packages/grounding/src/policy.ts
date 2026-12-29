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

// Strict SemVer 2.0.0 §2 & §9 (no leading zeros in major/minor/patch or numeric prerelease identifiers).
const SEMVER_RE =
  /^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$/;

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

// Public Suffix List ruleset (ICANN multi-level + private hosting suffixes + wildcard/exception rules).
// Prevents subdomain Sybils (a.evil.com, b.evil.com) AND shared-hosting collapses (a.github.io != b.github.io).
const PSL_MULTI_LEVEL_SUFFIXES: ReadonlySet<string> = new Set([
  // Common ICANN 2-level public suffixes
  "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk",
  "com.au", "net.au", "org.au", "edu.au", "gov.au",
  "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp", "ed.jp", "gr.jp", "lg.jp",
  "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz",
  "com.br", "net.br", "org.br", "gov.br", "edu.br",
  "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
  "co.in", "net.in", "org.in", "gov.in", "ac.in", "res.in",
  "co.za", "org.za", "gov.za", "ac.za", "net.za",
  "com.mx", "org.mx", "gob.mx", "edu.mx",
  "co.kr", "or.kr", "go.kr", "ac.kr", "ne.kr",
  "com.tw", "org.tw", "gov.tw", "edu.tw", "net.tw",
  "com.sg", "org.sg", "gov.sg", "edu.sg", "net.sg",
  "com.hk", "org.hk", "gov.hk", "edu.hk", "net.hk",
  "co.il", "org.il", "gov.il", "ac.il",
  "com.tr", "org.tr", "gov.tr", "edu.tr",
  "com.ar", "org.ar", "gov.ar", "com.co", "com.pe", "com.my", "com.ph", "com.vn", "com.ua", "com.pl", "com.es", "com.fr",
  // PSL PRIVATE section: multi-tenant hosting/blog/docs domains (each subdomain is an independent origin)
  "github.io", "githubusercontent.com", "gitlab.io", "vercel.app", "pages.dev", "workers.dev", "r2.dev",
  "netlify.app", "netlify.com", "fly.dev", "onrender.com", "herokuapp.com", "appspot.com", "blogspot.com",
  "firebaseapp.com", "web.app", "azurewebsites.net", "cloudfront.net", "readthedocs.io", "s3.amazonaws.com",
  "amazonaws.com", "surge.sh", "deno.dev", "railway.app", "replit.app", "glitch.me",
]);
const PSL_WILDCARD_TLDS: ReadonlySet<string> = new Set(["ck", "bd", "bn", "er", "fk", "gu", "jm", "kh", "kw", "mm", "np", "pg", "ye"]);
const PSL_EXCEPTIONS: ReadonlySet<string> = new Set(["www.ck", "city.kawasaki.jp"]);

export function registrableDomain(raw: string): string | null {
  const cleaned = raw.trim().toLowerCase().normalize("NFC").replace(/\.+$/, "");
  if (!cleaned || cleaned.startsWith(".") || !cleaned.includes(".") || cleaned.includes("..")) return null;
  const parts = cleaned.split(".");
  if (parts.length < 2 || parts.some((p) => !p || !/^[a-z0-9-]+$/.test(p))) return null;

  const tld = parts[parts.length - 1]!;
  // 1. PSL exception rule (!www.ck -> www.ck is registrable, not a public suffix)
  const tail2 = `${parts[parts.length - 2]!}.${tld}`;
  if (PSL_EXCEPTIONS.has(tail2)) return tail2;
  const tail3 = parts.length >= 3 ? `${parts[parts.length - 3]!}.${tail2}` : null;
  if (tail3 && PSL_EXCEPTIONS.has(tail3)) return tail3;

  // 2. 3-level suffix (e.g. s3.amazonaws.com)
  if (tail3 && PSL_MULTI_LEVEL_SUFFIXES.has(tail3)) {
    return parts.length >= 4 ? `${parts[parts.length - 4]!}.${tail3}` : null;
  }
  // 3. 2-level ICANN or Private PSL suffix
  if (PSL_MULTI_LEVEL_SUFFIXES.has(tail2)) {
    return parts.length >= 3 ? `${parts[parts.length - 3]!}.${tail2}` : null;
  }
  // 4. Wildcard TLD (*.ck -> foo.bar.ck is registrable; bar.ck is a public suffix)
  if (PSL_WILDCARD_TLDS.has(tld)) {
    return parts.length >= 3 ? `${parts[parts.length - 3]!}.${tail2}` : null;
  }
  // 5. Standard single-label TLD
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
