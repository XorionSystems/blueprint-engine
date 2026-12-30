import { handleAdvisoryScanResult, resolveMaxOfMinFixes, type ScannerResult } from "./policy.ts";

export const S1_MAX_PAYLOAD_BYTES = 1024 * 1024;
const MAX_ITEMS = 5_000, MAX_DEPTH = 32;

export class S1ParseError extends Error {
  constructor(public readonly code: string, detail = "") { super(detail ? `${code}: ${detail}` : code); this.name = "S1ParseError"; }
}

type Json = null | boolean | number | string | Json[] | { [k: string]: Json };
type Obj = { [k: string]: Json };

function depthOk(v: Json, depth = 0): boolean {
  if (depth > MAX_DEPTH) return false;
  if (Array.isArray(v)) return v.every((x) => depthOk(x, depth + 1));
  return !(v && typeof v === "object") || Object.values(v).every((x) => depthOk(x, depth + 1));
}

export function loadBoundedJson(raw: string | Uint8Array): Json {
  const bytes = typeof raw === "string" ? Buffer.byteLength(raw, "utf8") : raw.byteLength;
  if (bytes > S1_MAX_PAYLOAD_BYTES) throw new S1ParseError("PAYLOAD_TOO_LARGE", `${bytes} > ${S1_MAX_PAYLOAD_BYTES}`);
  let text: string;
  if (typeof raw === "string") text = raw;
  else { try { text = new TextDecoder("utf-8", { fatal: true }).decode(raw); } catch { throw new S1ParseError("INVALID_UTF8"); } }
  let parsed: Json;
  try { parsed = JSON.parse(text) as Json; } catch { throw new S1ParseError("INVALID_JSON"); }
  if (!depthOk(parsed)) throw new S1ParseError("JSON_TOO_DEEP");
  return parsed;
}

const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: unknown): string | null => (typeof v === "string" && v.length > 0 ? v : null);
const reqObj = (v: unknown, what: string): Obj => { if (!isObj(v)) throw new S1ParseError("SCHEMA", `${what} must be an object`); return v; };
const reqStr = (v: unknown, what: string): string => { const s = str(v); if (s === null) throw new S1ParseError("SCHEMA", `${what} must be a non-empty string`); return s; };
const arr = (v: unknown, what: string): Json[] => {
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v)) throw new S1ParseError("SCHEMA", `${what} must be an array`);
  if (v.length > MAX_ITEMS) throw new S1ParseError("TOO_MANY_ITEMS", what);
  return v;
};

export interface AdvisoryPackageFix { ecosystem: string; name: string; fixed_versions: string[]; fixed_commits?: string[]; }
export interface ParsedAdvisory { source: "OSV" | "GHSA"; id: string; aliases: string[]; severity: string | null; summary: string; withdrawn: string | null; packages: AdvisoryPackageFix[]; }

export function parseOsv(raw: string | Uint8Array): ParsedAdvisory {
  const o = reqObj(loadBoundedJson(raw), "OSV"), packages: AdvisoryPackageFix[] = [];
  for (const a of arr(o.affected, "affected")) {
    const aff = reqObj(a, "affected[]"), pkg = reqObj(aff.package, "affected[].package"), fixed: string[] = [], fixedCommits: string[] = [];
    for (const r of arr(aff.ranges, "ranges")) {
      const rangeObj = reqObj(r, "range"), rangeType = (str(rangeObj.type) ?? "SEMVER").toUpperCase();
      for (const e of arr(rangeObj.events, "events")) {
        const f = str(reqObj(e, "event").fixed);
        if (f) (rangeType === "GIT" ? fixedCommits : fixed).push(f);
      }
    }
    packages.push({ ecosystem: reqStr(pkg.ecosystem, "ecosystem"), name: reqStr(pkg.name, "package name"), fixed_versions: fixed, ...(fixedCommits.length > 0 ? { fixed_commits: fixedCommits } : {}) });
  }
  const sev = arr(o.severity, "severity")[0];
  return { source: "OSV", id: reqStr(o.id, "id"), aliases: arr(o.aliases, "aliases").filter((x): x is string => typeof x === "string"), severity: isObj(sev) ? str(sev.score) : null, summary: str(o.summary) ?? "", withdrawn: str(o.withdrawn), packages };
}

export function parseGhsa(raw: string | Uint8Array): ParsedAdvisory {
  const o = reqObj(loadBoundedJson(raw), "GHSA"), byPkg = new Map<string, AdvisoryPackageFix>();
  for (const v of arr(o.vulnerabilities, "vulnerabilities")) {
    const vuln = reqObj(v, "vulnerability"), pkg = reqObj(vuln.package, "vulnerability.package");
    const eco = reqStr(pkg.ecosystem, "ecosystem"), name = reqStr(pkg.name, "package name"), key = JSON.stringify([eco, name]);
    const entry = byPkg.get(key) ?? { ecosystem: eco, name, fixed_versions: [] };
    const fixed = isObj(vuln.first_patched_version) ? str(vuln.first_patched_version.identifier) : str(vuln.first_patched_version);
    if (fixed) entry.fixed_versions.push(fixed);
    byPkg.set(key, entry);
  }
  const cve = str(o.cve_id);
  return { source: "GHSA", id: reqStr(o.ghsa_id, "ghsa_id"), aliases: cve ? [cve] : [], severity: str(o.severity), summary: str(o.summary) ?? "", withdrawn: str(o.withdrawn_at), packages: [...byPkg.values()] };
}

export type ProvenanceKind = "sigstore" | "slsa" | "gpg";
export interface ParsedRelease { tag_name: string; commit_sha: string; assets: Array<{ name: string; sha256: string }>; provenance_kind: ProvenanceKind | null; provenance_verified: boolean; }

const SHA1_RE = /^[0-9a-f]{40}$/, SHA256_RE = /^(?:sha256:)?([0-9a-f]{64})$/;

export function parseGithubRelease(raw: string | Uint8Array): ParsedRelease {
  const o = reqObj(loadBoundedJson(raw), "release"), tag = reqStr(o.tag_name, "tag_name"), commit = str(o.commit_sha)?.toLowerCase() ?? null;
  if (commit === null || !SHA1_RE.test(commit)) throw new S1ParseError("MUTABLE_TAG_NO_COMMIT_SHA", tag);
  const assetsRaw = arr(o.assets, "assets");
  if (assetsRaw.length === 0) throw new S1ParseError("NO_ARTIFACT_DIGEST", tag);
  const seenNames = new Set<string>();
  const assets = assetsRaw.map((a) => {
    const asset = reqObj(a, "asset"), name = reqStr(asset.name, "asset name");
    if (seenNames.has(name)) throw new S1ParseError("DUPLICATE_ASSET_NAME", name);
    seenNames.add(name);
    const s1 = str(asset.sha256), s2 = str(asset.digest), m1 = s1 ? SHA256_RE.exec(s1.toLowerCase()) : null, m2 = s2 ? SHA256_RE.exec(s2.toLowerCase()) : null;
    if ((s1 && !m1) || (s2 && !m2)) throw new S1ParseError("INVALID_ARTIFACT_DIGEST", name);
    if (m1 && m2 && m1[1] !== m2[1]) throw new S1ParseError("CONFLICTING_ARTIFACT_DIGEST", name);
    const digest = m1?.[1] ?? m2?.[1] ?? null;
    if (!digest) throw new S1ParseError("NO_ARTIFACT_DIGEST", name);
    return { name, sha256: digest };
  });
  let kind: ProvenanceKind | null = null, verified = false;
  if (o.provenance !== undefined && o.provenance !== null) {
    const p = reqObj(o.provenance, "provenance"), k = str(p.type);
    if (k === "sigstore" || k === "slsa" || k === "gpg") { kind = k; verified = p.verified === true; }
  }
  return { tag_name: tag, commit_sha: commit, assets, provenance_kind: kind, provenance_verified: verified };
}

export interface UpstreamResponse { status: number; body: string | Uint8Array; }
export type S1Format = "OSV" | "GHSA";
export interface AdvisoryScanData { advisories: ParsedAdvisory[]; fix: { targetVersion: string; breakingUpgrade: boolean } | null; }

export async function scanAdvisoriesFailClosed(params: {
  fetchUpstream: () => Promise<UpstreamResponse>; format: S1Format; currentVersion: string; targetPackage?: { ecosystem?: string; name: string };
}): Promise<ScannerResult<AdvisoryScanData>> {
  try {
    const res = await params.fetchUpstream();
    if (!Number.isInteger(res.status) || res.status < 200 || res.status > 299) return handleAdvisoryScanResult<AdvisoryScanData>(false, null, `UPSTREAM_STATUS_${res.status}`);
    const parsed = params.format === "OSV" ? parseOsv(res.body) : parseGhsa(res.body);
    if (parsed.withdrawn) return handleAdvisoryScanResult(true, { advisories: [parsed], fix: null });
    const matchingPkgs = params.targetPackage
      ? parsed.packages.filter((p) => p.name.toLowerCase() === params.targetPackage!.name.toLowerCase() && (!params.targetPackage!.ecosystem || p.ecosystem.toLowerCase() === params.targetPackage!.ecosystem.toLowerCase()))
      : parsed.packages;
    return handleAdvisoryScanResult(true, { advisories: [parsed], fix: resolveMaxOfMinFixes(params.currentVersion, matchingPkgs.flatMap((p) => p.fixed_versions)) });
  } catch (e) {
    const reason = e instanceof S1ParseError ? e.code : e instanceof Error && e.message.startsWith("INVALID_SEMVER") ? "INVALID_SEMVER" : "UPSTREAM_UNAVAILABLE";
    return handleAdvisoryScanResult<AdvisoryScanData>(false, null, reason);
  }
}
