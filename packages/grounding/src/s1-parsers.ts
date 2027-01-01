import { createPublicKey, verify } from "node:crypto";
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

export interface AdvisoryPackageFix { ecosystem: string; name: string; fixed_versions: string[]; fixed_commits?: string[]; introduced?: string[]; last_affected?: string[]; unfixed_vulnerable?: boolean; }
export interface ParsedAdvisory { source: "OSV" | "GHSA"; id: string; aliases: string[]; severity: string | null; summary: string; withdrawn: string | null; packages: AdvisoryPackageFix[]; }

/** Single object, bare array, or paginated envelope (`{vulns|advisories|items: [...]}`) -> list of advisory objects. */
function unwrapAdvisories(raw: string | Uint8Array, what: string): Obj[] {
  const j = loadBoundedJson(raw);
  if (isObj(j) && j.next_page_token !== undefined && j.next_page_token !== null && j.next_page_token !== "") throw new S1ParseError("PAGINATED_INCOMPLETE", "next_page_token set; later pages unread");
  const list = Array.isArray(j) ? j : isObj(j) ? (["vulns", "advisories", "items"].map((k) => j[k]).find(Array.isArray) as Json[] | undefined) ?? [j] : [];
  if (list.length === 0 || list.length > MAX_ITEMS) throw new S1ParseError("SCHEMA", `${what} must be an object, non-empty array or envelope`);
  return list.map((x) => reqObj(x, what));
}
function mergeAdvisories(all: ParsedAdvisory[]): ParsedAdvisory {
  const [first, ...rest] = all as [ParsedAdvisory, ...ParsedAdvisory[]];
  if (rest.length === 0) return first;
  const aliases = [...new Set([...first.aliases, ...rest.flatMap((a) => [a.id, ...a.aliases])])].filter((x) => x !== first.id);
  const rank = (v: string | null) => ["LOW", "MEDIUM", "MODERATE", "HIGH", "CRITICAL"].indexOf((v ?? "").toUpperCase()) + 1;
  const severity = all.reduce<string | null>((best, a) => (rank(a.severity) > rank(best) || best === null ? a.severity ?? best : best), null);
  return { ...first, severity, aliases, withdrawn: all.every((a) => a.withdrawn) ? first.withdrawn : null, packages: all.flatMap((a) => a.packages) };
}

function parseOsvOne(o: Obj): ParsedAdvisory {
  const packages: AdvisoryPackageFix[] = [];
  for (const a of arr(o.affected, "affected")) {
    const aff = reqObj(a, "affected[]"), pkg = reqObj(aff.package, "affected[].package"), fixed: string[] = [], fixedCommits: string[] = [], introduced: string[] = [], lastAffected: string[] = [];
    let unfixed = false;
    for (const r of arr(aff.ranges, "ranges")) {
      const rangeObj = reqObj(r, "range"), rangeType = (str(rangeObj.type) ?? "SEMVER").toUpperCase();
      let rangeOpen = false; // event order matters: [introduced 0, fixed 1.2.3, introduced 2.0.0] ends open => still vulnerable
      for (const e of arr(rangeObj.events, "events")) {
        const ev = reqObj(e, "event"), f = str(ev.fixed), i = str(ev.introduced), l = str(ev.last_affected);
        if (i) { rangeOpen = true; introduced.push(i); }
        if (l) { rangeOpen = true; lastAffected.push(l); }
        if (f) { rangeOpen = false; (rangeType === "GIT" ? fixedCommits : fixed).push(f); }
      }
      if (rangeOpen) unfixed = true;
    }
    packages.push({ ecosystem: reqStr(pkg.ecosystem, "ecosystem"), name: reqStr(pkg.name, "package name"), fixed_versions: fixed, ...(fixedCommits.length > 0 ? { fixed_commits: fixedCommits } : {}), ...(introduced.length ? { introduced } : {}), ...(lastAffected.length ? { last_affected: lastAffected } : {}), ...(unfixed ? { unfixed_vulnerable: true } : {}) });
  }
  const sev = arr(o.severity, "severity")[0];
  return { source: "OSV", id: reqStr(o.id, "id"), aliases: arr(o.aliases, "aliases").filter((x): x is string => typeof x === "string"), severity: isObj(sev) ? str(sev.score) : null, summary: str(o.summary) ?? "", withdrawn: str(o.withdrawn), packages };
}

function parseGhsaOne(o: Obj): ParsedAdvisory {
  const byPkg = new Map<string, AdvisoryPackageFix>();
  for (const v of arr(o.vulnerabilities, "vulnerabilities")) {
    const vuln = reqObj(v, "vulnerability"), pkg = reqObj(vuln.package, "vulnerability.package");
    const eco = reqStr(pkg.ecosystem, "ecosystem"), name = reqStr(pkg.name, "package name"), key = JSON.stringify([eco, name]);
    const entry = byPkg.get(key) ?? { ecosystem: eco, name, fixed_versions: [] };
    const fixed = isObj(vuln.first_patched_version) ? str(vuln.first_patched_version.identifier) : str(vuln.first_patched_version);
    if (fixed) entry.fixed_versions.push(fixed);
    else entry.unfixed_vulnerable = true;
    byPkg.set(key, entry);
  }
  const cve = str(o.cve_id);
  return { source: "GHSA", id: reqStr(o.ghsa_id, "ghsa_id"), aliases: cve ? [cve] : [], severity: str(o.severity), summary: str(o.summary) ?? "", withdrawn: str(o.withdrawn_at), packages: [...byPkg.values()] };
}

export const parseOsvAll = (raw: string | Uint8Array): ParsedAdvisory[] => unwrapAdvisories(raw, "OSV").map(parseOsvOne);
export const parseGhsaAll = (raw: string | Uint8Array): ParsedAdvisory[] => unwrapAdvisories(raw, "GHSA").map(parseGhsaOne);
/** Accepts a single OSV object, an array, or a paginated envelope; multiple advisories merge into one (first id wins, others become aliases). */
export const parseOsv = (raw: string | Uint8Array): ParsedAdvisory => mergeAdvisories(parseOsvAll(raw));
export const parseGhsa = (raw: string | Uint8Array): ParsedAdvisory => mergeAdvisories(parseGhsaAll(raw));

export type ProvenanceKind = "sigstore" | "slsa" | "gpg";
export interface ParsedRelease { tag_name: string; commit_sha: string; assets: Array<{ name: string; sha256: string }>; provenance_kind: ProvenanceKind | null; provenance_verified: boolean; }

const SHA1_RE = /^[0-9a-f]{40}$/, SHA256_HEX_RE = /^[0-9a-f]{64}$/, SHA256_RE = /^(?:sha256:)?([0-9a-f]{64})$/;

const B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/, DSSE_DEFAULT_MAX = 262_144, DSSE_MAX_SIGS = 16;

/** Offline DSSE 1.0.2 + Ed25519 + in-toto Statement/v1 check; true only if a trusted key signed a statement binding every asset sha256. Never throws. */
function verifyDsse(env: unknown, assets: ReadonlyArray<{ name: string; sha256: string }>, trusted: Readonly<Record<string, string>>, maxBytes: number, commit: string): boolean {
  try {
    if (assets.length === 0) return false;
    if (!env || typeof env !== "object" || Array.isArray(env) || Buffer.byteLength(JSON.stringify(env), "utf8") > Math.min(maxBytes, S1_MAX_PAYLOAD_BYTES)) return false;
    const e = env as Obj, type = e.payloadType, b64 = e.payload, sigs = e.signatures;
    if (type !== "application/vnd.in-toto+json" || typeof b64 !== "string" || !B64_RE.test(b64) || !Array.isArray(sigs) || sigs.length === 0 || sigs.length > DSSE_MAX_SIGS) return false;
    const payload = Buffer.from(b64, "base64");
    const pae = Buffer.concat([Buffer.from(`DSSEv1 ${Buffer.byteLength(type, "utf8")} ${type} ${payload.length} `, "utf8"), payload]);
    const signed = sigs.some((s) => {
      const sg = s as Obj | null;
      if (!sg || typeof sg.keyid !== "string" || typeof sg.sig !== "string" || !B64_RE.test(sg.sig) || !Object.hasOwn(trusted, sg.keyid) || typeof trusted[sg.keyid] !== "string") return false;
      try { const key = createPublicKey(trusted[sg.keyid]!); return key.asymmetricKeyType === "ed25519" && verify(null, pae, key, Buffer.from(sg.sig, "base64")); } catch { return false; }
    });
    if (!signed) return false;
    const st = reqObj(loadBoundedJson(payload), "statement"), subjects = arr(st.subject, "subject");
    if (st._type !== "https://in-toto.io/Statement/v1" || st.predicateType !== "https://slsa.dev/provenance/v1") return false;
    const deps = ((st.predicate as Obj | undefined)?.buildDefinition as Obj | undefined)?.resolvedDependencies; // bind the signed statement to this release's commit (anti-replay)
    if (!Array.isArray(deps) || !deps.some((d) => { const g = ((d as Obj | null)?.digest as Obj | undefined)?.gitCommit; return typeof g === "string" && SHA1_RE.test(g) && g === commit; })) return false;
    return assets.every((a) => SHA256_HEX_RE.test(a.sha256) && subjects.some((s) => { const so = s as Obj | null; const dg = so && typeof so.digest === "object" && so.digest && !Array.isArray(so.digest) ? (so.digest as Obj).sha256 : null; return !!so && so.name === a.name && typeof dg === "string" && SHA256_HEX_RE.test(dg) && dg === a.sha256; }));
  } catch { return false; }
}

export function parseGithubRelease(raw: string | Uint8Array, opts: { trustedKeys?: Readonly<Record<string, string>>; maxDsseBytes?: number } = {}): ParsedRelease {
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
    // CORE-7 fail-closed: caller-asserted booleans are ignored; only an offline-verified DSSE envelope signed by a trusted key sets verified.
    if (k === "sigstore" || k === "slsa" || k === "gpg") {
      kind = k;
      const bundle = p.bundle as Obj | undefined, env = p.dsse ?? (bundle && typeof bundle === "object" ? bundle.dsseEnvelope : undefined);
      verified = k !== "gpg" && env !== undefined && opts.trustedKeys !== undefined && verifyDsse(env, assets, opts.trustedKeys, opts.maxDsseBytes ?? DSSE_DEFAULT_MAX, commit);
    }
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
    if (matchingPkgs.some((p) => p.unfixed_vulnerable)) return handleAdvisoryScanResult<AdvisoryScanData>(false, null, "UNFIXED_VULNERABLE");
    return handleAdvisoryScanResult(true, { advisories: [parsed], fix: resolveMaxOfMinFixes(params.currentVersion, matchingPkgs.flatMap((p) => p.fixed_versions)) });
  } catch (e) {
    const reason = e instanceof S1ParseError ? e.code : e instanceof Error && e.message.startsWith("INVALID_SEMVER") ? "INVALID_SEMVER" : "UPSTREAM_UNAVAILABLE";
    return handleAdvisoryScanResult<AdvisoryScanData>(false, null, reason);
  }
}
