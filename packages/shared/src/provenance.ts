/** Disjoint Evidence-Root Provenance across Truths 1-4 (S25-10). Pure domain (zero I/O). */
import { createHmac, timingSafeEqual } from "node:crypto";
export type TruthPlane = "TRUTH_1_STATIC" | "TRUTH_2_TRACE" | "TRUTH_3_FORMAL" | "TRUTH_4_PHYSICS";
export interface EvidenceRootRef {
  truth: TruthPlane;
  root_id: string;
  generator_family: string;
  artifact_sha256: string;
}
export interface DisjointProvenanceResult {
  ok: boolean;
  violations: string[];
  canonical_roots: Record<string, string>;
}

const SPLIT_SUFFIX_RE = /(?:\/(?:tree|blob|commit|commits|compare|pull|pulls|issues|wiki|actions|tags|refs|archive|raw|releases)\/[^/]+(?:\/.*)?|\/(?:wiki|actions|tags|pulls|issues)|[:@](?:part|shard|slice|chunk|split|rep)[-_a-z0-9]*|[-_/](?:part|shard|slice|chunk)\d+|[-_/](?:train|test|val|eval)|@[0-9a-f]{7,64}|\.git|[:@]\d+)$/;

function collapseDotSegments(p: string): string {
  const out: string[] = [];
  for (const seg of p.split("/")) {
    if (!seg || seg === ".") continue;
    if (seg === "..") { if (out.length > 0) out.pop(); continue; }
    out.push(seg);
  }
  return out.join("/");
}

const UTF8_PCT_RE = /%[0-7][0-9a-fA-F]|%[cCdD][0-9a-fA-F]%[89abAB][0-9a-fA-F]|%[eE][0-9a-fA-F](?:%[89abAB][0-9a-fA-F]){2}|%[fF][0-4][0-9a-fA-F](?:%[89abAB][0-9a-fA-F]){3}/g;
const stripAuth = (v: string) =>
  v
    .replace(/^(?:[a-z][a-z0-9+.-]*:)?\/\/(?:[^/?#]*@)?/i, "")
    .replace(/^(?:git|ssh):(?=\S+[/:])/i, "")
    .replace(/^[^/?#]*@(?=[^/:?#]+(?::\d+)?\/)/, "")
    .replace(/^[^/?#]*@([^/:?#]+):/, "$1/")
    .replace(/^([^/:?#]+\.[^/:?#]+):(?![0-9]+(?:\/|$))/, "$1/");

export function canonicalizeEvidenceRoot(raw: string): string {
  let s = stripAuth(raw.normalize("NFKC").replace(/\p{Cf}+/gu, "").trim());
  let converged = false;
  for (let i = 0; i < 64; i++) {
    const step = s.normalize("NFKC").replace(/\p{Cf}+/gu, "").replace(UTF8_PCT_RE, (m) => { try { return decodeURIComponent(m); } catch { return m; } });
    if (step === s) { converged = true; break; }
    s = step;
  }
  if (!converged) return "";
  s = stripAuth(s.replace(/\\/g, "/").trim().toLowerCase().replace(/[?#].*$/, ""));
  s = s.replace(/^www\.([^/]+\.[^/]+)(\/|$)/, "$1$2").replace(/^([^/:]+\.[^/:]+):\d+(\/|$)/, "$1$2").replace(/\/+$/, "");
  if (s.includes("/")) s = collapseDotSegments(s).replace(/(\/[^/@]+)@[^/]+(?=\/|$)/g, "$1");
  let sufDone = false;
  for (let i = 0; i < 64; i++) {
    const next = s.replace(/\/+$/, "").replace(SPLIT_SUFFIX_RE, "");
    if (next === s) { sufDone = true; break; }
    s = next;
  }
  if (!sufDone) return "";
  return s.replace(/^[^a-z0-9]+|[^a-z0-9]+$/g, "").replace(/[-_\s./:]+/g, "-");
}

export function verifyDisjointEvidenceRoots(evidences: ReadonlyArray<EvidenceRootRef>): DisjointProvenanceResult {
  const violations: string[] = [];
  const canonical_roots: Record<string, string> = {};
  if (evidences.length === 0) return { ok: false, violations: ["EMPTY_EVIDENCE_SET"], canonical_roots };
  const owners = { root: new Map<string, TruthPlane>(), sha: new Map<string, TruthPlane>(), fam: new Map<string, TruthPlane>() };
  const claim = (map: Map<string, TruthPlane>, key: string, truth: TruthPlane, code: string, label = key) => {
    if (!key) return violations.push(`EMPTY_${code}:${truth}`);
    const prev = map.get(key);
    if (prev && prev !== truth) violations.push(`SHARED_${code}:${prev}+${truth}:${label}`);
    else map.set(key, truth);
  };
  for (const e of evidences) {
    const root = canonicalizeEvidenceRoot(e.root_id);
    const fam = canonicalizeEvidenceRoot(e.generator_family);
    const rawSha = e.artifact_sha256.normalize("NFKC").replace(/\p{Cf}+/gu, "").trim().toLowerCase().replace(/^(?:sha256:)+/, "");
    const sha = /^[0-9a-f]{64}$/.test(rawSha) ? rawSha : "";
    canonical_roots[e.truth] = root;
    claim(owners.root, root, e.truth, "CANONICAL_ROOT");
    claim(owners.sha, sha, e.truth, "ARTIFACT_SHA256", sha.slice(0, 12));
    claim(owners.fam, fam, e.truth, "GENERATOR_FAMILY");
  }
  return { ok: violations.length === 0, violations: [...new Set(violations)].sort(), canonical_roots };
}

// ---- Wall #6a: multi-key signing ring (rotation + revocation). HMAC-SHA256, constant-time verify, fail closed. ----
export interface KeyRing { active_kid: string; keys: Readonly<Record<string, string>>; revoked_kids: ReadonlyArray<string>; }
export interface RingSignature { kid: string; sig: string; }
const ringKey = (ring: KeyRing, kid: string): string => {
  const key = Object.prototype.hasOwnProperty.call(ring.keys, kid) ? ring.keys[kid] : undefined;
  if (typeof key !== "string" || key.length === 0) throw new Error(`KEYRING_UNKNOWN_OR_EMPTY_KID: ${kid}`);
  if (ring.revoked_kids.includes(kid)) throw new Error(`KEYRING_REVOKED_KID: ${kid}`);
  return key;
};
const ringMac = (key: string, payload: string) => createHmac("sha256", key).update(payload).digest();
export function signWithKeyRing(ring: KeyRing, payload: string): RingSignature {
  return { kid: ring.active_kid, sig: ringMac(ringKey(ring, ring.active_kid), payload).toString("hex") };
}
/** Verifies under the signature's own `kid` (so rotated-out-but-not-revoked keys still verify); unknown/revoked kid or malformed sig => false. */
export function verifyWithKeyRing(ring: KeyRing, payload: string, s: RingSignature): boolean {
  try {
    if (typeof s?.kid !== "string" || typeof s.sig !== "string" || !/^[0-9a-f]{64}$/.test(s.sig)) return false;
    return timingSafeEqual(ringMac(ringKey(ring, s.kid), payload), Buffer.from(s.sig, "hex"));
  } catch { return false; }
}
