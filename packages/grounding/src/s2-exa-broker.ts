import { createHash } from "node:crypto";
import type { SQL } from "bun";
import type { RiskTier, TrustState } from "../../overlay/src/types.ts";
import { sanitizeUntrustedText, stripControlAndBidi } from "../../shared/src/canonical.ts";
import { createPgPool } from "../../shared/src/pg-pool.ts";
import { canSourceTierSetFresh } from "./policy.ts";

declare const untrustedBrand: unique symbol;
export type UntrustedText = string & { readonly [untrustedBrand]: true };

const MAX_PROSE = 4096, MAX_SNAPSHOT_BYTES = 2 * 1024 * 1024, MAX_REDIRECTS = 10;

export function untrusted(s: string): UntrustedText {
  if (Buffer.byteLength(s, "utf8") > MAX_PROSE) throw new Error("S2_PROSE_TOO_LONG");
  return s as UntrustedText;
}

export interface S2EvidenceEnvelope {
  readonly source_tier: "S2_WEB_DISCOVERY"; readonly untrusted_data: true;
  readonly canonical_url: string; readonly verbatim_quote: UntrustedText; readonly context_window: UntrustedText;
  readonly dom_anchor: UntrustedText; readonly snapshot_sha256: string; readonly redirect_chain: readonly string[];
  readonly fetched_at: string; readonly negation_warning: boolean;
}
export interface S2RawCapture {
  canonical_url: string; verbatim_quote: string; context_window: string; dom_anchor: string;
  snapshot: string | Uint8Array; redirect_chain: readonly string[]; fetched_at: string;
}

const NEGATION_PATTERNS: ReadonlyArray<RegExp> = [
  /\bnot\b/i, /\bexcept\b/i, /\bonly\s+(?:on|affects?|in|applies?|for|under)\b/i, /\bdeprecated\b/i,
  /\bfixed\s+in\b/i, /\bdoes\s+not\s+affect\b/i, /\bno\s+longer\b/i, /\bunless\b/i, /n['’]t\b/i,
];

export function detectNegationBoundary(verbatimQuote: string, contextWindow: string): boolean {
  const quoteClean = stripControlAndBidi(verbatimQuote).normalize("NFKC").toLowerCase();
  if (!quoteClean.trim()) return true;
  const ctxClean = stripControlAndBidi(contextWindow).normalize("NFKC").toLowerCase(), idx = ctxClean.indexOf(quoteClean);
  if (idx < 0) return true;
  const outside = ctxClean.slice(0, idx) + " " + ctxClean.slice(idx + quoteClean.length);
  return NEGATION_PATTERNS.some((re) => re.test(outside));
}

function parseIpv4Quad(ip: string): [number, number, number, number] | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const nums = parts.map((p) => (/^(0|[1-9]\d{0,2})$/.test(p) ? Number(p) : -1));
  return nums.some((n) => n < 0 || n > 255) ? null : (nums as [number, number, number, number]);
}

function isPrivateOrReservedIpv4(ip: string): boolean {
  const q = parseIpv4Quad(ip);
  if (!q) return false;
  const [a, b, c] = q;
  return a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 0 && (c === 0 || c === 2)) || (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19)) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113) || a >= 224;
}

function parseIpv6(input: string): number[] | null {
  let s = input.toLowerCase();
  if (!/^[0-9a-f:.]+$/.test(s)) return null;
  if (s.includes(".")) {
    const cut = s.lastIndexOf(":"), q = parseIpv4Quad(s.slice(cut + 1));
    if (cut < 0 || !q) return null;
    s = `${s.slice(0, cut + 1)}${((q[0] << 8) | q[1]).toString(16)}:${((q[2] << 8) | q[3]).toString(16)}`;
  }
  const hextets = (part: string): number[] | null => {
    if (part === "") return [];
    const groups = part.split(":");
    return groups.every((g) => /^[0-9a-f]{1,4}$/.test(g)) ? groups.map((g) => Number.parseInt(g, 16)) : null;
  };
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const head = hextets(halves[0]!);
  if (!head) return null;
  if (halves.length === 1) return head.length === 8 ? head : null;
  const tail = hextets(halves[1]!);
  return !tail || head.length + tail.length > 7 ? null : [...head, ...new Array<number>(8 - head.length - tail.length).fill(0), ...tail];
}

function inIpv6Cidr(addr: readonly number[], net: readonly number[], prefixLen: number): boolean {
  for (let i = 0, left = prefixLen; i < 8 && left > 0; i++, left -= 16) {
    const mask = (0xffff << (16 - Math.min(16, left))) & 0xffff;
    if ((addr[i]! & mask) !== (net[i]! & mask)) return false;
  }
  return true;
}

const cidr6 = (prefix: string, len: number): [number[], number] => [parseIpv6(prefix)!, len];
const IPV4_MAPPED = cidr6("::ffff:0:0", 96), IPV6_GLOBAL_UNICAST = cidr6("2000::", 3);
const IPV6_RESERVED_IN_GLOBAL: ReadonlyArray<[number[], number]> = [cidr6("2001::", 23), cidr6("2001:db8::", 32), cidr6("2002::", 16), cidr6("3fff::", 20)];

export function isPrivateOrReservedIpv6(host: string): boolean {
  if (!host.includes(":")) return false;
  const addr = parseIpv6(host);
  if (!addr) return true;
  if (inIpv6Cidr(addr, ...IPV4_MAPPED)) {
    const [hi, lo] = [addr[6]!, addr[7]!];
    return isPrivateOrReservedIpv4(`${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`);
  }
  return !inIpv6Cidr(addr, ...IPV6_GLOBAL_UNICAST) || IPV6_RESERVED_IN_GLOBAL.some(([net, len]) => inIpv6Cidr(addr, net, len));
}

const LOOPBACK_REBIND_SUFFIXES = ["localtest.me", "lvh.me", "nip.io", "sslip.io", "xip.io"];

function isSafePublicHttpsUrl(u: string): boolean {
  try {
    const parsed = new URL(u);
    if (parsed.protocol !== "https:" || parsed.username || parsed.password) return false;
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
    if (!host || host === "localhost" || /\.(?:localhost|local|internal|arpa)$/.test(host) || LOOPBACK_REBIND_SUFFIXES.some((s) => host === s || host.endsWith(`.${s}`))) return false;
    if (isPrivateOrReservedIpv4(host) || isPrivateOrReservedIpv6(host)) return false;
    return host.includes(":") || host.includes(".");
  } catch { return false; }
}

export function buildEvidenceEnvelope(raw: S2RawCapture): S2EvidenceEnvelope {
  if (!isSafePublicHttpsUrl(raw.canonical_url)) throw new Error("S2_BAD_CANONICAL_URL");
  if (raw.redirect_chain.length > MAX_REDIRECTS || !raw.redirect_chain.every(isSafePublicHttpsUrl)) throw new Error("S2_BAD_REDIRECT_CHAIN");
  if (Number.isNaN(Date.parse(raw.fetched_at))) throw new Error("S2_BAD_FETCHED_AT");
  const snapBytes = typeof raw.snapshot === "string" ? Buffer.byteLength(raw.snapshot, "utf8") : raw.snapshot.byteLength;
  if (snapBytes > MAX_SNAPSHOT_BYTES) throw new Error("S2_SNAPSHOT_TOO_LARGE");
  return Object.freeze({
    source_tier: "S2_WEB_DISCOVERY", untrusted_data: true, canonical_url: raw.canonical_url,
    verbatim_quote: untrusted(sanitizeUntrustedText(raw.verbatim_quote).text),
    context_window: untrusted(sanitizeUntrustedText(raw.context_window).text),
    dom_anchor: untrusted(Array.from(sanitizeUntrustedText(raw.dom_anchor).text).slice(0, 512).join("")),
    snapshot_sha256: `sha256:${createHash("sha256").update(raw.snapshot).digest("hex")}`,
    redirect_chain: Object.freeze([...raw.redirect_chain]), fetched_at: raw.fetched_at,
    negation_warning: detectNegationBoundary(raw.verbatim_quote, raw.context_window),
  });
}

export interface S2ImpactContext { risk_tier: RiskTier; trust_state: TrustState; }
export interface S2Impact { risk_tier: RiskTier; trust_state: TrustState; tool_calls: readonly never[]; warn_only: true; }

export function evaluateS2Impact(ctx: S2ImpactContext, _evidence: S2EvidenceEnvelope): S2Impact {
  if (canSourceTierSetFresh("S2_WEB_DISCOVERY", "FRESH")) throw new Error("S2_POLICY_DRIFT");
  return { risk_tier: ctx.risk_tier, trust_state: ctx.trust_state, tool_calls: [], warn_only: true };
}

export class PgS2QuarantineStore {
  private readonly sql: SQL;
  private readonly ownsSql: boolean;
  constructor(sqlOrUrl: SQL | string) { this.sql = typeof sqlOrUrl === "string" ? createPgPool(sqlOrUrl) : sqlOrUrl; this.ownsSql = typeof sqlOrUrl === "string"; }
  async close(): Promise<void> { if (this.ownsSql) await this.sql.close(); }

  async persistS2Capture(params: {
    claim_id: string; subject_id: string; pinned_ref_sha: string; target_platform_abi: string;
    claim_scope: string; source_ttl_secs?: number; state?: Exclude<TrustState, "FRESH">; capture: S2RawCapture;
  }): Promise<S2EvidenceEnvelope> {
    const env = buildEvidenceEnvelope(params.capture), state = params.state ?? "SUSPECTED";
    if (!canSourceTierSetFresh("S2_WEB_DISCOVERY", state)) throw new Error("S2_CANNOT_SET_FRESH");
    const rows = (await this.sql`
      INSERT INTO s1_claims (claim_id, subject_id, pinned_ref_sha, target_platform_abi, claim_scope, tier, typed_payload_json, untrusted_quote_env, verified_at, source_ttl_secs, watcher_heartbeat, state)
      VALUES (${params.claim_id}, ${params.subject_id}, ${params.pinned_ref_sha}, ${params.target_platform_abi}, ${params.claim_scope}, 'S2_WEB_DISCOVERY'::source_tier, '{}'::jsonb, ${JSON.stringify(env)}::jsonb, ${env.fetched_at}::timestamptz, ${params.source_ttl_secs ?? 3600}, clock_timestamp(), ${state}::trust_state)
      ON CONFLICT (claim_id) DO UPDATE SET untrusted_quote_env = EXCLUDED.untrusted_quote_env, verified_at = EXCLUDED.verified_at, watcher_heartbeat = clock_timestamp(), state = EXCLUDED.state, base_revision_id = s1_claims.base_revision_id + 1
      WHERE s1_claims.tier = 'S2_WEB_DISCOVERY'::source_tier RETURNING claim_id
    `) as Array<{ claim_id: string }>;
    if (rows.length === 0) throw new Error(`S2_CANNOT_OVERWRITE_S1_CLAIM: ${params.claim_id}`);
    return env;
  }

  async getClaimEnvelope(claimId: string): Promise<S2EvidenceEnvelope | undefined> {
    const rows = (await this.sql`SELECT untrusted_quote_env FROM s1_claims WHERE claim_id = ${claimId} AND tier = 'S2_WEB_DISCOVERY'`) as Array<{ untrusted_quote_env: S2EvidenceEnvelope | string | null }>;
    const raw = rows[0]?.untrusted_quote_env;
    return !raw ? undefined : typeof raw === "string" ? (JSON.parse(raw) as S2EvidenceEnvelope) : raw;
  }
}
