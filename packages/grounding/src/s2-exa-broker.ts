import { createHash } from "node:crypto";
import { SQL } from "bun";
import type { RiskTier, TrustState } from "../../overlay/src/types.ts";
import { canSourceTierSetFresh } from "./policy.ts";

declare const untrustedBrand: unique symbol;
/** Opaque untrusted prose. Not assignable from/to plain strings without going through `untrusted()`. */
export type UntrustedText = string & { readonly [untrustedBrand]: true };

const MAX_PROSE = 4096;
const MAX_SNAPSHOT_BYTES = 2 * 1024 * 1024;
const MAX_REDIRECTS = 10;

export function untrusted(s: string): UntrustedText {
  if (Buffer.byteLength(s, "utf8") > MAX_PROSE) throw new Error("S2_PROSE_TOO_LONG");
  return s as UntrustedText;
}

export interface S2EvidenceEnvelope {
  readonly source_tier: "S2_WEB_DISCOVERY";
  readonly untrusted_data: true;
  readonly canonical_url: string;
  readonly verbatim_quote: UntrustedText;
  readonly context_window: UntrustedText;
  readonly dom_anchor: UntrustedText;
  readonly snapshot_sha256: string;
  readonly redirect_chain: readonly string[];
  readonly fetched_at: string;
  readonly negation_warning: boolean;
}

export interface S2RawCapture {
  canonical_url: string;
  verbatim_quote: string;
  context_window: string;
  dom_anchor: string;
  snapshot: string | Uint8Array;
  redirect_chain: readonly string[];
  fetched_at: string;
}

const NEGATION_PATTERNS: ReadonlyArray<RegExp> = [
  /\bnot\b/i,
  /\bexcept\b/i,
  /\bonly\s+(?:on|affects?|in|applies?|for|under)\b/i,
  /\bdeprecated\b/i,
  /\bfixed\s+in\b/i,
  /\bdoes\s+not\s+affect\b/i,
  /\bno\s+longer\b/i,
  /\bunless\b/i,
  /n['’]t\b/i,
];

export function detectNegationBoundary(verbatimQuote: string, contextWindow: string): boolean {
  if (verbatimQuote.trim().length === 0) return true;
  const ctxLower = contextWindow.toLowerCase();
  const quoteLower = verbatimQuote.toLowerCase();
  const idx = ctxLower.indexOf(quoteLower);
  if (idx < 0) return true;
  const outside = ctxLower.slice(0, idx) + " " + ctxLower.slice(idx + quoteLower.length);
  return NEGATION_PATTERNS.some((re) => re.test(outside));
}

function parseIpv4Quad(ip: string): [number, number, number, number] | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const nums = parts.map((p) => (/^(0|[1-9]\d{0,2})$/.test(p) ? Number(p) : -1));
  if (nums.some((n) => n < 0 || n > 255)) return null;
  return nums as [number, number, number, number];
}

function isPrivateOrReservedIpv4(ip: string): boolean {
  const q = parseIpv4Quad(ip);
  if (!q) return false;
  const [a, b] = q;
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 0 && q[2] === 0) ||
    (a === 192 && b === 0 && q[2] === 2) ||
    (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 198 && b === 51 && q[2] === 100) ||
    (a === 203 && b === 0 && q[2] === 113) ||
    a >= 224
  );
}

function isPrivateOrReservedIpv6(host: string): boolean {
  if (!host.includes(":")) return false;
  const h = host.toLowerCase();
  if (h === "::" || h === "::1") return true;
  if (/^f[cd][0-9a-f]{2}:/.test(h)) return true;
  if (/^fe[89ab][0-9a-f]:/.test(h)) return true;
  if (/^ff[0-9a-f]{2}:/.test(h)) return true;
  if (/^64:ff9b:/.test(h)) return true;
  if (/^2002:/.test(h) || /^2001:0?:/.test(h) || h.startsWith("2001::")) return true;
  if (h.startsWith("::") && h !== "::1") {
    const tail = h.startsWith("::ffff:") ? h.slice("::ffff:".length) : h.slice(2);
    if (tail.includes(".")) return isPrivateOrReservedIpv4(tail);
    const hexParts = tail.split(":");
    if (hexParts.length === 2) {
      const hi = Number.parseInt(hexParts[0]!, 16);
      const lo = Number.parseInt(hexParts[1]!, 16);
      if (Number.isFinite(hi) && Number.isFinite(lo)) {
        return isPrivateOrReservedIpv4(`${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`);
      }
    }
    return true;
  }
  return false;
}

const LOOPBACK_REBIND_SUFFIXES = ["localtest.me", "lvh.me", "nip.io", "sslip.io", "xip.io"];

function isSafePublicHttpsUrl(u: string): boolean {
  try {
    const parsed = new URL(u);
    if (parsed.protocol !== "https:") return false;
    if (parsed.username || parsed.password) return false;
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
    if (!host) return false;
    if (
      host === "localhost" ||
      host.endsWith(".localhost") ||
      host.endsWith(".local") ||
      host.endsWith(".internal") ||
      LOOPBACK_REBIND_SUFFIXES.some((s) => host === s || host.endsWith(`.${s}`))
    ) {
      return false;
    }
    if (isPrivateOrReservedIpv4(host) || isPrivateOrReservedIpv6(host)) return false;
    if (!host.includes(":") && !host.includes(".")) return false;
    return true;
  } catch {
    return false;
  }
}

/** Builds the frozen untrusted-data envelope. Prose is stored verbatim, never interpreted. */
export function buildEvidenceEnvelope(raw: S2RawCapture): S2EvidenceEnvelope {
  if (!isSafePublicHttpsUrl(raw.canonical_url)) throw new Error("S2_BAD_CANONICAL_URL");
  if (raw.redirect_chain.length > MAX_REDIRECTS || !raw.redirect_chain.every(isSafePublicHttpsUrl)) throw new Error("S2_BAD_REDIRECT_CHAIN");
  if (Number.isNaN(Date.parse(raw.fetched_at))) throw new Error("S2_BAD_FETCHED_AT");
  const snapBytes = typeof raw.snapshot === "string" ? Buffer.byteLength(raw.snapshot, "utf8") : raw.snapshot.byteLength;
  if (snapBytes > MAX_SNAPSHOT_BYTES) throw new Error("S2_SNAPSHOT_TOO_LARGE");
  return Object.freeze({
    source_tier: "S2_WEB_DISCOVERY",
    untrusted_data: true,
    canonical_url: raw.canonical_url,
    verbatim_quote: untrusted(raw.verbatim_quote),
    context_window: untrusted(raw.context_window),
    dom_anchor: untrusted(raw.dom_anchor.slice(0, 512)),
    snapshot_sha256: `sha256:${createHash("sha256").update(raw.snapshot).digest("hex")}`,
    redirect_chain: Object.freeze([...raw.redirect_chain]),
    fetched_at: raw.fetched_at,
    negation_warning: detectNegationBoundary(raw.verbatim_quote, raw.context_window),
  });
}

export interface S2ImpactContext {
  risk_tier: RiskTier;
  trust_state: TrustState;
}
export interface S2Impact {
  risk_tier: RiskTier;
  trust_state: TrustState;
  tool_calls: readonly never[];
  warn_only: true;
}

/** Prompt-injection firewall: prose is ignored; S2 can never promote to FRESH or emit tool calls. */
export function evaluateS2Impact(ctx: S2ImpactContext, _evidence: S2EvidenceEnvelope): S2Impact {
  if (canSourceTierSetFresh("S2_WEB_DISCOVERY", "FRESH")) throw new Error("S2_POLICY_DRIFT");
  return { risk_tier: ctx.risk_tier, trust_state: ctx.trust_state, tool_calls: [], warn_only: true };
}

/**
 * Postgres-backed S2 Quarantine Store (`s1_claims.untrusted_quote_env`, SUB-09).
 * Replaces the deleted unbounded in-memory array wrapper and activates `s1_claims` DB CHECK
 * (`tier <> 'S2_WEB_DISCOVERY' OR state <> 'FRESH'`).
 */
export class PgS2QuarantineStore {
  private readonly sql: SQL;
  private readonly ownsSql: boolean;

  constructor(sqlOrUrl: SQL | string) {
    this.sql = typeof sqlOrUrl === "string" ? new SQL(sqlOrUrl) : sqlOrUrl;
    this.ownsSql = typeof sqlOrUrl === "string";
  }

  async close(): Promise<void> {
    if (this.ownsSql) await this.sql.close();
  }

  async persistS2Capture(params: {
    claim_id: string;
    subject_id: string;
    pinned_ref_sha: string;
    target_platform_abi: string;
    claim_scope: string;
    source_ttl_secs?: number;
    state?: Exclude<TrustState, "FRESH">;
    capture: S2RawCapture;
  }): Promise<S2EvidenceEnvelope> {
    const env = buildEvidenceEnvelope(params.capture);
    const state = params.state ?? "SUSPECTED";
    if (!canSourceTierSetFresh("S2_WEB_DISCOVERY", state)) throw new Error("S2_CANNOT_SET_FRESH");
    const rows = (await this.sql`
      INSERT INTO s1_claims (
        claim_id, subject_id, pinned_ref_sha, target_platform_abi, claim_scope,
        tier, typed_payload_json, untrusted_quote_env, verified_at, source_ttl_secs, watcher_heartbeat, state
      )
      VALUES (
        ${params.claim_id}, ${params.subject_id}, ${params.pinned_ref_sha}, ${params.target_platform_abi},
        ${params.claim_scope}, 'S2_WEB_DISCOVERY'::source_tier, '{}'::jsonb, ${JSON.stringify(env)}::jsonb,
        ${env.fetched_at}::timestamptz, ${params.source_ttl_secs ?? 3600}, clock_timestamp(), ${state}::trust_state
      )
      ON CONFLICT (claim_id) DO UPDATE SET
        untrusted_quote_env = EXCLUDED.untrusted_quote_env,
        verified_at = EXCLUDED.verified_at,
        watcher_heartbeat = clock_timestamp(),
        state = EXCLUDED.state,
        base_revision_id = s1_claims.base_revision_id + 1
      WHERE s1_claims.tier = 'S2_WEB_DISCOVERY'::source_tier
      RETURNING claim_id
    `) as Array<{ claim_id: string }>;
    if (rows.length === 0) throw new Error(`S2_CANNOT_OVERWRITE_S1_CLAIM: ${params.claim_id}`);
    return env;
  }

  async getClaimEnvelope(claimId: string): Promise<S2EvidenceEnvelope | undefined> {
    const rows = (await this.sql`
      SELECT untrusted_quote_env FROM s1_claims WHERE claim_id = ${claimId} AND tier = 'S2_WEB_DISCOVERY'
    `) as Array<{ untrusted_quote_env: S2EvidenceEnvelope | string | null }>;
    if (rows.length === 0 || !rows[0]!.untrusted_quote_env) return undefined;
    const raw = rows[0]!.untrusted_quote_env;
    return typeof raw === "string" ? (JSON.parse(raw) as S2EvidenceEnvelope) : raw;
  }
}
