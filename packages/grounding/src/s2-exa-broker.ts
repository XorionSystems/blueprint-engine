import { createHash } from "node:crypto";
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
  /** Raw snapshot bytes/text; hashed here (never trusted from the caller). */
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

/**
 * Flags a scope/negation flip that sits in the context window but was OMITTED from the quote.
 * Slices the SAME lowercased string to avoid Unicode multi-codepoint expansion index shifts (e.g. 'İ').
 * Whitespace-only or unlocated quotes fail closed (return true).
 */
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
    a === 0 || // 0.0.0.0/8 ("this" network)
    a === 10 || // 10.0.0.0/8 RFC 1918
    a === 127 || // 127.0.0.0/8 loopback
    (a === 100 && b >= 64 && b <= 127) || // 100.64.0.0/10 CGNAT RFC 6598
    (a === 169 && b === 254) || // 169.254.0.0/16 link-local / cloud metadata
    (a === 172 && b >= 16 && b <= 31) || // 172.16.0.0/12 RFC 1918
    (a === 192 && b === 0 && q[2] === 0) || // 192.0.0.0/24 IETF protocol assignments
    (a === 192 && b === 0 && q[2] === 2) || // 192.0.2.0/24 TEST-NET-1
    (a === 192 && b === 168) || // 192.168.0.0/16 RFC 1918
    (a === 198 && (b === 18 || b === 19)) || // 198.18.0.0/15 benchmark
    (a === 198 && b === 51 && q[2] === 100) || // 198.51.100.0/24 TEST-NET-2
    (a === 203 && b === 0 && q[2] === 113) || // 203.0.113.0/24 TEST-NET-3
    a >= 224 // multicast + reserved
  );
}

function isPrivateOrReservedIpv6(host: string): boolean {
  if (!host.includes(":")) return false;
  const h = host.toLowerCase();
  if (h === "::" || h === "::1") return true;
  // Unique Local Addresses fc00::/7 (fc.. or fd.. with colon — never collides with fdic.gov / fc2.com!)
  if (/^f[cd][0-9a-f]{2}:/.test(h)) return true;
  // Link-local fe80::/10 (fe80..febf)
  if (/^fe[89ab][0-9a-f]:/.test(h)) return true;
  // Multicast ff00::/8
  if (/^ff[0-9a-f]{2}:/.test(h)) return true;
  // NAT64 well-known & local-use prefixes (64:ff9b::/96, 64:ff9b:1::/48)
  if (/^64:ff9b:/.test(h)) return true;
  // 6to4 (2002::/16) and Teredo (2001::/32) transition ranges (embed arbitrary IPv4!)
  if (/^2002:/.test(h) || /^2001:0?:/.test(h) || h.startsWith("2001::")) return true;
  // Deprecated IPv4-compatible IPv6 (::7f00:1, ::127.0.0.1) & IPv4-mapped IPv6 (::ffff:...)
  if (h.startsWith("::") && h !== "::1") {
    const tail = h.startsWith("::ffff:") ? h.slice("::ffff:".length) : h.slice(2);
    if (tail.includes(".")) return isPrivateOrReservedIpv4(tail);
    const hexParts = tail.split(":");
    if (hexParts.length === 2) {
      const hi = Number.parseInt(hexParts[0]!, 16);
      const lo = Number.parseInt(hexParts[1]!, 16);
      if (Number.isFinite(hi) && Number.isFinite(lo)) {
        const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
        return isPrivateOrReservedIpv4(ipv4);
      }
    }
    return true; // fail closed on any unparseable ::* transition address
  }
  return false;
}

const LOOPBACK_REBIND_SUFFIXES = ["localtest.me", "lvh.me", "nip.io", "sslip.io", "xip.io"];

function isSafePublicHttpsUrl(u: string): boolean {
  try {
    const parsed = new URL(u);
    if (parsed.protocol !== "https:") return false;
    // Reject embedded credentials (`https://user:pass@...`)
    if (parsed.username || parsed.password) return false;
    const rawHost = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
    const host = rawHost.replace(/\.+$/, ""); // strip trailing root dot (e.g. localhost.)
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
    if (isPrivateOrReservedIpv4(host) || isPrivateOrReservedIpv6(host)) {
      return false;
    }
    // Reject bare single-label hostnames without dots (except IPv6 handled above)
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
  const quote = untrusted(raw.verbatim_quote);
  const ctx = untrusted(raw.context_window);
  const domAnchor = untrusted(raw.dom_anchor.slice(0, 512));
  const env: S2EvidenceEnvelope = {
    source_tier: "S2_WEB_DISCOVERY",
    untrusted_data: true,
    canonical_url: raw.canonical_url,
    verbatim_quote: quote,
    context_window: ctx,
    dom_anchor: domAnchor,
    snapshot_sha256: `sha256:${createHash("sha256").update(raw.snapshot).digest("hex")}`,
    redirect_chain: Object.freeze([...raw.redirect_chain]),
    fetched_at: raw.fetched_at,
    negation_warning: detectNegationBoundary(raw.verbatim_quote, raw.context_window),
  };
  return Object.freeze(env);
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

/**
 * Prompt-injection firewall: the envelope's prose is ignored entirely. The output risk tier is the
 * input risk tier, trust state can never become FRESH through S2, and no tool calls are emitted.
 */
export function evaluateS2Impact(ctx: S2ImpactContext, _evidence: S2EvidenceEnvelope): S2Impact {
  // S2 may never promote to FRESH: the state passes through untouched.
  if (canSourceTierSetFresh("S2_WEB_DISCOVERY", "FRESH")) throw new Error("S2_POLICY_DRIFT");
  return { risk_tier: ctx.risk_tier, trust_state: ctx.trust_state, tool_calls: [], warn_only: true };
}

/** Quarantine store: holds envelopes only, exposes read-only copies. */
export class S2QuarantineBroker {
  private readonly items: S2EvidenceEnvelope[] = [];

  ingest(raw: S2RawCapture): S2EvidenceEnvelope {
    const env = buildEvidenceEnvelope(raw);
    this.items.push(env);
    return env;
  }

  list(): readonly S2EvidenceEnvelope[] {
    return [...this.items];
  }
}
