import { createHash } from "node:crypto";
import type { RiskTier, TrustState } from "../../overlay/src/types.ts";
import { canSourceTierSetFresh } from "./policy.ts";

declare const untrustedBrand: unique symbol;
/** Opaque untrusted prose. Not assignable from/to plain strings without going through `untrusted()`. */
export type UntrustedText = string & { readonly [untrustedBrand]: true };

const MAX_PROSE = 4096;
const MAX_REDIRECTS = 10;

export function untrusted(s: string): UntrustedText {
  if (s.length > MAX_PROSE) throw new Error("S2_PROSE_TOO_LONG");
  return s as UntrustedText;
}

export interface S2EvidenceEnvelope {
  readonly source_tier: "S2_WEB_DISCOVERY";
  readonly untrusted_data: true;
  readonly canonical_url: string;
  readonly verbatim_quote: UntrustedText;
  readonly context_window: UntrustedText;
  readonly dom_anchor: string;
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
  /\bonly\s+on\b/i,
  /\bdeprecated\b/i,
  /\bfixed\s+in\b/i,
  /\bdoes\s+not\s+affect\b/i,
  /\bno\s+longer\b/i,
  /\bunless\b/i,
  /n['’]t\b/i,
];

/**
 * Flags a scope/negation flip that sits in the context window but was OMITTED from the quote.
 * If the quote cannot be located in its own window, we cannot prove the boundary: warn.
 */
export function detectNegationBoundary(verbatimQuote: string, contextWindow: string): boolean {
  const idx = contextWindow.toLowerCase().indexOf(verbatimQuote.toLowerCase());
  if (idx < 0 || verbatimQuote.length === 0) return true;
  const outside = contextWindow.slice(0, idx) + " " + contextWindow.slice(idx + verbatimQuote.length);
  return NEGATION_PATTERNS.some((re) => re.test(outside));
}

function isHttpsUrl(u: string): boolean {
  try {
    return new URL(u).protocol === "https:";
  } catch {
    return false;
  }
}

/** Builds the frozen untrusted-data envelope. Prose is stored verbatim, never interpreted. */
export function buildEvidenceEnvelope(raw: S2RawCapture): S2EvidenceEnvelope {
  if (!isHttpsUrl(raw.canonical_url)) throw new Error("S2_BAD_CANONICAL_URL");
  if (raw.redirect_chain.length > MAX_REDIRECTS || !raw.redirect_chain.every(isHttpsUrl)) throw new Error("S2_BAD_REDIRECT_CHAIN");
  if (Number.isNaN(Date.parse(raw.fetched_at))) throw new Error("S2_BAD_FETCHED_AT");
  const quote = untrusted(raw.verbatim_quote);
  const ctx = untrusted(raw.context_window);
  const env: S2EvidenceEnvelope = {
    source_tier: "S2_WEB_DISCOVERY",
    untrusted_data: true,
    canonical_url: raw.canonical_url,
    verbatim_quote: quote,
    context_window: ctx,
    dom_anchor: raw.dom_anchor.slice(0, 512),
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
