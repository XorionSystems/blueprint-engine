export type HoldState = "ACTIVE" | "ESCALATED_EXPIRED" | "RESOLVED_S1" | "DISMISSED";

export interface HoldAuditEntry {
  at_ms: number;
  action: "CREATE" | "ESCALATE" | "RENEW" | "DISMISS" | "RESOLVE_S1";
  actor: string;
  detail: string;
}

const MAX_TTL_MS = 30 * 24 * 3600 * 1000;

/**
 * Default registered human operator allowlist (fail-closed: never relies on a bypassable automation denylist).
 * Callers in multi-operator environments MUST pass their authenticated human principal set via `allowedHumanActors`.
 */
export const DEFAULT_ALLOWED_HUMAN_ACTORS: ReadonlySet<string> = new Set(["carter"]);

function assertAuthorizedHuman(actor: string, allowlist: ReadonlySet<string>): string {
  const clean = actor.trim();
  // Exact codepoint match (no NFKC/case folding or substring heuristics — blocks Cyrillic homoglyphs & unknown agents)
  if (!clean || !allowlist.has(clean)) {
    throw new Error("HUMAN_ACTOR_REQUIRED");
  }
  return clean;
}

/**
 * PROVISIONAL_HOLD lifecycle. Expiry NEVER unpauses consumers: ACTIVE -> ESCALATED_EXPIRED,
 * which stays paused until an explicitly allowlisted human renews or dismisses it, or an S1 resolution arrives.
 */
export class ProvisionalHold {
  private _state: HoldState = "ACTIVE";
  private _expiresAtMs: number;
  private readonly _audit: HoldAuditEntry[] = [];
  private readonly allowedHumans: ReadonlySet<string>;

  constructor(
    readonly holdId: string,
    createdAtMs: number,
    ttlMs: number,
    private readonly clock: () => number = Date.now,
    allowedHumanActors: ReadonlySet<string> = DEFAULT_ALLOWED_HUMAN_ACTORS,
  ) {
    if (!Number.isFinite(createdAtMs) || !Number.isFinite(ttlMs) || !(ttlMs > 0) || ttlMs > MAX_TTL_MS) {
      throw new Error("INVALID_TTL");
    }
    this.allowedHumans = new Set(allowedHumanActors);
    this._expiresAtMs = createdAtMs + ttlMs;
    this._audit.push({ at_ms: createdAtMs, action: "CREATE", actor: "system", detail: `ttl_ms=${ttlMs}` });
  }

  get audit(): readonly HoldAuditEntry[] {
    return this._audit.map((a) => ({ ...a }));
  }

  get state(): HoldState {
    if (this._state === "ACTIVE") {
      const nowMs = this.clock();
      if (Number.isFinite(nowMs) && nowMs >= this._expiresAtMs) return "ESCALATED_EXPIRED";
    }
    return this._state;
  }
  get expiresAtMs(): number {
    return this._expiresAtMs;
  }
  /** Consumers stay paused in every non-terminal state. */
  get consumersPaused(): boolean {
    const st = this.state;
    return st === "ACTIVE" || st === "ESCALATED_EXPIRED";
  }

  /** Time advance. Expired + unresolved -> ESCALATED_EXPIRED (never silently released). */
  tick(nowMs: number): HoldState {
    if (!Number.isFinite(nowMs)) throw new Error("INVALID_CLOCK");
    if (this._state === "ACTIVE" && nowMs >= this._expiresAtMs) {
      this._state = "ESCALATED_EXPIRED";
      this._audit.push({ at_ms: nowMs, action: "ESCALATE", actor: "system", detail: "expired without S1 resolution" });
    }
    return this._state;
  }

  /** S1 authoritative resolution; the only non-human way a hold ends. */
  resolveS1(s1Ref: string): void {
    if (!s1Ref.trim()) throw new Error("S1_REF_REQUIRED");
    const nowMs = this.clock();
    this.tick(nowMs);
    if (!this.consumersPaused) throw new Error(`INVALID_TRANSITION_FROM_${this._state}`);
    this._state = "RESOLVED_S1";
    this._audit.push({ at_ms: nowMs, action: "RESOLVE_S1", actor: "S1", detail: s1Ref.trim() });
  }

  renew(actor: string, ttlMs: number): void {
    const cleanActor = assertAuthorizedHuman(actor, this.allowedHumans);
    const nowMs = this.clock();
    this.tick(nowMs);
    if (!this.consumersPaused) throw new Error(`INVALID_TRANSITION_FROM_${this._state}`);
    if (!Number.isFinite(ttlMs) || !(ttlMs > 0) || ttlMs > MAX_TTL_MS) throw new Error("INVALID_TTL");
    this._state = "ACTIVE";
    this._expiresAtMs = nowMs + ttlMs;
    this._audit.push({ at_ms: nowMs, action: "RENEW", actor: cleanActor, detail: `ttl_ms=${ttlMs}` });
  }

  dismiss(actor: string, reason: string): void {
    const cleanActor = assertAuthorizedHuman(actor, this.allowedHumans);
    const nowMs = this.clock();
    if (!reason.trim()) throw new Error("DISMISS_REASON_REQUIRED");
    this.tick(nowMs);
    if (!this.consumersPaused) throw new Error(`INVALID_TRANSITION_FROM_${this._state}`);
    this._state = "DISMISSED";
    this._audit.push({ at_ms: nowMs, action: "DISMISS", actor: cleanActor, detail: reason.trim() });
  }
}
