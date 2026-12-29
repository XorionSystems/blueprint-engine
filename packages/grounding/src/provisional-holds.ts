export type HoldState = "ACTIVE" | "ESCALATED_EXPIRED" | "RESOLVED_S1" | "DISMISSED";

export interface HoldAuditEntry {
  at_ms: number;
  action: "CREATE" | "ESCALATE" | "RENEW" | "DISMISS" | "RESOLVE_S1";
  actor: string;
  detail: string;
}

const MAX_TTL_MS = 30 * 24 * 3600 * 1000;
const NON_HUMAN_ACTOR_RE = /^(system|auto|agent|bot|cron|scheduler|llm)\b/i;

function assertHuman(actor: string): void {
  if (!actor.trim() || NON_HUMAN_ACTOR_RE.test(actor.trim())) throw new Error("HUMAN_ACTOR_REQUIRED");
}

/**
 * PROVISIONAL_HOLD lifecycle. Expiry NEVER unpauses consumers: ACTIVE -> ESCALATED_EXPIRED,
 * which stays paused until a human renews or dismisses it, or an S1 resolution arrives.
 */
export class ProvisionalHold {
  private _state: HoldState = "ACTIVE";
  private _expiresAtMs: number;
  readonly audit: HoldAuditEntry[] = [];

  constructor(
    readonly holdId: string,
    createdAtMs: number,
    ttlMs: number,
    private readonly clock: () => number = Date.now,
  ) {
    if (!(ttlMs > 0) || ttlMs > MAX_TTL_MS) throw new Error("INVALID_TTL");
    this._expiresAtMs = createdAtMs + ttlMs;
    this.audit.push({ at_ms: createdAtMs, action: "CREATE", actor: "system", detail: `ttl_ms=${ttlMs}` });
  }

  get state(): HoldState {
    return this._state;
  }
  get expiresAtMs(): number {
    return this._expiresAtMs;
  }
  /** Consumers stay paused in every non-terminal state. */
  get consumersPaused(): boolean {
    return this._state === "ACTIVE" || this._state === "ESCALATED_EXPIRED";
  }

  /** Time advance. Expired + unresolved -> ESCALATED_EXPIRED (never silently released). */
  tick(nowMs: number): HoldState {
    if (this._state === "ACTIVE" && nowMs >= this._expiresAtMs) {
      this._state = "ESCALATED_EXPIRED";
      this.audit.push({ at_ms: nowMs, action: "ESCALATE", actor: "system", detail: "expired without S1 resolution" });
    }
    return this._state;
  }

  /** S1 authoritative resolution; the only non-human way a hold ends. */
  resolveS1(s1Ref: string): void {
    const nowMs = this.clock();
    if (!this.consumersPaused) throw new Error(`INVALID_TRANSITION_FROM_${this._state}`);
    this._state = "RESOLVED_S1";
    this.audit.push({ at_ms: nowMs, action: "RESOLVE_S1", actor: "S1", detail: s1Ref });
  }

  renew(actor: string, ttlMs: number): void {
    assertHuman(actor);
    const nowMs = this.clock();
    this.tick(nowMs);
    if (!this.consumersPaused) throw new Error(`INVALID_TRANSITION_FROM_${this._state}`);
    if (!(ttlMs > 0) || ttlMs > MAX_TTL_MS) throw new Error("INVALID_TTL");
    this._state = "ACTIVE";
    this._expiresAtMs = nowMs + ttlMs;
    this.audit.push({ at_ms: nowMs, action: "RENEW", actor, detail: `ttl_ms=${ttlMs}` });
  }

  dismiss(actor: string, reason: string): void {
    assertHuman(actor);
    const nowMs = this.clock();
    if (!reason.trim()) throw new Error("DISMISS_REASON_REQUIRED");
    this.tick(nowMs);
    if (!this.consumersPaused) throw new Error(`INVALID_TRANSITION_FROM_${this._state}`);
    this._state = "DISMISSED";
    this.audit.push({ at_ms: nowMs, action: "DISMISS", actor, detail: reason });
  }
}
