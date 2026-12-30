import type { SQL } from "bun";
import { createPgPool } from "../../shared/src/pg-pool.ts";

export type HoldState = "ACTIVE" | "ESCALATED_EXPIRED" | "RESOLVED_S1" | "DISMISSED";
export interface HoldAuditEntry {
  at_iso: string;
  action: "CREATE" | "ESCALATE" | "RENEW" | "DISMISS" | "RESOLVE_S1";
  actor: string;
  detail: string;
}
export interface PersistedHoldRecord {
  hold_id: string;
  claim_id: string;
  mode: "PAUSE_CONSUMERS" | "WARN_ONLY";
  state: HoldState;
  consumers_paused: boolean;
  expires_at: string;
  resolved_by: string | null;
  resolved_at: string | null;
  audit: HoldAuditEntry[];
}

const MAX_TTL_MS = 30 * 24 * 3600 * 1000;
export const DEFAULT_ALLOWED_HUMAN_ACTORS: ReadonlySet<string> = new Set();

export interface PgProvisionalHoldStoreOptions {
  /** Optional tenant/org human roster used when `createHold` omits `allowed_humans`. Never defaults to a hardcoded individual. */
  defaultAllowedHumans?: ReadonlyArray<string>;
}

export function assertAuthorizedHuman(actor: string, allowlist: ReadonlySet<string>): string {
  const clean = actor.trim();
  if (!clean || !allowlist.has(clean)) throw new Error("HUMAN_ACTOR_REQUIRED");
  return clean;
}

const parseAudit = (v: unknown): HoldAuditEntry[] => (!v ? [] : Array.isArray(v) ? (v as HoldAuditEntry[]) : JSON.parse(String(v)));
const toIso = (v: Date | string) => (v instanceof Date ? v.toISOString() : new Date(v).toISOString());

interface RawHoldRow {
  hold_id: string; claim_id: string; mode: "PAUSE_CONSUMERS" | "WARN_ONLY"; status: string;
  is_expired: boolean; expires_at: Date | string; resolved_by: string | null; resolved_at: Date | string | null; audit_json: unknown;
}

function mapHoldRow(r: RawHoldRow): PersistedHoldRecord {
  const state: HoldState =
    r.status === "RESOLVED_S1" || r.status === "DISMISSED" || r.status === "ESCALATED_EXPIRED"
      ? r.status
      : r.is_expired ? "ESCALATED_EXPIRED" : "ACTIVE";
  return {
    hold_id: r.hold_id, claim_id: r.claim_id, mode: r.mode, state,
    consumers_paused: r.mode === "PAUSE_CONSUMERS" && (state === "ACTIVE" || state === "ESCALATED_EXPIRED"),
    expires_at: toIso(r.expires_at), resolved_by: r.resolved_by,
    resolved_at: r.resolved_at === null ? null : toIso(r.resolved_at), audit: parseAudit(r.audit_json),
  };
}

/** Postgres-backed PROVISIONAL_HOLD store (`provisional_holds`, SUB-08): expiry -> ESCALATED_EXPIRED (never unpauses). */
export class PgProvisionalHoldStore {
  private readonly sql: SQL;
  private readonly ownsSql: boolean;
  private readonly defaultAllowedHumans: ReadonlyArray<string>;

  constructor(sqlOrUrl: SQL | string, opts?: PgProvisionalHoldStoreOptions) {
    this.sql = typeof sqlOrUrl === "string" ? createPgPool(sqlOrUrl) : sqlOrUrl;
    this.ownsSql = typeof sqlOrUrl === "string";
    this.defaultAllowedHumans = [...new Set((opts?.defaultAllowedHumans ?? []).map((h) => h.trim()).filter(Boolean))];
  }
  async close(): Promise<void> {
    if (this.ownsSql) await this.sql.close();
  }

  async createHold(params: {
    claim_id: string; mode: "PAUSE_CONSUMERS" | "WARN_ONLY"; triggered_by: string;
    origin_domains: ReadonlyArray<string>; ttl_ms: number; allowed_humans?: ReadonlyArray<string>;
  }): Promise<PersistedHoldRecord> {
    if (!Number.isFinite(params.ttl_ms) || !(params.ttl_ms > 0) || params.ttl_ms > MAX_TTL_MS) throw new Error("INVALID_TTL");
    const rawHumans = params.allowed_humans !== undefined ? [...params.allowed_humans] : [...this.defaultAllowedHumans];
    const humans = [...new Set(rawHumans.map((h) => h.trim()).filter(Boolean))];
    if (humans.length === 0) throw new Error("ALLOWED_HUMANS_REQUIRED");
    const initAudit: HoldAuditEntry[] = [{ at_iso: new Date().toISOString(), action: "CREATE", actor: "system", detail: `ttl_ms=${params.ttl_ms}` }];
    const rows = (await this.sql`
      INSERT INTO provisional_holds (claim_id, mode, triggered_by, origin_domains, expires_at, status, audit_json, allowed_humans)
      VALUES (${params.claim_id}, ${params.mode}, ${params.triggered_by}, ${[...params.origin_domains]},
              clock_timestamp() + make_interval(secs => ${params.ttl_ms / 1000}), 'ACTIVE', ${JSON.stringify(initAudit)}::jsonb, ${humans})
      RETURNING hold_id::text, claim_id, mode, status, (clock_timestamp() >= expires_at) AS is_expired, expires_at, resolved_by, resolved_at, audit_json
    `) as RawHoldRow[];
    return mapHoldRow(rows[0]!);
  }

  async getHold(holdId: string): Promise<PersistedHoldRecord | undefined> {
    const rows = (await this.sql`
      SELECT hold_id::text, claim_id, mode, status, (clock_timestamp() >= expires_at) AS is_expired, expires_at, resolved_by, resolved_at, audit_json
      FROM provisional_holds WHERE hold_id = ${holdId}::uuid
    `) as RawHoldRow[];
    return rows.length === 0 ? undefined : mapHoldRow(rows[0]!);
  }

  async escalateExpired(): Promise<string[]> {
    const rows = (await this.sql`
      UPDATE provisional_holds
      SET status = 'ESCALATED_EXPIRED',
          audit_json = audit_json || jsonb_build_array(jsonb_build_object(
            'at_iso', to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
            'action', 'ESCALATE', 'actor', 'system', 'detail', 'expired without S1 resolution'))
      WHERE status IN ('ACTIVE', 'RENEWED') AND clock_timestamp() >= expires_at RETURNING hold_id::text
    `) as Array<{ hold_id: string }>;
    return rows.map((r) => r.hold_id);
  }

  private async transition(
    holdId: string,
    opts: { nextStatus: string; action: HoldAuditEntry["action"]; actor: string; detail: string; requireHuman: boolean; verifyS1ClaimId?: string; renewTtlMs?: number; setResolved?: boolean },
  ): Promise<PersistedHoldRecord> {
    return this.sql.begin(async (tx) => {
      const cur = (await tx`SELECT claim_id, status, audit_json, allowed_humans, created_at FROM provisional_holds WHERE hold_id = ${holdId}::uuid FOR UPDATE`) as Array<{
        claim_id: string; status: string; audit_json: unknown; allowed_humans: string[] | null; created_at: Date | string;
      }>;
      if (cur.length === 0) throw new Error(`HOLD_NOT_FOUND: ${holdId}`);
      if (opts.verifyS1ClaimId) {
        const s1Ok = (await tx`
          SELECT 1
          FROM s1_claims s1
          LEFT JOIN s1_claims h ON h.claim_id = ${cur[0]!.claim_id}
          WHERE s1.claim_id = ${opts.verifyS1ClaimId}
            AND s1.tier = 'S1_AUTHORITATIVE'::source_tier
            AND s1.state = 'FRESH'::trust_state
            AND s1.verified_at > ${cur[0]!.created_at}::timestamptz
            AND clock_timestamp() < s1.verified_at + make_interval(secs => s1.source_ttl_secs)
            AND clock_timestamp() < s1.watcher_heartbeat + make_interval(secs => s1.source_ttl_secs)
            AND (
              s1.claim_id = ${cur[0]!.claim_id}
              OR (
                h.claim_id IS NOT NULL
                AND s1.subject_id = h.subject_id
                AND s1.pinned_ref_sha = h.pinned_ref_sha
                AND s1.target_platform_abi = h.target_platform_abi
                AND s1.claim_scope = h.claim_scope
              )
            )
          FOR SHARE OF s1
        `) as Array<{ "?column?": number }>;
        if (s1Ok.length === 0) throw new Error(`S1_CLAIM_NOT_VERIFIED: ${opts.verifyS1ClaimId}`);
      }
      const allowlist = new Set((cur[0]!.allowed_humans ?? []).map((h) => h.trim()).filter(Boolean));
      const actor = opts.requireHuman ? assertAuthorizedHuman(opts.actor, allowlist) : opts.actor;
      if (cur[0]!.status === "RESOLVED_S1" || cur[0]!.status === "DISMISSED") throw new Error(`INVALID_TRANSITION_FROM_${cur[0]!.status}`);
      const nextAudit = [...parseAudit(cur[0]!.audit_json), { at_iso: new Date().toISOString(), action: opts.action, actor, detail: opts.detail }];
      const rows = (await (opts.renewTtlMs !== undefined
        ? tx`UPDATE provisional_holds SET status = ${opts.nextStatus}, expires_at = clock_timestamp() + make_interval(secs => ${opts.renewTtlMs / 1000}), audit_json = ${JSON.stringify(nextAudit)}::jsonb
             WHERE hold_id = ${holdId}::uuid RETURNING hold_id::text, claim_id, mode, status, (clock_timestamp() >= expires_at) AS is_expired, expires_at, resolved_by, resolved_at, audit_json`
        : tx`UPDATE provisional_holds SET status = ${opts.nextStatus}, resolved_by = ${actor}, resolved_at = clock_timestamp(), audit_json = ${JSON.stringify(nextAudit)}::jsonb
             WHERE hold_id = ${holdId}::uuid RETURNING hold_id::text, claim_id, mode, status, (clock_timestamp() >= expires_at) AS is_expired, expires_at, resolved_by, resolved_at, audit_json`)) as RawHoldRow[];
      return mapHoldRow(rows[0]!);
    });
  }

  async resolveS1(holdId: string, s1Ref: string): Promise<PersistedHoldRecord> {
    const ref = s1Ref.trim();
    if (!ref) throw new Error("S1_REF_REQUIRED");
    return this.transition(holdId, { nextStatus: "RESOLVED_S1", action: "RESOLVE_S1", actor: "S1", detail: ref, requireHuman: false, verifyS1ClaimId: ref, setResolved: true });
  }
  async renew(holdId: string, actor: string, ttlMs: number): Promise<PersistedHoldRecord> {
    if (!Number.isFinite(ttlMs) || !(ttlMs > 0) || ttlMs > MAX_TTL_MS) throw new Error("INVALID_TTL");
    return this.transition(holdId, { nextStatus: "ACTIVE", action: "RENEW", actor, detail: `ttl_ms=${ttlMs}`, requireHuman: true, renewTtlMs: ttlMs });
  }
  async dismiss(holdId: string, actor: string, reason: string): Promise<PersistedHoldRecord> {
    if (!reason.trim()) throw new Error("DISMISS_REASON_REQUIRED");
    return this.transition(holdId, { nextStatus: "DISMISSED", action: "DISMISS", actor, detail: reason.trim(), requireHuman: true, setResolved: true });
  }
}
