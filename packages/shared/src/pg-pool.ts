import { SQL } from "bun";

/** Default per-instance PG16 pool size (RT-W1-BP-01). Bun's own default is 10 per `new SQL()`. */
export const DEFAULT_PG_POOL_MAX = 4;
export const PG_POOL_MAX_MIN = 1;
export const PG_POOL_MAX_MAX = 32;

/**
 * Resolve the pool size: explicit `override` wins, else `BP_PG_POOL_MAX`, else 4.
 * Fails closed (throws) on any non-integer or out-of-range (1..32) value; never silently clamps.
 * Error messages never echo the raw env string or its length (RT-W3-BP-01a): a misconfigured value may be a secret.
 */
export function resolvePgPoolMax(override?: number, env: Record<string, string | undefined> = process.env): number {
  if (override !== undefined) return validate(override, "poolMax");
  const raw: unknown = env.BP_PG_POOL_MAX;
  if (raw === undefined) return DEFAULT_PG_POOL_MAX;
  // Non-string values (custom `env` objects) fail closed as RangeError, never TypeError from .trim().
  const trimmed = typeof raw === "string" ? raw.trim() : undefined;
  if (trimmed === "") return DEFAULT_PG_POOL_MAX;
  const n = trimmed !== undefined && /^\d+$/.test(trimmed) ? Number(trimmed) : Number.NaN;
  if (!inRange(n)) {
    // Neither the value nor its length is echoed (RT-W3-BP-01a follow-up): length can fingerprint a secret.
    throw new RangeError(`BP_PG_POOL_MAX must be an integer in ${PG_POOL_MAX_MIN}..${PG_POOL_MAX_MAX} (invalid value)`);
  }
  return n;
}

function inRange(n: unknown): n is number {
  return typeof n === "number" && Number.isInteger(n) && n >= PG_POOL_MAX_MIN && n <= PG_POOL_MAX_MAX;
}

function validate(n: unknown, name: string): number {
  if (!inRange(n)) {
    // Only JS numbers are echoed; anything else (e.g. a string smuggled past the type) is described by type only.
    const got = typeof n === "number" ? String(n) : `invalid ${typeof n}`;
    throw new RangeError(`${name} must be an integer in ${PG_POOL_MAX_MIN}..${PG_POOL_MAX_MAX}, got ${got}`);
  }
  return n;
}

/** Bounded-pool replacement for `new SQL(url)`. */
export function createPgPool(connectionUrl: string, poolMax?: number): SQL {
  return new SQL({ url: connectionUrl, max: resolvePgPoolMax(poolMax) });
}
