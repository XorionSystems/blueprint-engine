import { SQL } from "bun";

/** Default per-instance PG16 pool size (RT-W1-BP-01). Bun's own default is 10 per `new SQL()`. */
export const DEFAULT_PG_POOL_MAX = 4;
export const PG_POOL_MAX_MIN = 1;
export const PG_POOL_MAX_MAX = 32;

/**
 * Resolve the pool size: explicit `override` wins, else `BP_PG_POOL_MAX`, else 4.
 * Fails closed (throws) on any non-integer or out-of-range (1..32) value; never silently clamps.
 * Error messages never echo the raw env string (RT-W3-BP-01a): a misconfigured value may be a secret.
 */
export function resolvePgPoolMax(override?: number, env: Record<string, string | undefined> = process.env): number {
  if (override !== undefined) return validate(override, "poolMax");
  const raw = env.BP_PG_POOL_MAX;
  if (raw === undefined || raw.trim() === "") return DEFAULT_PG_POOL_MAX;
  const trimmed = raw.trim();
  const n = /^\d+$/.test(trimmed) ? Number(trimmed) : Number.NaN;
  if (!inRange(n)) {
    throw new RangeError(
      `BP_PG_POOL_MAX must be an integer in ${PG_POOL_MAX_MIN}..${PG_POOL_MAX_MAX} (invalid value of length ${raw.length})`,
    );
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
