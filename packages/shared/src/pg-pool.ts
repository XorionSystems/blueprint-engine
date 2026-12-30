import { SQL } from "bun";

/** Default per-instance PG16 pool size (RT-W1-BP-01). Bun's own default is 10 per `new SQL()`. */
export const DEFAULT_PG_POOL_MAX = 4;
export const PG_POOL_MAX_MIN = 1;
export const PG_POOL_MAX_MAX = 32;

/**
 * Resolve the pool size: explicit `override` wins, else `BP_PG_POOL_MAX`, else 4.
 * Fails closed (throws) on any non-integer or out-of-range (1..32) value; never silently clamps.
 */
export function resolvePgPoolMax(override?: number, env: Record<string, string | undefined> = process.env): number {
  if (override !== undefined) return validate(override, "poolMax");
  const raw = env.BP_PG_POOL_MAX;
  if (raw === undefined || raw.trim() === "") return DEFAULT_PG_POOL_MAX;
  if (!/^\d+$/.test(raw.trim())) {
    throw new RangeError(`BP_PG_POOL_MAX must be an integer in ${PG_POOL_MAX_MIN}..${PG_POOL_MAX_MAX}, got ${JSON.stringify(raw)}`);
  }
  return validate(Number(raw.trim()), "BP_PG_POOL_MAX");
}

function validate(n: number, name: string): number {
  if (!Number.isInteger(n) || n < PG_POOL_MAX_MIN || n > PG_POOL_MAX_MAX) {
    throw new RangeError(`${name} must be an integer in ${PG_POOL_MAX_MIN}..${PG_POOL_MAX_MAX}, got ${String(n)}`);
  }
  return n;
}

/** Bounded-pool replacement for `new SQL(url)`. */
export function createPgPool(connectionUrl: string, poolMax?: number): SQL {
  return new SQL({ url: connectionUrl, max: resolvePgPoolMax(poolMax) });
}
