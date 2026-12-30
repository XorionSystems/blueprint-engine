import { describe, expect, test } from "bun:test";
import { createPgPool, DEFAULT_PG_POOL_MAX, resolvePgPoolMax } from "../packages/shared/src/pg-pool.ts";

describe("RT-W1-BP-01 BP_PG_POOL_MAX", () => {
  test("defaults to 4 when unset or blank", () => {
    expect(DEFAULT_PG_POOL_MAX).toBe(4);
    expect(resolvePgPoolMax(undefined, {})).toBe(4);
    expect(resolvePgPoolMax(undefined, { BP_PG_POOL_MAX: "  " })).toBe(4);
  });
  test("accepts integers in 1..32 from env", () => {
    expect(resolvePgPoolMax(undefined, { BP_PG_POOL_MAX: "1" })).toBe(1);
    expect(resolvePgPoolMax(undefined, { BP_PG_POOL_MAX: " 8 " })).toBe(8);
    expect(resolvePgPoolMax(undefined, { BP_PG_POOL_MAX: "32" })).toBe(32);
  });
  test("fails closed on invalid env values", () => {
    for (const v of ["0", "33", "-1", "4.5", "abc", "1e1", "0x4", "4abc", "999999999999"]) {
      expect(() => resolvePgPoolMax(undefined, { BP_PG_POOL_MAX: v })).toThrow(RangeError);
    }
  });
  test("explicit override wins over env and is validated", () => {
    expect(resolvePgPoolMax(2, { BP_PG_POOL_MAX: "16" })).toBe(2);
    expect(resolvePgPoolMax(2, { BP_PG_POOL_MAX: "garbage" })).toBe(2);
    for (const v of [0, 33, 2.5, Number.NaN, Infinity]) {
      expect(() => resolvePgPoolMax(v, {})).toThrow(RangeError);
    }
  });
  test("createPgPool wires max into Bun SQL without connecting", async () => {
    const sql = createPgPool("postgres://u:p@127.0.0.1:1/x", 3);
    expect((sql as unknown as { options: { max: number } }).options.max).toBe(3);
    await sql.close();
  });
});
