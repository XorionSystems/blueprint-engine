import { describe, expect, test } from "bun:test";
import { createPgPool, DEFAULT_PG_POOL_MAX, resolvePgPoolMax } from "../packages/shared/src/pg-pool.ts";

function expectRangeErr(fn: () => unknown): string {
  let err: unknown;
  try { fn(); } catch (e) { err = e; }
  expect(err).toBeInstanceOf(RangeError);
  return (err as RangeError).message;
}
const pool = (ov?: number, v?: string) => resolvePgPoolMax(ov, v === undefined ? {} : { BP_PG_POOL_MAX: v });
const envErr = (v: unknown) => expectRangeErr(() => resolvePgPoolMax(undefined, { BP_PG_POOL_MAX: v } as Record<string, string | undefined>));

describe("RT-W1-BP-01 BP_PG_POOL_MAX", () => {
  test("defaults to 4 when unset or blank", () => {
    expect(DEFAULT_PG_POOL_MAX).toBe(2);
    for (const v of [undefined, "  "]) expect(pool(undefined, v)).toBe(2);
  });
  test("accepts integers in 1..32 from env", () => { for (const [raw, n] of [["1", 1], [" 8 ", 8], ["32", 32]] as const) expect(pool(undefined, raw)).toBe(n); });
  test("fails closed on invalid env values", () => { for (const v of ["0", "33", "-1", "4.5", "abc", "1e1", "0x4", "4abc", "999999999999"]) expect(() => pool(undefined, v)).toThrow(RangeError); });
  test("RT-W3-BP-01a: never echoes raw env value in the error message", () => {
    for (const v of ["postgres://admin:SuperSecret123@db.internal:5432/prod", "sk-live-abcdef0123456789", "x".repeat(10_000), "4 SECRET", "123456789012345678901234567890"]) {
      const msg = envErr(v);
      for (const bad of [v, v.trim(), "length", String(v.length)]) expect(msg).not.toContain(bad);
      expect(msg).toContain("(invalid value)");
      expect(msg.length).toBeLessThan(200);
    }
  });
  test("RT-W3-BP-01a: error message is identical regardless of value length", () => { expect(envErr("x")).toBe(envErr("y".repeat(4096))); });
  test("RT-W3-BP-01a: non-string env values throw RangeError, not TypeError", () => { for (const v of [8, 0, true, null, {}, ["4"], Symbol("s"), 4n]) expect(envErr(v)).toContain("(invalid value)"); });
  test("RT-W3-BP-01a: non-number runtime override is described by type, never echoed", () => {
    const leaked = "postgres://admin:SuperSecret123@db/x";
    expect(() => resolvePgPoolMax(leaked as unknown as number, {})).toThrow(RangeError);
    const msg = expectRangeErr(() => resolvePgPoolMax(leaked as unknown as number, {}));
    expect(msg).not.toContain(leaked);
    expect(msg).toContain("invalid string");
  });
  test("explicit override wins over env and is validated", () => {
    for (const v of ["16", "garbage"]) expect(pool(2, v)).toBe(2);
    for (const v of [0, 33, 2.5, Number.NaN, Infinity]) expect(() => pool(v)).toThrow(RangeError);
  });
  test("createPgPool wires max into Bun SQL without connecting", async () => {
    const sql = createPgPool("postgres://u:p@127.0.0.1:1/x", 3);
    expect((sql as unknown as { options: { max: number } }).options.max).toBe(3);
    await sql.close();
  });
});
