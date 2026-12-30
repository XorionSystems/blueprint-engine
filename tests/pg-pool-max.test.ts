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
  test("RT-W3-BP-01a: never echoes raw env value in the error message", () => {
    const secretish = [
      "postgres://admin:SuperSecret123@db.internal:5432/prod",
      "sk-live-abcdef0123456789",
      "x".repeat(10_000),
      "4 SECRET",
      "123456789012345678901234567890",
    ];
    for (const v of secretish) {
      let err: unknown;
      try {
        resolvePgPoolMax(undefined, { BP_PG_POOL_MAX: v });
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(RangeError);
      const msg = (err as RangeError).message;
      expect(msg).not.toContain(v);
      expect(msg).not.toContain(v.trim());
      expect(msg).toContain("(invalid value)");
      expect(msg).not.toContain("length");
      expect(msg).not.toContain(String(v.length));
      expect(msg.length).toBeLessThan(200);
    }
  });
  test("RT-W3-BP-01a: error message is identical regardless of value length", () => {
    const msgFor = (v: string) => {
      try {
        resolvePgPoolMax(undefined, { BP_PG_POOL_MAX: v });
      } catch (e) {
        return (e as Error).message;
      }
      throw new Error("expected throw");
    };
    expect(msgFor("x")).toBe(msgFor("y".repeat(4096)));
  });
  test("RT-W3-BP-01a: non-string env values throw RangeError, not TypeError", () => {
    for (const v of [8, 0, true, null, {}, ["4"], Symbol("s"), 4n]) {
      const env = { BP_PG_POOL_MAX: v } as unknown as Record<string, string | undefined>;
      let err: unknown;
      try {
        resolvePgPoolMax(undefined, env);
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(RangeError);
      expect((err as Error).message).toContain("(invalid value)");
    }
  });
  test("RT-W3-BP-01a: non-number runtime override is described by type, never echoed", () => {
    const leaked = "postgres://admin:SuperSecret123@db/x";
    expect(() => resolvePgPoolMax(leaked as unknown as number, {})).toThrow(RangeError);
    try {
      resolvePgPoolMax(leaked as unknown as number, {});
    } catch (e) {
      expect((e as Error).message).not.toContain(leaked);
      expect((e as Error).message).toContain("invalid string");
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
