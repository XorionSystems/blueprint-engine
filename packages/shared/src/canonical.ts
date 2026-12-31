/**
 * Shared canonicalization, cryptographic digest, locale-independent ordering,
 * and terminal/Unicode-Bidi control stripping (zero external dependencies).
 *
 * Implements RFC 8785 (JCS) deterministic JSON serialization:
 * - Object keys sorted by UTF-16 code-unit order (locale-independent)
 * - Undefined / function / symbol object properties omitted (matching JSON.stringify / RFC 8785)
 * - Date serialized as ISO-8601 string; non-JSON Map/Set fail closed
 * - Non-finite numbers (NaN, +/-Infinity) fail closed by throwing
 * - -0 normalized to 0
 */
import { createHash } from "node:crypto";
import { scrubLiteral } from "./redact.ts";

/** Deterministic UTF-16 code-unit comparison (immune to LC_ALL / ICU locale drift). */
export function cmpCodeUnit(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function sha256Hex(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

function isOmittedJsonValue(v: unknown): boolean {
  return v === undefined || typeof v === "function" || typeof v === "symbol";
}

/** RFC 8785 JCS canonical JSON serializer. Fails closed on NaN / Infinity / Map / Set. */
export function canonicalJson(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error(`NON_FINITE_JCS_NUMBER: ${value}`);
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (typeof value !== "object") {
    const out = JSON.stringify(value);
    return out === undefined ? "null" : out;
  }
  if (value instanceof Date) {
    if (!Number.isFinite(value.getTime())) throw new Error("NON_FINITE_JCS_DATE");
    return JSON.stringify(value.toISOString());
  }
  if (value instanceof Map || value instanceof Set) {
    throw new Error(`UNSUPPORTED_JCS_TYPE: ${value.constructor.name}`);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => (isOmittedJsonValue(v) ? "null" : canonicalJson(v))).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => !isOmittedJsonValue(obj[k]))
    .sort(cmpCodeUnit);
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(",")}}`;
}

export { hasBidiOrControl, stripControlAndBidi } from "./redact.ts";

/** A6: sanitizer before persistence or `< 2 KB` MCP rendering; delegates to the single strong redactor (`redact.ts`). */
export function sanitizeUntrustedText(text: string, opts: { redactPii?: boolean; maxBytes?: number } = {}): { text: string; redacted: boolean } {
  // No implicit clipping of persisted text: only an explicit caller-provided bound truncates.
  const r = scrubLiteral(text, { pii: opts.redactPii !== false, maxChars: opts.maxBytes ?? Number.POSITIVE_INFINITY });
  return { text: r.value, redacted: r.value !== text };
}

/** B1: Expands camelCase, ACRONYMWord, snake_case, and C++/path separators for identifier-safe FTS. */
export function splitIdentifierTokens(text: string): string {
  const split = text
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .replace(/[_:./\\#-]+/g, " ")
    .trim();
  return split ? `${text} ${split}` : text;
}
