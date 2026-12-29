/**
 * Shared canonicalization, cryptographic digest, locale-independent ordering,
 * and terminal/Unicode-Bidi control stripping (zero external dependencies).
 *
 * Implements RFC 8785 (JCS) deterministic JSON serialization:
 * - Object keys sorted by UTF-16 code-unit order (locale-independent)
 * - Undefined object properties omitted (matching JSON.stringify / RFC 8785)
 * - Non-finite numbers (NaN, +/-Infinity) fail closed by throwing
 * - -0 normalized to 0
 */
import { createHash } from "node:crypto";

/** Deterministic UTF-16 code-unit comparison (immune to LC_ALL / ICU locale drift). */
export function cmpCodeUnit(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function sha256Hex(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

/** RFC 8785 JCS canonical JSON serializer. Fails closed on NaN / Infinity. */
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
  if (Array.isArray(value)) {
    return `[${value.map((v) => (v === undefined ? "null" : canonicalJson(v))).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort(cmpCodeUnit);
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(",")}}`;
}

/**
 * Strips ANSI CSI/OSC/ESC terminal control sequences and Unicode Bidi / C0/C1 control
 * characters (CVE-2021-42574 Trojan Source: LRE/RLE/PDF/LRO/RLO/LRI/RLI/FSI/PDI/ALM/LRM/RLM).
 */
const ANSI_ESCAPE_RE = /\x1B(?:\][^\x07\x1B]*(?:\x07|\x1B\\)|\[[0-?]*[ -/]*[@-~]|[@-Z\\-_])/g;
const BIDI_AND_CONTROL_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g;

export function stripControlAndBidi(text: string): string {
  return text.replace(ANSI_ESCAPE_RE, "").replace(BIDI_AND_CONTROL_RE, "");
}

export function hasBidiOrControl(text: string): boolean {
  ANSI_ESCAPE_RE.lastIndex = 0;
  BIDI_AND_CONTROL_RE.lastIndex = 0;
  return ANSI_ESCAPE_RE.test(text) || BIDI_AND_CONTROL_RE.test(text);
}
