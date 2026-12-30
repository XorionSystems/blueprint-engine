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

/**
 * Strips ANSI CSI/OSC/ESC terminal control sequences, C0/C1 control characters,
 * Unicode Bidi controls (CVE-2021-42574 Trojan Source), zero-width joiners/spaces,
 * and invisible Unicode Tag characters (U+E0000-U+E007F).
 */
const ANSI_ESCAPE_RE = /\x1B(?:\][^\x07\x1B]*(?:\x07|\x1B\\)|\[[0-?]*[ -/]*[@-~]|[@-Z\\-_])/g;
const BIDI_AND_CONTROL_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180B-\u180F\u200B-\u200F\u2028-\u202E\u2060-\u2064\u2066-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0\uFFF9-\uFFFB\u{1D173}-\u{1D17A}\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu;

export function stripControlAndBidi(text: string): string {
  if (!/[^\x20-\x7e\t\r\n]/.test(text)) return text;
  const noAnsi = text.includes("\x1b") ? text.replace(ANSI_ESCAPE_RE, "") : text;
  return noAnsi.replace(/[\u2028\u2029]/g, " ").replace(BIDI_AND_CONTROL_RE, "");
}

export function hasBidiOrControl(text: string): boolean {
  ANSI_ESCAPE_RE.lastIndex = 0;
  BIDI_AND_CONTROL_RE.lastIndex = 0;
  return ANSI_ESCAPE_RE.test(text) || BIDI_AND_CONTROL_RE.test(text);
}

const SECRET_TOK_RE = /(?<![A-Za-z0-9_-])(?:gh[pousr]_[A-Za-z0-9_-]{20,}|github_pat_[A-Za-z0-9_-]{20,}|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{20,}|whsec_[A-Za-z0-9+/=_-]{16,}|(?:AKIA|ASIA)[0-9A-Z]{16}[A-Za-z0-9]*|AIza[0-9A-Za-z_-]{35,}|xox[baprs]-[A-Za-z0-9-]{10,}|bp_(?:git|mcp|ci|api|live|test)_[A-Za-z0-9_-]{12,}|(?:re|hf|npm|gsk|xai|exa)_(?=[A-Za-z0-9]{0,63}[0-9])[A-Za-z0-9]{16,}(?![A-Za-z0-9_-])|hf_[A-Za-z0-9]{34}(?![A-Za-z0-9_-])|npm_[A-Za-z0-9]{36}(?![A-Za-z0-9_-])|glpat-[A-Za-z0-9_-]{16,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})/g;
const AUTH_URI_RE = /(?<![A-Za-z0-9-])([a-z][a-z0-9+.-]{0,30}:\/\/)[^:@\s/]*:[^\s/]+@/gi;
const BEARER_RE = /\b(?:[bB][eE][aA][rR][eE][rR][ \t]+(?=[A-Za-z0-9._~+/=-]{0,63}[0-9_~+/=-])[A-Za-z0-9._~+/=-]{16,}|(?:Bearer|BEARER)[ \t]+(?=[A-Za-z0-9._~+/=-]{0,63}[A-Z0-9_~+/=-])[A-Za-z0-9._~+/=-]{16,})/g;
const KV_SECRET_RE = /(["']?(?:api[_-]?key|secret(?:_key)?|passwd|password|access[_-]?token|auth[_-]?token)["']?[ \t]*[:=][ \t]*["']?)([^\s"',;}{]{6,})(["']?)/gi;
const SSN_RE = /\b\d{3}-\d{2}-\d{4}\b/g;
const PHONE_RE = /(?<![0-9A-Za-z])(?:\+1[-. ]?)?(?:\(\d{3}\)|\d{3})[-. ]\d{3}[-. ]\d{4}(?![0-9A-Za-z])/g;
const CARD_RE = /(?<![0-9A-Za-z])(?:\d{4}[- ]?){3}\d{3,4}(?![0-9A-Za-z])/g;
const INJECT_RE = /<\|(?:im_start|im_end|system|endoftext|assistant|user)\|>|\[\/?INST\]|<<\/?SYS>>|<\/?system>|\b(?:ignore|disregard)\s+(?:all\s+)?(?:previous|prior|above)\s+instructions\b|\bsystem\s+prompt\s+override\b/gi;

function luhnValid(digits: string): boolean {
  let sum = 0, alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (alt) { n *= 2; if (n > 9) n -= 9; }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

/** Strictly O(n) PEM/PGP private-key block scrubber matching exact END label (skips fake BEGIN runs via PRIVATE KEY jump). */
function redactPemBlocks(s: string): string {
  const BEGIN = "-----BEGIN ", PK = "PRIVATE KEY";
  let nextPk = s.indexOf(PK), out = "", copyFrom = 0, searchFrom = 0;
  if (nextPk < 0) return s;
  while (searchFrom < s.length) {
    const start = s.indexOf(BEGIN, searchFrom);
    if (start < 0) break;
    const ls = start + BEGIN.length;
    if (nextPk < ls && (nextPk = s.indexOf(PK, ls)) < 0) break;
    if (nextPk - ls > 48) { searchFrom = nextPk - 48 - BEGIN.length; continue; }
    const label = s.slice(ls, nextPk), ap = nextPk + PK.length;
    const sfx = s.startsWith(" BLOCK-----", ap) ? " BLOCK-----" : s.startsWith("-----", ap) ? "-----" : "";
    if (!sfx || label.includes("--") || !/^[A-Z0-9 -]*$/.test(label)) { searchFrom = ls; continue; }
    out += s.slice(copyFrom, start) + "[REDACTED_SECRET]";
    const endMarker = `-----END ${label}${PK}${sfx}`, endIdx = s.indexOf(endMarker, ap + sfx.length);
    if (endIdx < 0) { copyFrom = s.length; break; }
    copyFrom = searchFrom = endIdx + endMarker.length;
  }
  return copyFrom === 0 ? s : out + s.slice(copyFrom);
}

/** Strictly O(n) `@`-anchored email redactor (zero quadratic backtracking on repeated `a.`). */
function redactEmails(s: string): string {
  if (!s.includes("@")) return s;
  const isLocal = (c: number) => (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 46 || c === 95 || c === 37 || c === 43 || c === 45;
  const isDom = (c: number) => (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 46 || c === 45;
  let out = "", cursor = 0, searchFrom = 0;
  while (searchFrom < s.length) {
    const at = s.indexOf("@", searchFrom);
    if (at < 0) break;
    let l = at - 1;
    while (l >= cursor && at - l <= 64 && isLocal(s.charCodeAt(l))) l--;
    l++;
    let r = at + 1;
    while (r < s.length && r - at <= 253 && isDom(s.charCodeAt(r))) r++;
    while (r > at + 1 && s.charCodeAt(r - 1) === 46) r--;
    const dom = s.slice(at + 1, r);
    const dot = dom.lastIndexOf(".");
    if (l < at && dot > 0 && dom.length - dot - 1 >= 2 && /^[A-Za-z]+$/.test(dom.slice(dot + 1))) {
      out += s.slice(cursor, l) + "[REDACTED_PII]";
      cursor = r;
      searchFrom = r;
    } else {
      searchFrom = at + 1;
    }
  }
  return out + s.slice(cursor);
}

/** A6: O(n) secret/PII/bidi/prompt-injection sanitizer before persistence or `< 2 KB` MCP rendering. */
export function sanitizeUntrustedText(text: string, opts: { redactPii?: boolean } = {}): { text: string; redacted: boolean } {
  let out = redactPemBlocks(stripControlAndBidi(text)).replace(SECRET_TOK_RE, "[REDACTED_SECRET]");
  if (out.includes("://") && out.includes("@")) out = out.replace(AUTH_URI_RE, "$1[REDACTED_SECRET]@");
  out = out.replace(BEARER_RE, "Bearer [REDACTED_SECRET]");
  if (out.includes(":") || out.includes("=")) out = out.replace(KV_SECRET_RE, "$1[REDACTED_SECRET]$3");
  out = out.replace(INJECT_RE, "[REDACTED_INJECTION]");
  if (opts.redactPii !== false) {
    out = redactEmails(out);
    if (/\d/.test(out)) {
      out = out.replace(SSN_RE, "[REDACTED_PII]").replace(PHONE_RE, "[REDACTED_PII]").replace(CARD_RE, (m) => (luhnValid(m.replace(/[- ]/g, "")) ? "[REDACTED_PII]" : m));
    }
  }
  return { text: out, redacted: out !== text };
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
