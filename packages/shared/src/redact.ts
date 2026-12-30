/**
 * Linear-time secret / PII / prompt-injection redactor for untrusted trace labels.
 * Every pattern is literal-anchored, length-bounded, or consumes what it scans (no quadratic rescans).
 */
import { stripControlAndBidi } from "./canonical.ts";

export const MAX_SCRUB_CHARS = 16 * 1024;

const PATTERNS: ReadonlyArray<RegExp> = [
  /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----|$)/g,
  /\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=%-]{6,}/gi,
  /(?<![A-Za-z0-9])["']?(?:api[_-]?key|private[_-]?key|password|passwd|secret|token|authorization)["']?\s*[:=]\s*(?:"(?:\\.|[^"\\\n])*"?|'(?:\\.|[^'\\\n])*'?|[^\s,;'"}\]]+)/gi,
  /(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)/g, // SSN
  /(?<!\d)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}(?!\d)/g, // phone
  /(?<!\d)\d(?:[ -]*\d){12,18}(?!\d)/g, // PAN, incl. 15-digit Amex
  /<\/?(?:tool_call|tool_use|tool_result|function_calls?|system)>|<\|(?:im_start|im_end|system|endoftext|assistant|user)\|>|\[\/?INST\]|<<\/?SYS>>/gi,
];
const RUN_RE = /[A-Za-z0-9._+@-]+/g;
const TOKEN_RE = /(?<![A-Za-z0-9])(?:(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{8}|sk-(?:proj|ant|live|test)-[\w-]{8}|gh[pousr]_[A-Za-z0-9]{16}|github_pat_\w{20}|(?:AKIA|ASIA)[0-9A-Z]{16}|re_\w{16}|xox[baprs]-[A-Za-z0-9-]{10}|AIza[\w-]{35}|bp_(?:tok|git|mcp|ci|live|test)_[\w-]{8})|eyJ[\w-]{6,1024}\.[\w-]{6}/i; // JWTs need no left boundary
const EMAIL_RE = /[A-Za-z0-9._+-]@[A-Za-z0-9.-]*\.[A-Za-z]{2}/;
const INJECT_RE = /\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above)\s+instructions\b|\bsystem\s+prompt\s+override\b/gi;
// Cyrillic / Greek look-alikes, folded 1:1 so match offsets stay valid against the original text.
const LOOKALIKE = "а:a е:e о:o р:p с:c у:y х:x і:i ѕ:s ј:j ԁ:d ո:n г:r ο:o α:a ι:i ν:v ρ:p ε:e";
const CONFUSABLES = new Map(LOOKALIKE.split(" ").map((p) => p.split(":") as [string, string]));
const fold = (s: string) =>
  s.replace(/[^\x00-\x7F]/g, (c) => {
    const code = c.charCodeAt(0);
    return CONFUSABLES.get(c.toLowerCase()) ?? (code >= 0xff01 && code <= 0xff5e ? String.fromCharCode(code - 0xfee0) : c);
  });

/** Bounds regex input; drops the trailing partial token so a cut secret cannot survive as a fragment. */
export function clipUntrusted(raw: string): string {
  if (raw.length <= MAX_SCRUB_CHARS) return raw;
  let end = MAX_SCRUB_CHARS;
  while (end > 0 && !/[\s"',;/]/.test(raw[end - 1]!)) end--;
  return `${raw.slice(0, end)}[TRUNCATED]`;
}

export function scrubLiteral(raw: string): { value: string; scrubbed: number } {
  const clean = stripControlAndBidi(clipUntrusted(raw)).replace(/\u00AD/g, "");
  let count = 0;
  const hit = () => (count++, "[REDACTED]");
  // Match against the percent-decoded view (%20, %40, %5F); return it only when something was redacted.
  let out = clean.replace(/%([2-7][0-9A-Fa-f])/g, (_m, h: string) => String.fromCharCode(Number.parseInt(h, 16)));
  out = out.replace(/:\/\/[^/\s]+@/g, () => `://${hit()}@`); // URL userinfo, greedy to the last `@`
  for (const re of PATTERNS) out = out.replace(re, hit);
  out = out.replace(RUN_RE, (run) => {
    if (run.includes("@") && EMAIL_RE.test(run)) return hit();
    const m = TOKEN_RE.exec(run);
    return m ? run.slice(0, m.index) + hit() : run;
  });
  let kept = "", cursor = 0;
  for (const m of fold(out).matchAll(INJECT_RE)) {
    kept += out.slice(cursor, m.index) + hit();
    cursor = m.index + m[0].length;
  }
  return count ? { value: kept + out.slice(cursor), scrubbed: count } : { value: clean, scrubbed: 0 };
}
