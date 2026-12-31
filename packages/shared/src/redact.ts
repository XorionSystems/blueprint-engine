/**
 * Linear-time secret / PII / prompt-injection redactor for untrusted trace labels.
 * Every pattern is literal-anchored, length-bounded, or consumes what it scans (no quadratic rescans).
 */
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


export const MAX_SCRUB_CHARS = 16 * 1024;

const SECRET_PATTERNS: ReadonlyArray<RegExp> = [
  /-----BEGIN ([A-Z0-9 -]{0,40})PRIVATE KEY( BLOCK)?-----[\s\S]*?(?:-----END \1PRIVATE KEY\2-----|$)/g,
  /(?<![A-Za-z0-9])["']?authorization["']?\s*[:=]\s*(?:"(?:\\.|[^"\\\n])*"?|'(?:\\.|[^'\\\n])*'?|(?:[A-Za-z][A-Za-z0-9_-]{0,20}[ \t]+)?(?:[A-Za-z_]{1,16}\s*=\s*)?(?:"(?:\\.|[^"\\\n])*"?|'(?:\\.|[^'\\\n])*'?|[^\s,;'"}\]]+))/gi,
  /\bBearer\s+(?=[A-Za-z0-9._~+/=%-]{0,127}[0-9_~+/=%]|[A-Za-z0-9._~+/=%-]{40})[A-Za-z0-9._~+/=%-]{6,}/gi,
  /\bBasic\s+(?=[A-Za-z0-9+/]{0,127}[A-Z0-9])[A-Za-z0-9+/]{8,}={0,2}/g,
  /(?<![A-Za-z0-9])["']?(?:set-)?cookie["']?\s*[:=]\s*(?:"(?:\\.|[^"\\\n])*"?|'(?:\\.|[^'\\\n])*'?|[^\r\n]*)/gi,
  /<\/?(?:tool_call|tool_use|tool_result|function_calls?|system)>|<\|(?:im_start|im_end|system|endoftext|assistant|user)\|>|\[\/?INST\]|<<\/?SYS>>/gi,
];
// name[:=]value; values that are type annotations or call expressions (`password: string`, `token = getToken()`) are code, not secrets.
const KV_RE = /["']?(?:api[_-]?key|private[_-]?key|password|passwd|secret(?:[_-]access)?(?:[_-]key)?|token)["']?\s*[:=]\s*("(?:\\.|[^"\\\n])*"?|'(?:\\.|[^'\\\n])*'?|[^\s,;'"}\]]+)/gi;
const BENIGN_KV_VALUE = /^(?:(?:string|number|boolean|any|unknown|null|undefined|true|false|void|never|object|bigint|symbol|Buffer|Uint8Array|Record<.*|Array<.*|Promise<.*)(?:\[\])*[|&>]*|[A-Za-z_$][\w$.]*\(.*)$/;
const PII_PATTERNS: ReadonlyArray<RegExp> = [
  /(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)/g, // SSN (runs after RUN_RE so tokens are already redacted whole)
  /(?<!\d)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}(?!\d)/g, // phone
  /(?<!\d)\d(?:[ -]*\d){12,18}(?!\d)/g, // PAN, incl. 15-digit Amex
];
const RUN_RE = /[A-Za-z0-9._+@-]+/g;
const TOKEN_RE = /(?<![A-Za-z0-9])(?:(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{8}|sk-(?:proj|ant|live|test)-[\w-]{8}|gh[pousr]_[A-Za-z0-9]{16}|github_pat_\w{20}|(?:AKIA|ASIA)[0-9A-Z]{16}|re_(?=\w{0,40}\d)\w{16}|xox[baprs]-[A-Za-z0-9-]{10}|AIza[\w-]{35}|bp_(?:tok|git|mcp|ci|live|test)_(?:(?=[A-Za-z0-9-]{0,63}[A-Z0-9])[A-Za-z0-9-]{8}|(?=[a-z_-]{0,7}[A-Z0-9])[\w-]{8}|[a-z0-9-]{16}))|eyJ[\w-]{6,1024}\.[\w-]{6}/;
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
  while (end > 0 && !/[\s"',;]/.test(raw[end - 1]!)) end--;
  return `${raw.slice(0, end)}[TRUNCATED]`;
}

export function scrubLiteral(raw: string, opts: { pii?: boolean } = {}): { value: string; scrubbed: number; truncated: number } {
  const clipped = clipUntrusted(raw), truncated = Number(clipped !== raw);
  const clean = stripControlAndBidi(clipped).replace(/\u00AD/g, "");
  let count = 0;
  const hit = () => (count++, "[REDACTED]");
  const pct = (s: string) => s.replace(/%([2-6][0-9A-Fa-f]|7[0-9A-Ea-e])/g, (_m, h: string) => String.fromCharCode(Number.parseInt(h, 16)));
  const scrubUserinfo = (s: string) => s.replace(/:\/\/(?!\[REDACTED\]@)[^/\s]+@/g, () => `://${hit()}@`);
  let out = scrubUserinfo(pct(pct(scrubUserinfo(clean)))); // redact %2F passwords before decode, and %3A%2F%2F after 2-pass decode
  for (const re of SECRET_PATTERNS) out = out.replace(re, hit);
  out = out.replace(KV_RE, (m, v: string) => (BENIGN_KV_VALUE.test(v) ? m : hit()));
  out = out.replace(RUN_RE, (run) => {
    if (opts.pii !== false && run.includes("@") && EMAIL_RE.test(run)) return hit();
    const m = TOKEN_RE.exec(run);
    return m ? run.slice(0, m.index) + hit() : run;
  });
  if (opts.pii !== false) for (const re of PII_PATTERNS) out = out.replace(re, hit);
  let kept = "", cursor = 0;
  for (const m of fold(out).matchAll(INJECT_RE)) {
    kept += out.slice(cursor, m.index) + hit();
    cursor = m.index + m[0].length;
  }
  return count ? { value: kept + out.slice(cursor), scrubbed: count, truncated } : { value: clean, scrubbed: 0, truncated };
}
