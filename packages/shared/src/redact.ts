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

type Kind = "SECRET" | "PII" | "INJECTION";
const SECRET_PATTERNS: ReadonlyArray<readonly [RegExp, Kind]> = [
  [/-----BEGIN ([A-Z0-9 -]{0,40})PRIVATE KEY( BLOCK)?-----[\s\S]*?(?:-----END \1PRIVATE KEY\2-----|$)/g, "SECRET"],
  // Capitalised Bearer/BEARER: any >=16-char token; other cases need a digit/symbol (keeps prose like "bearer responsibilities" intact).
  [/(?<![A-Za-z0-9])["']?authorization["']?\s*[:=]\s*(?:"(?:\\.|[^"\\\n])*"?|'(?:\\.|[^'\\\n])*'?|(?:[A-Za-z][A-Za-z0-9_-]{0,20}[ \t]+)?(?:[A-Za-z_]{1,16}\s*=\s*)?(?:"(?:\\.|[^"\\\n])*"?|'(?:\\.|[^'\\\n])*'?|[^\s,;'"}\]]+))/gi, "SECRET"],
  [/\b(?:Bearer|BEARER)[ \t]+[A-Za-z0-9._~+/=%-]{16,}|\b[Bb][Ee][Aa][Rr][Ee][Rr][ \t]+(?=[A-Za-z0-9._~+/=%-]{0,127}[0-9_~+/=%])[A-Za-z0-9._~+/=%-]{6,}/g, "SECRET"],
  [/\b(?:[Bb]asic|BASIC)[ \t]+(?=[A-Za-z0-9+/]*(?:[0-9+/=]|[a-z][A-Z]))[A-Za-z0-9+/]{8,}={0,2}(?![A-Za-z0-9+/=])/g, "SECRET"],
  [/(?<![A-Za-z0-9])["']?(?:set-)?cookie["']?\s*[:=]\s*(?:"(?:\\.|[^"\\\n])*"?|'(?:\\.|[^'\\\n])*'?|[^\r\n]*)/gi, "SECRET"],
  // Bare provider prefixes: no `key=` needed. Digit lookahead keeps identifiers like hf_AutoModelForCausalLM / npm_config_registry_url intact.
  [/(?<![A-Za-z0-9_-])(?:sk-[A-Za-z0-9_-]{20,}|whsec_[A-Za-z0-9+/=_-]{16,}|glpat-[A-Za-z0-9_-]{16,}|xai-[A-Za-z0-9_-]{16,}|bp_(?:api|tok|git|mcp|ci|live|test)_[A-Za-z0-9_-]{12,}|(?:hf|npm|gsk|xai|exa)_(?=[\w-]{0,63}\d)[\w-]{16,}|hf_[A-Za-z0-9]{34}(?![A-Za-z0-9_-])|npm_[A-Za-z0-9]{36}(?![A-Za-z0-9_-]))/g, "SECRET"],
  [/<\/?(?:tool_call|tool_use|tool_result|function_calls?|system)>|<\|(?:im_start|im_end|system|endoftext|assistant|user)\|>|\[\/?INST\]|<<\/?SYS>>/gi, "INJECTION"],
];
// name[:=]value; explicit type annotations (`password: string`, `apiKey?: number`) and clean identifier calls (`getToken()`, `validateKey(x)`) are code, not secrets.
const KV_RE = /["']?(?:api[_-]?key|private[_-]?key|password|passwd|secret(?:[_-]access)?(?:[_-]key)?|token)["']?\??\s*([:=])\s*("(?:\\.|[^"\\\n])*"?|'(?:\\.|[^'\\\n])*'?|[^\s,;'"}\]]+)/gi;
const TYPE_ANNOTATION = /^(?:string|number|boolean|any|unknown|null|undefined|true|false|void|never|object|bigint|symbol|Buffer|Uint8Array|Record<[A-Za-z_<>[\]]*|Array<[A-Za-z_<>[\]]*|Promise<[A-Za-z_<>[\]]*)(?:\[\])*[|&>]*$/;
const CLEAN_CALL = /^[A-Za-z_$][A-Za-z_$.]*\([A-Za-z_$.]*\)$/;
const isBenignKv = (sep: string, v: string) => (sep === ":" && TYPE_ANNOTATION.test(v)) || CLEAN_CALL.test(v);
const luhnValid = (digits: string) => {
  let sum = 0, alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (alt && (n *= 2) > 9) n -= 9;
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
};
const PII_PATTERNS: ReadonlyArray<readonly [RegExp, ((m: string) => boolean) | undefined]> = [
  [/(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)/g, undefined], // SSN
  // phone: separators or an explicit +1 required, so bare 10-digit values (Unix timestamps) survive
  [/(?<![\d+])(?:\+?1[-.\s]?)?(?:\(\d{3}\)[-.\s]?|\d{3}[-.\s])\d{3}[-.\s]?\d{4}(?!\d)|(?<![\d+])\+1\d{10}(?!\d)/g, undefined],
  [/(?<!\d)\d(?:[ -]*\d){12,18}(?!\d)/g, (m) => luhnValid(m.replace(/\D/g, ""))], // PAN, Luhn-validated
];
const RUN_RE = /[A-Za-z0-9._+@-]+/g;
const TOKEN_RE = /(?<![A-Za-z0-9])(?:(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{8}|sk-(?:proj|ant|live|test)-[\w-]{8}|gh[pousr]_[A-Za-z0-9]{16}|github_pat_\w{20}|(?:AKIA|ASIA)[0-9A-Z]{16}|re_(?=\w{0,40}\d)\w{16}|xox[baprs]-[A-Za-z0-9-]{10}|AIza[\w-]{35}|bp_(?:tok|git|mcp|ci|api|live|test)_(?:(?=[A-Za-z0-9-]{0,63}[A-Z0-9])[A-Za-z0-9-]{8}|(?=[a-z_-]{0,7}[A-Z0-9])[\w-]{8}|[a-z0-9-]{16}))|eyJ[\w-]{6,1024}\.[\w-]{6}/;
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
export function clipUntrusted(raw: string, max = MAX_SCRUB_CHARS): string {
  if (raw.length <= max) return raw;
  let end = max;
  while (end > 0 && !/[\s"',;]/.test(raw[end - 1]!)) end--;
  return `${raw.slice(0, end)}[TRUNCATED]`;
}

export function scrubLiteral(raw: string, opts: { pii?: boolean; maxChars?: number } = {}): { value: string; scrubbed: number; truncated: number } {
  const max = opts.maxChars ?? MAX_SCRUB_CHARS;
  const clipped = raw.length > max ? clipUntrusted(raw, max) : raw, truncated = Number(clipped !== raw);
  const clean = stripControlAndBidi(clipped).replace(/\u00AD/g, "");
  let count = 0;
  const hit = (kind: Kind = "SECRET") => (count++, `[REDACTED_${kind}]`);
  const pct = (s: string) => s.replace(/%([2-6][0-9A-Fa-f]|7[0-9A-Ea-e])/g, (_m, h: string) => String.fromCharCode(Number.parseInt(h, 16)));
  const scrubUserinfo = (s: string) => s.replace(/:\/\/(?!\[REDACTED_SECRET\]@)[^/\s]+@/g, () => `://${hit()}@`);
  let out = scrubUserinfo(pct(pct(scrubUserinfo(clean)))); // redact %2F passwords before decode, and %3A%2F%2F after 2-pass decode
  for (const [re, kind] of SECRET_PATTERNS) out = out.replace(re, (m) => (kind === "SECRET" && /^bearer/i.test(m) ? `${m.slice(0, 6)} ${hit()}` : hit(kind)));
  out = out.replace(KV_RE, (m, sep: string, v: string) => (isBenignKv(sep, v) ? m : hit()));
  out = out.replace(RUN_RE, (run) => {
    if (opts.pii !== false && run.includes("@") && EMAIL_RE.test(run)) return hit("PII");
    const m = TOKEN_RE.exec(run);
    return m ? run.slice(0, m.index) + hit() : run;
  });
  if (opts.pii !== false) for (const [re, ok] of PII_PATTERNS) out = out.replace(re, (m) => (!ok || ok(m) ? hit("PII") : m));
  let kept = "", cursor = 0;
  for (const m of fold(out).matchAll(INJECT_RE)) {
    kept += out.slice(cursor, m.index) + hit("INJECTION");
    cursor = m.index + m[0].length;
  }
  return count ? { value: kept + out.slice(cursor), scrubbed: count, truncated } : { value: clean, scrubbed: 0, truncated };
}
