/**
 * Truth 1 (static/ABI) transitive-closure hasher.
 *
 * Deterministic per-TU / subgraph closure hash covering every required v4/v5 field,
 * fail-closed detection of unprovable C++ closures, and tiered staleness.
 * Zero dependencies: node:crypto only.
 */
import { canonicalJson, sha256Hex } from "../../packages/shared/src/canonical.ts";
export { canonicalJson, sha256Hex };

export type StalenessTier = "EXACT_MATCH" | "REPO_MOVED_CLOSURE_CLEAN" | "CLOSURE_CHANGED_STALE" | "SYMBOL_MISSING" | "CLOSURE_INCOMPLETE_UNVERIFIED";

export const CLOSURE_HASH_FIELDS = [
  "normalized_argv", "expanded_response_files", "forced_includes", "transitive_file_hashes", "negative_dep_probes",
  "compiler_digest", "sysroot_digest", "target_triple", "indexer_version", "linker_digest",
  "scoped_dep_closure_digest", "scoped_codegen_digest", "scoped_env_hash",
] as const;

export type ClosureField = (typeof CLOSURE_HASH_FIELDS)[number];

export interface ClosureInput {
  argv: readonly string[];
  responseFiles?: Readonly<Record<string, string>>;
  transitiveFiles: Readonly<Record<string, string | Uint8Array>>;
  negativeDepProbes?: readonly string[];
  compilerDigest: string; sysrootDigest: string; targetTriple: string; indexerVersion: string;
  linkerDigest: string; scopedDepClosureDigest: string; scopedCodegenDigest: string; scopedEnvHash: string;
}

export type IncompleteReason =
  | "MACRO_INCLUDE" | "DLOPEN" | "DLSYM" | "LOADLIBRARY" | "MISSING_RESPONSE_FILE"
  | "RESPONSE_FILE_RECURSION" | "PCH_FLAG_UNSUPPORTED" | "MISSING_FORCED_INCLUDE" | "EMPTY_CLOSURE" | "MISSING_FIELD";

export interface IncompleteFinding { reason: IncompleteReason; file: string; line: number; evidence: string; }

export interface ClosureHashResult {
  closure_hash: string; closure_complete: boolean; trust_state: "CLOSURE_INCOMPLETE_UNVERIFIED" | null;
  fields: Record<ClosureField, unknown>; field_digests: Record<ClosureField, string>; incomplete: IncompleteFinding[];
}

// canonicalJson and sha256Hex re-exported from packages/shared/src/canonical.ts (RFC 8785 JCS single source of truth).

// ---------------------------------------------------------------------------
// argv normalization
// ---------------------------------------------------------------------------

/** Tokenize a response file (whitespace separated, honours quotes and backslash escapes). */
export function tokenizeResponseFile(text: string): string[] {
  const out: string[] = [];
  let cur = "";
  let has = false;
  let quote: string | null = null;
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (quote) {
      if (c === quote) quote = null;
      else if (c === "\\" && i + 1 < text.length) cur += text[++i]!;
      else cur += c;
    } else if (c === '"' || c === "'") {
      quote = c;
      has = true;
    } else if (c === "\\" && i + 1 < text.length) {
      cur += text[++i]!;
      has = true;
    } else if (/\s/.test(c)) {
      if (has || cur) out.push(cur);
      cur = "";
      has = false;
    } else {
      cur += c;
      has = true;
    }
  }
  if (has || cur) out.push(cur);
  return out;
}

export interface ExpandedArgv {
  argv: string[];
  responseFileHashes: Array<{ path: string; sha256: string }>;
  problems: IncompleteFinding[];
}

const MAX_RSP_DEPTH = 16, MAX_RSP_EXPANDED = 8192, MAX_RSP_BYTES = 2 * 1024 * 1024;

export function expandResponseFiles(argv: readonly string[], responseFiles: Readonly<Record<string, string>> = {}): ExpandedArgv {
  const out: string[] = [], hashes: Array<{ path: string; sha256: string }> = [], problems: IncompleteFinding[] = [];
  const parsed = new Map<string, { sha256: string; tokens: string[] }>(), seenProb = new Set<string>();
  let steps = 0, expandedBytes = 0;
  const addProb = (reason: IncompleteFinding["reason"], file: string, evidence: string) => {
    if (!seenProb.has(`${reason}:${file}`)) { seenProb.add(`${reason}:${file}`); problems.push({ reason, file, line: 0, evidence }); }
  };
  const walk = (args: readonly string[], depth: number, stack: readonly string[]): void => {
    for (const a of args) {
      if (depth > 0 && (++steps > MAX_RSP_EXPANDED || expandedBytes + a.length > MAX_RSP_BYTES)) { addProb("RESPONSE_FILE_RECURSION", stack.at(-1) ?? "", "max_expanded_argv"); return; }
      if (!a.startsWith("@") || a.length === 1) { out.push(a); if (depth > 0) expandedBytes += a.length; continue; }
      const path = a.slice(1);
      if (steps >= MAX_RSP_EXPANDED || depth >= MAX_RSP_DEPTH || stack.includes(path)) { addProb("RESPONSE_FILE_RECURSION", path, a); continue; }
      if (!Object.hasOwn(responseFiles, path)) { addProb("MISSING_RESPONSE_FILE", path, a); continue; }
      steps++;
      let entry = parsed.get(path);
      if (!entry) {
        const body = responseFiles[path]!;
        entry = { sha256: sha256Hex(body), tokens: tokenizeResponseFile(body) };
        parsed.set(path, entry);
        hashes.push({ path, sha256: entry.sha256 });
      }
      walk(entry.tokens, depth + 1, [...stack, path]);
    }
  };
  walk(argv, 0, []);
  return { argv: out, responseFileHashes: hashes, problems };
}

const VALUE_FLAGS = new Set([
  "-D", "-U", "-I", "-F", "-isystem", "-iquote", "-idirafter", "-include", "-imacros",
  "-isysroot", "--sysroot", "-ivfsoverlay", "-resource-dir", "-target", "-x", "-Xclang",
]);

/** Flags that affect semantics/ABI (including -O* for __OPTIMIZE__ and -Wl,* symbol visibility). */
function isRelevantJoined(a: string): boolean {
  if (a.startsWith("-D") || a.startsWith("-U") || a.startsWith("-I") || a.startsWith("-F")) return true;
  if (a.startsWith("-isystem") || a.startsWith("-iquote") || a.startsWith("-idirafter")) return true;
  if (a.startsWith("-std=") || a.startsWith("-stdlib=") || a.startsWith("-isysroot") || a.startsWith("--sysroot")) return true;
  if (a.startsWith("-ivfsoverlay") || a.startsWith("-resource-dir")) return true;
  if (a.startsWith("--target=") || a.startsWith("-m") || a.startsWith("-x")) return true;
  if (/^-O([0123szg]|fast)?$/.test(a)) return true;
  if (a.startsWith("-Wl,") || a.startsWith("-Wp,-D") || a.startsWith("-Wp,-U")) return true;
  if (a === "-nostdinc" || a === "-nostdinc++" || a === "-pthread" || a === "-undef") return true;
  if (a.startsWith("-f") && !/^-f(color-diagnostics|no-color-diagnostics|diagnostics-|message-length|caret-diagnostics|no-caret-diagnostics)/.test(a)) return true;
  return false;
}

export interface NormalizedArgv {
  normalized_argv: string[];
  forced_includes: string[];
  problems: IncompleteFinding[];
}

/**
 * Normalize to the semantic/ABI flag set: -D/-U, -I/-isystem/-iquote/-idirafter,
 * -std=/-stdlib=, -m*, --sysroot/-isysroot, -x, -Xclang, -f*, -include/-imacros.
 * Fails closed on -include-pch (PCH is unsupported for exact SCIP closure).
 */
const PCH_EXT_RE = /\.(pch|gch)$/i;
const isPassThru = (a: string) => a === "-Xclang" || a === "-Xpreprocessor";

export function normalizeArgv(expanded: readonly string[]): NormalizedArgv {
  const norm: string[] = [];
  const forced: string[] = [];
  const problems: IncompleteFinding[] = [];
  const pushInclude = (flag: string, v: string, ev: string) => {
    if (PCH_EXT_RE.test(v)) problems.push({ reason: "PCH_FLAG_UNSUPPORTED", file: v, line: 0, evidence: ev });
    else { forced.push(v); norm.push(`${flag}${v}`); }
  };
  for (let i = 0; i < expanded.length; i++) {
    const a = expanded[i]!;
    if (a === "-o" || a === "-MF" || a === "-MT" || a === "-MQ") {
      i++;
      continue;
    }
    if (a === "-include-pch" || a === "--include-pch" || a.startsWith("-include-pch=") || a.startsWith("--include-pch=")) {
      const v = a.includes("=") ? a.slice(a.indexOf("=") + 1) : (expanded[++i] ?? "");
      problems.push({ reason: "PCH_FLAG_UNSUPPORTED", file: v, line: 0, evidence: `${a.split("=")[0]} ${v}`.trim() });
      continue;
    }
    if (isPassThru(a)) {
      const sub = expanded[i + 1] ?? "";
      if (
        sub === "-include-pch" || sub === "--include-pch" || sub.startsWith("-include-pch=") || sub.startsWith("--include-pch=") ||
        sub === "-include" || sub === "--include" || sub.startsWith("-include=") || sub.startsWith("--include=") ||
        sub === "-imacros" || sub === "--imacros" || sub.startsWith("-imacros=") || sub.startsWith("--imacros=")
      ) {
        i++;
        const isPchFlag = sub.includes("-pch"), isImac = sub.includes("imacros");
        let v: string;
        if (sub.includes("=")) v = sub.slice(sub.indexOf("=") + 1);
        else {
          i++;
          if (isPassThru(expanded[i] ?? "")) i++;
          v = expanded[i] ?? "";
        }
        if (!isImac && (isPchFlag || PCH_EXT_RE.test(v))) {
          problems.push({ reason: "PCH_FLAG_UNSUPPORTED", file: v, line: 0, evidence: `${a} ${sub} ${v}`.trim() });
        } else if (v) {
          forced.push(v);
          norm.push(`${isImac ? "-imacros" : "-include"}${v}`);
        }
        continue;
      }
      if (sub) {
        i++;
        if (VALUE_FLAGS.has(sub) && isPassThru(expanded[i + 1] ?? "") && expanded[i + 2] !== undefined) {
          i += 2;
          norm.push(`${a}${sub}=${expanded[i]!}`);
        } else {
          norm.push(`${a}${sub}`);
        }
        continue;
      }
    }
    if (a.startsWith("-Wp,")) {
      const parts = a.slice(4).split(",");
      for (let k = 0; k < parts.length; k++) {
        const p = parts[k]!;
        if (p === "-include-pch" || p === "--include-pch" || p.startsWith("-include-pch=") || p.startsWith("--include-pch=")) {
          const v = p.includes("=") ? p.slice(p.indexOf("=") + 1) : (parts[++k] ?? "");
          problems.push({ reason: "PCH_FLAG_UNSUPPORTED", file: v, line: 0, evidence: a });
        } else if (p === "-include" || p === "--include" || p.startsWith("-include=") || p.startsWith("--include=") || p === "-imacros" || p === "--imacros" || p.startsWith("-imacros=") || p.startsWith("--imacros=")) {
          const v = p.includes("=") ? p.slice(p.indexOf("=") + 1) : (parts[++k] ?? "");
          if (v) pushInclude(p.includes("imacros") ? "-imacros" : "-include", v, a);
        }
      }
      if (parts.some((p) => /^-(?:D|U|I|isystem|iquote|idirafter)/.test(p))) norm.push(a);
      continue;
    }
    if (a === "-include" || a === "--include" || a === "-imacros" || a === "--imacros") {
      const v = expanded[++i];
      if (v !== undefined) pushInclude(a.endsWith("imacros") ? "-imacros" : "-include", v, `${a} ${v}`);
      continue;
    }
    if (a.startsWith("--include=")) {
      pushInclude("-include", a.slice("--include=".length), a);
      continue;
    }
    if (a.startsWith("--imacros=")) {
      const v = a.slice("--imacros=".length);
      forced.push(v);
      norm.push(`-imacros${v}`);
      continue;
    }
    if (a.startsWith("-include") && a.length > "-include".length && !a.startsWith("-include-")) {
      pushInclude("-include", a.slice("-include".length), a);
      continue;
    }
    if (a.startsWith("-imacros") && a.length > "-imacros".length) {
      const v = a.slice("-imacros".length);
      forced.push(v);
      norm.push(a);
      continue;
    }
    if (VALUE_FLAGS.has(a)) {
      const v = expanded[++i];
      if (v !== undefined) norm.push(`${a}${v}`);
      continue;
    }
    if (isRelevantJoined(a)) norm.push(a);
  }
  return { normalized_argv: norm, forced_includes: forced, problems };
}

// ---------------------------------------------------------------------------
// Incomplete / unprovable closure detection
// ---------------------------------------------------------------------------

const CPP_EXT_CI = /\.(?:cc|cpp|cxx|c\+\+|cp|hh|hpp|hxx|h\+\+|hp|ipp|tpp|tcc|txx|inl|inc|def|mm|cu|cuh|hip|cppm|ccm|cxxm|ixx|metal|cl|mpp|ii)$/i;
export const isCFamilyPath = (p: string) => /\.(?:[chmS]|C|H|M)$/.test(p) || CPP_EXT_CI.test(p);
export const rawStringModesFor = (p: string): readonly boolean[] =>
  (p.endsWith(".c") || /\.(?:h|inc|def)$/i.test(p)) ? [false, true] : (p.endsWith(".C") || CPP_EXT_CI.test(p)) ? [true] : [false];
export type LexLang = "c" | "cpp" | "js" | "jsx" | "py" | "rs" | "go" | "other";
export function lexLangFor(p: string): LexLang {
  if (/\.[cm]?[jt]sx$/i.test(p)) return "jsx";
  if (/\.[cm]?[jt]s$/i.test(p)) return "js";
  if (/\.py$/i.test(p)) return "py";
  if (/\.rs$/i.test(p)) return "rs";
  if (/\.go$/i.test(p)) return "go";
  return isCFamilyPath(p) ? "cpp" : "other";
}
const isRawPrefix = (s: string, i: number) => {
  const b = (k: number) => k <= 0 || !/[\p{ID_Continue}$]$/u.test(s.slice(Math.max(0, k - 2), k));
  return b(i) || ((s[i - 1] === "L" || s[i - 1] === "u" || s[i - 1] === "U") && b(i - 1)) || (s.slice(i - 2, i) === "u8" && b(i - 2));
};
const JS_RE_PRE_KW = /(?<!\.\s*)(?<![\p{ID_Continue}$])(?:return|throw|case|in|of|typeof|void|delete|new|yield|await|do|else)$/u;
const JS_OBJ_KW = /(?<!\.\s*)(?<![\p{ID_Continue}$])(?:return|throw|in|of|typeof|void|delete|new|yield|await)$/u;
const RS_CHAR_RE = /^'(?:[^'\\\n]|\\(?:[nrt0\\'"]|x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,6}\}))'/;
const isJsRegexStart = (t: string): boolean => !t || (!(t.endsWith("++") || t.endsWith("--")) && ("([=,;:!&|?{~^+-*%<>".includes(t[t.length - 1]!) || JS_RE_PRE_KW.test(t)));
const isJsExprPrefix = (t: string, bStack: readonly boolean[]): boolean => {
  if (!t || t.endsWith("++") || t.endsWith("--") || t.endsWith("=>")) return false;
  const ch = t[t.length - 1]!;
  if (ch === ":") return bStack[bStack.length - 1] === true;
  return "([=,?!&|+~^*-/%<>".includes(ch) || JS_OBJ_KW.test(t);
};
const isJsObjBrace = (t: string, bStack: readonly boolean[], lastParen: string): boolean => {
  if (!t || t.endsWith("=>")) return false;
  if (t.endsWith("${")) return true;
  if (t.endsWith(")")) return lastParen === "fnexpr";
  const cm = /(?<!\.\s*)(?<![\p{ID_Continue}$])class\b[^;{}]*$/u.exec(t);
  if (cm) return isJsExprPrefix(t.slice(0, cm.index).trimEnd(), bStack);
  return isJsExprPrefix(t, bStack);
};
const looksLikeJsxTag = (s: string, start: number): boolean => {
  if (s[start + 1] === ">") return true;
  if (!/[A-Za-z_$]/.test(s[start + 1] ?? "")) return false;
  let j = start + 2, d = 0, q = "";
  while (j < s.length && j - start < 256) {
    const ch = s[j]!;
    if (q) { if (ch === "\\") j++; else if (ch === q) q = ""; }
    else if (ch === '"' || ch === "'") q = ch;
    else if (ch === "{") d++;
    else if (ch === "}") { if (d > 0) d--; }
    else if (d === 0) {
      if (ch === ">") return true;
      if (ch === "," || ch === ";") return false;
      if (/\s/.test(ch) && /^\s+extends\b/.test(s.slice(j))) return false;
    }
    j++;
  }
  return false;
};
const isHexOrDecDigit = (ch: string | undefined) => ch !== undefined && /[0-9A-Fa-f]/.test(ch);
function isNumericDigitSeparator(src: string, idx: number): boolean {
  if (!isHexOrDecDigit(src[idx - 1]) || !isHexOrDecDigit(src[idx + 1])) return false;
  let j = idx - 1;
  while (j > 0 && /[0-9a-fA-FxXbB']/.test(src[j - 1]!)) j--;
  return /[0-9]/.test(src[j]!) && (j === 0 || !/[A-Za-z0-9_$]/.test(src[j - 1]!));
}

const STRIP_CACHE = new Map<string, string>();

/** Language-aware fail-closed comment & string lexer preserving line numbers (C/C++, JS/TS/JSX/TSX, Python, Rust, Go). */
export function stripCommentsAndStrings(src: string, keepStrings = false, allowBacktick = true, collapseCommentNl = false, allowRawStrings = true, langArg?: LexLang | boolean): string {
  const lang: LexLang = typeof langArg === "string" ? langArg : langArg === true ? "js" : allowRawStrings ? "cpp" : "c";
  const cacheKey = `${lang}:${keepStrings ? 1 : 0}:${allowBacktick ? 1 : 0}:${collapseCommentNl ? 1 : 0}:${allowRawStrings ? 1 : 0}:${src}`;
  const cached = STRIP_CACHE.get(cacheKey);
  if (cached !== undefined) return cached;
  const isJs = lang === "js" || lang === "jsx", isJsx = lang === "jsx", isPy = lang === "py", isRs = lang === "rs", isGo = lang === "go";
  const backtick = isJs || isGo || (allowBacktick && lang === "other");
  src = src.replace(/\r\n|\r/g, "\n");
  const chunks: string[] = [];
  let tail = "", i = 0, lastCloseRegex = true, lastParen = "expr", tagAngles = 0;
  const emit = (s: string) => {
    chunks.push(s);
    if (!/\S/.test(s)) { if (tail.length > 0 && tail[tail.length - 1] !== " ") tail += " "; }
    else { tail += s.length === 1 ? s : s.replace(/\s+/g, " "); if (tail.length > 1024) tail = tail.slice(tail.length - 512); }
  };
  const n = src.length, owners: Array<"code" | "tpl" | "jsx_expr"> = [], pStack: string[] = [], bStack: boolean[] = [], jsxModes: Array<"jsx_text" | "jsx_tag" | "jsx_expr"> = [];
  const scanTpl = () => {
    while (i < n && src[i] !== "`") {
      if (src[i] === "\\" && i + 1 < n) { const nxt = src[i + 1]!; emit(keepStrings ? src[i]! + nxt : nxt === "\n" ? " \n" : "  "); i += 2; continue; }
      if (isJs && src[i] === "$" && src[i + 1] === "{") { emit("${"); i += 2; owners.push("tpl"); return; }
      emit(src[i] === "\n" ? "\n" : keepStrings ? src[i]! : " "); i++;
    }
    if (i < n && src[i] === "`") { emit("`"); i++; }
  };
  while (i < n) {
    const c = src[i]!, d = src[i + 1], jMode = jsxModes[jsxModes.length - 1];
    if (jMode === "jsx_text") {
      if (c === "{") { emit("{"); i++; owners.push("jsx_expr"); jsxModes.push("jsx_expr"); continue; }
      if (c === "<" && d === "/") {
        while (i < n && src[i] !== ">") { emit(src[i]!); i++; }
        if (i < n) { emit(">"); i++; }
        jsxModes.pop(); continue;
      }
      if (c === "<" && looksLikeJsxTag(src, i)) {
        if (d === ">") { emit("<>"); i += 2; jsxModes.push("jsx_text"); continue; }
        emit("<"); i++; tagAngles = 0; jsxModes.push("jsx_tag"); continue;
      }
      emit(c === "\n" ? "\n" : keepStrings ? c : " "); i++; continue;
    }
    if (jMode === "jsx_tag") {
      if (c === "{") { emit("{"); i++; owners.push("jsx_expr"); jsxModes.push("jsx_expr"); continue; }
      if (c === "<") { tagAngles++; emit("<"); i++; continue; }
      if (c === "/" && d === ">" && tagAngles === 0) { emit("/>"); i += 2; jsxModes.pop(); continue; }
      if (c === ">") { if (tagAngles > 0) tagAngles--; else jsxModes[jsxModes.length - 1] = "jsx_text"; emit(">"); i++; continue; }
    }
    if (isPy) {
      if (c === "#") { while (i < n && src[i] !== "\n") { emit(" "); i++; } continue; }
      if ((c === '"' || c === "'") && src[i + 1] === c && src[i + 2] === c) {
        const q3 = c + c + c; emit(q3); i += 3;
        while (i < n && !src.startsWith(q3, i)) {
          if (src[i] === "\\" && i + 1 < n) { const nxt = src[i + 1]!; emit(keepStrings ? src[i]! + nxt : nxt === "\n" ? " \n" : "  "); i += 2; continue; }
          emit(src[i] === "\n" ? "\n" : keepStrings ? src[i]! : " "); i++;
        }
        if (src.startsWith(q3, i)) { emit(q3); i += 3; }
        continue;
      }
    } else {
      if (c === "/" && d === "/") {
        while (i < n && src[i] !== "\n" && (!isJs || (src[i] !== "\u2028" && src[i] !== "\u2029"))) { emit(" "); i++; }
        if (isJs && (src[i] === "\u2028" || src[i] === "\u2029")) { emit("\n"); i++; }
        continue;
      }
      if (c === "/" && d === "*") {
        emit("  "); i += 2;
        let depth = 1;
        while (i < n && depth > 0) {
          if (isRs && src[i] === "/" && src[i + 1] === "*") { depth++; emit("  "); i += 2; continue; }
          if (src[i] === "*" && src[i + 1] === "/") { depth--; emit("  "); i += 2; continue; }
          emit(src[i] === "\n" && !collapseCommentNl ? "\n" : " "); i++;
        }
        continue;
      }
    }
    if (isJs && (c === "\u2028" || c === "\u2029")) { emit("\n"); i++; continue; }
    if (isJsx && c === "<" && jMode !== "jsx_tag") {
      const t = tail.trimEnd();
      if ((t.endsWith(")") || t.endsWith("}") ? lastCloseRegex : isJsRegexStart(t) || t.endsWith("=>")) && looksLikeJsxTag(src, i)) {
        if (d === ">") { emit("<>"); i += 2; jsxModes.push("jsx_text"); continue; }
        emit("<"); i++; tagAngles = 0; jsxModes.push("jsx_tag"); continue;
      }
    }
    if (isJs && c === "/" && d !== "/" && d !== "*" && jMode !== "jsx_tag") {
      const t = tail.trimEnd();
      if (t.endsWith(")") || t.endsWith("}") ? lastCloseRegex : isJsRegexStart(t)) {
        emit("/"); i++;
        let inClass = false;
        while (i < n && src[i] !== "\n" && src[i] !== "\u2028" && src[i] !== "\u2029") {
          if (src[i] === "\\" && i + 1 < n) { emit(keepStrings ? src[i]! + src[i + 1]! : "  "); i += 2; continue; }
          if (src[i] === "[") inClass = true;
          else if (src[i] === "]") inClass = false;
          else if (src[i] === "/" && !inClass) { emit("/"); i++; break; }
          emit(keepStrings ? src[i]! : " "); i++;
        }
        continue;
      }
    }
    if (isRs && (c === "r" || ((c === "b" || c === "c") && d === "r")) && (i === 0 || !/[\p{ID_Continue}$]$/u.test(src.slice(Math.max(0, i - 2), i)))) {
      const rm = /^(?:b|c)?r(#*)"/.exec(src.slice(i, i + 64));
      if (rm) {
        const endM = `"${rm[1]!}`, closeIdx = src.indexOf(endM, i + rm[0].length);
        const endPos = closeIdx === -1 ? n : closeIdx + endM.length, slice = src.slice(i, endPos);
        emit(keepStrings ? slice : slice.replace(/[^\n]/g, " ")); i = endPos; continue;
      }
    }
    if (allowRawStrings && !isJs && !isPy && !isRs && !isGo && c === "R" && d === '"' && isRawPrefix(src, i)) {
      const openParen = src.indexOf("(", i + 2);
      if (openParen !== -1 && openParen - (i + 2) <= 16 && !/[\s)\\]/.test(src.slice(i + 2, openParen))) {
        const endMarker = `)${src.slice(i + 2, openParen)}"`, closeIdx = src.indexOf(endMarker, openParen + 1);
        const endPos = closeIdx === -1 ? n : closeIdx + endMarker.length, slice = src.slice(i, endPos);
        emit(keepStrings ? slice : slice.replace(/[^\n]/g, " ")); i = endPos; continue;
      }
    }
    if (backtick && c === "`") {
      emit("`"); i++;
      if (isGo) { while (i < n && src[i] !== "`") { emit(src[i] === "\n" ? "\n" : keepStrings ? src[i]! : " "); i++; } if (i < n) { emit("`"); i++; } }
      else scanTpl();
      continue;
    }
    if (isRs && c === "'") {
      const cm = RS_CHAR_RE.exec(src.slice(i, i + 32));
      if (cm) { emit(keepStrings ? cm[0] : `'${" ".repeat(cm[0].length - 2)}'`); i += cm[0].length; continue; }
      emit(c); i++; continue;
    }
    if (!isJs && !isPy && !isRs && c === "'" && isNumericDigitSeparator(src, i)) { emit(c); i++; continue; }
    if (c === '"' || c === "'") {
      const q = c; emit(q); i++;
      while (i < n && src[i] !== q && (isRs || src[i] !== "\n")) {
        if (src[i] === "\\" && i + 1 < n) { const nxt = src[i + 1]!; emit(keepStrings ? src[i]! + nxt : nxt === "\n" ? " \n" : "  "); i += 2; continue; }
        emit(src[i] === "\n" ? "\n" : keepStrings ? src[i]! : " "); i++;
      }
      if (i < n && src[i] === q) { emit(q); i++; }
      continue;
    }
    if (isJs && c === "(") {
      const t = tail.trimEnd();
      const fnM = /(?<!\.\s*)(?<![\p{ID_Continue}$])(?:async\s+)?function\b(?:\s*\*?\s*[\p{ID_Start}$_][\p{ID_Continue}$]*)?$/u.exec(t);
      pStack.push(/(?<!\.\s*)(?<![\p{ID_Continue}$])(?:if|while|for|with)$/u.test(t) ? "ctrl" : fnM ? (isJsExprPrefix(t.slice(0, fnM.index).trimEnd(), bStack) ? "fnexpr" : "fndecl") : "expr");
    } else if (isJs && c === ")") {
      lastParen = pStack.pop() ?? "expr"; lastCloseRegex = lastParen === "ctrl";
    } else if (c === "{") {
      owners.push("code");
      if (isJs) bStack.push(isJsObjBrace(tail.trimEnd(), bStack, lastParen));
    } else if (c === "}") {
      const own = owners.pop();
      if (own === "tpl") { emit("}"); i++; scanTpl(); continue; }
      if (own === "jsx_expr") { jsxModes.pop(); emit("}"); i++; continue; }
      if (isJs) lastCloseRegex = bStack.length > 0 ? !bStack.pop()! : true;
    }
    emit(c); i++;
  }
  const out = chunks.join("");
  if (STRIP_CACHE.size >= 24) STRIP_CACHE.clear();
  STRIP_CACHE.set(cacheKey, out);
  return out;
}

const MACRO_INCLUDE_RE = /^\s*(?:#|%:|\?\?=)\s*(?:include|include_next|import|embed)\s+(?![<"])\S/;
const DL_RES: Array<[IncompleteReason, RegExp]> = [
  ["DLOPEN", /\b(?:dlopen|dlmopen)\b|\bctypes\.CDLL\b/g],
  ["DLSYM", /\b(?:dlsym|dlvsym)\b/g],
  ["LOADLIBRARY", /\b(?:LoadLibrary(?:Ex)?[AW]?|GetProcAddress)\b/g],
];

function lineOfOffset(src: string, offset: number): number {
  let line = 1;
  for (let i = 0; i < offset && i < src.length; i++) if (src[i] === "\n") line++;
  return line;
}

const TRI_MAP: Record<string, string> = { "=": "#", "/": "\\", "'": "^", "(": "[", ")": "]", "!": "|", "<": "{", ">": "}", "-": "~" };

export function splicePhase12(source: string, isCFamily = true, spliceTrigraphs = true): { normSrc: string; spliced: string; origLineAt: (off: number) => number } {
  const normSrc = source.replace(/\r\n|\r/g, "\n");
  if (!isCFamily) return { normSrc, spliced: normSrc, origLineAt: (off: number) => lineOfOffset(normSrc, off) };
  const p1 = spliceTrigraphs ? normSrc.replace(/\?\?([=/'()!<>-])/g, (_, ch: string) => TRI_MAP[ch]!) : normSrc;
  const splicePos: number[] = [];
  let spliced = "";
  for (let i = 0; i < p1.length; ) {
    if (p1[i] === "\\") {
      let k = i + 1;
      while (k < p1.length && (p1[k] === " " || p1[k] === "\t")) k++;
      if (p1[k] === "\n") { splicePos.push(spliced.length); i = k + 1; continue; }
    }
    spliced += p1[i++];
  }
  return { normSrc, spliced, origLineAt: (off: number) => { let ln = lineOfOffset(spliced, off); for (const sp of splicePos) if (sp <= off) ln++; else break; return ln; } };
}

const BRACKET_DL_RE = /\[\s*["'](?:dlopen|dlmopen|dlsym|dlvsym|LoadLibrary(?:Ex)?[AW]?|GetProcAddress)["']\s*\]/g;

export function scanIncompleteClosure(path: string, source: string): IncompleteFinding[] {
  const findings: IncompleteFinding[] = [];
  const seen = new Set<string>();
  const lang = lexLangFor(path), cFam = isCFamilyPath(path), triModes = cFam && source.includes("??") ? [false, true] : [false];
  const add = (reason: IncompleteReason, line: number, evidence: string) => {
    const k = `${reason}|${line}`;
    if (!seen.has(k)) { seen.add(k); findings.push({ reason, file: path, line, evidence }); }
  };
  for (const spliceTri of triModes) {
    const { normSrc, spliced, origLineAt } = splicePhase12(source, cFam, spliceTri);
    const rawLines = normSrc.split("\n");
    for (const allowRaw of rawStringModesFor(path)) {
      const withStrings = stripCommentsAndStrings(spliced, true, true, true, allowRaw, lang);
      const noStrings = stripCommentsAndStrings(spliced, false, true, false, allowRaw, lang);
      const wsLines = withStrings.split("\n");
      for (let i = 0, lineOff = 0; i < wsLines.length; lineOff += wsLines[i]!.length + 1, i++) {
        const line = wsLines[i]!;
        if (cFam && MACRO_INCLUDE_RE.test(line)) add("MACRO_INCLUDE", origLineAt(lineOff + Math.max(0, line.search(/\S/))), line.trim());
      }
      for (const [reason, re] of DL_RES) {
        re.lastIndex = 0;
        for (let m: RegExpExecArray | null; (m = re.exec(noStrings)) !== null; ) {
          const lineNo = origLineAt(m.index);
          add(reason, lineNo, (rawLines[lineNo - 1] ?? m[0]).trim());
        }
      }
      BRACKET_DL_RE.lastIndex = 0;
      for (let m: RegExpExecArray | null; (m = BRACKET_DL_RE.exec(withStrings)) !== null; ) {
        const lineNo = origLineAt(m.index);
        add("DLOPEN", lineNo, (rawLines[lineNo - 1] ?? m[0]).trim());
      }
    }
  }
  return findings;
}

// ---------------------------------------------------------------------------
// Closure hash
// ---------------------------------------------------------------------------

export function computeClosureHash(input: ClosureInput): ClosureHashResult {
  const expanded = expandResponseFiles(input.argv, input.responseFiles ?? {});
  const { normalized_argv, forced_includes, problems: argvProblems } = normalizeArgv(expanded.argv);

  const transitive_file_hashes: Record<string, string> = {};
  const incomplete: IncompleteFinding[] = [...expanded.problems, ...argvProblems];
  for (const path of Object.keys(input.transitiveFiles).sort()) {
    const body = input.transitiveFiles[path]!;
    transitive_file_hashes[path] = sha256Hex(body);
    const text = typeof body === "string" ? body : new TextDecoder().decode(body);
    incomplete.push(...scanIncompleteClosure(path, text));
  }
  for (const fi of forced_includes) {
    if (!Object.hasOwn(input.transitiveFiles, fi)) {
      incomplete.push({ reason: "MISSING_FORCED_INCLUDE", file: fi, line: 0, evidence: fi });
    }
  }
  if (Object.keys(transitive_file_hashes).length === 0) {
    incomplete.push({ reason: "EMPTY_CLOSURE", file: "", line: 0, evidence: "no transitive files" });
  }
  for (const [k, v] of [
    ["compiler_digest", input.compilerDigest], ["sysroot_digest", input.sysrootDigest], ["target_triple", input.targetTriple],
    ["indexer_version", input.indexerVersion], ["linker_digest", input.linkerDigest], ["scoped_dep_closure_digest", input.scopedDepClosureDigest],
    ["scoped_codegen_digest", input.scopedCodegenDigest], ["scoped_env_hash", input.scopedEnvHash],
  ] as const) if (!v) incomplete.push({ reason: "MISSING_FIELD", file: "", line: 0, evidence: k });

  const negative_dep_probes = [...new Set(input.negativeDepProbes ?? [])].sort();
  const fields: Record<ClosureField, unknown> = {
    normalized_argv, expanded_response_files: expanded.responseFileHashes.map((r) => r.sha256), forced_includes,
    transitive_file_hashes, negative_dep_probes, compiler_digest: input.compilerDigest, sysroot_digest: input.sysrootDigest,
    target_triple: input.targetTriple, indexer_version: input.indexerVersion, linker_digest: input.linkerDigest,
    scoped_dep_closure_digest: input.scopedDepClosureDigest, scoped_codegen_digest: input.scopedCodegenDigest, scoped_env_hash: input.scopedEnvHash,
  };
  const field_digests = {} as Record<ClosureField, string>;
  for (const f of CLOSURE_HASH_FIELDS) field_digests[f] = sha256Hex(canonicalJson(fields[f]));
  const closure_hash = `sha256:${sha256Hex(canonicalJson(field_digests))}`, closure_complete = incomplete.length === 0;
  return { closure_hash, closure_complete, trust_state: closure_complete ? null : "CLOSURE_INCOMPLETE_UNVERIFIED", fields, field_digests, incomplete };
}

export interface StoredClosureRef { closure_hash: string; git_commit_sha: string; closure_complete?: boolean; }
export interface CurrentClosureRef { closure_hash: string | null; git_commit_sha: string; closure_complete: boolean; symbol_present: boolean; }

export function classifyStaleness(stored: StoredClosureRef, current: CurrentClosureRef): StalenessTier {
  if (stored.closure_complete === false || !current.closure_complete || !current.closure_hash || !stored.closure_hash) return "CLOSURE_INCOMPLETE_UNVERIFIED";
  if (!current.symbol_present) return "SYMBOL_MISSING";
  if (stored.closure_hash !== current.closure_hash) return "CLOSURE_CHANGED_STALE";
  return stored.git_commit_sha === current.git_commit_sha ? "EXACT_MATCH" : "REPO_MOVED_CLOSURE_CLEAN";
}

export function parseClangNegativeDepProbes(stderr: string, opts: { projectRoot?: string } = {}): string[] {
  const searchDirs: string[] = [], included: string[] = [];
  let inSearch = false;
  for (const raw of stderr.split("\n")) {
    const line = raw.trimEnd();
    if (line.includes('#include "..." search starts here:') || line.includes("#include <...> search starts here:")) { inSearch = true; continue; }
    if (line.startsWith("End of search list.")) { inSearch = false; continue; }
    if (inSearch && line.startsWith(" ")) {
      const dir = line.trim().replace(/\s+\(framework directory\)$/, "");
      if (dir && !searchDirs.includes(dir)) searchDirs.push(dir);
      continue;
    }
    const hMatch = /^\.+\s+(.+)$/.exec(line);
    if (hMatch) included.push(hMatch[1]!.trim());
  }
  const rootPrefix = opts.projectRoot ? opts.projectRoot.replace(/\/+$/, "") + "/" : "";
  const norm = (p: string) => (rootPrefix && p.startsWith(rootPrefix) ? p.slice(rootPrefix.length) : p);
  const probes = new Set<string>();
  for (const inc of included) {
    for (let i = 0; i < searchDirs.length; i++) {
      const dir = searchDirs[i]!.replace(/\/+$/, "");
      if (inc.startsWith(dir + "/")) {
        const relHeader = inc.slice(dir.length + 1);
        for (let earlier = 0; earlier < i; earlier++) probes.add(norm(`${searchDirs[earlier]!.replace(/\/+$/, "")}/${relHeader}`));
        break;
      }
    }
  }
  return [...probes].sort();
}
