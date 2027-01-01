/** V-TAX commit-time vocabulary drift gate: schemas/vocab.json is the single source of truth; TS unions + SQL CHECKs must match it exactly. Zero deps. */
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, relative, sep } from "node:path";

const TAG = /^\$(?:[A-Za-z_\u0080-\uFFFF][A-Za-z0-9_\u0080-\uFFFF]*)?\$/;
const UPPER = /^[A-Z][A-Z0-9_]{0,62}$/;
const TS_UNIONS: ReadonlyArray<readonly [name: string, file: string, vocabKey: string]> = [
  ["HoldState", "packages/grounding/src/provisional-holds.ts", "hold_states"], ["NodeVerdict", "packages/overlay/src/types.ts", "verdicts"], ["TrustState", "packages/overlay/src/types.ts", "trust_states"],
  ["PrecisionTier", "packages/overlay/src/types.ts", "precision_tiers"], ["NonOmittableRisk", "packages/overlay/src/types.ts", "non_omittable_risks"], ["NonPassReceiptState", "packages/overlay/src/types.ts", "non_pass_receipt_states"],
  ["SymbolLanguage", "packages/ingest/src/symbol-graph.ts", "languages"], ["CanonicalSymbolKind", "packages/ingest/src/symbol-graph.ts", "symbol_kinds"],
];
const RELEASED_ENUM_OK = new Set(["migrations/overlay/0001_init.sql", "migrations/overlay/0003_governance_kernel.sql"]); // FULL relative paths, never basenames
const RELEASED_HOLD_DO_OK = new Set(["migrations/overlay/0004_engine_wiring.sql"]); // only released 0004 may inline top-level DO bodies as statements
const RELEASED_HOLD_FILES = new Set(["migrations/overlay/0002_operational_tables.sql", "migrations/overlay/0004_engine_wiring.sql", "migrations/overlay/0005_hosted_hardening.sql"]); // exact paths: the only files allowed to mention provisional_holds
const RELEASED_OVERLAY_SHA256: Record<string, string> = { // all released overlay migrations pinned in code (independent of the editable migrations/RELEASED ledger)
  "migrations/overlay/0001_init.sql": "c6f0098dcafc69076655eab475a9c821c259e5e5183fa29086970cd9c42c8433", "migrations/overlay/0002_operational_tables.sql": "2f3b4c3dac55e64feae420ea01695cda9184ab8cb1bec92342babf5cb2d70932",
  "migrations/overlay/0003_governance_kernel.sql": "06919685ad1f5ee77e0b206585cdc917eeea15294a4851621c2f2577d68620d8", "migrations/overlay/0004_engine_wiring.sql": "6e7e7b01f366d17f9e9e8b41ed0d63b7c1ef6657ba92bcb1c9f3dff71fabe7c4",
  "migrations/overlay/0005_hosted_hardening.sql": "9739114e5e4540f03c1bfad453a125850b5c6a5c5c3356429be14583a4c01f5d" };
const RELEASED_E_ESC_SHA256: Record<string, string> = { "migrations/fact-index/0003_simple_identifier_search.sql": "f62075364e0713ec4c6a1b0148953a9cf47fad58f243796dd724bb41c3c5f5bf" }; // pinned released file that legitimately uses E'\' literals
const RELEASED_PINNED_SHA256: Record<string, string> = { ...RELEASED_OVERLAY_SHA256, ...RELEASED_E_ESC_SHA256, // all 8 released migrations pinned in code
  "migrations/fact-index/0001_init.sql": "27527024e8721ddc6989abc20e5bd492bbae149522f0f0cc8743695c0b929c47", "migrations/fact-index/0002_watermark_and_swap.sql": "226b3328cdb39cf61ca6d048e2d955242579fd67bc2e6bfe74db5d79eba0c81c" };
const APPEND_ONLY = ["verdicts", "trust_states", "hold_states", "non_pass_receipt_states", "precision_tiers", "non_omittable_risks"];
const KW = new Set(["return", "case", "throw", "in", "of", "typeof", "void", "delete", "new", "else", "do", "yield", "await"]);
/** Zero-dep TS scanner: comments->space, regex/strings blanked, brace depth tracked. `flat` is depth-agnostic; `top` also blanks everything at depth>0 (double-quoted literals kept at depth 0). Throws VOCAB_TS_LEX_ERROR. */
function scanTs(src: string): { flat: string; top: string } {
  const n = src.length, tpl: number[] = []; let i = 0, depth = 0, flat = "", top = "", prev = "";
  const bad = (): never => { throw new Error("VOCAB_TS_LEX_ERROR"); };
  const emit = (s: string, keep = true) => { flat += keep ? s : " ".repeat(s.length); top += keep && depth === 0 ? s : " ".repeat(s.length); };
  const readTpl = () => { // i is just after "`" or the closing "}" of a ${...}
    while (i < n) { const c = src[i]!; if (c === "`") { i++; emit("`"); prev = "0"; return; } if (c === "\\") i += 2; else if (c === "$" && src[i + 1] === "{") { i += 2; tpl.push(depth); emit("  "); depth++; prev = "{"; return; } else i++; }
    bad();
  };
  while (i < n) {
    const c = src[i]!, d = src[i + 1];
    if (/\s/.test(c)) { emit(c); i++; }
    else if (c === "/" && d === "/") { const e = src.indexOf("\n", i); emit(" "); i = e < 0 ? n : e; }
    else if (c === "/" && d === "*") { const e = src.indexOf("*/", i + 2); if (e < 0) bad(); emit(" "); i = e + 2; }
    else if (c === "/" && prev === "C") { let cls = false; for (let j = i + 1; j < n && src[j] !== "\n"; j++) { const r = src[j]; if (r === "\\") j++; else if (r === "[") cls = true; else if (r === "]") cls = false; else if (r === "/" && !cls) bad(); } emit(c); i++; prev = c; } // `)`/`}` then `/`: division vs regex is ambiguous -> fail closed if a 2nd `/` shares the line
    else if (c === "/" && (prev === "" || /^[=(\[{,;:!&|?~^+\-*%<>]$/.test(prev) || KW.has(prev))) { // regex literal
      let j = i + 1, cls = false; for (;; j++) { const r = src[j]; if (r === undefined || r === "\n") bad(); if (r === "\\") j++; else if (r === "[") cls = true; else if (r === "]") cls = false; else if (r === "/" && !cls) break; }
      j++; while (j < n && /[A-Za-z]/.test(src[j]!)) j++; emit(" "); i = j; prev = "0";
    }
    else if (c === '"' || c === "'") {
      let j = i + 1; for (; j < n && src[j] !== c; j++) { if (src[j] === "\\") j++; else if (src[j] === "\n") bad(); }
      if (j >= n) bad(); const lit = src.slice(i, j + 1); i = j + 1; flat += c + " ".repeat(lit.length - 2) + c; top += c === '"' && depth === 0 ? lit : " ".repeat(lit.length); prev = "0";
    }
    else if (c === "`") { i++; emit("`"); readTpl(); }
    else if (c === "{") { emit(c); depth++; i++; prev = c; }
    else if (c === "}") {
      if (depth === 0) bad(); depth--; i++;
      if (tpl.length && tpl[tpl.length - 1] === depth) { tpl.pop(); emit(" "); readTpl(); } else { emit(c); prev = "C"; }
    }
    else if (/[\w$]/.test(c)) { let j = i; while (j < n && /[\w$]/.test(src[j]!)) j++; const w = src.slice(i, j); emit(w); prev = w; i = j; }
    else { emit(c); i++; prev = c === ")" ? "C" : c === "]" ? "0" : c; }
  }
  if (depth !== 0 || tpl.length) bad();
  return { flat, top };
}
/** Zero-dep PostgreSQL lexer: strips comments; '..' literals -> '@idx@' placeholders (decoded into lits); $tag$ bodies -> `$$` placeholder, lexed into bodyStatements (only allowlisted top-level DO bodies are inlined); ".." identifiers kept. */
function cleanSql(src: string, allowDoInline: boolean, lits: string[] = [], fl: { bsLit: boolean } = { bsLit: false }): { ok: true; statements: string[]; bodyStatements: string[]; lits: string[]; bsLit: boolean } | { ok: false; error: string } {
  const n = src.length, stmts: string[] = [], body: string[] = []; let cur = "", i = 0; const bad = (): never => { throw new Error("VOCAB_SQL_LEX_ERROR"); }, idc = (k: number) => k >= 0 && /[\w$\u0080-\uFFFF]/.test(src[k]!), add = (t: string) => { cur += t; };
  const quoted = (q: string, esc: boolean): string => { let j = i + 1; for (; j < n; j++) { if (esc && src[j] === "\\") j++; else if (src[j] === q) { if (src[j + 1] === q) j++; else break; } } if (j >= n) bad(); const t = src.slice(i, j + 1); i = j + 1; return t; };
  const lit = (t: string, esc: boolean) => { const inner = t.slice(1, -1); if (inner.includes("\\")) fl.bsLit = true; lits.push(esc ? inner : inner.replace(/''/g, "'")); add(`'@${lits.length - 1}@'`); };
  try {
    while (i < n) {
      const c = src[i]!, d = src[i + 1];
      if (c === "-" && d === "-") { const e = src.indexOf("\n", i); add(" "); i = e < 0 ? n : e; }
      else if (c === "/" && d === "*") { let lv = 1, j = i + 2; while (lv > 0) { const a = src.indexOf("/*", j), b = src.indexOf("*/", j); if (b < 0) bad(); if (a >= 0 && a < b) { lv++; j = a + 2; } else { lv--; j = b + 2; } } add(" "); i = j; }
      else if (c === "$" && !idc(i - 1) && TAG.test(src.slice(i, i + 128))) { const tag = TAG.exec(src.slice(i, i + 128))![0], e = src.indexOf(tag, i + tag.length); if (e < 0) bad(); const r = cleanSql(src.slice(i + tag.length, e), false, lits, fl); if (!r.ok) bad(); const rr = r as Extract<typeof r, { ok: true }>; if (allowDoInline && /^\s*DO(?:\s+LANGUAGE\s+\w+)?\s*$/i.test(cur)) { stmts.push(cur + "$$", ...rr.statements); cur = ""; body.push(...rr.bodyStatements); } else { body.push(...rr.statements, ...rr.bodyStatements); add("$$"); } i = e + tag.length; } // $tag$ bodies are lexed into bodyStatements only; the DIRECT statements of a top-level DO block (real executed DDL, e.g. the 0004 hold CHECK) are also inlined as statements; nested/function bodies never are
      else if (c === "$" && !idc(i - 1)) { const p = /^\$[0-9]+/.exec(src.slice(i, i + 24)); if (!p) bad(); add(p![0]); i += p![0].length; } // positional $n only; any other bare `$` is unlexable -> fail closed (no quote desync)
      else if ((c === "U" || c === "u") && d === "&" && (src[i + 2] === '"' || src[i + 2] === "'") && !idc(i - 1)) bad(); // Unicode-escaped literal/identifier: unlexable -> fail closed
      else if ((c === "E" || c === "e") && d === "'" && !idc(i - 1)) { i++; lit(quoted("'", true), true); }
      else if (c === "'") lit(quoted(c, false), false);
      else if (c === '"') add(quoted(c, false));
      else if (c === ";") { stmts.push(cur); cur = ""; i++; } // boundary ONLY at top level outside quotes/comments/dollar bodies
      else if (c === "\\") bad(); // bare top-level backslash (psql \gexec etc.) -> fail closed
      else { add(c); i++; }
    }
  } catch (e) { return { ok: false, error: (e as Error).message }; }
  stmts.push(cur);
  return { ok: true, statements: stmts, bodyStatements: body, lits, bsLit: fl.bsLit };
}
function tsUnion(src: string, name: string): { members: string[] } | "missing" | "open" {
  const { flat, top } = scanTs(src), hits = [...top.matchAll(new RegExp(`\\bexport\\s+type\\s+${name}\\s*=`, "g"))];
  if (hits.length > 1) return "missing"; // duplicate declarations (decoys) fail closed
  const mentions = (flat.match(new RegExp(`\\btype\\s+${name}\\b`, "g")) ?? []).length + (flat.match(new RegExp(`\\bexport\\s*(?:type\\s*)?\\{[^}]*\\b${name}\\b`, "g")) ?? []).length;
  if (hits.length === 0) return mentions === 0 ? "missing" : "open";
  if (mentions !== 1) return "open"; // generic / declare / namespace / re-export forms beside the canonical one
  const from = hits[0]!.index! + hits[0]![0].length, end = top.indexOf(";", from);
  if (end < 0) return "missing";
  const parts = top.slice(from, end).split("|").map((x) => x.trim());
  if (parts[0] === "") parts.shift();
  return parts.length > 0 && parts.every((x) => /^"[^"\\]+"$/.test(x)) ? { members: parts.map((x) => x.slice(1, -1)) } : "open";
}
const setEq = (a: string[], b: string[]) => a.length === b.length && new Set(a).size === a.length && b.every((x) => a.includes(x));
const sqlList = (s: string, lits: string[]) => [...s.matchAll(/'([^']*)'/g)].map((m) => { const k = /^@(\d+)@$/.exec(m[1]!); return k ? (lits[+k[1]!] ?? "") : m[1]!; });
const sqlFiles = (d: string): string[] => !existsSync(d) ? [] : readdirSync(d, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1)).flatMap((e) => e.isDirectory() ? sqlFiles(join(d, e.name)) : e.name.endsWith(".sql") ? [join(d, e.name)] : []);

export function checkVocabDrift(root: string, baseDir?: string): string[] {
  const errs: string[] = [], vp = join(root, "schemas/vocab.json");
  if (!existsSync(vp)) return ["VOCAB_REGISTRY_MISSING: schemas/vocab.json"];
  let v: Record<string, unknown>;
  try { v = JSON.parse(readFileSync(vp, "utf8")) as Record<string, unknown>; } catch { return ["VOCAB_REGISTRY_INVALID: schemas/vocab.json is not JSON"]; }
  if (v.schema_version !== "bp-vocab/1") errs.push(`VOCAB_SCHEMA_VERSION: ${String(v.schema_version)}`);
  const list = (k: string): string[] => (Array.isArray(v[k]) && (v[k] as unknown[]).every((x) => typeof x === "string") ? (v[k] as string[]) : (errs.push(`VOCAB_REGISTRY_INVALID: ${k} must be string[]`), []));
  for (const k of ["verdicts", "trust_states", "receipt_verdicts", "non_pass_receipt_states", "reason_codes", "precision_tiers", "hold_states", "languages", "symbol_kinds", "risk_tiers", "non_omittable_risks"]) {
    const a = list(k);
    if (new Set(a).size !== a.length) errs.push(`VOCAB_DUPLICATE: ${k}`);
    if (!["languages", "symbol_kinds", "non_omittable_risks"].includes(k)) for (const c of a) if (!(k === "risk_tiers" ? /^R[0-3]$/ : UPPER).test(c)) errs.push(`VOCAB_BAD_CODE: ${k}.${c.slice(0, 40)}`);
  }
  const verdicts = list("verdicts"), reasons = list("reason_codes"), map = (v.trust_state_to_verdict ?? {}) as Record<string, { verdict?: string; reason_code?: string }>;
  if (!setEq(Object.keys(map), list("trust_states"))) errs.push("VOCAB_TS_DRIFT: trust_state_to_verdict keys != trust_states");
  for (const [k, m] of Object.entries(map)) if (!verdicts.includes(m.verdict ?? "") || !reasons.includes(m.reason_code ?? "")) errs.push(`VOCAB_TS_DRIFT: trust_state_to_verdict.${k} outside closed verdicts/reason_codes`);
  for (const [name, file, key] of TS_UNIONS) {
    const fp = join(root, file); let u: ReturnType<typeof tsUnion>;
    try { u = tsUnion(existsSync(fp) ? readFileSync(fp, "utf8") : "", name); } catch { errs.push(`VOCAB_TS_LEX_ERROR: ${file}`); continue; }
    if (u === "missing") { errs.push(`VOCAB_TS_DRIFT: ${name} declaration missing or not unique in ${file}`); continue; }
    if (u === "open") { errs.push(`VOCAB_OPEN_UNION: ${name} in ${file}`); continue; }
    if (!setEq(u.members, list(key))) errs.push(`VOCAB_TS_DRIFT: ${name} members [${u.members.join(",")}] != vocab.${key}`);
  }
  if (baseDir && existsSync(join(baseDir, "schemas/vocab.json"))) {
    try {
      const base = JSON.parse(readFileSync(join(baseDir, "schemas/vocab.json"), "utf8")) as Record<string, unknown>;
      for (const k of APPEND_ONLY) if (Array.isArray(base[k])) for (const c of base[k] as unknown[]) if (typeof c === "string" && !list(k).includes(c)) errs.push(`VOCAB_REMOVAL_FORBIDDEN: ${k}.${c.slice(0, 40)}`);
    } catch { errs.push("VOCAB_REGISTRY_INVALID: base schemas/vocab.json is not JSON"); }
  }
  const files = sqlFiles(join(root, "migrations")), rel = (f: string) => relative(root, f).split(sep).join("/");
  const sql: { r: string; sts: string[]; body: string[]; lits: string[] }[] = [];
  for (const f of files) { const r = cleanSql(readFileSync(f, "utf8"), RELEASED_HOLD_DO_OK.has(rel(f))); if (r.ok) { sql.push({ r: rel(f), sts: r.statements, body: r.bodyStatements, lits: r.lits }); if (r.bsLit && RELEASED_PINNED_SHA256[rel(f)] !== createHash("sha256").update(readFileSync(f)).digest("hex")) errs.push(`VOCAB_SQL_LEX_ERROR: backslash literal forbidden in ${rel(f)}`); } else errs.push(`VOCAB_SQL_LEX_ERROR: ${rel(f)}`); }
  const forbidden = (st: string) => /\bEXECUTE\b/i.test(st) || (/\bCREATE\s+(?:OR\s+REPLACE\s+)?TYPE\b/i.test(st) && /\bENUM\b/i.test(st)) || (/\bALTER\s+TYPE\b/i.test(st) && /\bADD\s+VALUE\b/i.test(st));
  const PH = /\bprovisional_holds\b/i, hold = list("hold_states"), g4 = "migrations/overlay/0004_engine_wiring.sql", g2 = "migrations/overlay/0002_operational_tables.sql";
  const sha = (p: string) => createHash("sha256").update(readFileSync(p)).digest("hex");
  const ledger = (dir: string): Map<string, string> | null => { // strict parse; any malformed line fails closed
    const lp = join(dir, "migrations/RELEASED"); if (!existsSync(lp)) return null; const m = new Map<string, string>();
    for (const raw of readFileSync(lp, "utf8").split("\n")) { const ln = raw.trimEnd(); if (ln === "" || ln.startsWith("#")) continue; const e = /^([0-9a-f]{64})  (\S+)$/.exec(ln); if (!e) { errs.push("VOCAB_SQL_CHECK_DRIFT: invalid RELEASED line"); continue; } if (m.has(e[2]!)) errs.push("VOCAB_SQL_CHECK_DRIFT: duplicate RELEASED entry"); m.set(e[2]!, e[1]!); }
    return m;
  };
  const cur = ledger(root);
  if (cur) for (const [p, h] of cur) if (!existsSync(join(root, p)) || sha(join(root, p)) !== h) errs.push(`VOCAB_SQL_CHECK_DRIFT: RELEASED ledger mismatch ${p}`);
  if (baseDir && existsSync(join(baseDir, "migrations/RELEASED"))) { const b = ledger(baseDir); if (b) for (const [p, h] of b) if (!cur || cur.get(p) !== h) errs.push(`VOCAB_SQL_CHECK_DRIFT: RELEASED ledger append-only violation ${p}`); }
  for (const x of sql) {
    const all = [...x.sts, ...x.body];
    for (const st of all) if ((/^\s*DO\b/i.test(st) && (!/^\s*DO(?:\s+LANGUAGE\s+\w+)?\s*\$\$/i.test(st) || st.includes("'@"))) || (/\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:FUNCTION|PROCEDURE)\b/i.test(st) && (!/\bAS\s*\$\$/i.test(st) || /\bAS\s*(?:E)?'@/i.test(st))) || /\b(?:standard_conforming_strings|backslash_quote|set_config|pg_settings)\b/i.test(st)) errs.push(`VOCAB_SQL_LEX_ERROR: ${x.r}`);
    if (x.lits.some((l) => /standard_conforming_strings|backslash_quote|set_config|pg_settings/i.test(l))) errs.push(`VOCAB_SQL_LEX_ERROR: ${x.r}`);
    const pin = RELEASED_PINNED_SHA256[x.r]; if (pin && sha(join(root, x.r)) !== pin) errs.push(`VOCAB_SQL_CHECK_DRIFT: released migration ${x.r} hash mismatch`); // non-dollar routine code is unlexable -> fail closed
    for (const st of all) for (const h of st.matchAll(/\bprecision_tier\s+IN\s*\(([^)]*)\)/gi)) if (!setEq(sqlList(h[1]!, x.lits), list("precision_tiers"))) errs.push(`VOCAB_SQL_CHECK_DRIFT: precision_tier in ${x.r}`);
    if (!RELEASED_ENUM_OK.has(x.r) && all.some(forbidden)) errs.push(`VOCAB_NEW_SQL_ENUM_FORBIDDEN: ${x.r}`);
    if (!RELEASED_HOLD_FILES.has(x.r)) { if (all.some((st) => PH.test(st))) errs.push(`VOCAB_SQL_CHECK_DRIFT: unreleased migration touches provisional_holds (${x.r}); update vocab + audited hold-migration allowlist`); if (x.lits.some((l) => /provisional_holds/i.test(l))) errs.push(`VOCAB_SQL_CHECK_DRIFT: unreleased migration literal references provisional_holds (${x.r})`); continue; }
    if (x.body.some((st) => PH.test(st))) errs.push(`VOCAB_SQL_CHECK_DRIFT: provisional_holds inside routine/dollar body in ${x.r}`);
    const hs = x.sts.filter((st) => PH.test(st)), checks = hs.flatMap((st) => [...st.matchAll(/\bCHECK\s*\(((?:[^()]|\([^()]*\))*)\)/gi)].map((m) => m[1]!)), tokens = hs.reduce((a, st) => a + (st.match(/\bCHECK\b/gi) ?? []).length, 0);
    if (hs.some((st) => /\b(?:RENAME|DOMAIN)\b|\bALTER\s+COLUMN\s+"?status"?\b|\bDROP\s+(?:TABLE|COLUMN)\b/i.test(st))) errs.push(`VOCAB_SQL_CHECK_DRIFT: forbidden DDL on provisional_holds in ${x.r}`);
    if (x.r === g2) { // released 0002: exactly one CREATE TABLE IF NOT EXISTS with the 2 inline mode/status CHECKs (status superseded by 0004)
      if (hs.length !== 1 || !/^\s*CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+provisional_holds\s*\(/i.test(hs[0]!) || tokens !== 2 || checks.length !== 2 || /\b(?:DROP|ALTER)\b/i.test(hs[0]!)) errs.push(`VOCAB_SQL_CHECK_DRIFT: ${x.r} provisional_holds is not the single released CREATE TABLE with exactly 2 CHECKs`);
      continue;
    }
    if (x.r !== g4) { if (tokens || checks.length || hs.some((st) => /\b(?:DROP|TYPE)\b/i.test(st) || !/^\s*ALTER\s+TABLE\s+provisional_holds\s+ALTER\s+COLUMN\s+allowed_humans\s+SET\s+DEFAULT\b/i.test(st))) errs.push(`VOCAB_SQL_CHECK_DRIFT: unexpected DDL/CHECK on provisional_holds in ${x.r}`); continue; }
    if (tokens !== checks.length || checks.length !== 1) errs.push(`VOCAB_SQL_CHECK_DRIFT: ${x.r} CHECK token count ${tokens} != parsed CHECKs ${checks.length} (must be exactly 1)`);
    const m = checks.length === 1 ? /^\s*"?status"?\s+IN\s*\(([^()]*)\)\s*$/i.exec(checks[0]!) : null;
    if (!m || !hs.some((st) => /\bADD\s+CONSTRAINT\s+provisional_holds_status_check\s+CHECK\b/i.test(st))) errs.push(`VOCAB_SQL_CHECK_DRIFT: provisional_holds status CHECK in ${x.r} is not the single canonical provisional_holds_status_check IN (...)`);
    else if (!setEq(sqlList(m[1]!, x.lits), hold)) errs.push("VOCAB_SQL_CHECK_DRIFT: provisional_holds status CHECK != vocab.hold_states");
    { const j = hs.join(";"), dr = [...j.matchAll(/\bDROP\s+CONSTRAINT\b/gi)], ad = [...j.matchAll(/\bADD\s+CONSTRAINT\b/gi)]; if (dr.length !== 1 || ad.length !== 1 || dr[0]!.index! > ad[0]!.index!) errs.push(`VOCAB_SQL_CHECK_DRIFT: ${x.r} must have exactly one DROP CONSTRAINT before the single ADD CONSTRAINT on provisional_holds`); }
    if (!hs.some((st) => /\bDROP\s+CONSTRAINT\s+IF\s+EXISTS\s+provisional_holds_status_check\b/i.test(st))) errs.push(`VOCAB_SQL_CHECK_DRIFT: ${x.r} must drop the superseded provisional_holds_status_check`);
  }
  if (!sql.some((x) => x.r === g4)) errs.push("VOCAB_SQL_CHECK_DRIFT: provisional_holds status CHECK not found");
  return errs;
}
if (import.meta.main) { const e = checkVocabDrift(process.argv[2] ?? process.cwd(), process.argv[3]); console.log(e.length ? e.join("\n") : "PASS vocab drift"); process.exit(e.length ? 1 : 0); }
