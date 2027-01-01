import { cleanMcpText, fitMcpBytes } from "./boundary-compat.ts";
import { maxGear, scoreMergeRisk, selectSpeedGear, type MergeRiskInput, type SpeedGear } from "./merge-risk.ts";
export { selectSpeedGear };

/** Pillars #5/#6: 6 version-pinned zero-dep contract packs, 10-line PR contract diff, 3-gear speed router. */
export interface PackFile { path: string; text: string }
export interface PackFinding { pack: string; rule: string; path: string; witness: string }
interface Pack { id: string; version: string; rules: { rule: string; test: (f: PackFile, o?: EvaluatePacksOptions) => string | null }[] }
export interface EvaluatePacksOptions { includeTests?: boolean; sqlDialect?: "auto" | "postgres" | "non-postgres"; repoStacks?: readonly string[] }
const TEST_PATH_RE = /(?:^|\/)(?:tests?|__tests__|specs?|fixtures?|testdata|__mocks__|mocks?|e2e|integration-tests)\/|(?:^|\/)queries\/[0-9]+_stateless\/|\.(?:test|spec)\.[a-z0-9]+$|_test\.[a-z0-9]+$|(?:^|\/)test_[^/]+\.[a-z0-9]+$/i;
/** O(n) scanner: skips whitespace, line and block comments, then checks for the directive. */
export function hasLeadingUseClient(src: string): boolean {
  let i = 0;
  for (;;) {
    while (i < src.length && /\s/.test(src[i]!)) i++;
    if (src.startsWith("//", i)) { const e = src.indexOf("\n", i); if (e < 0) return false; i = e; }
    else if (src.startsWith("/*", i)) { const e = src.indexOf("*/", i + 2); if (e < 0) return false; i = e + 2; }
    else break;
  }
  return src.startsWith('"use client"', i) || src.startsWith("'use client'", i);
}
const WS = /[ \t\r\n\f\v]/;
/** Strict O(n) scanner (no regex backtracking): memoised monotone finders keep repeated `extern "C"{` linear. */
function abiStdTypes(f: PackFile): string | null {
  const t = f.text, n = t.length, memo = (find: (from: number) => number) => { let c = -2; return (from: number): number => (c === -1 ? -1 : c >= from ? c : (c = find(from))); };
  const close = memo((i) => t.indexOf("}", i)), semi = memo((i) => t.indexOf(";", i)), open = memo((i) => t.indexOf("{", i));
  const std = memo((from) => { for (let i = t.indexOf("std::", from); i >= 0; i = t.indexOf("std::", i + 1)) if ((i === 0 || !/\w/.test(t[i - 1]!)) && /^(?:string|vector|map)/.test(t.slice(i + 5, i + 11))) return i; return -1; });
  const skip = (i: number) => { while (i < n && WS.test(t[i]!)) i++; return i; };
  for (let e = t.indexOf("extern"); e >= 0; e = t.indexOf("extern", e + 6)) {
    const a = skip(e + 6);
    if (a === e + 6 || !t.startsWith('"C"', a)) continue;
    const b = skip(a + 3), hit = (end: number, from: number) => { const s = std(from); return s >= 0 && (end < 0 || s < end) ? `${f.path}: std type across extern C ABI (${t.slice(e, e + 40)})` : null; };
    const w = t[b] === "{" ? hit(close(b + 1), b + 1) : null; if (w) return w;
    const x = semi(a + 3), y = open(a + 3), end = x < 0 ? y : y < 0 ? x : Math.min(x, y), w2 = hit(end, a + 3); if (w2) return w2;
  }
  return null;
}
const m = (re: RegExp, w: string) => (f: PackFile) => { const x = re.exec(f.text); return x ? `${f.path}: ${w} (${x[0].slice(0, 40)})` : null; };
const lack = (when: RegExp, need: RegExp, w: string) => (f: PackFile) => (when.test(f.text) && !need.test(f.text) ? `${f.path}: ${w}` : null);
/** O(n) single-pass comment stripper (no backtracking): drops line, block and (for .sql) `--` comments outside string and JS regex literals; keeps newlines. `py` keeps `//` (floor division). */
const RX_KW = /(?:^|[^\w$.])(?:return|case|throw|typeof|void|in|of|delete|new|else|do|yield|await)$/;
export function stripComments(src: string, sql = false, py = false): string {
  const parts: string[] = []; let i = 0, noRx = -1, lastSig = "\n", lastSigPos = -1; const n = src.length;
  const sig = (end: number) => { lastSig = src[end]!; lastSigPos = end; };
  while (i < n) {
    const c = src[i]!;
    if (c === "/" && src[i + 1] === "/" && !py || sql && c === "-" && src[i + 1] === "-") { while (i < n && src[i] !== "\n") i++; parts.push(" "); }
    else if (c === "/" && src[i + 1] === "*" && !py) { const e = src.indexOf("*/", i + 2); const j = e < 0 ? n : e + 2; const nl = src.slice(i, j).replace(/[^\n]/g, ""); parts.push(" " + nl); if (nl) lastSig = "\n"; i = j; }
    else if (c === '"' || c === "'" || c === "`") { let j = i + 1; while (j < n && src[j] !== c && (c === "`" || src[j] !== "\n")) j += src[j] === "\\" ? 2 : 1; j = Math.min(j + 1, n); parts.push(src.slice(i, j)); sig(j - 1); i = j; }
    else if (c === "\\") { const j = Math.min(i + 2, n); parts.push(src.slice(i, j)); sig(j - 1); i = j; }
    else if (c === "/" && !sql && !py && i >= noRx && regexAllowed(src, lastSig, lastSigPos)) {
      let j = i + 1, cls = false;
      while (j < n && src[j] !== "\n" && (cls || src[j] !== "/")) { const d = src[j]; if (d === "\\") j++; else if (d === "[") cls = true; else if (d === "]") cls = false; j++; }
      if (j < n && src[j] === "/") { j++; while (j < n && /[a-z]/i.test(src[j]!)) j++; parts.push(src.slice(i, j)); sig(j - 1); i = j; }
      else { noRx = j; parts.push(c); sig(i); i++; }
    }
    else { parts.push(c); if (c === "\n") lastSig = "\n"; else if (c !== " " && c !== "\t") sig(i); i++; }
  }
  return parts.join("");
}
/** True when a `/` after the last significant char starts a regex literal (not division). Reads only flat `src`. */
function regexAllowed(src: string, lastSig: string, pos: number): boolean {
  if (lastSig === "\n" || "=([,:;!&|?{}~+-*%^<>".includes(lastSig)) return true;
  return RX_KW.test(src.slice(Math.max(0, pos - 10), pos + 1));
}
const CODE_CACHE = new WeakMap<PackFile, { path: string; text: string; out: string }>();
const code = (f: PackFile) => { const c = CODE_CACHE.get(f); if (c && c.path === f.path && c.text === f.text) return c.out; const out = stripComments(f.text, /\.sql$/i.test(f.path), /\.py$/i.test(f.path)); CODE_CACHE.set(f, { path: f.path, text: f.text, out }); return out; };
const mc = (re: RegExp, w: string) => (f: PackFile) => { const x = re.exec(code(f)); return x ? `${f.path}: ${w} (${x[0].slice(0, 40)})` : null; };
const SERVER_MOD = /^(?:node:)?(?:fs|fs\/promises|crypto|child_process|net|tls|dns|pg|postgres|bun:sqlite)$/;
/** "use client" leak: server-only marker, private env, or a value (non-type) import of a Node/DB module or `/server/` path. */
function clientLeak(f: PackFile): string | null {
  if (!hasLeadingUseClient(f.text)) return null;
  const t = code(f), w = (x: string) => `${f.path}: "use client" module touches server-only code/env (${x.slice(0, 40).trim()})`;
  const a = /server-only|process\.env\.(?!NEXT_PUBLIC_|NODE_ENV\b)\w+|\brequire\(\s*["'](?:node:)?(?:fs|child_process|pg|bun:sqlite)["']\s*\)/.exec(t); if (a) return w(a[0]);
  const bare = /\bimport\s*["']((?:node:)?fs)["']/.exec(t); if (bare) return w(bare[0]);
  for (const x of t.matchAll(/\bimport\s+(?!type\b)(\*\s+as\s+\w+|\w+(?:\s*,\s*\{[^{}]*\})?|\{[^{}]*\})\s*from\s*["']([^"']+)["']/g)) {
    const spec = x[1]!, from = x[2]!;
    if (!SERVER_MOD.test(from) && !/(?:^|\/)server(?:\/|\.[cm]?[jt]sx?$|$)|\.server(?:\.[cm]?[jt]sx?)?$|(?:^|\/)server[-_](?:db|auth|utils?|lib|client|config|session|env|store|repo|pool|queries|secrets?)(?:\.[cm]?[jt]sx?)?$/i.test(from)) continue;
    if (spec.startsWith("{") && spec.slice(1, -1).split(",").every((p) => !p.trim() || /^type\s/.test(p.trim()))) continue;
    return w(x[0]);
  }
  return null;
}
const isWebhook = (f: PackFile, t: string) => /stripe/i.test(`${f.path}\n${t}`) && (/webhook|stripe-signature/i.test(`${f.path}\n${t}`) || /(?:\bcase\s*|[=!]==?\s*|\.on\(\s*)["\'`](?:checkout\.session|payment_intent|invoice|customer\.subscription|charge)\.[a-z_.]+["\'`]|["\'`](?:checkout\.session|payment_intent|invoice|customer\.subscription|charge)\.[a-z_.]+["\'`]\s*:/.test(t));
const stripeRule = (bad: (t: string) => boolean, w: string) => (f: PackFile) => { const t = code(f); return isWebhook(f, t) && bad(t) ? `${f.path}: ${w}` : null; };
// Non-.sql: UPPERCASE SQL keywords only (lowercase SQL inside TS strings is an intentional FP trade-off); only the pg_*advisory_lock function stays case-insensitive.
const PG_CODE = /\b(?:LISTEN\s+\w+|PREPARE\s+\w+\s+AS\b|CREATE\s+TEMP(?:ORARY)?\s+TABLE\b|RESET\s+ALL\b|DEALLOCATE\s+(?:ALL|\w+))|(?:^|[;`"'])\s*SET\s+(?:SESSION\s+)?(?!LOCAL\b|TRANSACTION\b)[a-zA-Z_][\w.]*(?:\s+[a-zA-Z_][\w.]*)?\s*(?:=|\bTO\b)/;
const PG_ADV = /\bpg_(?:try_)?advisory_lock\s*\(/i;
const NON_PG_PATH = /(?:^|\/)(?:clickhouse|ch_queries|0_stateless|1_stateful)\//i;
const NON_PG_ENGINE = /\)\s*ENGINE\s*=\s*(?:(?:Replicated)?(?:MergeTree|ReplacingMergeTree|SummingMergeTree|AggregatingMergeTree|CollapsingMergeTree|Memory|Null|Distributed|Log|TinyLog|StripeLog|Buffer)|InnoDB|MyISAM)\b/;
const NON_PG_SQL = /\bFORMAT\s+(?:TabSeparated|JSONEachRow|Pretty|RowBinary|Native|Vertical)\b|\bsystem\.(?:parts|merges|mutations|merge_tree_settings)\b|\bAUTO_INCREMENT\b|\bSET\s+@@(?:GLOBAL|SESSION)\.|\bDELIMITER\s+\/\/|\bPRAGMA\s+enable_profiling\b|\bINSTALL\s+\w+\s*;\s*LOAD\b|\bUSE\s+WAREHOUSE\b|\bALTER\s+SESSION\b/i;
const PG_SQL_ONLY = /(?:^|;)\s*LISTEN\s+\w+\s*(?:;|$)|\bpg_(?:try_)?advisory_lock\s*\(/i;
const PG_SQL_SHARED = /\b(?:PREPARE\s+\w+\s+AS\b|CREATE\s+TEMP(?:ORARY)?\s+TABLE\b|RESET\s+ALL\b|DEALLOCATE\s+(?:ALL|\w+))/i;
const PG_SQL_SET = /(?:^|[;`"'])\s*SET\s+(SESSION\s+)?(?!LOCAL\b|TRANSACTION\b)([a-z_][a-z0-9_.]*)(?:\s+[a-z_][a-z0-9_.]*)?\s*(?:=|\bTO\b)/gi;
const PG_GUC = /^(?:search_path|statement_timeout|lock_timeout|idle_in_transaction_session_timeout|work_mem|maintenance_work_mem|effective_cache_size|synchronous_commit|application_name|role|session_authorization|row_security|default_transaction_isolation|default_transaction_read_only|timezone|time|client_encoding|client_min_messages|standard_conforming_strings|extra_float_digits|bytea_output|datestyle|intervalstyle|enable_\w+|random_page_cost|jit|max_parallel_\w+|temp_buffers|check_function_bodies|xmloption|pg_\w+)$/i;
const PG_STACK_RE = /postgres|\bpg\b|pgbouncer|supabase|neon|cockroach|timescale/i;
const NON_PG_STACK_RE = /clickhouse|mysql|mariadb|snowflake|duckdb|sqlite|bigquery|trino|presto|databricks|hive|mssql|sqlserver|oracle/i;
const pgSessionState = (f: PackFile, o?: EvaluatePacksOptions) => {
  const t = code(f), d = o?.sqlDialect ?? "auto", stacks = o?.repoStacks;
  const hasStacks = Boolean(stacks && stacks.length > 0), stackIsPg = hasStacks && stacks!.some((s) => PG_STACK_RE.test(s));
  const stackNonPg = d === "auto" && hasStacks && !stackIsPg && stacks!.some((s) => NON_PG_STACK_RE.test(s));
  let x: RegExpExecArray | null;
  if (/\.sql$/i.test(f.path)) {
    const q = t.replace(/'(?:''|[^'])*'/g, "''");
    x = PG_SQL_ONLY.exec(q);
    if (!x) {
      if (d === "auto" && (stackNonPg || NON_PG_PATH.test(f.path.replace(/\\/g, "/")) || NON_PG_ENGINE.test(q) || NON_PG_SQL.test(q))) return null;
      x = PG_SQL_SHARED.exec(t);
      if (!x) for (const m of t.matchAll(PG_SQL_SET)) if (d === "postgres" || stackIsPg || m[1] || m[2]!.includes(".") || PG_GUC.test(m[2]!)) { x = m; break; }
    }
  } else {
    // Positive non-PG stacks gate only the shared-syntax patterns; PG_ADV is PG-only and always flags.
    x = stackNonPg ? PG_ADV.exec(t) : (PG_CODE.exec(t) ?? PG_ADV.exec(t));
  }
  return x ? `${f.path}: session state breaks PgBouncer transaction pooling (${x[0].slice(0, 40)})` : null;
};
export const PACK_REGISTRY: Pack[] = [
  { id: "pg-pgbouncer-tx", version: "1.0.0", rules: [{ rule: "no-session-state", test: pgSessionState }] },
  { id: "sqlite-wal-fk", version: "1.0.0", rules: [{ rule: "fk-pragma", test: lack(/\bnew\s+Database(?:Sync)?\s*\(|\b(?:bun|node):sqlite\b|\bbetter-sqlite3\b|\bsqlite3\.(?:Database|connect)\b|\b(?:require\(\s*["']sqlite3?["']|from\s+["']sqlite3?["'])|^[ \t]*(?:import|from)[ \t]+(?:sqlite3|aiosqlite)\b|\baiosqlite\.connect\s*\(|\bsql\.Open\(\s*["']sqlite3?["']|\b(?:SQLite|window)\.openDatabase(?:Sync|Async)?\s*\(/im, /foreign_keys\s*=\s*(ON|1)/i, "SQLite opened without PRAGMA foreign_keys=ON") }, { rule: "wal", test: lack(/new Database\(/, /journal_mode\s*=\s*WAL/i, "SQLite without WAL") }] },
  { id: "stripe-webhook-idempotency", version: "1.0.0", rules: [{ rule: "verify-signature", test: stripeRule((t) => !/\b(?:constructEvent|verifyHeader)(?:Async)?\b/.test(t), "webhook without signature verification") }, { rule: "dedupe-event-id", test: stripeRule((t) => !(/\bprocessed_events\b|\bwebhook_events\b|idempotenc|\bON\s+CONFLICT\b/i.test(t) || (/\b(?:event|evt|ev|webhookEvent)\.id\b/.test(t) && /\b(?:seen|processed|dedupe|processedEvents)\b/i.test(t))), "webhook handler without event.id dedupe") }] },
  { id: "aws-iam-ddb-eb", version: "1.0.0", rules: [{ rule: "iam-wildcard", test: m(/["']?(?:Action|Resource)["']?\s*:[\s\[]*["'](?:\*|[a-z0-9-]+:\*)["']/i, "IAM wildcard") }, { rule: "putevents-failed", test: (f) => { const t = code(f); return /\b(?:PutEvents|putEvents|PutEventsCommand)\b/.test(t) && !/\bFailedEntryCount\b/.test(t) ? `${f.path}: EventBridge PutEvents without FailedEntryCount check` : null; } }] },
  { id: "react-next-boundary", version: "1.0.0", rules: [{ rule: "client-server-leak", test: clientLeak }] },
  { id: "cpp23-abi-spsc", version: "1.0.0", rules: [{ rule: "abi-std-types", test: abiStdTypes }, { rule: "spsc-false-sharing", test: lack(/\bSPSC\b|spsc/i, /alignas\(/, "SPSC indices without alignas cache-line padding") }] },
];
export const listContractPacks = () => PACK_REGISTRY.map((p) => ({ id: `${p.id}@${p.version}`, rules: p.rules.map((r) => r.rule) }));
export function evaluateContractPacks(files: PackFile[], only?: string[], opts?: EvaluatePacksOptions): PackFinding[] {
  const out: PackFinding[] = [];
  const known = (id: string) => PACK_REGISTRY.some((p) => id === p.id || id === `${p.id}@${p.version}`);
  const unknown = only?.find((id) => !known(id));
  if (unknown !== undefined) throw new Error(`unknown contract pack: ${unknown.slice(0, 60)}`);
  for (const p of PACK_REGISTRY) if (!only || only.includes(p.id) || only.includes(`${p.id}@${p.version}`))
    for (const f of files) if (opts?.includeTests || !TEST_PATH_RE.test(f.path.replace(/\\/g, "/"))) for (const r of p.rules) { if (p.id === "pg-pgbouncer-tx" && opts?.sqlDialect === "non-postgres") continue; const w = r.test(f, opts); if (w) out.push({ pack: `${p.id}@${p.version}`, rule: r.rule, path: f.path, witness: w }); }
  return out;
}
export function formatCheckPacksMcpResult(findings: PackFinding[]) {
  const structuredContent = fitMcpBytes((chars, items) => ({
    _prefix: `bp_check_packs ${findings.length ? "FAIL" : "PASS"} ${findings.length}`, ok: findings.length === 0,
    findings: findings.slice(0, items).map((f) => ({ pack: f.pack, rule: f.rule, witness: cleanMcpText(f.witness.replace(/[^\x20-\x7e]/g, " "), chars) })),
  }), 6);
  return { content: [{ type: "text" as const, text: JSON.stringify(structuredContent) }], structuredContent };
}

export interface PrFinding { id: string; status: string; authority: string; confidence: number; witness?: string; repro?: string }
const STATUSES = new Set(["BREAKING", "SEMANTIC_DRIFT", "WARN", "ENV_MISSING", "BREAKING_CUTOVER", "UNSAFE_MIGRATION", "PROTOBUF_TAG_CHANGED"]);
const san = (s: string) => s.replace(/(?:https?:\/\/|www\.)\S+/gi, "(url)").replace(/@/g, "(at)").replace(/[^\x20-\x7e]|[`<>|\[\]\\]/g, " ").replace(/\s+/g, " ").trim().slice(0, 160);
export interface PrDiffResult { lines: string[]; shown: number; suppressed: number; blocking: boolean }
/** Selects reportable findings; `blocking` is true when any shown finding is not a mere WARN. */
export function evaluatePrContractDiff(findings: PrFinding[]): PrDiffResult {
  const shown = findings.filter((f) => STATUSES.has(f.status) && f.confidence >= 0.95 && f.confidence <= 1 && !(f.authority.toUpperCase() === "LEXICAL_CANDIDATE" && !f.witness?.trim()));
  const rows = shown.map((f) => `${f.status} (${san(f.authority)}) ${san(f.id)}${f.witness?.trim() ? ` - ${san(f.witness)}${f.repro?.trim() ? ` (repro: ${san(f.repro)})` : ""}` : ""}`);
  const lines = rows.length ? [`bp contract diff: ${rows.length} finding(s)`, ...rows].filter((l) => l.trim()).slice(0, 10) : [];
  return { lines, shown: shown.length, suppressed: findings.length - shown.length, blocking: shown.some((f) => f.status !== "WARN") };
}
export const formatPrContractDiff = (findings: PrFinding[]): string[] => evaluatePrContractDiff(findings).lines;
/** Risk-aware gear: the 3-axis score decides; an unscorable diff is always gear3_risk. never below the path-only `selectSpeedGear`. */
export const selectSpeedGearWithRisk = (input: MergeRiskInput): SpeedGear => maxGear(selectSpeedGear([...(input.changedPaths ?? [])]), scoreMergeRisk(input).gear);
