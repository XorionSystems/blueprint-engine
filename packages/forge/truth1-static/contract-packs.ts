import { cleanMcpText, fitMcpBytes } from "./boundary-compat.ts";

/** Pillars #5/#6: 6 version-pinned zero-dep contract packs, 10-line PR contract diff, 3-gear speed router. */
export interface PackFile { path: string; text: string }
export interface PackFinding { pack: string; rule: string; path: string; witness: string }
interface Pack { id: string; version: string; rules: { rule: string; test: (f: PackFile) => string | null }[] }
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
export const PACK_REGISTRY: Pack[] = [
  { id: "pg-pgbouncer-tx", version: "1.0.0", rules: [{ rule: "no-session-state", test: m(/\b(?:LISTEN\s+\w+|pg_(?:try_)?advisory_lock\(|PREPARE\s+\w+\s+AS)|(?:^|;)\s*SET\s+(?!LOCAL\b)\w+(?:\s+\w+)?\s*(?:=|\bTO\b)/i, "session state breaks PgBouncer transaction pooling") }] },
  { id: "sqlite-wal-fk", version: "1.0.0", rules: [{ rule: "fk-pragma", test: lack(/sqlite|new Database\(/i, /foreign_keys\s*=\s*(ON|1)/i, "SQLite opened without PRAGMA foreign_keys=ON") }, { rule: "wal", test: lack(/new Database\(/, /journal_mode\s*=\s*WAL/i, "SQLite without WAL") }] },
  { id: "stripe-webhook-idempotency", version: "1.0.0", rules: [{ rule: "verify-signature", test: lack(/stripe/i, /constructEvent|verifyHeader/, "webhook without signature verification") }, { rule: "dedupe-event-id", test: (f) => { const lc = f.text.toLowerCase(); return lc.includes("stripe") && lc.includes("webhook") && !/event\.id|processed_events|idempotency/i.test(f.text) ? `${f.path}: webhook handler without event.id dedupe` : null; } }] },
  { id: "aws-iam-ddb-eb", version: "1.0.0", rules: [{ rule: "iam-wildcard", test: m(/["']?(?:Action|Resource)["']?\s*:[\s\[]*["'](?:\*|[a-z0-9-]+:\*)["']/i, "IAM wildcard") }, { rule: "putevents-failed", test: lack(/PutEvents/, /FailedEntryCount/, "EventBridge PutEvents without FailedEntryCount check") }] },
  { id: "react-next-boundary", version: "1.0.0", rules: [{ rule: "client-server-leak", test: (f) => (hasLeadingUseClient(f.text) && /server-only|process\.env\.(?!NEXT_PUBLIC_|NODE_ENV\b)\w+|from ["'](node:)?fs["']/.test(f.text) ? `${f.path}: "use client" module touches server-only code/env` : null) }] },
  { id: "cpp23-abi-spsc", version: "1.0.0", rules: [{ rule: "abi-std-types", test: abiStdTypes }, { rule: "spsc-false-sharing", test: lack(/\bSPSC\b|spsc/i, /alignas\(/, "SPSC indices without alignas cache-line padding") }] },
];
export const listContractPacks = () => PACK_REGISTRY.map((p) => ({ id: `${p.id}@${p.version}`, rules: p.rules.map((r) => r.rule) }));
export function evaluateContractPacks(files: PackFile[], only?: string[]): PackFinding[] {
  const out: PackFinding[] = [];
  const known = (id: string) => PACK_REGISTRY.some((p) => id === p.id || id === `${p.id}@${p.version}`);
  const unknown = only?.find((id) => !known(id));
  if (unknown !== undefined) throw new Error(`unknown contract pack: ${unknown.slice(0, 60)}`);
  for (const p of PACK_REGISTRY) if (!only || only.includes(p.id) || only.includes(`${p.id}@${p.version}`))
    for (const f of files) for (const r of p.rules) { const w = r.test(f); if (w) out.push({ pack: `${p.id}@${p.version}`, rule: r.rule, path: f.path, witness: w }); }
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
export function selectSpeedGear(changed: string[]): "gear1_inner" | "gear2_pr" | "gear3_risk" {
  if (changed.some((p) => /(^|\/)(migrations?|auth|billing|payments?|iam|abi)\b|\.sql$|schema|secret/i.test(p))) return "gear3_risk";
  return changed.every((p) => /\.(md|txt)$|(^|\/)tests?\//.test(p)) && changed.length <= 3 ? "gear1_inner" : "gear2_pr";
}
