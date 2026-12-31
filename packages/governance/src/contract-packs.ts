/** Pillars #5/#6: 6 version-pinned zero-dep contract packs, 10-line PR contract diff, 3-gear speed router. */
export interface PackFile { path: string; text: string }
export interface PackFinding { pack: string; rule: string; path: string; witness: string }
interface Pack { id: string; version: string; rules: { rule: string; test: (f: PackFile) => string | null }[] }
const m = (re: RegExp, w: string) => (f: PackFile) => { const x = re.exec(f.text); return x ? `${f.path}: ${w} (${x[0].slice(0, 40)})` : null; };
const lack = (when: RegExp, need: RegExp, w: string) => (f: PackFile) => (when.test(f.text) && !need.test(f.text) ? `${f.path}: ${w}` : null);
export const PACK_REGISTRY: Pack[] = [
  { id: "pg-pgbouncer-tx", version: "1.0.0", rules: [{ rule: "no-session-state", test: m(/\b(LISTEN\s+\w+|pg_advisory_lock\(|PREPARE\s+\w+\s+AS|SET\s+(?!LOCAL)\w+\s*=)/, "session state breaks PgBouncer transaction pooling") }] },
  { id: "sqlite-wal-fk", version: "1.0.0", rules: [{ rule: "fk-pragma", test: lack(/sqlite|new Database\(/i, /foreign_keys\s*=\s*(ON|1)/i, "SQLite opened without PRAGMA foreign_keys=ON") }, { rule: "wal", test: lack(/new Database\(/, /journal_mode\s*=\s*WAL/i, "SQLite without WAL") }] },
  { id: "stripe-webhook-idempotency", version: "1.0.0", rules: [{ rule: "verify-signature", test: lack(/stripe/i, /constructEvent|verifyHeader/, "webhook without signature verification") }, { rule: "dedupe-event-id", test: lack(/stripe[\s\S]*webhook|webhook[\s\S]*stripe/i, /event\.id|processed_events|idempotency/i, "webhook handler without event.id dedupe") }] },
  { id: "aws-iam-ddb-eb", version: "1.0.0", rules: [{ rule: "iam-wildcard", test: m(/"(Action|Resource)"\s*:\s*"\*"/, "IAM wildcard") }, { rule: "putevents-failed", test: lack(/PutEvents/, /FailedEntryCount/, "EventBridge PutEvents without FailedEntryCount check") }] },
  { id: "react-next-boundary", version: "1.0.0", rules: [{ rule: "client-server-leak", test: (f) => (/^\s*["']use client["']/.test(f.text) && /server-only|process\.env\.(?!NEXT_PUBLIC_)\w+|from ["'](node:)?fs["']/.test(f.text) ? `${f.path}: "use client" module touches server-only code/env` : null) }] },
  { id: "cpp23-abi-spsc", version: "1.0.0", rules: [{ rule: "abi-std-types", test: m(/extern\s+"C"[^;{]*std::(string|vector|map)/, "std type across extern C ABI") }, { rule: "spsc-false-sharing", test: lack(/\bSPSC\b|spsc/i, /alignas\(/, "SPSC indices without alignas cache-line padding") }] },
];
export const listContractPacks = () => PACK_REGISTRY.map((p) => ({ id: `${p.id}@${p.version}`, rules: p.rules.map((r) => r.rule) }));
export function evaluateContractPacks(files: PackFile[], only?: string[]): PackFinding[] {
  const out: PackFinding[] = [];
  for (const p of PACK_REGISTRY) if (!only || only.includes(p.id) || only.includes(`${p.id}@${p.version}`))
    for (const f of files) for (const r of p.rules) { const w = r.test(f); if (w) out.push({ pack: `${p.id}@${p.version}`, rule: r.rule, path: f.path, witness: w }); }
  return out;
}
export function formatCheckPacksMcpResult(findings: PackFinding[]) {
  const structuredContent = { _prefix: `bp_check_packs ${findings.length ? "FAIL" : "PASS"} ${findings.length}`, ok: findings.length === 0, findings: findings.slice(0, 6).map((f) => ({ pack: f.pack, rule: f.rule, witness: f.witness.replace(/[^\x20-\x7e]/g, " ").slice(0, 160) })) };
  return { content: [{ type: "text" as const, text: JSON.stringify(structuredContent) }], structuredContent };
}

export interface PrFinding { id: string; status: string; authority: string; confidence: number; witness?: string; repro?: string }
const STATUSES = new Set(["BREAKING", "SEMANTIC_DRIFT", "WARN", "ENV_MISSING", "BREAKING_CUTOVER"]);
const san = (s: string) => s.replace(/[^\x20-\x7e]|[`<>|\[\]\\]/g, " ").replace(/\s+/g, " ").trim().slice(0, 160);
export function formatPrContractDiff(findings: PrFinding[]): string[] {
  const rows = findings.filter((f) => STATUSES.has(f.status) && f.confidence >= 0.95 && f.confidence <= 1 && !(f.authority === "LEXICAL_CANDIDATE" && !f.witness?.trim()))
    .map((f) => `${f.status} ${san(f.id)}${f.witness?.trim() ? ` - ${san(f.witness)}${f.repro?.trim() ? ` (repro: ${san(f.repro)})` : ""}` : ""}`);
  return rows.length ? [`bp contract diff: ${rows.length} finding(s)`, ...rows].filter((l) => l.trim()).slice(0, 10) : [];
}
export function selectSpeedGear(changed: string[]): "gear1_inner" | "gear2_pr" | "gear3_risk" {
  if (changed.some((p) => /(^|\/)(migrations?|auth|billing|payments?|iam|abi)\b|\.sql$|schema|secret/i.test(p))) return "gear3_risk";
  return changed.every((p) => /\.(md|txt)$|(^|\/)tests?\//.test(p)) && changed.length <= 3 ? "gear1_inner" : "gear2_pr";
}
