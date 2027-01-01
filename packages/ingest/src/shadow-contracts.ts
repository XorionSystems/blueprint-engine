/** Pillar #3: shadow contract inference + 1-line bugfix graduation (.blueprint/contracts.jsonl). Pure, network-free. */
export type RiskBoundary = "money" | "auth" | "schema_drop" | "external_send" | "abi_break" | "none";
export interface ShadowContract { id: string; rule: string; source: string; risk_boundary: RiskBoundary; evidence_score: number; human_confirm_required: boolean }
/** Fail closed: only an explicit "none" skips human confirmation; unknown labels require it. */
const needsConfirm = (r: string) => r !== "none";
const HEURISTICS: [RegExp, RiskBoundary, string, number][] = [
  [/\b(charge|refund|payout|cents|amount_cents|stripe)\b/i, "money", "monetary amounts keep unit and idempotency", 0.8],
  [/\b(authorize|requireAuth|auth_scope|jwt|permission)\b/i, "auth", "auth checks stay on every entry path", 0.75],
  [/\b(DROP\s+(TABLE|COLUMN)|TRUNCATE)\b/i, "schema_drop", "no live column/table is dropped in one step", 0.9],
  [/\b(sendEmail|sendSms|sendgrid|twilio|ses\.send|webhook\.post)\b/i, "external_send", "outbound sends are gated and deduplicated", 0.7],
  [/\bextern\s+"C"|__declspec\(dllexport\)/, "abi_break", "exported ABI symbols keep layout", 0.85],
  [/\b(assert|invariant|must|require)\b/i, "none", "asserted invariant holds", 0.5],
];
export function inferShadowContracts(files: { path: string; text: string }[], limit = 20): ShadowContract[] {
  const out: ShadowContract[] = [];
  for (const f of files) for (const [re, risk, rule, score] of HEURISTICS) {
    const hits = f.text.split("\n").filter((l) => re.test(l)).length;
    if (hits) out.push({ id: `shadow:${f.path}#${risk}`, rule, source: f.path, risk_boundary: risk, evidence_score: Math.min(1, +(score + Math.min(hits, 5) * 0.02).toFixed(2)), human_confirm_required: needsConfirm(risk) });
  }
  return out.sort((a, b) => b.evidence_score - a.evidence_score || a.id.localeCompare(b.id)).slice(0, limit);
}
/** Emits exactly one JSON line (JSON.stringify escapes newlines; raw U+2028/2029 escaped too). */
export function graduateBugfixContract(c: { id: string; rule: string; source: string; risk_boundary: RiskBoundary; evidence?: string }): string {
  const line = JSON.stringify({ schema: "bp-shadow-contract/1", id: c.id, rule: c.rule, source: c.source, risk_boundary: c.risk_boundary, evidence: c.evidence ?? "bugfix", human_confirm_required: needsConfirm(c.risk_boundary) });
  return line.replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029").replace(/\u0085/g, "\\u0085");
}
