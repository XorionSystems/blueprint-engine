import type { DecisionOption, RenderedDecisionCard } from "./card.ts";
import { stripControlAndBidi } from "../../shared/src/canonical.ts";

export const DECISION_CARD_CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'";

export function escapeHtml(s: string): string {
  return stripControlAndBidi(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/** Markdown inline escape: strips ANSI/bidi controls, escapes Markdown metacharacters BEFORE HTML entities, neutralises \r and =. */
function md(s: string): string {
  return stripControlAndBidi(s)
    .replace(/\r\n|\r|\n/g, " ")
    .replace(/[\\`*_{}\[\]()#+!|~=-]/g, (c) => `\\${c}`)
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function byId(card: RenderedDecisionCard): DecisionOption[] {
  const seen = new Set<string>();
  const ordered: DecisionOption[] = [];
  for (const id of card.shown_order) {
    if (seen.has(id)) continue;
    const found = card.options.find((o) => o.option_id === id);
    if (found) {
      seen.add(id);
      ordered.push(found);
    }
  }
  // Never silently drop options omitted from shown_order (especially Status Quo!).
  for (const o of card.options) {
    if (!seen.has(o.option_id)) {
      seen.add(o.option_id);
      ordered.push(o);
    }
  }
  return ordered;
}

/** Safe Markdown inline code span: uses a fence longer than any backtick run in `s` and strips newlines. */
function mdCodeSpan(s: string): string {
  const clean = stripControlAndBidi(s).replace(/\r\n|\r|\n/g, " ");
  let maxRun = 0;
  for (const m of clean.matchAll(/`+/g)) {
    if (m[0].length > maxRun) maxRun = m[0].length;
  }
  const fence = "`".repeat(maxRun + 1);
  const pad = clean.startsWith("`") || clean.endsWith("`") ? " " : "";
  return `${fence}${pad}${clean}${pad}${fence}`;
}

function rawProofJson(card: RenderedDecisionCard): string {
  return stripControlAndBidi(JSON.stringify(card, null, 2))
    .replace(/`/g, "\\u0060")
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026");
}

/** Layer 1 (inline risks + omitted manifest), Layer 2 (scorecard, status quo, steelman), Layer 3 (<details> proof). */
export function renderDecisionCardMarkdown(card: RenderedDecisionCard): string {
  const opts = byId(card);
  const out: string[] = [];
  out.push(`# Decision ${md(card.decision_id)}`, "");
  out.push("## Layer 1: Risks", "");
  if (card.layer1_inline_risks.length === 0) out.push("- No non-omittable risks touched.");
  for (const r of card.layer1_inline_risks) out.push(`- **RISK: ${md(r)}**`);
  out.push("", `Omitted fields (not shown): ${card.omitted_fields_manifest.length ? card.omitted_fields_manifest.map(md).join(", ") : "none"}`);
  if (card.requires_worst_downside_ack) out.push("", "> **Acknowledge the worst downside of your chosen option before approving.**");
  out.push("", "## Layer 2: Options", "");
  out.push("| Option | Impact | Kill criterion | Worst downside |", "|---|---|---|---|");
  for (const o of opts) {
    const name = `${md(o.title)}${o.is_status_quo ? " (Status Quo)" : ""}`;
    out.push(`| ${name} | ${md(o.one_line_impact)} | ${md(o.kill_criterion)} | ${md(o.worst_downside)} |`);
  }
  const sq = opts.find((o) => o.is_status_quo);
  if (sq) out.push("", `**Status Quo baseline:** ${md(sq.title)}: ${md(sq.one_line_impact)}`);
  out.push("", "### Steelman against", "");
  for (const o of opts) out.push(`- **${md(o.title)}**: ${md(o.steelman_against)}`);
  out.push("", `Critic model family: ${md(card.critic_model_family)} (${card.independent_family ? "independent" : "NOT independent"})`);
  out.push("", "## Layer 3: Raw proof", "", "<details>", "<summary>Contract binding and raw card</summary>", "");
  out.push(`Approved contract: ${mdCodeSpan(card.approved_contract_sha256)}`, "");
  out.push("````json", rawProofJson(card), "````", "", "</details>", "");
  return out.join("\n");
}

/** Self-contained zero-CDN preview; every dynamic string is HTML-escaped. */
export function renderDecisionCardHtml(card: RenderedDecisionCard): string {
  const e = escapeHtml;
  const opts = byId(card);
  const rows = opts
    .map(
      (o) =>
        `<tr><th scope="row">${e(o.title)}${o.is_status_quo ? ' <span class="sq">Status Quo</span>' : ""}</th><td>${e(o.one_line_impact)}</td><td>${e(o.kill_criterion)}</td><td>${e(o.worst_downside)}</td></tr>`,
    )
    .join("");
  const steel = opts.map((o) => `<li><strong>${e(o.title)}</strong>: ${e(o.steelman_against)}</li>`).join("");
  const risks = card.layer1_inline_risks.length
    ? card.layer1_inline_risks.map((r) => `<li class="risk">${e(r)}</li>`).join("")
    : "<li>No non-omittable risks touched.</li>";
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${DECISION_CARD_CSP}">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Decision ${e(card.decision_id)}</title>
<style>body{font:15px/1.5 system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;color:#111}table{border-collapse:collapse;width:100%}th,td{border:1px solid #bbb;padding:.4rem;text-align:left;vertical-align:top}.risk{color:#8a0000;font-weight:700}.sq{background:#eee;padding:0 .3rem;border-radius:3px}pre{background:#f4f4f4;padding:.6rem;overflow:auto}</style>
</head><body>
<h1>Decision ${e(card.decision_id)}</h1>
<h2>Layer 1: Risks</h2><ul>${risks}</ul>
<p>Omitted fields (not shown): ${card.omitted_fields_manifest.length ? card.omitted_fields_manifest.map(e).join(", ") : "none"}</p>
${card.requires_worst_downside_ack ? "<p><strong>Acknowledge the worst downside of your chosen option before approving.</strong></p>" : ""}
<h2>Layer 2: Options</h2>
<table><thead><tr><th>Option</th><th>Impact</th><th>Kill criterion</th><th>Worst downside</th></tr></thead><tbody>${rows}</tbody></table>
<h3>Steelman against</h3><ul>${steel}</ul>
<p>Critic model family: ${e(card.critic_model_family)} (${card.independent_family ? "independent" : "NOT independent"})</p>
<h2>Layer 3: Raw proof</h2>
<details><summary>Contract binding and raw card</summary><p>${e(card.approved_contract_sha256)}</p><pre>${e(JSON.stringify(card, null, 2))}</pre></details>
</body></html>
`;
}
