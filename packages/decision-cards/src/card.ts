import { createHash } from "node:crypto";
import type { NonOmittableRisk, RiskTier } from "../../overlay/src/types.ts";
import { NON_OMITTABLE_RISKS } from "../../overlay/src/types.ts";
import { cmpCodeUnit } from "../../shared/src/canonical.ts";

export interface DecisionOption {
  option_id: string;
  title: string;
  one_line_impact: string;
  kill_criterion: string;
  worst_downside: string;
  steelman_against: string;
  is_status_quo?: boolean;
}

export interface DecisionCardInput {
  decision_id: string;
  reviewer_id: string;
  ir_schema_version: string;
  canonical_contract_bytes: string;
  risk: RiskTier;
  touched_fields: ReadonlyArray<string>;
  rendered_layer1_risks: ReadonlyArray<string>;
  options: ReadonlyArray<DecisionOption>;
  critic_model_family: string;
  independent_family: boolean;
}

export interface RenderedDecisionCard {
  decision_id: string;
  approved_ir_schema_version: string;
  approved_contract_sha256: string;
  layer1_inline_risks: NonOmittableRisk[];
  omitted_fields_manifest: string[];
  shown_order: string[];
  options: DecisionOption[];
  critic_model_family: string;
  independent_family: boolean;
  requires_worst_downside_ack: boolean;
}

function deterministicShuffle<T extends { option_id: string }>(items: ReadonlyArray<T>, seed: string): T[] {
  return items
    .map((item) => ({
      item,
      rank: createHash("sha256").update(`${seed}|${item.option_id}`).digest("hex"),
    }))
    .sort((a, b) => cmpCodeUnit(a.rank, b.rank))
    .map((x) => x.item);
}

/**
 * Builds the 3-layer Consequence-First Decision Card:
 * - Binds approval to (ir_schema_version, canonical_bytes_sha256)
 * - Forces non-omittable risk classes inline in Layer 1 (fails closed if missing)
 * - Computes omitted_fields_manifest deterministically (never LLM-written)
 * - Requires Status Quo / Defer peer option and unique non-empty option fields
 * - Deterministically shuffles options using (decision_id, reviewer_id, option_id)
 */
export function buildDecisionCard(input: DecisionCardInput): RenderedDecisionCard {
  const seenIds = new Set<string>();
  for (const opt of input.options) {
    if (!opt.option_id.trim()) throw new Error("EMPTY_OPTION_ID");
    if (seenIds.has(opt.option_id)) throw new Error(`DUPLICATE_OPTION_ID: ${opt.option_id}`);
    seenIds.add(opt.option_id);
    if (!opt.kill_criterion.trim() || !opt.worst_downside.trim() || !opt.steelman_against.trim()) {
      throw new Error(`INCOMPLETE_OPTION_FIELDS: ${opt.option_id}`);
    }
  }

  const hasStatusQuo = input.options.some((o) => o.is_status_quo === true);
  if (!hasStatusQuo) {
    throw new Error("MISSING_STATUS_QUO_BASELINE");
  }

  const requiredLayer1: NonOmittableRisk[] = [];
  for (const field of input.touched_fields) {
    if (NON_OMITTABLE_RISKS.has(field)) {
      requiredLayer1.push(field as NonOmittableRisk);
    }
  }

  const renderedSet = new Set(input.rendered_layer1_risks);
  for (const risk of requiredLayer1) {
    if (!renderedSet.has(risk)) {
      throw new Error(`NON_OMITTABLE_RISK_MISSING_FROM_LAYER1: ${risk}`);
    }
  }

  const omitted = input.touched_fields
    .filter((f) => !renderedSet.has(f) && !NON_OMITTABLE_RISKS.has(f))
    .sort();

  const shuffled = deterministicShuffle(input.options, `${input.decision_id}|${input.reviewer_id}`);
  const contractSha = `sha256:${createHash("sha256").update(input.canonical_contract_bytes).digest("hex")}`;

  return {
    decision_id: input.decision_id,
    approved_ir_schema_version: input.ir_schema_version,
    approved_contract_sha256: contractSha,
    layer1_inline_risks: requiredLayer1.sort(),
    omitted_fields_manifest: omitted,
    shown_order: shuffled.map((o) => o.option_id),
    options: shuffled,
    critic_model_family: input.critic_model_family,
    independent_family: input.independent_family,
    requires_worst_downside_ack: input.risk === "R2" || input.risk === "R3",
  };
}
