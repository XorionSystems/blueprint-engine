/** WIRE: follow-through gate (reachability taxonomy, boundary symmetry, INV 4-hop thread, rollout pairing, artifact/pin hygiene). */
import type { Failure, Invariant } from "./manifest.ts";

export type Reach = "entrypoint_registered" | "public_library_api" | "framework_convention" | "unreachable";
export interface WireSymbol { name: string; file: string; kind?: string }
export interface WireInput {
  symbols?: WireSymbol[]; registered?: string[]; indexExports?: string[]; frameworkGlobs?: RegExp[]; pluginRegistered?: string[];
  boundaries?: Record<string, string[]>; surfaces?: Record<string, Record<string, string[]>>; // boundary -> field list; surface name -> boundary -> fields
  invariants?: Invariant[]; anchorShas?: Record<string, string>; currentShas?: Record<string, string>;
  schemaChanged?: boolean; apiChanged?: boolean; rollout_order?: string[]; rollbackSafe?: boolean;
  newFiles?: { path: string; text: string }[]; pins?: { name: string; declared: string; actual: string }[];
}
const FW = [/(^|\/)app\/.*(page|route|layout)\.(t|j)sx?$/, /(^|\/)pages\/.*\.(t|j)sx?$/, /(^|\/)(routers?|handlers?)\/.*\.py$/, /(^|\/)migrations\/.*/];
export function classifyReach(s: WireSymbol, w: WireInput): Reach {
  if ((w.registered ?? []).includes(s.name) || (w.pluginRegistered ?? []).includes(s.name)) return "entrypoint_registered";
  if (/(^|\/)index\.(ts|js|py)$/.test(s.file) || (w.indexExports ?? []).includes(s.name)) return "public_library_api";
  if ([...FW, ...(w.frameworkGlobs ?? [])].some((r) => r.test(s.file)) || /(^|\/)main\.(c|cc|cpp|py|go|rs)$|^__main__\.py$/.test(s.file)) return "framework_convention";
  return "unreachable";
}
export function runWireChecks(w: WireInput): { ok: boolean; failures: Failure[] } {
  const out: Failure[] = [], f = (code: string, detail: string, fix: string) => out.push({ code, detail, fix });
  for (const s of w.symbols ?? []) if (classifyReach(s, w) === "unreachable") f("UNREACHABLE_SYMBOL", `${s.name} (${s.file})`, `register ${s.name} or export it from index.ts`);
  for (const [b, fields] of Object.entries(w.boundaries ?? {}))
    for (const [surface, byB] of Object.entries(w.surfaces ?? {})) {
      const got = byB[b];
      if (!got) { f("BOUNDARY_SURFACE_MISSING", `${b} @ ${surface}`, `declare ${b} in ${surface}`); continue; }
      for (const x of fields) if (!got.includes(x)) f("BOUNDARY_FIELD_MISMATCH", `${b}.${x} missing @ ${surface}`, `add ${x} to ${surface}`);
    }
  for (const i of w.invariants ?? []) {
    for (const hop of ["spec_ref", "code_ref", "test_ref", "caller_ref"] as const) if (!i[hop]) f(`INVARIANT_LINK_BROKEN:${i.id}:${hop}`, "dropped thread", `link ${hop} for ${i.id}`);
    const a = w.anchorShas?.[i.id];
    if (a && w.currentShas?.[i.id] !== a) f(`INVARIANT_LINK_BROKEN:${i.id}:anchor`, "stale anchor SHA", `re-anchor ${i.id}`);
  }
  if ((w.schemaChanged || w.apiChanged) && !(w.rollout_order ?? []).length) f("ROLLOUT_ORDER_MISSING", "schema/API edit", "declare rollout_order");
  if ((w.schemaChanged || w.apiChanged) && w.rollbackSafe === false) f("ROLLBACK_UNSAFE", "no safe rollback", "add backward-compatible step / down migration");
  else if ((w.schemaChanged || w.apiChanged) && w.rollbackSafe !== true) f("ROLLBACK_SAFETY_UNPROVEN", "schema/API edit without rollbackSafe===true", "prove rollback safety explicitly");
  for (const n of w.newFiles ?? []) if (/\b(TODO|FIXME|XXX)\b|NotImplemented|throw new Error\(["']stub/.test(n.text)) f("STUB_LEFTOVER", n.path, `remove stub/TODO in ${n.path}`);
  for (const p of w.pins ?? []) if (p.declared !== p.actual) f("STALE_PIN", `${p.name}: ${p.declared} != ${p.actual}`, `regenerate ${p.name}`);
  return { ok: !out.length, failures: out };
}
