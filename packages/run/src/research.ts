/** RESEARCH: compile a Truth Packet (~80% auto-fill). S2 web text can only ever be ASSUMED. */
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { Claim } from "./manifest.ts";

export const sha256 = (s: string): string => createHash("sha256").update(s).digest("hex");
export interface ResearchInput {
  repoRoot: string; goal: string; files: string[]; lockfileText?: string; lockfilePath?: string; boundaries?: string[]; deployPointers?: string[]; activeHolds?: string[]; scars?: string[];
  s1Advisories?: { pkg: string; version: string; advisory: string }[]; s2Snippets?: { url: string; text: string }[];
  claims?: Claim[]; currentHashes?: Record<string, string>; head?: string; now?: number;
}
/** Auto-demote PROVEN claims whose bound sha256 drifted from current hashes or whose ttl elapsed. */
export const demoteStale = (claims: Claim[], current: Record<string, string>, now: number): Claim[] =>
  claims.map((c) => c.state === "PROVEN" && (!Number.isFinite(c.bound_at) || !Number.isFinite(c.ttl_ms) || current[c.ref ?? ""] !== c.sha256 || now - (c.bound_at ?? 0) > (c.ttl_ms ?? 0) || (c.bound_at ?? 0) > now) ? { ...c, state: "STALE" as const } : c);
/** Past scars from `.blueprint/contracts.jsonl` scoped to touched files/boundaries. */
export function readScars(root: string, files: string[], boundaries: string[]): string[] {
  const p = join(root, ".blueprint", "contracts.jsonl");
  if (!existsSync(p)) return [];
  const out: string[] = [];
  for (const l of readFileSync(p, "utf8").split("\n")) {
    try { const s = JSON.parse(l) as { scope?: string; text?: string }; if (s.text && (!s.scope || files.includes(s.scope) || boundaries.includes(s.scope))) out.push(s.text); } catch { /* skip malformed line */ }
  }
  return out;
}
export function compileResearchTruthPacket(i: ResearchInput) {
  const now = i.now ?? 0, boundaries = [...new Set(i.boundaries ?? [])].filter((b) => b.startsWith("boundary:"));
  const lp = i.lockfilePath ?? ["bun.lock", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "Cargo.lock", "poetry.lock", "go.sum"].find((f) => existsSync(join(i.repoRoot, f))) ?? "bun.lock";
  const cur = { ...(i.currentHashes ?? {}), ...(i.lockfileText ? { [lp]: sha256(i.lockfileText) } : {}), ...(i.head ? { HEAD: i.head } : {}) };
  const claims: Claim[] = [...(i.claims ?? [])];
  for (const a of i.s1Advisories ?? []) {
    const pinned = !!i.lockfileText && i.lockfileText.includes(a.pkg) && i.lockfileText.includes(a.version);
    claims.push({ id: `S1-${a.pkg}@${a.version}`, text: a.advisory, source_kind: "S1_LOCKFILE_ADVISORY", state: pinned ? "PROVEN" : "ASSUMED", ...(pinned ? { ref: lp, sha256: cur[lp]!, ttl_ms: 86_400_000, bound_at: now } : { spike_cmd: `grep -F ${a.pkg} bun.lock` }) });
  }
  (i.s2Snippets ?? []).forEach((s, n) => claims.push({ id: `S2-${n + 1}`, text: s.text, source_kind: "S2_WEB_DISCOVERY", state: "ASSUMED", ref: s.url, spike_cmd: "git rev-parse HEAD" }));
  return {
    claims: demoteStale(claims, cur, now), touched_boundaries: boundaries,
    scars: [...new Set([...(i.scars ?? []), ...readScars(i.repoRoot, i.files, boundaries)])],
    context: { deploy: (i.deployPointers ?? []).filter((d) => /^deploy:[^:]+:[^:]+$/.test(d)), holds: i.activeHolds ?? [] },
  };
}
