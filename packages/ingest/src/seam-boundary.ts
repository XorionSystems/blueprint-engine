/** Seam (code site) -> canonical boundary link. from_node stays repo-owned (`seam:<repo>:...`); only the target is repo-neutral. */
import { makeBoundaryId, resolveService, type RepoBoundaryMap } from "../../shared/src/boundary-id.ts";
import type { Seam } from "../../forge/truth1-static/seam-extractor.ts";

export interface SeamBoundaryLink { boundary_id: string; edge_kind: "IMPLEMENTS_SEAM" | "CONSUMES_BOUNDARY"; }
const M = "get|post|put|patch|delete|head|options";
const CLIENT_RE = new RegExp(`\\b(?:(?:axios|http|requests|client)\\.(${M})|fetch|got)\\s*\\(\\s*["'\`](https?://[^"'\`\\s]+)["'\`](?:[^\\n]*?method\\s*:\\s*["'](\\w+)["'])?`, "i");
const ROUTE_METHOD_RE = new RegExp(`(?:@|\\.)(${M})(?:Mapping)?\\b|HandleFunc|\\.(GET|POST|PUT|PATCH|DELETE)\\b`, "i");

/** Returns null when the seam cannot be anchored deterministically (never guesses a producer/consumer service). */
export function seamBoundaryLink(s: Seam, repoId: string, map: RepoBoundaryMap | null | undefined): SeamBoundaryLink | null {
  try {
    if (s.kind === "ENV_VAR" && s.name) return { boundary_id: makeBoundaryId({ kind: "env", service: resolveService(map, repoId), name: s.name }), edge_kind: "CONSUMES_BOUNDARY" };
    if (s.kind === "HTTP_ROUTE" && s.name?.startsWith("/")) {
      const m = ROUTE_METHOD_RE.exec(s.evidence), method = (m?.[1] ?? m?.[2] ?? (/HandleFunc/.test(s.evidence) ? "GET" : ""));
      return method ? { boundary_id: makeBoundaryId({ kind: "http", service: resolveService(map, repoId), method, path: s.name }), edge_kind: "IMPLEMENTS_SEAM" } : null;
    }
    if (s.kind === "QUEUE_KAFKA_SQS" && s.name) return { boundary_id: makeBoundaryId({ kind: "event", bus: map?.event_bus ?? `unmapped:${repoId}`, topic: s.name }), edge_kind: /publish|produce|send/i.test(s.evidence) ? "IMPLEMENTS_SEAM" : "CONSUMES_BOUNDARY" };
    const c = CLIENT_RE.exec(s.evidence);
    if (c) {
      const url = c[2]!, base = Object.keys(map?.upstream_base_urls ?? {}).sort((a, b) => b.length - a.length).find((b) => url.startsWith(b)), target = base ? map!.upstream_base_urls![base]! : null;
      if (!target) return null;
      const method = (c[1] ?? c[3] ?? "GET");
      if (target.startsWith("ext:")) return { boundary_id: makeBoundaryId({ kind: "ext", provider: target.split("/")[0]!.slice(4), api_version: target.split("/")[1] ?? "v0", endpoint: url.slice(base!.length).replace(/^\/+/, "").split(/[?#]/)[0]! || "root" }), edge_kind: "CONSUMES_BOUNDARY" };
      return { boundary_id: makeBoundaryId({ kind: "http", service: target, method, path: url.slice(base!.length) || "/" }), edge_kind: "CONSUMES_BOUNDARY" };
    }
  } catch { /* invalid segment => no link */ }
  return null;
}
