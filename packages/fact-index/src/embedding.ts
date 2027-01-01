/** Zero-dep deterministic hashing-trick embeddings (FNV-1a, signed buckets, L2-normalised). */
export const EMBED_DIMS = 64;

export function embedTextDeterministic(text: string, dims = EMBED_DIMS): number[] {
  const v = new Array<number>(dims).fill(0);
  for (const tok of text.replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9]+/)) {
    if (!tok) continue;
    let h = 0x811c9dc5;
    for (let i = 0; i < tok.length; i++) h = Math.imul(h ^ tok.charCodeAt(i), 0x01000193) >>> 0;
    v[h % dims]! += (h >>> 31) === 1 ? -1 : 1;
  }
  const norm = Math.sqrt(v.reduce((a, x) => a + x * x, 0));
  return norm === 0 ? v : v.map((x) => x / norm);
}

export function cosineSimilarity(a: ReadonlyArray<number>, b: ReadonlyArray<number>): number {
  if (a.length !== b.length || a.length === 0) return 0;
  let dot = 0, na = 0, nb = 0;
  for (let i = 0; i < a.length; i++) { dot += a[i]! * b[i]!; na += a[i]! * a[i]!; nb += b[i]! * b[i]!; }
  return na === 0 || nb === 0 ? 0 : dot / Math.sqrt(na * nb);
}

/** Fills `embedding` only where absent (used by ingest `upsertSnapshotBatch`); existing vectors are never overwritten. */
export const withDeterministicEmbeddings = <T extends { symbol_name: string; summary_text: string; embedding?: number[] }>(nodes: ReadonlyArray<T>): T[] =>
  nodes.map((n) => (n.embedding ? n : { ...n, embedding: embedTextDeterministic(`${n.symbol_name} ${n.summary_text}`) }));
