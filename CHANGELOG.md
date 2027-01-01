# Changelog

## Unreleased — Sprint 2 S3 + M3

### Breaking: `query_vector` removed from `bp_search_contracts` (S3)
- The caller-supplied `query_vector` search channel is gone from `MCP_TOOLS`, `runTool`/`opSearch`, and `PgQueryRetriever.search()` (`SearchOptions.queryVector`, `SearchHit.vector_rank`, `cosine`, `VectorDimensionError`, and the `VECTOR_DIM_MISMATCH` error path are deleted). Nothing in the engine produced query vectors, so the path was dead.
- **`MCP_TOOLS_SHA256` pin changed:**
  - old: `6d60edec0b6479469952c8293b27a4b8c4494b978765b67f9551eee224570810`
  - new: `93437d762028167c97bfc356abce06bf3483136a27ba0c7342bcc3f11d393f8b`
  - Clients that pin `tools_sha256` (from `initialize` / `tools/list`) must update to the new value. The `bp_search_contracts` description now reads "Hybrid keyword, exact-identifier, and code-link search…".
- `additionalProperties: false` is now enforced at runtime for every tool. Unknown arguments (including `query_vector`) fail closed with `400 INVALID_ARGUMENT` (`unknown argument <name>`) on both MCP and `POST /v1/search`.
- `migrations/` are unchanged. The `fact_nodes.embedding` column stays as it is, and the search path no longer reads it.

### Candidate-scoped search + hoisted watermark (M3)
- `PgQueryRetriever.search()` no longer scans the corpus. It retrieves `O(K + log N)` candidates: lexical FTS (`searchLexical`, `max(limit*5, 50)`), OR-token exact-identifier matches (`PgFactIndex.findExactIdentifierNodes`: a parameterized GIN `tsv` prefilter, then a whole-token regex equal to the unchanged JS `tokenize()` applied *before* the cap of `4×` the lexical budget, with at most 32 query tokens and `COLLATE "C"` tie-breaking), and semantic neighbors of the top-5 seeds (`semanticNeighbors(seeds, 2, 4× budget)`). Only these candidates are batch-fetched (`getNodesByIds` + `getNodesBatch`).
- `PgFactIndex.listAllNodes()` is removed. `getNode()` now delegates to `getNodesByIds()`.
- Unchanged: confirmed-first RRF ranking, `FAIL_CLOSED_STATES`/tainted/retracted exclusion, repo fail-closed propagation to sub-symbols, the 7-stratum golden parity (BM25+graph Recall@10 0.8 / MRR 0.8 / Abstention F1 0.8571), and `WalSegmentWriter` never matching `s2-lex-wal`.
- Changed semantics (bounded on purpose): `excluded_fail_closed`, `excluded_after_pin`, and per-node `FACT_INDEX_SKEW` (missing overlay row or `dep_closure_sha` mismatch) are now evaluated over the candidate set, not the whole corpus. The global watermark check still runs first on every search. Consequences:
  - A fail-closed node within the candidate cap (lexical, whole-token, or fetched graph neighbor) is counted and taints the session.
  - A fail-closed node that only *substring*-matches (e.g. query `lex` vs a retracted `s2-lexer`), and so could never have been a hit, no longer raises `FAIL_CLOSED_EXCLUDED`.
  - `SNAPSHOT_EXCLUDED` is set only when a post-pin node was a candidate. Post-pin nodes are still never returned.
  - Query tokens outside the `tsv` vocabulary (non-ASCII fragments such as `caf` from `café`, or parts of `a@b.com`) no longer match through the old full-scan fallback.
  - Exact-identifier and graph-neighbor candidates are capped (200/200 at `limit=10`). Corpora with more matches than the cap keep the top entries by matched-token count or hop distance.
- `QueryRetrieverPort.getDocument()` is replaced by `getDocuments(nodeIds, opts)`. `opSearch` and `opBlastRadius` re-check the watermark/cursor once per request and batch the document fetches, instead of re-checking once per hit or dependent.
