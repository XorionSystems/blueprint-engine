// M3-S4: SCIP differential parity (TS vs bp-native, byte-for-byte) + read-only shadow ingest/cold-start/query benchmark.
// Run: `make -C native release && bun native/tests/bench_xorion_shadow.ts`; target repo = $BP_SHADOW_REPO_DIR (default: this repo).
import { mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { parseScipIndex, ScipDecodeError } from "../../packages/ingest/src/scip-parser.ts";
import { canonicalJson } from "../../packages/shared/src/canonical.ts";

const BIN = resolve(import.meta.dir, "../build/bp-native");
const REPO = process.env.BP_SHADOW_REPO_DIR ?? resolve(import.meta.dir, "../..");
const tmp = mkdtempSync(join(tmpdir(), "bp-shadow-"));
let failures = 0;
const check = (ok: boolean, name: string, observed: string) => { if (!ok) failures++; console.log(`${ok ? "PASS" : "FAIL"} ${name} observed: ${observed}`); };
const native = (args: string[], input?: Uint8Array) => { const r = Bun.spawnSync([BIN, ...args], { stdin: input ?? undefined }); return { code: r.exitCode, out: r.stdout.toString("utf8"), err: r.stderr.toString("utf8") }; };

// ---------- protobuf builders ----------
const enc = new TextEncoder();
const cat = (...p: Uint8Array[]) => { const o = new Uint8Array(p.reduce((a, b) => a + b.length, 0)); let i = 0; for (const x of p) { o.set(x, i); i += x.length; } return o; };
const vi = (v: number) => { const o: number[] = []; while (v >= 128) { o.push((v % 128) | 128); v = Math.floor(v / 128); } o.push(v); return Uint8Array.from(o); };
const ld = (f: number, b: Uint8Array) => cat(vi(f * 8 + 2), vi(b.length), b);
const vf = (f: number, v: number) => cat(vi(f * 8), vi(v));
const occ = (sym: string, line: number, roles: number) => ld(2, cat(ld(1, cat(vi(line), vi(0), vi(3))), ld(2, enc.encode(sym)), vf(3, roles)));
const docOf = (path: string, occs: Uint8Array[]) => ld(2, cat(ld(1, enc.encode(path)), ...occs));
const sym = (pkg: string, d: string) => `scip-typescript npm ${pkg} 1.0.0 ${d}`;

// ---------- 1. differential parity ----------
const corpus: Record<string, Uint8Array> = {};
corpus.empty = new Uint8Array();
corpus.single = docOf("src/a.ts", [occ(sym("p", "a/Foo#"), 3, 1), occ(sym("p", "a/Foo#bar()."), 5, 1), occ(sym("p", "a/Foo#bar()."), 9, 0)]);
corpus.multi = cat(
  ld(1, enc.encode("meta-ignored")), vi(5 * 8 + 1), new Uint8Array(8),
  docOf("src/a.ts", [occ(sym("p", "a/Foo#"), 3, 1), occ(sym("p", "a/f()."), 7, 1), occ("local 4", 2, 1)]),
  docOf("src/b.ts", [occ(sym("p", "a/Foo#"), 1, 0), occ(sym("p", "a/f()."), 2, 0), occ(sym("p", "a/f()."), 4, 0), occ(sym("p", "missing#"), 6, 0)]),
  docOf("lib/üñí/c.ts", [occ(sym("p", "z/日本#"), 8, 1), occ(sym("p", "z/😀()."), 9, 1), occ(sym("p", "z/～#"), 1, 1)]),
);
corpus.dupDoc = cat(docOf("x.ts", [occ(sym("p", "x#"), 1, 1)]), docOf("x.ts", [occ(sym("p", "x#"), 2, 1), occ(sym("p", "x#"), 3, 0)]));
corpus.bom = docOf("﻿bom.ts", [occ(sym("p", "b#"), 1, 1)]);
corpus.shortSym = docOf("s.ts", [occ("a b c d", 1, 1), occ("a b c d ", 2, 1), occ("a b c d e f", 3, 1), occ("a b c d e f().", 4, 0)]);
corpus.bigLine = docOf("big.ts", [ld(2, cat(ld(1, cat(vi(2 ** 40))), ld(2, enc.encode(sym("p", "big#"))), vf(3, 1)))]);
const many: Uint8Array[] = [];
for (let i = 0; i < 400; i++) many.push(docOf(`src/m${i}.ts`, [occ(sym("p", `m${i}/C#`), i + 1, 1), occ(sym("p", `m${i % 7}/f().`), i + 2, 0), occ(sym("p", `m${(i * 3) % 400}/C#`), i + 3, 0)]));
corpus.many = cat(...many);
const okCases = Object.keys(corpus);
const errCases: Record<string, Uint8Array> = {
  truncVarint: Uint8Array.from([0x12, 0x80]), field0: Uint8Array.from([0x02, 0x01]), badUtf8: ld(2, ld(1, Uint8Array.from([0x61, 0xff, 0xfe]))),
  dotdot: docOf("../escape.ts", []), midDotdot: docOf("a/../b.ts", []), abs: docOf("/etc/passwd", []), missing: ld(2, new Uint8Array()), noPath: ld(2, vf(2, 1)),
  group: vi(2 * 8 + 3), truncLen: cat(vi(2 * 8 + 2), vi(50), enc.encode("abc")), truncFixed: cat(vi(3 * 8 + 1), enc.encode("abc")), wire6: vi(2 * 8 + 6),
  truncPacked: ld(2, cat(ld(1, enc.encode("a.ts")), ld(2, cat(ld(1, Uint8Array.from([0x80])), ld(2, enc.encode("s")))))),
};
let parityOk = 0, parityTotal = 0;
const caps = [{}, { maxNodes: 50, maxEdges: 200 }, { maxNodes: 3, maxEdges: 2 }];
for (const [name, buf] of Object.entries(corpus)) for (const cap of caps) {
  parityTotal++;
  const args = ["scip-parse", "--repo-id", "r/1", ...(cap.maxNodes ? ["--max-nodes", String(cap.maxNodes), "--max-edges", String(cap.maxEdges)] : [])];
  const ts = canonicalJson(parseScipIndex(buf, "r/1", cap)), nat = native(args, buf);
  if (nat.code === 0 && nat.out.trimEnd() === ts) parityOk++; else { console.log(`MISMATCH ${name} ${JSON.stringify(cap)}\n ts: ${ts.slice(0, 300)}\n nat: ${nat.out.slice(0, 300)} ${nat.err}`); }
}
for (const [name, buf] of Object.entries(errCases)) {
  parityTotal++;
  let tsErr = false; try { parseScipIndex(buf, "r"); } catch (e) { tsErr = e instanceof ScipDecodeError; }
  const nat = native(["scip-parse", "--repo-id", "r"], buf);
  if (tsErr && nat.code === 1 && nat.out.startsWith("ERR:SCIP_DECODE_ERROR")) parityOk++; else console.log(`ERR-MISMATCH ${name}: tsErr=${tsErr} native=${nat.code} ${nat.out}`);
}
// seeded mutation fuzz: outcome class + bytes must agree
let seed = 0x9e3779b9; const rnd = () => (seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0) / 2 ** 32;
const fuzzBase = [corpus.single!, corpus.multi!, corpus.shortSym!];
let fuzzOk = 0, nulPolicyN = 0; const FUZZ = 600;
for (let i = 0; i < FUZZ; i++) {
  const b = Uint8Array.from(fuzzBase[i % fuzzBase.length]!);
  const k = 1 + Math.floor(rnd() * 3);
  for (let j = 0; j < k; j++) b[Math.floor(rnd() * b.length)] = Math.floor(rnd() * 256);
  const cut = rnd() < 0.2 ? b.subarray(0, Math.floor(rnd() * b.length)) : b;
  let ts: string; try { ts = canonicalJson(parseScipIndex(cut, "r")); } catch (e) { ts = e instanceof ScipDecodeError ? "ERR" : "CRASH"; }
  const nat = native(["scip-parse", "--repo-id", "r"], cut);
  const n = nat.code === 0 ? nat.out.trimEnd() : nat.out.startsWith("ERR:SCIP_DECODE_ERROR") ? "ERR" : "CRASH";
  // Intentional hardening divergence: native rejects NUL inside relative_path/symbol (it would collide in the from\0to\0kind edge key); the TS twin accepts it.
  const nulPolicy = nat.code === 1 && nat.out.includes("NUL byte in path or symbol") && ts !== "ERR" && ts !== "CRASH";
  if (nulPolicy) nulPolicyN++;
  if (ts === n || nulPolicy) fuzzOk++; else console.log(`FUZZ-MISMATCH #${i}: ts=${ts.slice(0, 120)} nat=${n.slice(0, 120)}`);
}
parityTotal += FUZZ; parityOk += fuzzOk;
check(parityOk === parityTotal, nulPolicyN > 0 ? `SCIP differential parity (${parityOk - nulPolicyN}/${parityTotal} byte-identical + ${nulPolicyN} NUL-rejection policy)` : "SCIP differential parity (byte-for-byte canonical JSON)", `${parityOk}/${parityTotal} (incl. ${FUZZ} mutation-fuzz, ${Object.keys(errCases).length} fail-closed cases, ${nulPolicyN} counted under the NUL-rejection hardening policy)`);

// ---------- 2. shadow ingest + metrics ----------
const median = (a: number[]) => [...a].sort((x, y) => x - y)[Math.floor(a.length / 2)]!;
const p95 = (a: number[]) => { const s = [...a].sort((x, y) => x - y); return s[Math.min(s.length - 1, Math.ceil(s.length * 0.95) - 1)]!; };
const timeRuns = (n: number, f: () => void) => { const t: number[] = []; for (let i = 0; i < n; i++) { const s = performance.now(); f(); t.push(performance.now() - s); } return t; };
const sizeBytes = statSync(BIN).size;
check(sizeBytes < 8 * 1024 * 1024, "stripped binary < 8 MiB", `${(sizeBytes / 1048576).toFixed(2)} MiB`);
const otool = Bun.spawnSync(["otool", "-L", BIN]).stdout.toString().split("\n").slice(1).map((l) => l.trim().split(" ")[0]!).filter(Boolean);
check(!otool.some((l) => l.includes("libsqlite3")) && otool.length <= 3, "otool -L minimal, zero libsqlite3.dylib", otool.join(", "));

const DB = join(tmp, "shadow.db");
const t0 = performance.now();
const ing = native(["ingest-dir", "--db", DB, "--repo-id", "shadow", "--root", REPO]);
const ingestMs = performance.now() - t0;
const stats = ing.code === 0 ? JSON.parse(ing.out) : null;
check(ing.code === 0 && stats?.files > 0, "native ingest-dir (read-only) populates FTS5", `${ing.code === 0 ? `${stats.files} files, ${stats.symbols} symbols, ${stats.nodes} nodes in ${ingestMs.toFixed(0)} ms, skipped_symlink=${stats.skipped_symlink} skipped_secret=${stats.skipped_secret}` : ing.out + ing.err}`);

timeRuns(3, () => Bun.spawnSync([BIN, "--version"])); timeRuns(3, () => Bun.spawnSync(["bun", "--version"]));
const coldNative = median(timeRuns(20, () => Bun.spawnSync([BIN, "--version"])));
const coldBun = median(timeRuns(20, () => Bun.spawnSync(["bun", "--version"])));
check(coldNative < 5, "cold-start median < 5 ms (bp-native --version, 20 runs)", `native ${coldNative.toFixed(2)} ms vs bun ${coldBun.toFixed(2)} ms (${(coldBun / coldNative).toFixed(1)}x)`);

// Selective real-symbol queries: names actually indexed in this repo (distinct, >= 6 chars, evenly sampled), not generic words.
import { Database } from "bun:sqlite";
const sdb = new Database(DB);
const symRows = sdb.query("SELECT DISTINCT symbol_name AS n FROM nodes WHERE kind IN ('poly_function','poly_type') AND length(symbol_name) >= 6 AND symbol_name GLOB '[A-Za-z_]*' ORDER BY n").all() as { n: string }[];
sdb.close();
const QN = 50;
const queries = symRows.length === 0 ? [] : Array.from({ length: Math.min(QN, symRows.length) }, (_, i) => symRows[Math.floor((i * symRows.length) / Math.min(QN, symRows.length))]!.n);
let hits = 0;
const qLat = queries.map((q) => { const s = performance.now(); const r = Bun.spawnSync([BIN, "query", DB, "--q", q, "--limit", "10"]); const d = performance.now() - s; if (r.exitCode === 0 && JSON.parse(r.stdout.toString()).hits?.length) hits++; return d; });
const qP95 = qLat.length ? p95(qLat) : NaN;
check(queries.length >= 10 && hits === queries.length, "selective real-symbol queries return hits on indexed repo", `${hits}/${queries.length} non-empty (${symRows.length} distinct symbols indexed); process p50 ${qLat.length ? median(qLat).toFixed(2) : "n/a"} ms p95 ${qP95.toFixed(2)} ms`);
const bench = native(["query", DB, "--q", queries[0] ?? "main", "--limit", "10", "--bench", "500"]).err.match(/p50_ms=([\d.]+) p95_ms=([\d.]+)/);
console.log(`in-process query (500 iters): p50 ${bench?.[1]} ms, p95 ${bench?.[2]} ms`);

// TS baseline: cold `bun` process opening the SAME FTS5 DB and running the SAME selective symbol query (top-10, quoted MATCH on nodes_fts).
// NOTE: native `query` runs the full hybrid retriever (exact + FTS5 + RRF + state filter); TS runs bare MATCH => the TS number is a LOWER bound on a TS retriever.
const tsQ = `import{Database}from"bun:sqlite";const d=new Database(process.argv[1]);const q=process.argv[2];const r=d.query('SELECT logical_node_id FROM nodes_fts WHERE nodes_fts MATCH ? LIMIT 10').all('"'+q+'"');process.stdout.write(String(r.length))`;
let tsHits = 0;
const tsLat = queries.slice(0, 20).map((q) => { const s = performance.now(); const r = Bun.spawnSync(["bun", "-e", tsQ, DB, q]); if (Number(r.stdout.toString()) > 0) tsHits++; return performance.now() - s; });
const tsP95 = tsLat.length ? p95(tsLat) : NaN;
check(tsLat.length > 0 && tsHits === tsLat.length, "TS baseline returns hits for the same symbol queries (like-for-like)", `${tsHits}/${tsLat.length}`);
console.log(`TS baseline (cold bun process + bun:sqlite MATCH, 20 runs): p50 ${median(tsLat).toFixed(2)} ms p95 ${tsP95.toFixed(2)} ms`);
console.log(`speedup vs TS: cold-start ${(coldBun / coldNative).toFixed(1)}x, per-process query p95 ${(tsP95 / qP95).toFixed(1)}x`);
console.log(JSON.stringify({ repo_label: REPO === resolve(import.meta.dir, "../..") ? "self" : "BP_SHADOW_REPO_DIR", binary_bytes: sizeBytes, otool, cold_native_ms: +coldNative.toFixed(2), cold_bun_ms: +coldBun.toFixed(2), query_p95_ms: +qP95.toFixed(2), ts_query_p95_ms: +tsP95.toFixed(2), in_process: bench ? { p50_ms: +bench[1]!, p95_ms: +bench[2]! } : null, ingest_ms: Math.round(ingestMs), ingest: stats, parity: `${parityOk}/${parityTotal}` }));
rmSync(tmp, { recursive: true, force: true });
// Honest governance verdict: PASS only if every check passed AND the shadow sample was large enough to mean something.
const conclusive = queries.length >= 10 && !!stats && stats.files > 0 && Number.isFinite(qP95) && Number.isFinite(tsP95);
const verdict = failures ? "FAIL" : conclusive ? "PASS" : "INCONCLUSIVE_UNKNOWN";
console.log(`VERDICT: ${verdict}${failures ? ` (${failures} failed checks)` : ""}`);
process.exit(verdict === "PASS" ? 0 : verdict === "FAIL" ? 1 : 2);
