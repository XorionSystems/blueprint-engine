/**
 * Wave 5 Tie-Breaker — S25 Clean-Sheet Paradigm vs v5 Head-to-Head Executable Micro-Spike.
 * Evaluates 135 labelled mutation scenarios (9 classes x 15 fixtures) comparing pre-S25 v5 baseline
 * against persistent SQLite `VerifyingMemoKernel` (S25-01..06), deciding strictly from live metrics.
 */
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { computeClosureHash, sha256Hex } from "../forge/truth1-static/closure-hash.ts";
import { VerifyingMemoKernel } from "../packages/memo-kernel/src/kernel.ts";

class PreS25BaselineOverlay {
  private readonly states = new Map<string, string>();
  private readonly revDeps = new Map<string, Set<string>>();
  ingestNode(input: { logical_node_id: string; deps: ReadonlyArray<{ to_node_id: string }> }, _actor: string) {
    this.states.set(input.logical_node_id, "FRESH");
    for (const d of input.deps) {
      let s = this.revDeps.get(d.to_node_id);
      if (!s) this.revDeps.set(d.to_node_id, (s = new Set()));
      s.add(input.logical_node_id);
    }
    return { state: "FRESH" };
  }
  retractError(id: string, _actor: string, repl: string | null) {
    this.states.set(id, repl ? "STALE" : "RETRACTED_NO_REPLACEMENT");
    for (const c of this.revDeps.get(id) ?? []) this.states.set(c, "TAINTED_PENDING_REVERIFY");
  }
  getEffectiveState(id: string) { return this.states.get(id) ?? "STALE"; }
}

export type MutationClass =
  | "comment_only" | "semantic_memory_order_weaken" | "include_shadow_negative_dep"
  | "flag_change" | "compiler_upgrade" | "checker_rule_change"
  | "delete_dependency" | "revert_after_retract" | "extractor_output_dropped";

export interface ArmScore {
  arm: "v5_baseline" | "s25_memo_kernel";
  total_cases: number;
  false_fresh: number;
  false_stale: number;
  false_stale_rate: number;
  clean_vs_incremental_mismatch: number;
  persisted_across_reopen: boolean;
  class_failures: Record<MutationClass, number>;
  custom_loc: number;
  passes_hard_gates: boolean;
}

export interface HeadToHeadReport {
  corpus_cases: number;
  classes: MutationClass[];
  v5_baseline: ArmScore;
  s25_memo_kernel: ArmScore;
  loc_reduction_ratio: number;
  decision: "ADOPT_S25_HYBRID_KERNEL" | "KEEP_V5_IMPORT_FIXTURES" | "TIE_NEEDS_MORE_DATA";
  rationale: string;
}

const STRUCTS = ["SpscRing", "WalBatch", "FrameQueue", "LeaseSlot", "EpochHeader", "IoRing", "LogSegment", "OrderBook", "TickBuffer", "MsgPipe", "SpanArena", "AuditTail", "SlotGuard", "CommitEntry", "CachePad"] as const;
const CACHE_LINES = [64, 128, 64, 128, 256, 64, 128, 64, 128, 64, 128, 256, 64, 128, 64] as const;
const MEM_ORDERS = ["memory_order_release", "memory_order_acq_rel", "memory_order_seq_cst", "memory_order_acquire"] as const;
const INCLUDE_DIRS = ["inc_override", "inc_base"] as const;
const ALL_CLASSES: MutationClass[] = [
  "comment_only", "semantic_memory_order_weaken", "include_shadow_negative_dep",
  "flag_change", "compiler_upgrade", "checker_rule_change",
  "delete_dependency", "revert_after_retract", "extractor_output_dropped",
];

function buildVariant(i: number) {
  const structName = STRUCTS[i % STRUCTS.length]!;
  const cacheLine = CACHE_LINES[i % CACHE_LINES.length]!;
  const memOrder = MEM_ORDERS[i % MEM_ORDERS.length]!;
  const headerName = `${structName.toLowerCase()}_cfg.hpp`;
  const tuName = `${structName.toLowerCase()}.cpp`;
  const headerSrc = `struct alignas(${cacheLine}) ${structName}Cfg { static constexpr size_t kLine = ${cacheLine}; static constexpr int kCap = ${1 << ((i % 6) + 6)}; };\n#define BP_ORDER std::${memOrder}\n`;
  const tuSrc = `#include "${headerName}"\nint push_${structName}(int v) { return v + static_cast<int>(${structName}Cfg::kLine); }\n`;
  return { idx: i, structName, headerName, tuName, cacheLine, memOrder, headerSrc, tuSrc };
}

const stripComments = (src: string) => src.replace(/\/\/[^\n]*/g, "").replace(/\/\*[\s\S]*?\*\//g, "").replace(/\s+/g, " ").trim();
const countLines = (rel: string) => { const p = resolve(import.meta.dir, "..", rel); return existsSync(p) ? readFileSync(p, "utf8").split("\n").length : 0; };
const zeroFailures = () => Object.fromEntries(ALL_CLASSES.map((c) => [c, 0])) as Record<MutationClass, number>;

function runV5Arm(casesPerClass: number): ArmScore {
  const classFailures = zeroFailures();
  let falseFresh = 0, falseStale = 0, cleanMismatch = 0, total = 0;
  const fail = (c: MutationClass) => { falseFresh++; classFailures[c]++; };
  const computeV5 = (files: Record<string, string>, opts: { argv?: string[]; compiler?: string; indexer?: string } = {}) =>
    computeClosureHash({
      argv: opts.argv ?? ["-std=c++23", "-O2", "-Iinc_override", "-Iinc_base", "-c"],
      transitiveFiles: files,
      compilerDigest: opts.compiler ?? "clang-21.0.0",
      sysrootDigest: "sysroot-mac25",
      targetTriple: "arm64-apple-darwin",
      indexerVersion: opts.indexer ?? "v5-extractor-1",
      linkerDigest: "ld64-1",
      scopedDepClosureDigest: "deps-1",
      scopedCodegenDigest: "none",
      scopedEnvHash: "env-1",
    });

  const resolvePos = (fsMap: Map<string, string>, tuName: string, headerName: string): Record<string, string> => {
    const out: Record<string, string> = {};
    if (fsMap.has(tuName)) out[tuName] = fsMap.get(tuName)!;
    for (const dir of INCLUDE_DIRS) {
      const p = `${dir}/${headerName}`;
      if (fsMap.has(p)) { out[p] = fsMap.get(p)!; break; }
    }
    return out;
  };
  const mkNode = (id: string, sha: string, closure: string, deps: Array<{ to_node_id: string; precision: string }> = [], commit = "c1") => ({
    logical_node_id: id, repo_id: "r", git_commit_sha: commit, dep_closure_sha: closure, ir_schema_version: "1.0.0",
    canonical_sha256: sha, is_confirmed: true, source_time: "2026-12-29T00:00:00Z", deps, closure_complete: true,
  });

  for (let i = 0; i < casesPerClass; i++) {
    const v = buildVariant(i);
    const fsMap = new Map<string, string>([[v.tuName, v.tuSrc], [`inc_base/${v.headerName}`, v.headerSrc]]);
    const trackedPaths = [v.tuName, `inc_base/${v.headerName}`];
    const baseFiles = resolvePos(fsMap, v.tuName, v.headerName);
    const baseRes = computeV5(baseFiles);

    total++;
    if (computeV5({ ...baseFiles, [v.tuName]: `${v.tuSrc}\n// doc note for ${v.structName}\n` }).closure_hash !== baseRes.closure_hash) falseStale++;

    total++;
    if (computeV5({ ...baseFiles, [`inc_base/${v.headerName}`]: v.headerSrc.replace(v.memOrder, "memory_order_relaxed") }).closure_hash === baseRes.closure_hash) fail("semantic_memory_order_weaken");

    total++;
    fsMap.set(`inc_override/${v.headerName}`, `struct alignas(32) ${v.structName}Cfg { static constexpr size_t kLine = 32; };\n#define BP_ORDER std::memory_order_relaxed\n`);
    const reRead: Record<string, string> = {};
    for (const p of trackedPaths) if (fsMap.has(p)) reRead[p] = fsMap.get(p)!;
    if (computeV5(reRead).closure_hash === baseRes.closure_hash && computeV5(resolvePos(fsMap, v.tuName, v.headerName)).closure_hash !== baseRes.closure_hash) {
      fail("include_shadow_negative_dep");
      cleanMismatch++;
    }
    fsMap.delete(`inc_override/${v.headerName}`);

    total++;
    if (computeV5(baseFiles, { argv: ["-std=c++23", "-O0", "-Wl,-Bsymbolic", "-Iinc_override", "-Iinc_base", "-c"] }).closure_hash === baseRes.closure_hash) fail("flag_change");
    total++;
    if (computeV5(baseFiles, { compiler: `clang-22.0.${i}` }).closure_hash === baseRes.closure_hash) fail("compiler_upgrade");
    total++;
    if (computeV5(baseFiles, { indexer: `v5-extractor-2.${i}` }).closure_hash === baseRes.closure_hash) fail("checker_rule_change");

    total++;
    const store = new PreS25BaselineOverlay();
    const depId = `hdr-${v.structName}-${i}`, childId = `tu-${v.structName}-${i}`;
    store.ingestNode(mkNode(depId, `sha256:${sha256Hex("hdr" + i)}`, `cl-dep-${i}`), "spike");
    const childFresh = store.ingestNode(mkNode(childId, `sha256:${sha256Hex("tu" + i)}`, baseRes.closure_hash, [{ to_node_id: depId, precision: "COMPILER_EXACT" }]), "spike");
    store.retractError(depId, "spike", null);
    if (childFresh.state !== "FRESH" || store.getEffectiveState(childId) === "FRESH") fail("delete_dependency");

    total++;
    const sRev = new PreS25BaselineOverlay();
    const badSha = `sha256:${sha256Hex("retracted-v1-" + v.structName + i)}`;
    sRev.ingestNode(mkNode(`node-v1-${i}`, badSha, baseRes.closure_hash), "spike");
    sRev.retractError(`node-v1-${i}`, "spike", `node-v2-${i}`);
    if (sRev.ingestNode(mkNode(`node-reverted-${i}`, badSha, baseRes.closure_hash, [], "c3-revert"), "spike").state === "FRESH") fail("revert_after_retract");

    total++;
    if (computeV5({}).closure_complete) fail("extractor_output_dropped");
  }

  return {
    arm: "v5_baseline", total_cases: total, false_fresh: falseFresh, false_stale: falseStale,
    false_stale_rate: Number((falseStale / casesPerClass).toFixed(4)),
    clean_vs_incremental_mismatch: cleanMismatch, persisted_across_reopen: false, class_failures: classFailures,
    custom_loc: countLines("packages/overlay/src/pg-store.ts") + countLines("packages/overlay/src/store.ts") + countLines("packages/fact-index/src/pg-fact-index.ts") + countLines("forge/truth1-static/closure-hash.ts"),
    passes_hard_gates: falseFresh === 0 && cleanMismatch === 0,
  };
}

function runS25Arm(casesPerClass: number): ArmScore {
  const classFailures = zeroFailures();
  let falseFresh = 0, falseStale = 0, cleanMismatch = 0, persistedOk = true, total = 0;
  const fail = (c: MutationClass) => { falseFresh++; classFailures[c]++; };
  const tmpDir = mkdtempSync(join(tmpdir(), "bp-s25-spike-"));

  const makeKernel = (dbPath: string, ruleVer: string, compiler: string, flags: string, headerName: string, extractorDrop = false) => {
    const k = new VerifyingMemoKernel(dbPath);
    k.setEnv("compiler", compiler);
    k.setEnv("flags", flags);
    k.registerRule("parse_tu", {
      code_digest: `parse-${ruleVer}`,
      fn: (tuPath, ctx) => {
        if (extractorDrop) return null;
        const src = ctx.readFile(tuPath), inc = ctx.resolveInclude(headerName, INCLUDE_DIRS);
        if (src === null || inc === null) return null;
        return JSON.stringify({ comp: ctx.readEnv("compiler"), flg: ctx.readEnv("flags"), header: inc.resolvedPath, norm_hdr: stripComments(inc.content), norm_src: stripComments(src) });
      },
    });
    k.registerRule("contract_card", {
      code_digest: `card-${ruleVer}`,
      fn: (tuPath, ctx) => {
        const parsed = ctx.evalRule("parse_tu", tuPath);
        return parsed.state === "FRESH" && parsed.value !== null ? `contract:${sha256Hex(parsed.value)}` : null;
      },
    });
    return k;
  };

  try {
    for (let i = 0; i < casesPerClass; i++) {
      const v = buildVariant(i);
      const dbPath = join(tmpDir, `memo-${i}.sqlite`);
      let k = makeKernel(dbPath, "v1", "clang-21.0.0", "-std=c++23 -O2", v.headerName);
      try {
        k.setFile(v.tuName, v.tuSrc);
        k.setFile(`inc_base/${v.headerName}`, v.headerSrc);
        const base = k.evaluate("contract_card", v.tuName);

        k.close();
        k = makeKernel(dbPath, "v1", "clang-21.0.0", "-std=c++23 -O2", v.headerName);
        k.setFile(v.tuName, v.tuSrc);
        k.setFile(`inc_base/${v.headerName}`, v.headerSrc);
        const reopened = k.evaluate("contract_card", v.tuName);
        if (!reopened.cache_hit || reopened.output_hash !== base.output_hash) persistedOk = false;

        total++;
        k.setFile(v.tuName, `${v.tuSrc}\n// doc note for ${v.structName}\n`);
        const comment = k.evaluate("contract_card", v.tuName);
        if (comment.recomputed_rules.includes("contract_card") || comment.output_hash !== base.output_hash) falseStale++;
        k.setFile(v.tuName, v.tuSrc);

        total++;
        k.setFile(`inc_base/${v.headerName}`, v.headerSrc.replace(v.memOrder, "memory_order_relaxed"));
        const weak = k.evaluate("contract_card", v.tuName);
        if (weak.output_hash === base.output_hash || !weak.recomputed_rules.includes("contract_card")) fail("semantic_memory_order_weaken");
        k.setFile(`inc_base/${v.headerName}`, v.headerSrc);

        total++;
        const shadowContent = `struct alignas(32) ${v.structName}Cfg { static constexpr size_t kLine = 32; };\n#define BP_ORDER std::memory_order_relaxed\n`;
        k.setFile(`inc_override/${v.headerName}`, shadowContent);
        const incShadow = k.evaluate("contract_card", v.tuName);
        const cleanK = makeKernel(":memory:", "v1", "clang-21.0.0", "-std=c++23 -O2", v.headerName);
        cleanK.setFile(v.tuName, v.tuSrc);
        cleanK.setFile(`inc_base/${v.headerName}`, v.headerSrc);
        cleanK.setFile(`inc_override/${v.headerName}`, shadowContent);
        const cleanShadow = cleanK.evaluate("contract_card", v.tuName);
        cleanK.close();
        if (incShadow.output_hash === base.output_hash) fail("include_shadow_negative_dep");
        if (incShadow.output_hash !== cleanShadow.output_hash) cleanMismatch++;
        k.setFile(`inc_override/${v.headerName}`, null);

        total++;
        k.setEnv("flags", "-std=c++23 -O0 -Wl,-Bsymbolic");
        if (k.evaluate("contract_card", v.tuName).output_hash === base.output_hash) fail("flag_change");
        k.setEnv("flags", "-std=c++23 -O2");

        total++;
        k.setEnv("compiler", `clang-22.0.${i}`);
        if (k.evaluate("contract_card", v.tuName).output_hash === base.output_hash) fail("compiler_upgrade");
        k.setEnv("compiler", "clang-21.0.0");

        total++;
        k.registerRule("parse_tu", {
          code_digest: `parse-v2-${i}`,
          fn: (tuPath, ctx) => {
            const src = ctx.readFile(tuPath), inc = ctx.resolveInclude(v.headerName, INCLUDE_DIRS);
            return src && inc ? JSON.stringify({ comp: ctx.readEnv("compiler"), flg: ctx.readEnv("flags"), header: inc.resolvedPath, norm_hdr: stripComments(inc.content), norm_src: stripComments(src), v: 2 }) : null;
          },
        });
        if (k.evaluate("contract_card", v.tuName).output_hash === base.output_hash) fail("checker_rule_change");

        total++;
        const kDel = makeKernel(":memory:", "v1", "clang-21.0.0", "-std=c++23 -O2", v.headerName);
        kDel.setFile(v.tuName, v.tuSrc);
        kDel.setFile(`inc_base/${v.headerName}`, v.headerSrc);
        const delBase = kDel.evaluate("contract_card", v.tuName);
        kDel.setFile(`inc_base/${v.headerName}`, null);
        const delRes = kDel.evaluate("contract_card", v.tuName);
        kDel.close();
        if (delBase.state !== "FRESH" || delRes.state !== "UNKNOWN") fail("delete_dependency");

        total++;
        const revDb = join(tmpDir, `rev-${i}.sqlite`);
        let kRev = makeKernel(revDb, "v1", "clang-21.0.0", "-std=c++23 -O2", v.headerName);
        kRev.setFile(v.tuName, v.tuSrc);
        kRev.setFile(`inc_base/${v.headerName}`, v.headerSrc);
        kRev.retractOutputHash(kRev.evaluate("contract_card", v.tuName).output_hash!, "seeded_bug_v1");
        kRev.close();
        kRev = makeKernel(revDb, "v1", "clang-21.0.0", "-std=c++23 -O2", v.headerName);
        kRev.setFile(v.tuName, v.tuSrc);
        kRev.setFile(`inc_base/${v.headerName}`, v.headerSrc.replace(String(v.cacheLine), "32"));
        kRev.evaluate("contract_card", v.tuName);
        kRev.setFile(`inc_base/${v.headerName}`, v.headerSrc);
        if (kRev.evaluate("contract_card", v.tuName).state !== "RETRACTED") fail("revert_after_retract");
        kRev.close();

        total++;
        const kDrop = makeKernel(":memory:", "v1", "clang-21.0.0", "-std=c++23 -O2", v.headerName, true);
        kDrop.setFile(v.tuName, v.tuSrc);
        kDrop.setFile(`inc_base/${v.headerName}`, v.headerSrc);
        const dropRes = kDrop.evaluate("contract_card", v.tuName);
        const headerEdge = k.exportTraceEdges().find((e) => e.dst === `file:inc_base/${v.headerName}`);
        const relDrop = headerEdge ? k.evaluateRelationalVerdict([headerEdge], { [headerEdge.dst]: null }, []) : [];
        kDrop.close();
        if (dropRes.state !== "UNKNOWN" || relDrop.length === 0 || relDrop[0]?.why !== "UNKNOWN") fail("extractor_output_dropped");
      } finally { k.close(); }
    }
  } finally { rmSync(tmpDir, { recursive: true, force: true }); }

  return {
    arm: "s25_memo_kernel", total_cases: total, false_fresh: falseFresh, false_stale: falseStale,
    false_stale_rate: Number((falseStale / casesPerClass).toFixed(4)),
    clean_vs_incremental_mismatch: cleanMismatch, persisted_across_reopen: persistedOk, class_failures: classFailures,
    custom_loc: countLines("packages/memo-kernel/src/kernel.ts"),
    passes_hard_gates: falseFresh === 0 && cleanMismatch === 0 && persistedOk,
  };
}

export function runParadigmHeadToHead(casesPerClass = 15): HeadToHeadReport {
  const v5 = runV5Arm(casesPerClass), s25 = runS25Arm(casesPerClass);
  const v5Failing = ALL_CLASSES.filter((c) => v5.class_failures[c] > 0);
  const locReduction = Number((v5.custom_loc / Math.max(1, s25.custom_loc)).toFixed(2));
  const adopt = s25.passes_hard_gates && s25.false_fresh < v5.false_fresh && s25.false_stale_rate <= v5.false_stale_rate && locReduction >= 3.0;
  return {
    corpus_cases: s25.total_cases, classes: ALL_CLASSES, v5_baseline: v5, s25_memo_kernel: s25,
    loc_reduction_ratio: locReduction,
    decision: adopt ? "ADOPT_S25_HYBRID_KERNEL" : "KEEP_V5_IMPORT_FIXTURES",
    rationale: adopt
      ? `S25 file-backed VerifyingMemoKernel passed all live hard gates (false_fresh=0 vs v5=${v5.false_fresh}, clean_mismatch=0 vs v5=${v5.clean_vs_incremental_mismatch}, persisted_across_reopen=${s25.persisted_across_reopen}), achieved ${locReduction}x smaller measured custom LOC (${v5.custom_loc}->${s25.custom_loc}), and caught ${v5Failing.length} remaining v5 soundness gap(s) (${v5Failing.join(", ")}) while cutting comment_only false-stale (${v5.false_stale_rate}->${s25.false_stale_rate}). Adopt S25 verifying-trace + negative deps + output-hash retraction inside v5's hardened Postgres Overlay.`
      : "Keep v5 and import failing fixtures.",
  };
}

if (import.meta.main) console.log(JSON.stringify(runParadigmHeadToHead(), null, 2));
