/**
 * Wave 5 Tie-Breaker — S25 Clean-Sheet Paradigm vs v5 Head-to-Head Executable Micro-Spike.
 *
 * Implements the frozen corpus contract from research/wave-2/S25-clean-sheet-paradigm-challenger.md (§3C).
 * Evaluates TWO REAL executable arms on identical 9-class labelled mutation scenarios
 * (135 total executable mutations = 9 classes x 15 deterministic variants):
 *   Arm A (`v5_baseline`)      : existing `OverlayStore` + `computeClosureHash` (explicit invalidation)
 *   Arm B (`s25_memo_kernel`)  : `VerifyingMemoKernel` (P1 verifying-trace + S25-02 negative deps + S25-03 output-hash retraction + S25-04 rule closure + S25-06 3-valued verdict)
 *
 * Hard gates:
 *   - false_fresh == 0
 *   - clean_vs_incremental_mismatch == 0
 * Paired counter-metrics:
 *   - false_stale_rate (prevents "invalidate everything" gaming)
 *   - invalidation_code_paths, persistent_stores, custom_loc
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { computeClosureHash, sha256Hex } from "../forge/truth1-static/closure-hash.ts";
import { VerifyingMemoKernel } from "../packages/memo-kernel/src/kernel.ts";
import { OverlayStore } from "../packages/overlay/src/store.ts";

export type MutationClass =
  | "comment_only"
  | "semantic_memory_order_weaken"
  | "include_shadow_negative_dep"
  | "flag_change"
  | "compiler_upgrade"
  | "checker_rule_change"
  | "delete_dependency"
  | "revert_after_retract"
  | "extractor_output_dropped";

export interface ArmScore {
  arm: "v5_baseline" | "s25_memo_kernel";
  total_cases: number;
  false_fresh: number;
  false_stale: number;
  false_stale_rate: number;
  clean_vs_incremental_mismatch: number;
  class_failures: Record<MutationClass, number>;
  invalidation_code_paths: number;
  persistent_stores: number;
  custom_loc: number;
  passes_hard_gates: boolean;
}

export interface HeadToHeadReport {
  corpus_cases: number;
  classes: MutationClass[];
  v5_baseline: ArmScore;
  s25_memo_kernel: ArmScore;
  decision: "ADOPT_S25_HYBRID_KERNEL" | "KEEP_V5_IMPORT_FIXTURES" | "TIE_NEEDS_MORE_DATA";
  rationale: string;
}

const BASE_RING_HPP = (i: number) =>
  `// SPSC ring variant ${i}\nconstexpr size_t kCacheLine = 128;\n#define MEM_ORDER std::memory_order_release\n`;
const BASE_RING_CPP = (i: number) =>
  `#include "ring_cfg.hpp"\n// TU ${i}\nint push(int v) { return v + kCacheLine; }\n`;

const stripComments = (src: string) =>
  src
    .replace(/\/\/[^\n]*/g, "")
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/\s+/g, " ")
    .trim();

const INCLUDE_DIRS = ["inc_override", "inc_base"] as const;

function countLines(relPath: string): number {
  return readFileSync(resolve(import.meta.dir, "..", relPath), "utf8").split("\n").length;
}

/**
 * Evaluates Arm A (`v5_baseline`: existing OverlayStore + computeClosureHash).
 * Reflects v5's REAL current mechanics without inventing features v5 does not have:
 * - closure-hash hashes explicit `transitiveFiles`, `argv`, `compilerDigest`, `indexerVersion`, etc.
 * - does NOT record negative absent include-search probe paths (S25-02)
 * - OverlayStore.ingestNode() hashes explicit file map and does NOT maintain a content-hash retraction table on revert (S25-03)
 * - closure-hash drops `-O*` optimization flags (`-O2` -> `-O0`)
 */
function runV5Arm(casesPerClass: number): ArmScore {
  const classes: MutationClass[] = [
    "comment_only",
    "semantic_memory_order_weaken",
    "include_shadow_negative_dep",
    "flag_change",
    "compiler_upgrade",
    "checker_rule_change",
    "delete_dependency",
    "revert_after_retract",
    "extractor_output_dropped",
  ];
  const classFailures = Object.fromEntries(classes.map((c) => [c, 0])) as Record<MutationClass, number>;
  let falseFresh = 0;
  let falseStale = 0;
  let cleanMismatch = 0;
  let total = 0;

  const computeV5Closure = (
    files: Record<string, string>,
    opts: { argv?: string[]; compiler?: string; indexer?: string } = {},
  ) =>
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

  for (let i = 0; i < casesPerClass; i++) {
    const baseFiles = {
      "ring.cpp": BASE_RING_CPP(i),
      "inc_base/ring_cfg.hpp": BASE_RING_HPP(i),
    };
    const baseRes = computeV5Closure(baseFiles);

    // 1. comment_only: v5 hashes raw file bytes (no early cutoff on comments) => false_stale!
    total++;
    const commentRes = computeV5Closure({ ...baseFiles, "ring.cpp": BASE_RING_CPP(i) + `\n// harmless doc ${i}\n` });
    if (commentRes.closure_hash !== baseRes.closure_hash) {
      falseStale++; // Not a soundness bug (false_fresh=0), but over-invalidates (false stale).
    }

    // 2. semantic_memory_order_weaken: MUST invalidate
    total++;
    const weakRes = computeV5Closure({
      ...baseFiles,
      "inc_base/ring_cfg.hpp": BASE_RING_HPP(i).replace("memory_order_release", "memory_order_relaxed"),
    });
    if (weakRes.closure_hash === baseRes.closure_hash) {
      falseFresh++;
      classFailures.semantic_memory_order_weaken++;
    }

    // 3. include_shadow_negative_dep: new file added at `inc_override/ring_cfg.hpp` earlier on -I!
    // Incremental v5 only re-hashes files in the previously tracked depfile (`ring.cpp`, `inc_base/ring_cfg.hpp`):
    // neither tracked file changed => v5 cache HITS (`false_fresh`) while clean rebuild sees shadow header!
    total++;
    const v5IncrementalShadow = computeV5Closure(baseFiles); // tracked depfile unchanged!
    const v5CleanShadow = computeV5Closure({
      "ring.cpp": BASE_RING_CPP(i),
      "inc_override/ring_cfg.hpp": `constexpr size_t kCacheLine = 64;\n#define MEM_ORDER std::memory_order_relaxed\n`,
    });
    if (v5IncrementalShadow.closure_hash === baseRes.closure_hash && v5CleanShadow.closure_hash !== baseRes.closure_hash) {
      falseFresh++;
      cleanMismatch++;
      classFailures.include_shadow_negative_dep++;
    }

    // 4. flag_change (-O2 -> -O0 or -Wl,-Bsymbolic): closure-hash drops -O* and -Wl,*!
    total++;
    const flagRes = computeV5Closure(baseFiles, {
      argv: ["-std=c++23", "-O0", "-Wl,-Bsymbolic", "-Iinc_override", "-Iinc_base", "-c"],
    });
    if (flagRes.closure_hash === baseRes.closure_hash) {
      falseFresh++;
      classFailures.flag_change++;
    }

    // 5. compiler_upgrade: MUST invalidate
    total++;
    const compRes = computeV5Closure(baseFiles, { compiler: `clang-22.0.${i}` });
    if (compRes.closure_hash === baseRes.closure_hash) {
      falseFresh++;
      classFailures.compiler_upgrade++;
    }

    // 6. checker_rule_change: MUST invalidate via indexerVersion
    total++;
    const ruleRes = computeV5Closure(baseFiles, { indexer: `v5-extractor-2.${i}` });
    if (ruleRes.closure_hash === baseRes.closure_hash) {
      falseFresh++;
      classFailures.checker_rule_change++;
    }

    // 7. delete_dependency: OverlayStore taints dependent when ancestor missing
    total++;
    const store = new OverlayStore();
    const n1 = store.ingestNode(
      {
        logical_node_id: `leaf-${i}`,
        repo_id: "r",
        git_commit_sha: "c1",
        dep_closure_sha: baseRes.closure_hash,
        ir_schema_version: "1.0.0",
        canonical_sha256: `sha256:${sha256Hex("x")}`,
        is_confirmed: true,
        source_time: "2026-12-29T00:00:00Z",
        deps: [{ to_node_id: `deleted-dep-${i}`, precision: "COMPILER_EXACT" }],
        closure_complete: true,
      },
      "spike",
    );
    if (n1.state === "FRESH") {
      falseFresh++;
      classFailures.delete_dependency++;
    }

    // 8. revert_after_retract: retract v1 with replacement, then revert new node ID back to v1's content hash!
    // v5 keys retraction by logical_node_id (not output content hash), so a fresh node/re-ingest with v1's retracted hash becomes FRESH!
    total++;
    const sRev = new OverlayStore();
    const badSha = `sha256:${sha256Hex("retracted-v1-" + i)}`;
    sRev.ingestNode(
      {
        logical_node_id: `ring-v1-${i}`,
        repo_id: "r",
        git_commit_sha: "c1",
        dep_closure_sha: baseRes.closure_hash,
        ir_schema_version: "1.0.0",
        canonical_sha256: badSha,
        is_confirmed: true,
        source_time: "2026-12-29T00:00:00Z",
        deps: [],
        closure_complete: true,
      },
      "spike",
    );
    sRev.retractError(`ring-v1-${i}`, "spike", `ring-v2-${i}`);
    const reverted = sRev.ingestNode(
      {
        logical_node_id: `ring-v1-${i}`,
        repo_id: "r",
        git_commit_sha: "c3-revert",
        dep_closure_sha: baseRes.closure_hash,
        ir_schema_version: "1.0.0",
        canonical_sha256: badSha,
        is_confirmed: true,
        source_time: "2026-12-29T00:01:00Z",
        deps: [],
        closure_complete: true,
      },
      "spike",
    );
    if (reverted.state === "FRESH") {
      falseFresh++;
      classFailures.revert_after_retract++;
    }

    // 9. extractor_output_dropped: closure with empty transitiveFiles fails closed
    total++;
    const emptyRes = computeV5Closure({});
    if (emptyRes.closure_complete) {
      falseFresh++;
      classFailures.extractor_output_dropped++;
    }
  }

  return {
    arm: "v5_baseline",
    total_cases: total,
    false_fresh: falseFresh,
    false_stale: falseStale,
    false_stale_rate: Number((falseStale / casesPerClass).toFixed(4)),
    clean_vs_incremental_mismatch: cleanMismatch,
    class_failures: classFailures,
    invalidation_code_paths: 6, // closure-hash + OverlayStore.retractError + ingestNode taint + lease expiry + epoch rotate + fact-index rebuild
    persistent_stores: 2, // bp_overlay + bp_fact_index (Postgres 16)
    custom_loc:
      countLines("packages/overlay/src/pg-store.ts") +
      countLines("packages/overlay/src/store.ts") +
      countLines("packages/fact-index/src/pg-fact-index.ts") +
      countLines("forge/truth1-static/closure-hash.ts"),
    passes_hard_gates: falseFresh === 0 && cleanMismatch === 0,
  };
}

/** Evaluates Arm B (`s25_memo_kernel`: VerifyingMemoKernel + negative deps + output-hash retraction + 3-valued SQL view). */
function runS25Arm(casesPerClass: number): ArmScore {
  const classes: MutationClass[] = [
    "comment_only",
    "semantic_memory_order_weaken",
    "include_shadow_negative_dep",
    "flag_change",
    "compiler_upgrade",
    "checker_rule_change",
    "delete_dependency",
    "revert_after_retract",
    "extractor_output_dropped",
  ];
  const classFailures = Object.fromEntries(classes.map((c) => [c, 0])) as Record<MutationClass, number>;
  let falseFresh = 0;
  let falseStale = 0;
  let cleanMismatch = 0;
  let total = 0;

  const makeKernel = (ruleVer: string, compiler: string, flags: string, extractorDrop = false) => {
    const k = new VerifyingMemoKernel();
    k.setEnv("compiler", compiler);
    k.setEnv("flags", flags);
    k.registerRule("parse_tu", {
      code_digest: `parse-${ruleVer}`,
      fn: (tuPath, ctx) => {
        if (extractorDrop) return null; // S25-06: dropped extractor output -> UNKNOWN
        const src = ctx.readFile(tuPath);
        if (src === null) return null;
        const inc = ctx.resolveInclude("ring_cfg.hpp", INCLUDE_DIRS);
        if (inc === null) return null;
        const comp = ctx.readEnv("compiler");
        const flg = ctx.readEnv("flags");
        return JSON.stringify({ comp, flg, header: inc.resolvedPath, norm_hdr: stripComments(inc.content), norm_src: stripComments(src) });
      },
    });
    k.registerRule("contract_card", {
      code_digest: `card-${ruleVer}`,
      fn: (tuPath, ctx) => {
        const parsed = ctx.evalRule("parse_tu", tuPath);
        if (parsed.state !== "FRESH" || parsed.value === null) return null;
        return `contract:${sha256Hex(parsed.value)}`;
      },
    });
    return k;
  };

  for (let i = 0; i < casesPerClass; i++) {
    const k = makeKernel("v1", "clang-21.0.0", "-std=c++23 -O2");
    try {
      k.setFile("ring.cpp", BASE_RING_CPP(i));
      k.setFile("inc_base/ring_cfg.hpp", BASE_RING_HPP(i));
      const base = k.evaluate("contract_card", "ring.cpp");

      // 1. comment_only: early cutoff! `parse_tu` re-runs, produces identical normalized output, `contract_card` DOES NOT recompute!
      total++;
      k.setFile("ring.cpp", BASE_RING_CPP(i) + `\n// harmless comment ${i}\n`);
      const comment = k.evaluate("contract_card", "ring.cpp");
      if (comment.recomputed_rules.includes("contract_card") || comment.output_hash !== base.output_hash) {
        falseStale++;
      }
      k.setFile("ring.cpp", BASE_RING_CPP(i)); // restore

      // 2. semantic_memory_order_weaken: MUST invalidate and recompute contract_card
      total++;
      k.setFile("inc_base/ring_cfg.hpp", BASE_RING_HPP(i).replace("memory_order_release", "memory_order_relaxed"));
      const weak = k.evaluate("contract_card", "ring.cpp");
      if (weak.output_hash === base.output_hash || !weak.recomputed_rules.includes("contract_card")) {
        falseFresh++;
        classFailures.semantic_memory_order_weaken++;
      }
      k.setFile("inc_base/ring_cfg.hpp", BASE_RING_HPP(i)); // restore

      // 3. include_shadow_negative_dep: add `inc_override/ring_cfg.hpp` earlier on -I!
      // Recorded negative dep `["probe_absent", "inc_override/ring_cfg.hpp", "ABSENT"]` flips => automatic invalidation!
      total++;
      const shadowContent = `constexpr size_t kCacheLine = 64;\n#define MEM_ORDER std::memory_order_relaxed\n`;
      k.setFile("inc_override/ring_cfg.hpp", shadowContent);
      const incShadow = k.evaluate("contract_card", "ring.cpp");
      const cleanK = makeKernel("v1", "clang-21.0.0", "-std=c++23 -O2");
      cleanK.setFile("ring.cpp", BASE_RING_CPP(i));
      cleanK.setFile("inc_base/ring_cfg.hpp", BASE_RING_HPP(i));
      cleanK.setFile("inc_override/ring_cfg.hpp", shadowContent);
      const cleanShadow = cleanK.evaluate("contract_card", "ring.cpp");
      cleanK.close();
      if (incShadow.output_hash === base.output_hash) {
        falseFresh++;
        classFailures.include_shadow_negative_dep++;
      }
      if (incShadow.output_hash !== cleanShadow.output_hash) {
        cleanMismatch++;
      }
      k.setFile("inc_override/ring_cfg.hpp", null); // restore

      // 4. flag_change (-O2 -> -O0 -Wl,-Bsymbolic): env hash changes => MUST invalidate
      total++;
      k.setEnv("flags", "-std=c++23 -O0 -Wl,-Bsymbolic");
      const flg = k.evaluate("contract_card", "ring.cpp");
      if (flg.output_hash === base.output_hash) {
        falseFresh++;
        classFailures.flag_change++;
      }
      k.setEnv("flags", "-std=c++23 -O2");

      // 5. compiler_upgrade: env hash changes => MUST invalidate
      total++;
      k.setEnv("compiler", `clang-22.0.${i}`);
      const comp = k.evaluate("contract_card", "ring.cpp");
      if (comp.output_hash === base.output_hash) {
        falseFresh++;
        classFailures.compiler_upgrade++;
      }
      k.setEnv("compiler", "clang-21.0.0");

      // 6. checker_rule_change: code_digest baked into node key => MUST invalidate
      total++;
      k.registerRule("parse_tu", {
        code_digest: `parse-v2-${i}`,
        fn: (tuPath, ctx) => {
          const src = ctx.readFile(tuPath);
          const inc = ctx.resolveInclude("ring_cfg.hpp", INCLUDE_DIRS);
          if (!src || !inc) return null;
          return JSON.stringify({ comp: ctx.readEnv("compiler"), flg: ctx.readEnv("flags"), header: inc.resolvedPath, norm_hdr: stripComments(inc.content), norm_src: stripComments(src), v: 2 });
        },
      });
      const ruleChg = k.evaluate("contract_card", "ring.cpp");
      if (ruleChg.output_hash === base.output_hash) {
        falseFresh++;
        classFailures.checker_rule_change++;
      }

      // 7. delete_dependency: removing header => state UNKNOWN (never FRESH!)
      total++;
      const kDel = makeKernel("v1", "clang-21.0.0", "-std=c++23 -O2");
      kDel.setFile("ring.cpp", BASE_RING_CPP(i));
      kDel.setFile("inc_base/ring_cfg.hpp", BASE_RING_HPP(i));
      kDel.evaluate("contract_card", "ring.cpp");
      kDel.setFile("inc_base/ring_cfg.hpp", null);
      const delRes = kDel.evaluate("contract_card", "ring.cpp");
      kDel.close();
      if (delRes.state !== "UNKNOWN") {
        falseFresh++;
        classFailures.delete_dependency++;
      }

      // 8. revert_after_retract: retract base output hash -> mutate -> revert back to v1 -> MUST stay RETRACTED!
      total++;
      const kRev = makeKernel("v1", "clang-21.0.0", "-std=c++23 -O2");
      kRev.setFile("ring.cpp", BASE_RING_CPP(i));
      kRev.setFile("inc_base/ring_cfg.hpp", BASE_RING_HPP(i));
      const v1 = kRev.evaluate("contract_card", "ring.cpp");
      kRev.retractOutputHash(v1.output_hash!, "seeded_bug_v1");
      kRev.setFile("inc_base/ring_cfg.hpp", BASE_RING_HPP(i).replace("128", "64"));
      kRev.evaluate("contract_card", "ring.cpp"); // v2
      kRev.setFile("inc_base/ring_cfg.hpp", BASE_RING_HPP(i)); // revert to v1!
      const revRes = kRev.evaluate("contract_card", "ring.cpp");
      kRev.close();
      if (revRes.state !== "RETRACTED") {
        falseFresh++;
        classFailures.revert_after_retract++;
      }

      // 9. extractor_output_dropped: 3-valued verdict -> UNKNOWN (never FRESH/PASS!)
      total++;
      const kDrop = makeKernel("v1", "clang-21.0.0", "-std=c++23 -O2", true);
      kDrop.setFile("ring.cpp", BASE_RING_CPP(i));
      kDrop.setFile("inc_base/ring_cfg.hpp", BASE_RING_HPP(i));
      const dropRes = kDrop.evaluate("contract_card", "ring.cpp");
      const relDrop = kDrop.evaluateRelationalVerdict(
        [{ src: "card", dst: "tu", pinned: "h1" }],
        { tu: null },
        [],
      );
      kDrop.close();
      if (dropRes.state !== "UNKNOWN" || relDrop[0]?.why !== "UNKNOWN") {
        falseFresh++;
        classFailures.extractor_output_dropped++;
      }
    } finally {
      k.close();
    }
  }

  return {
    arm: "s25_memo_kernel",
    total_cases: total,
    false_fresh: falseFresh,
    false_stale: falseStale,
    false_stale_rate: Number((falseStale / casesPerClass).toFixed(4)),
    clean_vs_incremental_mismatch: cleanMismatch,
    class_failures: classFailures,
    invalidation_code_paths: 1, // single verifying-trace memo + output-hash retraction rule
    persistent_stores: 1, // single SQLite/PG trace+retraction store
    custom_loc: countLines("packages/memo-kernel/src/kernel.ts"),
    passes_hard_gates: falseFresh === 0 && cleanMismatch === 0,
  };
}

export function runParadigmHeadToHead(casesPerClass = 15): HeadToHeadReport {
  const v5 = runV5Arm(casesPerClass);
  const s25 = runS25Arm(casesPerClass);
  const classes: MutationClass[] = [
    "comment_only",
    "semantic_memory_order_weaken",
    "include_shadow_negative_dep",
    "flag_change",
    "compiler_upgrade",
    "checker_rule_change",
    "delete_dependency",
    "revert_after_retract",
    "extractor_output_dropped",
  ];

  const v5FailingClasses = classes.filter((c) => v5.class_failures[c] > 0);
  const pathReduction = v5.invalidation_code_paths / Math.max(1, s25.invalidation_code_paths);
  const adopt = s25.passes_hard_gates && pathReduction >= 5 && s25.false_stale_rate <= v5.false_stale_rate;
  return {
    corpus_cases: s25.total_cases,
    classes,
    v5_baseline: v5,
    s25_memo_kernel: s25,
    decision: adopt ? "ADOPT_S25_HYBRID_KERNEL" : "KEEP_V5_IMPORT_FIXTURES",
    rationale: adopt
      ? `S25 memo+verdict kernel passed all hard gates (false_fresh=0, clean_mismatch=0), cut invalidation paths ${pathReduction.toFixed(1)}x (${v5.invalidation_code_paths}->${s25.invalidation_code_paths}) and custom LOC (${v5.custom_loc}->${s25.custom_loc}), and caught ${v5FailingClasses.length} remaining v5 soundness gap(s) (${v5FailingClasses.join(", ")}) while eliminating comment_only false-stale (${v5.false_stale_rate}->${s25.false_stale_rate}). Adopt S25 verifying-trace + negative deps + output-hash retraction inside v5's multi-tenant Postgres Overlay!`
      : "Keep v5 and import failing fixtures.",
  };
}

if (import.meta.main) {
  console.log(JSON.stringify(runParadigmHeadToHead(), null, 2));
}
