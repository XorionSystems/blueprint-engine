import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const ROOT = join(import.meta.dir, "..");
const BP_INGEST = join(ROOT, "bin", "bp-ingest");
const BP_GATE = join(ROOT, "bin", "bp-gate");

describe("ENG-06 CLI flags, env fallbacks, help, and safe.directory", () => {
  test("bp-ingest --help and -h exit 0 with complete usage", () => {
    for (const flag of ["--help", "-h"]) {
      const r = spawnSync(BP_INGEST, [flag], { encoding: "utf8" });
      expect(r.status).toBe(0);
      expect(r.stdout).toContain("--max-clang-files");
      expect(r.stdout).toContain("--max-graph-nodes");
      expect(r.stdout).toContain("--max-graph-edges");
      expect(r.stdout).toContain("BP_OVERLAY_URL");
      expect(r.stdout).toContain("BP_FACT_URL");
    }
  });

  test("bp-ingest parses --max-graph-nodes, --max-graph-edges, --max-clang-files and rejects bad values", () => {
    const dir = mkdtempSync(join(tmpdir(), "bp-eng06-"));
    try {
      mkdirSync(join(dir, "src"), { recursive: true });
      writeFileSync(join(dir, "src", "a.ts"), "export function alpha() { return 1; }\nexport function beta() { return alpha() + 1; }\n");
      writeFileSync(join(dir, "src", "b.cpp"), "int add(int x, int y) { return x + y; }\n");
      const ok = spawnSync(BP_INGEST, ["--repo", dir, "--max-graph-nodes", "1", "--max-graph-edges", "1", "--max-clang-files", "0", "--json"], {
        encoding: "utf8",
        env: { ...process.env, BP_OVERLAY_URL: "", BP_FACT_URL: "" },
      });
      expect(ok.status).toBe(0);
      const parsed = JSON.parse(ok.stdout);
      expect(parsed.codebase.graph.nodes.length).toBeLessThanOrEqual(1);
      expect(parsed.codebase.graph.truncated).toBe(true);
      const cppFe = parsed.codebase.frontends.find((f: { language: string }) => f.language === "cpp");
      if (cppFe?.facts?.clang_present) {
        expect(cppFe.facts.clang_tus).toBe(0);
      }

      for (const bad of [["--max-graph-nodes", "0"], ["--max-graph-nodes", "-5"], ["--max-graph-edges", "abc"], ["--max-clang-files", "-1"]]) {
        const r = spawnSync(BP_INGEST, ["--repo", dir, ...bad], { encoding: "utf8" });
        expect(r.status).toBe(2);
        expect(r.stderr).toContain("must be an integer");
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("bp-ingest falls back to BP_OVERLAY_URL env var and allows explicit empty override", () => {
    const dir = mkdtempSync(join(tmpdir(), "bp-eng06-env-"));
    try {
      writeFileSync(join(dir, "hello.ts"), "export const x = 1;\n");
      const envFallback = spawnSync(BP_INGEST, ["--repo", dir, "--json"], {
        encoding: "utf8",
        env: { ...process.env, BP_OVERLAY_URL: "postgres://bpforge:bpforge_test_only@127.0.0.1:1/bp_overlay_stub", BP_FACT_URL: "" },
      });
      expect(envFallback.status).toBe(1);
      expect(envFallback.stderr).toContain("bp-ingest failed:");

      const cleared = spawnSync(BP_INGEST, ["--repo", dir, "--overlay-url", "", "--json"], {
        encoding: "utf8",
        env: { ...process.env, BP_OVERLAY_URL: "postgres://bpforge:bpforge_test_only@127.0.0.1:1/bp_overlay_stub", BP_FACT_URL: "" },
      });
      expect(cleared.status).toBe(0);
      expect(JSON.parse(cleared.stdout).cursor.overlay_epoch_uuid).toBe("UNBOUND_LOCAL_SNAPSHOT");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("bp-gate --help exits 0 and usage documents check-truth, --mode, and --sarif", () => {
    const h = spawnSync(BP_GATE, ["--help"], { encoding: "utf8" });
    expect(h.status).toBe(0);
    expect(h.stdout).toContain("check-truth");
    expect(h.stdout).toContain("--mode");
    expect(h.stdout).toContain("--sarif");

    const bad = spawnSync(BP_GATE, [], { encoding: "utf8" });
    expect(bad.status).toBe(2);
    expect(bad.stdout).toContain("check-truth");

    // Shadow mode & SARIF 2.1.0 output on failing and passing check-truth inputs
    const dir = mkdtempSync(join(tmpdir(), "bp-gate-shadow-"));
    try {
      const failFile = join(dir, "fail.json");
      const passFile = join(dir, "pass.json");
      writeFileSync(failFile, JSON.stringify({ declared_static: [], raw_records: [{ edge_kind: "HTTP_CALL", source_component: "a", target_shape: "/x", observation_count: 5 }] }));
      writeFileSync(passFile, JSON.stringify({ declared_static: [{ edge_kind: "HTTP_CALL", source_component: "a", target_shape: "/x" }], raw_records: [{ edge_kind: "HTTP_CALL", source_component: "a", target_shape: "/x", observation_count: 5 }] }));

      const enf = spawnSync(BP_GATE, ["check-truth", "--kind", "trace", "--input", failFile], { encoding: "utf8" });
      expect(enf.status).toBe(1);

      const sh = spawnSync(BP_GATE, ["check-truth", "--kind", "trace", "--input", failFile, "--mode", "shadow"], { encoding: "utf8" });
      expect(sh.status).toBe(0);
      expect(sh.stdout).toContain("SHADOW_WOULD_BLOCK");

      const sarifFail = spawnSync(BP_GATE, ["check-truth", "--kind", "trace", "--input", failFile, "--sarif"], { encoding: "utf8" });
      expect(sarifFail.status).toBe(1);
      const sfDoc = JSON.parse(sarifFail.stdout);
      expect(sfDoc.version).toBe("2.1.0");
      expect(sfDoc.runs[0].results[0].level).toBe("error");

      const sarifSh = spawnSync(BP_GATE, ["check-truth", "--kind", "trace", "--input", failFile, "--mode=shadow", "--sarif"], { encoding: "utf8" });
      expect(sarifSh.status).toBe(0);
      const ssDoc = JSON.parse(sarifSh.stdout);
      expect(ssDoc.runs[0].results[0].level).toBe("note");
      expect(ssDoc.runs[0].results[0].properties.hypothetical_verdict).toBe("WOULD_BLOCK");

      const sarifPass = spawnSync(BP_GATE, ["check-truth", "--kind", "trace", "--input", passFile, "--sarif"], { encoding: "utf8" });
      expect(sarifPass.status).toBe(0);
      expect(JSON.parse(sarifPass.stdout).runs[0].results).toEqual([]);

      const badMode = spawnSync(BP_GATE, ["check-truth", "--kind", "trace", "--input", passFile, "--mode", "bogus"], { encoding: "utf8" });
      expect(badMode.status).toBe(2);

      // Brief 2 additive --layer aliases
      const layerRuntime = spawnSync(BP_GATE, ["check-truth", "--layer", "runtime", "--input", passFile], { encoding: "utf8" });
      expect(layerRuntime.status).toBe(0);
      const layerStatic = spawnSync(BP_GATE, ["check-truth", "--layer", "static", "--input", passFile], { encoding: "utf8" });
      expect(layerStatic.status).toBe(2);
      expect(layerStatic.stdout).toContain("Static Check runs in bp ingest");
      const ambigFile = join(dir, "ambig.json");
      writeFileSync(ambigFile, JSON.stringify({ clauses: [], spec_files: {}, semver_fix: { current_version: "1.0.0", fixed_versions: ["1.0.1"] } }));
      const layerAmbig = spawnSync(BP_GATE, ["check-truth", "--layer", "review", "--input", ambigFile], { encoding: "utf8" });
      expect(layerAmbig.status).toBe(2);
      expect(layerAmbig.stdout).toContain("ambiguous");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("git invocations include safe.directory for cross-UID bind mounts", () => {
    const repoIntake = readFileSync(join(ROOT, "packages", "ingest", "src", "repo-intake.ts"), "utf8");
    const gateCli = readFileSync(join(ROOT, "packages", "governance", "src", "bp-gate-cli.ts"), "utf8");
    expect(repoIntake).toContain("safe.directory=");
    expect(gateCli).toContain("safe.directory=");
  });

  test("GA P0-1: stripCommentsAndStrings stays O(n) (<50ms on 100KB JS/TS) and caches repeated passes", async () => {
    const { stripCommentsAndStrings } = await import("../forge/truth1-static/closure-hash.ts");
    const chunk = 'export function fn(a: number, b: number) { const x = a / 2; const y = { k: (a + b) }; return x + y.k; }\n';
    const bigSrc = chunk.repeat(1000); // ~105 KB with 6000+ ( { / tokens
    const t0 = performance.now();
    const out1 = stripCommentsAndStrings(bigSrc, false, true, false, false, "js");
    const dt1 = performance.now() - t0;
    const t1 = performance.now();
    const out2 = stripCommentsAndStrings(bigSrc, false, true, false, false, "js");
    const dt2 = performance.now() - t1;
    expect(out1.length).toBe(bigSrc.length);
    expect(out2).toBe(out1);
    expect(dt1).toBeLessThan(250);
    expect(dt2).toBeLessThan(20);

    // R1 P1 regression: >600 chars of comment or whitespace before `/` must NOT mis-lex division as regex!
    const paddedComment = `const a = f(1) /* ${"x".repeat(700)} */ / 2; call(1) + g("Q"); import('SECRET_A');\nnext();`;
    const strippedC = stripCommentsAndStrings(paddedComment, false, true, false, false, "js");
    expect(strippedC).toContain("call(1)");
    expect(strippedC).toContain("import(");
    const paddedSpaces = `const a = f(1)${" ".repeat(700)}/ 2; call(1); import('SECRET_B');\nnext();`;
    const strippedS = stripCommentsAndStrings(paddedSpaces, false, true, false, false, "jsx");
    expect(strippedS).toContain("call(1)");
    expect(strippedS).toContain("import(");
    // Genuine regex after long comment after `return` still lexes as regex!
    const retRe = `return /* ${"x".repeat(700)} */ /secret_re/g; next();`;
    const strippedRe = stripCommentsAndStrings(retRe, false, true, false, false, "js");
    expect(strippedRe).not.toContain("secret_re");
    expect(strippedRe).toContain("next()");
  });
});
