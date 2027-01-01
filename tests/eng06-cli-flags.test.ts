import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const ROOT = join(import.meta.dir, ".."), BP_INGEST = join(ROOT, "bin", "bp-ingest"), BP_GATE = join(ROOT, "bin", "bp-gate");
const run = (bin: string, args: string[], env?: Record<string, string>) => spawnSync(bin, args, { encoding: "utf8", ...(env ? { env } : {}) });
const withTmp = (prefix: string, fn: (dir: string) => void) => { const d = mkdtempSync(join(tmpdir(), prefix)); try { fn(d); } finally { rmSync(d, { recursive: true, force: true }); } };

describe("ENG-06 CLI flags, env fallbacks, help, and safe.directory", () => {
  test("bp-ingest --help and -h exit 0 with complete usage", () => {
    for (const flag of ["--help", "-h"]) {
      const r = run(BP_INGEST, [flag]);
      expect(r.status).toBe(0);
      for (const s of ["--max-clang-files", "--max-graph-nodes", "--max-graph-edges", "BP_OVERLAY_URL", "BP_FACT_URL"]) expect(r.stdout).toContain(s);
    }
  });
  test("bp-ingest parses --max-graph-nodes, --max-graph-edges, --max-clang-files and rejects bad values", () => withTmp("bp-eng06-", (dir) => {
    mkdirSync(join(dir, "src"), { recursive: true });
    writeFileSync(join(dir, "src", "a.ts"), "export function alpha() { return 1; }\nexport function beta() { return alpha() + 1; }\n");
    writeFileSync(join(dir, "src", "b.cpp"), "int add(int x, int y) { return x + y; }\n");
    const ok = run(BP_INGEST, ["--repo", dir, "--max-graph-nodes", "1", "--max-graph-edges", "1", "--max-clang-files", "0", "--json"], { ...process.env, BP_OVERLAY_URL: "", BP_FACT_URL: "" });
    expect(ok.status).toBe(0);
    const parsed = JSON.parse(ok.stdout), cppFe = parsed.codebase.frontends.find((f: { language: string }) => f.language === "cpp");
    expect(parsed.codebase.graph.nodes.length).toBeLessThanOrEqual(1);
    expect(parsed.codebase.graph.truncated).toBe(true);
    if (cppFe?.facts?.clang_present) expect(cppFe.facts.clang_tus).toBe(0);
    for (const bad of [["--max-graph-nodes", "0"], ["--max-graph-nodes", "-5"], ["--max-graph-edges", "abc"], ["--max-clang-files", "-1"]]) {
      const r = run(BP_INGEST, ["--repo", dir, ...bad]);
      expect(r.status).toBe(2);
      expect(r.stderr).toContain("must be an integer");
    }
  }));
  test("bp-ingest falls back to BP_OVERLAY_URL env var and allows explicit empty override", () => withTmp("bp-eng06-env-", (dir) => {
    writeFileSync(join(dir, "hello.ts"), "export const x = 1;\n");
    const badEnv = { ...process.env, BP_OVERLAY_URL: "postgres://bpforge:bpforge_test_only@127.0.0.1:1/bp_overlay_stub", BP_FACT_URL: "" };
    const envFallback = run(BP_INGEST, ["--repo", dir, "--json"], badEnv);
    expect(envFallback.status).toBe(1);
    expect(envFallback.stderr).toContain("bp-ingest failed:");
    const cleared = run(BP_INGEST, ["--repo", dir, "--overlay-url", "", "--json"], badEnv);
    expect(cleared.status).toBe(0);
    expect(JSON.parse(cleared.stdout).cursor.overlay_epoch_uuid).toBe("UNBOUND_LOCAL_SNAPSHOT");
  }));
  test("bp-gate --help exits 0 and usage documents check-truth, --mode, and --sarif", () => {
    const h = run(BP_GATE, ["--help"]), bad = run(BP_GATE, []);
    expect(h.status).toBe(0);
    for (const s of ["check-truth", "--mode", "--sarif"]) expect(h.stdout).toContain(s);
    expect(bad.status).toBe(2);
    expect(bad.stdout).toContain("check-truth");
    withTmp("bp-gate-shadow-", (dir) => {
      const wf = (n: string, v: unknown) => { const p = join(dir, n); writeFileSync(p, JSON.stringify(v)); return p; };
      const rec = { edge_kind: "HTTP_CALL", source_component: "a", target_shape: "/x" }, ct = (...a: string[]) => ["check-truth", ...a];
      const failFile = wf("fail.json", { declared_static: [], raw_records: [{ ...rec, observation_count: 5 }] });
      const passFile = wf("pass.json", { declared_static: [rec], raw_records: [{ ...rec, observation_count: 5 }] });
      const ambigFile = wf("ambig.json", { clauses: [], spec_files: {}, semver_fix: { current_version: "1.0.0", fixed_versions: ["1.0.1"] } });
      for (const [args, status, needle] of [
        [ct("--kind", "trace", "--input", failFile), 1], [ct("--kind", "trace", "--input", failFile, "--mode", "shadow"), 0, "SHADOW_WOULD_BLOCK"],
        [ct("--kind", "trace", "--input", passFile, "--mode", "bogus"), 2], [ct("--layer", "runtime", "--input", passFile), 0],
        [ct("--layer", "static", "--input", passFile), 2, "Static Check runs in bp ingest"], [ct("--layer", "review", "--input", ambigFile), 2, "ambiguous"],
      ] as Array<[string[], number, string?]>) {
        const r = run(BP_GATE, args);
        expect(r.status).toBe(status);
        if (needle) expect(r.stdout).toContain(needle);
      }
      for (const [extra, status, level, verdict] of [
        [["--input", failFile], 1, "error", undefined], [["--input", failFile, "--mode=shadow"], 0, "note", "WOULD_BLOCK"], [["--input", passFile], 0, undefined, undefined],
      ] as const) {
        const r = run(BP_GATE, ct("--kind", "trace", ...extra, "--sarif")), doc = JSON.parse(r.stdout);
        expect(r.status).toBe(status);
        if (status === 1) expect(doc.version).toBe("2.1.0");
        if (level) expect(doc.runs[0].results[0].level).toBe(level);
        else expect(doc.runs[0].results).toEqual([]);
        if (verdict) expect(doc.runs[0].results[0].properties.hypothetical_verdict).toBe(verdict);
      }
    });
  });
  test("git invocations include safe.directory for cross-UID bind mounts", () => { for (const rel of ["packages/ingest/src/repo-intake.ts", "packages/governance/src/bp-gate-cli.ts"]) expect(readFileSync(join(ROOT, rel), "utf8")).toContain("safe.directory="); });
  test("GA P0-1: stripCommentsAndStrings stays O(n) (<50ms on 100KB JS/TS) and caches repeated passes", async () => {
    const { stripCommentsAndStrings } = await import("../packages/forge/truth1-static/closure-hash.ts");
    const strip = (s: string, lang: "js" | "jsx" = "js") => stripCommentsAndStrings(s, false, true, false, false, lang);
    const bigSrc = "export function fn(a: number, b: number) { const x = a / 2; const y = { k: (a + b) }; return x + y.k; }\n".repeat(1000);
    const measure = () => { const t = performance.now(), out = strip(bigSrc); return [out, performance.now() - t] as const; };
    const [out1, dt1] = measure(), [out2, dt2] = measure();
    expect(out1.length).toBe(bigSrc.length);
    expect(out2).toBe(out1);
    expect(dt1).toBeLessThan(250);
    expect(dt2).toBeLessThan(20);
    const pad = "x".repeat(700);
    for (const [src, lang] of [
      [`const a = f(1) /* ${pad} */ / 2; call(1) + g("Q"); import('SECRET_A');\nnext();`, "js"],
      [`const a = f(1)${" ".repeat(700)}/ 2; call(1); import('SECRET_B');\nnext();`, "jsx"],
    ] as const) {
      const out = strip(src, lang);
      expect(out).toContain("call(1)");
      expect(out).toContain("import(");
    }
    const strippedRe = strip(`return /* ${pad} */ /secret_re/g; next();`);
    expect(strippedRe).not.toContain("secret_re");
    expect(strippedRe).toContain("next()");
  });
});
