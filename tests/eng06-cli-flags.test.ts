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

  test("bp-gate --help exits 0 and usage documents check-truth", () => {
    const h = spawnSync(BP_GATE, ["--help"], { encoding: "utf8" });
    expect(h.status).toBe(0);
    expect(h.stdout).toContain("check-truth");

    const bad = spawnSync(BP_GATE, [], { encoding: "utf8" });
    expect(bad.status).toBe(2);
    expect(bad.stdout).toContain("check-truth");
  });

  test("git invocations include safe.directory for cross-UID bind mounts", () => {
    const repoIntake = readFileSync(join(ROOT, "packages", "ingest", "src", "repo-intake.ts"), "utf8");
    const gateCli = readFileSync(join(ROOT, "packages", "governance", "src", "bp-gate-cli.ts"), "utf8");
    expect(repoIntake).toContain("safe.directory=");
    expect(gateCli).toContain("safe.directory=");
  });
});
