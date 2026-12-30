import { afterAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runBpIngest } from "../packages/ingest/src/cli.ts";
import { ingestGitRepo } from "../packages/ingest/src/repo-intake.ts";

const tmps: string[] = [];
const mkTmp = (prefix = "bp-univ-") => {
  const d = mkdtempSync(join(tmpdir(), prefix));
  tmps.push(d);
  return d;
};
afterAll(() => {
  for (const d of tmps) rmSync(d, { recursive: true, force: true });
});

function initCommit(dir: string) {
  for (const args of [
    ["init", "-q", "-b", "main"],
    ["config", "user.email", "t@e.local"],
    ["config", "user.name", "Test"],
    ["add", "."],
    ["commit", "-q", "-m", "init"],
  ]) {
    const r = spawnSync("git", args, { cwd: dir, encoding: "utf8" });
    expect(r.status).toBe(0);
  }
}

describe("Universal C++23 STL + compile_commands.json + polyglot + non-git ingestion", () => {
  test("extracts real C++23 STL (<expected>/<vector>/<string>) + include/ header records + compile_commands.json -I/-D/-std without truncation", async () => {
    const dir = mkTmp("bp-cpp23-stl-");
    mkdirSync(join(dir, "include"), { recursive: true });
    mkdirSync(join(dir, "src"), { recursive: true });
    writeFileSync(
      join(dir, "include/order.hpp"),
      [
        "#pragma once",
        "#include <expected>",
        "#include <vector>",
        "#include <string>",
        "namespace shop {",
        "struct alignas(64) Order {",
        "  int id;",
        "  std::string name;",
        "  std::expected<int, int> total(const std::vector<int>& v) const;",
        "};",
        "inline int default_tax() { return 5; }",
        "}",
        "",
      ].join("\n"),
    );
    writeFileSync(
      join(dir, "src/order.cpp"),
      [
        '#include "order.hpp"',
        "namespace shop {",
        "int apply_fee(int x) { return x + default_tax() + BONUS; }",
        "std::expected<int, int> Order::total(const std::vector<int>& v) const {",
        "  int s = id;",
        "  for (int x : v) s += apply_fee(x);",
        "  return s;",
        "}",
        "}",
        "",
      ].join("\n"),
    );
    writeFileSync(
      join(dir, "src/main.cpp"),
      [
        '#include "order.hpp"',
        "#include <vector>",
        "int main() {",
        '  shop::Order o{10, "item"};',
        "  auto r = o.total(std::vector<int>{1, 2, 3});",
        "  return r.value_or(0);",
        "}",
        "",
      ].join("\n"),
    );
    writeFileSync(
      join(dir, "compile_commands.json"),
      JSON.stringify(
        [
          { directory: dir, file: "src/order.cpp", arguments: ["clang++", "-std=c++23", "-Iinclude", "-DBONUS=7", "-c", "src/order.cpp"] },
          { directory: dir, file: "src/main.cpp", arguments: ["clang++", "-std=c++23", "-Iinclude", "-DBONUS=7", "-c", "src/main.cpp"] },
        ],
        null,
        2,
      ),
    );
    initCommit(dir);

    const bundle = await runBpIngest({ repoRoot: dir });
    const cpp = bundle.codebase.frontends.find((f) => f.language === "cpp")!;
    expect(cpp.facts.clang_ok_tus).toBe(2);
    expect(cpp.facts.clang_tus).toBe(2);
    expect(bundle.blocks.some((b) => b.code === "CPP_PARTIAL_EXTRACTION")).toBe(false);
    // Header alignas(64) ABI warning deduplicated to exactly 1 block attributed to include/order.hpp
    const abiBlocks = bundle.blocks.filter((b) => b.code === "ABI_CACHE_LINE_RISK");
    expect(abiBlocks.length).toBe(1);
    expect(abiBlocks[0]!.scope).toBe("cpp:include/order.hpp#Order:M4");

    const g = bundle.codebase.graph;
    expect(g.nodes.some((n) => n.kind === "cpp_record" && n.file_path === "include/order.hpp" && n.symbol_name === "Order" && n.precision_tier === "COMPILER_EXACT")).toBe(true);
    expect(g.nodes.some((n) => n.kind === "cpp_function" && n.file_path === "include/order.hpp" && n.symbol_name === "default_tax" && n.precision_tier === "COMPILER_EXACT")).toBe(true);
    expect(g.nodes.some((n) => n.kind === "cpp_function" && n.file_path === "src/order.cpp" && n.symbol_name === "Order::total" && n.precision_tier === "COMPILER_EXACT")).toBe(true);
    expect(g.edges.some((e) => e.edge_kind === "CALLS" && e.precision_tier === "COMPILER_EXACT" && e.from_node_id.endsWith("#Order::total") && e.to_node_id.endsWith("#apply_fee"))).toBe(true);
    expect(g.edges.some((e) => e.edge_kind === "CALLS" && e.precision_tier === "COMPILER_EXACT" && e.from_node_id.endsWith("#apply_fee") && e.to_node_id.endsWith("#default_tax"))).toBe(true);
  }, 30_000);

  test("rejects hostile compile_commands.json (-fplugin / -I /etc) fail-closed even without scip-clang", async () => {
    const dir = mkTmp("bp-compdb-hostile-");
    writeFileSync(join(dir, "ok.cpp"), "int f() { return 1; }\n");
    writeFileSync(
      join(dir, "compile_commands.json"),
      JSON.stringify([{ directory: dir, file: "ok.cpp", arguments: ["clang++", "-fplugin=/tmp/evil.so", "-I/etc", "-c", "ok.cpp"] }]),
    );
    initCommit(dir);
    const bundle = await runBpIngest({ repoRoot: dir });
    expect(bundle.blocks.some((b) => b.code === "COMPDB_UNSAFE_REJECTED" || b.code === "SCIP_CLANG_FAILED")).toBe(true);
  }, 20_000);

  test("ingests non-git polyglot directory (Python, Rust, Java, C#, Swift, Ruby, PHP, Shell, SQL, HCL, Zig, Markdown) with strict LEXICAL_CANDIDATE quarantine & secret/symlink exclusions", async () => {
    const dir = mkTmp("bp-poly-nongit-");
    for (const sub of ["src", "scripts", "db", "infra"]) mkdirSync(join(dir, sub), { recursive: true });
    writeFileSync(join(dir, "src/tax.py"), "class TaxEngine:\n    def rate(self, x):\n        return x * 0.1\ndef calc_tax(x):\n    return x * 0.1\n");
    writeFileSync(join(dir, "src/billing.py"), "from .tax import calc_tax\ndef invoice_total(a):\n    return a + calc_tax(a)\n");
    writeFileSync(join(dir, "src/lib.rs"), "pub struct Order { pub id: u64 }\nimpl Order {\n    pub fn total(&self) -> u64 { helper(self.id) }\n}\npub fn helper(x: u64) -> u64 { x + 1 }\n");
    writeFileSync(join(dir, "src/App.java"), "public class App {\n  public int compute(int x) { return helper(x); }\n  private int helper(int x) { return x + 1; }\n}\n");
    writeFileSync(join(dir, "src/Service.cs"), "public class OrderService {\n  public int Run(int x) { return x; }\n}\n");
    writeFileSync(join(dir, "src/Router.swift"), "public struct Router {\n  public func route() -> Int { return 200 }\n}\n");
    writeFileSync(join(dir, "src/worker.rb"), "class Worker\n  def perform(x)\n    x + 1\n  end\nend\n");
    writeFileSync(join(dir, "src/api.php"), "<?php\nclass ApiController {\n  public function handle($req) { return 1; }\n}\n");
    writeFileSync(join(dir, "scripts/deploy.sh"), "#!/bin/bash\ncheck_health() {\n  echo ok\n}\n");
    writeFileSync(join(dir, "db/schema.sql"), "CREATE TABLE invoices (id INT PRIMARY KEY);\n");
    writeFileSync(join(dir, "infra/main.tf"), 'resource "aws_s3_bucket" "vault" {}\n');
    writeFileSync(join(dir, "src/core.zig"), "pub fn add_one(x: i32) i32 { return x + 1; }\n");
    writeFileSync(join(dir, "README.md"), "# Polyglot Non-Git Repo\n");
    writeFileSync(join(dir, ".env"), "SECRET=never_ingest\n");
    writeFileSync(join(dir, "raw.bin"), Buffer.from([0x00, 0x01, 0x02]));
    symlinkSync("/etc/hosts", join(dir, "escape.link"));

    const repo = await ingestGitRepo(dir);
    expect(repo.repo_id.startsWith("fs:")).toBe(true);
    const excl = Object.fromEntries(repo.excluded.map((e) => [e.path, e.reason]));
    expect(excl[".env"]).toBe("SECRET_PATH");
    expect(excl["raw.bin"]).toBe("BINARY");
    expect(excl["escape.link"]).toBe("SYMLINK");

    const bundle = await runBpIngest({ repoRoot: dir });
    const g = bundle.codebase.graph;
    const kinds = new Set(g.nodes.map((n) => n.kind));
    for (const k of [
      "py_class", "py_function", "rust_type", "rust_function", "jvm_type", "jvm_function",
      "dotnet_type", "dotnet_function", "swift_type", "swift_function", "ruby_type", "ruby_function",
      "php_type", "php_function", "shell_function", "sql_object", "hcl_block", "poly_function", "file_module",
    ]) {
      expect(kinds.has(k as never)).toBe(true);
    }
    // Cross-file Python import & call, Rust impl->helper call, Java method->helper call
    expect(g.edges.some((e) => e.edge_kind === "IMPORTS" && e.from_node_id.includes("src/billing.py") && e.to_node_id.includes("src/tax.py"))).toBe(true);
    expect(g.edges.some((e) => e.edge_kind === "CALLS" && e.from_node_id.endsWith("#invoice_total") && e.to_node_id.endsWith("#calc_tax"))).toBe(true);
    expect(g.edges.some((e) => e.edge_kind === "CALLS" && e.from_node_id.endsWith("#Order.total") && e.to_node_id.endsWith("#helper"))).toBe(true);
    expect(g.edges.some((e) => e.edge_kind === "CALLS" && e.from_node_id.endsWith("#App.compute") && e.to_node_id.endsWith("#App.helper"))).toBe(true);
    // Strict Truth 1 quarantine: zero polyglot lexical symbols ever promoted to COMPILER_EXACT
    expect(g.nodes.every((n) => n.precision_tier !== "COMPILER_EXACT")).toBe(true);
    expect(g.nodes.some((n) => n.kind === "file_module" && n.file_path === "README.md")).toBe(true);
  }, 20_000);

  test("Critic A P1 regressions: zero ReDoS on 50k-space Java/C# lines, expanded SECRET_PATH, and file_module truncation honesty", async () => {
    const dir = mkTmp("bp-crit-a-");
    mkdirSync(join(dir, ".aws"), { recursive: true });
    writeFileSync(join(dir, "Adversarial.java"), `public class Adversarial {\n  a${" ".repeat(50_000)}b\n}\n`);
    writeFileSync(join(dir, "Adversarial.cs"), `public class Adversarial {\n  public ${" ".repeat(50_000)}b\n}\n`);
    writeFileSync(join(dir, "credentials.json"), '{"secret":"x"}\n');
    writeFileSync(join(dir, ".git-credentials"), "synthetic-git-credentials-placeholder\n");
    writeFileSync(join(dir, "terraform.tfstate"), '{"version":4}\n');
    writeFileSync(join(dir, ".aws/credentials"), "[default]\n");
    for (let i = 0; i < 6; i++) writeFileSync(join(dir, `doc${i}.md`), `# Doc ${i}\n`);

    const t0 = performance.now();
    const bundle = await runBpIngest({ repoRoot: dir, codebaseOpts: { maxGraphNodes: 4 } });
    const elapsedMs = performance.now() - t0;
    expect(elapsedMs).toBeLessThan(2000);

    const excl = Object.fromEntries(bundle.repo.excluded.map((e) => [e.path, e.reason]));
    expect(excl["credentials.json"]).toBe("SECRET_PATH");
    expect(excl[".git-credentials"]).toBe("SECRET_PATH");
    expect(excl["terraform.tfstate"]).toBe("SECRET_PATH");
    expect(excl[".aws/credentials"]).toBe("SECRET_PATH");
    expect(bundle.codebase.graph.truncated).toBe(true);
    expect(bundle.blocks.some((b) => b.code === "GRAPH_TRUNCATED")).toBe(true);
  }, 15_000);
});
