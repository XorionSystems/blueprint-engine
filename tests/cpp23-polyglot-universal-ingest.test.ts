import { afterAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { runBpIngest } from "../packages/ingest/src/cli.ts";
import { ingestGitRepo } from "../packages/ingest/src/repo-intake.ts";

const tmps: string[] = [];
const mkTmp = (prefix = "bp-univ-") => { const d = mkdtempSync(join(tmpdir(), prefix)); tmps.push(d); return d; };
afterAll(() => { for (const d of tmps) rmSync(d, { recursive: true, force: true }); });
const put = (dir: string, files: Record<string, string | Buffer>) => {
  for (const [p, body] of Object.entries(files)) { mkdirSync(dirname(join(dir, p)), { recursive: true }); writeFileSync(join(dir, p), body); }
};
const initCommit = (dir: string) => {
  for (const args of [["init", "-q", "-b", "main"], ["config", "user.email", "t@e.local"], ["config", "user.name", "Test"], ["add", "."], ["commit", "-q", "-m", "init"]]) {
    expect(spawnSync("git", args, { cwd: dir, encoding: "utf8" }).status).toBe(0);
  }
};

describe("Universal C++23 STL + compile_commands.json + polyglot + non-git ingestion", () => {
  test("extracts real C++23 STL (<expected>/<vector>/<string>) + include/ header records + compile_commands.json -I/-D/-std without truncation", async () => {
    const dir = mkTmp("bp-cpp23-stl-");
    put(dir, {
      "include/order.hpp": "#pragma once\n#include <expected>\n#include <vector>\n#include <string>\nnamespace shop {\nstruct alignas(64) Order { int id; std::string name; std::expected<int, int> total(const std::vector<int>& v) const; };\ninline int default_tax() { return 5; }\n}\n",
      "src/order.cpp": '#include "order.hpp"\nnamespace shop {\nint apply_fee(int x) { return x + default_tax() + BONUS; }\nstd::expected<int, int> Order::total(const std::vector<int>& v) const { int s = id; for (int x : v) s += apply_fee(x); return s; }\n}\n',
      "src/main.cpp": '#include "order.hpp"\n#include <vector>\nint main() { shop::Order o{10, "item"}; return o.total(std::vector<int>{1, 2, 3}).value_or(0); }\n',
      "compile_commands.json": JSON.stringify(["src/order.cpp", "src/main.cpp"].map((file) => ({ directory: dir, file, arguments: ["clang++", "-std=c++23", "-Iinclude", "-DBONUS=7", "-c", file] }))),
    });
    initCommit(dir);
    const bundle = await runBpIngest({ repoRoot: dir }), cpp = bundle.codebase.frontends.find((f) => f.language === "cpp")!, g = bundle.codebase.graph;
    expect(cpp.facts.clang_ok_tus).toBe(2);
    expect(cpp.facts.clang_tus).toBe(2);
    expect(bundle.blocks.some((b) => b.code === "CPP_PARTIAL_EXTRACTION")).toBe(false);
    const abiBlocks = bundle.blocks.filter((b) => b.code === "ABI_CACHE_LINE_RISK");
    expect(abiBlocks.length).toBe(1);
    expect(abiBlocks[0]!.scope).toBe("cpp:include/order.hpp#Order:M4");
    for (const [kind, file_path, symbol_name] of [["cpp_record", "include/order.hpp", "Order"], ["cpp_function", "include/order.hpp", "default_tax"], ["cpp_function", "src/order.cpp", "Order::total"]]) {
      expect(g.nodes.some((n) => n.kind === kind && n.file_path === file_path && n.symbol_name === symbol_name && n.precision_tier === "COMPILER_EXACT")).toBe(true);
    }
    for (const [from, to] of [["#Order::total", "#apply_fee"], ["#apply_fee", "#default_tax"]]) {
      expect(g.edges.some((e) => e.edge_kind === "CALLS" && e.precision_tier === "COMPILER_EXACT" && e.from_node_id.endsWith(from) && e.to_node_id.endsWith(to))).toBe(true);
    }
  }, 30_000);
  test("rejects hostile compile_commands.json (-fplugin / -I /etc) fail-closed even without scip-clang", async () => {
    const dir = mkTmp("bp-compdb-hostile-");
    put(dir, { "ok.cpp": "int f() { return 1; }\n", "compile_commands.json": JSON.stringify([{ directory: dir, file: "ok.cpp", arguments: ["clang++", "-fplugin=/tmp/evil.so", "-I/etc", "-c", "ok.cpp"] }]) });
    initCommit(dir);
    expect((await runBpIngest({ repoRoot: dir })).blocks.some((b) => b.code === "COMPDB_UNSAFE_REJECTED" || b.code === "SCIP_CLANG_FAILED")).toBe(true);
  }, 20_000);
  test("ingests non-git polyglot directory (Python, Rust, Java, C#, Swift, Ruby, PHP, Shell, SQL, HCL, Zig, Markdown) with strict LEXICAL_CANDIDATE quarantine & secret/symlink exclusions", async () => {
    const dir = mkTmp("bp-poly-nongit-");
    put(dir, {
      "src/tax.py": "class TaxEngine:\n    def rate(self, x):\n        return x * 0.1\ndef calc_tax(x):\n    return x * 0.1\n",
      "src/billing.py": "from .tax import calc_tax\ndef invoice_total(a):\n    return a + calc_tax(a)\n",
      "src/lib.rs": "pub struct Order { pub id: u64 }\nimpl Order {\n    pub fn total(&self) -> u64 { helper(self.id) }\n}\npub fn helper(x: u64) -> u64 { x + 1 }\n",
      "src/App.java": "public class App {\n  public int compute(int x) { return helper(x); }\n  private int helper(int x) { return x + 1; }\n}\n",
      "src/Service.cs": "public class OrderService {\n  public int Run(int x) { return x; }\n}\n", "src/Router.swift": "public struct Router {\n  public func route() -> Int { return 200 }\n}\n",
      "src/worker.rb": "class Worker\n  def perform(x)\n    x + 1\n  end\nend\n", "src/api.php": "<?php\nclass ApiController {\n  public function handle($req) { return 1; }\n}\n",
      "scripts/deploy.sh": "#!/bin/bash\ncheck_health() {\n  echo ok\n}\n", "db/schema.sql": "CREATE TABLE invoices (id INT PRIMARY KEY);\n",
      "infra/main.tf": 'resource "aws_s3_bucket" "vault" {}\n', "src/core.zig": "pub fn add_one(x: i32) i32 { return x + 1; }\n",
      "README.md": "# Polyglot Non-Git Repo\n", ".env": "SECRET=never_ingest\n", "raw.bin": Buffer.from([0x00, 0x01, 0x02]),
    });
    symlinkSync("/etc/hosts", join(dir, "escape.link"));
    const repo = await ingestGitRepo(dir), excl = Object.fromEntries(repo.excluded.map((e) => [e.path, e.reason]));
    expect(repo.repo_id.startsWith("fs:")).toBe(true);
    for (const [p, why] of [[".env", "SECRET_PATH"], ["raw.bin", "BINARY"], ["escape.link", "SYMLINK"]]) expect(excl[p]).toBe(why);
    const g = (await runBpIngest({ repoRoot: dir })).codebase.graph, kinds = new Set(g.nodes.map((n) => n.kind));
    for (const k of "py_class py_function rust_type rust_function jvm_type jvm_function dotnet_type dotnet_function swift_type swift_function ruby_type ruby_function php_type php_function shell_function sql_object hcl_block poly_function file_module".split(" ")) expect(kinds.has(k as never)).toBe(true);
    expect(g.edges.some((e) => e.edge_kind === "IMPORTS" && e.from_node_id.includes("src/billing.py") && e.to_node_id.includes("src/tax.py"))).toBe(true);
    for (const [from, to] of [["#invoice_total", "#calc_tax"], ["#Order.total", "#helper"], ["#App.compute", "#App.helper"]]) expect(g.edges.some((e) => e.edge_kind === "CALLS" && e.from_node_id.endsWith(from) && e.to_node_id.endsWith(to))).toBe(true);
    expect(g.nodes.every((n) => n.precision_tier !== "COMPILER_EXACT")).toBe(true); expect(g.nodes.some((n) => n.kind === "file_module" && n.file_path === "README.md")).toBe(true);
  }, 20_000);
  test("Critic A P1 regressions: zero ReDoS on 50k-space Java/C# lines, expanded SECRET_PATH, and file_module truncation honesty", async () => {
    const dir = mkTmp("bp-crit-a-");
    put(dir, {
      "Adversarial.java": `public class Adversarial {\n  a${" ".repeat(50_000)}b\n}\n`, "Adversarial.cs": `public class Adversarial {\n  public ${" ".repeat(50_000)}b\n}\n`,
      "credentials.json": '{"secret":"x"}\n', ".git-credentials": "synthetic-git-credentials-placeholder\n",
      "terraform.tfstate": '{"version":4}\n', ".aws/credentials": "[default]\n",
      ...Object.fromEntries(Array.from({ length: 6 }, (_, i) => [`doc${i}.md`, `# Doc ${i}\n`])),
    });
    const t0 = performance.now(), bundle = await runBpIngest({ repoRoot: dir, codebaseOpts: { maxGraphNodes: 4 } });
    expect(performance.now() - t0).toBeLessThan(2000);
    const excl = Object.fromEntries(bundle.repo.excluded.map((e) => [e.path, e.reason]));
    for (const p of ["credentials.json", ".git-credentials", "terraform.tfstate", ".aws/credentials"]) expect(excl[p]).toBe("SECRET_PATH");
    expect(bundle.codebase.graph.truncated).toBe(true); expect(bundle.blocks.some((b) => b.code === "GRAPH_TRUNCATED")).toBe(true);
  }, 15_000);
});
