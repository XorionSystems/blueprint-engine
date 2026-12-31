// bp-native multi-call CLI.
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <charconv>
#include <cstring>
#include <sqlite3.h>
#include <climits>
#include <signal.h>
#include <unistd.h>
#include <sys/wait.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif
#include <iostream>
#include <iterator>
#include <optional>
#include <string>
#include <vector>

#include "bp/canonical.hpp"
#include "bp/envelope.hpp"
#include "bp/mcp.hpp"
#include "bp/ingest.hpp"
#include "bp/redact.hpp"
#include "bp/sandbox.hpp"
#include "bp/scip.hpp"
#include "bp/store.hpp"

int bp_run_self_tests(std::FILE* out);
int bp_run_retriever_tests(std::FILE* out);
int bp_run_sandbox_scip_tests(std::FILE* out, const char* self_exe);

namespace {
constexpr std::size_t kMaxStdin = 16u * 1024u * 1024u;
std::string read_stdin() {
  std::string s;
  char buf[65536];
  std::size_t n;
  while ((n = std::fread(buf, 1, sizeof buf, stdin)) > 0) {
    if (s.size() + n > kMaxStdin) {
      std::fputs("bp-native: stdin exceeds 16 MiB limit\n", stderr);
      std::exit(3);
    }
    s.append(buf, n);
  }
  return s;
}
bp::JsonValue str_array(const std::vector<std::string>& v) {
  auto a = bp::JsonValue::array();
  for (auto& s : v) a.a.push_back(bp::JsonValue::string(s));
  return a;
}
void emit_canonical(const bp::JsonValue& v) {
  std::fputs(bp::canonical_json(v)->c_str(), stdout);
  std::fputc('\n', stdout);
}

std::optional<std::string> opt(int argc, char** argv, const char* name) {
  for (int i = 3; i + 1 < argc; ++i) if (std::strcmp(argv[i], name) == 0) return std::string(argv[i + 1]);
  return std::nullopt;
}
/// Strict decimal parse (std::from_chars); returns false on garbage/overflow/trailing junk.
bool parse_i64(const std::string& v, std::int64_t& out) {
  auto [p, ec] = std::from_chars(v.data(), v.data() + v.size(), out);
  return ec == std::errc() && p == v.data() + v.size() && !v.empty();
}
/// Option int clamped to [lo,hi]; garbage -> sets bad and returns def.
int opt_int(int argc, char** argv, const char* name, int def, int lo, int hi, bool& bad) {
  auto v = opt(argc, argv, name);
  if (!v) return def;
  std::int64_t n = 0;
  if (!parse_i64(*v, n)) { std::fprintf(stderr, "bp-native: invalid value for %s\n", name); bad = true; return def; }
  return int(std::clamp<std::int64_t>(n, lo, hi));
}
/// `mcp --stdio --db <path> --repo <root> [--override-key <id>:<secret>]`; BP_OVERRIDE_KEY env keeps secrets off argv.
int mcp_cmd(int argc, char** argv) {
  bool stdio = false;
  std::string db, repo;
  std::vector<std::string> keyspecs;
  if (const char* e = std::getenv("BP_OVERRIDE_KEY"); e && *e) keyspecs.push_back(e);
  for (int i = 2; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--stdio") stdio = true;
    else if (a == "--db" && i + 1 < argc) db = argv[++i];
    else if (a == "--repo" && i + 1 < argc) repo = argv[++i];
    else if (a == "--override-key" && i + 1 < argc) keyspecs.push_back(argv[++i]);
    else { std::fprintf(stderr, "bp-native mcp: unknown or incomplete argument %s\n", a.c_str()); return 2; }
  }
  if (!stdio || db.empty() || repo.empty()) { std::fputs("usage: bp-native mcp --stdio --db <path> --repo <root> [--override-key <id>:<secret>]\n", stderr); return 2; }
  bp::McpConfig cfg;
  cfg.repo_root = repo;
  for (auto& k : keyspecs) {
    auto c = k.find(':');
    if (c == std::string::npos || c == 0 || c + 1 >= k.size()) { std::fputs("bp-native mcp: override key must be <id>:<secret>\n", stderr); return 2; }
    cfg.override_keys[k.substr(0, c)] = k.substr(c + 1);
  }
  std::string err;
  auto st = bp::NativeGraphStore::open(db, err);
  if (!st) { std::fprintf(stderr, "bp-native mcp: %s\n", err.c_str()); return 4; }
  bp::McpServer srv(std::move(cfg), *st);
  return srv.serve(stdin, stdout);
}
int store_cmd(const std::string& cmd, int argc, char** argv) {
  if (argc < 3) { std::fputs("bp-native: missing <db_path>\n", stderr); return 2; }
  std::string err;
  auto st = bp::NativeGraphStore::open(argv[2], err);
  if (!st) { std::fprintf(stderr, "bp-native: %s\n", err.c_str()); return 4; }
  std::optional<bp::Pin> pin;
  auto pe = opt(argc, argv, "--pin-epoch");
  auto ps = opt(argc, argv, "--pin-seq");
  if (pe || ps) {
    if (!pe || !ps) { std::fputs("bp-native: --pin-epoch and --pin-seq must be given together\n", stderr); return 2; }
    std::int64_t pn = 0;
    if (!parse_i64(*ps, pn) || pn < 0) { std::fputs("bp-native: invalid --pin-seq\n", stderr); return 2; }
    pin = bp::Pin{*pe, pn};
  }
  bp::JsonValue out;
  if (cmd == "index-apply") {
    auto p = bp::parse_json(read_stdin());
    if (!p) { std::printf("ERR:INVALID_JSON\n"); return 1; }
    std::string e = st->apply_index(*p);
    if (!e.empty()) { std::printf("ERR:%s\n", e.c_str()); return 1; }
    out = bp::JsonValue::object();
    out.set("ok", bp::JsonValue::boolean(true));
  } else if (cmd == "query") {
    auto q = opt(argc, argv, "--q");
    if (!q) { std::fputs("bp-native: query needs --q\n", stderr); return 2; }
    bp::SearchOpts o;
    bool bad = false;
    o.limit = opt_int(argc, argv, "--limit", 10, 1, 1000, bad);
    const int bench_n = opt_int(argc, argv, "--bench", 0, 1, 100000, bad);
    if (bad) return 2;
    o.pin = pin;
    out = st->search(*q, o);
    if (int n = opt(argc, argv, "--bench") ? bench_n : 0; n > 0) {  // in-process p95 (stderr), excludes process spawn
      std::vector<double> ms;
      for (int i = 0; i < n; ++i) {
        auto t0 = std::chrono::steady_clock::now();
        (void)st->search(*q, o);
        ms.push_back(std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count());
      }
      std::sort(ms.begin(), ms.end());
      std::fprintf(stderr, "bench n=%d p50_ms=%.3f p95_ms=%.3f\n", n, ms[std::size_t(n) / 2], ms[std::size_t(n * 95 / 100 - (n >= 20 ? 1 : 0))]);
    }
  } else {
    auto root = opt(argc, argv, "--root");
    if (!root) { std::fputs("bp-native: blast needs --root\n", stderr); return 2; }
    bp::BlastOpts o;
    bool bad = false;
    o.max_depth = opt_int(argc, argv, "--max-depth", 2, 1, 6, bad);
    if (bad) return 2;
    o.pin = pin;
    for (int i = 3; i < argc; ++i) if (std::strcmp(argv[i], "--include-lexical") == 0) o.include_lexical = true;
    out = st->blast_radius(*root, o);
  }
  emit_canonical(out);
  return out.get("code") ? 1 : 0;
}
/// Absolute path of this executable (for the sandbox self-test helper).
std::string self_exe() {
  char buf[PATH_MAX];
#ifdef __APPLE__
  std::uint32_t n = sizeof buf;
  if (_NSGetExecutablePath(buf, &n) != 0) return {};
#else
  ssize_t n = ::readlink("/proc/self/exe", buf, sizeof buf - 1);
  if (n <= 0) return {};
  buf[n] = 0;
#endif
  char rp[PATH_MAX];
  return ::realpath(buf, rp) ? rp : std::string();
}
/// Test helper: forks a sleeping grandchild (setsid-detached when given "setsid"), prints its pid, then sleeps (or exits when given "exit").
int fork_helper(bool exit_now, bool detach) {
  pid_t c = ::fork();
  if (c == 0) {
    if (detach) ::setsid();  // leaves the process group: outside what a PGID reaper can reach
    ::execl("/bin/sleep", "sleep", "30", static_cast<char*>(nullptr));
    _exit(127);
  }
  if (detach) for (int i = 0; i < 400 && ::getsid(c) == ::getsid(0); ++i) ::usleep(5000);
  std::printf("%s=%d\n", detach ? "DETACHED" : "GRANDCHILD", int(c));
  std::fflush(stdout);
  if (exit_now) return 0;
  ::sleep(30);
  return 0;
}
/// Strict decimal parse: digits only (no sign, space, hex, suffix), no overflow.
bool parse_size(const char* s, std::size_t& out) {
  std::size_t n = std::strlen(s);
  if (n == 0 || n > 18) return false;
  for (std::size_t i = 0; i < n; ++i) if (s[i] < '0' || s[i] > '9') return false;
  out = std::size_t(std::strtoull(s, nullptr, 10));
  return true;
}
int scip_cmd(int argc, char** argv) {
  std::string repo, file;
  std::size_t max_nodes = 10000, max_edges = 40000;
  for (int i = 2; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--repo-id" && i + 1 < argc) repo = argv[++i];
    else if (a == "--max-nodes" && i + 1 < argc) { if (!parse_size(argv[++i], max_nodes)) { std::fputs("bp-native scip-parse: --max-nodes must be a non-negative integer\n", stderr); return 2; } }
    else if (a == "--max-edges" && i + 1 < argc) { if (!parse_size(argv[++i], max_edges)) { std::fputs("bp-native scip-parse: --max-edges must be a non-negative integer\n", stderr); return 2; } }
    else if (!a.empty() && a[0] != '-' && file.empty()) file = a;
    else { std::fprintf(stderr, "bp-native scip-parse: unknown argument %s\n", a.c_str()); return 2; }
  }
  if (repo.empty() || !bp::is_valid_utf8(repo)) { std::fputs("usage: bp-native scip-parse --repo-id <id> [<index.scip>]\n", stderr); return 2; }
  std::string buf;
  if (file.empty()) buf = read_stdin();
  else {
    std::FILE* f = std::fopen(file.c_str(), "rb");
    if (!f) { std::fprintf(stderr, "bp-native: cannot open %s\n", file.c_str()); return 4; }
    char b[65536];
    std::size_t n;
    while ((n = std::fread(b, 1, sizeof b, f)) > 0) {
      if (buf.size() + n > 64u * 1024u * 1024u) { std::fclose(f); std::fputs("bp-native: index exceeds 64 MiB limit\n", stderr); return 3; }
      buf.append(b, n);
    }
    std::fclose(f);
  }
  auto g = bp::parse_scip_index(buf, repo, {max_nodes, max_edges});
  if (!g) { std::printf("ERR:%s\n", g.error().c_str()); return 1; }
  emit_canonical(*g);
  return 0;
}
int ingest_cmd(int argc, char** argv) {
  std::string db, repo, root;
  for (int i = 2; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--db" && i + 1 < argc) db = argv[++i];
    else if (a == "--repo-id" && i + 1 < argc) repo = argv[++i];
    else if (a == "--root" && i + 1 < argc) root = argv[++i];
    else { std::fprintf(stderr, "bp-native ingest-dir: unknown argument %s\n", a.c_str()); return 2; }
  }
  if (db.empty() || repo.empty() || root.empty()) { std::fputs("usage: bp-native ingest-dir --db <path> --repo-id <id> --root <dir>\n", stderr); return 2; }
  std::string err;
  auto st = bp::NativeGraphStore::open(db, err);
  if (!st) { std::fprintf(stderr, "bp-native: %s\n", err.c_str()); return 4; }
  auto r = bp::ingest_directory(*st, root, repo);
  emit_canonical(r);
  return r.get("code") ? 1 : 0;
}
}  // namespace

int main(int argc, char** argv) {
  std::string cmd = argc > 1 ? argv[1] : "";
  if (cmd == "--version") {
    std::printf("{\"name\":\"bp-native\",\"version\":\"0.1.0\",\"abi\":\"cpp23\",\"sqlite_version\":\"%s\"}\n", sqlite3_libversion());
    return 0;
  }
  if (cmd == "self-test") return bp_run_self_tests(stdout);
  if (cmd == "retriever-test") return bp_run_retriever_tests(stdout);
  if (cmd == "mcp-test") return bp_run_mcp_tests(stdout);
  if (cmd == "mcp") return mcp_cmd(argc, argv);
  if (cmd == "scip-parse") return scip_cmd(argc, argv);
  if (cmd == "ingest-dir") return ingest_cmd(argc, argv);
  if (cmd == "sandbox-scip-test") return bp_run_sandbox_scip_tests(stdout, self_exe().c_str());
  if (cmd == "sandbox-fork-helper") return fork_helper(argc > 2 && std::strcmp(argv[2], "exit") == 0, argc > 2 && std::strcmp(argv[2], "setsid") == 0);
  if (cmd == "index-apply" || cmd == "query" || cmd == "blast") return store_cmd(cmd, argc, argv);
  if (cmd == "jcs") {
    std::string in = read_stdin();
    auto p = bp::parse_json(in);
    if (!p) { std::printf("ERR:INVALID_JSON\n"); return 1; }
    auto c = bp::canonical_json(*p);
    if (!c) { std::printf("ERR:%s\n", c.error().c_str()); return 1; }
    std::printf("%s\n%s\n", c->c_str(), bp::sha256_hex(*c).c_str());
    return 0;
  }
  if (cmd == "validate-envelope") {
    auto r = bp::validate_envelope_json(read_stdin());
    auto o = bp::JsonValue::object();
    o.set("ok", bp::JsonValue::boolean(r.ok));
    o.set("errors", str_array(r.errors));
    o.set("prefix_bytes", bp::JsonValue::number(double(r.prefix_bytes)));
    o.set("total_bytes", bp::JsonValue::number(double(r.total_bytes)));
    emit_canonical(o);
    return r.ok ? 0 : 1;
  }
  if (cmd == "validate-profile") {
    auto r = bp::check_profile_v1_json(read_stdin());
    auto o = bp::JsonValue::object();
    o.set("ok", bp::JsonValue::boolean(r.ok));
    o.set("profile_sha256", r.ok ? bp::JsonValue::string(r.profile_sha256) : bp::JsonValue::null());
    o.set("errors", str_array(r.errors));
    emit_canonical(o);
    return r.ok ? 0 : 1;
  }
  if (cmd == "scrub") {
    auto r = bp::scrub_literal(read_stdin());
    std::fwrite(r.value.data(), 1, r.value.size(), stdout);
    return 0;
  }
  if (cmd == "schema-sha") {  // drift gate: sha256 of canonical embedded schemas
    for (const char* s : {bp::kEnvelopeSchemaJson, bp::kProfileSchemaJson})
      std::printf("%s\n", bp::sha256_hex(*bp::canonical_json(*bp::parse_json(s))).c_str());
    return 0;
  }
  std::fputs("usage: bp-native --version|jcs|validate-envelope|validate-profile|scrub|self-test|schema-sha|index-apply|query|blast|retriever-test|mcp-test|mcp|scip-parse|ingest-dir|sandbox-scip-test\n", stderr);
  return 2;
}
