// bp-native multi-call CLI.
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <charconv>
#include <cstring>
#include <sqlite3.h>
#include <iostream>
#include <iterator>
#include <optional>
#include <string>
#include <vector>

#include "bp/canonical.hpp"
#include "bp/envelope.hpp"
#include "bp/mcp.hpp"
#include "bp/redact.hpp"
#include "bp/store.hpp"

int bp_run_self_tests(std::FILE* out);
int bp_run_retriever_tests(std::FILE* out);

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
  std::fputs("usage: bp-native --version|jcs|validate-envelope|validate-profile|scrub|self-test|schema-sha|index-apply|query|blast|retriever-test|mcp-test|mcp\n", stderr);
  return 2;
}
