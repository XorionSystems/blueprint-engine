// bp-native multi-call CLI.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <iterator>
#include <string>

#include "bp/canonical.hpp"
#include "bp/envelope.hpp"
#include "bp/redact.hpp"

int bp_run_self_tests(std::FILE* out);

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
}  // namespace

int main(int argc, char** argv) {
  std::string cmd = argc > 1 ? argv[1] : "";
  if (cmd == "--version") {
    std::puts("{\"name\":\"bp-native\",\"version\":\"0.1.0\",\"abi\":\"cpp23\"}");
    return 0;
  }
  if (cmd == "self-test") return bp_run_self_tests(stdout);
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
  std::fputs("usage: bp-native --version|jcs|validate-envelope|validate-profile|scrub|self-test|schema-sha\n", stderr);
  return 2;
}
