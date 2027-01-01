// Built-in unit + sabotage-red assertions for bp-native (run via `bp-native self-test`).
#include <chrono>
#include <cmath>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <limits>
#include <sstream>
#include <string>
#include <vector>

#include "bp/canonical.hpp"
#include "bp/envelope.hpp"
#include "bp/redact.hpp"

namespace {
int g_fail = 0, g_pass = 0;
std::FILE* g_out = stdout;
void check(bool ok, const char* name) {
  ok ? ++g_pass : ++g_fail;
  if (!ok) std::fprintf(g_out, "FAIL %s\n", name);
}
std::string jcs(const std::string& raw) {
  auto p = bp::parse_json(raw);
  if (!p) return "ERR:" + p.error();
  auto c = bp::canonical_json(*p);
  return c ? *c : "ERR:" + c.error();
}
bool has_err(const bp::EnvelopeResult& r, const char* e) {
  for (auto& x : r.errors) if (x == e) return true;
  return false;
}
std::string read_fixture() {
  namespace fs = std::filesystem;
  fs::path p = fs::current_path();
  for (int i = 0; i < 8; ++i, p = p.parent_path()) {
    fs::path f = p / "tests" / "fixtures" / "profile.v1.golden.json";
    if (fs::exists(f)) { std::ifstream in(f, std::ios::binary); std::stringstream ss; ss << in.rdbuf(); return ss.str(); }
    if (p == p.parent_path()) break;
  }
  return "";
}
const char* kGoodEnv =
    R"({"_prefix":{"overlay_cursor":{"overlay_epoch_uuid":"e1","logical_seq":3},"contract_sha256":"sha256:0000000000000000000000000000000000000000000000000000000000000000","ir_schema_version":"1.0.0","freshness_state":"FRESH","taint_flags":["TAINT_X"],"non_omittable_risks":["money"],"drift_flags":["assumption:abc"],"omitted_sections_count":0,"retrieval_precedence":"CONFIRMED_FIRST","advisory_headers":[]},"summary":"ok","handles":{"a":"bp://handle/1"}})";
// Deterministic scrub_literal corpus: digest of every (value, scrubbed, truncated) must stay byte-identical across the clip/m_kv rewrite.
std::string scrub_corpus_digest() {
  std::vector<std::string> in;
  const char* keys[] = {"api_key", "API-KEY", "apikey", "private_key", "PrivateKey", "password", "passwd", "secret", "secret_key", "secret-access-key", "secret_access_key", "token", "Token", "tokens", "apix", "pass", "secrets", "\"token\"", "'password'"};
  const char* seps[] = {"=", ": ", " = ", "?=", "\"=", ":"};
  const char* vals[] = {"abcd1234efgh", "\"quoted value 12\"", "string", "foo()", "Promise<void>", "x", "", "Bearer zzzzzzzzzzzz"};
  for (const char* k : keys) for (const char* sp : seps) for (const char* v : vals) in.push_back(std::string("cfg ") + k + sp + v + " end\n");
  in.push_back("");
  in.push_back("\"");
  in.push_back("a\"");
  in.push_back(std::string("gh") + "p_abcdefghijklmnopqrstuvwxyz0123456789 postgres" + "://user:pw" + "@host/db"); // runtime concat: no literal credential
  const std::string pad(4090, 'x');
  in.push_back(pad + " token=abcdefghijkl tail");
  in.push_back(pad + "\xC3\xA9\xC3\xA9 password: hunter2hunter2, more");
  in.push_back(std::string(4096, 'y') + "\nsecret=abcdefgh");
  in.push_back(std::string(5000, ' ') + "api_key=abcdefghijkl");
  std::string d;
  for (const auto& s : in) {
    auto r = bp::scrub_literal(s, 4096);
    d += r.value + "|" + std::to_string(r.scrubbed) + (r.truncated ? "T" : "F") + "\n";
  }
  return bp::sha256_hex(d);
}
}  // namespace

int bp_run_self_tests(std::FILE* out) {
  g_out = out;
  g_fail = g_pass = 0;
  // SHA-256 / HMAC NIST + RFC 4231 vectors
  check(bp::sha256_hex("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "sha256 empty");
  check(bp::sha256_hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "sha256 abc");
  check(bp::sha256_hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1", "sha256 448-bit");
  check(bp::sha256_hex(std::string(1000000, 'a')) == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0", "sha256 1M a");
  check(bp::hmac_sha256_hex(std::string(20, '\x0b'), "Hi There") == "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", "hmac rfc4231 #1");
  check(bp::hmac_sha256_hex("Jefe", "what do ya want for nothing?") == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", "hmac rfc4231 #2");
  check(bp::hmac_sha256_hex(std::string(131, '\xaa'), "Test Using Larger Than Block-Size Key - Hash Key First") == "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54", "hmac long key");
  check(bp::constant_time_eq("abcd", "abcd") && !bp::constant_time_eq("abcd", "abce") && !bp::constant_time_eq("abc", "abcd"), "constant_time_eq");
  // RFC 8785 numbers
  check(jcs("-0") == "0", "-0");
  check(jcs("1e21") == "1e+21" && jcs("1E30") == "1e+30", "1e21/1E30");
  check(jcs("1e20") == "100000000000000000000", "1e20");
  check(jcs("0.000001") == "0.000001" && jcs("1e-6") == "0.000001", "1e-6");
  check(jcs("1e-7") == "1e-7", "1e-7");
  check(jcs("333333333.33333329") == "333333333.3333333", "333333333.33333329");
  check(jcs("4.50") == "4.5" && jcs("2e-3") == "0.002", "4.50 / 2e-3");
  check(jcs("0.000000000000000000000000001") == "1e-27", "1e-27");
  check(jcs("9007199254740993") == "9007199254740992", "2^53+1");
  check(jcs("5e-324") == "5e-324" && jcs("1.7976931348623157e308") == "1.7976931348623157e+308", "extremes");
  check(jcs("1e999") == "ERR:NON_FINITE_JCS_NUMBER", "Infinity fails closed");
  check(jcs("NaN") == "ERR:UNEXPECTED_TOKEN" && jcs("Infinity") == "ERR:UNEXPECTED_TOKEN", "NaN/Infinity tokens rejected");
  { auto v = bp::JsonValue::number(std::nan("")); check(bp::canonical_json(v).error() == "NON_FINITE_JCS_NUMBER", "NaN value fails closed"); }
  // key order: UTF-16 code units, not UTF-8 bytes
  const std::string supp = "\xF0\xA0\xAE\xB7", fw = "\xEF\xBE\xA5";  // U+20BB7, U+FFA5
  check(jcs("{\"" + fw + "\":1,\"" + supp + "\":2}") == "{\"" + supp + "\":2,\"" + fw + "\":1}", "U+20BB7 sorts before U+FFA5");
  check(bp::cmp_utf16_code_unit(supp, fw) < 0 && !(supp.compare(fw) < 0), "UTF-8 byte order would be wrong");
  check(jcs("{\"b\":1,\"a\":2,\"B\":3}") == "{\"B\":3,\"a\":2,\"b\":1}", "ascii key order");
  check(jcs("{\"a\":1,\"a\":2}") == "{\"a\":2}", "duplicate key last wins");
  check(jcs("\"\\u0001\\b\\f\\n\\r\\t\\\"\\\\/\"") == "\"\\u0001\\b\\f\\n\\r\\t\\\"\\\\/\"", "string escapes");
  // strict parser sabotage
  check(jcs("{} x").rfind("ERR:", 0) == 0, "trailing garbage");
  check(jcs("\"\\ud800\"").rfind("ERR:", 0) == 0 && jcs("\"\\udc00\"").rfind("ERR:", 0) == 0, "lone surrogate");
  check(jcs("\"\\x\"").rfind("ERR:", 0) == 0, "bad escape");
  check(jcs(std::string("\"a\x01\"")).rfind("ERR:", 0) == 0, "raw control char");
  check(jcs("\"\xC0\xAF\"").rfind("ERR:", 0) == 0, "overlong utf8");
  check(jcs(std::string(200, '[') + std::string(200, ']')).rfind("ERR:", 0) == 0, "depth > 128");
  check(jcs("[01]").rfind("ERR:", 0) == 0 && jcs("[1.]").rfind("ERR:", 0) == 0 && jcs("[+1]").rfind("ERR:", 0) == 0, "bad numbers");
  check(jcs("\"\\ud83d\\ude00\"") == "\"\xF0\x9F\x98\x80\"", "valid surrogate pair");
  // redaction
  check(bp::strip_control_and_bidi("a\xE2\x80\xAE" "b\xE2\x81\xA6" "c\x1b[31mred\x1b[0m\x1b]0;t\x07z") == "abcredz", "bidi + ANSI stripped");
  { std::string sk = std::string("sk_") + "live_" + "abcdefgh12345678";
    auto r = bp::scrub_literal("k=" + sk + " ok"); check(r.value.find("abcdefgh") == std::string::npos && r.scrubbed > 0, "sk_live scrubbed"); }
  { auto r = bp::scrub_literal("PGPASSWORD=hunter2hunter2 psql"); check(r.value.find("hunter2") == std::string::npos, "PGPASSWORD scrubbed"); }
  { std::string pem = std::string("-----BEGIN ") + "RSA PRIVATE KEY-----\nMIIEvQIBADANBg\n-----END RSA PRIVATE KEY-----";
    auto r = bp::scrub_literal("x\n" + pem + "\ny"); check(r.value.find("MIIEvQ") == std::string::npos && r.value.find("PRIVATE") == std::string::npos, "PEM block scrubbed"); }
  { auto r = bp::scrub_literal("authorization: Bearer abcdefghijklmnop1234"); check(r.value.find("abcdefgh") == std::string::npos, "Authorization/Bearer scrubbed"); }
  { auto r = bp::scrub_literal("bearer responsibilities and password: string"); check(r.scrubbed == 0, "benign prose + type annotation survive"); }
  { std::string long_in(40000, 'x'); auto r = bp::scrub_literal(long_in + " tail"); check(r.truncated && r.value.size() < 16400, "clip bounded"); }
  // envelope
  { auto r = bp::validate_envelope_json(kGoodEnv); check(r.ok && r.errors.empty(), "valid envelope"); }
  { std::string e = R"({"summary":"ok","_prefix":)" + std::string(kGoodEnv).substr(11, std::string(kGoodEnv).find(R"(,"summary")") - 11) + R"(,"handles":{}})";
    auto r = bp::validate_envelope_json(e); check(has_err(r, "PREFIX_NOT_FIRST") && !r.ok, "reordered envelope PREFIX_NOT_FIRST"); }
  { std::string e = kGoodEnv; auto at = e.find("assumption:abc"); e.replace(at, 14, "some free prose here");
    auto r = bp::validate_envelope_json(e); check(has_err(r, "INVALID_DRIFT_FLAGS"), "prose drift_flags rejected"); }
  { std::string e = kGoodEnv; auto at = e.find("\"money\""); e.replace(at, 7, "\"vibes\"");
    auto r = bp::validate_envelope_json(e); check(has_err(r, "INVALID_NON_OMITTABLE_RISKS"), "invalid risk rejected"); }
  { auto r = bp::validate_envelope_json("{"); check(r.errors.size() >= 1 && r.errors.back() == "INVALID_JSON", "truncated json"); }
  { std::string e = kGoodEnv; auto at = e.find("\"summary\":\"ok\""); e.replace(at, 14, "\"summary\":\"" + std::string(2049, 'a') + "\"");
    check(has_err(bp::validate_envelope_json(e), "INVALID_SUMMARY"), "summary > 2048 bytes"); }
  { std::string e = kGoodEnv; auto at = e.find("bp://handle/1"); e.replace(at, 13, "http://evil/1");
    check(has_err(bp::validate_envelope_json(e), "INVALID_HANDLE:a"), "handle scheme"); }
  // duplicate-key bypass (fail closed)
  { std::string pre = std::string(kGoodEnv).substr(11, std::string(kGoodEnv).find(R"(,"summary")") - 11);
    std::string e = R"({"_prefix":{"x":"anything"},"_prefix":)" + pre + R"(,"summary":"ok","handles":{}})";
    auto r = bp::validate_envelope_json(e); check(!r.ok && has_err(r, "INVALID_JSON"), "duplicate top-level _prefix rejected"); }
  { std::string e = kGoodEnv; auto at = e.find(R"("non_omittable_risks":["money"])");
    e.insert(at, R"("non_omittable_risks":[],)");
    auto r = bp::validate_envelope_json(e); check(!r.ok && has_err(r, "INVALID_JSON"), "nested duplicate non_omittable_risks rejected"); }
  check(!bp::parse_json(R"({"a":{"b":1,"b":2}})", true) && bp::parse_json(R"({"a":{"b":1,"b":2}})", false).has_value(), "reject_duplicate_keys nested");
  check(bp::parse_json(R"({"a":1,"a":2})", true).error() == "DUPLICATE_KEY", "DUPLICATE_KEY code");
  check(!bp::check_profile_v1_json(R"({"gates":{},"gates":{}})").ok, "profile duplicate key rejected");
  // eyJ quadratic DoS guard + invalid UTF-8
  for (const char* unit : {"eyJ", "eyJ."}) {
    std::string big; while (big.size() < 200000) big += unit; big.resize(200000);
    auto r = bp::scrub_literal(big, 250000);
    check(bp::last_scrub_steps() < 20 * big.size() && !r.value.empty(), (std::string("eyJ scan linear (steps) unit=") + unit).c_str());
  }
  { auto v = bp::parse_json("0." + std::string(100000, '0') + "1e100005", false); check(v && v->n == 10000.0, "0.0..01e100005 == 10000"); }
  { auto v = bp::parse_json("1" + std::string(100000, '0') + "e-100000", false); check(v && v->n == 1.0, "10..0e-100000 == 1"); }
  check(bp::strip_control_and_bidi("a\x9b" "31m" "b") == "a\xEF\xBF\xBD" "31m" "b", "lone 0x9B -> U+FFFD");
  check(bp::strip_control_and_bidi("\xC0\xAF") == "\xEF\xBF\xBD\xEF\xBF\xBD", "overlong -> U+FFFD");
  check(scrub_corpus_digest() == "25d32b311a731ba31ebc1ac9e96f708a168a7d218759ddf58a07377a78d8bece", "scrub_literal corpus byte-identical to pre-rewrite golden");
  // profile
  std::string golden = read_fixture();
  check(!golden.empty(), "golden fixture found (repo-relative)");
  { auto r = bp::check_profile_v1_json(golden);
    check(r.ok && r.profile_sha256 == "0329216bdef2bb422fe8a9775f6a79171d9bf4f9b67f94255644f6edc704e63b", "golden profile sha256"); }
  check(!bp::check_profile_v1_json(R"({"planner":{"max_retries":5}})").ok, "max_retries 5 fails closed");
  check(!bp::check_profile_v1_json(R"({"test_runner":{"bin":"bash"}})").ok, "test_runner.bin bash fails closed");
  check(!bp::check_profile_v1_json(R"({"extra":1})").ok, "unknown key rejected");
  check(!bp::check_profile_v1_json(R"({"ingest":{"tu_cache":"/tmp/x"}})").ok, "tu_cache non-off rejected");
  check(!bp::check_profile_v1_json(R"({"test_runner":{"bin":"bun","impacted_args":["--version"]}})").ok, "runner arg allowlist");
  check(bp::check_profile_v1_json("{}").ok && bp::check_profile_v1_json(R"({"gates":{}})").profile_sha256 == bp::check_profile_v1_json("{}").profile_sha256, "empty section hashes identically");
  std::fprintf(out, "self-test: %d passed, %d failed -> %s\n", g_pass, g_fail, g_fail ? "FAIL" : "PASS");
  return g_fail ? 1 : 0;
}
