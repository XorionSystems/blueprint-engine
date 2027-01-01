// MCP stdio unit + sabotage-red tests (run via `bp-native mcp-test`).
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

#include "bp/envelope.hpp"
#include "bp/mcp.hpp"

namespace {
int g_fail = 0, g_pass = 0;
std::FILE* g_out = stdout;
void check(bool ok, const char* name) {
  ok ? ++g_pass : ++g_fail;
  if (!ok) std::fprintf(g_out, "FAIL %s\n", name);
}
namespace fs = std::filesystem;
void write(const fs::path& p, const std::string& s) { fs::create_directories(p.parent_path()); std::ofstream(p, std::ios::binary) << s; }
bool contains(const std::string& h, const std::string& n) { return h.find(n) != std::string::npos; }

std::string node(const char* id, const char* state) {
  return std::string("{\"logical_node_id\":\"") + id + "\",\"file_path\":\"src/a.ts\",\"symbol_name\":\"s\",\"kind\":\"function\",\"state\":\"" + state +
         "\",\"verdict\":\"OK\",\"is_confirmed\":true,\"canonical_sha256\":\"x\",\"summary_text\":\"billing invoice\",\"text_body\":\"billing\",\"seq_updated\":1}";
}
bp::JsonValue claims(const std::string& node_id, const std::string& nonce, std::int64_t exp, const std::string& epoch = "ep-mcp") {
  auto c = bp::JsonValue::object();
  auto s = [](const std::string& v) { return bp::JsonValue::string(v); };
  c.set("key_id", s("k1")); c.set("actor_id", s("alice")); c.set("method", s("MCP")); c.set("path", s("/mcp"));
  c.set("node_id", s(node_id)); c.set("overlay_epoch_uuid", s(epoch)); c.set("reason_code", s("INCIDENT"));
  c.set("expires_at_ms", bp::JsonValue::number(double(exp))); c.set("nonce", s(nonce));
  return c;
}
std::string call(bp::McpServer& m, const std::string& name, const std::string& args, int id = 1) {
  auto r = m.handle_line("{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(id) + ",\"method\":\"tools/call\",\"params\":{\"name\":\"" + name + "\",\"arguments\":" + args + "}}");
  return r ? *r : "";
}
}  // namespace

namespace { constexpr std::int64_t kNow = 1'800'000'000'000LL; }

int bp_run_mcp_tests(std::FILE* out) {
  g_out = out;
  g_fail = g_pass = 0;
  fs::path dir = fs::temp_directory_path() / ("bp-mcp-" + std::to_string(::getpid()));
  fs::remove_all(dir);
  fs::create_directories(dir / "repo" / "src");
  const std::string db = (dir / "g.db").string(), repo = (dir / "repo").string();
  std::string err;
  auto st = bp::NativeGraphStore::open(db, err);
  check(st.has_value(), "open store");
  if (!st) return 1;
  auto doc = bp::parse_json("{\"overlay_epoch_uuid\":\"ep-mcp\",\"logical_seq\":5,\"nodes\":[" + node("sym:ok", "CONFIRMED") + "," + node("sym:dis", "DISPUTED") + "," +
                            node("sym:gone", "RETRACTED_NO_REPLACEMENT") + "],\"edges\":[]}");
  check(doc && st->apply_index(*doc).empty(), "apply_index");

  const std::int64_t NOW = kNow;
  std::int64_t clock = NOW;
  bp::McpConfig cfg;
  cfg.repo_root = repo;
  cfg.override_keys["k1"] = "unit-test-secret";
  cfg.now_ms = [&] { return clock; };
  bp::McpServer m(cfg, *st);

  // ---- override token parity / sabotage ----
  bp::OverrideExpected ex;
  ex.node_id = "sym:dis"; ex.overlay_epoch_uuid = "ep-mcp"; ex.reason_code = "INCIDENT"; ex.expires_at_ms = NOW + 60'000;
  std::string tok = bp::sign_override_token("unit-test-secret", claims("sym:dis", "n1", NOW + 60'000));
  check(bp::verify_override_token(cfg.override_keys, tok, ex, NOW, bp::kDefaultMaxOverrideTtlMs).ok, "token verifies");
  std::string bad = tok; bad.back() = bad.back() == '0' ? '1' : '0';
  check(bp::verify_override_token(cfg.override_keys, bad, ex, NOW, bp::kDefaultMaxOverrideTtlMs).reason == "INVALID_HMAC", "tampered hmac rejected");
  check(bp::verify_override_token(cfg.override_keys, tok, ex, NOW + 120'000, bp::kDefaultMaxOverrideTtlMs).reason == "EXPIRED_OR_EXCESSIVE_TTL", "expired rejected");
  check(bp::verify_override_token(cfg.override_keys, tok, ex, NOW, 1000).reason == "EXPIRED_OR_EXCESSIVE_TTL", "excessive ttl rejected");
  auto wrong = ex; wrong.node_id = "sym:ok";
  check(bp::verify_override_token(cfg.override_keys, tok, wrong, NOW, bp::kDefaultMaxOverrideTtlMs).reason == "SCOPE_TARGET_MISMATCH", "wrong node rejected");
  check(bp::verify_override_token(cfg.override_keys, "v1.x", ex, NOW, 1).reason == "MALFORMED_TOKEN", "malformed rejected");
  check(bp::verify_override_token({{"k2", "s"}}, tok, ex, NOW, bp::kDefaultMaxOverrideTtlMs).reason == "UNKNOWN_KEY_OR_CLAIMS", "unknown key rejected");
  check(bp::verify_override_token({{"k1", "other-secret"}}, tok, ex, NOW, bp::kDefaultMaxOverrideTtlMs).reason == "INVALID_HMAC", "wrong secret rejected");

  // ---- get_contract fail-closed + durable nonce replay ----
  check(contains(call(m, "bp_get_contract", "{\"node_id\":\"sym:ok\"}"), "\"isError\":false"), "confirmed contract served");
  check(contains(call(m, "bp_get_contract", "{\"node_id\":\"sym:dis\"}"), "FAIL_CLOSED"), "DISPUTED fails closed w/o override");
  auto ov = [&](const std::string& t, std::int64_t exp = kNow + 60'000) {
    return "{\"node_id\":\"sym:dis\",\"override\":{\"actor_id\":\"alice\",\"reason_code\":\"INCIDENT\",\"expires_at_ms\":" + std::to_string(exp) + ",\"token\":\"" + t + "\"}}";
  };
  check(contains(call(m, "bp_get_contract", ov(bad)), "INVALID_HMAC"), "tampered override fails closed");
  std::string r1 = call(m, "bp_get_contract", ov(tok));
  check(contains(r1, "\"isError\":false") && contains(r1, "OVERRIDE_APPLIED"), "valid override applies");
  std::string rr = call(m, "bp_get_contract", ov(tok));
  check(contains(rr, "REPLAY") && contains(rr, "\"isError\":true"), "replayed nonce fails closed (REPLAY)");
  { bp::McpServer m2(cfg, *st);  // new server instance, same db: nonce is durable
    check(contains(call(m2, "bp_get_contract", ov(tok)), "REPLAY"), "nonce durable across server instances"); }
  std::string tok_gone = bp::sign_override_token("unit-test-secret", claims("sym:gone", "n2", NOW + 60'000));
  check(contains(call(m, "bp_get_contract", "{\"node_id\":\"sym:gone\",\"override\":{\"actor_id\":\"alice\",\"reason_code\":\"INCIDENT\",\"expires_at_ms\":" + std::to_string(NOW + 60'000) + ",\"token\":\"" + tok_gone + "\"}}"), "FAIL_CLOSED"), "override never applies to RETRACTED_NO_REPLACEMENT");

  // ---- sabotage: float-cast-overflow / bad id ----
  {
    std::string r1 = call(m, "bp_search", "{\"query\":\"billing\",\"snapshot\":{\"overlay_epoch_uuid\":\"x\",\"logical_seq\":1e300}}");
    check(contains(r1, "INVALID_ARGUMENT") && contains(r1, "\"isError\":true"), "snapshot logical_seq 1e300 rejected cleanly");
    std::string r2 = m.handle_line("{\"jsonrpc\":\"2.0\",\"id\":true,\"method\":\"tools/list\"}").value_or("");
    check(contains(r2, "-32600"), "bool id rejected");
    std::string r3 = m.handle_line("{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"tools/list\"}").value_or("");
    check(contains(r3, "-32600"), "object id rejected");
  }

  // ---- bp_search / blast envelope ----
  std::string sr = call(m, "bp_search", "{\"query\":\"billing\"}");
  auto sp = bp::parse_json(sr);
  std::string text = sp ? sp->get("result")->get("content")->a[0].get("text")->s : "";
  check(!text.empty() && bp::validate_envelope_json(text).ok, "bp_search returns valid envelope");
  check(contains(call(m, "bp_blast_radius", "{\"node_id\":\"sym:ok\"}"), "\"isError\":false"), "blast radius ok");

  // ---- read_span confinement ----
  write(fs::path(repo) / "src" / "a.txt", "line1\nline2\nline3\n");
  write(fs::path(repo) / ".env", "TOP=1\n");
  write(fs::path(repo) / ".ENV.local", "TOP=1\n");
  write(fs::path(repo) / "src" / "server.PEM", "x\n");
  const std::string sk = std::string("sk_") + "live_" + "abcdefghijklmnop1234567890";
  write(fs::path(repo) / "src" / "cfg.txt", "token = " + sk + "\nok\n");
  std::error_code ec;
  fs::create_symlink("/etc/hosts", fs::path(repo) / "src" / "link.txt", ec);
  fs::create_directory_symlink("/etc", fs::path(repo) / "etcdir", ec);
  ::mkfifo((fs::path(repo) / "src" / "pipe").c_str(), 0600);
  auto ok = bp::read_span(repo, "src/a.txt", 2, 0);
  check(ok.ok && ok.value.get("text")->s == "line2\nline3\n" && ok.value.get("total_lines")->n == 4, "valid span read");
  auto sl = bp::read_span(repo, "src/link.txt", 1, 0);
  check(!sl.ok && contains(sl.detail, "E_SYMLINK_ESCAPE") && sl.value.type == bp::JsonValue::Type::Null, "symlink to /etc/hosts fails closed, 0 bytes");
  auto sd = bp::read_span(repo, "etcdir/hosts", 1, 0);
  check(!sd.ok && contains(sd.detail, "E_SYMLINK_ESCAPE"), "symlinked directory component refused");
  check(!bp::read_span(repo, ".env", 1, 0).ok && bp::read_span(repo, ".env", 1, 0).code == "SENSITIVE_PATH_DENIED", ".env denied");
  check(bp::read_span(repo, ".ENV.local", 1, 0).code == "SENSITIVE_PATH_DENIED", ".ENV.local denied (case-insensitive)");
  check(bp::read_span(repo, "src/server.PEM", 1, 0).code == "SENSITIVE_PATH_DENIED", "*.pem denied (case-insensitive)");
  check(!bp::read_span(repo, "../x", 1, 0).ok && !bp::read_span(repo, "src/../../x", 1, 0).ok, ".. rejected");
  check(!bp::read_span(repo, "/etc/hosts", 1, 0).ok, "absolute rejected");
  check(!bp::read_span(repo, std::string("src/a.txt\0x", 11), 1, 0).ok, "NUL rejected");
  check(bp::read_span(repo, "src\\a.txt", 1, 0).code == "PATH_CONFINEMENT_VIOLATION", "backslash path rejected");
  { std::error_code lec; fs::create_hard_link(fs::path(repo) / "src" / "a.txt", fs::path(repo) / "src" / "hl.txt", lec);
    auto hl = bp::read_span(repo, "src/hl.txt", 1, 0);
    check(!lec && !hl.ok && contains(hl.detail, "E_HARDLINK_DENIED"), "hard-linked file denied"); }
  auto ff = bp::read_span(repo, "src/pipe", 1, 0);
  check(!ff.ok && contains(ff.detail, "E_NOT_REGULAR_FILE"), "FIFO rejected without blocking");
  check(!bp::read_span(repo, "src", 1, 0).ok, "directory rejected");
  auto scr = bp::read_span(repo, "src/cfg.txt", 1, 0);
  check(scr.ok && !contains(bp::json_stringify(scr.value), "abcdefghijklmnop") && scr.value.get("scrubbed")->n > 0, "secret scrubbed from span (0 secret bytes)");
  check(!contains(call(m, "bp_read_span", "{\"path\":\"src/link.txt\"}"), "localhost"), "tool path leaks nothing via symlink");

  // ---- protocol ----
  auto rpc = [&](const std::string& s) { auto r = m.handle_line(s); return r ? *r : std::string("<none>"); };
  check(contains(rpc("{bad"), "-32700"), "malformed json -32700");
  check(contains(rpc("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"nope\"}"), "-32601"), "unknown method -32601");
  check(contains(call(m, "bp_nope", "{}"), "-32602"), "unknown tool -32602");
  check(contains(rpc("{\"jsonrpc\":\"2.0\",\"id\":\"" + std::string(129, 'a') + "\",\"method\":\"ping\"}"), "-32600"), "oversized id -32600");
  check(contains(rpc("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"bp_search\",\"arguments\":{\"__proto__\":{}}}}"), "-32602"), "__proto__ rejected");
  check(rpc("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}") == "<none>", "notification: no response");
  check(contains(rpc("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\"}}"), "\"protocolVersion\":\"2025-06-18\""), "initialize echoes 2025-06-18");
  check(contains(rpc("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"1999\"}}"), "\"protocolVersion\":\"2025-11-25\""), "initialize falls back to 2025-11-25");
  std::string tl = rpc("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}");
  check(contains(tl, m.tools_sha256()) && tl.find("bp_blast_radius") < tl.find("bp_get_contract") && tl.find("bp_search") < tl.find("bp_validate_envelope"), "tools/list sorted + sha");
  // framing: oversized frame -> -32600, stream continues, stdout is single-line JSON only
  std::FILE* in = std::tmpfile();
  std::FILE* o = std::tmpfile();
  std::string big(bp::kMcpMaxFrameBytes + 10, 'x');
  std::fprintf(in, "%s\n{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}\n", big.c_str());
  std::rewind(in);
  m.serve(in, o);
  std::rewind(o);
  char line[512];
  int lines = 0; bool ok_lines = true;
  std::string first, second;
  while (std::fgets(line, sizeof line, o)) { ++lines; if (lines == 1) first = line; else second = line; ok_lines = ok_lines && bp::parse_json(std::string(line, std::strlen(line) - 1)).has_value(); }
  check(lines == 2 && ok_lines && contains(first, "-32600") && contains(second, "\"id\":7"), "oversized frame fails closed, stream continues");
  std::fclose(in); std::fclose(o);

  fs::remove_all(dir);
  std::fprintf(out, "mcp-test: %d passed, %d failed\n", g_pass, g_fail);
  return g_fail == 0 ? 0 : 1;
}
