// bp-native stdio MCP server. Security-critical paths (override tokens, nonce replay, span confinement) port packages/query-plane/src/mcp.ts.
#include "bp/mcp.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <sqlite3.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#include "bp/envelope.hpp"
#include "bp/redact.hpp"

namespace bp {
namespace {

// ---------- small helpers ----------
JsonValue S(std::string v) { return JsonValue::string(std::move(v)); }
JsonValue N(double v) { return JsonValue::number(v); }
bool ident_ok(const std::string& s) {
  if (s.empty() || s.size() > 64) return false;
  for (unsigned char c : s) if (!(std::isalnum(c) || c == '.' || c == '_' || c == ':' || c == '-')) return false;
  return true;
}
bool token_ok(const std::string& s) {
  if (s.empty() || s.size() > 2048) return false;
  for (unsigned char c : s) if (c < 0x21 || c > 0x7e) return false;
  return true;
}
std::int64_t system_now_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}
std::string to_lower(std::string s) {
  for (auto& c : s) c = char(std::tolower(static_cast<unsigned char>(c)));
  return s;
}
bool ends_with(const std::string& s, const std::string& suf) { return s.size() >= suf.size() && s.compare(s.size() - suf.size(), suf.size(), suf) == 0; }

const char kB64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
std::string b64url_encode(std::string_view in) {
  std::string o;
  std::size_t i = 0;
  for (; i + 2 < in.size(); i += 3) {
    unsigned v = (unsigned char)in[i] << 16 | (unsigned char)in[i + 1] << 8 | (unsigned char)in[i + 2];
    o += kB64[v >> 18]; o += kB64[(v >> 12) & 63]; o += kB64[(v >> 6) & 63]; o += kB64[v & 63];
  }
  if (i + 1 == in.size()) { unsigned v = (unsigned char)in[i] << 16; o += kB64[v >> 18]; o += kB64[(v >> 12) & 63]; }
  else if (i + 2 == in.size()) { unsigned v = (unsigned char)in[i] << 16 | (unsigned char)in[i + 1] << 8; o += kB64[v >> 18]; o += kB64[(v >> 12) & 63]; o += kB64[(v >> 6) & 63]; }
  return o;
}
/// Strict unpadded base64url; nullopt on any invalid char/length.
std::optional<std::string> b64url_decode(std::string_view in) {
  if (in.size() % 4 == 1) return std::nullopt;
  std::string o;
  unsigned acc = 0; int bits = 0;
  for (char ch : in) {
    const char* p = std::strchr(kB64, ch);
    if (!p || ch == '\0') return std::nullopt;
    acc = (acc << 6) | unsigned(p - kB64); bits += 6;
    if (bits >= 8) { bits -= 8; o += char((acc >> bits) & 0xff); }
  }
  return o;
}

struct Stmt {
  sqlite3_stmt* s = nullptr;
  Stmt(sqlite3* db, const char* sql) { if (sqlite3_prepare_v2(db, sql, -1, &s, nullptr) != SQLITE_OK) s = nullptr; }
  ~Stmt() { sqlite3_finalize(s); }
  Stmt(const Stmt&) = delete;
  Stmt& operator=(const Stmt&) = delete;
  bool ok() const { return s != nullptr; }
  void text(int i, const std::string& v) { sqlite3_bind_text(s, i, v.data(), int(v.size()), SQLITE_TRANSIENT); }
  void i64(int i, std::int64_t v) { sqlite3_bind_int64(s, i, v); }
  bool row() { return sqlite3_step(s) == SQLITE_ROW; }
  std::string col(int i) { auto* t = sqlite3_column_text(s, i); return t ? std::string(reinterpret_cast<const char*>(t), std::size_t(sqlite3_column_bytes(s, i))) : std::string(); }
};
bool exec(sqlite3* db, const char* sql) { return sqlite3_exec(db, sql, nullptr, nullptr, nullptr) == SQLITE_OK; }

// ---------- span confinement ----------
struct Fd {
  int fd = -1;
  explicit Fd(int f = -1) : fd(f) {}
  ~Fd() { if (fd >= 0) ::close(fd); }
  Fd(const Fd&) = delete;
  Fd& operator=(const Fd&) = delete;
  Fd(Fd&& o) noexcept : fd(o.fd) { o.fd = -1; }
  Fd& operator=(Fd&& o) noexcept { if (this != &o) { if (fd >= 0) ::close(fd); fd = o.fd; o.fd = -1; } return *this; }
};
std::vector<std::string> split_segments(const std::string& p) {
  std::vector<std::string> segs;
  std::string cur;
  for (char c : p) {
    if (c == '/' || c == '\\') { if (!cur.empty()) segs.push_back(cur); cur.clear(); }
    else cur += c;
  }
  if (!cur.empty()) segs.push_back(cur);
  return segs;
}
bool sensitive_segments(const std::vector<std::string>& raw, const std::vector<std::string>& profile_sens) {
  static const std::string kNp = std::string(".np") + "mrc", kNet = std::string(".net") + "rc", kCred = std::string("cred") + "entials.json",
                           kDotCred = std::string(".cred") + "entials.json", kPg = std::string(".pg") + "pass";
  std::vector<std::string> segs;
  std::string joined;
  for (auto& s : raw) { segs.push_back(to_lower(s)); joined += (joined.empty() ? "" : "/") + segs.back(); }
  for (auto& x : segs)
    if (x == ".git" || x.rfind(".env", 0) == 0 || x == "secrets" || x == ".aws" || x == ".ssh" || x == ".docker" || x == ".kube" || x == ".gnupg" || x == "kubeconfig") return true;
  const std::string base = segs.empty() ? "" : segs.back();
  for (const char* ext : {".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".tfstate", ".tfvars"}) if (ends_with(base, ext)) return true;
  for (const char* pre : {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}) if (base.rfind(pre, 0) == 0) return true;
  for (const std::string& n : {std::string(".git-credentials"), std::string(".htpasswd"), std::string("kubeconfig"), std::string(".dev.vars"), kPg, std::string(".pypirc"), kNp, kNet, kCred, kDotCred})
    if (base == n) return true;
  for (auto& sp : profile_sens) if (joined == sp || joined.rfind(sp + "/", 0) == 0) return true;
  return false;
}
SpanResult fail(const char* code, std::string detail) { SpanResult r; r.code = code; r.detail = std::move(detail); return r; }

/// Component-wise O_NOFOLLOW walk below root_fd. Returns fd of a regular file or a SpanResult failure.
struct Opened { Fd fd; struct stat st{}; SpanResult err; bool ok = false; };
Opened open_confined(int root_fd, const std::vector<std::string>& segs) {
  Opened o;
  Fd dir(::dup(root_fd));
  if (dir.fd < 0) { o.err = fail("PATH_CONFINEMENT_VIOLATION", "E_PATH_OUTSIDE_REPO: repo root unavailable"); return o; }
  for (std::size_t i = 0; i < segs.size(); ++i) {
    const bool last = i + 1 == segs.size();
    struct stat lst{};
    if (::fstatat(dir.fd, segs[i].c_str(), &lst, AT_SYMLINK_NOFOLLOW) != 0) { o.err = fail("PATH_CONFINEMENT_VIOLATION", "E_PATH_OUTSIDE_REPO: path missing"); return o; }
    if (S_ISLNK(lst.st_mode)) { o.err = fail("PATH_CONFINEMENT_VIOLATION", "E_SYMLINK_ESCAPE: symlink components are refused"); return o; }
    if (last && !S_ISREG(lst.st_mode)) { o.err = fail("PATH_CONFINEMENT_VIOLATION", "E_NOT_REGULAR_FILE: not a regular file"); return o; }  // before open: a FIFO must never block
    if (!last && !S_ISDIR(lst.st_mode)) { o.err = fail("PATH_CONFINEMENT_VIOLATION", "E_PATH_OUTSIDE_REPO: component is not a directory"); return o; }
    int flags = O_RDONLY | O_NOFOLLOW | O_CLOEXEC | (last ? O_NONBLOCK : O_DIRECTORY);
    int nfd = ::openat(dir.fd, segs[i].c_str(), flags);
    if (nfd < 0) {
      o.err = fail("PATH_CONFINEMENT_VIOLATION", errno == ELOOP ? "E_SYMLINK_ESCAPE: symlink refused" : "E_PATH_OUTSIDE_REPO: path not openable");
      return o;
    }
    dir = Fd(nfd);
  }
  if (::fstat(dir.fd, &o.st) != 0 || !S_ISREG(o.st.st_mode)) { o.err = fail("PATH_CONFINEMENT_VIOLATION", "E_NOT_REGULAR_FILE: not a regular file"); return o; }
  o.fd = std::move(dir);
  o.ok = true;
  return o;
}
bool read_all(int fd, std::size_t size, std::string& out) {
  out.resize(size);
  std::size_t off = 0;
  while (off < size) {
    ssize_t n = ::pread(fd, out.data() + off, size - off, off_t(off));
    if (n < 0) { out.clear(); return false; }
    if (n == 0) break;
    off += std::size_t(n);
  }
  out.resize(off);
  return true;
}
std::string clip_utf8(const std::string& t, std::size_t max_bytes, bool& clipped) {
  clipped = t.size() > max_bytes;
  if (!clipped) return t;
  std::size_t n = max_bytes;
  while (n > 0 && (static_cast<unsigned char>(t[n]) & 0xC0) == 0x80) --n;
  return t.substr(0, n);
}

// ---------- JSON-RPC plumbing ----------
JsonValue rpc_error(const JsonValue& id, int code, const std::string& msg) {
  auto e = JsonValue::object();
  e.set("code", N(code));
  e.set("message", S(msg));
  auto r = JsonValue::object();
  r.set("jsonrpc", S("2.0"));
  r.set("id", id);
  r.set("error", std::move(e));
  return r;
}
JsonValue rpc_ok(const JsonValue& id, JsonValue result) {
  auto r = JsonValue::object();
  r.set("jsonrpc", S("2.0"));
  r.set("id", id);
  r.set("result", std::move(result));
  return r;
}
JsonValue tool_result(const std::string& text, JsonValue structured, bool is_error) {
  auto c = JsonValue::object();
  c.set("type", S("text"));
  c.set("text", S(text));
  auto arr = JsonValue::array();
  arr.a.push_back(std::move(c));
  auto r = JsonValue::object();
  r.set("content", std::move(arr));
  r.set("structuredContent", std::move(structured));
  r.set("isError", JsonValue::boolean(is_error));
  return r;
}
JsonValue tool_error(const std::string& code, const std::string& detail) {
  auto o = JsonValue::object();
  o.set("ok", JsonValue::boolean(false));
  o.set("code", S(code));
  o.set("detail", S(detail));
  return tool_result(json_stringify(o), o, true);
}
bool has_forbidden_key(const JsonValue& v, int depth = 0) {
  if (depth > 64) return true;
  if (v.is_object()) for (std::size_t i = 0; i < v.keys.size(); ++i) {
    if (v.keys[i] == "__proto__" || v.keys[i] == "constructor" || v.keys[i] == "prototype" || has_forbidden_key(v.a[i], depth + 1)) return true;
  }
  if (v.is_array()) for (auto& x : v.a) if (has_forbidden_key(x, depth + 1)) return true;
  return false;
}
static constexpr double kMaxSafeInt = 9007199254740991.0;  // 2^53-1: guards double->int64 casts
/// Integer arg in [lo,hi]; absent -> def. Returns false on type/range error.
bool int_arg(const JsonValue& args, const char* key, std::int64_t def, std::int64_t lo, std::int64_t hi, std::int64_t& out) {
  const JsonValue* v = args.get(key);
  if (!v) { out = def; return true; }
  if (!v->is_integer() || v->n < double(lo) || v->n > double(hi)) return false;
  out = std::int64_t(v->n);
  return true;
}
bool snapshot_arg(const JsonValue& args, std::optional<Pin>& pin) {
  const JsonValue* s = args.get("snapshot");
  if (!s) return true;
  if (!s->is_object() || s->keys.size() != 2) return false;
  const JsonValue* e = s->get("overlay_epoch_uuid");
  const JsonValue* q = s->get("logical_seq");
  if (!e || !e->is_string() || e->s.empty() || !q || !q->is_integer() || q->n < 0 || q->n > kMaxSafeInt) return false;
  pin = Pin{e->s, std::int64_t(q->n)};
  return true;
}

const JsonValue& envelope_consts() {
  static const JsonValue schema = *parse_json(kEnvelopeSchemaJson);
  return schema;
}
std::string precedence() { return envelope_consts().get("properties")->get("_prefix")->get("properties")->get("retrieval_precedence")->get("const")->s; }
bool is_envelope_state(const std::string& st) {
  for (auto& x : envelope_consts().get("properties")->get("_prefix")->get("properties")->get("freshness_state")->get("enum")->a) if (x.s == st) return true;
  return false;
}
std::string sha_prefixed(const std::string& s) { return "sha256:" + s; }

struct EnvIn { std::string epoch; std::int64_t seq = 0; std::string contract_sha, freshness = "FRESH", summary; std::vector<std::string> taint, headers, handle_ids; };
JsonValue make_envelope(const EnvIn& in) {
  auto cur = JsonValue::object();
  cur.set("overlay_epoch_uuid", S(in.epoch));
  cur.set("logical_seq", N(double(in.seq)));
  auto strs = [](const std::vector<std::string>& v) { auto a = JsonValue::array(); for (auto& s : v) a.a.push_back(S(s)); return a; };
  auto pre = JsonValue::object();
  pre.set("overlay_cursor", std::move(cur));
  pre.set("contract_sha256", S(in.contract_sha));
  pre.set("ir_schema_version", S("1.0.0"));
  pre.set("freshness_state", S(in.freshness));
  pre.set("taint_flags", strs(in.taint));
  pre.set("non_omittable_risks", JsonValue::array());
  pre.set("drift_flags", JsonValue::array());
  pre.set("omitted_sections_count", N(0));
  pre.set("retrieval_precedence", S(precedence()));
  pre.set("advisory_headers", strs(in.headers));
  auto handles = JsonValue::object();
  for (auto& id : in.handle_ids) handles.set(strip_control_and_bidi(id), S("bp://handle/contract/" + strip_control_and_bidi(id)));
  auto env = JsonValue::object();
  env.set("_prefix", std::move(pre));
  env.set("summary", S(in.summary.substr(0, 2048)));
  env.set("handles", std::move(handles));
  return env;
}
/// _prefix-first envelope text (validated) + structuredContent = envelope + result.
JsonValue envelope_result(const EnvIn& in, JsonValue result) {
  JsonValue env = make_envelope(in);
  std::string text = json_stringify(env);
  auto v = validate_envelope_json(text);
  if (!v.ok) return tool_error("ENVELOPE_INVALID", v.errors.empty() ? "envelope failed validation" : v.errors[0]);
  JsonValue sc = env;
  sc.set("result", std::move(result));
  return tool_result(text, std::move(sc), false);
}

const char* kToolJson[] = {
    R"({"name":"bp_blast_radius","description":"Reverse-transitive change impact using verified code links only.","inputSchema":{"type":"object","properties":{"node_id":{"type":"string"},"max_depth":{"type":"integer","minimum":1,"maximum":6},"include_lexical":{"type":"boolean"},"snapshot":{"type":"object","properties":{"overlay_epoch_uuid":{"type":"string"},"logical_seq":{"type":"integer","minimum":0}},"required":["overlay_epoch_uuid","logical_seq"],"additionalProperties":false}},"required":["node_id"],"additionalProperties":false}})",
    R"({"name":"bp_get_contract","description":"Fetch a contract by ID. Fail-closed trust states need a signed, single-use override token.","inputSchema":{"type":"object","properties":{"node_id":{"type":"string"},"snapshot":{"type":"object","properties":{"overlay_epoch_uuid":{"type":"string"},"logical_seq":{"type":"integer","minimum":0}},"required":["overlay_epoch_uuid","logical_seq"],"additionalProperties":false},"override":{"type":"object","properties":{"actor_id":{"type":"string","pattern":"^[A-Za-z0-9._:-]{1,64}$"},"reason_code":{"type":"string","pattern":"^[A-Za-z0-9._:-]{1,64}$"},"expires_at_ms":{"type":"integer","minimum":1},"token":{"type":"string"}},"required":["actor_id","reason_code","expires_at_ms","token"],"additionalProperties":false}},"required":["node_id"],"additionalProperties":false}})",
    R"({"name":"bp_read_span","description":"Read a repo-confined, redacted source span (max 200 lines / 16 KiB, paginated).","inputSchema":{"type":"object","properties":{"path":{"type":"string"},"start_line":{"type":"integer","minimum":1},"end_line":{"type":"integer","minimum":1}},"required":["path"],"additionalProperties":false}})",
    R"({"name":"bp_search","description":"Hybrid exact-id, FTS5 keyword and graph-boost search; fail-closed states are excluded.","inputSchema":{"type":"object","properties":{"query":{"type":"string"},"limit":{"type":"integer","minimum":1,"maximum":50},"snapshot":{"type":"object","properties":{"overlay_epoch_uuid":{"type":"string"},"logical_seq":{"type":"integer","minimum":0}},"required":["overlay_epoch_uuid","logical_seq"],"additionalProperties":false}},"required":["query"],"additionalProperties":false}})",
    R"({"name":"bp_validate_envelope","description":"Validate a canonical prefix-safe envelope (string or object).","inputSchema":{"type":"object","properties":{"envelope":{"type":["string","object"]}},"required":["envelope"],"additionalProperties":false}})",
    R"({"name":"bp_validate_profile","description":"Validate a bp-profile/1.0 layer (string or object).","inputSchema":{"type":"object","properties":{"profile":{"type":["string","object"]}},"required":["profile"],"additionalProperties":false}})",
};

}  // namespace

// ---------- override tokens ----------
std::string sign_override_token(const std::string& secret, const JsonValue& claims) {
  std::string payload = b64url_encode(*canonical_json(claims));
  return "v1." + payload + "." + hmac_sha256_hex(secret, "bp-override-v1:" + payload);
}

OverrideVerdict verify_override_token(const std::map<std::string, std::string>& keys, std::string_view token, const OverrideExpected& ex,
                                      std::int64_t now_ms, std::int64_t max_ttl_ms) {
  OverrideVerdict v;
  auto no = [&](const char* r) { v.ok = false; v.reason = r; return v; };
  std::size_t d1 = token.find('.');
  std::size_t d2 = d1 == std::string_view::npos ? d1 : token.find('.', d1 + 1);
  if (d2 == std::string_view::npos || token.find('.', d2 + 1) != std::string_view::npos || token.substr(0, d1) != "v1") return no("MALFORMED_TOKEN");
  std::string_view payload = token.substr(d1 + 1, d2 - d1 - 1), sig = token.substr(d2 + 1);
  auto raw = b64url_decode(payload);
  if (!raw) return no("BAD_TOKEN_PAYLOAD");
  auto claims = parse_json(*raw, /*reject_duplicate_keys=*/true);
  if (!claims || !claims->is_object()) return no("BAD_TOKEN_PAYLOAD");
  auto str = [&](const char* k) -> const std::string* { auto* x = claims->get(k); return x && x->is_string() ? &x->s : nullptr; };
  const std::string *key_id = str("key_id"), *actor = str("actor_id"), *nonce = str("nonce");
  if (!key_id || !actor || !nonce || !ident_ok(*actor) || !ident_ok(*nonce)) return no("UNKNOWN_KEY_OR_CLAIMS");
  auto it = keys.find(*key_id);
  if (it == keys.end() || it->second.empty()) return no("UNKNOWN_KEY_OR_CLAIMS");
  if (sig.empty() || !constant_time_eq(sig, hmac_sha256_hex(it->second, "bp-override-v1:" + std::string(payload)))) return no("INVALID_HMAC");
  const JsonValue* exp = claims->get("expires_at_ms");
  if (!exp || !exp->is_integer() || exp->n < 0 || exp->n > kMaxSafeInt) return no("CLAIM_MISMATCH");
  const std::int64_t e = std::int64_t(exp->n);
  if (e <= now_ms || e > now_ms + max_ttl_ms) return no("EXPIRED_OR_EXCESSIVE_TTL");
  const std::string *m = str("method"), *p = str("path");
  if (!m || !p || *m != ex.method || *p != ex.path) return no("SCOPE_METHOD_PATH_MISMATCH");
  const std::string *n = str("node_id"), *ep = str("overlay_epoch_uuid");
  if (!n || !ep || *n != ex.node_id || *ep != ex.overlay_epoch_uuid) return no("SCOPE_TARGET_MISMATCH");
  const std::string* rc = str("reason_code");
  if (!rc || *rc != ex.reason_code || e != ex.expires_at_ms) return no("CLAIM_MISMATCH");
  v.ok = true; v.key_id = *key_id; v.actor_id = *actor; v.nonce = *nonce;
  return v;
}

std::string consume_override_nonce(sqlite3* db, const std::string& nonce, const std::string& key_id, const std::string& actor_id,
                                   const std::string& node_id, std::int64_t expires_at_ms, std::int64_t now_ms) {
  if (!exec(db, "BEGIN IMMEDIATE")) return "ERROR";
  Stmt s(db, "INSERT INTO override_nonces(nonce,key_id,actor_id,node_id,expires_at_ms,consumed_at_ms) VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(nonce) DO NOTHING");
  if (!s.ok()) { exec(db, "ROLLBACK"); return "ERROR"; }
  s.text(1, nonce); s.text(2, key_id); s.text(3, actor_id); s.text(4, node_id); s.i64(5, expires_at_ms); s.i64(6, now_ms);
  if (sqlite3_step(s.s) != SQLITE_DONE) { exec(db, "ROLLBACK"); return "ERROR"; }
  const bool fresh = sqlite3_changes(db) == 1;
  if (!exec(db, "COMMIT")) { exec(db, "ROLLBACK"); return "ERROR"; }
  return fresh ? "OK" : "REPLAY";
}

// ---------- bp_read_span ----------
SpanResult read_span(const std::string& repo_root, const std::string& path, std::int64_t start, std::int64_t end_line) {
  if (path.empty() || path.size() > 1024 || start < 1 || (end_line > 0 && end_line < start)) return fail("INVALID_ARGUMENT", "path and 1-based start_line<=end_line required");
  if (repo_root.empty()) return fail("REPO_ROOT_UNCONFIGURED", "bp_read_span needs --repo");
  if (path.find('\0') != std::string::npos || path.find('\\') != std::string::npos || path[0] == '/') return fail("PATH_CONFINEMENT_VIOLATION", "E_PATH_OUTSIDE_REPO: path must be repo-relative without .. or NUL");
  std::vector<std::string> segs;
  for (auto& s : split_segments(path)) {
    if (s == "..") return fail("PATH_CONFINEMENT_VIOLATION", "E_PATH_OUTSIDE_REPO: path must be repo-relative without .. or NUL");
    if (s != ".") segs.push_back(s);
  }
  if (segs.empty()) return fail("PATH_CONFINEMENT_VIOLATION", "E_NOT_REGULAR_FILE: no file component");
  char real[4096];
  if (!::realpath(repo_root.c_str(), real)) return fail("PATH_CONFINEMENT_VIOLATION", "E_PATH_OUTSIDE_REPO: repo root unavailable");
  Fd root(::open(real, O_RDONLY | O_DIRECTORY | O_CLOEXEC));
  if (root.fd < 0) return fail("PATH_CONFINEMENT_VIOLATION", "E_PATH_OUTSIDE_REPO: repo root unavailable");
  // optional per-repo sensitive paths (planner.sensitive_paths), read through the same confined walker
  std::vector<std::string> prof;
  {
    auto po = open_confined(root.fd, {".blueprint", "profile.json"});
    std::string raw;
    if (po.ok && std::size_t(po.st.st_size) <= kMaxSpanFileBytes && read_all(po.fd.fd, std::size_t(po.st.st_size), raw)) {
      auto j = parse_json(raw);
      const JsonValue* pl = j && j->is_object() ? j->get("planner") : nullptr;
      const JsonValue* sp = pl && pl->is_object() ? pl->get("sensitive_paths") : nullptr;
      if (sp && sp->is_array()) for (auto& x : sp->a) if (x.is_string() && !x.s.empty()) {
        std::string t = to_lower(x.s);
        if (t.rfind("./", 0) == 0) t = t.substr(2);
        while (!t.empty() && t.back() == '/') t.pop_back();
        prof.push_back(t);
      }
    }
  }
  if (sensitive_segments(segs, prof)) return fail("SENSITIVE_PATH_DENIED", "path is on the sensitive-file denylist");
  auto o = open_confined(root.fd, segs);
  if (!o.ok) return o.err;
  if (o.st.st_nlink > 1) return fail("PATH_CONFINEMENT_VIOLATION", "E_HARDLINK_DENIED: hard-linked files are refused");
  if (std::size_t(o.st.st_size) > kMaxSpanFileBytes) return fail("PATH_CONFINEMENT_VIOLATION", "E_NOT_REGULAR_FILE: file exceeds size cap");
  std::string buf;
  if (!read_all(o.fd.fd, std::size_t(o.st.st_size), buf)) return fail("PATH_CONFINEMENT_VIOLATION", "E_NOT_REGULAR_FILE: read failed");
  if (buf.substr(0, 8192).find('\0') != std::string::npos) return fail("PATH_CONFINEMENT_VIOLATION", "binary file refused");
  if (!is_valid_utf8(buf)) return fail("PATH_CONFINEMENT_VIOLATION", "non-UTF-8 file refused");
  std::vector<std::pair<std::size_t, std::size_t>> lines;  // [begin,end) offsets
  for (std::size_t b = 0;;) {
    std::size_t nl = buf.find('\n', b);
    if (nl == std::string::npos) { lines.emplace_back(b, buf.size()); break; }
    lines.emplace_back(b, nl);
    b = nl + 1;
  }
  const std::int64_t total = std::int64_t(lines.size());
  std::int64_t last = std::min<std::int64_t>({end_line > 0 ? end_line : INT64_MAX, start + 199, total});
  std::string window;
  for (std::int64_t i = start; i <= last; ++i) {
    if (i > start) window += '\n';
    window.append(buf, lines[std::size_t(i - 1)].first, lines[std::size_t(i - 1)].second - lines[std::size_t(i - 1)].first);
  }
  auto sc = scrub_literal(window, window.size() + 1);  // scrub the FULL window before clipping so a secret can't straddle the clip
  std::string text = sc.value;
  std::int64_t end = last;
  bool clipped = false;
  std::string c = clip_utf8(text, 16384, clipped);
  if (clipped) {
    std::size_t nl = c.rfind('\n');
    text = nl != std::string::npos ? c.substr(0, nl) : c;
    end = start + std::int64_t(std::count(text.begin(), text.end(), '\n'));
  }
  auto v = JsonValue::object();
  v.set("path", S(strip_control_and_bidi(path)));
  v.set("start_line", N(double(start)));
  v.set("end_line", N(double(end)));
  v.set("next_start_line", end < total ? N(double(end + 1)) : JsonValue::null());
  v.set("total_lines", N(double(total)));
  v.set("scrubbed", N(sc.scrubbed));
  v.set("text", S(text));
  SpanResult r;
  r.ok = true;
  r.value = std::move(v);
  return r;
}

// ---------- server ----------
McpServer::McpServer(McpConfig cfg, NativeGraphStore& store) : cfg_(std::move(cfg)), st_(store) {
  if (!cfg_.now_ms) cfg_.now_ms = system_now_ms;
  if (!exec(st_.raw(), "CREATE TABLE IF NOT EXISTS override_nonces(nonce TEXT PRIMARY KEY, key_id TEXT NOT NULL, actor_id TEXT NOT NULL,"
                       " node_id TEXT NOT NULL, expires_at_ms INTEGER NOT NULL, consumed_at_ms INTEGER NOT NULL) WITHOUT ROWID"))
    std::fputs("bp-native mcp: cannot create override_nonces (override grants will fail closed)\n", stderr);
  std::vector<JsonValue> defs;
  for (const char* j : kToolJson) defs.push_back(*parse_json(j));
  std::sort(defs.begin(), defs.end(), [](const JsonValue& a, const JsonValue& b) { return cmp_utf16_code_unit(a.get("name")->s, b.get("name")->s) < 0; });
  tools_ = JsonValue::array();
  for (auto& d : defs) tools_.a.push_back(std::move(d));
  tools_sha_ = sha256_hex(*canonical_json(tools_));
}

namespace {
JsonValue call_tool(McpServer&, NativeGraphStore& st, const McpConfig& cfg, const std::string& name, const JsonValue& args) {
  if (name == "bp_search") {
    const JsonValue* q = args.get("query");
    std::int64_t limit = 10;
    std::optional<Pin> pin;
    if (!q || !q->is_string() || q->s.empty() || q->s.size() > 1024 || !int_arg(args, "limit", 10, 1, 50, limit) || !snapshot_arg(args, pin))
      return tool_error("INVALID_ARGUMENT", "query (string<=1024), limit 1..50, snapshot{overlay_epoch_uuid,logical_seq} expected");
    SearchOpts o; o.limit = int(limit); o.pin = pin;
    JsonValue r = st.search(q->s, o);
    if (r.get("code")) return tool_error(r.get("code")->s, r.get("detail") ? r.get("detail")->s : "");
    EnvIn in;
    const JsonValue* c = r.get("cursor");
    in.epoch = c->get("overlay_epoch_uuid")->s; in.seq = std::int64_t(c->get("logical_seq")->n);
    in.contract_sha = sha_prefixed(sha256_hex(*canonical_json(r)));
    for (auto& h : r.get("hits")->a) in.handle_ids.push_back(h.get("node_id")->s);
    in.summary = std::to_string(in.handle_ids.size()) + " hit(s)";
    return envelope_result(in, std::move(r));
  }
  if (name == "bp_blast_radius") {
    const JsonValue* n = args.get("node_id");
    std::int64_t depth = 2;
    std::optional<Pin> pin;
    const JsonValue* lex = args.get("include_lexical");
    if (!n || !n->is_string() || n->s.empty() || n->s.size() > 512 || !int_arg(args, "max_depth", 2, 1, 6, depth) || !snapshot_arg(args, pin) || (lex && lex->type != JsonValue::Type::Bool))
      return tool_error("INVALID_ARGUMENT", "node_id, max_depth 1..6, include_lexical boolean, snapshot expected");
    BlastOpts o; o.max_depth = int(depth); o.pin = pin; o.include_lexical = lex && lex->b;
    JsonValue r = st.blast_radius(n->s, o);
    if (r.get("code")) return tool_error(r.get("code")->s, r.get("detail") ? r.get("detail")->s : "");
    EnvIn in;
    const JsonValue* c = r.get("cursor");
    in.epoch = c->get("overlay_epoch_uuid")->s; in.seq = std::int64_t(c->get("logical_seq")->n);
    in.contract_sha = sha_prefixed(sha256_hex(*canonical_json(r)));
    for (auto& d : r.get("dependents")->a) in.handle_ids.push_back(d.get("node_id")->s);
    in.summary = std::to_string(in.handle_ids.size()) + " dependent(s)";
    return envelope_result(in, std::move(r));
  }
  if (name == "bp_get_contract") {
    const JsonValue* n = args.get("node_id");
    const JsonValue* ov = args.get("override");
    std::optional<Pin> pin;
    if (!n || !n->is_string() || n->s.empty() || n->s.size() > 512 || !snapshot_arg(args, pin)) return tool_error("INVALID_ARGUMENT", "node_id and optional snapshot expected");
    const JsonValue *o_actor = nullptr, *o_reason = nullptr, *o_exp = nullptr, *o_tok = nullptr;
    if (ov) {
      if (!ov->is_object()) return tool_error("INVALID_ARGUMENT", "override must be an object");
      for (auto& k : ov->keys) if (k != "actor_id" && k != "reason_code" && k != "expires_at_ms" && k != "token") return tool_error("INVALID_ARGUMENT", "unknown override field");
      o_actor = ov->get("actor_id"); o_reason = ov->get("reason_code"); o_exp = ov->get("expires_at_ms"); o_tok = ov->get("token");
      if (!o_actor || !o_actor->is_string() || !ident_ok(o_actor->s) || !o_reason || !o_reason->is_string() || !ident_ok(o_reason->s) ||
          !o_exp || !o_exp->is_integer() || o_exp->n < 1 || o_exp->n > kMaxSafeInt || !o_tok || !o_tok->is_string() || !token_ok(o_tok->s))
        return tool_error("INVALID_ARGUMENT", "override needs actor_id, reason_code, expires_at_ms, token");
    }
    Snapshot snap = st.resolve_snapshot(pin);
    if (!snap.ok) return tool_error(snap.code, snap.detail);
    Stmt s(st.raw(), "SELECT state,verdict,is_confirmed,canonical_sha256,summary_text,text_body,file_path,symbol_name,kind,seq_updated FROM nodes WHERE logical_node_id=?1");
    if (!s.ok()) return tool_error("SQLITE_READ_FAILED", "node lookup failed");
    s.text(1, n->s);
    if (!s.row()) return tool_error("NODE_NOT_FOUND", "no overlay node");
    const std::string state = s.col(0);
    const std::int64_t seq_updated = sqlite3_column_int64(s.s, 9);
    if (snap.pinned && seq_updated > snap.seq) return tool_error("SNAPSHOT_NODE_ADVANCED", "node changed after pinned seq");
    EnvIn in;
    in.epoch = snap.epoch; in.seq = snap.seq;
    std::string csha = s.col(3);
    bool hex = csha.size() == 64 && std::all_of(csha.begin(), csha.end(), [](char ch) { return std::isxdigit((unsigned char)ch) && !std::isupper((unsigned char)ch); });
    in.contract_sha = sha_prefixed(hex ? csha : sha256_hex(csha));
    const bool closed = is_fail_closed_state(state);
    in.freshness = closed ? state : "FRESH";
    if (closed) {
      // overrides never apply to withdrawn contracts or states the envelope cannot represent
      if (state == "RETRACTED_NO_REPLACEMENT" || !is_envelope_state(state) || !ov || cfg.override_keys.empty())
        return tool_error("FAIL_CLOSED", "contract is in a fail-closed trust state (" + state + ")");
      OverrideExpected ex;
      ex.node_id = n->s; ex.overlay_epoch_uuid = snap.epoch; ex.reason_code = o_reason->s; ex.expires_at_ms = std::int64_t(o_exp->n);
      const std::int64_t now = cfg.now_ms();
      auto ver = verify_override_token(cfg.override_keys, o_tok->s, ex, now, cfg.max_override_ttl_ms);
      if (!ver.ok) return tool_error("FAIL_CLOSED", "override rejected: " + ver.reason);
      if (ver.actor_id != o_actor->s) return tool_error("FAIL_CLOSED", "override rejected: CLAIM_MISMATCH");
      std::string c = consume_override_nonce(st.raw(), ver.nonce, ver.key_id, ver.actor_id, n->s, ex.expires_at_ms, now);
      if (c == "REPLAY") return tool_error("REPLAY", "override nonce already consumed");
      if (c != "OK") return tool_error("AUDIT_SINK_UNAVAILABLE", "override nonce persistence failed");
      in.taint.push_back("OVERRIDE_APPLIED");
      in.headers.push_back("X-Blueprint-Override: actor=" + ver.actor_id + "; reason=" + o_reason->s + "; expires_at_ms=" + std::to_string(ex.expires_at_ms));
    }
    auto r = JsonValue::object();
    r.set("node_id", S(n->s));
    r.set("state", S(state));
    r.set("verdict", S(s.col(1)));
    r.set("is_confirmed", JsonValue::boolean(sqlite3_column_int(s.s, 2) != 0));
    r.set("file_path", S(strip_control_and_bidi(s.col(6))));
    r.set("symbol_name", S(strip_control_and_bidi(s.col(7))));
    r.set("kind", S(strip_control_and_bidi(s.col(8))));
    auto summ = scrub_literal(s.col(4), 2048);
    r.set("summary_text", S(summ.value));
    r.set("text_body", S(scrub_literal(s.col(5)).value));
    in.summary = summ.value;
    in.handle_ids.push_back(n->s);
    return envelope_result(in, std::move(r));
  }
  if (name == "bp_read_span") {
    const JsonValue* p = args.get("path");
    std::int64_t start = 1, end = 0;
    const JsonValue* e = args.get("end_line");
    if (!p || !p->is_string() || !int_arg(args, "start_line", 1, 1, INT32_MAX, start) || (e && (!e->is_integer() || e->n < double(start) || e->n > INT32_MAX)))
      return tool_error("INVALID_ARGUMENT", "path and 1-based start_line<=end_line required");
    if (e) end = std::int64_t(e->n);
    SpanResult r = read_span(cfg.repo_root, p->s, start, end);
    if (!r.ok) return tool_error(r.code, r.detail);
    return tool_result(json_stringify(r.value), r.value, false);
  }
  if (name == "bp_validate_envelope" || name == "bp_validate_profile") {
    const bool env = name == "bp_validate_envelope";
    const JsonValue* x = args.get(env ? "envelope" : "profile");
    if (!x || (!x->is_string() && !x->is_object())) return tool_error("INVALID_ARGUMENT", env ? "envelope string|object required" : "profile string|object required");
    const std::string raw = x->is_string() ? x->s : json_stringify(*x);
    auto o = JsonValue::object();
    auto errs = JsonValue::array();
    if (env) {
      auto r = validate_envelope_json(raw);
      for (auto& e : r.errors) errs.a.push_back(S(e));
      o.set("ok", JsonValue::boolean(r.ok)); o.set("errors", std::move(errs));
      o.set("prefix_bytes", N(double(r.prefix_bytes))); o.set("total_bytes", N(double(r.total_bytes)));
    } else {
      auto r = check_profile_v1_json(raw);
      for (auto& e : r.errors) errs.a.push_back(S(e));
      o.set("ok", JsonValue::boolean(r.ok)); o.set("profile_sha256", r.ok ? S(r.profile_sha256) : JsonValue::null()); o.set("errors", std::move(errs));
    }
    return tool_result(json_stringify(o), o, false);
  }
  return JsonValue::null();
}
}  // namespace

std::optional<std::string> McpServer::handle_line(std::string_view line) {
  auto out = [](const JsonValue& v) { return std::optional<std::string>(json_stringify(v)); };
  const JsonValue nullid = JsonValue::null();
  if (line.size() > kMcpMaxFrameBytes) return out(rpc_error(nullid, -32600, "request too large"));
  auto parsed = parse_json(line, /*reject_duplicate_keys=*/true);
  if (!parsed) return out(rpc_error(nullid, -32700, "parse error"));
  if (!parsed->is_object()) return out(rpc_error(nullid, -32600, "invalid request"));
  const JsonValue& req = *parsed;
  const JsonValue* jr = req.get("jsonrpc");
  const JsonValue* method = req.get("method");
  if (!jr || !jr->is_string() || jr->s != "2.0" || !method || !method->is_string()) return out(rpc_error(nullid, -32600, "invalid request"));
  const JsonValue* idv = req.get("id");
  if (idv && !(idv->is_string() || idv->is_number() || idv->type == JsonValue::Type::Null)) return out(rpc_error(nullid, -32600, "invalid request: id must be string, number or null"));
  if (idv && idv->is_string() && idv->s.size() > kMcpMaxRpcIdLength) return out(rpc_error(nullid, -32600, "invalid request: id too long"));
  if (!idv) return std::nullopt;  // notification
  const JsonValue id = (idv->is_string() || idv->is_number()) ? *idv : nullid;
  const JsonValue* params = req.get("params");
  static const JsonValue kEmpty = JsonValue::object();
  if (params && !params->is_object()) return out(rpc_error(id, -32602, "params must be an object"));
  if (!params) params = &kEmpty;
  if (has_forbidden_key(*params)) return out(rpc_error(id, -32602, "forbidden key in params"));
  const std::string& m = method->s;
  if (m == "initialize") {
    const JsonValue* pv = params->get("protocolVersion");
    std::string ver = "2025-11-25";
    if (pv && pv->is_string() && (pv->s == "2025-11-25" || pv->s == "2025-06-18")) ver = pv->s;
    auto caps = JsonValue::object();
    caps.set("tools", JsonValue::object());
    auto info = JsonValue::object();
    info.set("name", S("bp-native"));
    info.set("version", S("0.3.0"));
    auto r = JsonValue::object();
    r.set("protocolVersion", S(ver));
    r.set("capabilities", std::move(caps));
    r.set("serverInfo", std::move(info));
    return out(rpc_ok(id, std::move(r)));
  }
  if (m == "ping") return out(rpc_ok(id, JsonValue::object()));
  if (m == "tools/list") {
    auto r = JsonValue::object();
    r.set("tools", tools_);
    r.set("tools_sha256", S(tools_sha_));
    return out(rpc_ok(id, std::move(r)));
  }
  if (m == "tools/call") {
    const JsonValue* nm = params->get("name");
    if (!nm || !nm->is_string()) return out(rpc_error(id, -32602, "tools/call requires params.name"));
    const JsonValue* a = params->get("arguments");
    if (a && !a->is_object()) return out(rpc_error(id, -32602, "arguments must be an object"));
    bool known = false;
    for (auto& t : tools_.a) if (t.get("name")->s == nm->s) known = true;
    if (!known) return out(rpc_error(id, -32602, "unknown tool"));
    JsonValue res = call_tool(*this, st_, cfg_, nm->s, a ? *a : kEmpty);
    return out(rpc_ok(id, std::move(res)));
  }
  return out(rpc_error(id, -32601, "method not found"));
}

int McpServer::serve(std::FILE* in, std::FILE* out) {
  std::string frame;
  for (;;) {
    frame.clear();
    bool over = false, got = false, eof = false;
    for (;;) {
      int c = std::fgetc(in);
      if (c == EOF) { eof = true; break; }
      got = true;
      if (c == '\n') break;
      if (!over) { if (frame.size() >= kMcpMaxFrameBytes) { over = true; frame.clear(); } else frame += char(c); }
    }
    if (got) {
      std::optional<std::string> resp;
      if (over) resp = json_stringify(rpc_error(JsonValue::null(), -32600, "request too large"));
      else if (!frame.empty() && frame != "\r") {
        if (!frame.empty() && frame.back() == '\r') frame.pop_back();
        resp = handle_line(frame);
      }
      if (resp) { std::fwrite(resp->data(), 1, resp->size(), out); std::fputc('\n', out); std::fflush(out); }
    }
    if (eof) break;
  }
  return 0;
}

}  // namespace bp
