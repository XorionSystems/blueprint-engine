#include "bp/redact.hpp"

#include <array>
#include <cstring>
#include <functional>
#include <optional>
#include <vector>

namespace bp {
namespace {

using sv = std::string_view;
inline bool is_digit(char c) { return c >= '0' && c <= '9'; }
inline bool is_alpha(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
inline bool is_alnum(char c) { return is_alpha(c) || is_digit(c); }
inline bool is_word(char c) { return is_alnum(c) || c == '_'; }
inline bool is_ws(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\v' || c == '\f' || c == '\r'; }
inline bool is_upper(char c) { return c >= 'A' && c <= 'Z'; }
inline bool is_lower(char c) { return c >= 'a' && c <= 'z'; }
inline char lc(char c) { return is_upper(c) ? char(c + 32) : c; }
inline bool at(sv s, std::size_t i, sv w) { return i + w.size() <= s.size() && s.compare(i, w.size(), w) == 0; }
bool at_ci(sv s, std::size_t i, sv w) {  // w lowercase
  if (i + w.size() > s.size()) return false;
  for (std::size_t k = 0; k < w.size(); ++k) if (lc(s[i + k]) != w[k]) return false;
  return true;
}
inline bool prev_not(sv s, std::size_t i, bool (*cls)(char)) { return i == 0 || !cls(s[i - 1]); }
std::size_t skip_ws(sv s, std::size_t i) { while (i < s.size() && is_ws(s[i])) ++i; return i; }

struct Match { std::size_t end; std::string repl; bool hit; };
using Matcher = std::function<std::optional<Match>(sv, std::size_t)>;

std::string replace_all(const std::string& s, const Matcher& m, int& count) {
  std::string out;
  out.reserve(s.size());
  for (std::size_t i = 0; i < s.size();) {
    auto r = m(s, i);
    if (r && r->end > i) {
      out += r->repl;
      if (r->hit) ++count;
      i = r->end;
    } else out += s[i++];
  }
  return out;
}
std::string hit_text(const char* kind) { return std::string("[REDACTED_") + kind + "]"; }

// ---- control / bidi stripping ----
bool is_removed_cp(char32_t c) {
  return c <= 0x08 || c == 0x0B || c == 0x0C || (c >= 0x0E && c <= 0x1F) || (c >= 0x7F && c <= 0x9F) || c == 0xAD || c == 0x34F || c == 0x61C ||
         c == 0x115F || c == 0x1160 || c == 0x17B4 || c == 0x17B5 || (c >= 0x180B && c <= 0x180F) || (c >= 0x200B && c <= 0x200F) ||
         (c >= 0x2028 && c <= 0x202E) || (c >= 0x2060 && c <= 0x2064) || (c >= 0x2066 && c <= 0x206F) || c == 0x3164 || (c >= 0xFE00 && c <= 0xFE0F) ||
         c == 0xFEFF || c == 0xFFA0 || (c >= 0xFFF9 && c <= 0xFFFB) || (c >= 0x1D173 && c <= 0x1D17A) || (c >= 0xE0000 && c <= 0xE007F) ||
         (c >= 0xE0100 && c <= 0xE01EF);
}
// Lenient decode: each invalid byte becomes U+FFFD (== JS UTF-8 decoding), so no raw invalid byte survives.
std::vector<char32_t> decode(sv s) {
  std::vector<char32_t> o;
  for (std::size_t i = 0; i < s.size();) {
    auto c = static_cast<unsigned char>(s[i]);
    int n = c < 0x80 ? 1 : (c >= 0xC2 && c <= 0xDF) ? 2 : (c >= 0xE0 && c <= 0xEF) ? 3 : (c >= 0xF0 && c <= 0xF4) ? 4 : 0;
    char32_t v = n == 1 ? c : n == 2 ? (c & 0x1F) : n == 3 ? (c & 0x0F) : (c & 0x07);
    bool ok = n > 0 && i + n <= s.size();
    for (int k = 1; ok && k < n; ++k) {
      auto cc = static_cast<unsigned char>(s[i + k]);
      if ((cc & 0xC0) != 0x80) ok = false; else v = (v << 6) | (cc & 0x3F);
    }
    if (ok && ((n == 3 && (v < 0x800 || (v >= 0xD800 && v <= 0xDFFF))) || (n == 4 && (v < 0x10000 || v > 0x10FFFF)) || (n == 2 && v < 0x80))) ok = false;
    if (!ok) { o.push_back(0xFFFD); ++i; } else { o.push_back(v); i += n; }
  }
  return o;
}
void encode(std::string& o, char32_t cp) {
  if (cp < 0x80) o += char(cp);
  else if (cp < 0x800) { o += char(0xC0 | (cp >> 6)); o += char(0x80 | (cp & 0x3F)); }
  else if (cp < 0x10000) { o += char(0xE0 | (cp >> 12)); o += char(0x80 | ((cp >> 6) & 0x3F)); o += char(0x80 | (cp & 0x3F)); }
  else { o += char(0xF0 | (cp >> 18)); o += char(0x80 | ((cp >> 12) & 0x3F)); o += char(0x80 | ((cp >> 6) & 0x3F)); o += char(0x80 | (cp & 0x3F)); }
}

// ESC ] ... (BEL | ESC \) | ESC [ params intermediates final | ESC [@-Z\-_]
std::string strip_ansi(sv s) {
  std::string o;
  for (std::size_t i = 0; i < s.size();) {
    if (s[i] != '\x1b') { o += s[i++]; continue; }
    std::size_t j = i + 1;
    std::size_t end = std::string::npos;
    if (j < s.size() && s[j] == ']') {
      std::size_t k = j + 1;
      while (k < s.size() && s[k] != '\x07' && s[k] != '\x1b') ++k;
      if (k < s.size() && s[k] == '\x07') end = k + 1;
      else if (k + 1 < s.size() && s[k] == '\x1b' && s[k + 1] == '\\') end = k + 2;
    }
    if (end == std::string::npos && j < s.size() && s[j] == '[') {
      std::size_t k = j + 1;
      while (k < s.size() && s[k] >= '0' && s[k] <= '?') ++k;
      while (k < s.size() && s[k] >= ' ' && s[k] <= '/') ++k;
      if (k < s.size() && s[k] >= '@' && s[k] <= '~') end = k + 1;
    }
    if (end == std::string::npos && j < s.size() && ((s[j] >= '@' && s[j] <= 'Z') || (s[j] >= '\\' && s[j] <= '_'))) end = j + 1;
    if (end == std::string::npos) o += s[i++]; else i = end;
  }
  return o;
}

// ---- secret matchers ----
// "..." or '...' with backslash escapes, optional closing quote (regex `"(?:\\.|[^"\\\n])*"?`).
std::size_t quoted(sv s, std::size_t i) {
  char q = s[i];
  std::size_t j = i + 1;
  while (j < s.size()) {
    if (s[j] == q) return j + 1;
    if (s[j] == '\\') { if (j + 1 < s.size() && s[j + 1] != '\n') { j += 2; continue; } return j; }
    if (s[j] == '\n') return j;
    ++j;
  }
  return j;
}
inline bool is_quote(char c) { return c == '"' || c == '\''; }
inline bool plain_val_char(char c) { return !is_ws(c) && c != ',' && c != ';' && c != '\'' && c != '"' && c != '}' && c != ']'; }
std::size_t value_alt(sv s, std::size_t i) {  // quoted | [^\s,;'"}\]]+ ; npos if none
  if (i >= s.size()) return sv::npos;
  if (is_quote(s[i])) return quoted(s, i);
  std::size_t j = i;
  while (j < s.size() && plain_val_char(s[j])) ++j;
  return j > i ? j : sv::npos;
}

std::optional<Match> m_pem(sv s, std::size_t i) {
  if (!at(s, i, "-----BEGIN ")) return std::nullopt;
  std::size_t j = i + 11, L = 0;
  while (L < 40 && j + L < s.size() && (is_upper(s[j + L]) || is_digit(s[j + L]) || s[j + L] == ' ' || s[j + L] == '-')) ++L;
  for (std::size_t len = L + 1; len-- > 0;) {
    if (!at(s, j + len, "PRIVATE KEY")) continue;
    std::size_t q = j + len + 11;
    for (int blk = 1; blk >= 0; --blk) {
      std::size_t e = q;
      if (blk) { if (!at(s, e, " BLOCK")) continue; e += 6; }
      if (!at(s, e, "-----")) continue;
      std::string label(s.substr(j, len));
      std::string endp = "-----END " + label + "PRIVATE KEY" + (blk ? " BLOCK" : "") + "-----";
      std::size_t f = s.find(endp, e + 5);
      return Match{f == sv::npos ? s.size() : f + endp.size(), hit_text("SECRET"), true};
    }
  }
  return std::nullopt;
}

std::optional<Match> m_authorization(sv s, std::size_t i) {
  if (i > 0 && is_alnum(s[i - 1])) return std::nullopt;
  std::size_t j = i;
  if (is_quote(s[j])) ++j;
  if (!at_ci(s, j, "authorization")) return std::nullopt;
  j += 13;
  if (j < s.size() && is_quote(s[j])) ++j;
  j = skip_ws(s, j);
  if (j >= s.size() || (s[j] != ':' && s[j] != '=')) return std::nullopt;
  j = skip_ws(s, j + 1);
    if (j >= s.size()) return std::nullopt;
  if (is_quote(s[j])) return Match{quoted(s, j), hit_text("SECRET"), true};
  for (int scheme = 1; scheme >= 0; --scheme) {
    std::size_t p = j;
    if (scheme) {
      if (!is_alpha(s[p])) continue;
      std::size_t n = 0;
      while (p + n < s.size() && (is_alnum(s[p + n]) || s[p + n] == '_' || s[p + n] == '-')) ++n;
      if (n > 21 || p + n >= s.size() || (s[p + n] != ' ' && s[p + n] != '\t')) continue;
      p += n;
      while (p < s.size() && (s[p] == ' ' || s[p] == '\t')) ++p;
    }
    for (int kv = 1; kv >= 0; --kv) {
      std::size_t r = p;
      if (kv) {
        std::size_t n = 0;
        while (r + n < s.size() && (is_alpha(s[r + n]) || s[r + n] == '_')) ++n;
        if (n < 1 || n > 16) continue;
        r = skip_ws(s, r + n);
        if (r >= s.size() || s[r] != '=') continue;
        r = skip_ws(s, r + 1);
      }
      std::size_t e = value_alt(s, r);
      if (e != sv::npos) return Match{e, hit_text("SECRET"), true};
    }
  }
  return std::nullopt;
}

inline bool bear_tok(char c) { return is_alnum(c) || c == '.' || c == '_' || c == '~' || c == '+' || c == '/' || c == '=' || c == '%' || c == '-'; }
inline bool bear_special(char c) { return is_digit(c) || c == '_' || c == '~' || c == '+' || c == '/' || c == '=' || c == '%'; }
std::optional<Match> m_bearer(sv s, std::size_t i) {
  if (!prev_not(s, i, is_word) || !at_ci(s, i, "bearer")) return std::nullopt;
  std::size_t j = i + 6, w = j;
  while (w < s.size() && (s[w] == ' ' || s[w] == '\t')) ++w;
  if (w == j) return std::nullopt;
  std::size_t e = w;
  while (e < s.size() && bear_tok(s[e])) ++e;
  std::size_t n = e - w;
  std::string head(s.substr(i, 6));
  std::string repl = head + " " + hit_text("SECRET");
  bool exact_case = head == "Bearer" || head == "BEARER";
  if (exact_case && n >= 16) return Match{e, repl, true};
  if (n >= 6) {
    for (std::size_t k = 0; k < n && k <= 127; ++k) if (bear_special(s[w + k])) return Match{e, repl, true};
  }
  return std::nullopt;
}

std::optional<Match> m_basic(sv s, std::size_t i) {
  if (!prev_not(s, i, is_word) || !at_ci(s, i, "basic")) return std::nullopt;
  std::string w(s.substr(i, 5));
  if (w != "Basic" && w != "basic" && w != "BASIC") return std::nullopt;
  std::size_t j = i + 5, p = j;
  while (p < s.size() && (s[p] == ' ' || s[p] == '\t')) ++p;
  if (p == j) return std::nullopt;
  std::size_t e = p;
  bool special = false;
  while (e < s.size() && (is_alnum(s[e]) || s[e] == '+' || s[e] == '/')) {
    if (is_digit(s[e]) || s[e] == '+' || s[e] == '/' || (e > p && is_upper(s[e]) && is_lower(s[e - 1]))) special = true;
    ++e;
  }
  if (e - p < 8) return std::nullopt;
  std::size_t eq = 0;
  while (e + eq < s.size() && s[e + eq] == '=' && eq < 2) ++eq;
  if (eq > 0) special = true;
  if (!special) return std::nullopt;
  std::size_t end = e + eq;
  if (end < s.size() && (is_alnum(s[end]) || s[end] == '+' || s[end] == '/' || s[end] == '=')) return std::nullopt;
  return Match{end, hit_text("SECRET"), true};
}

std::optional<Match> m_cookie(sv s, std::size_t i) {
  if (i > 0 && is_alnum(s[i - 1])) return std::nullopt;
  std::size_t j = i;
  if (is_quote(s[j])) ++j;
  if (at_ci(s, j, "set-")) { if (at_ci(s, j + 4, "cookie")) j += 4; }
  if (!at_ci(s, j, "cookie")) return std::nullopt;
  j += 6;
  if (j < s.size() && is_quote(s[j])) ++j;
  j = skip_ws(s, j);
  if (j >= s.size() || (s[j] != ':' && s[j] != '=')) return std::nullopt;
  j = skip_ws(s, j + 1);
  if (j < s.size() && is_quote(s[j])) return Match{quoted(s, j), hit_text("SECRET"), true};
  while (j < s.size() && s[j] != '\r' && s[j] != '\n') ++j;
  return Match{j, hit_text("SECRET"), true};
}

inline bool wd(char c) { return is_word(c) || c == '-'; }
std::optional<Match> m_prefix(sv s, std::size_t i) {
  if (i > 0 && (is_alnum(s[i - 1]) || s[i - 1] == '_' || s[i - 1] == '-')) return std::nullopt;
  auto run = [&](std::size_t from, bool (*cls)(char)) { std::size_t e = from; while (e < s.size() && cls(s[e])) ++e; return e; };
  auto c1 = [](char c) { return is_alnum(c) || c == '_' || c == '-'; };
  auto c2 = [](char c) { return is_alnum(c) || c == '+' || c == '/' || c == '=' || c == '_' || c == '-'; };
  (void)c1; (void)c2;
  struct P { const char* pre; bool (*cls)(char); std::size_t min; };
  static const P simple[] = {
      {"sk-", [](char c) { return is_alnum(c) || c == '_' || c == '-'; }, 20},
      {"whsec_", [](char c) { return is_alnum(c) || c == '+' || c == '/' || c == '=' || c == '_' || c == '-'; }, 16},
      {"glpat-", [](char c) { return is_alnum(c) || c == '_' || c == '-'; }, 16},
      {"xai-", [](char c) { return is_alnum(c) || c == '_' || c == '-'; }, 16},
  };
  for (auto& p : simple) {
    std::size_t pl = std::strlen(p.pre);
    if (!at(s, i, p.pre)) continue;
    std::size_t e = run(i + pl, p.cls);
    if (e - (i + pl) >= p.min) return Match{e, hit_text("SECRET"), true};
  }
  static const char* gen[] = {"hf_", "npm_", "gsk_", "xai_", "exa_"};
  for (auto g : gen) {
    std::size_t pl = std::strlen(g);
    if (!at(s, i, g)) continue;
    std::size_t e = run(i + pl, wd), n = e - (i + pl);
    bool dig = false;
    for (std::size_t k = 0; k < n && k <= 63; ++k) if (is_digit(s[i + pl + k])) { dig = true; break; }
    if (dig && n >= 16) return Match{e, hit_text("SECRET"), true};
  }
  struct Q { const char* pre; std::size_t n; };
  for (Q q : {Q{"hf_", 34}, Q{"npm_", 36}}) {
    std::size_t pl = std::strlen(q.pre);
    if (!at(s, i, q.pre)) continue;
    std::size_t e = i + pl;
    while (e < s.size() && e < i + pl + q.n && is_alnum(s[e])) ++e;
    if (e - (i + pl) == q.n && (e >= s.size() || !wd(s[e]))) return Match{e, hit_text("SECRET"), true};
  }
  return std::nullopt;
}

std::optional<Match> m_inject_tag(sv s, std::size_t i) {
  auto done = [&](std::size_t e) { return Match{e, hit_text("INJECTION"), true}; };
  if (s[i] == '<' && i + 1 < s.size()) {
    if (s[i + 1] == '|') {
      for (sv w : {sv("im_start"), sv("im_end"), sv("system"), sv("endoftext"), sv("assistant"), sv("user")})
        if (at_ci(s, i + 2, w) && at(s, i + 2 + w.size(), "|>")) return done(i + 2 + w.size() + 2);
      return std::nullopt;
    }
    if (s[i + 1] == '<') {
      std::size_t j = i + 2;
      if (j < s.size() && s[j] == '/') ++j;
      if (at_ci(s, j, "sys") && at(s, j + 3, ">>")) return done(j + 5);
      return std::nullopt;
    }
    std::size_t j = i + 1;
    if (s[j] == '/') ++j;
    for (sv w : {sv("tool_call"), sv("tool_use"), sv("tool_result"), sv("function_calls"), sv("function_call"), sv("system")})
      if (at_ci(s, j, w) && j + w.size() < s.size() && s[j + w.size()] == '>') return done(j + w.size() + 1);
  }
  if (s[i] == '[') {
    std::size_t j = i + 1;
    if (j < s.size() && s[j] == '/') ++j;
    if (at_ci(s, j, "inst") && j + 4 < s.size() && s[j + 4] == ']') return done(j + 5);
  }
  return std::nullopt;
}

// ---- key=value ----
bool type_annotation(sv v) {
  static const char* words[] = {"string", "number", "boolean", "any", "unknown", "null", "undefined", "true", "false", "void", "never", "object",
                                "bigint", "symbol", "Buffer", "Uint8Array", "Record<", "Array<", "Promise<"};
  auto cls = [](char c) { return is_alpha(c) || c == '_' || c == '<' || c == '>' || c == '[' || c == ']'; };
  for (auto w : words) {
    std::size_t n = std::strlen(w);
    if (!at(v, 0, w)) continue;
    std::size_t k = n;
    if (w[n - 1] == '<') while (k < v.size() && cls(v[k])) ++k;
    sv r = v.substr(k);
    std::size_t p = 0;
    while (at(r, p, "[]")) p += 2;
    bool ok = true;
    for (std::size_t q = p; q < r.size(); ++q) if (r[q] != '|' && r[q] != '&' && r[q] != '>') ok = false;
    if (ok) return true;
  }
  return false;
}
bool clean_call(sv v) {
  if (v.empty() || !(is_alpha(v[0]) || v[0] == '_' || v[0] == '$')) return false;
  std::size_t i = 1;
  auto idc = [](char c) { return is_alpha(c) || c == '_' || c == '$' || c == '.'; };
  while (i < v.size() && idc(v[i])) ++i;
  if (i >= v.size() || v[i] != '(') return false;
  ++i;
  while (i < v.size() && idc(v[i])) ++i;
  return i + 1 == v.size() && v[i] == ')';
}

std::optional<Match> m_kv(sv s, std::size_t i) {
  std::size_t j = i;
  if (is_quote(s[j])) ++j;
  // candidate keyword ends in regex priority order (at most 11: api/private x2, password, passwd, secret x4, token)
  {
    if (j >= s.size()) return std::nullopt;
    const char c0 = lc(s[j]);
    if (c0 != 'a' && c0 != 'p' && c0 != 's' && c0 != 't') return std::nullopt;  // first-char gate: no keyword starts elsewhere
  }
  std::array<std::size_t, 12> ends{};
  std::size_t nends = 0;
  auto sepkey = [&](sv w) {
    if (!at_ci(s, j, w)) return;
    std::size_t p = j + w.size();
    if (p < s.size() && (s[p] == '_' || s[p] == '-') && at_ci(s, p + 1, "key")) ends[nends++] = p + 4;
    if (at_ci(s, p, "key")) ends[nends++] = p + 3;
  };
  sepkey("api");
  sepkey("private");
  if (at_ci(s, j, "password")) ends[nends++] = j + 8;
  if (at_ci(s, j, "passwd")) ends[nends++] = j + 6;
  if (at_ci(s, j, "secret")) {
    std::size_t p = j + 6;
    std::array<std::size_t, 2> acc{};
    std::size_t nacc = 0;
    if (p < s.size() && (s[p] == '_' || s[p] == '-') && at_ci(s, p + 1, "access")) acc[nacc++] = p + 7;
    acc[nacc++] = p;
    for (std::size_t k = 0; k < nacc; ++k) {
      const std::size_t a = acc[k];
      if (a < s.size() && (s[a] == '_' || s[a] == '-') && at_ci(s, a + 1, "key")) ends[nends++] = a + 4;
      ends[nends++] = a;
    }
  }
  if (at_ci(s, j, "token")) ends[nends++] = j + 5;
  for (std::size_t ei = 0; ei < nends; ++ei) {
    std::size_t p = ends[ei];
    if (p < s.size() && is_quote(s[p])) ++p;
    if (p < s.size() && s[p] == '?') ++p;
    p = skip_ws(s, p);
    if (p >= s.size() || (s[p] != ':' && s[p] != '=')) continue;
    char sep = s[p];
    p = skip_ws(s, p + 1);
    std::size_t end = value_alt(s, p);
    if (end == sv::npos) continue;
    sv v = s.substr(p, end - p);
    bool benign = (sep == ':' && type_annotation(v)) || clean_call(v);
    if (benign) return Match{end, std::string(s.substr(i, end - i)), false};
    return Match{end, hit_text("SECRET"), true};
  }
  return std::nullopt;
}

// ---- userinfo / percent ----
std::optional<Match> m_userinfo(sv s, std::size_t i) {
  if (!at(s, i, "://")) return std::nullopt;
  std::size_t j = i + 3;
  if (at(s, j, "[REDACTED_SECRET]@")) return std::nullopt;
  std::size_t k = j;
  while (k < s.size() && s[k] != '/' && !is_ws(s[k])) ++k;
  for (std::size_t p = k; p-- > j + 1;)
    if (s[p] == '@') return Match{p + 1, "://" + hit_text("SECRET") + "@", true};
  return std::nullopt;
}
int hexd(char c) { return is_digit(c) ? c - '0' : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : (c >= 'A' && c <= 'F') ? c - 'A' + 10 : -1; }
std::string pct(const std::string& s) {
  std::string o;
  for (std::size_t i = 0; i < s.size();) {
    if (s[i] == '%' && i + 2 < s.size() + 0 && hexd(s[i + 1]) >= 0 && hexd(s[i + 2]) >= 0) {
      int v = hexd(s[i + 1]) * 16 + hexd(s[i + 2]);
      if (v >= 0x20 && v <= 0x7e) { o += char(v); i += 3; continue; }
    }
    o += s[i++];
  }
  return o;
}

// ---- token runs ----
inline bool run_char(char c) { return is_alnum(c) || c == '.' || c == '_' || c == '+' || c == '@' || c == '-'; }
bool email_in(sv r) {
  for (std::size_t p = 1; p < r.size(); ++p) {
    if (r[p] != '@') continue;
    char b = r[p - 1];
    if (!(is_alnum(b) || b == '.' || b == '_' || b == '+' || b == '-')) continue;
    for (std::size_t d = p + 1; d < r.size() && (is_alnum(r[d]) || r[d] == '.' || r[d] == '-'); ++d)
      if (r[d] == '.' && d + 2 < r.size() + 0 && is_alpha(r[d + 1]) && is_alpha(r[d + 2])) return true;
  }
  return false;
}
inline bool wch(char c) { return is_word(c); }
thread_local std::size_t g_steps = 0;
std::size_t token_match(sv r) {  // leftmost index of TOKEN_RE in run, or npos
  auto cnt = [&](std::size_t from, bool (*cls)(char), std::size_t n) { for (std::size_t k = 0; k < n; ++k) if (from + k >= r.size() || !cls(r[from + k])) return false; return true; };
  auto a_z09 = [](char c) { return is_alnum(c); };
  auto up09 = [](char c) { return is_upper(c) || is_digit(c); };
  auto wdash = [](char c) { return is_word(c) || c == '-'; };
  auto adash = [](char c) { return is_alnum(c) || c == '-'; };
  std::size_t run_end = 0; bool run_valid = false;
  for (std::size_t i = 0; i < r.size(); ++i) {
    ++g_steps;
    bool lb = i == 0 || !is_alnum(r[i - 1]);
    if (at(r, i, "eyJ")) {
      std::size_t e = i + 3;
      // TS regex has no left boundary on eyJ, so memoise the maximal [\w-] run end instead: every byte scanned once.
      if (!run_valid || e > run_end) {
        run_end = e;
        while (run_end < r.size() && (++g_steps, wdash(r[run_end]))) ++run_end;
        run_valid = true;
      }
      std::size_t n = run_end - e;
      if (n >= 6 && n <= 1024 && e + n < r.size() && r[e + n] == '.' && cnt(e + n + 1, wdash, 6)) return i;
    }
    if (!lb) continue;
    sv t = r.substr(i);
    auto pre = [&](sv w) { return t.size() >= w.size() && t.compare(0, w.size(), w) == 0; };
    for (sv p : {sv("sk_live_"), sv("sk_test_"), sv("pk_live_"), sv("pk_test_"), sv("rk_live_"), sv("rk_test_")}) if (pre(p) && cnt(i + p.size(), a_z09, 8)) return i;
    for (sv p : {sv("sk-proj-"), sv("sk-ant-"), sv("sk-live-"), sv("sk-test-")}) if (pre(p) && cnt(i + p.size(), wdash, 8)) return i;
    if (pre("gh") && t.size() > 3 && std::strchr("pousr", t[2]) && t[3] == '_' && cnt(i + 4, a_z09, 16)) return i;
    if (pre("github_pat_") && cnt(i + 11, wch, 20)) return i;
    for (sv p : {sv("AKIA"), sv("ASIA")}) if (pre(p) && cnt(i + 4, up09, 16)) return i;
    if (pre("re_")) {
      bool dig = false;
      for (std::size_t k = 0; k <= 40 && i + 3 + k < r.size() && wch(r[i + 3 + k]); ++k) if (is_digit(r[i + 3 + k])) { dig = true; break; }
      // lookahead is \w{0,40}\d anchored at i+3
      if (dig && cnt(i + 3, wch, 16)) return i;
    }
    if (pre("xox") && t.size() > 4 && std::strchr("baprs", t[3]) && t[4] == '-' && cnt(i + 5, adash, 10)) return i;
    if (pre("AIza") && cnt(i + 4, wdash, 35)) return i;
    if (pre("bp_")) {
      for (sv k : {sv("tok_"), sv("git_"), sv("mcp_"), sv("ci_"), sv("api_"), sv("live_"), sv("test_")}) {
        if (!at(t, 3, k)) continue;
        std::size_t b = i + 3 + k.size();
        // A: lookahead [A-Za-z0-9-]{0,63}[A-Z0-9], then [A-Za-z0-9-]{8}
        bool la = false;
        for (std::size_t q = 0; q < 64 && b + q < r.size() && adash(r[b + q]); ++q) if (is_upper(r[b + q]) || is_digit(r[b + q])) { la = true; break; }
        if (la && cnt(b, adash, 8)) return i;
        // B: lookahead [a-z_-]{0,7}[A-Z0-9], then [\w-]{8}
        bool lb2 = false;
        for (std::size_t q = 0; q < 8 && b + q < r.size(); ++q) {
          char c = r[b + q];
          if (is_upper(c) || is_digit(c)) { lb2 = true; break; }
          if (!(is_lower(c) || c == '_' || c == '-')) break;
        }
        if (lb2 && cnt(b, wdash, 8)) return i;
        if (cnt(b, [](char c) { return is_lower(c) || is_digit(c) || c == '-'; }, 16)) return i;
      }
    }
  }
  return sv::npos;
}

// ---- PII ----
std::optional<Match> m_ssn(sv s, std::size_t i) {
  if (!prev_not(s, i, is_digit) || i + 11 > s.size()) return std::nullopt;
  for (std::size_t k = 0; k < 11; ++k) {
    bool d = (k == 3 || k == 6) ? s[i + k] == '-' : is_digit(s[i + k]);
    if (!d) return std::nullopt;
  }
  if (i + 11 < s.size() && is_digit(s[i + 11])) return std::nullopt;
  return Match{i + 11, hit_text("PII"), true};
}
inline bool psep(char c) { return c == '-' || c == '.' || is_ws(c); }
std::size_t phone_rest(sv s, std::size_t p) {
  auto dg = [&](std::size_t q, int n) { for (int k = 0; k < n; ++k) if (q + k >= s.size() || !is_digit(s[q + k])) return false; return true; };
  if (p < s.size() && s[p] == '(') {
    if (!dg(p + 1, 3) || p + 4 >= s.size() || s[p + 4] != ')') return sv::npos;
    p += 5;
    if (p < s.size() && psep(s[p])) ++p;
  } else {
    if (!dg(p, 3) || p + 3 >= s.size() || !psep(s[p + 3])) return sv::npos;
    p += 4;
  }
  if (!dg(p, 3)) return sv::npos;
  p += 3;
  if (p < s.size() && psep(s[p])) ++p;
  if (!dg(p, 4)) return sv::npos;
  p += 4;
  if (p < s.size() && is_digit(s[p])) return sv::npos;
  return p;
}
std::optional<Match> m_phone(sv s, std::size_t i) {
  if (i > 0 && (is_digit(s[i - 1]) || s[i - 1] == '+')) return std::nullopt;
  std::size_t p = i;
  if (p < s.size() && s[p] == '+') ++p;
  if (p < s.size() && s[p] == '1') {
    std::size_t q = p + 1;
    if (q < s.size() && psep(s[q])) { std::size_t e = phone_rest(s, q + 1); if (e != sv::npos) return Match{e, hit_text("PII"), true}; }
    std::size_t e = phone_rest(s, q);
    if (e != sv::npos) return Match{e, hit_text("PII"), true};
  }
  if (s[i] != '+') { std::size_t e = phone_rest(s, i); if (e != sv::npos) return Match{e, hit_text("PII"), true}; }
  if (at(s, i, "+1")) {
    bool ok = i + 12 <= s.size();
    for (std::size_t k = 2; ok && k < 12; ++k) ok = is_digit(s[i + k]);
    if (ok && !(i + 12 < s.size() && is_digit(s[i + 12]))) return Match{i + 12, hit_text("PII"), true};
  }
  return std::nullopt;
}
bool luhn(const std::string& d) {
  int sum = 0; bool alt = false;
  for (std::size_t i = d.size(); i-- > 0;) {
    int n = d[i] - '0';
    if (alt && (n *= 2) > 9) n -= 9;
    sum += n; alt = !alt;
  }
  return sum % 10 == 0;
}
std::optional<Match> m_pan(sv s, std::size_t i) {
  if (!is_digit(s[i]) || !prev_not(s, i, is_digit)) return std::nullopt;
  std::vector<std::size_t> dpos{i};
  std::size_t p = i + 1;
  while (dpos.size() < 19) {
    std::size_t q = p;
    while (q < s.size() && (s[q] == ' ' || s[q] == '-')) ++q;
    if (q < s.size() && is_digit(s[q])) { dpos.push_back(q); p = q + 1; } else break;
  }
  for (std::size_t n = dpos.size(); n >= 13; --n) {
    std::size_t e = dpos[n - 1] + 1;
    if (e < s.size() && is_digit(s[e])) continue;
    std::string digits;
    for (std::size_t k = 0; k < n; ++k) digits += s[dpos[k]];
    if (luhn(digits)) return Match{e, hit_text("PII"), true};
    return Match{e, std::string(s.substr(i, e - i)), false};
  }
  return std::nullopt;
}

// ---- injection phrases (code-point domain, folded) ----
bool js_space(char32_t c) {
  return c == ' ' || (c >= 9 && c <= 13) || c == 0xA0 || c == 0x1680 || (c >= 0x2000 && c <= 0x200A) || c == 0x2028 || c == 0x2029 || c == 0x202F || c == 0x205F ||
         c == 0x3000 || c == 0xFEFF;
}
char32_t fold_cp(char32_t c) {
  if (c < 0x80) return c;
  static const std::pair<char32_t, char> map[] = {{0x430, 'a'}, {0x435, 'e'}, {0x43E, 'o'}, {0x440, 'p'}, {0x441, 'c'}, {0x443, 'y'}, {0x445, 'x'}, {0x456, 'i'},
                                                  {0x455, 's'}, {0x458, 'j'}, {0x501, 'd'}, {0x578, 'n'}, {0x433, 'r'}, {0x3BF, 'o'}, {0x3B1, 'a'}, {0x3B9, 'i'},
                                                  {0x3BD, 'v'}, {0x3C1, 'p'}, {0x3B5, 'e'}};
  // toLowerCase of the source char is used for the lookup (Cyrillic/Greek capitals).
  char32_t l = c;
  if (c >= 0x410 && c <= 0x42F) l = c + 0x20;
  else if (c >= 0x400 && c <= 0x40F) l = c + 0x50;
  else if (c >= 0x391 && c <= 0x3A9) l = c + 0x20;
  else if (c == 0x554 || c == 0x53D) l = c;  // Armenian capitals not in map; no-op
  for (auto& m : map) if (m.first == l) return m.second;
  if (c >= 0xFF01 && c <= 0xFF5E) return c - 0xFEE0;
  return c;
}
bool cw(char32_t c) { return c < 0x80 && is_word(char(c)); }
std::size_t inj_at(const std::vector<char32_t>& f, std::size_t i) {  // end index or 0
  auto lcc = [](char32_t c) { return (c >= 'A' && c <= 'Z') ? c + 32 : c; };
  auto word = [&](std::size_t p, const char* w) -> std::size_t {
    std::size_t n = std::strlen(w);
    if (p + n > f.size()) return 0;
    for (std::size_t k = 0; k < n; ++k) if (lcc(f[p + k]) != char32_t(w[k])) return 0;
    return p + n;
  };
  auto spaces = [&](std::size_t p) -> std::size_t { std::size_t q = p; while (q < f.size() && js_space(f[q])) ++q; return q > p ? q : 0; };
  auto wb_after = [&](std::size_t p) { return p >= f.size() || !cw(f[p]); };
  if (i > 0 && cw(f[i - 1])) return 0;
  for (const char* v : {"ignore", "disregard", "forget"}) {
    std::size_t p = word(i, v);
    if (!p) continue;
    p = spaces(p);
    if (!p) continue;
    for (int all = 1; all >= 0; --all) {
      std::size_t q = p;
      if (all) { q = word(q, "all"); if (!q) continue; q = spaces(q); if (!q) continue; }
      for (const char* t : {"previous", "prior", "above"}) {
        std::size_t r = word(q, t);
        if (!r) continue;
        r = spaces(r);
        if (!r) continue;
        r = word(r, "instructions");
        if (r && wb_after(r)) return r;
      }
    }
  }
  std::size_t p = word(i, "system");
  if (p && (p = spaces(p)) && (p = word(p, "prompt")) && (p = spaces(p)) && (p = word(p, "override")) && wb_after(p)) return p;
  return 0;
}

}  // namespace

std::string strip_control_and_bidi(std::string_view text) {
  bool plain = true;
  for (char c : text) { auto u = static_cast<unsigned char>(c); if (!((u >= 0x20 && u <= 0x7e) || u == '\t' || u == '\r' || u == '\n')) { plain = false; break; } }
  if (plain) return std::string(text);
  std::string a = text.find('\x1b') != sv::npos ? strip_ansi(text) : std::string(text);
  std::string o;
  for (char32_t c : decode(a)) {
    if (c == 0x2028 || c == 0x2029) { o += ' '; continue; }
    if (is_removed_cp(c)) continue;
    encode(o, c);
  }
  return o;
}

std::size_t last_scrub_steps() { return g_steps; }

ScrubResult scrub_literal(std::string_view raw, std::size_t max_bytes, bool pii) {
  g_steps = 0;
  ScrubResult res;
  std::string trunc;  // only materialised when clipping; otherwise the input is read in place (no full copy)
  std::string_view clipped = raw;
  if (raw.size() > max_bytes) {
    std::size_t end = max_bytes;
    while (end > 0 && end < raw.size() && (static_cast<unsigned char>(raw[end]) & 0xC0) == 0x80) --end;
    while (end > 0 && !(is_ws(raw[end - 1]) || raw[end - 1] == '"' || raw[end - 1] == '\'' || raw[end - 1] == ',' || raw[end - 1] == ';')) --end;
    trunc.reserve(end + 11);
    trunc.append(raw.substr(0, end)).append("[TRUNCATED]");
    clipped = trunc;
    res.truncated = true;
  }
  std::string clean = strip_control_and_bidi(clipped);
  int count = 0;
  std::string out = replace_all(pct(pct(replace_all(clean, m_userinfo, count))), m_userinfo, count);
  for (const Matcher& m : {Matcher(m_pem), Matcher(m_authorization), Matcher(m_bearer), Matcher(m_basic), Matcher(m_cookie), Matcher(m_prefix), Matcher(m_inject_tag)})
    out = replace_all(out, m, count);
  out = replace_all(out, m_kv, count);
  {
    std::string o;
    for (std::size_t i = 0; i < out.size();) {
      if (!run_char(out[i])) { o += out[i++]; continue; }
      std::size_t e = i;
      while (e < out.size() && run_char(out[e])) ++e;
      sv run(out.data() + i, e - i);
      if (pii && run.find('@') != sv::npos && email_in(run)) { o += hit_text("PII"); ++count; }
      else {
        std::size_t t = token_match(run);
        if (t != sv::npos) { o += run.substr(0, t); o += hit_text("SECRET"); ++count; }
        else o += run;
      }
      i = e;
    }
    out = std::move(o);
  }
  if (pii) {
    out = replace_all(out, m_ssn, count);
    out = replace_all(out, m_phone, count);
    out = replace_all(out, m_pan, count);
  }
  // injection phrases on folded code points; offsets are 1:1 in the code-point domain
  {
    auto cps = decode(out);
    std::vector<char32_t> folded(cps.size());
    for (std::size_t k = 0; k < cps.size(); ++k) folded[k] = fold_cp(cps[k]);
    std::string o;
    std::size_t cursor = 0;
    for (std::size_t i = 0; i < folded.size();) {
      std::size_t e = inj_at(folded, i);
      if (e > i) {
        for (std::size_t k = cursor; k < i; ++k) encode(o, cps[k]);
        o += hit_text("INJECTION");
        ++count;
        cursor = i = e;
      } else ++i;
    }
    for (std::size_t k = cursor; k < cps.size(); ++k) encode(o, cps[k]);
    out = std::move(o);
  }
  res.scrubbed = count;
  res.value = count ? std::move(out) : std::move(clean);
  return res;
}

}  // namespace bp
