#include "bp/canonical.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <unordered_map>

namespace bp {
namespace {

constexpr std::uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be,
    0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa,
    0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85,
    0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f,
    0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
inline std::uint32_t rotr(std::uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

void sha_block(std::uint32_t h[8], const std::uint8_t* p) {
  std::uint32_t w[64];
  for (int i = 0; i < 16; ++i)
    w[i] = (std::uint32_t(p[4 * i]) << 24) | (std::uint32_t(p[4 * i + 1]) << 16) | (std::uint32_t(p[4 * i + 2]) << 8) | p[4 * i + 3];
  for (int i = 16; i < 64; ++i) {
    std::uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
    std::uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  std::uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
  for (int i = 0; i < 64; ++i) {
    std::uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25), ch = (e & f) ^ (~e & g);
    std::uint32_t t1 = hh + S1 + ch + K[i] + w[i];
    std::uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22), mj = (a & b) ^ (a & c) ^ (b & c);
    std::uint32_t t2 = S0 + mj;
    hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
  }
  h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

std::string to_hex(const std::uint8_t* p, std::size_t n) {
  static const char* d = "0123456789abcdef";
  std::string o;
  o.reserve(n * 2);
  for (std::size_t i = 0; i < n; ++i) { o += d[p[i] >> 4]; o += d[p[i] & 15]; }
  return o;
}

// ---- strict UTF-8 ----
// Decodes one scalar at s[i]; returns length or 0 if invalid (overlong, surrogate, > U+10FFFF, truncated).
int utf8_len(std::string_view s, std::size_t i, char32_t* cp) {
  auto c = static_cast<unsigned char>(s[i]);
  if (c < 0x80) { *cp = c; return 1; }
  int n; char32_t v; char32_t min;
  if (c >= 0xC2 && c <= 0xDF) { n = 2; v = c & 0x1F; min = 0x80; }
  else if (c >= 0xE0 && c <= 0xEF) { n = 3; v = c & 0x0F; min = 0x800; }
  else if (c >= 0xF0 && c <= 0xF4) { n = 4; v = c & 0x07; min = 0x10000; }
  else return 0;
  if (i + n > s.size()) return 0;
  for (int k = 1; k < n; ++k) {
    auto cc = static_cast<unsigned char>(s[i + k]);
    if ((cc & 0xC0) != 0x80) return 0;
    v = (v << 6) | (cc & 0x3F);
  }
  if (v < min || v > 0x10FFFF || (v >= 0xD800 && v <= 0xDFFF)) return 0;
  *cp = v;
  return n;
}

void append_utf8(std::string& o, char32_t cp) {
  if (cp < 0x80) o += char(cp);
  else if (cp < 0x800) { o += char(0xC0 | (cp >> 6)); o += char(0x80 | (cp & 0x3F)); }
  else if (cp < 0x10000) { o += char(0xE0 | (cp >> 12)); o += char(0x80 | ((cp >> 6) & 0x3F)); o += char(0x80 | (cp & 0x3F)); }
  else { o += char(0xF0 | (cp >> 18)); o += char(0x80 | ((cp >> 12) & 0x3F)); o += char(0x80 | ((cp >> 6) & 0x3F)); o += char(0x80 | (cp & 0x3F)); }
}

std::u16string to_u16(std::string_view s) {
  std::u16string o;
  for (std::size_t i = 0; i < s.size();) {
    char32_t cp;
    int n = utf8_len(s, i, &cp);
    if (n == 0) { o += char16_t(0xFFFD); ++i; continue; }
    i += n;
    if (cp >= 0x10000) { cp -= 0x10000; o += char16_t(0xD800 + (cp >> 10)); o += char16_t(0xDC00 + (cp & 0x3FF)); }
    else o += char16_t(cp);
  }
  return o;
}

// ---- parser ----
struct ParseError { std::string msg; };
constexpr int kMaxDepth = 128;

struct Parser {
  std::string_view s;
  std::size_t i = 0;
  bool reject_dup = false;

  [[noreturn]] void fail(const char* m) { throw ParseError{m}; }
  void ws() { while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) ++i; }
  bool lit(const char* w) {
    std::size_t n = std::strlen(w);
    if (s.compare(i, n, w) != 0) return false;
    i += n;
    return true;
  }
  static int hexv(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }
  unsigned hex4() {
    if (i + 4 > s.size()) fail("BAD_ESCAPE");
    unsigned v = 0;
    for (int k = 0; k < 4; ++k) { int h = hexv(s[i + k]); if (h < 0) fail("BAD_ESCAPE"); v = v * 16 + h; }
    i += 4;
    return v;
  }
  std::string str() {
    ++i;  // opening quote
    std::string o;
    for (;;) {
      if (i >= s.size()) fail("UNTERMINATED_STRING");
      auto c = static_cast<unsigned char>(s[i]);
      if (c == '"') { ++i; return o; }
      if (c < 0x20) fail("CONTROL_CHAR_IN_STRING");
      if (c != '\\') { o += char(c); ++i; continue; }
      if (++i >= s.size()) fail("BAD_ESCAPE");
      char e = s[i++];
      switch (e) {
        case '"': o += '"'; break; case '\\': o += '\\'; break; case '/': o += '/'; break;
        case 'b': o += '\b'; break; case 'f': o += '\f'; break; case 'n': o += '\n'; break;
        case 'r': o += '\r'; break; case 't': o += '\t'; break;
        case 'u': {
          unsigned u = hex4();
          if (u >= 0xDC00 && u <= 0xDFFF) fail("LONE_SURROGATE");
          if (u >= 0xD800 && u <= 0xDBFF) {
            if (!lit("\\u")) fail("LONE_SURROGATE");
            unsigned lo = hex4();
            if (lo < 0xDC00 || lo > 0xDFFF) fail("LONE_SURROGATE");
            u = 0x10000 + ((u - 0xD800) << 10) + (lo - 0xDC00);
          }
          append_utf8(o, u);
          break;
        }
        default: fail("BAD_ESCAPE");
      }
    }
  }
  JsonValue num() {
    std::size_t st = i;
    if (s[i] == '-') ++i;
    if (i >= s.size()) fail("BAD_NUMBER");
    if (s[i] == '0') ++i;
    else if (s[i] >= '1' && s[i] <= '9') { while (i < s.size() && s[i] >= '0' && s[i] <= '9') ++i; }
    else fail("BAD_NUMBER");
    if (i < s.size() && s[i] == '.') {
      ++i;
      if (i >= s.size() || s[i] < '0' || s[i] > '9') fail("BAD_NUMBER");
      while (i < s.size() && s[i] >= '0' && s[i] <= '9') ++i;
    }
    if (i < s.size() && (s[i] == 'e' || s[i] == 'E')) {
      ++i;
      if (i < s.size() && (s[i] == '+' || s[i] == '-')) ++i;
      if (i >= s.size() || s[i] < '0' || s[i] > '9') fail("BAD_NUMBER");
      while (i < s.size() && s[i] >= '0' && s[i] <= '9') ++i;
    }
    // Locale-independent. overflow (result_out_of_range) -> +-inf, underflow -> 0/denormal (== JS)
    const char* b = s.data() + st;
    const char* e = s.data() + i;
    double val = 0;
    auto r = std::from_chars(b, e, val);
    if (r.ptr != e) fail("BAD_NUMBER");
    if (r.ec == std::errc::result_out_of_range) {
      bool neg = *b == '-';
      // distinguish overflow (huge exponent/magnitude) from underflow: decide by decimal exponent
      constexpr long long kExpSat = 1000000000LL;  // >> max input size (16 MiB): digit counts can never reach it
      long long ex = 0; std::size_t k = st; bool seen_nz = false; long long intd = 0, lead0 = 0; bool in_frac = false;
      for (; k < i && s[k] != 'e' && s[k] != 'E'; ++k) {
        char ch = s[k];
        if (ch == '.') { in_frac = true; continue; }
        if (ch < '0' || ch > '9') continue;
        if (ch != '0') seen_nz = true;
        if (!in_frac) { if (seen_nz) ++intd; }
        else if (!seen_nz) ++lead0;
      }
      bool en = false;
      if (k < i) {
        std::size_t q = k + 1;
        if (s[q] == '+') {
          ++q;
        } else if (s[q] == '-') {
          en = true;
          ++q;
        }
        for (; q < i && ex < kExpSat; ++q) {
          ex = ex * 10 + (s[q] - '0');
        }
        if (en) ex = -ex;
      }
      if (seen_nz && (ex >= kExpSat || ex <= -kExpSat)) {
        // saturated exponent: decide overflow vs underflow from exponent sign alone
        val = en ? (neg ? -0.0 : 0.0) : (neg ? -HUGE_VAL : HUGE_VAL);
        return JsonValue::number(val);
      }
      long long mag = seen_nz ? (intd > 0 ? intd + ex : -lead0 + ex) : 0;
      if (!seen_nz) val = neg ? -0.0 : 0.0;
      else if (mag > 0) val = neg ? -HUGE_VAL : HUGE_VAL;
      else val = neg ? -0.0 : 0.0;
    } else if (r.ec != std::errc()) fail("BAD_NUMBER");
    return JsonValue::number(val);
  }
  JsonValue val(int depth) {
    if (depth > kMaxDepth) fail("MAX_DEPTH");
    ws();
    if (i >= s.size()) fail("UNEXPECTED_END");
    char c = s[i];
    if (c == '{') {
      ++i;
      JsonValue o = JsonValue::object();
      std::unordered_map<std::string, std::size_t> idx;
      ws();
      if (i < s.size() && s[i] == '}') { ++i; return o; }
      for (;;) {
        ws();
        if (i >= s.size() || s[i] != '"') fail("EXPECTED_KEY");
        std::string k = str();
        ws();
        if (i >= s.size() || s[i] != ':') fail("EXPECTED_COLON");
        ++i;
        JsonValue v = val(depth + 1);
        auto it = idx.find(k);
        if (it != idx.end()) { if (reject_dup) fail("DUPLICATE_KEY"); o.a[it->second] = std::move(v); }
        else { idx.emplace(k, o.a.size()); o.keys.push_back(std::move(k)); o.a.push_back(std::move(v)); }
        ws();
        if (i < s.size() && s[i] == ',') { ++i; continue; }
        if (i < s.size() && s[i] == '}') { ++i; return o; }
        fail("EXPECTED_COMMA_OR_END");
      }
    }
    if (c == '[') {
      ++i;
      JsonValue o = JsonValue::array();
      ws();
      if (i < s.size() && s[i] == ']') { ++i; return o; }
      for (;;) {
        o.a.push_back(val(depth + 1));
        ws();
        if (i < s.size() && s[i] == ',') { ++i; continue; }
        if (i < s.size() && s[i] == ']') { ++i; return o; }
        fail("EXPECTED_COMMA_OR_END");
      }
    }
    if (c == '"') return JsonValue::string(str());
    if (lit("true")) return JsonValue::boolean(true);
    if (lit("false")) return JsonValue::boolean(false);
    if (lit("null")) return JsonValue::null();
    if (c == '-' || (c >= '0' && c <= '9')) return num();
    fail("UNEXPECTED_TOKEN");
  }
};

bool is_array_index(const std::string& k) {
  if (k.empty() || k.size() > 10) return false;
  if (k.size() > 1 && k[0] == '0') return false;
  unsigned long long v = 0;
  for (char c : k) { if (c < '0' || c > '9') return false; v = v * 10 + (c - '0'); }
  return v < 4294967295ULL;
}

// ok=false -> err set. sorted=true => JCS (UTF-16 key order); false => JSON.stringify order.
bool emit(const JsonValue& v, bool sorted, std::string& out, std::string& err) {
  switch (v.type) {
    case JsonValue::Type::Null: out += "null"; return true;
    case JsonValue::Type::Bool: out += v.b ? "true" : "false"; return true;
    case JsonValue::Type::Number:
      if (!std::isfinite(v.n)) {
        if (sorted) { err = "NON_FINITE_JCS_NUMBER"; return false; }
        out += "null";
        return true;
      }
      out += format_number(v.n);
      return true;
    case JsonValue::Type::String: out += json_quote(v.s); return true;
    case JsonValue::Type::Array: {
      out += '[';
      for (std::size_t k = 0; k < v.a.size(); ++k) {
        if (k) out += ',';
        if (!emit(v.a[k], sorted, out, err)) return false;
      }
      out += ']';
      return true;
    }
    case JsonValue::Type::Object: {
      std::vector<std::size_t> order;
      if (sorted) {
        std::vector<std::pair<std::u16string, std::size_t>> t;
        t.reserve(v.keys.size());
        for (std::size_t k = 0; k < v.keys.size(); ++k) t.emplace_back(to_u16(v.keys[k]), k);
        std::sort(t.begin(), t.end(), [](const auto& x, const auto& y) { return x.first < y.first; });
        for (auto& p : t) order.push_back(p.second);
      } else order = v.js_key_order();
      out += '{';
      bool first = true;
      for (std::size_t k : order) {
        if (!first) out += ',';
        first = false;
        out += json_quote(v.keys[k]);
        out += ':';
        if (!emit(v.a[k], sorted, out, err)) return false;
      }
      out += '}';
      return true;
    }
  }
  return true;
}

}  // namespace

std::array<std::uint8_t, 32> sha256(std::string_view data) {
  std::uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
  const auto* p = reinterpret_cast<const std::uint8_t*>(data.data());
  std::size_t full = data.size() / 64, rem = data.size() % 64;
  for (std::size_t i = 0; i < full; ++i) sha_block(h, p + 64 * i);
  std::uint8_t tail[128] = {};
  if (rem) std::memcpy(tail, p + 64 * full, rem);
  tail[rem] = 0x80;
  std::size_t tl = rem < 56 ? 64 : 128;
  std::uint64_t bits = std::uint64_t(data.size()) * 8;
  for (int i = 0; i < 8; ++i) tail[tl - 1 - i] = std::uint8_t(bits >> (8 * i));
  sha_block(h, tail);
  if (tl == 128) sha_block(h, tail + 64);
  std::array<std::uint8_t, 32> o{};
  for (int i = 0; i < 8; ++i) for (int k = 0; k < 4; ++k) o[4 * i + k] = std::uint8_t(h[i] >> (24 - 8 * k));
  return o;
}

std::string sha256_hex(std::string_view data) { auto d = sha256(data); return to_hex(d.data(), d.size()); }

static void secure_zero(void* p, std::size_t n) {
  volatile unsigned char* v = static_cast<volatile unsigned char*>(p);
  for (std::size_t i = 0; i < n; ++i) v[i] = 0;
}

std::string hmac_sha256_hex(std::string_view key, std::string_view msg) {
  std::array<std::uint8_t, 64> k{};
  if (key.size() > 64) { auto d = sha256(key); std::memcpy(k.data(), d.data(), 32); }
  else if (!key.empty()) std::memcpy(k.data(), key.data(), key.size());
  std::string ipad(64, 0), opad(64, 0);
  for (int i = 0; i < 64; ++i) { ipad[i] = char(k[i] ^ 0x36); opad[i] = char(k[i] ^ 0x5c); }
  auto inner = sha256(ipad + std::string(msg));
  std::string out = sha256_hex(opad + std::string(reinterpret_cast<const char*>(inner.data()), 32));
  secure_zero(k.data(), k.size());
  secure_zero(ipad.data(), ipad.size());
  secure_zero(opad.data(), opad.size());
  secure_zero(inner.data(), inner.size());
  return out;
}

bool constant_time_eq(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) return false;
  volatile unsigned char diff = 0;
  volatile const unsigned char* pa = reinterpret_cast<volatile const unsigned char*>(a.data());
  volatile const unsigned char* pb = reinterpret_cast<volatile const unsigned char*>(b.data());
  for (std::size_t i = 0; i < a.size(); ++i) diff = static_cast<unsigned char>(diff | (pa[i] ^ pb[i]));
  return diff == 0;
}

bool is_valid_utf8(std::string_view s) {
  for (std::size_t i = 0; i < s.size();) {
    if (static_cast<unsigned char>(s[i]) < 0x80) { ++i; continue; }
    char32_t cp;
    int n = utf8_len(s, i, &cp);
    if (n == 0) return false;
    i += n;
  }
  return true;
}

int cmp_utf16_code_unit(std::string_view a, std::string_view b) {
  auto x = to_u16(a), y = to_u16(b);
  return x < y ? -1 : y < x ? 1 : 0;
}

bool JsonValue::is_integer() const { return type == Type::Number && std::isfinite(n) && std::floor(n) == n; }
const JsonValue* JsonValue::get(std::string_view key) const {
  for (std::size_t i = 0; i < keys.size(); ++i) if (keys[i] == key) return &a[i];
  return nullptr;
}
JsonValue* JsonValue::get(std::string_view key) {
  for (std::size_t i = 0; i < keys.size(); ++i) if (keys[i] == key) return &a[i];
  return nullptr;
}
void JsonValue::set(std::string key, JsonValue v) {
  if (auto* p = get(key)) { *p = std::move(v); return; }
  keys.push_back(std::move(key));
  a.push_back(std::move(v));
}
std::vector<std::size_t> JsonValue::js_key_order() const {
  std::vector<std::pair<unsigned long long, std::size_t>> idx;
  std::vector<std::size_t> rest;
  for (std::size_t k = 0; k < keys.size(); ++k) {
    if (is_array_index(keys[k])) idx.emplace_back(std::strtoull(keys[k].c_str(), nullptr, 10), k);
    else rest.push_back(k);
  }
  std::sort(idx.begin(), idx.end());
  std::vector<std::size_t> o;
  for (auto& p : idx) o.push_back(p.second);
  o.insert(o.end(), rest.begin(), rest.end());
  return o;
}

std::expected<JsonValue, std::string> parse_json(std::string_view raw, bool reject_duplicate_keys) {
  if (!is_valid_utf8(raw)) return std::unexpected(std::string("INVALID_UTF8"));
  try {
    Parser p{raw, 0, reject_duplicate_keys};
    JsonValue v = p.val(0);
    p.ws();
    if (p.i != raw.size()) return std::unexpected(std::string("TRAILING_GARBAGE"));
    return v;
  } catch (const ParseError& e) {
    return std::unexpected(e.msg);
  }
}

std::string format_number(double v) {
  if (v == 0) return "0";
  char buf[64];
  auto r = std::to_chars(buf, buf + sizeof buf, std::fabs(v), std::chars_format::scientific);
  std::string s(buf, r.ptr);
  std::size_t ep = s.find('e');
  int e = std::atoi(s.c_str() + ep + 1);
  std::string digits;
  for (std::size_t i = 0; i < ep; ++i) if (s[i] != '.') digits += s[i];
  int k = int(digits.size()), n = e + 1;
  std::string o;
  if (v < 0) o += '-';
  if (k <= n && n <= 21) { o += digits; o.append(n - k, '0'); }
  else if (0 < n && n <= 21) { o += digits.substr(0, n); o += '.'; o += digits.substr(n); }
  else if (-6 < n && n <= 0) { o += "0."; o.append(-n, '0'); o += digits; }
  else {
    o += digits[0];
    if (k > 1) { o += '.'; o += digits.substr(1); }
    o += 'e';
    o += (n - 1 >= 0 ? '+' : '-');
    o += std::to_string(std::abs(n - 1));
  }
  return o;
}

std::string json_quote(std::string_view s) {
  static const char* hx = "0123456789abcdef";
  std::string o = "\"";
  for (char ch : s) {
    auto c = static_cast<unsigned char>(ch);
    switch (c) {
      case '"': o += "\\\""; break; case '\\': o += "\\\\"; break; case '\b': o += "\\b"; break;
      case '\f': o += "\\f"; break; case '\n': o += "\\n"; break; case '\r': o += "\\r"; break; case '\t': o += "\\t"; break;
      default:
        if (c < 0x20) { o += "\\u00"; o += hx[c >> 4]; o += hx[c & 15]; }
        else o += ch;
    }
  }
  o += '"';
  return o;
}

std::expected<std::string, std::string> canonical_json(const JsonValue& v) {
  std::string out, err;
  if (!emit(v, true, out, err)) return std::unexpected(err);
  return out;
}

std::string json_stringify(const JsonValue& v) {
  std::string out, err;
  emit(v, false, out, err);
  return out;
}

}  // namespace bp
