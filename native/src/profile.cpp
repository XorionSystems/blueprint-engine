// bp-profile/1.0 strict validator + resolver (port of packages/shared/src/profile.ts, file-layer only).
#include <cmath>
#include <algorithm>
#include <stdexcept>

#include "bp/envelope.hpp"

namespace bp {
namespace {

struct Bad : std::runtime_error { using std::runtime_error::runtime_error; };
using J = JsonValue;

std::size_t utf16_len(const std::string& s) {
  std::size_t n = 0;
  for (unsigned char c : s) { if ((c & 0xC0) != 0x80) n += (c >= 0xF0) ? 2 : 1; }
  return n;
}
std::string slice16(const std::string& s, std::size_t max) {
  std::string o;
  std::size_t units = 0;
  for (std::size_t i = 0; i < s.size();) {
    unsigned char c = s[i];
    std::size_t n = c < 0x80 ? 1 : c < 0xE0 ? 2 : c < 0xF0 ? 3 : 4, u = n == 4 ? 2 : 1;
    if (units + u > max) break;
    o.append(s, i, n);
    units += u;
    i += n;
  }
  return o;
}

void validate(const J& v, const J& s, const std::string& path) {
  auto bad = [&](const std::string& m) { throw Bad("PROFILE_INVALID: " + (path.empty() ? std::string("$") : path) + " " + m); };
  if (const J* c = s.get("const")) if (!(v.type == c->type && v.s == c->s && v.n == c->n && v.b == c->b)) bad("must be " + c->s);
  if (const J* e = s.get("enum")) {
    bool in = false;
    std::string list;
    for (auto& x : e->a) { if (v.is_string() && v.s == x.s) in = true; list += (list.empty() ? "" : "|") + x.s; }
    if (!in) bad("must be one of " + list);
  }
  const J* tn = s.get("type");
  std::string t = tn ? tn->s : "";
  if (t == "integer" && !v.is_integer()) bad("must be an integer");
  if (t == "number" && !(v.is_number() && std::isfinite(v.n))) bad("must be a number");
  if (t == "string" && !v.is_string()) bad("must be a string");
  if (t == "boolean" && v.type != J::Type::Bool) bad("must be a boolean");
  if ((t == "integer" || t == "number") && v.is_number()) {
    if (const J* m = s.get("minimum")) if (v.n < m->n) bad("< " + format_number(m->n));
    if (const J* m = s.get("maximum")) if (v.n > m->n) bad("> " + format_number(m->n));
  }
  if (v.is_string()) if (const J* m = s.get("maxLength")) if (double(utf16_len(v.s)) > m->n) bad("too long");
  if (t == "array") {
    if (!v.is_array()) return bad("must be an array");
    const J* items = s.get("items");
    for (std::size_t i = 0; i < v.a.size(); ++i) validate(v.a[i], *items, path + "[" + std::to_string(i) + "]");
  }
  if (t == "object") {
    if (!v.is_object()) return bad("must be an object");
    const J* props = s.get("properties");
    for (std::size_t i : v.js_key_order()) {
      const std::string& k = v.keys[i];
      const J* ps = props ? props->get(k) : nullptr;
      if (k == "__proto__" || !ps) bad("unknown key \"" + k + "\"");
      validate(v.a[i], *ps, path + "." + k);
    }
  }
}

bool is_obj(const J* x) { return x && x->is_object(); }
J parse_lit(const char* s) { return *parse_json(s); }

J merge(const J& lo, const J& hi) {
  J out = lo;
  for (std::size_t i : hi.js_key_order()) {
    const std::string& k = hi.keys[i];
    const J& v = hi.a[i];
    const J* l = out.get(k);
    if (is_obj(l) && v.is_object()) out.set(k, merge(*l, v));
    else if (k == "impacted_args" || k == "full_args") out.set(k, v);
    else if (l && l->is_array() && v.is_array()) {
      std::vector<std::string> ss;
      for (auto* arr : {l, &v}) for (auto& x : arr->a) ss.push_back(json_stringify(x));
      std::sort(ss.begin(), ss.end(), [](const std::string& a, const std::string& b) { return cmp_utf16_code_unit(a, b) < 0; });
      ss.erase(std::unique(ss.begin(), ss.end()), ss.end());
      J arr = J::array();
      for (auto& x : ss) arr.a.push_back(*parse_json(x));
      out.set(k, arr);
    } else if ((k == "max_retries" || k == "max_tokens" || k == "max_duration_ms" || k == "fp_ceiling_pct" || k == "bypass_alarm_pct") && l && l->is_number() && v.is_number())
      out.set(k, J::number(std::min(l->n, v.n)));
    else if (k == "mode" && l && l->is_string() && l->s == "enforce") out.set(k, J::string("enforce"));
    else out.set(k, v);
  }
  return out;
}

bool all_digits(const std::string& s, std::size_t from) {
  if (from >= s.size()) return false;
  for (std::size_t i = from; i < s.size(); ++i) if (s[i] < '0' || s[i] > '9') return false;
  return true;
}
bool starts(const std::string& a, const char* p) { return a.compare(0, std::char_traits<char>::length(p), p) == 0; }
bool runner_arg_ok(const std::string& bin, const std::string& a) {
  auto in = [&](std::initializer_list<const char*> l) { for (auto p : l) if (a == p) return true; return false; };
  if (bin == "bun") return in({"test", "--bail", "--randomize", "--timeout"}) || (starts(a, "--timeout=") && all_digits(a, 10)) || (starts(a, "--concurrency=") && all_digits(a, 14));
  if (bin == "pytest") return in({"-q", "-x", "-v", "--tb=short", "--tb=line"}) || (starts(a, "--maxfail=") && all_digits(a, 10));
  if (bin == "go") {
    if (in({"test", "-v", "-race", "-count=1"})) return true;
    if (!starts(a, "-timeout=")) return false;
    std::size_t i = 9;
    while (i < a.size() && a[i] >= '0' && a[i] <= '9') ++i;
    if (i == 9) return false;
    std::string u = a.substr(i);
    return u == "ns" || u == "us" || u == "ms" || u == "s" || u == "m" || u == "h";
  }
  if (bin == "cargo") return in({"test", "--quiet", "--no-fail-fast", "--release"});
  if (bin == "ctest") return in({"--output-on-failure", "--stop-on-failure"}) || (starts(a, "--parallel=") && all_digits(a, 11));
  if (bin == "vitest") return in({"run", "--bail=1", "--reporter=verbose"});
  if (bin == "jest") return in({"--ci", "--bail", "--runInBand"});
  return false;
}

const char* kDefaults = R"({"schema":"bp-profile/1.0","mode":"shadow","stack":[],"goals":[],"namespaces":{},"ingest":{},"boundaries":{},"test_runner":{},"research":{},"planner":{"max_retries":2},"gates":{}})";

J preset(const std::string& kind, const std::string& name) {
  static const std::pair<const char*, const char*> goals[] = {
      {"security", R"({"mode":"enforce","gates":{"fp_ceiling_pct":5,"bypass_alarm_pct":1},"planner":{"max_retries":1}})"},
      {"speed", R"({"gates":{"fp_ceiling_pct":10,"bypass_alarm_pct":5},"planner":{"max_retries":2}})"}};
  static const std::pair<const char*, const char*> stacks[] = {
      {"ts", R"({"test_runner":{"bin":"bun"}})"}, {"python", R"({"test_runner":{"bin":"pytest"}})"}, {"go", R"({"test_runner":{"bin":"go"}})"},
      {"rust", R"({"test_runner":{"bin":"cargo"}})"}, {"cpp", R"({"test_runner":{"bin":"ctest"}})"}};
  if (kind == "goal") { for (auto& p : goals) if (name == p.first) return parse_lit(p.second); }
  else for (auto& p : stacks) if (name == p.first) return parse_lit(p.second);
  return J::object();
}

}  // namespace

ProfileResult check_profile_v1(const JsonValue& layer) {
  ProfileResult r;
  try {
    static const J schema = parse_lit(kProfileSchemaJson);
    validate(layer, schema, "");
    std::vector<std::string> st, gl;
    if (const J* a = layer.get("stack")) if (a->is_array()) for (auto& x : a->a) st.push_back(x.s);
    if (const J* a = layer.get("goals")) if (a->is_array()) for (auto& x : a->a) gl.push_back(x.s);
    auto by16 = [](const std::string& a, const std::string& b) { return cmp_utf16_code_unit(a, b) < 0; };
    std::sort(st.begin(), st.end(), by16);
    std::sort(gl.begin(), gl.end(), by16);
    J stackP = J::object(), goalP = J::object();
    for (auto& s : st) stackP = merge(stackP, preset("stack", s));
    for (auto& g : gl) goalP = merge(goalP, preset("goal", g));
    J resolved = merge(merge(merge(parse_lit(kDefaults), stackP), goalP), layer);
    validate(resolved, schema, "");
    const J* tr = resolved.get("test_runner");
    const J* binv = is_obj(tr) ? tr->get("bin") : nullptr;
    static const char* allow[] = {"bun", "pytest", "go", "cargo", "ctest", "vitest", "jest"};
    if (binv) {
      bool ok = false;
      for (auto a : allow) if (binv->is_string() && binv->s == a) ok = true;
      if (!ok) throw Bad("PROFILE_INVALID: test_runner.bin \"" + binv->s + "\" not allowlisted");
    }
    std::string bin = binv ? binv->s : "undefined";
    for (const char* k : {"impacted_args", "full_args"}) {
      const J* args = is_obj(tr) ? tr->get(k) : nullptr;
      if (!args || !args->is_array()) continue;
      for (auto& a : args->a)
        if (a.s.find_first_of(";&|`$<>\n") != std::string::npos) throw Bad("PROFILE_INVALID: test_runner args contain shell metacharacters");
      for (std::size_t i = 0; i < args->a.size(); ++i) {
        const std::string& a = args->a[i].s;
        bool ok = binv && (runner_arg_ok(bin, a) || (bin == "bun" && all_digits(a, 0) && i > 0 && args->a[i - 1].s == "--timeout"));
        if (!ok) throw Bad("PROFILE_INVALID_TEST_RUNNER_ARGS: \"" + slice16(a, 40) + "\" not allowed for " + bin);
      }
    }
    const J* ing = resolved.get("ingest");
    const J* tu = is_obj(ing) ? ing->get("tu_cache") : nullptr;
    if (tu && !(tu->is_string() && tu->s == "off"))
      throw Bad("PROFILE_INVALID_TU_CACHE: ingest.tu_cache may only be \"off\"; a repo profile can never choose a cache dir (use --tu-cache-dir / BP_TU_CACHE_DIR)");
    J hashed = J::object();
    for (std::size_t i = 0; i < resolved.keys.size(); ++i) {
      if (resolved.a[i].is_object() && resolved.a[i].keys.empty()) continue;
      hashed.set(resolved.keys[i], resolved.a[i]);
    }
    auto c = canonical_json(hashed);
    if (!c) throw Bad(c.error());
    r.profile_sha256 = sha256_hex(*c);
    r.ok = true;
  } catch (const Bad& e) {
    r.errors.push_back(e.what());
  }
  return r;
}

ProfileResult check_profile_v1_json(std::string_view raw) {
  auto p = parse_json(raw, /*reject_duplicate_keys=*/true);
  if (!p) { ProfileResult r; r.errors.push_back("INVALID_JSON"); return r; }
  return check_profile_v1(*p);
}

}  // namespace bp
