#include "bp/envelope.hpp"

#include <algorithm>
#include <set>

namespace bp {
namespace {

bool is_flag(const JsonValue& v) {
  if (!v.is_string()) return false;
  const std::string& x = v.s;
  auto up = [](char c) { return c >= 'A' && c <= 'Z'; };
  auto lo = [](char c) { return c >= 'a' && c <= 'z'; };
  auto dg = [](char c) { return c >= '0' && c <= '9'; };
  if (x.size() >= 2 && x.size() <= 63 && up(x[0])) {
    bool ok = true;
    for (std::size_t i = 1; i < x.size(); ++i) ok = ok && (up(x[i]) || dg(x[i]) || x[i] == '_');
    if (ok) return true;
  }
  std::size_t c = x.find(':');
  if (c == std::string::npos || c < 1 || c > 32 || !lo(x[0])) return false;
  for (std::size_t i = 1; i < c; ++i) if (!(lo(x[i]) || dg(x[i]) || x[i] == '_')) return false;
  std::size_t n = x.size() - c - 1;
  if (n < 1 || n > 128) return false;
  for (std::size_t i = c + 1; i < x.size(); ++i) {
    char ch = x[i];
    if (!(up(ch) || lo(ch) || dg(ch) || ch == '.' || ch == '_' || ch == ':' || ch == '/' || ch == '=' || ch == '+' || ch == '-')) return false;
  }
  return true;
}
bool all_flags(const JsonValue* a) {
  if (!a || !a->is_array()) return false;
  for (auto& x : a->a) if (!is_flag(x)) return false;
  return true;
}
bool sha_ok(const std::string& s) {
  if (s.size() != 71 || s.compare(0, 7, "sha256:") != 0) return false;
  for (std::size_t i = 7; i < s.size(); ++i) if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f'))) return false;
  return true;
}
bool ver_ok(const std::string& s) {  // ^\d+\.\d+\.\d+$
  int parts = 0;
  std::size_t i = 0;
  while (i < s.size()) {
    std::size_t st = i;
    while (i < s.size() && s[i] >= '0' && s[i] <= '9') ++i;
    if (i == st) return false;
    ++parts;
    if (i == s.size()) break;
    if (s[i] != '.') return false;
    ++i;
    if (i == s.size()) return false;
  }
  return parts == 3;
}
bool is_obj(const JsonValue* v) { return v && v->is_object(); }
std::set<std::string> str_set(const JsonValue& arr) {
  std::set<std::string> o;
  for (auto& x : arr.a) o.insert(x.s);
  return o;
}
std::vector<std::string> str_list(const JsonValue& arr) {
  std::vector<std::string> o;
  for (auto& x : arr.a) o.push_back(x.s);
  return o;
}

struct EnvConsts {
  JsonValue schema;
  std::vector<std::string> top_keys, prefix_keys;
  std::set<std::string> states, risks;
  std::string precedence;
  double max_summary = 0;
  EnvConsts() {
    schema = *parse_json(kEnvelopeSchemaJson);
    const JsonValue& props = *schema.get("properties");
    const JsonValue& pre = *props.get("_prefix");
    const JsonValue& pp = *pre.get("properties");
    top_keys = str_list(*schema.get("required"));
    prefix_keys = str_list(*pre.get("required"));
    states = str_set(*pp.get("freshness_state")->get("enum"));
    risks = str_set(*pp.get("non_omittable_risks")->get("items")->get("enum"));
    precedence = pp.get("retrieval_precedence")->get("const")->s;
    max_summary = props.get("summary")->get("maxLength")->n;
  }
};
const EnvConsts& consts() { static const EnvConsts c; return c; }

}  // namespace

EnvelopeResult validate_envelope_json(std::string_view raw) {
  const EnvConsts& C = consts();
  EnvelopeResult r;
  r.total_bytes = raw.size();
  std::size_t ws = 0;
  while (ws < raw.size() && (raw[ws] == ' ' || raw[ws] == '\t' || raw[ws] == '\n' || raw[ws] == '\r')) ++ws;
  if (raw.substr(ws).substr(0, 11) != "{\"_prefix\":") r.errors.push_back("PREFIX_NOT_FIRST");
  auto parsed = parse_json(raw, /*reject_duplicate_keys=*/true);
  if (!parsed) { r.errors = {"INVALID_JSON"}; r.total_bytes = raw.size(); return r; }
  if (!parsed->is_object()) { r.errors = {"ROOT_NOT_OBJECT"}; return r; }
  const JsonValue& obj = *parsed;
  auto& E = r.errors;
  for (auto& k : C.top_keys) if (!obj.has(k)) E.push_back("MISSING_TOP_KEY:" + k);
  for (std::size_t i : obj.js_key_order()) if (std::find(C.top_keys.begin(), C.top_keys.end(), obj.keys[i]) == C.top_keys.end()) E.push_back("EXTRA_TOP_KEY:" + obj.keys[i]);
  const JsonValue* p = obj.get("_prefix");
  if (!is_obj(p)) E.push_back("INVALID_PREFIX");
  else {
    r.prefix_bytes = json_stringify(*p).size();
    for (auto& k : C.prefix_keys) if (!p->has(k)) E.push_back("MISSING_PREFIX_KEY:" + k);
    for (std::size_t i : p->js_key_order()) if (std::find(C.prefix_keys.begin(), C.prefix_keys.end(), p->keys[i]) == C.prefix_keys.end()) E.push_back("EXTRA_PREFIX_KEY:" + p->keys[i]);
    const JsonValue* cur = p->get("overlay_cursor");
    bool cur_bad = !is_obj(cur);
    if (!cur_bad) {
      const JsonValue* u = cur->get("overlay_epoch_uuid");
      const JsonValue* sq = cur->get("logical_seq");
      cur_bad = !u || !u->is_string() || u->s.empty() || !sq || !sq->is_integer() || sq->n < 0;
      for (auto& k : cur->keys) if (k != "overlay_epoch_uuid" && k != "logical_seq") cur_bad = true;
    }
    if (cur_bad) E.push_back("INVALID_OVERLAY_CURSOR");
    const JsonValue* v;
    if (!(v = p->get("contract_sha256")) || !v->is_string() || !sha_ok(v->s)) E.push_back("INVALID_CONTRACT_SHA256");
    if (!(v = p->get("ir_schema_version")) || !v->is_string() || !ver_ok(v->s)) E.push_back("INVALID_IR_SCHEMA_VERSION");
    if (!(v = p->get("freshness_state")) || !v->is_string() || !C.states.count(v->s)) E.push_back("INVALID_FRESHNESS_STATE");
    if (!all_flags(p->get("taint_flags"))) E.push_back("INVALID_TAINT_FLAGS");
    v = p->get("non_omittable_risks");
    bool rk = v && v->is_array();
    if (rk) for (auto& x : v->a) if (!x.is_string() || !C.risks.count(x.s)) rk = false;
    if (!rk) E.push_back("INVALID_NON_OMITTABLE_RISKS");
    if (!all_flags(p->get("drift_flags"))) E.push_back("INVALID_DRIFT_FLAGS");
    if (!(v = p->get("omitted_sections_count")) || !v->is_integer() || v->n < 0) E.push_back("INVALID_OMITTED_SECTIONS_COUNT");
    if (!(v = p->get("retrieval_precedence")) || !v->is_string() || v->s != C.precedence) E.push_back("INVALID_RETRIEVAL_PRECEDENCE");
    v = p->get("advisory_headers");
    bool ah = v && v->is_array();
    if (ah) for (auto& x : v->a) if (!x.is_string()) ah = false;
    if (!ah) E.push_back("INVALID_ADVISORY_HEADERS");
  }
  const JsonValue* sm = obj.get("summary");
  if (!sm || !sm->is_string() || double(sm->s.size()) > C.max_summary) E.push_back("INVALID_SUMMARY");
  const JsonValue* h = obj.get("handles");
  if (!is_obj(h)) E.push_back("INVALID_HANDLES");
  else for (std::size_t i : h->js_key_order()) {
    const JsonValue& x = h->a[i];
    if (!x.is_string() || x.s.compare(0, 12, "bp://handle/") != 0) E.push_back("INVALID_HANDLE:" + h->keys[i]);
  }
  r.ok = E.empty();
  return r;
}

}  // namespace bp
