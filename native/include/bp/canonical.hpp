// bp-native canonical core: SHA-256, HMAC, strict JSON DOM/parser, RFC 8785 JCS. Zero external deps.
#pragma once
#include <array>
#include <cstdint>
#include <expected>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#define BP_API __attribute__((visibility("default")))

namespace bp {

BP_API std::array<std::uint8_t, 32> sha256(std::string_view data);
BP_API std::string sha256_hex(std::string_view data);
BP_API std::string hmac_sha256_hex(std::string_view key, std::string_view msg);
/// Length-leaking but content-constant-time equality (for hex digests).
BP_API bool constant_time_eq(std::string_view a, std::string_view b);

BP_API bool is_valid_utf8(std::string_view s);
/// Compare by UTF-16 code units (ECMAScript `<`), NOT UTF-8 byte order. Inputs must be valid UTF-8.
BP_API int cmp_utf16_code_unit(std::string_view a, std::string_view b);

struct JsonValue {
  enum class Type { Null, Bool, Number, String, Array, Object };
  Type type = Type::Null;
  bool b = false;
  double n = 0;
  std::string s;
  std::vector<JsonValue> a;       // array items / object values
  std::vector<std::string> keys;  // object keys (insertion order, unique; parallel to `a`)

  static JsonValue null() { return {}; }
  static JsonValue boolean(bool v) { JsonValue j; j.type = Type::Bool; j.b = v; return j; }
  static JsonValue number(double v) { JsonValue j; j.type = Type::Number; j.n = v; return j; }
  static JsonValue string(std::string v) { JsonValue j; j.type = Type::String; j.s = std::move(v); return j; }
  static JsonValue array() { JsonValue j; j.type = Type::Array; return j; }
  static JsonValue object() { JsonValue j; j.type = Type::Object; return j; }

  bool is_object() const { return type == Type::Object; }
  bool is_array() const { return type == Type::Array; }
  bool is_string() const { return type == Type::String; }
  bool is_number() const { return type == Type::Number; }
  bool is_integer() const;  // Number.isInteger
  const JsonValue* get(std::string_view key) const;
  JsonValue* get(std::string_view key);
  bool has(std::string_view key) const { return get(key) != nullptr; }
  void set(std::string key, JsonValue v);  // replace in place or append
  /// Object.keys() order: array-index keys ascending first, then insertion order. Returns indices into keys/a.
  std::vector<std::size_t> js_key_order() const;
};

/// Strict RFC 8785-compatible parse: RFC 8259 grammar, valid UTF-8, no lone surrogates, depth <= 128,
/// duplicate keys = last value wins (JSON.parse semantics).
/// reject_duplicate_keys=true: any duplicate object key at any depth -> error "DUPLICATE_KEY" (fail closed).
BP_API std::expected<JsonValue, std::string> parse_json(std::string_view raw, bool reject_duplicate_keys = false);
/// ECMA-262 Number::toString for finite doubles; -0 -> "0".
BP_API std::string format_number(double v);
BP_API std::string json_quote(std::string_view utf8);
/// RFC 8785 JCS. Error string is the code, e.g. "NON_FINITE_JCS_NUMBER".
BP_API std::expected<std::string, std::string> canonical_json(const JsonValue& v);
/// JSON.stringify (insertion order, JS key order, non-finite -> null).
BP_API std::string json_stringify(const JsonValue& v);

}  // namespace bp
