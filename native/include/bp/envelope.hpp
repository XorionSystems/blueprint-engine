// bp-native envelope + bp-profile/1.0 validators (ports of receipt-policy.ts / profile.ts).
#pragma once
#include <string>
#include <string_view>
#include <vector>

#include "bp/canonical.hpp"

namespace bp {

extern const char* const kEnvelopeSchemaJson;  // embedded copy of schemas/envelope.schema.json
extern const char* const kProfileSchemaJson;   // embedded copy of schemas/profile.v1.schema.json

struct EnvelopeResult {
  bool ok = false;
  std::vector<std::string> errors;
  std::size_t prefix_bytes = 0;
  std::size_t total_bytes = 0;
};
BP_API EnvelopeResult validate_envelope_json(std::string_view raw_json);

struct ProfileResult {
  bool ok = false;
  std::string profile_sha256;  // empty when !ok
  std::vector<std::string> errors;
};
/// Validate one profile layer (profile.json / cli) and resolve it exactly like loadProjectProfile(file layer only).
BP_API ProfileResult check_profile_v1(const JsonValue& layer);
BP_API ProfileResult check_profile_v1_json(std::string_view raw_json);

}  // namespace bp
