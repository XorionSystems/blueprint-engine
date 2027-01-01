// bp-native redactor: port of packages/shared/src/redact.ts (linear-time, hand-written matchers, no <regex>).
#pragma once
#include <cstddef>
#include <string>
#include <string_view>

#include "bp/canonical.hpp"

namespace bp {

constexpr std::size_t kMaxScrubBytes = 16 * 1024;

/// ANSI CSI/OSC/ESC, C0/C1 controls (keeps \t \r \n), Bidi/zero-width/tag characters (CVE-2021-42574).
BP_API std::string strip_control_and_bidi(std::string_view text);

struct ScrubResult {
  std::string value;
  int scrubbed = 0;
  bool truncated = false;
};
/// Clip (drop trailing partial token, UTF-8 safe) -> strip -> redact secrets/PII/injection. Same order as the TS reference.
BP_API ScrubResult scrub_literal(std::string_view raw, std::size_t max_bytes = kMaxScrubBytes, bool pii = true);

/// Deterministic work counter (token-scan steps) of the last scrub_literal on this thread; for linearity tests.
BP_API std::size_t last_scrub_steps();

}  // namespace bp
