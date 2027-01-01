// bp-native stdio MCP server (JSON-RPC 2.0, newline-delimited). Mirrors packages/query-plane/src/mcp.ts security semantics.
#pragma once
#include <cstdint>
#include <cstdio>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>

#include "bp/canonical.hpp"
#include "bp/store.hpp"

namespace bp {

inline constexpr std::size_t kMcpMaxFrameBytes = 1'000'000;
inline constexpr std::size_t kMcpMaxRpcIdLength = 128;
inline constexpr std::int64_t kDefaultMaxOverrideTtlMs = 24LL * 60 * 60 * 1000;
inline constexpr std::size_t kMaxSpanFileBytes = 2'000'000;

/// token = v1.<b64url(JCS(claims))>.<hex hmac_sha256(secret, "bp-override-v1:" + b64url)>
BP_API std::string sign_override_token(const std::string& secret, const JsonValue& claims);

struct OverrideExpected {
  std::string method = "MCP", path = "/mcp", node_id, overlay_epoch_uuid, reason_code;
  std::int64_t expires_at_ms = 0;
};
struct OverrideVerdict {
  bool ok = false;
  std::string reason;  // MALFORMED_TOKEN | BAD_TOKEN_PAYLOAD | UNKNOWN_KEY_OR_CLAIMS | INVALID_HMAC | EXPIRED_OR_EXCESSIVE_TTL | SCOPE_* | CLAIM_MISMATCH
  std::string key_id, actor_id, nonce;
};
BP_API OverrideVerdict verify_override_token(const std::map<std::string, std::string>& keys, std::string_view token,
                                             const OverrideExpected& expected, std::int64_t now_ms, std::int64_t max_ttl_ms);

/// Durable single-use nonce (override_nonces table). "OK" | "REPLAY" | "ERROR".
BP_API std::string consume_override_nonce(sqlite3* db, const std::string& nonce, const std::string& key_id,
                                          const std::string& actor_id, const std::string& node_id, std::int64_t expires_at_ms,
                                          std::int64_t now_ms);

struct SpanResult {
  bool ok = false;
  std::string code, detail;  // PATH_CONFINEMENT_VIOLATION (detail E_*) | SENSITIVE_PATH_DENIED | INVALID_ARGUMENT
  JsonValue value;
};
/// Repo-confined read: component-wise openat(O_NOFOLLOW) walk, fstat S_ISREG, denylist, scrub_literal. end_line<=0 = unbounded.
BP_API SpanResult read_span(const std::string& repo_root, const std::string& path, std::int64_t start_line, std::int64_t end_line);

struct McpConfig {
  std::string repo_root;
  std::map<std::string, std::string> override_keys;
  std::int64_t max_override_ttl_ms = kDefaultMaxOverrideTtlMs;
  std::function<std::int64_t()> now_ms;  // default: system clock
};

class BP_API McpServer {
 public:
  McpServer(McpConfig cfg, NativeGraphStore& store);
  /// One JSON-RPC frame -> single-line response (nullopt for notifications).
  std::optional<std::string> handle_line(std::string_view line);
  /// Reads newline-delimited frames until EOF; diagnostics -> stderr only.
  int serve(std::FILE* in, std::FILE* out);
  const std::string& tools_sha256() const { return tools_sha_; }

 private:
  McpConfig cfg_;
  NativeGraphStore& st_;
  JsonValue tools_;
  std::string tools_sha_;
};

}  // namespace bp

int bp_run_mcp_tests(std::FILE* out);
