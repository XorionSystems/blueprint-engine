// bp-native embedded SQLite FTS5 hybrid retriever + 2-hop semantic blast radius. Mirrors packages/query-plane/src/retriever.ts.
#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "bp/canonical.hpp"

struct sqlite3;

namespace bp {

inline constexpr int kRrfK = 60;
inline constexpr double kConfirmedBonus = 0.15;
inline constexpr int kSqliteFloor = 3051003;  // minimum embedded SQLite (3.51.3)
inline constexpr int kSqliteDenied = 3052000;  // 3.52.0 explicitly rejected (fail closed)

/// Fail-closed when version < 3.51.3 or == 3.52.0. Empty string = ok, else the reason.
BP_API std::string check_sqlite_version_floor(int version_num);
BP_API bool is_fail_closed_state(std::string_view state);
BP_API bool is_semantic_precision(std::string_view tier);
BP_API std::vector<std::string> tokenize_query(std::string_view text);
/// FTS5 MATCH expression: every token double-quoted, OR-joined. Never throws a syntax error.
BP_API std::string fts5_quote_query(const std::vector<std::string>& tokens);

struct Pin { std::string epoch; std::int64_t seq = 0; };
struct Snapshot {
  bool ok = false;
  std::string code, detail;  // STALE_EPOCH | SNAPSHOT_FUTURE
  std::string epoch;
  std::int64_t seq = 0, live_seq = 0;
  bool pinned = false;
};
struct SearchOpts { int limit = 10; std::optional<Pin> pin; };
struct BlastOpts { int max_depth = 2; std::optional<Pin> pin; bool include_lexical = false; };

/// RAII sqlite3* wrapper. NOT thread-safe: use one instance (connection) per thread.
class BP_API NativeGraphStore {
 public:
  /// Opens + hardens a connection. On failure returns nullopt and sets err.
  static std::optional<NativeGraphStore> open(const std::string& path, std::string& err);
  NativeGraphStore(NativeGraphStore&&) noexcept;
  NativeGraphStore& operator=(NativeGraphStore&&) noexcept;
  NativeGraphStore(const NativeGraphStore&) = delete;
  NativeGraphStore& operator=(const NativeGraphStore&) = delete;
  ~NativeGraphStore();

  /// Atomic BEGIN IMMEDIATE write of {overlay_epoch_uuid, logical_seq, nodes[], edges[]}. Empty = ok.
  std::string apply_index(const JsonValue& doc);
  Snapshot resolve_snapshot(const std::optional<Pin>& pin);
  JsonValue search(const std::string& query, const SearchOpts& opts);
  JsonValue blast_radius(const std::string& root_id, const BlastOpts& opts);
  sqlite3* raw() { return db_; }

 private:
  JsonValue search_locked(const std::string& query, const SearchOpts& opts);
  JsonValue blast_locked(const std::string& root_id, const BlastOpts& opts);
  explicit NativeGraphStore(sqlite3* db) : db_(db) {}
  sqlite3* db_ = nullptr;
};

}  // namespace bp
