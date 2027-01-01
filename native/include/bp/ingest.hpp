// bp-native directory scanner -> NativeGraphStore. Read-only, symlink-confined (O_NOFOLLOW at every component).
#pragma once
#include <cstddef>
#include <string>

#include "bp/canonical.hpp"
#include "bp/store.hpp"

namespace bp {

struct IngestLimits {
  std::size_t max_file_bytes = 512u * 1024u;
  std::size_t max_files = 200000;
  int max_depth = 32;
};
/// Walks `root`, skipping .git, node_modules, native/build, symlinks, secrets-named, oversized, binary and non-UTF-8 files.
/// Returns stats JSON {files,symbols,nodes,edges,skipped_*,truncated} or an object with "code" on failure.
BP_API JsonValue ingest_directory(NativeGraphStore& store, const std::string& root, const std::string& repo_id, const IngestLimits& lim = {});

}  // namespace bp
