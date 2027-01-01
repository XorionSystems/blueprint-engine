// bp-native zero-dep SCIP protobuf decoder. Differential twin of packages/ingest/src/scip-parser.ts.
#pragma once
#include <cstddef>
#include <expected>
#include <string>
#include <string_view>

#include "bp/canonical.hpp"

namespace bp {

struct ScipCaps { std::size_t max_nodes = 10000, max_edges = 40000, max_pool_bytes = 128u * 1024u * 1024u; };
/// Returns the ScipGraph JSON DOM {nodes,edges,documents,truncated}, or "SCIP_DECODE_ERROR: <reason>" (fail closed).
BP_API std::expected<JsonValue, std::string> parse_scip_index(std::string_view buf, std::string_view repo_id, ScipCaps caps = {});

}  // namespace bp
