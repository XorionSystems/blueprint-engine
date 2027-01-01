// Generated verbatim from schemas/*.json; drift is gated by `bp-native schema-sha` + native/tests/diff_parity.ts.
#include "bp/envelope.hpp"
namespace bp {
const char* const kEnvelopeSchemaJson = R"BPJSON(
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://blueprint-engine.local/schemas/envelope.schema.json",
  "title": "Blueprint Engine Canonical Prefix-Safe Envelope (HTTP/JSON + MCP)",
  "type": "object",
  "additionalProperties": false,
  "required": ["_prefix", "summary", "handles"],
  "properties": {
    "_prefix": {
      "type": "object",
      "additionalProperties": false,
      "required": [
        "overlay_cursor",
        "contract_sha256",
        "ir_schema_version",
        "freshness_state",
        "taint_flags",
        "non_omittable_risks",
        "drift_flags",
        "omitted_sections_count",
        "retrieval_precedence",
        "advisory_headers"
      ],
      "properties": {
        "overlay_cursor": {
          "type": "object",
          "additionalProperties": false,
          "required": ["overlay_epoch_uuid", "logical_seq"],
          "properties": {
            "overlay_epoch_uuid": { "type": "string", "minLength": 1 },
            "logical_seq": { "type": "integer", "minimum": 0 }
          }
        },
        "contract_sha256": { "type": "string", "pattern": "^sha256:[0-9a-f]{64}$" },
        "ir_schema_version": { "type": "string", "pattern": "^\\d+\\.\\d+\\.\\d+$" },
        "freshness_state": {
          "type": "string",
          "enum": [
            "FRESH",
            "SUSPECTED",
            "PENDING_SUPERSESSION",
            "DISPUTED",
            "PROVISIONAL_HOLD",
            "STALE",
            "TAINTED_PENDING_REVERIFY",
            "CLOSURE_INCOMPLETE_UNVERIFIED",
            "LEASE_EXPIRED_UNVERIFIED",
            "RETRACTED_NO_REPLACEMENT"
          ]
        },
        "taint_flags": { "type": "array", "items": { "type": "string" } },
        "non_omittable_risks": {
          "type": "array",
          "items": {
            "type": "string",
            "enum": ["money", "auth", "schema_drop", "external_send", "abi_break", "rollback_disabled"]
          }
        },
        "drift_flags": { "type": "array", "items": { "type": "string" } },
        "omitted_sections_count": { "type": "integer", "minimum": 0 },
        "retrieval_precedence": { "type": "string", "const": "CONFIRMED_FIRST" },
        "advisory_headers": { "type": "array", "items": { "type": "string" } }
      }
    },
    "summary": { "type": "string", "maxLength": 2048 },
    "handles": {
      "type": "object",
      "additionalProperties": { "type": "string", "pattern": "^bp://handle/" }
    }
  }
}
)BPJSON";
const char* const kProfileSchemaJson = R"BPJSON(
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "bp-profile/1.0",
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "schema": { "const": "bp-profile/1.0" },
    "mode": { "enum": ["shadow", "enforce"] },
    "stack": { "type": "array", "items": { "type": "string", "maxLength": 64 } },
    "goals": { "type": "array", "items": { "type": "string", "maxLength": 64 } },
    "namespaces": { "type": "object", "additionalProperties": false, "properties": { "service": { "type": "string", "maxLength": 128 }, "db": { "type": "string", "maxLength": 128 } } },
    "ingest": { "type": "object", "additionalProperties": false, "properties": {
      "max_clang_files": { "type": "integer", "minimum": 0, "maximum": 2000 }, "max_graph_nodes": { "type": "integer", "minimum": 1, "maximum": 50000 }, "max_graph_edges": { "type": "integer", "minimum": 1, "maximum": 200000 },
      "frontend_timeout_ms": { "type": "integer", "minimum": 1, "maximum": 600000 }, "tu_cache": { "type": "string", "maxLength": 512 }, "exclude_generated": { "type": "boolean" } } },
    "boundaries": { "type": "object", "additionalProperties": false, "properties": {
      "enabled_kinds": { "type": "array", "items": { "enum": ["db", "http", "event", "rpc", "gql", "env", "ext"] } },
      "entrypoints": { "type": "array", "items": { "type": "string", "maxLength": 256 } }, "dynamic_allowlist": { "type": "array", "items": { "type": "string", "maxLength": 256 } } } },
    "test_runner": { "type": "object", "additionalProperties": false, "properties": {
      "bin": { "enum": ["bun", "pytest", "go", "cargo", "ctest", "vitest", "jest"] },
      "impacted_args": { "type": "array", "items": { "type": "string", "maxLength": 128 } }, "full_args": { "type": "array", "items": { "type": "string", "maxLength": 128 } } } },
    "research": { "type": "object", "additionalProperties": false, "properties": {
      "default_mode": { "type": "string", "maxLength": 32 }, "budget_override": { "type": "object", "additionalProperties": false, "properties": { "max_rounds": { "type": "integer", "minimum": 1, "maximum": 10 }, "max_searches": { "type": "integer", "minimum": 1, "maximum": 50 }, "max_fetches": { "type": "integer", "minimum": 1, "maximum": 100 } } }, "decay_days": { "type": "object", "additionalProperties": false, "properties": { "cve": { "type": "integer", "minimum": 1 }, "api_limits": { "type": "integer", "minimum": 1 }, "benchmark": { "type": "integer", "minimum": 1 } } } } },
    "planner": { "type": "object", "additionalProperties": false, "properties": {
      "max_retries": { "type": "integer", "minimum": 0, "maximum": 2 }, "max_tokens": { "type": "integer", "minimum": 1 }, "max_duration_ms": { "type": "integer", "minimum": 1 },
      "sensitive_paths": { "type": "array", "items": { "type": "string", "maxLength": 256 } }, "require_independent_critic_tiers": { "type": "array", "items": { "type": "string", "maxLength": 32 } } } },
    "gates": { "type": "object", "additionalProperties": false, "properties": {
      "fp_ceiling_pct": { "type": "number", "minimum": 0, "maximum": 100 }, "bypass_alarm_pct": { "type": "number", "minimum": 0, "maximum": 100 },
      "require_mutant_kill_tiers": { "type": "array", "items": { "type": "string", "maxLength": 32 } } } }
  }
}
)BPJSON";
}  // namespace bp
