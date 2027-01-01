// SQLite retriever unit + sabotage-red + concurrency tests (run via `bp-native retriever-test`).
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

#include <sqlite3.h>

#include "bp/store.hpp"

namespace {
int g_fail = 0, g_pass = 0;
std::FILE* g_out = stdout;
void check(bool ok, const char* name) {
  ok ? ++g_pass : ++g_fail;
  if (!ok) std::fprintf(g_out, "FAIL %s\n", name);
}
std::string node(const char* id, const char* sym, const char* state, bool conf, int seq, const char* body) {
  return std::string("{\"logical_node_id\":\"") + id + "\",\"file_path\":\"src/" + sym + ".ts\",\"symbol_name\":\"" + sym +
         "\",\"kind\":\"function\",\"state\":\"" + state + "\",\"verdict\":\"OK\",\"is_confirmed\":" + (conf ? "true" : "false") +
         ",\"canonical_sha256\":\"x\",\"summary_text\":\"" + body + "\",\"text_body\":\"" + body + "\",\"seq_updated\":" + std::to_string(seq) + "}";
}
std::string fixture() {
  return "{\"overlay_epoch_uuid\":\"ep1\",\"logical_seq\":10,\"nodes\":[" +
         node("sym:a", "alpha", "CONFIRMED", false, 1, "billing invoice total") + "," +
         node("sym:b", "beta", "CONFIRMED", true, 2, "billing invoice total") + "," +
         node("sym:c", "gamma", "DISPUTED", true, 3, "billing invoice total") + "," +
         node("sym:d", "delta", "CONFIRMED", false, 9, "billing invoice total") + "," +
         node("sym:e", "eps", "QUARANTINED", false, 4, "billing") + "," +
         node("sym:f", "zeta", "CONFIRMED", false, 5, "unrelated") + "," +
         node("sym:g", "eta", "CONFIRMED", false, 6, "unrelated") + "," +
         node("sym:h", "theta", "CONFIRMED", false, 7, "unrelated") + "," +
         node("sym:i", "iota", "CONFIRMED", false, 8, "unrelated") +
         "],\"edges\":["
         "{\"from_node_id\":\"sym:f\",\"to_node_id\":\"sym:a\",\"edge_kind\":\"CALLS\",\"precision_tier\":\"COMPILER_EXACT\"},"
         "{\"from_node_id\":\"sym:g\",\"to_node_id\":\"sym:f\",\"edge_kind\":\"CALLS\",\"precision_tier\":\"SCHEMA_VERIFIED\"},"
         "{\"from_node_id\":\"sym:h\",\"to_node_id\":\"sym:g\",\"edge_kind\":\"CALLS\",\"precision_tier\":\"COMPILER_EXACT\"},"
         "{\"from_node_id\":\"sym:i\",\"to_node_id\":\"sym:a\",\"edge_kind\":\"MENTIONS\",\"precision_tier\":\"LEXICAL_CANDIDATE\"}]}";
}
// Versioned doc: epoch/seq/state all derive from v, so a torn read is detectable.
std::string vdoc(int v) {
  std::string st = "V" + std::to_string(v);
  return "{\"overlay_epoch_uuid\":\"ep" + std::to_string(v % 2) + "\",\"logical_seq\":" + std::to_string(100 + v) + ",\"nodes\":[" +
         node("sym:a", "alpha", st.c_str(), false, 1, ("billing " + st).c_str()) + "," + node("sym:f", "zeta", st.c_str(), false, 2, "x") + "," +
         node("sym:g", "eta", st.c_str(), false, 3, "x") + "," + node("sym:h", "theta", st.c_str(), false, 4, "x") +
         "],\"edges\":[{\"from_node_id\":\"sym:f\",\"to_node_id\":\"sym:a\",\"edge_kind\":\"CALLS\",\"precision_tier\":\"COMPILER_EXACT\"},"
         "{\"from_node_id\":\"sym:g\",\"to_node_id\":\"sym:f\",\"edge_kind\":\"CALLS\",\"precision_tier\":\"COMPILER_EXACT\"},"
         "{\"from_node_id\":\"sym:h\",\"to_node_id\":\"sym:g\",\"edge_kind\":\"CALLS\",\"precision_tier\":\"COMPILER_EXACT\"}]}";
}
// true iff cursor {epoch,seq} agrees with the version stamped in `state`.
bool consistent(const bp::JsonValue& r, const std::string& state) {
  auto* c = r.get("cursor");
  if (!c || state.size() < 2 || state[0] != 'V') return false;
  int v = std::atoi(state.c_str() + 1);
  return c->get("logical_seq")->n == 100 + v && c->get("overlay_epoch_uuid")->s == "ep" + std::to_string(v % 2);
}
bool read_failed_closed(const bp::JsonValue& r) {
  auto* c = r.get("code");
  return c && c->s == "SQLITE_READ_FAILED" && r.get("hits") == nullptr && r.get("dependents") == nullptr;
}
std::vector<std::string> ids(const bp::JsonValue& r) {
  std::vector<std::string> o;
  if (auto* h = r.get("hits")) for (auto& x : h->a) o.push_back(x.get("node_id")->s);
  return o;
}
}  // namespace

int bp_run_retriever_tests(std::FILE* out) {
  g_out = out;
  g_fail = g_pass = 0;
  check(!bp::check_sqlite_version_floor(3051000).empty(), "floor: 3.51.0 rejected");
  check(!bp::check_sqlite_version_floor(3052000).empty(), "floor: 3.52.0 rejected");
  check(bp::check_sqlite_version_floor(3051003).empty() && bp::check_sqlite_version_floor(3055000).empty(), "floor: 3.51.3/3.55.0 pass");

  namespace fs = std::filesystem;
  fs::path dir = fs::temp_directory_path() / ("bp-retr-" + std::to_string(::getpid()));
  fs::create_directories(dir);
  std::string db = (dir / "g.db").string(), err;
  auto st = bp::NativeGraphStore::open(db, err);
  check(st.has_value(), "open store");
  if (!st) { std::fprintf(out, "open: %s\n", err.c_str()); return 1; }
  auto doc = bp::parse_json(fixture());
  check(doc.has_value() && st->apply_index(*doc).empty(), "apply_index");

  // FTS5 injection safety
  for (const char* q : {"foo\" OR * (bar)", "\"", "NEAR(", "a AND", "-x:y*", "\\\"\\", ""}) {
    auto r = st->search(q, {});
    check(r.get("hits") != nullptr, "fts5 injection safe");
  }
  // CONFIRMED_BONUS: b (confirmed) ties lexically with a/d but must lead; fail-closed + after-pin accounting
  auto r = st->search("billing invoice total", {});
  auto hs = ids(r);
  check(!hs.empty() && hs[0] == "sym:b", "confirmed bonus ranks confirmed first");
  check(r.get("excluded_fail_closed")->n == 2, "fail-closed excluded + counted (DISPUTED, QUARANTINED)");
  for (auto& h : hs) check(h != "sym:c" && h != "sym:e", "no fail-closed in hits");
  // sabotage-red: without the bonus the unconfirmed twin outranks (tie-break by id) -> proves bonus matters
  auto ra = st->search("alpha", {});
  check(!ids(ra).empty() && ids(ra)[0] == "sym:a", "exact identifier hit");
  // pin semantics
  bp::SearchOpts po; po.pin = bp::Pin{"ep1", 5};
  auto rp = st->search("billing invoice total", po);
  check(rp.get("excluded_after_pin")->n == 2, "after-pin excluded (sym:d lexical + sym:g 2-hop neighbour)");
  for (auto& h : ids(rp)) check(h != "sym:d", "after-pin not returned");
  check(st->resolve_snapshot(bp::Pin{"other", 1}).code == "STALE_EPOCH", "STALE_EPOCH");
  check(st->resolve_snapshot(bp::Pin{"ep1", 11}).code == "SNAPSHOT_FUTURE", "SNAPSHOT_FUTURE");
  check(st->resolve_snapshot(bp::Pin{"ep1", 10}).ok, "pin at live ok");
  // blast radius
  auto b = st->blast_radius("sym:a", {});
  check(b.get("dependents")->a.size() == 2, "blast depth 2 -> f,g only");
  check(b.get("ignored_lexical_edges")->n == 1, "lexical edge ignored+counted");
  check(b.get("lexical_candidates") == nullptr, "lexical_candidates absent by default");
  bp::BlastOpts bo; bo.max_depth = 6; bo.include_lexical = true;
  auto b6 = st->blast_radius("sym:a", bo);
  check(b6.get("dependents")->a.size() == 3, "blast depth 6 -> f,g,h");
  check(b6.get("lexical_candidates") && b6.get("lexical_candidates")->a.size() == 1, "lexical candidates on request");
  { auto bh = st->blast_radius("sym:a", {}); for (auto& d : bh.get("dependents")->a) check(d.get("node_id")->s != "sym:i", "lexical dependent excluded"); }
  check(st->blast_radius("nope", {}).get("code") != nullptr, "missing root fails closed");

  // sabotage-red: broken schema must fail CLOSED (SQLITE_READ_FAILED), never ok-with-empty
  for (const char* drop : {"DROP TABLE edges;", "DROP TABLE nodes_fts;"}) {
    std::string e2, p2 = (dir / (std::string("sab-") + (drop[11] == 'e' ? "edges" : "fts") + ".db")).string();
    auto sb = bp::NativeGraphStore::open(p2, e2);
    auto d2 = bp::parse_json(fixture());
    check(sb && d2 && sb->apply_index(*d2).empty(), "sabotage: setup");
    if (!sb || !d2) continue;
    check(sqlite3_exec(sb->raw(), drop, nullptr, nullptr, nullptr) == SQLITE_OK, "sabotage: drop table");
    bool is_edges = drop[11] == 'e';
    check(read_failed_closed(sb->search("billing invoice total", {})), is_edges ? "sabotage: search fails closed (edges dropped)" : "sabotage: search fails closed (nodes_fts dropped)");
    if (is_edges) check(read_failed_closed(sb->blast_radius("sym:a", {})), "sabotage: blast fails closed (edges dropped)");
  }

  // concurrency: 4 readers (own connection each) + 1 WAL writer bumping epoch/seq/state together; zero torn snapshots
  { auto d0 = bp::parse_json(vdoc(0)); check(d0 && st->apply_index(*d0).empty(), "versioned seed"); }
  std::atomic<bool> stop{false};
  std::atomic<int> bad{0}, torn{0}, reads{0};
  std::vector<std::thread> ts;
  for (int i = 0; i < 4; ++i) ts.emplace_back([&] {
    std::string e;
    auto s = bp::NativeGraphStore::open(db, e);
    if (!s) { ++bad; return; }
    while (!stop.load()) {
      auto q = s->search("alpha", {});
      auto* h = q.get("hits");
      if (!h || h->a.empty()) ++bad; else if (!consistent(q, h->a[0].get("state")->s)) ++torn;
      auto bl = s->blast_radius("sym:a", {});
      auto* dp = bl.get("dependents");
      if (!dp || dp->a.size() != 2) ++bad;
      else for (auto& d : dp->a) if (!consistent(bl, d.get("state")->s)) ++torn;
      ++reads;
    }
  });
  ts.emplace_back([&] {
    std::string e;
    auto s = bp::NativeGraphStore::open(db, e);
    if (!s) { ++bad; stop = true; return; }
    for (int i = 1; i <= 150; ++i) {
      auto d = bp::parse_json(vdoc(i));
      if (!d || !s->apply_index(*d).empty()) ++bad;
    }
    stop = true;
  });
  for (auto& t : ts) t.join();
  check(bad == 0 && reads > 0, "4 readers + 1 writer concurrent, no errors");
  check(torn == 0, "zero torn {epoch,seq,state} cursors across 4 readers");
  st.reset();
  std::error_code ec;
  fs::remove_all(dir, ec);
  std::fprintf(out, "retriever-test: %d passed, %d failed -> %s\n", g_pass, g_fail, g_fail ? "FAIL" : "PASS");
  return g_fail ? 1 : 0;
}
