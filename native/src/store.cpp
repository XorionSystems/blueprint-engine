#include "bp/store.hpp"

#include <sqlite3.h>

#include <algorithm>
#include <cstring>
#include <map>
#include <set>
#include <unordered_map>

namespace bp {
namespace {

struct ReadErr { std::string detail; };
enum class Step { Row, Done, Error };

class Stmt {
 public:
  Stmt(sqlite3* db, const char* sql) : db_(db) { rc_ = sqlite3_prepare_v2(db, sql, -1, &s_, nullptr); }
  ~Stmt() { sqlite3_finalize(s_); }
  Stmt(const Stmt&) = delete;
  Stmt& operator=(const Stmt&) = delete;
  bool ok() const { return rc_ == SQLITE_OK; }
  void text(int i, const std::string& v) { sqlite3_bind_text(s_, i, v.data(), int(v.size()), SQLITE_TRANSIENT); }
  void i64(int i, std::int64_t v) { sqlite3_bind_int64(s_, i, v); }
  /// Tri-state step: anything other than ROW/DONE (ERROR, IOERR, CORRUPT, BUSY, ...) is Error.
  Step next() {
    int rc = sqlite3_step(s_);
    return rc == SQLITE_ROW ? Step::Row : rc == SQLITE_DONE ? Step::Done : Step::Error;
  }
  /// Read-path row: true = row, false = done; throws ReadErr (fail closed) on prepare or step error.
  bool row() {
    if (!ok()) throw ReadErr{sqlite3_errmsg(db_)};
    Step st = next();
    if (st == Step::Error) throw ReadErr{sqlite3_errmsg(db_)};
    return st == Step::Row;
  }
  void must_ok() const { if (!ok()) throw ReadErr{sqlite3_errmsg(db_)}; }
  int step() { return sqlite3_step(s_); }
  std::string col(int i) const {
    auto p = reinterpret_cast<const char*>(sqlite3_column_text(s_, i));
    return p ? std::string(p, std::size_t(sqlite3_column_bytes(s_, i))) : std::string();
  }
  std::int64_t num(int i) const { return sqlite3_column_int64(s_, i); }
  double dbl(int i) const { return sqlite3_column_double(s_, i); }
  void reset() { sqlite3_reset(s_); sqlite3_clear_bindings(s_); }
 private:
  sqlite3* db_ = nullptr;
  sqlite3_stmt* s_ = nullptr;
  int rc_ = SQLITE_OK;
};

bool exec(sqlite3* db, const char* sql) { return sqlite3_exec(db, sql, nullptr, nullptr, nullptr) == SQLITE_OK; }
/// One atomic WAL read snapshot (BEGIN DEFERRED ... COMMIT). Fails closed if BEGIN fails.
class ReadTx {
 public:
  explicit ReadTx(sqlite3* db) : db_(db) { ok_ = exec(db, "BEGIN DEFERRED;"); if (!ok_) err_ = sqlite3_errmsg(db); }
  ~ReadTx() { if (ok_ && !exec(db_, "COMMIT;")) exec(db_, "ROLLBACK;"); }
  ReadTx(const ReadTx&) = delete;
  ReadTx& operator=(const ReadTx&) = delete;
  bool ok() const { return ok_; }
  const std::string& err() const { return err_; }
 private:
  sqlite3* db_;
  bool ok_ = false;
  std::string err_;
};
bool u16lt(const std::string& a, const std::string& b) { return cmp_utf16_code_unit(a, b) < 0; }

const char* kSchema =
    "CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);"
    "CREATE TABLE IF NOT EXISTS nodes(logical_node_id TEXT PRIMARY KEY, file_path TEXT NOT NULL, symbol_name TEXT NOT NULL,"
    " kind TEXT NOT NULL, state TEXT NOT NULL, verdict TEXT NOT NULL, is_confirmed INTEGER NOT NULL, canonical_sha256 TEXT NOT NULL,"
    " summary_text TEXT NOT NULL, text_body TEXT NOT NULL, seq_updated INTEGER NOT NULL);"
    "CREATE TABLE IF NOT EXISTS edges(from_node_id TEXT NOT NULL, to_node_id TEXT NOT NULL, edge_kind TEXT NOT NULL,"
    " precision_tier TEXT NOT NULL, PRIMARY KEY(from_node_id, to_node_id, edge_kind));"
    "CREATE INDEX IF NOT EXISTS edges_to ON edges(to_node_id);"
    "CREATE INDEX IF NOT EXISTS edges_from ON edges(from_node_id);"
    "CREATE VIRTUAL TABLE IF NOT EXISTS nodes_fts USING fts5(logical_node_id UNINDEXED, symbol_name, file_path, summary_text, text_body, tokenize='unicode61');";

struct NodeMeta { std::string state; bool confirmed = false; std::int64_t seq = 0; };

std::string str_field(const JsonValue& o, const char* k) {
  const JsonValue* v = o.get(k);
  return v && v->is_string() ? v->s : std::string();
}
std::string meta_get(sqlite3* db, const char* key) {
  Stmt s(db, "SELECT value FROM meta WHERE key=?1");
  s.must_ok();
  s.text(1, key);
  return s.row() ? s.col(0) : std::string();
}
JsonValue jnum(double v) { return JsonValue::number(v); }
JsonValue cursor_json(const std::string& epoch, std::int64_t seq) {
  auto c = JsonValue::object();
  c.set("overlay_epoch_uuid", JsonValue::string(epoch));
  c.set("logical_seq", jnum(double(seq)));
  return c;
}
JsonValue err_json(const std::string& code, const std::string& detail) {
  auto o = JsonValue::object();
  o.set("ok", JsonValue::boolean(false));
  o.set("code", JsonValue::string(code));
  o.set("detail", JsonValue::string(detail));
  return o;
}
}  // namespace

std::string check_sqlite_version_floor(int v) {
  if (v < kSqliteFloor) return "SQLITE_VERSION_TOO_OLD: need >= 3.51.3, have " + std::to_string(v);
  if (v == kSqliteDenied) return "SQLITE_VERSION_DENIED: 3.52.0 rejected";
  return {};
}
bool is_fail_closed_state(std::string_view s) {
  static const char* const k[] = {"DISPUTED", "PROVISIONAL_HOLD", "STALE", "TAINTED_PENDING_REVERIFY", "CLOSURE_INCOMPLETE_UNVERIFIED",
                                  "LEASE_EXPIRED_UNVERIFIED", "RETRACTED_NO_REPLACEMENT",
                                  "CONTESTED", "STALE_UNVERIFIED", "QUARANTINED", "SUPERSEDED"};
  for (auto* x : k) if (s == x) return true;
  return false;
}
bool is_semantic_precision(std::string_view t) { return t == "COMPILER_EXACT" || t == "SCHEMA_VERIFIED" || t == "RUNTIME_TRACE_VERIFIED"; }

std::vector<std::string> tokenize_query(std::string_view text) {
  std::vector<std::string> out;
  std::string cur;
  auto flush = [&] {
    if (!cur.empty() && std::find(out.begin(), out.end(), cur) == out.end()) out.push_back(cur);
    cur.clear();
  };
  for (unsigned char c : text) {
    if (c >= 'A' && c <= 'Z') c = static_cast<unsigned char>(c + 32);
    if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) cur.push_back(char(c)); else flush();
  }
  flush();
  return out;
}
std::string fts5_quote_query(const std::vector<std::string>& tokens) {
  std::string q;
  for (auto& t : tokens) {
    if (!q.empty()) q += " OR ";
    q += '"';
    for (char c : t) { if (c == '"') q += '"'; q += c; }
    q += '"';
  }
  return q;
}

std::optional<NativeGraphStore> NativeGraphStore::open(const std::string& path, std::string& err) {
  if (auto why = check_sqlite_version_floor(sqlite3_libversion_number()); !why.empty()) { err = why; return std::nullopt; }
  sqlite3* db = nullptr;
  if (sqlite3_open_v2(path.c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nullptr) != SQLITE_OK) {
    err = std::string("SQLITE_OPEN_FAILED: ") + (db ? sqlite3_errmsg(db) : "oom");
    sqlite3_close(db);
    return std::nullopt;
  }
  sqlite3_busy_timeout(db, 5000);
  for (const char* p : {"PRAGMA trusted_schema = OFF;", "PRAGMA foreign_keys = ON;", "PRAGMA busy_timeout = 5000;"}) {
    if (!exec(db, p)) { err = std::string("PRAGMA_FAILED: ") + p; sqlite3_close(db); return std::nullopt; }
  }
  {
    Stmt jm(db, "PRAGMA journal_mode = WAL;");
    std::string mode;
    if (jm.ok() && jm.next() == Step::Row) mode = jm.col(0);
    const bool mem = path.empty() || path == ":memory:";
    if (!(mode == "wal" || (mem && mode == "memory"))) {
      err = "PRAGMA_FAILED: journal_mode=WAL returned '" + mode + "'";
      sqlite3_close(db);  // jm finalized below (scope) -- close after
      return std::nullopt;
    }
  }
  if (!exec(db, "BEGIN IMMEDIATE;")) { err = "SCHEMA_LOCK_FAILED"; sqlite3_close(db); return std::nullopt; }
  if (!exec(db, kSchema) || !exec(db, "COMMIT;")) {
    err = std::string("SCHEMA_FAILED: ") + sqlite3_errmsg(db);
    exec(db, "ROLLBACK;");
    sqlite3_close(db);
    return std::nullopt;
  }
  return NativeGraphStore(db);
}
NativeGraphStore::NativeGraphStore(NativeGraphStore&& o) noexcept : db_(o.db_) { o.db_ = nullptr; }
NativeGraphStore& NativeGraphStore::operator=(NativeGraphStore&& o) noexcept {
  if (this != &o) { sqlite3_close(db_); db_ = o.db_; o.db_ = nullptr; }
  return *this;
}
NativeGraphStore::~NativeGraphStore() { sqlite3_close(db_); }

std::string NativeGraphStore::apply_index(const JsonValue& doc) {
  if (!doc.is_object()) return "INVALID_DOC";
  const JsonValue* seq = doc.get("logical_seq");
  const JsonValue* nodes = doc.get("nodes");
  const JsonValue* edges = doc.get("edges");
  std::string epoch = str_field(doc, "overlay_epoch_uuid");
  if (epoch.empty() || !seq || !seq->is_integer() || seq->n < 0 || !nodes || !nodes->is_array() || !edges || !edges->is_array()) return "INVALID_DOC";
  // validate everything up front (fail closed on malformed input before touching the DB)
  for (auto& n : nodes->a) {
    if (!n.is_object() || str_field(n, "logical_node_id").empty()) return "INVALID_NODE";
    const JsonValue* su = n.get("seq_updated");
    if (!su || !su->is_integer() || su->n < 0) return "INVALID_NODE_SEQ";
  }
  for (auto& e : edges->a)
    if (!e.is_object() || str_field(e, "from_node_id").empty() || str_field(e, "to_node_id").empty()) return "INVALID_EDGE";
  if (!exec(db_, "BEGIN IMMEDIATE;")) return std::string("BEGIN_IMMEDIATE_FAILED: ") + sqlite3_errmsg(db_);
  auto fail = [&](const std::string& m) { exec(db_, "ROLLBACK;"); return m; };
  {  // epoch change: drop the old epoch's rows inside the same tx
    Stmt pe(db_, "SELECT value FROM meta WHERE key='overlay_epoch_uuid'");
    if (!pe.ok()) return fail("PREPARE_FAILED");
    std::string prev;
    Step st = pe.next();
    if (st == Step::Error) return fail(std::string("META_READ_FAILED: ") + sqlite3_errmsg(db_));
    if (st == Step::Row) prev = pe.col(0);
    pe.reset();
    if (!prev.empty() && prev != epoch &&
        !(exec(db_, "DELETE FROM edges;") && exec(db_, "DELETE FROM nodes_fts;") && exec(db_, "DELETE FROM nodes;")))
      return fail(std::string("EPOCH_RESET_FAILED: ") + sqlite3_errmsg(db_));
  }
  Stmt up(db_, "INSERT OR REPLACE INTO nodes VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)");
  Stmt fins(db_, "INSERT INTO nodes_fts(logical_node_id,symbol_name,file_path,summary_text,text_body) VALUES(?1,?2,?3,?4,?5)");
  Stmt eins(db_, "INSERT OR REPLACE INTO edges VALUES(?1,?2,?3,?4)");
  if (!up.ok() || !fins.ok() || !eins.ok()) return fail("PREPARE_FAILED");
  // nodes_fts.logical_node_id is UNINDEXED, so a per-row DELETE is a full FTS scan (O(n^2)). Instead: if nodes_fts already holds rows, drop
  // every batch id with ONE set-based scan, and insert only the last occurrence of an id repeated inside the batch (FTS stays 1:1).
  bool had_fts_rows = false;
  {
    Stmt any(db_, "SELECT 1 FROM nodes_fts LIMIT 1");
    if (!any.ok()) return fail("PREPARE_FAILED");
    Step as = any.next();
    if (as == Step::Error) return fail(std::string("NODE_PROBE_FAILED: ") + sqlite3_errmsg(db_));
    had_fts_rows = as == Step::Row;
  }
  std::unordered_map<std::string, std::size_t> last_idx;
  for (std::size_t i = 0; i < nodes->a.size(); ++i) last_idx[str_field(nodes->a[i], "logical_node_id")] = i;
  if (had_fts_rows) {
    std::string ids = "[";
    for (auto& kv : last_idx) { if (ids.size() > 1) ids += ','; ids += json_quote(kv.first); }
    ids += ']';
    Stmt fdel(db_, "DELETE FROM nodes_fts WHERE logical_node_id IN (SELECT value FROM json_each(?1))");
    if (!fdel.ok()) return fail("PREPARE_FAILED");
    fdel.text(1, ids);
    if (fdel.step() != SQLITE_DONE) return fail(std::string("FTS_DELETE_FAILED: ") + sqlite3_errmsg(db_));
  }
  std::size_t ni = 0;
  for (auto& n : nodes->a) {
    const JsonValue* conf = n.get("is_confirmed");
    const JsonValue* su = n.get("seq_updated");
    std::string id = str_field(n, "logical_node_id");
    up.text(1, id); up.text(2, str_field(n, "file_path")); up.text(3, str_field(n, "symbol_name")); up.text(4, str_field(n, "kind"));
    up.text(5, str_field(n, "state")); up.text(6, str_field(n, "verdict")); up.i64(7, conf && conf->type == JsonValue::Type::Bool && conf->b ? 1 : 0);
    up.text(8, str_field(n, "canonical_sha256")); up.text(9, str_field(n, "summary_text")); up.text(10, str_field(n, "text_body"));
    up.i64(11, std::int64_t(su->n));
    if (up.step() != SQLITE_DONE) return fail(std::string("NODE_WRITE_FAILED: ") + sqlite3_errmsg(db_));
    up.reset();
    if (last_idx[id] != ni++) continue;  // superseded by a later duplicate in this batch
    fins.text(1, id); fins.text(2, str_field(n, "symbol_name")); fins.text(3, str_field(n, "file_path"));
    fins.text(4, str_field(n, "summary_text")); fins.text(5, str_field(n, "text_body"));
    if (fins.step() != SQLITE_DONE) return fail("FTS_INSERT_FAILED");
    fins.reset();
  }
  for (auto& e : edges->a) {
    eins.text(1, str_field(e, "from_node_id")); eins.text(2, str_field(e, "to_node_id"));
    eins.text(3, str_field(e, "edge_kind")); eins.text(4, str_field(e, "precision_tier"));
    if (eins.step() != SQLITE_DONE) return fail(std::string("EDGE_WRITE_FAILED: ") + sqlite3_errmsg(db_));
    eins.reset();
  }
  Stmt m(db_, "INSERT OR REPLACE INTO meta VALUES(?1,?2)");
  if (!m.ok()) return fail("PREPARE_FAILED");
  const std::string sv = std::to_string(std::int64_t(seq->n));
  for (auto& kv : std::vector<std::pair<const char*, std::string>>{{"overlay_epoch_uuid", epoch}, {"logical_seq", sv}, {"index_watermark_seq", sv}}) {
    m.text(1, kv.first); m.text(2, kv.second);
    if (m.step() != SQLITE_DONE) return fail("META_WRITE_FAILED");
    m.reset();
  }
  if (!exec(db_, "COMMIT;")) return fail(std::string("COMMIT_FAILED: ") + sqlite3_errmsg(db_));
  return {};
}

Snapshot NativeGraphStore::resolve_snapshot(const std::optional<Pin>& pin) {
  Snapshot s;
  try {
    const std::string epoch = meta_get(db_, "overlay_epoch_uuid");
    const std::int64_t live = std::atoll(meta_get(db_, "logical_seq").c_str());
    s.live_seq = live;
    if (!pin) { s.ok = true; s.epoch = epoch; s.seq = live; return s; }
    if (pin->epoch != epoch) { s.code = "STALE_EPOCH"; s.detail = "overlay_epoch_uuid mismatch (possible PITR/failover fork)"; return s; }
    if (pin->seq > live) { s.code = "SNAPSHOT_FUTURE"; s.detail = "pinned seq " + std::to_string(pin->seq) + " is ahead of overlay seq " + std::to_string(live); return s; }
    s.ok = true; s.pinned = true; s.epoch = pin->epoch; s.seq = pin->seq;
  } catch (const ReadErr& e) {
    s = Snapshot{};
    s.code = "SQLITE_READ_FAILED"; s.detail = e.detail;
  }
  return s;
}

JsonValue NativeGraphStore::search(const std::string& query, const SearchOpts& opts) {
  ReadTx tx(db_);
  if (!tx.ok()) return err_json("SQLITE_READ_FAILED", tx.err());
  try { return search_locked(query, opts); } catch (const ReadErr& e) { return err_json("SQLITE_READ_FAILED", e.detail); }
}
JsonValue NativeGraphStore::blast_radius(const std::string& root_id, const BlastOpts& opts) {
  ReadTx tx(db_);
  if (!tx.ok()) return err_json("SQLITE_READ_FAILED", tx.err());
  try { return blast_locked(root_id, opts); } catch (const ReadErr& e) { return err_json("SQLITE_READ_FAILED", e.detail); }
}

JsonValue NativeGraphStore::search_locked(const std::string& query, const SearchOpts& opts) {
  Snapshot snap = resolve_snapshot(opts.pin);
  if (!snap.ok) return err_json(snap.code, snap.detail);
  const int limit = std::max(1, opts.limit);
  const int budget = std::max(limit * 5, 50);
  const auto tokens = tokenize_query(query);
  std::map<std::string, NodeMeta> meta;
  auto load = [&](const std::string& id) -> const NodeMeta* {
    auto it = meta.find(id);
    if (it != meta.end()) return &it->second;
    Stmt s(db_, "SELECT state,is_confirmed,seq_updated FROM nodes WHERE logical_node_id=?1");
    s.must_ok();
    s.text(1, id);
    if (!s.row()) return nullptr;
    return &(meta[id] = NodeMeta{s.col(0), s.num(1) != 0, s.num(2)});
  };
  // 1) exact identifier list
  std::vector<std::string> exact;
  {
    std::set<std::string> seen;
    Stmt s(db_, "SELECT logical_node_id FROM nodes WHERE lower(symbol_name)=?1 OR lower(logical_node_id)=?1");
    s.must_ok();
    for (auto& t : tokens) { s.text(1, t); while (s.row()) seen.insert(s.col(0)); s.reset(); }
    exact.assign(seen.begin(), seen.end());
    std::sort(exact.begin(), exact.end(), u16lt);
  }
  // 2) FTS5 lexical (bm25 asc = best first, utf16 tie-break)
  std::vector<std::string> lex_raw;
  if (!tokens.empty()) {
    Stmt s(db_, "SELECT logical_node_id, bm25(nodes_fts) FROM nodes_fts WHERE nodes_fts MATCH ?1");
    s.must_ok();
    s.must_ok();
    {
      s.text(1, fts5_quote_query(tokens));
      std::vector<std::pair<double, std::string>> rows;
      while (s.row()) rows.emplace_back(s.dbl(1), s.col(0));
      std::sort(rows.begin(), rows.end(), [](auto& a, auto& b) { return a.first < b.first || (a.first == b.first && u16lt(a.second, b.second)); });
      for (auto& r : rows) lex_raw.push_back(r.second);
      if (lex_raw.size() > std::size_t(budget)) lex_raw.resize(std::size_t(budget));
    }
  }
  std::set<std::string> excluded, after_pin;
  auto eligible = [&](const std::string& id) {
    const NodeMeta* m = load(id);
    if (!m) return false;
    if (opts.pin && m->seq > opts.pin->seq) { after_pin.insert(id); return false; }
    if (is_fail_closed_state(m->state)) { excluded.insert(id); return false; }
    return true;
  };
  std::vector<std::string> exact_ids, lex_ids;
  for (auto& id : exact) if (eligible(id)) exact_ids.push_back(id);
  for (auto& id : lex_raw) if (eligible(id)) lex_ids.push_back(id);
  // 3) semantic graph boost: undirected 2-hop neighbours of top-5 lexical hits
  std::vector<std::string> graph_ids;
  {
    std::set<std::string> seeds, seen;
    std::vector<std::string> frontier;
    for (std::size_t i = 0; i < lex_ids.size() && i < 5; ++i) { seeds.insert(lex_ids[i]); seen.insert(lex_ids[i]); frontier.push_back(lex_ids[i]); }
    Stmt s(db_, "SELECT to_node_id,precision_tier FROM edges WHERE from_node_id=?1 UNION ALL SELECT from_node_id,precision_tier FROM edges WHERE to_node_id=?1");
    s.must_ok();
    for (int hop = 1; hop <= 2 && !frontier.empty(); ++hop) {
      std::set<std::string> next;
      for (auto& f : frontier) {
        s.text(1, f);
        while (s.row()) if (is_semantic_precision(s.col(1)) && !seen.count(s.col(0))) next.insert(s.col(0));
        s.reset();
      }
      std::vector<std::string> lvl(next.begin(), next.end());
      std::sort(lvl.begin(), lvl.end(), u16lt);
      for (auto& id : lvl) { seen.insert(id); if (eligible(id) && graph_ids.size() < std::size_t(budget * 4)) graph_ids.push_back(id); }
      frontier = lvl;
    }
  }
  // 4) RRF + CONFIRMED_BONUS
  std::map<std::string, double> fused;
  for (auto* list : {&exact_ids, &lex_ids, &graph_ids})
    for (std::size_t i = 0; i < list->size(); ++i) fused[(*list)[i]] += 1.0 / double(kRrfK + int(i) + 1);
  struct C { std::string id; double score; bool conf; };
  std::vector<C> cs;
  double top = 4.9406564584124654e-324;
  for (auto& [id, sc] : fused) { cs.push_back({id, sc, meta[id].confirmed}); top = std::max(top, sc); }
  auto eff = [&](const C& c) { return c.score / top + (c.conf ? kConfirmedBonus : 0.0); };
  std::stable_sort(cs.begin(), cs.end(), [&](const C& a, const C& b) {
    double ea = eff(a), eb = eff(b);
    if (ea != eb) return ea > eb;
    if (a.conf != b.conf) return a.conf;
    return u16lt(a.id, b.id);
  });
  auto rank_of = [](const std::vector<std::string>& v, const std::string& id) {
    auto it = std::find(v.begin(), v.end(), id);
    return it == v.end() ? JsonValue::null() : jnum(double(it - v.begin() + 1));
  };
  auto hits = JsonValue::array();
  for (std::size_t i = 0; i < cs.size() && i < std::size_t(limit); ++i) {
    auto h = JsonValue::object();
    h.set("node_id", JsonValue::string(cs[i].id));
    h.set("is_confirmed", JsonValue::boolean(cs[i].conf));
    h.set("state", JsonValue::string(meta[cs[i].id].state));
    h.set("score", jnum(cs[i].score));
    h.set("exact_rank", rank_of(exact_ids, cs[i].id));
    h.set("lexical_rank", rank_of(lex_ids, cs[i].id));
    h.set("graph_rank", rank_of(graph_ids, cs[i].id));
    hits.a.push_back(std::move(h));
  }
  auto o = JsonValue::object();
  o.set("cursor", cursor_json(snap.epoch, snap.seq));
  o.set("hits", std::move(hits));
  o.set("excluded_fail_closed", jnum(double(excluded.size())));
  o.set("excluded_after_pin", jnum(double(after_pin.size())));
  return o;
}

JsonValue NativeGraphStore::blast_locked(const std::string& root_id, const BlastOpts& opts) {
  Snapshot snap = resolve_snapshot(opts.pin);
  if (!snap.ok) return err_json(snap.code, snap.detail);
  Stmt rootq(db_, "SELECT 1 FROM nodes WHERE logical_node_id=?1");
  rootq.must_ok();
  rootq.text(1, root_id);
  if (!rootq.row()) return err_json("ROOT_MISSING", "root " + root_id + " missing from index");
  const int max_depth = std::max(1, std::min(6, opts.max_depth));
  // dependents of X = from_node_id of edges where to_node_id = X (reverse BFS), semantic tiers only.
  struct Dep { int hop; std::string tier; };
  std::map<std::string, Dep> deps;
  std::vector<std::string> frontier{root_id};
  Stmt in(db_, "SELECT from_node_id,precision_tier FROM edges WHERE to_node_id=?1");
  in.must_ok();
  for (int hop = 1; hop <= max_depth && !frontier.empty(); ++hop) {
    std::map<std::string, std::string> found;  // id -> min tier at this hop
    for (auto& f : frontier) {
      in.text(1, f);
      while (in.row()) {
        std::string from = in.col(0), tier = in.col(1);
        if (!is_semantic_precision(tier) || from == root_id || deps.count(from)) continue;
        auto it = found.find(from);
        if (it == found.end() || tier < it->second) found[from] = tier;
      }
      in.reset();
    }
    frontier.clear();
    for (auto& [id, tier] : found) { deps[id] = {hop, tier}; frontier.push_back(id); }
  }
  // lexical edges into root or dependents are ignored (counted); candidates only on request
  std::set<std::string> impacted{root_id};
  for (auto& [id, d] : deps) impacted.insert(id);
  std::int64_t ignored = 0;
  std::set<std::string> lex_cand;
  Stmt lq(db_, "SELECT from_node_id FROM edges WHERE to_node_id=?1 AND precision_tier='LEXICAL_CANDIDATE'");
  lq.must_ok();
  for (auto& id : impacted) {
    lq.text(1, id);
    while (lq.row()) { ++ignored; std::string f = lq.col(0); if (!impacted.count(f)) lex_cand.insert(f); }
    lq.reset();
  }
  struct Row { std::string id; Dep d; std::string state; bool conf; };
  std::vector<Row> rows;
  std::int64_t after_pin = 0;
  Stmt nq(db_, "SELECT state,is_confirmed,seq_updated FROM nodes WHERE logical_node_id=?1");
  nq.must_ok();
  for (auto& [id, d] : deps) {
    nq.text(1, id);
    if (!nq.row()) return err_json("INDEX_SKEW", "dependent " + id + " missing from nodes");
    if (opts.pin && nq.num(2) > opts.pin->seq) { ++after_pin; nq.reset(); continue; }
    rows.push_back({id, d, nq.col(0), nq.num(1) != 0});
    nq.reset();
  }
  std::sort(rows.begin(), rows.end(), [](const Row& a, const Row& b) { return a.d.hop != b.d.hop ? a.d.hop < b.d.hop : u16lt(a.id, b.id); });
  auto arr = JsonValue::array();
  for (auto& r : rows) {
    auto o = JsonValue::object();
    o.set("node_id", JsonValue::string(r.id));
    o.set("hop", jnum(r.d.hop));
    o.set("state", JsonValue::string(r.state));
    o.set("is_confirmed", JsonValue::boolean(r.conf));
    o.set("via_precision", JsonValue::string(r.d.tier));
    arr.a.push_back(std::move(o));
  }
  auto res = JsonValue::object();
  res.set("cursor", cursor_json(snap.epoch, snap.seq));
  res.set("dependents", std::move(arr));
  res.set("ignored_lexical_edges", jnum(double(ignored)));
  res.set("excluded_after_pin", jnum(double(after_pin)));
  if (opts.include_lexical) {
    std::vector<std::string> lc(lex_cand.begin(), lex_cand.end());
    std::sort(lc.begin(), lc.end(), u16lt);
    if (lc.size() > 200) lc.resize(200);
    auto la = JsonValue::array();
    for (auto& s : lc) la.a.push_back(JsonValue::string(s));
    res.set("lexical_candidates", std::move(la));
  }
  return res;
}

}  // namespace bp
