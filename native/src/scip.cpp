// SCIP index.scip decoder. Arithmetic deliberately mirrors the TS reference (varints accumulate as IEEE doubles).
#include "bp/scip.hpp"

#include <algorithm>
#include <cmath>
#include <map>
#include <set>
#include <cstdint>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace bp {
namespace {
struct Err { std::string m; };
[[noreturn]] void fail(const char* m) { throw Err{std::string("SCIP_DECODE_ERROR: ") + m}; }

struct Field { double n, v; int w; std::string_view b; };

/// Varint: <= 10 bytes, 10th byte may only carry bit 63 (canonical 64-bit); value accumulated as double like the TS twin.
double varint(std::string_view buf, std::size_t& p) {
  double r = 0, mul = 1;
  for (int i = 0; i < 10; ++i) {
    if (p >= buf.size()) fail("truncated varint");
    auto b = static_cast<unsigned char>(buf[p++]);
    if (i == 9 && (b & 0x7e)) fail("varint exceeds 64 bits");
    r += double(b & 0x7f) * mul;
    mul *= 128;
    if (!(b & 0x80)) return r;
  }
  fail("varint too long");
}
/// Streaming protobuf wire cursor: yields one field at a time, never materialises the message's field list.
struct Walker {
  std::string_view buf;
  std::size_t p = 0;
  explicit Walker(std::string_view b) : buf(b) {}
  bool next(Field& out) {
    for (;;) {
      if (p >= buf.size()) return false;
      double tag = varint(buf, p), n = std::floor(tag / 8);
      int w = int(std::fmod(tag, 8));
      if (n == 0) fail("field 0");
      if (w == 0) { out = {n, varint(buf, p), 0, {}}; return true; }
      if (w == 2) {
        double l = varint(buf, p);
        if (double(p) + l > double(buf.size())) fail("truncated field");
        out = {n, l, 2, buf.substr(p, std::size_t(l))};
        p += std::size_t(l);
        return true;
      }
      if (w == 1 || w == 5) {
        std::size_t l = w == 1 ? 8 : 4;
        if (p + l > buf.size()) fail("truncated fixed");
        p += l;
        continue;
      }
      fail("bad wire type");
    }
  }
};
std::string str(std::string_view b) {
  if (!is_valid_utf8(b)) fail("invalid utf8");
  if (b.size() >= 3 && b.substr(0, 3) == "\xEF\xBB\xBF") b.remove_prefix(3);  // TextDecoder strips a leading BOM
  if (b.find('\0') != std::string_view::npos) fail("NUL byte in path or symbol");  // would collide in the from\0to\0kind edge key
  return std::string(b);
}
/// Packed repeated varints: validates EVERY varint (malformed -> fail closed) but retains only the first value, allocating nothing.
double packed_first(std::string_view b) {
  double first = 0;
  bool have = false;
  std::size_t p = 0;
  while (p < b.size()) {
    double r = 0, mul = 1;
    bool done = false;
    for (int i = 0; i < 10 && p < b.size(); ++i) {
      auto x = static_cast<unsigned char>(b[p++]);
      if (i == 9 && (x & 0x7e)) fail("varint exceeds 64 bits");
      r += double(x & 0x7f) * mul;
      mul *= 128;
      if (!(x & 0x80)) { done = true; break; }
    }
    if (!done) fail("truncated packed int");
    if (!have) { first = r; have = true; }
  }
  return first;
}
struct Node { std::string id, file_path, name, kind, summary; double line; };
struct Edge { std::string from, to, kind; };
JsonValue node_json(const Node& n) {
  auto o = JsonValue::object();
  o.set("logical_node_id", JsonValue::string(n.id));
  o.set("file_path", JsonValue::string(n.file_path));
  o.set("symbol_name", JsonValue::string(n.name));
  o.set("kind", JsonValue::string(n.kind));
  o.set("line", JsonValue::number(n.line));
  o.set("precision_tier", JsonValue::string("COMPILER_EXACT"));
  o.set("summary_text", JsonValue::string(n.summary));
  return o;
}
}  // namespace

std::expected<JsonValue, std::string> parse_scip_index(std::string_view buf, std::string_view repo_id, ScipCaps caps) {
  try {
    std::unordered_map<std::string, Node> nodes;
    std::map<std::string, Edge> edges;  // key = from\0to\0kind (dedupe, ignores insertion order)
    double documents = 0;
    bool truncated = false;
    const std::string repo(repo_id);
    auto add_node = [&](Node n) {
      if (nodes.count(n.id)) return true;
      if (nodes.size() >= caps.max_nodes) { truncated = true; return false; }
      nodes.emplace(n.id, std::move(n));
      return true;
    };
    auto add_edge = [&](const std::string& f, const std::string& t, const char* k) {
      std::string key = f + '\0' + t + '\0' + k;
      if (edges.count(key)) return;
      if (edges.size() >= caps.max_edges) { truncated = true; return; }
      edges.emplace(std::move(key), Edge{f, t, k});
    };
    // Hard budgets: bound RAM on adversarial input long before the 64 MiB input cap could be amplified.
    constexpr std::size_t kMaxPending = 4'000'000;
    const std::size_t kMaxPoolBytes = caps.max_pool_bytes;
    std::size_t pool_bytes = 0;
    std::vector<std::string> syms, docs;  // interned raw symbols / doc ids; pending refers to them by uint32 index
    std::unordered_map<std::string, std::uint32_t> sym_ix, doc_ix;
    std::vector<char> sym_node;  // sym index -> a scip_symbol node exists
    auto intern = [&](std::vector<std::string>& pool, std::unordered_map<std::string, std::uint32_t>& ix, const std::string& v) {
      auto it = ix.find(v);
      if (it != ix.end()) return it->second;
      pool_bytes += v.size() + 64;
      if (pool_bytes > kMaxPoolBytes || pool.size() >= 0xFFFFFFF0u) fail("memory budget exceeded");
      auto id = std::uint32_t(pool.size());
      pool.push_back(v);
      ix.emplace(v, id);
      return id;
    };
    struct Pending { std::uint32_t doc, sym; std::uint8_t calls; };
    std::vector<Pending> pending;
    std::unordered_set<std::uint64_t> pending_seen;  // incremental dedupe (order-preserving: duplicates are no-ops in add_edge)
    auto add_pending = [&](std::uint32_t d, std::uint32_t y, std::uint8_t calls) {
      if (!pending_seen.insert((std::uint64_t(d) << 33) | (std::uint64_t(y) << 1) | calls).second) return;
      if (pending.size() >= kMaxPending) fail("memory budget exceeded");
      pending.push_back({d, y, calls});
    };
    Walker top(buf);
    for (Field f; top.next(f);) {
      if (f.n != 2 || f.w != 2) continue;
      ++documents;
      std::string path;
      struct Occ { std::uint32_t sym; double line; bool def; };
      std::vector<Occ> occ;
      Walker dw(f.b);
      for (Field d; dw.next(d);) {
        if (d.n == 1 && d.w == 2) path = str(d.b);
        else if (d.n == 2 && d.w == 2) {
          std::string sym;
          double roles = 0, first = 0;
          Walker ow(d.b);
          for (Field o; ow.next(o);) {
            if (o.n == 1 && o.w == 2) first = packed_first(o.b);
            else if (o.n == 2 && o.w == 2) sym = str(o.b);
            else if (o.n == 3 && o.w == 0) roles = o.v;
          }
          if (!sym.empty() && sym.rfind("local ", 0) != 0) {
            auto si = intern(syms, sym_ix, sym);
            if (sym_node.size() < syms.size()) sym_node.resize(syms.size(), 0);
            // charge occ plus stable_sort scratch (2x) against the same budget; pool_bytes is monotonic so freed per-doc vectors are never double-counted
            if (occ.size() >= kMaxPending || pool_bytes + (occ.size() + 1) * 2 * sizeof(Occ) > kMaxPoolBytes) fail("memory budget exceeded");
            occ.push_back({si, first + 1, std::fmod(roles, 2.0) == 1.0});
          }
        }
      }
      bool dotdot = false;
      for (std::size_t s = 0; s <= path.size();) {
        std::size_t e = path.find('/', s);
        if (e == std::string::npos) e = path.size();
        if (path.compare(s, e - s, "..") == 0 && e - s == 2) dotdot = true;
        s = e + 1;
      }
      if (path.empty() || path[0] == '/' || dotdot) fail("unsafe or missing relative_path");
      const std::string doc = "scipdoc:" + repo + ":" + path;
      if (!add_node({doc, path, path, "file_module", "SCIP document " + path, 1})) continue;
      const std::uint32_t di = intern(docs, doc_ix, doc);
      std::stable_sort(occ.begin(), occ.end(), [&](const Occ& a, const Occ& b) {
        int c = a.sym == b.sym ? 0 : cmp_utf16_code_unit(syms[a.sym], syms[b.sym]);
        return c != 0 ? c < 0 : a.line < b.line;
      });
      for (const Occ& o : occ) {
        const std::string& osym = syms[o.sym];
        std::string name;  // split(" ").slice(4).join(" ") || sym
        std::size_t pos = 0;
        for (int i = 0; i < 4 && pos != std::string::npos; ++i) { pos = osym.find(' ', pos); if (pos != std::string::npos) ++pos; }
        if (pos != std::string::npos) name = osym.substr(pos);
        if (name.empty()) name = osym;
        if (o.def) {
          std::string id = "scip:" + repo + ":" + osym;
          if (!nodes.count(id) && !add_node({id, path, name, "scip_symbol", "SCIP symbol " + name, o.line})) continue;
          sym_node[o.sym] = 1;
          add_edge(doc, id, "DEFINES");
        } else {
          add_pending(di, o.sym, 0);
          if (osym.size() >= 3 && osym.compare(osym.size() - 3, 3, "().") == 0) add_pending(di, o.sym, 1);
        }
      }
    }
    for (auto& p : pending)
      if (sym_node[p.sym]) add_edge(docs[p.doc], "scip:" + repo + ":" + syms[p.sym], p.calls ? "CALLS" : "REFERENCES");
    std::vector<const Node*> ns;
    for (auto& [k, v] : nodes) ns.push_back(&v);
    std::sort(ns.begin(), ns.end(), [](const Node* a, const Node* b) { return cmp_utf16_code_unit(a->id, b->id) < 0; });
    std::vector<std::pair<std::string, const Edge*>> es;
    for (auto& [k, v] : edges) es.emplace_back(k, &v);
    std::sort(es.begin(), es.end(), [](auto& a, auto& b) { return cmp_utf16_code_unit(a.first, b.first) < 0; });
    auto na = JsonValue::array(), ea = JsonValue::array();
    for (auto* n : ns) na.a.push_back(node_json(*n));
    for (auto& [k, e] : es) {
      auto o = JsonValue::object();
      o.set("from_node_id", JsonValue::string(e->from));
      o.set("to_node_id", JsonValue::string(e->to));
      o.set("edge_kind", JsonValue::string(e->kind));
      o.set("precision_tier", JsonValue::string("COMPILER_EXACT"));
      ea.a.push_back(std::move(o));
    }
    auto g = JsonValue::object();
    g.set("nodes", std::move(na));
    g.set("edges", std::move(ea));
    g.set("documents", JsonValue::number(documents));
    g.set("truncated", JsonValue::boolean(truncated));
    return g;
  } catch (const Err& e) {
    return std::unexpected(e.m);
  }
}

}  // namespace bp
