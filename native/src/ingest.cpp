// bp-native directory scanner.
#include "bp/ingest.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <set>
#include <utility>
#include <string_view>
#include <vector>

#include "bp/redact.hpp"

namespace bp {
namespace {
struct Ctx {
  NativeGraphStore* store = nullptr;
  std::string repo;
  IngestLimits lim;
  JsonValue nodes = JsonValue::array(), edges = JsonValue::array();
  long files = 0, symbols = 0, skipped_symlink = 0, skipped_large = 0, skipped_binary = 0, skipped_secret = 0, skipped_ext = 0;
  bool truncated = false;
  dev_t root_dev = 0;
  std::set<std::pair<dev_t, ino_t>> seen_dirs;
  long skipped_ignored_dir = 0;
  double t_read = 0, t_scrub = 0, t_parse = 0;  // ms, phase timers (emitted only when BP_INGEST_TIMING is set)
};
using Clock = std::chrono::steady_clock;
double ms_since(Clock::time_point t) { return std::chrono::duration<double, std::milli>(Clock::now() - t).count(); }
bool ignored_dir(std::string_view n, std::string_view rel) {
  for (const char* x : {".mise", ".venv", ".ruff_cache", "dist", "build", "target", ".next", ".turbo", "__pycache__", "coverage", "logs", "log"})
    if (n == x) return true;
  return rel == "data";  // root-level data/ only; src/**/data may be source
}
constexpr std::size_t kMaxTotalNodes = 50000;  // hard cap on emitted nodes (files + symbols), independent of max_files
std::string lower(std::string_view v) {
  std::string o(v);
  for (auto& ch : o) if (ch >= 'A' && ch <= 'Z') ch = char(ch - 'A' + 'a');
  return o;
}
bool ends_with(std::string_view s, std::string_view x) { return s.size() >= x.size() && s.substr(s.size() - x.size()) == x; }
bool starts_with(std::string_view s, std::string_view x) { return s.substr(0, x.size()) == x; }
bool secret_name(std::string_view raw) {
  const std::string l = lower(raw);
  std::string_view n = l;
  return starts_with(n, ".env") || starts_with(n, "id_rsa") || starts_with(n, "id_ed25519") || starts_with(n, "credentials") || n == ".npmrc" ||
         n == ".netrc" || n == ".pgpass" || n == ".git-credentials" || n == ".dev.vars" ||
         ends_with(n, ".pem") || ends_with(n, ".key") || ends_with(n, ".p12") || ends_with(n, ".pfx") || ends_with(n, ".tfvars");
}
bool secret_dir(std::string_view raw) {
  const std::string n = lower(raw);
  return n == ".ssh" || n == ".aws" || n == ".gnupg" || n == ".wrangler";
}
bool code_ext(std::string_view n) {
  auto dot = n.rfind('.');
  if (dot == std::string_view::npos) return false;
  auto e = n.substr(dot + 1);
  for (const char* x : {"ts", "tsx", "js", "jsx", "mjs", "cjs", "mts", "cts", "cpp", "cc", "cxx", "hpp", "hh", "h", "c", "go", "py", "rs", "java", "kt", "swift", "rb", "php", "sh", "sql", "md"})
    if (e == x) return true;
  return false;
}
bool ident_char(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '$'; }
/// Hand-written declaration matcher (no regex): returns name and whether it is a type-ish declaration.
bool decl(std::string_view l, std::string& name, bool& type) {
  auto skip = [&](std::string_view p) { if (starts_with(l, p)) { l.remove_prefix(p.size()); return true; } return false; };
  while (!l.empty() && (l[0] == ' ' || l[0] == '\t')) l.remove_prefix(1);
  for (bool again = true; again;) {
    again = false;
    for (const char* p : {"export ", "default ", "async ", "public ", "private ", "protected ", "static ", "pub ", "final ", "abstract ", "declare "}) if (skip(p)) again = true;
  }
  struct K { const char* kw; bool type; };
  for (K k : {K{"function ", false}, K{"class ", true}, K{"interface ", true}, K{"struct ", true}, K{"enum ", true}, K{"def ", false}, K{"fn ", false}, K{"func ", false}, K{"type ", true}, K{"const ", false}, K{"let ", false}}) {
    if (!skip(k.kw)) continue;
    if (starts_with(l, "(") && std::string_view(k.kw) == "func ") { auto c = l.find(')'); if (c == std::string_view::npos) return false; l.remove_prefix(c + 1); while (!l.empty() && l[0] == ' ') l.remove_prefix(1); }
    std::size_t n = 0;
    while (n < l.size() && ident_char(l[n])) ++n;
    if (n == 0 || n > 128) return false;
    std::string_view rest = l.substr(n);
    if ((std::string_view(k.kw) == "const " || std::string_view(k.kw) == "let ") && rest.find("=>") == std::string_view::npos && rest.find("function") == std::string_view::npos) return false;
    name.assign(l.substr(0, n));
    type = k.type;
    return true;
  }
  return false;
}
void emit_node(Ctx& c, const std::string& id, const std::string& path, const std::string& name, const char* kind, const std::string& summary, const std::string& body, const std::string& sha) {
  auto o = JsonValue::object();
  o.set("logical_node_id", JsonValue::string(id));
  o.set("file_path", JsonValue::string(path));
  o.set("symbol_name", JsonValue::string(name));
  o.set("kind", JsonValue::string(kind));
  // Lexical scan only: never claim CONFIRMED/OK. UNVERIFIED is not a fail-closed state, so FTS5 queries still return these nodes.
  o.set("state", JsonValue::string("UNVERIFIED"));
  o.set("verdict", JsonValue::string("UNKNOWN"));
  o.set("is_confirmed", JsonValue::boolean(false));
  o.set("canonical_sha256", JsonValue::string(sha));
  o.set("summary_text", JsonValue::string(summary));
  o.set("text_body", JsonValue::string(body));
  o.set("seq_updated", JsonValue::number(1));
  c.nodes.a.push_back(std::move(o));
}
void emit_edge(Ctx& c, const std::string& f, const std::string& t) {
  auto o = JsonValue::object();
  o.set("from_node_id", JsonValue::string(f));
  o.set("to_node_id", JsonValue::string(t));
  o.set("edge_kind", JsonValue::string("CONTAINS"));
  o.set("precision_tier", JsonValue::string("LEXICAL_CANDIDATE"));
  c.edges.a.push_back(std::move(o));
}
void scan_file(Ctx& c, int dfd, const std::string& name, const std::string& rel) {
  auto t0 = Clock::now();
  int fd = ::openat(dfd, name.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) { if (errno == ELOOP) ++c.skipped_symlink; return; }
  struct stat sb{};
  if (::fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode)) { ::close(fd); return; }
  if (std::size_t(sb.st_size) > c.lim.max_file_bytes) { ::close(fd); ++c.skipped_large; return; }
  std::string data(std::size_t(sb.st_size), '\0');
  std::size_t got = 0;
  while (got < data.size()) {
    ssize_t n = ::read(fd, data.data() + got, data.size() - got);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) break;
    got += std::size_t(n);
  }
  ::close(fd);
  data.resize(got);
  if (data.find('\0') != std::string::npos || !is_valid_utf8(data)) { ++c.skipped_binary; return; }
  if (c.nodes.a.size() >= kMaxTotalNodes) { c.truncated = true; return; }
  c.t_read += ms_since(t0);
  ++c.files;
  const std::string fid = "file:" + c.repo + ":" + rel;
  const std::string sha = sha256_hex(data);
  t0 = Clock::now();
  std::string scrubbed = scrub_literal(data, 4096).value;
  c.t_scrub += ms_since(t0);
  t0 = Clock::now();
  emit_node(c, fid, rel, rel, "file_module", "File " + rel, scrubbed, sha);
  int ln = 0;
  int per_file = 0;
  for (std::size_t s = 0; s < data.size() && per_file < 2000;) {
    std::size_t e = data.find('\n', s);
    if (e == std::string::npos) e = data.size();
    ++ln;
    std::string_view line(data.data() + s, std::min<std::size_t>(e - s, 512));
    std::string sym;
    bool type = false;
    if (decl(line, sym, type)) {
      if (c.nodes.a.size() >= kMaxTotalNodes) { c.truncated = true; break; }
      std::string id = "sym:" + c.repo + ":" + rel + "#" + sym + ":" + std::to_string(ln);
      emit_node(c, id, rel, sym, type ? "poly_type" : "poly_function", sym + " in " + rel, "", sha);
      emit_edge(c, fid, id);
      ++c.symbols;
      ++per_file;
    }
    s = e + 1;
  }
  c.t_parse += ms_since(t0);
}
void walk(Ctx& c, int dfd, const std::string& rel, int depth) {  // takes ownership of dfd
  struct stat ds{};
  if (::fstat(dfd, &ds) != 0 || ds.st_dev != c.root_dev || !c.seen_dirs.insert({ds.st_dev, ds.st_ino}).second) { ::close(dfd); return; }
  DIR* d = ::fdopendir(dfd);
  if (!d) { ::close(dfd); return; }
  std::vector<std::string> names;
  while (dirent* e = ::readdir(d)) {
    std::string_view n = e->d_name;
    if (n == "." || n == "..") continue;
    names.emplace_back(n);
  }
  std::sort(names.begin(), names.end());
  const int fd = ::dirfd(d);
  for (auto& n : names) {
    if (c.truncated) break;
    if (c.files >= long(c.lim.max_files)) { c.truncated = true; break; }
    std::string r = rel.empty() ? n : rel + "/" + n;
    if (!is_valid_utf8(n)) { ++c.skipped_binary; continue; }
    struct stat sb{};
    if (::fstatat(fd, n.c_str(), &sb, AT_SYMLINK_NOFOLLOW) != 0) continue;
    if (S_ISLNK(sb.st_mode)) { ++c.skipped_symlink; continue; }
    if (S_ISDIR(sb.st_mode)) {
      if (n == ".git" || n == "node_modules" || secret_dir(n) || r == "native/build" || depth >= c.lim.max_depth) continue;
      if (ignored_dir(n, r)) { ++c.skipped_ignored_dir; continue; }
      int sub = ::openat(fd, n.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
      if (sub >= 0) walk(c, sub, r, depth + 1);
    } else if (S_ISREG(sb.st_mode)) {
      if (secret_name(n)) { ++c.skipped_secret; continue; }
      if (!code_ext(n)) { ++c.skipped_ext; continue; }
      scan_file(c, fd, n, r);
    }
  }
  ::closedir(d);
}
JsonValue err(const char* code, const std::string& d) {
  auto o = JsonValue::object();
  o.set("code", JsonValue::string(code));
  o.set("detail", JsonValue::string(d));
  return o;
}
}  // namespace

JsonValue ingest_directory(NativeGraphStore& store, const std::string& root, const std::string& repo_id, const IngestLimits& lim) {
  if (repo_id.empty() || !is_valid_utf8(repo_id)) return err("INVALID_REPO_ID", "repo id must be non-empty UTF-8");
  int rfd = ::open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);  // the operator-supplied root may itself be a symlink; everything below it may not
  if (rfd < 0) return err("ROOT_UNREADABLE", std::strerror(errno));
  Ctx c;
  c.store = &store;
  c.repo = repo_id;
  c.lim = lim;
  struct stat rs{};
  if (::fstat(rfd, &rs) != 0) { ::close(rfd); return err("ROOT_UNREADABLE", std::strerror(errno)); }
  c.root_dev = rs.st_dev;
  auto tw = Clock::now();
  walk(c, rfd, "", 0);
  const double t_walk_total = ms_since(tw);
  auto tj = Clock::now();
  const std::size_t nn = c.nodes.a.size(), ne = c.edges.a.size();
  auto doc = JsonValue::object();
  doc.set("overlay_epoch_uuid", JsonValue::string("ingest-" + repo_id));
  doc.set("logical_seq", JsonValue::number(1));
  doc.set("nodes", std::move(c.nodes));
  doc.set("edges", std::move(c.edges));
  const double t_doc = ms_since(tj);
  auto ta = Clock::now();
  if (std::string e = store.apply_index(doc); !e.empty()) return err("APPLY_FAILED", e);
  const double t_apply = ms_since(ta);
  auto o = JsonValue::object();
  o.set("ok", JsonValue::boolean(true));
  o.set("files", JsonValue::number(double(c.files)));
  o.set("symbols", JsonValue::number(double(c.symbols)));
  o.set("nodes", JsonValue::number(double(nn)));
  o.set("edges", JsonValue::number(double(ne)));
  o.set("skipped_symlink", JsonValue::number(double(c.skipped_symlink)));
  o.set("skipped_large", JsonValue::number(double(c.skipped_large)));
  o.set("skipped_binary", JsonValue::number(double(c.skipped_binary)));
  o.set("skipped_secret", JsonValue::number(double(c.skipped_secret)));
  o.set("skipped_ignored_dir", JsonValue::number(double(c.skipped_ignored_dir)));
  o.set("truncated", JsonValue::boolean(c.truncated));
  if (std::getenv("BP_INGEST_TIMING")) {  // phase timings (ms), opt-in so default stats stay stable
    auto t = JsonValue::object();
    t.set("walk", JsonValue::number(t_walk_total - c.t_read - c.t_scrub - c.t_parse));
    t.set("read", JsonValue::number(c.t_read));
    t.set("scrub", JsonValue::number(c.t_scrub));
    t.set("parse", JsonValue::number(c.t_parse));
    t.set("apply_index", JsonValue::number(t_apply));
    t.set("json_emit", JsonValue::number(t_doc));
    o.set("timing_ms", std::move(t));
  }
  return o;
}

}  // namespace bp
