// Sandbox + SCIP + ingest unit/sabotage tests. Run: bp-native sandbox-scip-test
#include <fcntl.h>
#include <signal.h>
#include <sqlite3.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

#include "bp/ingest.hpp"
#include "bp/sandbox.hpp"
#include "bp/scip.hpp"
#include "bp/store.hpp"

namespace {
int g_fail = 0, g_total = 0;
std::FILE* g_out = nullptr;
void check(bool ok, const char* name) {
  ++g_total;
  if (!ok) ++g_fail;
  std::fprintf(g_out, "%s %s\n", ok ? "PASS" : "FAIL", name);
}
std::string varint(unsigned long long v) {
  std::string s;
  while (v >= 0x80) { s.push_back(char((v & 0x7f) | 0x80)); v >>= 7; }
  s.push_back(char(v));
  return s;
}
std::string ld(unsigned f, const std::string& b) { return varint(f << 3 | 2) + varint(b.size()) + b; }
std::string vf(unsigned f, unsigned long long v) { return varint(f << 3) + varint(v); }
std::string occ(const std::string& sym, int line, int roles) { return ld(2, ld(1, std::string(1, char(line)) + char(0) + char(1)) + ld(2, sym) + vf(3, roles)); }
std::string doc(const std::string& path, const std::string& occs) { return ld(2, ld(1, path) + occs); }
bool decode_fails(const std::string& b) {
  auto r = bp::parse_scip_index(b, "r");
  return !r && r.error().rfind("SCIP_DECODE_ERROR", 0) == 0;
}
bool alive(long pid) { return ::kill(pid_t(pid), 0) == 0 || errno == EPERM; }
bool gone_within(long pid, int ms) {
  if (pid <= 1) return false;  // never kill(0, 0) / kill(1, 0)
  for (int i = 0; i < ms / 5; ++i) { if (!alive(pid)) return true; ::usleep(5000); }
  return !alive(pid);
}
}  // namespace

int bp_run_sandbox_scip_tests(std::FILE* out, const char* self_exe) {
  g_out = out;
  // ---- SCIP ----
  const std::string sym = "scheme mgr pkg 1.0 Foo#bar().";
  std::string good = doc("src/a.ts", occ(sym, 4, 1) + occ(sym, 9, 0) + occ("local 1", 2, 0)) + doc("src/b.ts", occ(sym, 1, 0));
  auto g = bp::parse_scip_index(good, "r");
  check(g.has_value(), "scip: valid index decodes");
  if (g) {
    check(g->get("documents")->n == 2, "scip: 2 documents");
    check(g->get("nodes")->a.size() == 3, "scip: 2 file_module + 1 scip_symbol, local skipped");
    check(g->get("edges")->a.size() == 5, "scip: DEFINES/REFERENCES/CALLS edges");
  }
  check(decode_fails("\x12\x80"), "scip sabotage: truncated varint -> SCIP_DECODE_ERROR");
  check(decode_fails(std::string("\x02\x01", 2)), "scip sabotage: field 0 -> SCIP_DECODE_ERROR");
  check(decode_fails(doc("src/\xff\xfe.ts", "")), "scip sabotage: invalid UTF-8 -> SCIP_DECODE_ERROR");
  check(decode_fails(doc("../escape.ts", "")), "scip sabotage: ../escape.ts -> SCIP_DECODE_ERROR");
  check(decode_fails(doc("a/../b.ts", "")), "scip sabotage: embedded .. segment -> SCIP_DECODE_ERROR");
  check(decode_fails(doc("/etc/passwd", "")), "scip sabotage: absolute path -> SCIP_DECODE_ERROR");
  check(decode_fails(doc("", "")), "scip sabotage: missing relative_path -> SCIP_DECODE_ERROR");
  check(decode_fails(ld(2, vf(2, 1))), "scip sabotage: missing path (no field 1) -> SCIP_DECODE_ERROR");
  check(decode_fails(varint(2 << 3 | 3)), "scip sabotage: group wire type 3 -> SCIP_DECODE_ERROR");
  check(decode_fails(varint(2 << 3 | 2) + varint(50) + "abc"), "scip sabotage: truncated length-delimited -> SCIP_DECODE_ERROR");
  check(decode_fails(varint(3 << 3 | 1) + "abc"), "scip sabotage: truncated fixed64 -> SCIP_DECODE_ERROR");
  check(decode_fails(std::string(10, '\xff') + std::string(1, '\x01')), "scip sabotage: 11-byte varint -> SCIP_DECODE_ERROR");
  check(decode_fails(std::string(9, '\xff') + std::string(1, '\x7f')), "scip sabotage: >64-bit varint -> SCIP_DECODE_ERROR");
  check(bp::parse_scip_index(varint(5 << 3 | 1) + std::string(8, 'x') + varint(6 << 3 | 5) + "abcd", "r").has_value(), "scip: unknown fixed fields skipped");
  check(decode_fails(doc(std::string("a\0b.ts", 6), "")), "scip sabotage: NUL in relative_path -> SCIP_DECODE_ERROR");
  check(decode_fails(doc("a.ts", occ(std::string("x y z 1 a\0b#", 12), 1, 1))), "scip sabotage: NUL in symbol -> SCIP_DECODE_ERROR");
  {  // ~1 MiB of minimal occurrences: must finish fast with bounded output (caps) and no per-field vectors.
    // Build one chunk of 1,000 varied occurrences, then repeat it: avoids ~500k temp-string allocations under ASan.
    std::string chunk;
    chunk.reserve(40000);
    for (int i = 0; i < 1000; ++i) chunk += occ("s m p 1 S" + std::to_string(i % 5000) + (i % 3 ? "#" : "()."), i % 100, i % 7 == 0);
    std::string occs;
    occs.reserve(chunk.size() * 48);
    for (int r = 0; r < 48; ++r) occs += chunk;
    std::string big = doc("src/big.ts", occs);
    auto t1 = std::chrono::steady_clock::now();
    auto bg = bp::parse_scip_index(big, "r", {1000, 5000});
    auto bms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t1).count();
    check(big.size() > 1000000 && bg && bms < 20000 && bg->get("nodes")->a.size() <= 1000 && bg->get("edges")->a.size() <= 5000, "scip: ~1 MiB synthetic index decodes fast with bounded output");
  }
  {  // sabotage-red: occurrence vector must be charged against the memory budget
    std::string chunk;
    for (int i = 0; i < 1000; ++i) chunk += occ("s m p 1 S" + std::to_string(i % 50) + "#", i % 100, false);
    std::string occs;
    for (int r = 0; r < 48; ++r) occs += chunk;
    std::string big2 = doc("src/big.ts", occs);
    auto r = bp::parse_scip_index(big2, "r", {1000, 5000, 4096});
    check(!r && r.error().find("memory budget exceeded") != std::string::npos, "scip sabotage: occ vector over memory budget -> fail closed");
  }
  auto capped = bp::parse_scip_index(good, "r", {2, 40000});
  check(capped && capped->get("truncated")->b && capped->get("nodes")->a.size() == 2, "scip: maxNodes truncation cap");

  // ---- sandbox ----
  bp::SandboxOptions o;
  o.allowlist = {"/bin/echo", "/bin/sleep", "/usr/bin/yes", self_exe};
  auto e1 = bp::run_sandboxed({"/bin/echo", "hello"}, o);
  check(e1.started && e1.exit_code == 0 && e1.stdout_text == "hello\n" && e1.pgid_empty, "sandbox: allowlisted echo captured");
  check(bp::run_sandboxed({"/bin/ls"}, o).error == "NOT_ALLOWLISTED", "sandbox: non-allowlisted binary refused");
  bp::SandboxOptions sh = o;
  sh.allowlist.push_back("/bin/sh");
  check(bp::run_sandboxed({"/bin/sh", "-c", "echo pwned"}, sh).error == "SHELL_DENIED", "sandbox: shell refused even when allowlisted");
  check(bp::run_sandboxed({"echo", "x"}, o).error == "BAD_ARGV", "sandbox: relative argv[0] refused (no PATH lookup)");
  bp::SandboxOptions cap = o;
  cap.max_output_bytes = 4096;
  cap.timeout_ms = 3000;
  auto y = bp::run_sandboxed({"/usr/bin/yes", "AAAA"}, cap);
  check(y.output_truncated && y.stdout_text.size() <= 4096 && !y.timed_out && y.pgid_empty, "sandbox: output byte cap kills flooder");
  auto t0 = std::chrono::steady_clock::now();
  bp::SandboxOptions to = o;
  to.timeout_ms = 150;
  auto s = bp::run_sandboxed({"/bin/sleep", "30"}, to);
  auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
  check(s.timed_out && s.term_signal == SIGKILL && ms < 2000 && s.pgid_empty, "sandbox: 150ms timeout SIGKILLs sleeper");
  // PGID reaper sabotage: child forks a sleeping grandchild, then both outlive the timeout. 1200ms (not 150) so TSan startup cannot
  // kill the helper before it forks and prints GRANDCHILD=<pid>.
  bp::SandboxOptions fo = o;
  fo.timeout_ms = 1200;
  auto f = bp::run_sandboxed({self_exe, "sandbox-fork-helper"}, fo);
  long gpid = 0;
  if (auto p = f.stdout_text.find("GRANDCHILD="); p != std::string::npos) gpid = std::atol(f.stdout_text.c_str() + p + 11);
  check(f.timed_out && gpid > 1, "sandbox: fork helper reported grandchild pid");
  check(f.pgid_empty && gone_within(f.pid, 1000) && gpid > 1 && gone_within(gpid, 1000), "sandbox: PGID reaper leaves 0 orphan PIDs (child AND grandchild dead)");
  // Clean exit with a lingering grandchild must also be reaped.
  auto g2 = bp::run_sandboxed({self_exe, "sandbox-fork-helper", "exit"}, o);
  long gp2 = 0;
  if (auto p = g2.stdout_text.find("GRANDCHILD="); p != std::string::npos) gp2 = std::atol(g2.stdout_text.c_str() + p + 11);
  check(!g2.timed_out && gp2 > 1 && g2.pgid_empty && gone_within(gp2, 1000), "sandbox: grandchild killed even after parent exits cleanly");
  // setsid boundary: a descendant that leaves the process group is NOT covered by pgid_empty (honest contract); test cleans it up itself.
  auto sd = bp::run_sandboxed({self_exe, "sandbox-fork-helper", "setsid"}, fo);
  long dpid = 0;
  if (auto p = sd.stdout_text.find("DETACHED="); p != std::string::npos) dpid = std::atol(sd.stdout_text.c_str() + p + 9);
  const bool detached_alive = dpid > 1 && alive(dpid);
  if (dpid > 1) ::kill(pid_t(dpid), SIGKILL);  // cleanup first: 0 orphans may survive the test
  const bool detached_gone = gone_within(dpid, 2000);
  check(sd.timed_out && dpid > 1 && sd.pgid_empty && gone_within(sd.pid, 1000), "sandbox: pgid_empty true for the spawned group even with a setsid-detached descendant");
  check(detached_alive, "sandbox: setsid-detached descendant escapes the process group (documented POSIX limit)");
  check(detached_gone, "sandbox: detached descendant killed in test cleanup (0 orphans)");
  // Parent FD isolation: a non-CLOEXEC parent fd must not exist in the child.
  int leak = ::open("/dev/null", O_RDONLY);
  int leak_hi = leak >= 0 ? ::fcntl(leak, F_DUPFD, 50) : -1;  // non-CLOEXEC, number far from the child's own dir fd
  if (leak >= 0) ::close(leak);
  bp::SandboxOptions lo = o;
  lo.allowlist.push_back("/bin/ls");
#ifdef __APPLE__
  auto fl = bp::run_sandboxed({"/bin/ls", "/dev/fd"}, lo);
#else
  auto fl = bp::run_sandboxed({"/bin/ls", "/proc/self/fd"}, lo);
#endif
  if (leak_hi >= 0) ::close(leak_hi);
  check(leak_hi >= 50 && fl.started && fl.exit_code == 0 && fl.stdout_text.find("1\n") != std::string::npos && ("\n" + fl.stdout_text).find("\n" + std::to_string(leak_hi) + "\n") == std::string::npos,
        "sandbox: leaked parent fd absent in child (CLOEXEC_DEFAULT / closefrom)");
  // Environment isolation.
  bp::SandboxOptions eo = o;
  eo.allowlist.push_back("/usr/bin/" "env");
  auto en = bp::run_sandboxed({"/usr/bin/" "env"}, eo);
  check(en.exit_code == 0 && en.stdout_text == "PATH=/usr/bin:/bin\n", "sandbox: empty caller env -> child env is exactly PATH=/usr/bin:/bin");
  for (const char* bad : {"LD_PRELOAD=/tmp/x.so", "LD_LIBRARY_PATH=/tmp", "DYLD_INSERT_LIBRARIES=/tmp/x.dylib", "LD_AUDIT=/tmp/x.so", "GCONV_PATH=/tmp", "LOCPATH=/tmp", "MALLOC_TRACE=/tmp/t"}) {
    auto b = eo;
    b.env = {"PATH=/usr/bin:/bin", bad};
    check(bp::run_sandboxed({"/usr/bin/" "env"}, b).error == "BAD_ARGV", (std::string("sandbox: loader env refused ") + bad).c_str());
  }
  {
    auto tz = eo;
    tz.env = {"PATH=/usr/bin:/bin", "TZ=UTC"};
    auto t = bp::run_sandboxed({"/usr/bin/" "env"}, tz);
    check(t.exit_code == 0 && t.stdout_text.find("TZ=UTC") != std::string::npos, "sandbox: allowlisted TZ=UTC accepted");
  }
  {
    auto na = o;
    na.allowlist = {"/bin/echo-nonexistent"};
    check(bp::run_sandboxed({"/bin/echo", "x"}, na).error == "NOT_ALLOWLISTED", "sandbox: allowlist matched by realpath only");
  }
  // Scrub: secret in output must not surface.
  auto sc = bp::run_sandboxed({"/bin/echo", "token " + std::string("sk-") + "ant-api03-" + std::string(28, 'A')}, o);
  check(sc.stdout_text.find("AAAAAAAAAAAAAAAAAAAA") == std::string::npos, "sandbox: stdout scrubbed via scrub_literal");

  // ---- ingest-dir ----
  namespace fs = std::filesystem;
  fs::path tmp = fs::temp_directory_path() / ("bp-ingest-test-" + std::to_string(::getpid()));
  fs::create_directories(tmp / "src");
  fs::create_directories(tmp / "node_modules/x");
  fs::create_directories(tmp / ".git");
  fs::create_directories(tmp / "native/build");
  for (const char* d : {".venv", "dist", "data", "src/data"}) fs::create_directories(tmp / d);
  auto wr = [&](const fs::path& p, const char* c) { std::FILE* fp = std::fopen(p.c_str(), "w"); std::fputs(c, fp); std::fclose(fp); };
  wr(tmp / "src/a.ts", "export function alphaWidget() {}\nexport class BetaThing {}\n");
  wr(tmp / "node_modules/x/n.ts", "export function skippedNm() {}\n");
  wr(tmp / ".git/g.ts", "export function skippedGit() {}\n");
  wr(tmp / "native/build/b.ts", "export function skippedBuild() {}\n");
  wr(tmp / ".env", "SECRET=1\n");
  wr(tmp / ".venv/x.py", "def skippedVenv():\n  pass\n");
  wr(tmp / "dist/y.js", "export function skippedDist() {}\n");
  wr(tmp / "data/d.ts", "export function skippedRootData() {}\n");
  wr(tmp / "src/data/ok.ts", "export function nestedDataKept() {}\n");
  fs::path outside = fs::temp_directory_path() / ("bp-ingest-outside-" + std::to_string(::getpid()));
  fs::create_directories(outside);
  wr(outside / "o.ts", "export function escapedSymlink() {}\n");
  fs::create_directory_symlink(outside, tmp / "link");
  fs::create_symlink(outside / "o.ts", tmp / "src/l.ts");
  std::string err;
  auto st = bp::NativeGraphStore::open((tmp / "g.db").string(), err);
  check(st.has_value(), "ingest: store opens");
  if (st) {
    auto r = bp::ingest_directory(*st, tmp.string(), "t");
    check(r.get("ok") != nullptr && r.get("files")->n == 2 && r.get("symbols")->n == 3, "ingest: src/a.ts + src/data/ok.ts (3 symbols) indexed");
    check(r.get("skipped_ignored_dir")->n == 3, "ingest: .venv, dist, root data/ skipped (skipped_ignored_dir == 3)");
    check(r.get("skipped_symlink")->n >= 2 && r.get("skipped_secret")->n == 1, "ingest: symlinks + .env skipped");
    bp::SearchOpts so;
    auto q = st->search("alphaWidget", so);
    check(q.get("code") == nullptr && q.get("hits") != nullptr && !q.get("hits")->a.empty(), "ingest: FTS5 finds alphaWidget");
    check(!st->search("nestedDataKept", so).get("hits")->a.empty(), "ingest: src/data/ still indexed");
    check(st->search("skippedVenv", so).get("hits")->a.empty() && st->search("skippedDist", so).get("hits")->a.empty() && st->search("skippedRootData", so).get("hits")->a.empty(), "ingest: ignored dirs absent from FTS");
    auto r2 = bp::ingest_directory(*st, tmp.string(), "t");  // same epoch, populated store: FTS dedupe path must still replace, not duplicate
    auto cnt = [&](const char* sql) { sqlite3_stmt* h = nullptr; long n = -1; if (sqlite3_prepare_v2(st->raw(), sql, -1, &h, nullptr) == SQLITE_OK && sqlite3_step(h) == SQLITE_ROW) n = sqlite3_column_int(h, 0); sqlite3_finalize(h); return n; };
    check(r2.get("ok") != nullptr && cnt("SELECT count(*) FROM nodes_fts") == cnt("SELECT count(*) FROM nodes") && cnt("SELECT count(*) FROM nodes") == 5, "ingest: re-ingest keeps FTS rows 1:1 with nodes");
    {  // P1-B/P1-C: orphan FTS rows with empty nodes are cleaned; warm re-ingest of 500 nodes (+1 in-batch duplicate id) stays 1:1
      auto st2 = bp::NativeGraphStore::open((tmp / "g2.db").string(), err);
      auto mk = [](int n) {
        std::string d = "{\"overlay_epoch_uuid\":\"e\",\"logical_seq\":1,\"edges\":[],\"nodes\":[";
        for (int i = 0; i <= n; ++i)
          d += (i ? "," : "") + std::string("{\"logical_node_id\":\"n") + std::to_string(i % n) + "\",\"file_path\":\"f.ts\",\"symbol_name\":\"s\",\"kind\":\"function\",\"state\":\"CONFIRMED\",\"verdict\":\"OK\",\"summary_text\":\"q\",\"text_body\":\"q\",\"seq_updated\":1}";
        return *bp::parse_json(d + "]}");
      };
      auto c2 = [&](const char* sql) { sqlite3_stmt* h = nullptr; long n = -1; if (sqlite3_prepare_v2(st2->raw(), sql, -1, &h, nullptr) == SQLITE_OK && sqlite3_step(h) == SQLITE_ROW) n = sqlite3_column_int(h, 0); sqlite3_finalize(h); return n; };
      check(st2.has_value() && st2->apply_index(mk(3)).empty() && sqlite3_exec(st2->raw(), "DELETE FROM nodes", nullptr, nullptr, nullptr) == SQLITE_OK && st2->apply_index(mk(3)).empty() && c2("SELECT count(*) FROM nodes_fts") == 3, "store: orphan nodes_fts rows cleaned when nodes is empty");
      check(st2.has_value() && st2->apply_index(mk(500)).empty() && st2->apply_index(mk(500)).empty() && c2("SELECT count(*) FROM nodes_fts") == 500 && c2("SELECT count(*) FROM nodes") == 500, "store: warm 500-node re-ingest (dup id in batch) keeps FTS 1:1");
    }
    check(st->search("escapedSymlink", so).get("hits")->a.empty() && st->search("skippedNm", so).get("hits")->a.empty(), "ingest: symlink/node_modules content absent");
  }
  std::error_code ec;
  fs::remove_all(tmp, ec);
  fs::remove_all(outside, ec);
  std::fprintf(out, "sandbox-scip-test: %d/%d passed\n", g_total - g_fail, g_total);
  return g_fail ? 1 : 0;
}
