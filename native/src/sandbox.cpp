// bp-native POSIX process-group sandbox runner.
#include "bp/sandbox.hpp"

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdlib>
#include <cstring>

#include "bp/redact.hpp"

namespace bp {
namespace {
using Clock = std::chrono::steady_clock;

std::string real(const std::string& p) {
  char buf[PATH_MAX];
  return ::realpath(p.c_str(), buf) ? std::string(buf) : std::string();
}
bool is_shell(const std::string& path) {
  auto b = path.substr(path.rfind('/') + 1);
  for (const char* s : {"sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish", "ash"}) if (b == s) return true;
  return false;
}
bool make_pipe(int fds[2]) {
#ifdef __linux__
  return ::pipe2(fds, O_CLOEXEC) == 0;
#else
  if (::pipe(fds) != 0) return false;
  ::fcntl(fds[0], F_SETFD, FD_CLOEXEC);
  ::fcntl(fds[1], F_SETFD, FD_CLOEXEC);
  return true;
#endif
}
int high_fd(int fd) {  // keep pipe ends off 0/1/2 so dup2 file actions are unambiguous
  if (fd >= 3) return fd;
  int n = ::fcntl(fd, F_DUPFD_CLOEXEC, 3);
  ::close(fd);
  return n;
}
struct Fd {
  int fd = -1;
  ~Fd() { if (fd >= 0) ::close(fd); }
  void reset() { if (fd >= 0) ::close(fd); fd = -1; }
};
}  // namespace

SandboxResult run_sandboxed(const std::vector<std::string>& argv, const SandboxOptions& opts) {
  SandboxResult r;
  if (argv.empty() || argv[0].empty() || argv[0][0] != '/') { r.error = "BAD_ARGV"; return r; }
  for (auto& a : argv) if (a.find('\0') != std::string::npos) { r.error = "BAD_ARGV"; return r; }
  for (auto& e : opts.env) {
    if (e.find('\0') != std::string::npos || e.find('=') == std::string::npos) { r.error = "BAD_ARGV"; return r; }
    const std::string key = e.substr(0, e.find('='));
    const bool ok = key == "PATH" || key == "LANG" || key == "HOME" || key == "TMPDIR" || key == "TZ" || (key.rfind("LC_", 0) == 0 && key.size() > 3);
    if (!ok) { r.error = "BAD_ARGV"; return r; }  // strict env-name allowlist: everything else (LD_*, DYLD_*, GCONV_PATH, LOCPATH, ...) fails closed
  }
  const std::string exe = real(argv[0]);
  if (exe.empty() || is_shell(argv[0]) || is_shell(exe)) { r.error = exe.empty() ? "NOT_ALLOWLISTED" : "SHELL_DENIED"; return r; }
  bool allowed = false;
  for (auto& a : opts.allowlist) if (real(a) == exe) { allowed = true; break; }
  struct stat sb{};
  if (!allowed || ::stat(exe.c_str(), &sb) != 0 || !S_ISREG(sb.st_mode) || ::access(exe.c_str(), X_OK) != 0) { r.error = "NOT_ALLOWLISTED"; return r; }

  int po[2], pe[2];
  if (!make_pipe(po)) { r.error = "SPAWN_FAILED:pipe"; return r; }
  if (!make_pipe(pe)) { ::close(po[0]); ::close(po[1]); r.error = "SPAWN_FAILED:pipe"; return r; }
  for (int* p : {&po[0], &po[1], &pe[0], &pe[1]}) {
    *p = high_fd(*p);
    if (*p < 0 || ::fcntl(*p, F_SETFD, FD_CLOEXEC) != 0) {
      for (int q : {po[0], po[1], pe[0], pe[1]}) if (q >= 3) ::close(q);
      r.error = "SPAWN_FAILED:fcntl";
      return r;
    }
  }
  Fd rout{po[0]}, rerr{pe[0]}, wout{po[1]}, werr{pe[1]};
  ::fcntl(rout.fd, F_SETFL, O_NONBLOCK);
  ::fcntl(rerr.fd, F_SETFL, O_NONBLOCK);

  posix_spawn_file_actions_t fa;
  posix_spawnattr_t at;
  if (::posix_spawn_file_actions_init(&fa) != 0) { r.error = "SPAWN_FAILED:file_actions_init"; return r; }
  if (::posix_spawnattr_init(&at) != 0) { ::posix_spawn_file_actions_destroy(&fa); r.error = "SPAWN_FAILED:attr_init"; return r; }
  sigset_t none, all;
  sigemptyset(&none);
  sigfillset(&all);
  short flags = POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF;
#ifdef __APPLE__
  flags |= POSIX_SPAWN_CLOEXEC_DEFAULT;  // every parent fd not explicitly dup2/open'd below is closed in the child
#endif
  int arc = 0;
  arc |= ::posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0);
  arc |= ::posix_spawn_file_actions_adddup2(&fa, wout.fd, 1);
  arc |= ::posix_spawn_file_actions_adddup2(&fa, werr.fd, 2);
#if defined(__linux__) && defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 34))
  arc |= ::posix_spawn_file_actions_addclosefrom_np(&fa, 3);
#elif defined(__APPLE__)
  // fd isolation provided by POSIX_SPAWN_CLOEXEC_DEFAULT above
#else
  ::posix_spawn_file_actions_destroy(&fa);
  ::posix_spawnattr_destroy(&at);
  r.error = "SPAWN_FAILED:no_fd_isolation";  // fail closed: no way to close inherited fds
  return r;
#endif
  arc |= ::posix_spawnattr_setsigmask(&at, &none);
  arc |= ::posix_spawnattr_setsigdefault(&at, &all);
  arc |= ::posix_spawnattr_setpgroup(&at, 0);  // pgid = child pid
  arc |= ::posix_spawnattr_setflags(&at, flags);
  if (arc != 0) {
    ::posix_spawn_file_actions_destroy(&fa);
    ::posix_spawnattr_destroy(&at);
    r.error = "SPAWN_FAILED:attr";
    return r;
  }

  std::vector<char*> av, ev;
  for (auto& a : argv) av.push_back(const_cast<char*>(a.c_str()));
  av.push_back(nullptr);
  std::vector<std::string> env = opts.env.empty() ? std::vector<std::string>{"PATH=/usr/bin:/bin"} : opts.env;
  for (auto& e : env) ev.push_back(const_cast<char*>(e.c_str()));
  ev.push_back(nullptr);

  pid_t pid = 0;
  int rc = ::posix_spawn(&pid, exe.c_str(), &fa, &at, av.data(), ev.data());
  ::posix_spawn_file_actions_destroy(&fa);
  ::posix_spawnattr_destroy(&at);
  if (rc != 0) { r.error = "SPAWN_FAILED:" + std::to_string(rc); return r; }
  r.started = true;
  r.pid = r.pgid = pid;
  wout.reset();
  werr.reset();

  const auto deadline = Clock::now() + std::chrono::milliseconds(std::max(1, opts.timeout_ms));
  std::string out, err;
  const std::size_t cap = opts.max_output_bytes;
  bool exited = false, stop = false;
  auto pump = [&](Fd& f, std::string& dst) {
    char buf[8192];
    while (f.fd >= 0) {
      ssize_t n = ::read(f.fd, buf, sizeof buf);
      if (n > 0) {
        std::size_t room = cap > out.size() + err.size() ? cap - (out.size() + err.size()) : 0;
        if (std::size_t(n) > room) { dst.append(buf, room); r.output_truncated = true; stop = true; return; }
        dst.append(buf, std::size_t(n));
      } else if (n == 0) { f.reset(); return; }
      else if (errno == EINTR) continue;
      else { if (errno != EAGAIN && errno != EWOULDBLOCK) f.reset(); return; }
    }
  };
  while (!stop) {
    auto now = Clock::now();
    if (now >= deadline) { r.timed_out = true; break; }
    auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
    pollfd fds[2];
    nfds_t n = 0;
    if (rout.fd >= 0) fds[n++] = {rout.fd, POLLIN, 0};
    if (rerr.fd >= 0) fds[n++] = {rerr.fd, POLLIN, 0};
    int pr = ::poll(fds, n, int(std::min<long long>(left + 1, n ? 20 : 5)));
    if (pr < 0 && errno != EINTR) break;
    pump(rout, out);
    if (!stop) pump(rerr, err);
    if (stop) break;
    siginfo_t si{};
    // WNOWAIT keeps the zombie so the pgid cannot be recycled before we killpg().
    if (::waitid(P_PID, id_t(pid), &si, WEXITED | WNOHANG | WNOWAIT) == 0 && si.si_pid == pid) { exited = true; break; }
  }
  (void)exited;
  if (!stop) { pump(rout, out); if (!stop) pump(rerr, err); }  // final drain
  ::kill(-pid, SIGKILL);  // whole tree, even after a clean exit: no orphan may outlive the call
  int status = 0;
  pid_t wr;
  while ((wr = ::waitpid(pid, &status, 0)) < 0 && errno == EINTR) {}
  if (wr != pid) { r.error = "WAIT_FAILED:" + std::to_string(errno); rout.reset(); rerr.reset(); return r; }  // fail closed: no exit status claimed
  if (WIFEXITED(status)) r.exit_code = WEXITSTATUS(status);
  else if (WIFSIGNALED(status)) r.term_signal = WTERMSIG(status);
  for (int i = 0; i < 400; ++i) {
    if (::kill(-pid, 0) == -1 && errno == ESRCH) { r.pgid_empty = true; break; }
    ::kill(-pid, SIGKILL);
    ::usleep(5000);
  }
  rout.reset();
  rerr.reset();
  r.stdout_text = scrub_literal(out, std::max<std::size_t>(cap, 1)).value;
  r.stderr_text = scrub_literal(err, std::max<std::size_t>(cap, 1)).value;
  return r;
}

}  // namespace bp
