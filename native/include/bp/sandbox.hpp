// bp-native POSIX process-group sandbox runner: direct argv exec (never a shell), strict output cap, wall-clock reaper.
#pragma once
#include <cstddef>
#include <string>
#include <vector>

#include "bp/canonical.hpp"

namespace bp {

inline constexpr std::size_t kSandboxDefaultMaxOutput = 256u * 1024u;

struct SandboxOptions {
  std::vector<std::string> allowlist;  // absolute binary paths; argv[0] must match one exactly (after realpath). Empty = deny all.
  int timeout_ms = 5000;               // wall clock; on expiry the whole process group gets SIGKILL
  std::size_t max_output_bytes = kSandboxDefaultMaxOutput;  // total stdout+stderr bytes retained; exceeding it kills the group
  std::vector<std::string> env;        // "K=V" entries; empty = {"PATH=/usr/bin:/bin"}. LD_PRELOAD/LD_LIBRARY_PATH/DYLD_* are refused (BAD_ARGV).
};

struct SandboxResult {
  bool started = false;
  std::string error;  // NOT_ALLOWLISTED | SHELL_DENIED | BAD_ARGV | SPAWN_FAILED:<errno> ...
  int exit_code = -1;
  int term_signal = 0;
  bool timed_out = false;
  bool output_truncated = false;
  // True iff kill(-pgid, 0) == ESRCH after SIGKILL: the spawned PROCESS GROUP is empty. This is a POSIX process-group guarantee only:
  // a descendant that calls setsid()/setpgid() leaves the group and is NOT covered (that needs a container/cgroup/PID namespace).
  bool pgid_empty = false;
  long pid = 0, pgid = 0;
  std::string stdout_text, stderr_text;  // scrub_literal()-scrubbed
};

/// posix_spawn(POSIX_SPAWN_SETPGROUP, pgroup=0) -> poll() both pipes -> killpg(SIGKILL) + waitpid. Never invokes /bin/sh.
BP_API SandboxResult run_sandboxed(const std::vector<std::string>& argv, const SandboxOptions& opts);

}  // namespace bp
