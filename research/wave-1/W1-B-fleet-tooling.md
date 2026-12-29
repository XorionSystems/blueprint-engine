# Wave 1-B — Live Fleet Tooling & Kernel Probe (`2026-12-29`)

Read-only live probes across `macbook-pro` (local), `spark`, `machub`, and `nova-win`.

## Host Summary & Kernel/Security Limits
- **`macbook-pro (local)`:** reachable=`True` | `Darwin 25.5.0 arm64` | kernel/limits: `sip=System Integrity Protection status: enabled.; cacheline=128; pagesize=16384`
- **`spark`:** reachable=`True` | `Linux 6.17.0-1029-nvidia aarch64` | kernel/limits: `perf_event_paranoid=4; unprivileged_bpf_disabled=2; kvm_ls=crw-rw----+ 1 root kvm 10, 232 Dec  6 16:46 /dev/kvm; kvm_open=Traceback (most recent call last):`
- **`machub`:** reachable=`True` | `Darwin 24.1.0 arm64` | kernel/limits: `sip=System Integrity Protection status: enabled.; cacheline=128; pagesize=16384`
- **`nova-win`:** `UNREACHABLE (** WARNING: connection is not using a post-quantum key exchange algorithm.
** Th)` (Windows toolchain details `unverified` beyond prior UE 5.8.3 / RTX 5080 probe)

## Tool Availability Matrix
| Tool | `macbook-pro` | `spark` | `machub` |
| --- | --- | --- | --- |
| `clang++` | `YES` (Apple clang version 21.0.0 (clang-) | `MISSING` | `YES` (Apple clang version 16.0.0 (clang-) |
| `clang-tidy` | `MISSING` | `MISSING` | `MISSING` |
| `scip-clang` | `MISSING` | `MISSING` | `MISSING` |
| `g++` | `YES` (Apple clang version 21.0.0 (clang-) | `YES` (g++ (Ubuntu 13.3.0-6ubuntu2~24.04.) | `YES` (Apple clang version 16.0.0 (clang-) |
| `gcc` | `YES` (Apple clang version 21.0.0 (clang-) | `YES` (gcc (Ubuntu 13.3.0-6ubuntu2~24.04.) | `YES` (Apple clang version 16.0.0 (clang-) |
| `cmake` | `MISSING` | `YES` (cmake version 3.28.3 ) | `MISSING` |
| `ninja` | `MISSING` | `MISSING` | `MISSING` |
| `perf` | `MISSING` | `YES` (perf version 6.17.13 ) | `MISSING` |
| `bpftrace` | `MISSING` | `YES` (bpftrace v0.20.2 ) | `MISSING` |
| `strace` | `MISSING` | `YES` (strace -- version 6.8 ) | `MISSING` |
| `llvm-xray` | `MISSING` | `MISSING` | `MISSING` |
| `dtrace` | `YES` (Usage: dtrace [-aACeFHlqSvVwZ] [-a) | `MISSING` | `YES` (Usage: dtrace [-aACeFHlqSvVwZ] [-a) |
| `xctrace` | `YES` (Unknown command name: '--version' ) | `MISSING` | `YES` (Unknown command name: '--version' ) |
| `hyperfine` | `MISSING` | `MISSING` | `MISSING` |
| `psql` | `MISSING` | `YES` (psql (PostgreSQL) 16.14 (Ubuntu 16) | `YES` (psql (PostgreSQL) 16.16 (Homebrew)) |
| `pg_dump` | `MISSING` | `YES` (pg_dump (PostgreSQL) 16.14 (Ubuntu) | `YES` (pg_dump (PostgreSQL) 16.16 (Homebr) |
| `sqlite3` | `YES` (3.51.0 2025-06-12 13:14:41 f0ca7bb) | `YES` (3.45.1 2024-01-30 16:01:20 e876e51) | `YES` (3.43.2 2023-10-10 13:08:14 1b37c14) |
| `duckdb` | `MISSING` | `MISSING` | `MISSING` |
| `docker` | `YES` (Docker version 29.7.2, build a7dca) | `YES` (Docker version 29.6.2, build dfc4e) | `YES` (Docker version 29.10.1, build c483) |
| `playwright` | `MISSING` | `MISSING` | `MISSING` |
| `z3` | `MISSING` | `MISSING` | `MISSING` |
| `quint` | `MISSING` | `MISSING` | `MISSING` |
| `cbmc` | `MISSING` | `MISSING` | `MISSING` |
| `klee` | `MISSING` | `MISSING` | `MISSING` |
| `genmc` | `MISSING` | `MISSING` | `MISSING` |
| `mutmut` | `MISSING` | `MISSING` | `MISSING` |
| `stryker` | `MISSING` | `MISSING` | `MISSING` |
| `cargo-mutants` | `MISSING` | `MISSING` | `MISSING` |
| `abidiff` | `MISSING` | `MISSING` | `MISSING` |
| `oasdiff` | `MISSING` | `MISSING` | `MISSING` |
| `buf` | `MISSING` | `MISSING` | `MISSING` |
| `valgrind` | `MISSING` | `MISSING` | `MISSING` |
| `dudect` | `MISSING` | `MISSING` | `MISSING` |
| `tsc` | `YES` (Version 7.0.2 ) | `YES` (Version 7.0.2 ) | `MISSING` |
| `scip-typescript` | `MISSING` | `MISSING` | `MISSING` |
| `go` | `YES` (flag provided but not defined: -ve) | `MISSING` | `YES` (flag provided but not defined: -ve) |
| `rustc` | `MISSING` | `MISSING` | `YES` (rustc 1.100.1 (20ddd0171 2026-11-2) |
| `rust-analyzer` | `MISSING` | `MISSING` | `YES` (error: Unknown binary 'rust-analyz) |
| `bun` | `YES` (1.5.0 ) | `YES` (1.5.0 ) | `YES` (1.4.4 ) |
| `node` | `YES` (v22.19.0 ) | `YES` (v24.18.0 ) | `YES` (v24.24.0 ) |
| `python3` | `YES` (Python 3.13.7 ) | `YES` (Python 3.12.3 ) | `YES` (Python 3.15.1 ) |
| `uv` | `YES` (uv 0.12.6 (Homebrew 2026-08-25 aar) | `YES` (uv 0.13.1 (aarch64-unknown-linux-g) | `YES` (uv 0.13.5 (Homebrew 2026-10-22 aar) |
| `git` | `YES` (git version 2.50.1 (Apple Git-155)) | `YES` (git version 2.43.0 ) | `YES` (git version 2.52.0 ) |
