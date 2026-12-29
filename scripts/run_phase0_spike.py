#!/usr/bin/env python3
"""Phase 0 4-Truth Mechanical Forge Spike (stdlib-only).

Runs read-only against a local C++23 source file (default: wal_spsc_core.cpp
from cpp-blueprints, copied into a temp dir so the source repo is untouched)
and emits a deterministic, prefix-safe < 2 KB progressive contract slice.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

DEFAULT_TARGET = Path.home() / "dev/xorion-systems-llc/cpp-blueprints/spikes/01-golden-skeletons/wal_spsc_core.cpp"


def run_isolated_group(cmd: list[str], timeout_s: float = 30.0) -> tuple[int, str, str, bool]:
    """W3E-09: Spawn child in its own POSIX process group and SIGKILL -pgid on timeout or exit."""
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    timed_out = False
    try:
        out, err = proc.communicate(timeout=timeout_s)
        rc = proc.returncode if proc.returncode is not None else -1
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        out, err = proc.communicate()
        rc = -1
    finally:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    return rc, out, err, timed_out


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def detect_cache_line_bytes() -> int | None:
    try:
        if sys.platform == "darwin":
            out = subprocess.check_output(["sysctl", "-n", "hw.cachelinesize"], text=True).strip()
            return int(out)
    except Exception:
        return None
    return None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", type=Path, default=DEFAULT_TARGET)
    parser.add_argument("--run-arg", action="append", default=None, help="Arguments passed to compiled binary")
    args = parser.parse_args()

    target: Path = args.target.expanduser().resolve()
    if not target.is_file():
        print(f"ERROR: target not found: {target}", file=sys.stderr)
        return 1

    src_bytes = target.read_bytes()
    src_sha = f"sha256:{sha256_hex(src_bytes)}"
    src_text = src_bytes.decode("utf-8", errors="replace")

    clang = shutil.which("clang++") or shutil.which("g++")
    if not clang:
        print("ERROR: no C++ compiler found", file=sys.stderr)
        return 1

    compiler_ver = subprocess.check_output([clang, "--version"], text=True).splitlines()[0]
    cache_line = detect_cache_line_bytes()

    # Truth 1 (Static/ABI heuristics + real compile)
    align_hits = [int(x) for x in re.findall(r"alignas\(\s*(\d+)\s*\)", src_text)]
    abi_risks: list[str] = []
    drift_flags: list[str] = []
    if cache_line and align_hits and max(align_hits) < cache_line:
        abi_risks.append("abi_break")
        drift_flags.append(f"CACHE_LINE_UNDERALIGNED_{max(align_hits)}_LT_{cache_line}")

    has_syscalls = bool(re.search(r"\b(fsync|fdatasync|F_FULLFSYNC|mmap|open|write)\b", src_text))

    with tempfile.TemporaryDirectory(prefix="bp-forge-spike-") as tmp:
        tmp_path = Path(tmp)
        work_src = tmp_path / target.name
        work_src.write_bytes(src_bytes)
        bin_path = tmp_path / "wal_spike_asan"

        t0 = time.perf_counter()
        compile_cmd = [
            clang,
            "-std=c++23",
            "-O1",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer",
            str(work_src),
            "-o",
            str(bin_path),
        ]
        comp_rc, _, comp_stderr, _ = run_isolated_group(compile_cmd, timeout_s=60.0)
        compile_ms = round((time.perf_counter() - t0) * 1000, 1)

        sanitizer_ok = False
        run_exit = None
        run_ms = None
        if comp_rc == 0:
            run_args = args.run_arg if args.run_arg is not None else (["--self-test"] if target.name == "wal_spsc_core.cpp" else [])
            r0 = time.perf_counter()
            run_rc, run_out, _, timed_out = run_isolated_group([str(bin_path), *run_args], timeout_s=30.0)
            run_ms = round((time.perf_counter() - r0) * 1000, 1)
            run_exit = -1 if timed_out else run_rc
            sanitizer_ok = (not timed_out) and run_rc == 0
            run_stdout = "TIMEOUT_EXPIRED" if timed_out else run_out.strip()
        else:
            run_stdout = ""

    freshness_state = "FRESH" if (comp_rc == 0 and sanitizer_ok) else "DISPUTED"

    summary_lines = [
        f"target: {target.name} ({platform.machine()}/{sys.platform})",
        f"compiler: {compiler_ver}",
        f"truth1_static: compile_exit={comp_rc} ({compile_ms}ms) alignas={sorted(set(align_hits))} host_cacheline={cache_line}",
        f"truth2_dynamic: asan_ubsan_exit={run_exit} ({run_ms}ms) io_syscalls_present={has_syscalls}" + (f" | {run_stdout[:160]}" if run_stdout else ""),
        "truth3_formal: PENDING_PHASE3_QUINT_AND_MUTANT_ZOO",
        "truth4_physics: HOST_CONFINED_PREFLIGHT_ONLY (BUDGET_PENDING_RUNNER)",
    ]
    summary = "\n".join(summary_lines)
    summary_bytes = summary.encode("utf-8")
    if len(summary_bytes) > 2048:
        summary = summary_bytes[:2048].decode("utf-8", errors="ignore")

    envelope = {
        "_prefix": {
            "overlay_cursor": {"overlay_epoch_uuid": "00000000-0000-0000-0000-000000000000", "logical_seq": 1},
            "contract_sha256": src_sha,
            "ir_schema_version": "1.0.0",
            "freshness_state": freshness_state,
            "taint_flags": [],
            "non_omittable_risks": sorted(set(abi_risks)),
            "drift_flags": sorted(set(drift_flags)),
            "omitted_sections_count": 4,
            "retrieval_precedence": "CONFIRMED_FIRST",
            "advisory_headers": ["X-Blueprint-Isolation: HOST_CONFINED_PREFLIGHT_ONLY"],
        },
        "summary": summary,
        "handles": {
            "abi": f"bp://handle/{src_sha}/abi",
            "blast_radius": f"bp://handle/{src_sha}/blast",
            "formal": f"bp://handle/{src_sha}/formal",
            "physics": f"bp://handle/{src_sha}/physics",
            "traces": f"bp://handle/{src_sha}/traces",
        },
    }

    encoded = json.dumps(envelope, sort_keys=False, separators=(",", ":"))
    out = {
        "envelope_bytes": len(encoded.encode("utf-8")),
        "under_2kb_summary": len(summary.encode("utf-8")) <= 2048,
        "compile_exit": comp_rc,
        "sanitizer_exit": run_exit,
        "envelope": envelope,
    }
    print(json.dumps(out, indent=2))
    if comp_rc != 0:
        print(comp_stderr, file=sys.stderr)
        return 1
    return 0 if sanitizer_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
