# S16 — Native Compiler, Linker, ABI & Numerical Correctness Specialist

**Thesis:**
- One portable runner script, `native-matrix.sh`, with one JSON toolchain lock does most of the work. It builds each native fixture or target across a flag matrix and compares output hashes. It runs the sanitizers with recovery off, probes ABI facts per host, and fails closed on toolchain drift. There are no new services.
- The all-arm64 fleet has silent differences that x86 teams never see. Linux aarch64 `char` is unsigned and Apple arm64 `char` is signed. `long double` is 128-bit on Linux and 64-bit on Apple. FMA contraction is on by default under GCC. `crtfastmath.o` can turn on flush-to-zero for the whole process. These are cheap to detect with a probe and a canary, and that is the biggest quality gain per line.
- Only 6 of the 14 items are NOW, and all are shell/C++ under about 200 LOC. The rest depend on missing tools (`clang-tidy`, MSan toolchain) or on a proven need.

**Scope caveat:** `~/dev/blueprint-forge` is not present on the host I ran on (spark). I could not re-inspect `closure-hash.ts`, the clang sandbox or the physics runner. Anything I say about what they already cover is taken from the W1-A census and is `unverified`. Item S16-13 depends on this.

## Master Proposal Table

| ID | Proposed Addition / Mechanism | Concrete Failure Class Caught | Upstream Tool / Repo / Standard | Exact Command / Harness / Workflow Design | Measurable Target Metric | Counter-Metric (Noise/FP/Gaming/Maint) | Cost/Host Prereq | Replaces Weak/Prose Check? | Estimated Custom LOC & New Moving Parts | What Gets Deleted / Replaced | Tier (NOW/NEXT/DEFER_WITH_REASON) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| S16-01 | **Optimizer/UB differential matrix.** Build each fixture across `-O0/-O1/-O2/-O3/-Os` × `{default, -fno-strict-aliasing, -fwrapv}`. Hash stdout and exit code per cell. | Strict-aliasing and signed-overflow reliance, uninitialized reads, and dead-store or null-check elimination. Each shows up as an output that changes with the optimization level. | GCC/Clang optimization docs; Wang et al., STACK, SOSP'13 | See §3A. `shasum -a 256` per cell, then `sort -u \| wc -l` must be 1. | 0 divergent cells on UB-free fixtures. At least 90% of seeded-UB mutants (reuse the existing mutant zoo) diverge or trip a sanitizer. | A divergent cell can mean legitimately unspecified output (hash order, pointer printing) rather than UB. Gamed by fixtures that print nothing. Maintenance: normalize known nondeterminism. | spark `g++-13`, macbook-pro Apple clang 21, machub Apple clang 16. Nothing to install. | Yes: "compiles at -O2" counts as evidence today (`unverified`). | ~40 LOC shell, 1 runner | Ad hoc single-flag compile checks (`unverified` which exist). | NOW |
| S16-02 | **Sanitizer lanes with recovery disabled.** Lane A: ASan+UBSan. Lane B: TSan alone. Lane C: LSan (Linux). Lane D: MSan, docker clang only. | UBSan prints a warning and exits 0 by default, so UB shows as green. Also catches heap and stack overflow, use-after-free, data races and leaks. | LLVM sanitizer docs; GCC `-fsanitize` | `-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer` with `ASAN_OPTIONS=abort_on_error=1:detect_odr_violation=2:strict_init_order=1:check_initialization_order=1` and `UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1`. TSan is a separate binary because it cannot be combined with ASan. | 0 sanitizer reports on the corpus. 100% of seeded ASan, UBSan and TSan mutants die. | False positives from intentional type punning or benign races (suppression files rot). TSan 5–15× slower. Gamed by `__attribute__((no_sanitize))` sprinkling, so grep-count it. | spark: GCC 13 libasan/libtsan/libubsan, no clang. Mac: ASan/UBSan/TSan fine. MSan is `NEEDS_INSTALL` (docker, Linux only, needs an instrumented libc++). LSan on macOS arm64 is `unverified`. | Yes | ~30 LOC. Sanitizer env table lives in the runner. | Nothing. Net +30 LOC buys a runtime UB gate. | NOW |
| S16-03 | **Cross-host ABI/layout probe.** One probe TU runs on every host and emits `sizeof`, `alignof`, `offsetof`, char signedness, `long double` mantissa, `va_list` size and `wchar_t` size. Diff across hosts and against the AST-extracted layout. | **(Rare)** `char` is unsigned on Linux aarch64 and signed on Apple arm64. `long double` is 16 bytes with a 113-bit mantissa on Linux and 8 bytes with 53 bits on Apple. `va_list` is a 32-byte struct on Linux and a pointer on Apple. Code that is "correct on my Mac" breaks on spark. | AAPCS64; Apple "Writing ARM64 code for Apple platforms"; Itanium C++ ABI | See §3B. | Probe diff equals the expected-divergence allowlist exactly. Any new divergence fails. AST `alignas` or `sizeof` facts equal compiled `static_assert` values on every host. | Allowlist drift. Probe covers only types we thought of. Gaming: allowlisting everything. Cap the allowlist at ≤12 keys. | 3 hosts via ssh. nova-win is `UNREACHABLE`, so MSVC ABI is `unverified` and out of scope. | Partly: replaces AST-only layout claims (`unverified`) | ~35 LOC C++ + diff | None | NOW |
| S16-04 | **FP-environment hermeticity gate.** Fail if `compile_commands.json` has `-ffast-math`, `-Ofast`, `-ffinite-math-only`, `-funsafe-math-optimizations`, `-fassociative-math` or `-fno-signed-zeros`. Require `-ffp-contract=off`. Add a runtime canary compiled with the project's own flags. | **(Rare 1)** A `-ffast-math` shared object links `crtfastmath.o`, whose constructor sets FTZ/DAZ (x86 MXCSR) or FPCR.FZ (aarch64) for the whole process. Subnormals silently become 0 in unrelated code. **(Rare 2)** GCC defaults to `-ffp-contract=fast`, and aarch64 has FMA, so `a*b+c` differs bit-wise from Apple clang. | GCC FP docs; libgcc `crtfastmath.c` (unverified exact path); IEEE 754-2019 | See §3C. Run the canary after `dlopen` of each produced `.so`. | 0 banned flags. Canary exit 0 on all hosts. Subnormal and FMA-contraction results bit-identical across spark and Mac. | The canary is flag-dependent: a canary built without the project flags proves nothing. Take flags from `compile_commands.json`. Banning fast-math may block a legitimate perf lane, so use a signed-waiver file. | Nothing to install | Yes: replaces the "no fast-math" prose rule | ~25 LOC | The prose rule, and any grep-only ban (`unverified`) | NOW |
| S16-05 | **FP torture corpus vs exact reference.** Corpus: ±0, ±Inf, qNaN, sNaN, payload NaN, `DBL_TRUE_MIN`, `nextafter` neighbors of 0/1/2^k, halfway cases. For each op, emit `%a` hex-floats from C and compare with a Python exact-rational reference under an ULP bound. | NaN-comparison logic, `-0.0` sign loss, `min`/`max` NaN asymmetry, double rounding, `x == x` assumptions, and `float`→`int` overflow. | Goldberg 1991; Python `fractions`/`decimal`/`math.ulp`; MPFR (`NEEDS_INSTALL`, optional) | C prints `%a` per case. `python3 -I check_ulp.py` computes the exact value and asserts `ulp_err <= bound` per op. | Max ULP ≤ the documented bound per op. 0 NaN-class mismatches. Bit-equal across hosts for `+-*/` and `sqrt`. libm transcendentals are exempt: bound only. | Libm differs legitimately across glibc and Apple (do not demand bit-equality there). Gamed by loosening the bound, so the bound lives in a reviewed table. | Python 3.12/3.13 available everywhere | Yes | ~60 LOC C + Python | None | NEXT |
| S16-06 | **Integer / fixed-point / decimal torture.** Wrap-vs-trap differential, plus Python big-int and `decimal` as oracle, over boundary values (`INT_MIN/-1`, shifts ≥ width, Q-format mul overflow, round-half-even vs half-up). | Signed-overflow UB, `abs(INT_MIN)`, shift UB, accumulating rounding bias in fixed-point, and money-style decimal rounding mode errors. | UBSan `signed-integer-overflow,shift,float-cast-overflow`; clang-only `implicit-conversion` and `unsigned-integer-overflow` (NEEDS_INSTALL, docker clang on spark); Python `decimal` | Build with `-fwrapv`, then `-ftrapv` or UBSan, then default. All three must print identical output on fixtures that claim defined arithmetic. Oracle compares to Python results for ~10⁴ boundary vectors. | 0 oracle mismatches. 0 UBSan integer reports. | `-ftrapv` is known to be unreliable in some GCC versions (`unverified`), so prefer UBSan. `unsigned-integer-overflow` is not UB and floods on hashes (opt-in per fixture). | UBSan on spark GCC covers signed overflow and shift. The clang-only checks need docker. | Yes | ~50 LOC | None | NEXT |
| S16-07 | **Bit-exact reproducibility + cross-compiler differential ("DDC-lite").** Build twice from two different absolute directories with a fixed env. Require identical object and binary hashes. Separately, compare *test outputs* of gcc-13 vs Apple clang. | Embedded absolute paths in DWARF and `__FILE__`, `__DATE__`/`__TIME__`, `ar` mtimes, build-id/LC_UUID, and parallel-link nondeterminism. A compiler-specific miscompile appears as a cross-compiler output diff. | reproducible-builds.org `SOURCE_DATE_EPOCH`; Wheeler DDC (2005/2009) | `SOURCE_DATE_EPOCH=1700000000 ZERO_AR_DATE=1 $CXX -ffile-prefix-map=$PWD=/src -fdebug-prefix-map=$PWD=/src -Werror=date-time -Wl,--build-id=none` (Linux). On Apple use `-Wl,-no_uuid` (`unverified` for ld-prime). Build in `/tmp/a` and `/tmp/b`, compare `shasum`. | 100% of objects and binaries byte-identical across the two dirs. Cross-compiler stdout identical on fixtures. | True DDC (Wheeler) bootstraps the compiler from a second compiler. We do NOT do that, so call this "differential compiling", not DDC. Bytes legitimately differ across compilers, so only compare behavior there. | Nothing to install | Yes | ~30 LOC | Any mtime or path tolerant "same enough" comparison (`unverified`) | NOW |
| S16-08 | **ODR + symbol visibility gate.** GCC `-flto -Wodr -Werror=odr`, ASan `detect_odr_violation=2`, and an `nm -g --defined-only` export allowlist diff under `-fvisibility=hidden -fvisibility-inlines-hidden`. | Same type name with different layout in two TUs (for example differing `-D` or `alignas`), accidental exported symbols, and interposition surprises. | GCC `-Wodr`; ASan ODR checker; binutils `nm`/`readelf` | `g++-13 -O2 -flto=auto -Wodr -Werror=odr -fvisibility=hidden a.cc b.cc`, then `nm -g --defined-only --demangle bin \| awk '{print $3}' \| sort \| diff - exports.allow`. | 0 `-Wodr` diagnostics. Export set equals the allowlist. | gold's `--detect-odr-violations` is gold-only and gold is deprecated (`unverified` on this box's binutils). Allowlist churn. LTO needs more RAM and time. | spark (GCC). Apple `nm` works for the export diff. Clang does not implement `-Wodr`, so LTO ODR is GCC-only. | Yes | ~15 LOC | None | NEXT |
| S16-09 | **SIOF + link-order permutations.** Link the same objects in N seeded random orders and compare run output. Add ASan `strict_init_order=1:check_initialization_order=1`. | Static-initialization-order fiasco: a global in TU A reads a global from TU B before B's constructor ran. It passes in one link order and crashes in another. | ASan init-order checker; C++ FAQ on SIOF | `for seed in 1..16: shuf --random-source=<(yes $seed) objs \| xargs $CXX -o bin_$seed`, then run each and compare hashes. macOS has no `shuf` (use `gshuf`). | 0 output divergence across 16 permutations. 0 init-order reports. | The permutations explore only a few of the n! orders, which gives false confidence. Mitigate with the sanitizer check. | `gshuf` from brew coreutils on Macs | Yes | ~20 LOC | None | NEXT |
| S16-10 | **Async-signal-safety and post-fork checks.** TSan's signal-unsafe-call and `die_after_fork` checks, plus GCC `-fanalyzer` `-Wanalyzer-unsafe-call-within-signal-handler`. | `malloc`/`printf`/`pthread_mutex_lock` inside a signal handler, and fork in a multithreaded process followed by non-async-signal-safe calls in the child. | TSan flags (`report_signal_unsafe`, `die_after_fork`); GCC `-fanalyzer`; clang-tidy `bugprone-signal-handler` (NEEDS_INSTALL) | `TSAN_OPTIONS=report_signal_unsafe=1:die_after_fork=1 ./bin_tsan`. Static: `g++-13 -fanalyzer -Werror=analyzer-unsafe-call-within-signal-handler -c x.cc`. | 0 reports on fixtures. Seeded unsafe-handler mutant caught. | GCC 13 `-fanalyzer` has weak C++ support (`unverified` for the signal rule on C++). TSan only sees the paths a test executes. | spark OK. `clang-tidy` is `MISSING`, so docker. Mac TSan signal checks `unverified`. | Yes | ~10 LOC | None | DEFER_WITH_REASON: only worth it if target code installs signal handlers or forks. Probe with `grep -rn 'sigaction\|fork('` first. |
| S16-11 | **Stack-frame caps and small-stack execution.** `-fstack-usage` plus `-Wframe-larger-than=N`/`-Wstack-usage=N`, then run recursive fixtures under a shrunken stack and on a worker thread with an explicit small stack. | **(Rare)** macOS secondary threads default to 512 KB, so recursion that works on the 8 MB Linux main-thread stack overflows on a Mac. Also unbounded recursion on adversarial input. | GCC `-fstack-usage`; Clang `-Wframe-larger-than`; POSIX `pthread_attr_setstacksize` | `g++-13 -fstack-usage -Wstack-usage=4096`, then `(ulimit -s 256; ./bin deep_input)`. For threads, run the fixture inside a `pthread` with a 512 KB stack. | Max frame ≤ 4 KB. Fixture passes at 256 KB main and 512 KB worker stack. Depth bound is asserted by test. | Frame sizes vary by optimization level and sanitizer (ASan inflates frames), so measure on the plain `-O2` build. Gamed by raising N. | `ulimit -s` hard limit on macOS is `unverified`. | Yes | ~15 LOC | None | NEXT |
| S16-12 | **Nth-allocation OOM injection + guard allocators.** A `-Wl,--wrap=malloc,calloc,realloc` shim fails the Nth call. Loop N from 1 until the run succeeds. Also run under `MALLOC_PERTURB_`/glibc malloc checks on Linux, and `MallocGuardEdges`/`MallocScribble` on macOS. | Missing NULL checks, cleanup-path crashes, double free on error paths, and use of uninitialized heap. | glibc tunables (`GLIBC_TUNABLES=glibc.malloc.check=3`); Apple malloc debug env | ~25 LOC shim reading `FAIL_NTH`. Each N must exit with a defined error code and no sanitizer report. | Every N in 1..N_max gives a defined exit and 0 sanitizer reports. | Fixtures that ignore allocation errors by design (abort-on-OOM) make this noise. The shim does not see `new` unless it also wraps `operator new`. Apple guard-malloc on arm64 is `unverified`. | Nothing to install | Yes | ~25 LOC | None | DEFER_WITH_REASON: only pays if the target has recoverable error paths. Decide after S16-02 finds heap bugs. |
| S16-13 | **Hermetic toolchain lock (fail closed).** One JSON file records compiler path + sha256, `--version`, the linker, SDK or sysroot version, and the libstdc++/libc++ version. Compare it at run time. Fold its hash into the closure hash. | Silent compiler or SDK upgrade that changes behavior. Apple clang 16 (machub) and 21 (macbook-pro) already differ. Apple's clang version number does not map to an upstream LLVM version. | `xcrun --show-sdk-version`; `$CXX -###`; `ld -v` | See §3A lock section. Mismatch exits non-zero with a diff. | 0 runs on an unlocked toolchain. Lock regeneration is a reviewed commit. | Lock churn on harmless brew updates. Gamed by regenerating the lock automatically, so require a committed change. | Nothing to install | Yes | ~30 LOC | Possibly part of `closure-hash.ts` compiler identity (`unverified` whether it already hashes compiler identity; inspect before building) | NOW |
| S16-14 | **Hardening-mode traps.** Use `_GLIBCXX_ASSERTIONS` or `_LIBCPP_HARDENING_MODE` for containers, and `-D_FORTIFY_SOURCE=3` only with `-O1` or higher. Keep `_GLIBCXX_DEBUG` to a fully rebuilt lane. | **(Rare 3)** `_FORTIFY_SOURCE` is silently inactive at `-O0` (so a debug build looks fortified and is not). `_GLIBCXX_DEBUG` changes `std::` container layout, so linking one debug TU with a non-debug TU or library is an ABI mismatch that looks like a heap corruption. | libstdc++ and libc++ hardening docs; glibc fortify | Lane flags: `-O2 -D_FORTIFY_SOURCE=3 -D_GLIBCXX_ASSERTIONS`. Separate debug lane: `-D_GLIBCXX_DEBUG` over a whole-program rebuild. A grep gate rejects `_GLIBCXX_DEBUG` in the default lane. | 0 mixed-mode links. Fortify active in every shipped build (checked by `nm bin \| grep __.*_chk`). | `_chk` symbols prove fortify only where unsafe calls exist. Gamed by adding a call that forces one. | Nothing to install | Yes | ~10 LOC | None | NEXT |

Net complexity: about 270 LOC of shell, C++ and Python across 14 items, plus one lock JSON, with no services and nothing deleted. That is justified only because the NOW items (S16-01/02/03/04/07/13) are about 190 LOC and each catches a failure class the current suite cannot see. W1-A lists an `alignas`/ABI-flag check and a clang sandbox as covered, but it shows no optimizer, sanitizer, FP-environment or cross-host-ABI gate (`unverified` against the code).

## 3. Top 3 Concrete Designs

### 3A. S16-01 / 02 / 13: matrix and toolchain lock (host: spark and Macs; no installs)

```bash
#!/usr/bin/env bash
# scripts/native-matrix.sh <fixture.cc> ; portable (bash, shasum, no GNU-only flags)
set -euo pipefail
CXX="${CXX:-c++}"; SRC="$1"; OUT="$(mktemp -d)"
# --- toolchain lock (S16-13): fail closed on drift
LOCK="$(printf '%s\n%s\n' "$($CXX --version | head -1)" "$(uname -sm)" | shasum -a 256 | cut -c1-16)"
grep -q "\"$LOCK\"" toolchains.lock.json || { echo "FAIL toolchain-drift $LOCK"; exit 3; }
# --- optimizer/UB matrix (S16-01)
BASE="-std=c++20 -g -ffp-contract=off -fno-fast-math -Werror=date-time"
for opt in -O0 -O1 -O2 -O3 -Os; do for x in "" -fno-strict-aliasing -fwrapv; do
  id="${opt}_${x:-def}"; $CXX $BASE $opt $x "$SRC" -o "$OUT/b_$id"
  { "$OUT/b_$id"; echo "rc=$?"; } 2>&1 | shasum -a 256 > "$OUT/h_$id" || true
done; done
[ "$(cat "$OUT"/h_* | sort -u | wc -l)" -eq 1 ] || { echo "FAIL optimizer-divergence"; exit 1; }
# --- sanitizer lane (S16-02): recovery OFF
$CXX $BASE -O1 -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer "$SRC" -o "$OUT/asan"
ASAN_OPTIONS=abort_on_error=1:detect_odr_violation=2:strict_init_order=1:check_initialization_order=1 \
UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 "$OUT/asan" >/dev/null
$CXX $BASE -O1 -fsanitize=thread "$SRC" -o "$OUT/tsan"   # separate binary; see TSan caveat in §4
TSAN_OPTIONS=halt_on_error=1:report_signal_unsafe=1:die_after_fork=1 "$OUT/tsan" >/dev/null
```

`toolchains.lock.json`:

```json
{"schema":1,"allowed":{
  "spark":      {"id16":"<sha16>","cc":"g++ 13.3.0 (Ubuntu aarch64)","kernel":"6.17.0-1029-nvidia"},
  "macbook-pro":{"id16":"<sha16>","cc":"Apple clang 21.0.0","sdk":"<xcrun --show-sdk-version>"},
  "machub":     {"id16":"<sha16>","cc":"Apple clang 16.0.0","sdk":"<xcrun --show-sdk-version>"}}}
```

The lock-check line in the script is deliberately crude. The `<sha16>` values are filled in on each host from its own `--version` and `uname -sm`.

### 3B. S16-03: cross-host ABI probe

```cpp
// abi_probe.cc
#include <cstdio>
#include <cstddef>
#include <cfloat>
struct P { char a; double b; long double c; };
#define J(k,v) std::printf("%s=%zu\n", k, (size_t)(v))
int main() {
  J("sizeof_long", sizeof(long));           J("sizeof_longdouble", sizeof(long double));
  J("alignof_longdouble", alignof(long double)); J("ldbl_mant_dig", LDBL_MANT_DIG);
  J("char_is_signed", (char)-1 < 0);        J("sizeof_wchar", sizeof(wchar_t));
  J("sizeof_va_list", sizeof(__builtin_va_list));
  J("sizeof_P", sizeof(P));                 J("offsetof_P_c", offsetof(P, c));
}
```

```bash
c++ -std=c++20 abi_probe.cc -o abi && ./abi | sort > abi.$(hostname -s).txt
diff abi.spark.txt abi.macbook-pro.txt | grep '^[<>]' | sed 's/^[<>] //' | cut -d= -f1 | sort -u \
  | diff - abi.expected-divergence.txt     # expected: char_is_signed, ldbl_mant_dig, sizeof_longdouble,
                                           # alignof_longdouble, sizeof_va_list, sizeof_P, offsetof_P_c
```

The divergent keys I expect are Linux aarch64 vs Apple arm64 values from the platform ABI documents. I did not execute the probe here, so the allowlist is `unverified` until it is run on all three hosts.

### 3C. S16-04: FP-environment gate

```bash
# 1. banned flags in the real build database (project's own flags)
! grep -Eq -- '-ffast-math|-Ofast|-ffinite-math-only|-funsafe-math-optimizations|-fassociative-math|-fno-signed-zeros' compile_commands.json
# 2. require contraction off
grep -q -- '-ffp-contract=off' compile_commands.json
# 3. canary compiled with the SAME flags (extract with: jq -r '.[0].arguments|join(" ")')
```

```cpp
// fp_canary.cc : exit 0 only in a strict IEEE environment
#include <cfloat>
int main() {
  volatile double m = DBL_MIN, h = 0.5, a = 1.0 + 0x1p-30;
  if (m * h == 0.0) return 1;              // flush-to-zero active (crtfastmath / FPCR.FZ)
  double p = a * a;  double e = a * a - p;  // FMA contraction would give e == 0x1p-60
  return e == 0.0 ? 0 : 2;
}
```

Run the canary at `-O2`, and run it again after `dlopen`ing every produced shared object. A flush-to-zero constructor only fires at load. Contraction behavior at `-O2` is `unverified` per compiler, so record the observed exit code per host.

## 4. Honest Caveats & Citations

- **Not inspected:** the repo is absent on spark, so every statement about existing blueprint-forge coverage rests on the W1-A census (`unverified` against code). Nothing here was executed.
- **Fleet limits (from W1-B):**
  - spark has no `clang`, `clang-tidy`, `valgrind`, `abidiff` or `llvm-xray`, so MSan, clang-only UBSan checks and `clang-tidy` are `NEEDS_INSTALL` via docker (docker is present on all three hosts).
  - nova-win is `UNREACHABLE`, so MSVC/Windows ABI is `unverified` and out of scope.
  - `perf_event_paranoid=4` and `unprivileged_bpf_disabled=2` block unprivileged `perf` and BPF on spark. None of the items above need them, which is deliberate, and S11 owns perf work.
  - `/dev/kvm` is `crw-rw----+` and the open attempt failed for this user, so no VM-based hermetic lane is claimed.
  - macOS SIP means system binaries cannot be interposed or injected, so `DYLD_INSERT_LIBRARIES` tricks only work on our own binaries.
  - `scip-clang` requires no PCH, so S16-07 does not touch indexing.
- **TSan on kernel 6.17 aarch64:** TSan has historically aborted with "unexpected memory mapping" when `vm.mmap_rnd_bits` is high. Whether GCC 13's libtsan on this box is affected is `unverified`. Probe with `sysctl vm.mmap_rnd_bits` and one trivial TSan binary before relying on lane B.
- **ASan options on GCC 13:** `detect_stack_use_after_return` support is `unverified`, so I left it out of the env.
- **LSan on macOS arm64 and Apple Guard Malloc on arm64:** both `unverified`.
- **Apple clang numbering:** 16/21 do not map to upstream LLVM numbers. Do not gate on a "clang ≥ N" comparison.
- **Citations:**
  - Wheeler, "Countering Trusting Trust through Diverse Double-Compiling" (ACSAC 2005; dissertation 2009).
  - reproducible-builds.org, `SOURCE_DATE_EPOCH` specification.
  - Wang et al., "Towards Optimization-Safe Systems" (STACK), SOSP 2013.
  - Yang et al., "Finding and Understanding Bugs in C Compilers" (Csmith), PLDI 2011.
  - Goldberg, "What Every Computer Scientist Should Know About Floating-Point Arithmetic" (1991).
  - LLVM docs: AddressSanitizer, UndefinedBehaviorSanitizer, ThreadSanitizer, MemorySanitizer, LeakSanitizer.
  - GCC docs: `-fanalyzer`, `-Wodr`, `-fstack-usage`, `-ffp-contract`.
  - Arm AAPCS64, and Apple "Writing ARM64 code for Apple platforms".
  - libstdc++ and libc++ hardening-mode docs, and the glibc `_FORTIFY_SOURCE` and malloc tunables manuals.
  - Exact URLs and the `crtfastmath.c` source paths are `unverified`. Check them before citing in a spec.

## 5. Adversarial Self-Check

**How each item could be gamed, cause fatigue, or give false confidence**
- **S16-01 matrix:** a fixture that prints nothing or only a constant makes every cell agree. Require each fixture to hash a nontrivial result, and require the seeded-UB mutants to flip at least one cell. Agreement across 15 cells does not prove UB-freedom, because UB that is stable on one compiler version passes.
- **S16-02 sanitizers:** green means "no UB on the paths executed". Sanitizer suppressions and `no_sanitize` attributes rot, so count them and fail when the count grows. TSan and ASan are separate binaries, and the combined interactions are not tested.
- **S16-03 ABI probe:** it only covers types we listed. A growing divergence allowlist erodes the gate, so cap it.
- **S16-04 FP gate:** a canary built without the project's flags passes vacuously. A valid waiver for a perf lane becomes a permanent loophole unless it expires.
- **S16-05/06 oracles:** the reference is only as right as its bound table. Loosening bounds to pass is the obvious gaming route, so keep the table in a reviewed file.
- **S16-07 reproducibility:** identical hashes from two directories on one host do not prove cross-host or cross-time reproducibility. Calling the cross-compiler diff "DDC" would overstate what it proves, which is why the table says "DDC-lite".
- **S16-08/09:** random link orders sample a tiny fraction of the orderings, and `-Wodr` only fires under LTO.
- **S16-13 lock:** auto-regenerating it defeats it. It also produces alert fatigue after every brew or Xcode update, so keep it per-host with a reviewed commit.
- **General alert-fatigue controls:** the matrix and sanitizer lanes run on the existing self-dogfood and fixture corpus, not on every target commit. Only drift, divergence and new-allowlist events page anyone.

**What I inspected, and what I judged already covered or not worth building**
- **Inspected:** nothing in the repo. `~/dev/blueprint-forge` does not exist on this host, so the only inputs were the W1-A census and the W1-B tool matrix.
- **Already covered per W1-A (`unverified` against code):** PCH-disabled `compile_commands.json`, live `clang++` AST/macro/`alignas`, a fail-closed `scip-clang`, a mutant zoo with pristine-code rejection, and a `perf stat` Tier-2 gate. I did not duplicate these. S16-03 and S16-13 are meant to extend them, and S16-13 may partly overlap `closure-hash.ts`.
- **Not worth building:**
  - Real DDC that bootstraps a compiler. It is out of proportion to a TS-driven verification pipeline.
  - Valgrind, because ASan and Guard Malloc cover the same ground and Valgrind is `MISSING` and poor on Apple silicon.
  - `abidiff` and similar shared-library ABI diffing. The cross-host probe in S16-03 covers the ABI hazards that actually bite here (cross-language FFI is S03's scope).
  - Any `perf`, `xctrace` or `hyperfine` microbenchmarking (S11).
  - MSan as a NOW item, because it needs an instrumented libc++ and a docker toolchain and gives marginal value beyond ASan and UBSan.
