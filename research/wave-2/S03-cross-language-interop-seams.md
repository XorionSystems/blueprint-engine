# S03 — Cross-Language Interop, Seams & Polyglot Build Specialist

**Thesis:** Make every language boundary a typed **seam contract** with an executed, per-target receipt, so that finding an edge no longer counts as verifying it.
The biggest leap is to compile and load both sides on each declared toolchain: the same layout manifest passed on Apple arm64 and failed on x86_64 Linux, aarch64 Linux and Spark GCC 13.
**Limit on this report:** the `blueprint-forge` source was not reachable, so statements about repo coverage come from the W1-A baseline only; the probes below ran in memory on `machub` and `spark`.

## Master Proposal Table

"Proposed" marks a harness or CLI that does not exist yet.

| ID | Proposed Addition / Mechanism | Concrete Failure Class Caught | Upstream Tool / Repo / Standard | Exact Command / Harness / Workflow Design | Measurable Target Metric | Counter-Metric (Noise/FP/Gaming/Maint) | Cost/Host Prereq | Replaces Weak/Prose Check? | Tier |
|---|---|---|---|---|---|---|---|---|---|
| S03-01 | **Seam layout gate**: golden `sizeof`, `alignof`, `offsetof` and type facts, asserted on every declared target | Padding, packing and bitfield drift; `int64_t` being `long long` on Apple but `long` on LP64 Linux (mangling and overload splits) | Itanium C++ ABI; AAPCS64; Clang `-fdump-record-layouts` | Proposed generator, design 1: `static_assert` TU on stdin, `-fsyntax-only` | 100% of by-value boundary records have a receipt per target; all seeded field reorders fail | Golden regenerated to turn green: require a reviewed diff. Bitfields cannot use `offsetof` and need a runtime byte pattern | machub clang, spark g++; verified | Yes: "layouts should match" | NOW |
| S03-02 | **Rare: target-dependent primitive lint** on wire and FFI types | Plain `char` and `wchar_t` signedness, `long double` width, `long` on Windows | AAPCS64; Apple arm64 ABI notes | Facts block in 01; reject bare `char` used as a number, `long`, `wchar_t`, `long double` in seam signatures | 0 such types in seam signatures without a waiver | Noise on `char*` text: flag only numeric or by-value use | Same as 01 | Yes | NOW |
| S03-03 | **Compile-database receipt** that keeps every variant of each TU | Wrong flags indexed: first duplicate wins, unexpanded `@rsp`, stale generated headers, host/device passes merged | Clang JSON Compilation Database; CMake, Bear, Meson, Bazel extractor, UBT | Proposed `bp-cdb-check`, design 2: expand, key by (file, output, argv hash), replay with `-fsyntax-only` | 100% of entries replay or carry a typed reason; 0 silently dropped | Gamed by shrinking the database: compare with the build graph's TU count | Adapter work. `cmake` only on spark; `bear`, `ninja` `NEEDS_INSTALL` | Partly extends the PCH-disabled handling in W1-A | NOW |
| S03-04 | **ctypes contract check**: explicit `argtypes`/`restype`, mirrored `Structure` offsets | **Rare:** default `restype` truncated `2**32+5` to `5`; variadic `snprintf` without `argtypes` returned `0` for `42` on Apple arm64; `c_int(2**32+1)` became `1` | CPython `ctypes` docs | AST scan for every used symbol; compare `Structure` offsets to the 01 golden; call boundary values through a C echo function | 100% of ctypes symbols declared; observed traps reproduced as red fixtures | Wrong but present declarations pass a lint, so require the echo call. Dynamic symbol names evade the scan | Stdlib only; verified on Python 3.15.1 | Yes | NOW |
| S03-05 | **Bun/Node value-fidelity corpus** for `bun:ffi` and Node-API | i64 precision loss in JSON/Number; embedded NUL truncation (`strlen` gave 2); lone surrogate silently becomes U+FFFD | Node-API docs; `bun:ffi` docs; RFC 8259 §6 | Design 3: echo every corpus value through the real addon under both `bun test` and Node | Exact byte or bigint equality, or a declared typed rejection, for 100% of corpus × seam | Happy-path corpus: keep a mandatory minimum set. Node passing does not imply Bun passing | bun on 3 hosts; native build of the addon | Yes | NOW |
| S03-06 | **No-unwind boundary harness** | C++ exception escaping `extern "C"`; Rust panic at `extern "C"` aborting (1.81+); callback throwing back into C | Rust Reference (`C-unwind`); pybind11 exception docs; Node-API error handling | Fault-inject each export in a child process; require a status code or host exception, never a signal | 0 child terminations by signal across injected faults | Only injected paths are proven. `catch(...)` can swallow errors: assert the error identity too | rustc on machub only; C++ on machub/spark | Yes | NOW |
| S03-07 | **Rare: pybind11 multi-module internals check** | Two extensions built with different compiler, stdlib or pybind11 ABI cannot see each other's registered types; fails only when composed | pybind11 `PYBIND11_INTERNALS_ID`, module-local docs | Build A and B with the release toolchains, import both in one interpreter, pass A's object to B in both import orders | Every shipped module pair that shares types passes | Pairwise growth: limit to declared type-sharing edges | pybind11 missing on machub system Python: `NEEDS_INSTALL` (`uv`) | Yes | NEXT |
| S03-08 | **Toolchain-pair link and load matrix**: build the provider with A, the consumer with B | libstdc++ dual ABI, libc++ vs libstdc++, STL types across boundaries, **rare:** `hardware_destructive_interference_size` in a shared header (256 on spark GCC 13) | GCC dual-ABI and `-Winterference-size` docs; libabigail `abidiff` | GCC×Clang on Linux; Apple 16×21; prefer opaque handles plus a C ABI; `dlopen` and run echo tests | Every declared pair is PASS or explicitly unsupported | A clean link is not compatibility. `abidiff` needs DWARF and ELF, so it misses Mach-O and inline or template changes | spark Clang `NEEDS_INSTALL`; Apple 21 is on macbook only; `abidiff` `NEEDS_INSTALL` | Yes | NEXT |
| S03-09 | **Rare: split-chunk stream fuzzer** (SSE, WebSocket, chunked HTTP) | UTF-8 or frame split across reads; SSE multi-line `data:`, CRLF, missing final blank line | WHATWG HTML SSE; WHATWG Encoding; RFC 6455 | Split each golden stream at every byte offset and feed the real consumer | 0 differences across all cuts; the naive decoder fixture must fail (6 of 48 cuts did) | Testing a copy of the parser proves nothing: import the production one. Message-level WebSocket APIs hide frames | bun only | Yes | NOW |
| S03-10 | **Protobuf/gRPC compatibility and cross-language round trip** | Reused field number, lost presence, int64 as a JSON string, unknown fields dropped by a relay | ProtoJSON spec; `buf breaking` | `buf breaking --against '.git#branch=main'`, plus old-writer/new-reader round trips in each language | 0 unwaived breaking changes; round trips pass both directions | Schema compatibility misses changed meaning or units | `buf`, `protoc` `NEEDS_INSTALL` | Yes | DEFER_WITH_REASON: no protobuf seam verified in scope; enable when a `.proto` is ingested |
| S03-11 | **Live SQL seam contract** (Postgres, PostgREST, SQLite) | int8 precision in clients; stale PostgREST schema cache after DDL; SQLite accepting text in an INTEGER column without `STRICT`; renamed columns behind string queries | PostgREST schema-cache docs; SQLite STRICT and type affinity | Apply migrations to ephemeral PG16, then `PREPARE` each extracted query and compare result types with consumer types; repeat HTTP calls before and after `NOTIFY pgrst, 'reload schema'` | 100% of static queries prepare; dynamic ones listed as UNKNOWN | ORM and string-built SQL evade extraction: report coverage denominator | PG16 on spark/machub; PostgREST `NEEDS_INSTALL` | Extends the existing live-PG tests (W1-A) | NOW |
| S03-12 | **Event and KV envelope contract** (EventBridge, DynamoDB, KV) | Number precision, missing vs null vs empty, set vs list, duplicate or reordered delivery, oversize entry | AWS EventBridge and DynamoDB docs | Schema-validate producer fixtures through the real marshaller into the real consumer; replay duplicated and shuffled | Idempotent final state on all replays; current size limits pinned from docs with a date | Local emulators differ from AWS; label results emulator-only | No live data needed; emulator `NEEDS_INSTALL` | Yes | NEXT |
| S03-13 | **Dynamic `env` contract** | `"false"` truthy, empty vs unset, `process.env[computed]`, Bun auto-loading `.env` where Node does not | Bun env docs; Node `process.env` docs | Extract reads from all languages; run startup with unset/empty/invalid per key and `bun --no-env-file` (flag availability per pinned version: unverified) | Every read is declared with type and required/default; computed reads reported UNKNOWN | Declaring everything optional games it. Never record values, names only | bun; none else | Yes | NOW |
| S03-14 | **Rare: WASM view-lifetime and layout check** | `memory.grow` detaches views (observed: length 0, element `undefined`, no exception); wasm32 pointer width differs from host | WebAssembly JS API; Emscripten memory docs | Force growth between allocation and read in each wrapper; add wasm32 as a layout target | All exports returning views survive forced growth | Shared memory behaves differently; test it separately | Emscripten/wasi-sdk `NEEDS_INSTALL` | Yes | NEXT |
| S03-15 | **UBT/UE 5.8 and `nvcc` adapters** | MSVC flags or response files parsed as Clang; CUDA host/device layout and macro divergence | UBT `-mode=GenerateClangDatabase`; NVCC docs | Capture native commands; translate with an explicit dropped-flag list; assert shared structs under both host and device compile | 0 unrecorded dropped flags; per-pass receipts | Clang replay is not an MSVC or nvcc receipt | nova-win unreachable: `NEEDS_NEW_HOST` or restored access; `nvcc` availability unverified | Yes | DEFER_WITH_REASON: toolchains cannot be probed |

## Top 3 Concrete Schemas / Runnable Designs

### 1. Seam layout gate (executed)

It needs no headers, so cross-target checks work without a sysroot. That also limits it: real records with includes need each target's sysroot.

```bash
python3 -I - <<'EOF'
import json, subprocess
man = {"header": "struct Tick { char side; long long seq; double px; char tag[3]; };",
 "records":[{"type":"Tick","size":32,"align":8,"fields":{"side":0,"seq":8,"px":16,"tag":24}}],
 "facts":{"(char)-1 < 0":1,"sizeof(long double)":8}}
def tu(m):
    out=[m["header"]]
    for r in m["records"]:
        t=r["type"]
        out.append(f'static_assert(sizeof({t})=={r["size"]},"SIZE {t}"); static_assert(alignof({t})=={r["align"]},"ALIGN {t}");')
        out += [f'static_assert(__builtin_offsetof({t},{f})=={o},"OFF {t}.{f}");' for f,o in r["fields"].items()]
    out += [f'static_assert(({e})=={v},"FACT {i}");' for i,(e,v) in enumerate(m["facts"].items())]
    return "\n".join(out)+"\n"
base=["-std=c++20","-x","c++","-fsyntax-only","-"]
for name,argv in [("apple-arm64",["clang++"]+base),
    ("x86_64-linux",["clang++","-target","x86_64-linux-gnu"]+base),
    ("aarch64-linux",["clang++","-target","aarch64-linux-gnu"]+base),
    ("spark-g++13",["ssh","-o","BatchMode=yes","spark","g++ "+" ".join(base)])]:
    p=subprocess.run(argv,input=tu(man),capture_output=True,text=True,timeout=45)
    print(name,"PASS" if p.returncode==0 else "FAIL",[l.split("error:")[1].strip() for l in p.stderr.splitlines() if "error:" in l])
EOF
```

Observed:

| Target | Result | Failing facts |
|---|---|---|
| `apple-arm64` (Apple clang 16) | PASS | none |
| `x86_64-linux` | FAIL | `long double` |
| `aarch64-linux` | FAIL | `char` signedness, `long double` |
| `spark-g++13` | FAIL | `char` signedness, `long double` |

The `Tick` offsets held on all four; only the type facts differed. A `ctypes` mirror on machub also gave size 32 with offsets 0/8/16/24.

For production, a failure to run the compiler (ssh error, missing sysroot) must report `UNKNOWN`, not `FAIL` as this short version does.

### 2. Compile-database receipt (proposed, not built)

```yaml
# seam-build.yaml
targets:
  - {id: apple-arm64, host: machub, cxx: clang++, triple: arm64-apple-darwin}
  - {id: linux-arm64, host: spark, cxx: g++, triple: aarch64-linux-gnu}
databases:
  - path: build/compile_commands.json
    generator: cmake          # cmake|bear|meson|bazel|ubt|manual
    expected_tus_from: cmake-file-api
entry_receipt:                # one per database entry, never one per file
  key: [directory, file, output, argv_sha256]
  compiler: {path: str, version: str, resource_dir: str, sysroot: str}
  response_files: [{path: str, sha256: str}]
  dropped_or_translated_flags: [str]
  replay: PASS | FAIL | UNKNOWN
  reason: str
```

Generator quirks the adapters must handle:

| Generator | Capture | Quirk |
|---|---|---|
| CMake | `-DCMAKE_EXPORT_COMPILE_COMMANDS=ON` | Makefile and Ninja generators only |
| Make | `bear -- make` after a clean | Incremental builds yield partial databases; macOS SIP can break library-preload interception |
| Meson | written by `meson setup` | Generated headers require a build first |
| Bazel | `aquery` or Hedron's extractor | Sandbox and execroot paths must be remapped |
| UBT | `-mode=GenerateClangDatabase` | Response files and target/config variants (unverified on 5.8) |
| nvcc | captured command line | Clang rejects many nvcc flags; host and device are separate passes |

### 3. Wire and FFI adversarial corpus

```json
{
  "schema": "bp.seam-corpus/1",
  "seam": {"id": "str", "provider": "path#symbol", "consumer": "path#symbol",
           "transport": "cabi|napi|pybind11|ctypes|wasm|sse|ws|json|sql|event|env"},
  "cases": [
    {"type": "i64",   "value": "9007199254740993", "expect": "exact"},
    {"type": "i64",   "value": "-9223372036854775808", "expect": "exact"},
    {"type": "utf8",  "hex": "610062", "expect": "exact|reject"},
    {"type": "utf16", "units": [55296], "expect": "reject"},
    {"type": "f64",   "value": "-0|NaN|Infinity", "expect": "exact|reject"},
    {"type": "bytes", "len": 0, "expect": "exact"}
  ],
  "receipt": {"target": "str", "runtime": "name@version", "artifact_sha256": "str",
              "result": "PASS|FAIL|UNKNOWN", "observed": "str"}
}
```

`exact|reject` must be resolved to one value per seam before a run. This runnable check for S03-09 was executed on machub:

```bash
bun run - <<'EOF'
const enc=new TextEncoder(), frame=enc.encode('data: {"id":"9007199254740993","s":"é€😀"}\n\n');
const want=new TextDecoder().decode(frame); let naive=0, stream=0;
for(let i=1;i<frame.length;i++){
  const a=frame.subarray(0,i), b=frame.subarray(i);
  if(new TextDecoder().decode(a)+new TextDecoder().decode(b)!==want) naive++;
  const d=new TextDecoder();
  if(d.decode(a,{stream:true})+d.decode(b,{stream:true})+d.decode()!==want) stream++;
}
console.log({cuts:frame.length-1,naiveBroken:naive,streamingBroken:stream});
EOF
```

Observed: `{ cuts: 48, naiveBroken: 6, streamingBroken: 0 }`.

## Honest Caveats & Citations

**Observed values**

| Property | machub Apple clang 16 (arm64) | spark GCC 13.3 (aarch64) |
|---|---|---|
| `__GXX_ABI_VERSION` | 1002 | 1018 |
| plain `char` | signed | unsigned |
| `long double` bytes | 8 | 16 |

The ABI version macro differing does not by itself prove two objects are incompatible; S03-08 has to test that.

**Not verified**
- Apple clang 21 behaviour: macbook-pro timed out over SSH.
- Everything on nova-win, UBT and nvcc.
- pybind11, Rust unwind, PostgREST, protobuf and AWS behaviours above come from documentation knowledge, not from runs or freshly fetched pages.

**Known tool limits**
- `scip-clang` is missing on the probed hosts, and W1-B records its no-PCH constraint. An index edge is not an ABI proof.
- `bun:ffi` is documented as experimental; Node-API is the safer production path.
- `perf_event_paranoid=4`, `unprivileged_bpf_disabled=2` and the `/dev/kvm` ACL on spark do not block these checks, which need only compile and user-space execution.

**References**
- [Itanium C++ ABI](https://itanium-cxx-abi.github.io/cxx-abi/abi.html)
- [AAPCS64](https://github.com/ARM-software/abi-aa)
- [Apple arm64 ABI differences](https://developer.apple.com/documentation/xcode/writing-arm64-code-for-apple-platforms)
- [Clang compilation database](https://clang.llvm.org/docs/JSONCompilationDatabase.html)
- [Bear](https://github.com/rizsotto/Bear)
- [Hedron extractor](https://github.com/hedronvision/bazel-compile-commands-extractor)
- [pybind11](https://pybind11.readthedocs.io)
- [ctypes](https://docs.python.org/3/library/ctypes.html)
- [Node-API](https://nodejs.org/api/n-api.html)
- [bun:ffi](https://bun.sh/docs/api/ffi)
- [Rust Reference: unwinding](https://doc.rust-lang.org/reference/items/functions.html#unwinding)
- [libstdc++ dual ABI](https://gcc.gnu.org/onlinedocs/libstdc++/manual/using_dual_abi.html)
- [SSE](https://html.spec.whatwg.org/multipage/server-sent-events.html)
- [PostgREST schema cache](https://docs.postgrest.org/en/stable/references/schema_cache.html)
- [SQLite STRICT](https://sqlite.org/stricttables.html)
- [buf breaking](https://buf.build/docs/breaking/)

## Adversarial Self-Check

**How these can mislead**

| Items | Gaming or false confidence | Guard |
|---|---|---|
| 01, 02 | Manifest lists only easy structs; golden copied from whatever the compiler produced | Derive the record list from seam signatures; report uncovered count |
| 01 | `-fsyntax-only` on a cross target read as a tested binary | Label `LAYOUT_ONLY`; runtime receipts come from 04, 05 and 08 |
| 03 | 100% replay on a database with missing TUs | Independent expected-TU denominator |
| 04, 05 | Echo function compiled with different flags from the shipped library | Receipt binds the artifact hash |
| 06, 09, 14 | Passing injected cases taken as proof for all paths | Report the cases run, not "safe" |
| 11, 12 | Emulator or empty-database success | State the environment in every receipt |
| All | Cross-target matrix noise leads to blanket waivers | Gate only on declared deployment targets; each waiver has an owner and expiry |

For example, the `long double` failure in design 1 is noise if no seam uses that type. Facts should be generated only for types that appear in seam signatures.

**Already covered in `blueprint-forge` (from W1-A, source not inspected)**
- PCH-disabled `compile_commands.json` handling and live `clang++` AST, macro and `alignas` extraction. S03-03 should extend these rather than add a second parser.
- Fail-closed `scip-clang`, and a 10-seam extractor with a dynamic oracle. I do not know which 10 seams or what the oracle checks, so some rows above may overlap. Map each row to that list before building.
- Live ephemeral Postgres tests. S03-11 adds consumer type comparison, if it is not already there.

**Not worth building**
- A custom C++ parser or ABI differ: use the target compiler, and libabigail where it applies.
- The full cross-product of languages, compilers and transports: test only declared seam edges and deployment targets.
- An LLM judgement of whether two layouts "look compatible": the compiler answers this exactly.
- UB and linker analysis (S16) and runtime tracing (S12), which are out of scope.
