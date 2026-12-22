# Optional shared-library comparison on x86-64

> **Historical snapshot (13 December 2026, Windows x64).** Current `rustbox` C batch and formatting timings live in [benchmarks/zydis/README.md](../zydis/README.md#current-standing-on-rustbox-gates-c4-and-c6), [benchmarks/inst/README.md](../inst/README.md#current-standing-on-rustbox) and [benchmarks/c4/README.md](../c4/README.md#current-standing-on-rustbox).

This is a Windows x64 development check for [the ten existing workloads](../X86.md).
It compares public C interfaces on the same host and byte slices.
[Results and raw samples](RESULTS.md) cover the two formatter implementations. The normal Varcha
build, SDK, tests and Rust benchmarks do not use this directory or its inputs.
The harness reads the input as data. It never calls into the input buffer.

## What is compared

* `intel` decodes one instruction and requests an Intel listing. Every path consumes
  the instruction length, text length and first and last text bytes. Capstone returns
  separate mnemonic and operand strings, counted with one intervening space when
  operands are present. No path writes a listing to the console during measurement.
* `record` requests a structured instruction and operands, consuming length and
  engine-local code or mnemonic ID. Varcha uses `va_step`, including profile,
  effects and conversion into `va_instruction`. Zydis uses `ZydisDecoderDecodeFull`.
  Capstone `cs_disasm_iter` with detail enabled also constructs an unavoidable listing.
  The record contents and costs differ across these APIs. LLVM-C returns text only,
  so it has no record row. There is no separate scan measurement here.
* Varcha uses `va_default(VA_X86)`, final input and `VA_INTEL`. Its current C
  `va_format` validates the original by decoding again and stages up to
  128 bytes locally before a checked copy. Zydis uses long mode, 64-bit stack, default decoder modes and
  the Intel formatter. Capstone uses x86-64 with skip-data disabled and detail off
  for text. LLVM uses `LLVMCreateDisasm` with `x86_64-pc-windows-msvc`, default
  features and `LLVMDisassembler_Option_AsmPrinterVariant`. An untimed MOV checks
  Intel operand order. A truncated 0F and a two-NOP buffer exercise rejection and
  length disagreement separately.
* Reusable records, handles and caller buffers are initialized before timing.
  Public library work including any internal allocation stays in the measurement.
  Per-call synchronization, string syntax, aliases, optional extensions and metadata
  differ. A matching boundary does not establish semantic equality. Neither the
  Rust benchmark times nor these C times can be substituted for the other.

## Reproduce

Use the x64 Visual Studio developer shell with Ninja and CMake, CPython 3.11+,
Git, Rust 1.100.1 and LLVM 21.1.0 including the C headers, import library and DLL.
Run from the Varcha root. The fixture reader expects the existing sibling
[iced fork](https://github.com/valeria-org/iced/commit/eb021de2c9296bd3916fbc0645de1882d766aa33).
All external library work stays inside the ignored `target` directory. The first
setup block uses the network once. Existing pinned source checkouts in the same
layout work offline.

```powershell
$work = 'target/x86-native'
git clone --depth 1 --branch 5.0.9 https://github.com/capstone-engine/capstone.git "$work/ext/capstone"
git clone --depth 1 --branch v4.1.1 https://github.com/zyantific/zydis.git "$work/ext/zydis"
git -C "$work/ext/zydis" submodule update --init --depth 1 dependencies/zycore
```

Source revisions are [Capstone 5.0.9](https://github.com/capstone-engine/capstone/commit/022575848782a4801fd150fdbc927effcbca0864),
[Zydis v4.1.1](https://github.com/zyantific/zydis/commit/a2278f1d254e492f6a6b39f6cb5d1f5d515659dc),
[Zycore](https://github.com/zyantific/zycore-c/commit/0b2432ced0884fd152b471d97ecf0258ff4d859f)
and [LLVM 21.1.0](https://github.com/llvm/llvm-project/tree/llvmorg-21.1.0/llvm/include/llvm-c).
The driver checks Git HEADs and the LLVM runtime version. Capstone reports the API
version 5.0 and this Zydis tag reports 4.1.0.0 through its public version query.
Use clean checkouts and fresh library builds. The manifest records binary hashes
for identifying the actual build.

```powershell
cargo build --frozen --release -p varcha-c
python benchmarks/mixed/build.py
$llvm = 'C:/LLVM21'
$env:CC = "$llvm/bin/clang-cl.exe"
$env:CXX = $env:CC
cmake -S "$work/ext/capstone" -B "$work/build/capstone" -G Ninja `
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_POLICY_VERSION_MINIMUM=3.5 `
  -DBUILD_SHARED_LIBS=ON -DBUILD_STATIC_LIBS=OFF -DCAPSTONE_ARCHITECTURE_DEFAULT=OFF `
  -DCAPSTONE_X86_SUPPORT=ON -DCAPSTONE_BUILD_TESTS=OFF -DCAPSTONE_BUILD_CSTOOL=OFF -DCAPSTONE_INSTALL=OFF
cmake --build "$work/build/capstone" --parallel 2
cmake -S "$work/ext/zydis" -B "$work/build/zydis" -G Ninja `
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_POLICY_VERSION_MINIMUM=3.5 `
  -DZYDIS_BUILD_SHARED_LIB=ON -DZYDIS_BUILD_EXAMPLES=OFF -DZYDIS_BUILD_TESTS=OFF `
  -DZYDIS_BUILD_TOOLS=OFF -DZYDIS_BUILD_MAN=OFF -DZYDIS_BUILD_DOXYGEN=OFF
cmake --build "$work/build/zydis" --parallel 2
python benchmarks/x86-native/run.py --llvm $llvm --out "$work/check"
python benchmarks/x86-native/run.py --llvm $llvm --out "$work/smoke" --mode smoke
```

Pass `--work` to change the library build directory. Each invocation requires a new
output directory. The default `check` mode collects no timings. Smoke tests run one
pass in each nonempty lane solely to check sample accounting. For repeated
measurements on a quiet machine, run the following separately.

```powershell
python benchmarks/x86-native/run.py --llvm $llvm --out "$work/timed" --mode time
```

## Boundary evidence

The driver selects fixture rows by bytes and tags following
[the Rust reader](../comparison/src/main.rs). It checks every source FNV-1a 64
hash, instruction count and byte count against [the pinned CSV](../x86-release.csv).
The 857-byte mixed object has no recorded instruction lengths. All seven paths
must agree at every position and reproduce its 282-length fingerprint
`591779f125e52ccc`. Each source instruction is then isolated, including the last
byte. A successful decode must consume the entire slice. A Varcha unavailable
result or a formatting failure has a separate classification.

Observed preflight for these revisions and ABI 4, with both paths agreeing for
each engine that offers a record path. Rows count occurrences including repeats.

| Input | Source | Varcha | Zydis | Capstone | LLVM | Common |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Integer | 40,960 | 40,960 | 40,960 | 40,960 | 40,960 | 40,960 |
| Rust mixed | 282 | 282 | 282 | 282 | 282 | 282 |
| ADD addresses | 6,098 | 6,098 | 6,098 | 6,098 | 6,098 | 6,098 |
| EVEX 0F | 4,665 | 4,665 | 4,665 | 4,631 | 4,631 | 4,627 |
| EVEX 0F38 | 5,867 | 5,867 | 5,867 | 5,698 | 5,849 | 5,698 |
| EVEX 0F3A | 1,555 | 1,555 | 1,555 | 1,381 | 1,545 | 1,381 |
| EVEX 5 | 922 | 922 | 922 | 0 | 918 | 0 |
| EVEX 6 | 948 | 948 | 948 | 0 | 940 | 0 |
| x87 | 514 | 514 | 514 | 486 | 476 | 476 |
| Hints | 12,096 | 12,096 | 11,648 | 10,240 | 1,696 | 1,696 |
| **Total** | **73,907** | **73,907** | **73,459** | **69,776** | **63,395** | **61,218** |

Zydis rejected 448 occurrences, Capstone 4,131 and LLVM 2,160. LLVM also returned
8,352 shorter instructions, all from the hint stream. No other path disagreed
on length. A rejection here means that this API in this mode did not return a
usable record for that slice. It says nothing about validity on a given CPU.

## Reading the files

* `preflight.csv` records per-engine outcomes and hashes of bytes and lengths.
  `differences.csv` lists each path-specific exclusion by original zero-based
  row, offset, exact bytes and returned length. The 19,670 path exclusions above
  correspond to 12,689 excluded source occurrences. The driver independently
  reconstructs the common bytes and lengths from this log and checks the CSVs.
* The intersection retains source order and duplicates. Every path must then
  walk the contiguous common stream with exact matching boundaries. Any failure
  stops the run before timing. A zero-sized intersection stays visible in
  preflight and has no timing row. Use care with the much smaller hint subset.
* `samples.csv` reports raw steady-clock elapsed nanoseconds, passes, totals,
  per-instruction time, order and an engine-local checksum. Each measured stream
  starts at IP zero each pass. A warm pass precedes 14 rounds of at least 131,072
  instructions per path. Rotation puts each path in each position twice. Each
  sample must match its warm checksum and consume the full byte count. Compare
  medians by stream and task, retaining the raw rows. Small repeated streams
  are diagnostics and cannot establish general throughput.
* Keep `manifest.csv` and `versions.csv` beside the raw results. They include
  CPU, compiler and CMake settings, Git revisions, profile masks, C API versions,
  file SHA-256 values and the compiler command. Temporary `inputs.txt` and the
  harness executable stay in the local results directory. No library, input
  file or third-party source is included in Varcha.

